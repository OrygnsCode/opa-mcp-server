/**
 * `rego_lint` -- lint Rego with the optional `regal` binary.
 *
 * The only authoring tool that requires Regal. Returns
 * `REGAL_NOT_FOUND` with an install hint if the binary is missing.
 */
import { readFile } from 'node:fs/promises';
import { basename, dirname, join } from 'node:path';

import { z } from 'zod';

import type { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../../config.js';
import { RegalCli } from '../../lib/regal-cli.js';
import { absoluteFile, PROJECT_IGNORE_UNREAD, regalFailure } from '../../lib/regal-errors.js';
import { err, ok } from '../../lib/errors.js';
import { expandRegoPaths } from '../../lib/rego-files.js';
import { isDirectory } from '../../lib/security.js';
import {
  INLINE_TEMP_PATH_PATTERN,
  mapSubprocessFailure,
  sanitizeInlinePath,
  sanitizeInlinePathsDeep,
  tryParseJson,
  validatePaths,
  withToolEnvelope,
} from '../../lib/tool-helpers.js';

const RegoLintInput = {
  source: z.string().optional().describe('Inline Rego source. Mutually exclusive with `paths`.'),
  paths: z
    .array(z.string())
    .optional()
    .describe('Policy files or folders to lint, inside an allowed root (OPA_MCP_ALLOWED_PATHS).'),
  configFile: z
    .string()
    .optional()
    .describe('Regal config file. Default: the one of the project `paths` are in.'),
  disable: z.array(z.string()).optional().describe('Rules to turn off.'),
  enable: z.array(z.string()).optional().describe('Rules to turn on.'),
  disableCategory: z
    .array(z.string())
    .optional()
    .describe('Categories to turn off, such as style or idiomatic.'),
  enableCategory: z.array(z.string()).optional().describe('Categories to turn on.'),
  failLevel: z
    .enum(['error', 'warning'])
    .optional()
    .describe('Severity at which Regal returns a non-zero exit. Default: `error`.'),
  ignoreFiles: z
    .array(z.string())
    .optional()
    .describe("Glob patterns to skip, besides the project's own."),
};

interface LintViolation {
  title?: string;
  description?: string;
  category?: string;
  level?: string;
  location?: unknown;
  related_resources?: unknown;
}

interface RegalNotice {
  severity?: string;
}

interface RegalLintJson {
  violations?: LintViolation[];
  notices?: RegalNotice[];
  summary?: { files_scanned?: number };
}

export interface RegoLintOutput {
  violations: LintViolation[];
  /** Rules Regal could not run, and why. Absent when there are none. */
  regalNotices?: RegalNotice[];
  /** The same list, under the name it had before `regalNotices`. */
  notices?: RegalNotice[];
  summary?: unknown;
}

/**
 * Give each location the file the caller knows it by: `<inline>` for inline
 * source, which Regal saw as a temp file, and otherwise the absolute path.
 */
function nameFiles(violations: LintViolation[], base: string | undefined): LintViolation[] {
  return violations.map((violation) => {
    const loc = violation.location;
    if (!loc || typeof loc !== 'object') return violation;
    const file = (loc as Record<string, unknown>)['file'];
    if (typeof file !== 'string') return violation;
    const known = INLINE_TEMP_PATH_PATTERN.test(file)
      ? sanitizeInlinePath(file)
      : absoluteFile(file, base);
    return { ...violation, location: { ...loc, file: known } };
  });
}

/**
 * The custom rules that belong to a `.regal/config.yaml`. Regal loads them for
 * files in the project; inline source is in none, and got the configuration
 * without them.
 */
function rulesBeside(configFile: string | undefined, config: Config): string | undefined {
  if (configFile === undefined || basename(dirname(configFile)) !== '.regal') return undefined;
  const rules = join(dirname(configFile), 'rules');
  if (!isDirectory(rules)) return undefined;
  const v = validatePaths([rules], config, { mustExist: true });
  return v.ok ? v.resolved[0] : undefined;
}

/** What a run that saw too little of the project did not check. */
async function lintedTooLittle(
  scanned: number | undefined,
  paths: string[] | undefined,
): Promise<string | undefined> {
  if (scanned === 0) return 'No file was linted: every one is ignored.';
  const only = paths?.length === 1 && scanned === 1 ? paths[0]! : undefined;
  if (only === undefined || isDirectory(only)) return undefined;
  const text = await readFile(only, 'utf8').catch(() => '');
  return /\bdata\.\w/.test(text)
    ? 'Only one file was linted, so references to other modules were not checked. Lint the folder for that.'
    : undefined;
}

export function registerRegoLint(server: McpServer, config: Config): void {
  const regal = new RegalCli(config);

  server.registerTool(
    'rego_lint',
    {
      title: 'Lint Rego',
      description:
        'Lint Rego with Regal: likely bugs, style, idioms, imports, performance. Returns `violations` with rule, file, line and a link to the rule; rego_suggest_fix explains them and rego_fix corrects some. Files are linted with the configuration of their project (`.regal/`). Inline `source` gets the default rules, unless `configFile` names a configuration, and no rule about where the file is. Whether it compiles: rego_check. Requires regal.',
      inputSchema: z.strictObject(RegoLintInput),
      annotations: {
        readOnlyHint: false,
        // Runs a project's custom Regal rules, which are Rego with the network built-ins.
        openWorldHint: true,
      },
    },
    async (input, { mcpReq: { signal } }) => {
      return withToolEnvelope<RegoLintOutput>(config, async () => {
        const { source, paths } = input;
        if (!source && !paths?.length) {
          return err(
            'INVALID_INPUT',
            'rego_lint requires either `source` or at least one entry in `paths`.',
          );
        }
        if (source && paths?.length) {
          return err('INVALID_INPUT', 'rego_lint does not accept both `source` and `paths`.');
        }

        let resolvedPaths: string[] | undefined;
        if (paths?.length) {
          const validation = validatePaths(paths, config, { mustExist: true });
          if (!validation.ok) return validation.error;
          resolvedPaths = validation.resolved;
        }

        let resolvedConfigFile: string | undefined;
        if (input.configFile) {
          const v = validatePaths([input.configFile], config, { mustExist: true });
          if (!v.ok) return v.error;
          resolvedConfigFile = v.resolved[0];
        }

        const result = await regal.lint(
          {
            source,
            paths: resolvedPaths,
            configFile: resolvedConfigFile,
            rulesDir: source ? rulesBeside(resolvedConfigFile, config) : undefined,
            disable: input.disable,
            enable: input.enable,
            disableCategory: input.disableCategory,
            enableCategory: input.enableCategory,
            failLevel: input.failLevel,
            ignoreFiles: input.ignoreFiles,
          },
          signal,
        );

        const subprocessFailure = mapSubprocessFailure(result, 'regal');
        if (subprocessFailure) return subprocessFailure;

        const parsed = tryParseJson<RegalLintJson>(result.stdout);
        if (!parsed) {
          const failure = regalFailure(result);
          if (failure) return failure;
          return err('UNKNOWN_ERROR', 'regal lint produced no parseable JSON output.', {
            details: sanitizeInlinePathsDeep({
              stderr: result.stderr.trim(),
              exitCode: result.exitCode,
            }),
          });
        }

        if (parsed.summary?.files_scanned === 0 && resolvedPaths !== undefined) {
          if ((await expandRegoPaths(resolvedPaths)).length === 0) {
            return err('INVALID_INPUT', 'Nothing was linted: `paths` holds no .rego file.');
          }
        }

        // Regal lists every rule that does not apply to Rego v1 on each run,
        // with severity "none".
        const notices = (parsed.notices ?? []).filter((n) => n.severity !== 'none');
        const warnings = [
          ...(result.projectIgnoreUnread ? [PROJECT_IGNORE_UNREAD] : []),
          (await lintedTooLittle(parsed.summary?.files_scanned, resolvedPaths)) ?? [],
        ].flat();
        return ok<RegoLintOutput>(
          {
            violations: nameFiles(parsed.violations ?? [], result.base),
            ...(notices.length > 0 ? { regalNotices: notices, notices } : {}),
            summary: parsed.summary,
          },
          warnings,
        );
      });
    },
  );
}
