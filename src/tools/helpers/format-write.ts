/**
 * `rego_format_write` -- format Rego files in place, as `opa fmt --write` does.
 *
 *   1. `opa fmt --list` identifies which files are not already canonical. If any
 *      file cannot be parsed this phase exits non-zero and we bail before
 *      touching the filesystem.
 *   2. Each of those is formatted and compared with what it said before (see
 *      lib/checked-format.ts), and then all are written, or none. `opa fmt
 *      --write` writes one after the other, and leaves half of them when it is
 *      stopped.
 *
 * Supports `--rego-v1`, `--v0-compatible`, and `--v1-compatible` pass-through.
 */
import { readFile } from 'node:fs/promises';

import { z } from 'zod';

import type { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../../config.js';
import { misreadBody } from '../../lib/chained-bodies.js';
import { checkedFormat, FORMATTER_HINT, formatterChanged } from '../../lib/checked-format.js';
import { mapLimit } from '../../lib/map-limit.js';
import { OpaCli } from '../../lib/opa-cli.js';
import { err, ok } from '../../lib/errors.js';
import { expandRegoPaths } from '../../lib/rego-files.js';
import { replaceFiles } from '../../lib/replace-files.js';
import { mapSubprocessFailure, validatePaths, withToolEnvelope } from '../../lib/tool-helpers.js';
import { mentionsPreV1, PRE_V1_HINT } from '../_rego-version.js';

const RegoFormatWriteInput = {
  paths: z
    .array(z.string())
    .min(1)
    .describe('Policy files or folders to format, inside an allowed root (OPA_MCP_ALLOWED_PATHS).'),
  dryRun: z.boolean().optional().describe('List the files that would change and write nothing.'),
  regoV1: z
    .boolean()
    .optional()
    .describe(
      'Add `import rego.v1`, for files that must load in OPA before and after 1.0. Reads them as Rego from before 1.0; for files that are v1 already, set `v1Compatible` too.',
    ),
  v0Compatible: z.boolean().optional().describe('Read and write Rego from before OPA 1.0.'),
  v1Compatible: z.boolean().optional().describe('Read Rego v1, on an OPA before 1.0 as well.'),
};

export interface RegoFormatWriteOutput {
  /** Absolute paths of files that were (or would be) reformatted. */
  formattedFiles: string[];
  /** Number of files that were (or would be) reformatted. */
  formattedCount: number;
  /** When true, no files were modified -- this was a preview only. */
  dryRun: boolean;
}

/**
 * Parse the newline-delimited stdout produced by `opa fmt --list` into an
 * array of absolute file paths.
 */
export function parseFmtListOutput(stdout: string): string[] {
  return stdout
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
}

/** Why files that are valid Rego did not parse: they were read as the other version. */
function parseHint(
  stderr: string,
  flags: { regoV1?: boolean; v0Compatible?: boolean; v1Compatible?: boolean },
): string | undefined {
  const readAsV0 = (flags.regoV1 || flags.v0Compatible) && !flags.v1Compatible;
  if (readAsV0) {
    if (!/import future\.keywords/.test(stderr)) return undefined;
    return flags.regoV1
      ? '`regoV1` reads the files as Rego from before OPA 1.0, and at least one is v1 already. Set `v1Compatible: true` with it to add `import rego.v1` to v1 files, or leave `regoV1` out to only format them.'
      : 'At least one file is Rego v1. Leave out `v0Compatible`.';
  }
  return mentionsPreV1(stderr) ? PRE_V1_HINT : undefined;
}

export function registerRegoFormatWrite(server: McpServer, config: Config): void {
  const opa = new OpaCli(config);

  server.registerTool(
    'rego_format_write',
    {
      title: 'Format Rego files in place',
      description:
        'Format Rego files in place, as `opa fmt --write` does, and return the files that changed. If any file does not parse, or would say something else once formatted, none is written. For source passed as text use rego_format; rego_fix also corrects style, and can move files.',
      inputSchema: z.strictObject(RegoFormatWriteInput),
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async ({ paths, dryRun, regoV1, v0Compatible, v1Compatible }, { mcpReq: { signal } }) => {
      return withToolEnvelope<RegoFormatWriteOutput>(config, async () => {
        if (v0Compatible && v1Compatible) {
          return err(
            'INVALID_INPUT',
            '`v0Compatible` and `v1Compatible` ask for opposite Rego versions; set one.',
          );
        }
        // A dry run reads only, so it may look inside a protected folder.
        const validation = validatePaths(paths, config, {
          mustExist: true,
          write: dryRun !== true,
        });
        if (!validation.ok) return validation.error;

        const fmtInput = {
          paths: validation.resolved,
          regoV1,
          v0Compatible,
          v1Compatible,
        };

        const files = await expandRegoPaths(validation.resolved);

        // Phase 1: identify which files would change. Also validates that all
        // files parse successfully before we touch the filesystem.
        const listResult = await opa.fmtList(fmtInput, signal);

        const listFailure = mapSubprocessFailure(listResult, 'opa');
        if (listFailure) return listFailure;

        if (listResult.exitCode !== 0) {
          // It checks its own result, and names no file when that does not parse.
          const asV0 = (v0Compatible ?? regoV1) === true && v1Compatible !== true;
          const misread = /\bformatted:\d+:/.test(listResult.stderr)
            ? await misreadBody(opa, files, asV0, signal)
            : undefined;
          if (misread) return misread;
          const hint = parseHint(listResult.stderr, { regoV1, v0Compatible, v1Compatible });
          return err(
            'INVALID_REGO',
            'opa fmt could not parse one or more files. None was written.',
            {
              ...(hint === undefined ? {} : { hint }),
              details: { stderr: listResult.stderr.trim(), exitCode: listResult.exitCode },
            },
          );
        }

        const formattedFiles = parseFmtListOutput(listResult.stdout);
        const warnings =
          files.length === 0
            ? ['There is no .rego file under these paths, so nothing was formatted or checked.']
            : [];

        if (dryRun) {
          return ok<RegoFormatWriteOutput>(
            { formattedFiles, formattedCount: formattedFiles.length, dryRun: true },
            warnings,
          );
        }

        // Phase 2: nothing to write -- skip the subprocess call.
        if (formattedFiles.length === 0) {
          return ok<RegoFormatWriteOutput>(
            { formattedFiles: [], formattedCount: 0, dryRun: false },
            warnings,
          );
        }

        // A folder may be writable where a file in it is not, such as one in a
        // protected folder below it.
        const each = validatePaths(formattedFiles, config, { mustExist: true, write: true });
        if (!each.ok) return each.error;

        // Phase 2: format each, see that the policy says the same, and write all
        // of them or none.
        const flags = { regoV1, v0Compatible, v1Compatible };
        const texts = await mapLimit(formattedFiles, async (path) => {
          const from = await readFile(path, 'utf8');
          return { path, from, done: await checkedFormat(opa, { source: from, ...flags }, signal) };
        });
        const changes: Array<{ path: string; from: string; to: string }> = [];
        for (const { path, from, done } of texts) {
          if (done.kind === 'changed') {
            return err('OPA_VERSION_UNSUPPORTED', formatterChanged(path, done.what), {
              hint: FORMATTER_HINT,
            });
          }
          if (done.kind === 'failed') {
            return (
              mapSubprocessFailure(done.result, 'opa') ??
              err('INVALID_REGO', `opa fmt could not format ${path}. No file was written.`, {
                details: { stderr: done.result.stderr.trim() },
              })
            );
          }
          changes.push({ path, from, to: done.text });
        }
        if (signal.aborted) return err('CANCELLED', 'Tool execution was cancelled by the client.');
        const failure = await replaceFiles(changes, { asIs: true });
        if (failure) return failure;

        return ok<RegoFormatWriteOutput>({
          formattedFiles,
          formattedCount: formattedFiles.length,
          dryRun: false,
        });
      });
    },
  );
}
