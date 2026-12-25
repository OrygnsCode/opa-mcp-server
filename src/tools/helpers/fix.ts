/**
 * `rego_fix` -- apply Regal's automatic fixes. As of Regal 0.45 the fixable
 * rules are opa-fmt, use-rego-v1, use-assignment-operator,
 * no-whitespace-comment, directory-package-mismatch, non-raw-regex-pattern,
 * prefer-equals-comparison, redundant-existence-check and constant-condition;
 * older releases fix a subset.
 *
 * Regal itself only previews. The preview is checked (every location inside
 * the allowed folders, nothing overwritten) and then applied by
 * lib/regal-fix.ts, which puts the files back when any change fails.
 */
import { readFile } from 'node:fs/promises';
import { dirname } from 'node:path';

import { z } from 'zod';

import type { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../../config.js';
import { misreadBody } from '../../lib/chained-bodies.js';
import { FORMATTER_HINT, lostInFix } from '../../lib/checked-format.js';
import { mapLimit } from '../../lib/map-limit.js';
import { OpaCli } from '../../lib/opa-cli.js';
import { RegalCli, type RegalRun } from '../../lib/regal-cli.js';
import { expandRegoPaths } from '../../lib/rego-files.js';
import { PROJECT_IGNORE_UNREAD, regalFailure } from '../../lib/regal-errors.js';
import {
  applyFixPlan,
  changedSince,
  FixApplyError,
  moduleStamps,
  occupiedLocations,
  parseFixPreview,
  plannedTexts,
  type FixedFile,
  type FixPlan,
} from '../../lib/regal-fix.js';
import { groupByProject } from '../../lib/regal-project.js';
import { err, ok } from '../../lib/errors.js';
import { fitPrefix, type Shrink } from '../../lib/output.js';
import { isDirectory } from '../../lib/security.js';
import { compactDiff } from '../../lib/text-diff.js';
import { mapSubprocessFailure, validatePaths, withToolEnvelope } from '../../lib/tool-helpers.js';
import type { ToolEnvelope } from '../../types.js';

const RegoFixInput = {
  paths: z
    .array(z.string())
    .min(1)
    .describe('Policy files or folders to fix, inside an allowed root (OPA_MCP_ALLOWED_PATHS).'),
  dryRun: z
    .boolean()
    .optional()
    .describe('Return the changes as a diff and write nothing. Do this first.'),
  onConflict: z
    .enum(['error', 'rename'])
    .optional()
    .describe('When two files would get the same path: refuse (default), or number the second.'),
  force: z.boolean().optional().describe('No longer needed; has no effect.'),
  configFile: z
    .string()
    .optional()
    .describe('Regal config file. Default: the one of the project the files are in.'),
  disable: z.array(z.string()).optional().describe('Rules not to fix.'),
  enable: z.array(z.string()).optional().describe('Rules to fix even if the config disables them.'),
  disableCategory: z.array(z.string()).optional().describe('Categories not to fix.'),
  enableCategory: z.array(z.string()).optional().describe('Categories to fix.'),
  ignoreFiles: z
    .array(z.string())
    .optional()
    .describe("Glob patterns to skip, besides the project's own."),
};

export interface RegoFixOutput {
  /** Total number of individual rule fixes applied (or that would apply). */
  fixCount: number;
  /** Per-file breakdown of what was fixed. */
  fixedFiles: FixedFile[];
  /** Echoes the dryRun input so the caller knows whether files were written. */
  dryRun: boolean;
  /** Dry run only: files whose diff was left out to keep the result within the size limit. */
  diffsOmitted?: number;
}

const NO_MOVES = '`disable: ["directory-package-mismatch"]` fixes the rest and moves nothing.';

/** The same failure, saying what became of the files. */
function unchanged(failure: ToolEnvelope<never>): ToolEnvelope<never> {
  if (failure.error === undefined) return failure;
  const { error } = failure;
  return { ...failure, error: { ...error, message: `${error.message} No file was changed.` } };
}

/** Why Regal would not fix these files. */
function fixFailure(result: RegalRun): ToolEnvelope<never> {
  // Regal names the files on stdout and says only "due to conflicts" on stderr.
  if (/^(?:Source file|Many to one) conflicts:/m.test(result.stdout)) {
    const conflicts = result.stdout.trim().split(/\r?\n/);
    return err('INVALID_INPUT', 'Two or more files would get the same path.', {
      hint: `Move or rename one of them first, or pass \`onConflict: "rename"\` to number it. ${NO_MOVES}`,
      details: { conflicts },
    });
  }
  return (
    regalFailure(result) ??
    err('UNKNOWN_ERROR', 'regal fix failed.', {
      details: { stderr: result.stderr.trim(), exitCode: result.exitCode },
    })
  );
}

function mergePlans(plans: readonly FixPlan[]): FixPlan {
  return {
    fixCount: plans.reduce((n, p) => n + p.fixCount, 0),
    fixedFiles: plans.flatMap((p) => p.fixedFiles),
    writes: new Map(plans.flatMap((p) => [...p.writes])),
    deletes: plans.flatMap((p) => p.deletes),
  };
}

/** A refusal when the formatter in Regal would lose code from one of the files. */
async function lostCode(
  opa: OpaCli,
  plan: FixPlan,
  signal: AbortSignal,
): Promise<ToolEnvelope<never> | undefined> {
  const texts = plannedTexts(plan);
  const lost = await mapLimit(plan.fixedFiles, async ({ path, rules }, i) => {
    const from = await readFile(path, 'utf8').catch(() => undefined);
    const to = texts[i]!;
    if (from === undefined || to === '') return undefined;
    const what = await lostInFix(opa, { from, to, rules }, signal);
    return what === undefined ? undefined : { path, what };
  });
  const first = lost.find((l) => l !== undefined);
  return (
    first &&
    err(
      'OPA_VERSION_UNSUPPORTED',
      `The formatter in this Regal would change what ${first.path} says, in ${first.what}.`,
      { hint: `${FORMATTER_HINT} Or leave the file out with \`ignoreFiles\`.` },
    )
  );
}

/** The files could not be written. */
function applyFailure(e: unknown): ToolEnvelope<never> {
  const reason = e instanceof FixApplyError ? e.reason : e;
  const text = reason instanceof Error ? reason.message : String(reason);
  const { code } = (reason ?? {}) as NodeJS.ErrnoException;
  const readOnly = code === 'EACCES' || code === 'EPERM' || code === 'EROFS';
  const failure = err(
    readOnly ? 'PATH_NOT_WRITABLE' : 'UNKNOWN_ERROR',
    readOnly ? 'A file or folder cannot be written.' : 'The fixes could not be written.',
    { details: { error: text } },
  );
  if (e instanceof FixApplyError && e.notRestored.length > 0) {
    return err('UNKNOWN_ERROR', 'The fixes could not be written, nor every file put back.', {
      hint: 'Copy each `original` in `notRestored` back to its `path`.',
      details: { error: text, notRestored: e.notRestored },
    });
  }
  return unchanged(failure);
}

/** Why the plan cannot be carried out, or undefined. */
async function planProblem(
  plan: FixPlan,
  config: Config,
): Promise<ToolEnvelope<never> | undefined> {
  const places = plan.fixedFiles.flatMap((f) => (f.newPath ? [f.path, f.newPath] : [f.path]));
  const validation = validatePaths(places, config, { write: true });
  if (!validation.ok) {
    const { error } = validation.error;
    return err(error?.code ?? 'PATH_NOT_ALLOWED', error?.message ?? 'Path is not allowed.', {
      hint: `Regal moves each file to the folder its package names, under the project root. ${NO_MOVES}`,
      details: error?.details,
    });
  }
  const occupied = await occupiedLocations(plan);
  if (occupied.length > 0) {
    return err('INVALID_INPUT', 'A moved file would overwrite one that is not being fixed.', {
      hint: `Add it to \`paths\` with \`onConflict: "rename"\`, or move it. ${NO_MOVES}`,
      details: { existing: occupied },
    });
  }
  return undefined;
}

/** Each file with the lines that would change. */
async function withDiffs(plan: FixPlan): Promise<FixedFile[]> {
  const texts = plannedTexts(plan);
  return Promise.all(
    plan.fixedFiles.map(async (file, i) => {
      const diff = compactDiff(await readFile(file.path, 'utf8'), texts[i]!);
      return diff === undefined ? file : { ...file, diff };
    }),
  );
}

/** Keep every file and rule in a large preview, and as many diffs as fit. */
const fewerDiffs: Shrink<RegoFixOutput> = (data, fits) =>
  fitPrefix(
    data.fixedFiles,
    (shown) => {
      const rest = data.fixedFiles
        .slice(shown.length)
        .map(({ path, newPath, rules }) => ({ path, ...(newPath ? { newPath } : {}), rules }));
      return { ...data, fixedFiles: [...shown, ...rest], diffsOmitted: rest.length };
    },
    fits,
  );

export function registerRegoFix(server: McpServer, config: Config): void {
  const regal = new RegalCli(config);
  const opa = new OpaCli(config);

  server.registerTool(
    'rego_fix',
    {
      title: 'Auto-fix Rego violations',
      description:
        'Apply Regal\'s automatic fixes to policy files: formatting, `:=`, raw regex strings, redundant checks, and moving a file to the folder its package names (`newPath`). `dryRun: true` returns the diff and writes nothing. A run makes every change or none, writes only inside the allowed folders and never overwrites another file. Skip moves with `disable: ["directory-package-mismatch"]`. To format only: rego_format_write. Requires regal.',
      inputSchema: z.strictObject(RegoFixInput),
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        // Runs a project's custom Regal rules, which are Rego with the network built-ins.
        openWorldHint: true,
      },
    },
    async ({ paths, dryRun = false, configFile, ...options }, { mcpReq: { signal } }) => {
      return withToolEnvelope<RegoFixOutput>(
        config,
        async () => {
          // A dry run reads only, so it may look inside a protected folder.
          const validation = validatePaths(paths, config, { mustExist: true, write: !dryRun });
          if (!validation.ok) return validation.error;

          let resolvedConfigFile: string | undefined;
          if (configFile) {
            const v = validatePaths([configFile], config, { mustExist: true });
            if (!v.ok) return v.error;
            resolvedConfigFile = v.resolved[0];
          }

          const { force: _force, ...choices } = options;
          const stamps = dryRun ? undefined : await moduleStamps(validation.resolved);
          const plans: FixPlan[] = [];
          const warnings: string[] = [];
          for (const group of groupByProject(validation.resolved)) {
            const result = await regal.previewFix(
              { ...choices, paths: group, configFile: resolvedConfigFile },
              signal,
            );
            const failure = mapSubprocessFailure(result, 'regal');
            if (failure) return unchanged(failure);
            if (result.exitCode !== 0) return unchanged(fixFailure(result));
            const part = parseFixPreview(result.stdout);
            if (part === undefined) {
              return unchanged(
                err('UNKNOWN_ERROR', "Regal's preview of the fixes could not be read.", {
                  hint: 'A policy that contains a line of ten dashes causes this; leave it out with `ignoreFiles`. Otherwise this Regal prints a form the server does not know.',
                }),
              );
            }
            plans.push(part);
            if (result.projectIgnoreUnread && warnings.length === 0) {
              warnings.push(PROJECT_IGNORE_UNREAD);
            }
          }

          const plan = mergePlans(plans);
          const problem =
            (await planProblem(plan, config)) ??
            (plan.writes.size === 0
              ? undefined
              : ((await misreadBody(
                  opa,
                  await expandRegoPaths(validation.resolved),
                  false,
                  signal,
                )) ?? (await lostCode(opa, plan, signal))));
          if (dryRun) {
            if (problem?.error) {
              const { message, hint } = problem.error;
              warnings.unshift(`The real run would be refused. ${message} ${hint ?? ''}`.trim());
            }
            const fixedFiles = await withDiffs(plan);
            return ok<RegoFixOutput>({ fixCount: plan.fixCount, fixedFiles, dryRun }, warnings);
          }
          if (problem) return unchanged(problem);
          const stale = await changedSince(plan, stamps ?? new Map());
          if (stale !== undefined) {
            return unchanged(
              err('INVALID_INPUT', `${stale} was changed while Regal was reading it.`, {
                hint: 'Run rego_fix again.',
              }),
            );
          }
          if (signal.aborted) {
            return unchanged(err('CANCELLED', 'Tool execution was cancelled by the client.'));
          }
          try {
            const keep = validation.resolved.map((p) => (isDirectory(p) ? p : dirname(p)));
            const caseOnly = await applyFixPlan(plan, keep);
            if (caseOnly.length > 0) {
              warnings.push(
                `This file system ignores letter case, so these files were fixed but keep their old name: ${caseOnly.join(', ')}.`,
              );
            }
          } catch (e) {
            return applyFailure(e);
          }
          const { fixCount, fixedFiles } = plan;
          return ok<RegoFixOutput>({ fixCount, fixedFiles, dryRun }, warnings);
        },
        { shrink: fewerDiffs },
      );
    },
  );
}
