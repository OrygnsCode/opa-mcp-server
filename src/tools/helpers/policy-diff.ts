/**
 * `rego_policy_diff` -- evaluate the same query against two policies and
 * compare the results.
 *
 * Both evaluations run in parallel. The output surfaces:
 *   - `resultA` / `resultB`: the extracted expression value from each eval
 *     (undefined when the query is undefined for that policy)
 *   - `equal`: true when the results are structurally identical
 *   - `changedPaths`: dot/bracket paths where values differ, e.g.
 *     ["allow", "violations[0].code"]
 *
 * Typical use case: compare a refactored policy against the original to
 * verify behavioral equivalence (or intentional divergence) for a
 * representative input.
 *
 * Each side accepts either inline source (sourceA / sourceB) or a file /
 * directory path (pathA / pathB). File paths must be within allowed roots.
 */
import { z } from 'zod';

import type { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../../config.js';
import type { ToolEnvelope } from '../../types.js';
import type { SpawnResult } from '../../lib/subprocess.js';
import { OpaCli } from '../../lib/opa-cli.js';
import { err, ok } from '../../lib/errors.js';
import { parseForComparison } from '../../lib/json-numbers.js';
import { sanitizeInlinePathsDeep } from '../../lib/inline-paths.js';
import { PRE_V1_ERRORS } from '../_rego-version.js';
import {
  inputParseFailure,
  mapSubprocessFailure,
  tryParseJson,
  validateInputFile,
  validatePaths,
  withToolEnvelope,
} from '../../lib/tool-helpers.js';

/** Most inputs one `rego_policy_diff` call compares on. */
const MAX_DIFF_INPUTS = 50;

/** How many inputs are compared at once; each takes two `opa eval` processes. */
const DIFF_CONCURRENCY = 3;

const RegoPolicyDiffInput = {
  sourceA: z
    .string()
    .optional()
    .describe('Inline Rego source for policy A. Mutually exclusive with pathA.'),
  pathA: z
    .string()
    .optional()
    .describe(
      'File or directory path for policy A. Must be inside an allowed root. Mutually exclusive with sourceA.',
    ),
  sourceB: z
    .string()
    .optional()
    .describe('Inline Rego source for policy B. Mutually exclusive with pathB.'),
  pathB: z
    .string()
    .optional()
    .describe(
      'File or directory path for policy B. Must be inside an allowed root. Mutually exclusive with sourceB.',
    ),
  query: z
    .string()
    .min(1)
    .describe('The query to evaluate against both policies, e.g. "data.example.allow".'),
  input: z
    .unknown()
    .optional()
    .describe('Inline input document (JSON). Mutually exclusive with inputPath.'),
  inputPath: z
    .string()
    .optional()
    .describe(
      'Path to a JSON input file. Must be inside an allowed root. Mutually exclusive with input.',
    ),
  inputs: z
    .array(z.unknown())
    .min(1)
    .max(MAX_DIFF_INPUTS)
    .optional()
    .describe(
      `Up to ${MAX_DIFF_INPUTS} input documents to compare the two policies on, in place of \`input\`/\`inputPath\`. The result is \`batch\`, one entry per input in order, and \`differing\` counts the inputs on which the policies disagree. A policy that does not compile fails the call once; a runtime error on one input is reported in its entry.`,
    ),
  dataPaths: z
    .array(z.string())
    .optional()
    .describe(
      'Additional data or policy paths loaded for both evaluations. Each must be inside an allowed root.',
    ),
  v0CompatibleA: z
    .boolean()
    .optional()
    .describe(
      'Read policy A as Rego v0 (`--v0-compatible`), the syntax before OPA 1.0. Set this and leave `v0CompatibleB` off to compare a legacy policy with its migrated copy.',
    ),
  v0CompatibleB: z.boolean().optional().describe('Read policy B as Rego v0 (`--v0-compatible`).'),
};

/** Raw value extracted from one side of an OPA eval result. */
type ResultValue = unknown;

export interface RegoPolicyDiffOutput {
  /** The query that was evaluated. */
  query: string;
  /** True when resultA and resultB are structurally identical. */
  equal: boolean;
  /** Whether each side produced a value; an undefined result is left out of the JSON. */
  definedA: boolean;
  definedB: boolean;
  /** Value extracted from policy A's evaluation. Undefined when the query is undefined for that policy. */
  resultA: ResultValue;
  /** Value extracted from policy B's evaluation. */
  resultB: ResultValue;
  /**
   * Dot/bracket paths that differ between resultA and resultB.
   * Empty when equal is true. "." denotes a root-level scalar difference.
   */
  changedPaths: string[];
  /** Set when the two results differ only in a number a double rounds to the same value. */
  note?: string;
}

/** One input of a batch: the same result on both sides, two results, or an error. */
export type RegoPolicyDiffBatchEntry =
  | { index: number; equal: true; result: ResultValue }
  | {
      index: number;
      equal: false;
      /** Whether each side produced a value; an undefined result is left out of the JSON. */
      definedA: boolean;
      definedB: boolean;
      resultA: ResultValue;
      resultB: ResultValue;
      changedPaths: string[];
    }
  | {
      index: number;
      error: { policy: 'A' | 'B'; code: string; message: string; details?: unknown };
    };

export interface RegoPolicyDiffBatchOutput {
  query: string;
  /** True when every input gave the same result on both sides and none failed. */
  equal: boolean;
  /** Inputs on which the two policies gave different results. */
  differing: number;
  /** Inputs on which a policy failed at runtime. */
  errorCount: number;
  batch: RegoPolicyDiffBatchEntry[];
}

/**
 * Extract the meaningful value from `opa eval --format=json` stdout.
 *
 * - Single result, single expression: returns expressions[0].value
 * - Single result with bindings: the value and the bindings. A query such as
 *   `data.t.r[user] == "admin"` answers true on both sides whoever `user` is;
 *   dropping the binding called two policies granting admin to different
 *   users equal.
 * - Multiple result rows (iteration binding): returns the full result array
 * - Empty result (`{}` or `{"result":[]}`) or parse failure: returns undefined
 *
 * With `forComparison`, numbers are read by their exact value (see
 * json-numbers.ts), for deciding equality, not for display.
 */
export function extractResultValue(stdout: string, forComparison = false): ResultValue {
  const text = stdout.trim();
  if (!text || text === '{}') return undefined;

  try {
    const parsed = (forComparison ? parseForComparison(text) : JSON.parse(text)) as
      | {
          result?: Array<{
            expressions?: Array<{ value?: unknown }>;
            bindings?: Record<string, unknown>;
          }>;
        }
      | undefined;
    if (!parsed?.result || parsed.result.length === 0) return undefined;

    if (parsed.result.length === 1) {
      const row = parsed.result[0];
      const exprs = row?.expressions ?? [];
      const value = exprs.length === 1 ? exprs[0]?.value : exprs.map((e) => e?.value);
      const bindings = row?.bindings;
      if (bindings !== undefined && Object.keys(bindings).length > 0) return { value, bindings };
      return value;
    }

    // Multiple result rows from iteration -- return the full result array so
    // the caller can compare the complete set of solutions.
    return parsed.result;
  } catch {
    return undefined;
  }
}

/**
 * Return the set of dot/bracket paths where `a` and `b` differ.
 *
 * Rules:
 * - Identical values (JSON.stringify equal): []
 * - Different types, nulls, or undefined on either side: [path || '.']
 * - Both arrays with different lengths: [path || '.']
 * - Both arrays, same length: recurse per index using `[i]` notation
 * - Both plain objects: recurse per key using dot notation
 */
export function diffValues(a: unknown, b: unknown, path = ''): string[] {
  if (JSON.stringify(a) === JSON.stringify(b)) return [];

  const label = path || '.';

  if (
    a === null ||
    b === null ||
    a === undefined ||
    b === undefined ||
    typeof a !== 'object' ||
    typeof b !== 'object' ||
    Array.isArray(a) !== Array.isArray(b)
  ) {
    return [label];
  }

  if (Array.isArray(a) && Array.isArray(b)) {
    if (a.length !== b.length) return [label];
    const diffs: string[] = [];
    for (let i = 0; i < a.length; i++) {
      diffs.push(...diffValues(a[i], b[i], `${path}[${i}]`));
    }
    return diffs;
  }

  const objA = a as Record<string, unknown>;
  const objB = b as Record<string, unknown>;
  const keys = new Set([...Object.keys(objA), ...Object.keys(objB)]);
  const diffs: string[] = [];

  for (const key of keys) {
    const childPath = path ? `${path}.${key}` : key;
    diffs.push(...diffValues(objA[key], objB[key], childPath));
  }

  return diffs;
}

/**
 * One side's eval failed. `opa eval --format=json` reports why on stdout as
 * `{"errors": [...]}`, so that is what the caller needs to see; stderr is
 * usually empty. Runtime errors (`eval_*` codes) are EVAL_ERROR, anything
 * else is the policy or query not compiling.
 */
function sideFailure(
  side: 'A' | 'B',
  result: SpawnResult,
  v0Compatible: boolean | undefined,
): ToolEnvelope<never> {
  // An input file OPA cannot parse fails both sides alike, with no `errors`,
  // which read as policy A not compiling.
  const unparsed = inputParseFailure(result.stderr, result.stdout);
  if (unparsed) return unparsed;
  const parsed = tryParseJson<{ errors?: Array<{ code?: unknown; message?: unknown }> }>(
    result.stdout,
  );
  const errors = Array.isArray(parsed?.errors) ? parsed.errors : [];
  const runtime =
    errors.length > 0 &&
    errors.every((e) => typeof e.code === 'string' && e.code.startsWith('eval_'));
  const preV1 =
    !v0Compatible &&
    errors.some((e) => typeof e.message === 'string' && PRE_V1_ERRORS.test(e.message));
  return err(runtime ? 'EVAL_ERROR' : 'INVALID_REGO', `Policy ${side} failed to evaluate.`, {
    ...(preV1
      ? {
          hint: `Policy ${side} looks like pre-1.0 Rego; set \`v0Compatible${side}\` to read it as v0.`,
        }
      : {}),
    details: sanitizeInlinePathsDeep({
      policy: side,
      exitCode: result.exitCode,
      ...(errors.length > 0 ? { errors } : { stdout: result.stdout.trim() }),
      stderr: result.stderr.trim(),
    }),
  });
}

export function registerRegoPolicyDiff(server: McpServer, config: Config): void {
  const opa = new OpaCli(config);

  server.registerTool(
    'rego_policy_diff',
    {
      title: 'Diff two Rego policies',
      description:
        'Evaluate the same query against two policies (or two versions of the same policy) and compare the results. Both evaluations run in parallel. Returns `equal: true/false`, the raw result from each side, and `changedPaths` -- the dot/bracket paths that differ. Useful for verifying that a refactor preserves behavior, or understanding exactly where two policies diverge. Each side takes either inline source (sourceA/sourceB) or a file/directory path (pathA/pathB). The same input and query are used for both evaluations; pass `inputs` to compare on many input documents in one call, and `dataPaths` to load the data the policies read.',
      inputSchema: z.strictObject(RegoPolicyDiffInput),
      annotations: {
        readOnlyHint: false,
        // Runs Rego supplied by the caller; a policy can reach the network through http.send.
        openWorldHint: true,
      },
    },
    async (
      {
        sourceA,
        pathA,
        sourceB,
        pathB,
        query,
        input,
        inputPath,
        inputs,
        dataPaths,
        v0CompatibleA,
        v0CompatibleB,
      },
      { mcpReq: { signal } },
    ) => {
      /** Both sides on every input; a compile error or a lost binary ends the call. */
      const diffBatch = async (
        docs: unknown[],
        sideA: Parameters<OpaCli['eval']>[0],
        sideB: Parameters<OpaCli['eval']>[0],
      ): Promise<ToolEnvelope<RegoPolicyDiffBatchOutput>> => {
        const batch = new Array<RegoPolicyDiffBatchEntry>(docs.length);
        let fatal: ToolEnvelope<never> | undefined;
        let next = 0;
        const worker = async (): Promise<void> => {
          while (fatal === undefined && next < docs.length) {
            const index = next++;
            const [a, b] = await Promise.all([
              opa.eval({ ...sideA, input: docs[index] }, signal),
              opa.eval({ ...sideB, input: docs[index] }, signal),
            ]);
            for (const [policy, result, v0] of [
              ['A', a, v0CompatibleA],
              ['B', b, v0CompatibleB],
            ] as const) {
              const lost = mapSubprocessFailure(result, 'opa');
              if (lost) {
                fatal ??= lost;
                return;
              }
              if (result.exitCode !== 0) {
                const failure = sideFailure(policy, result, v0);
                // A policy that does not compile fails alike for every input.
                if (failure.error!.code !== 'EVAL_ERROR') {
                  fatal ??= failure;
                  return;
                }
                batch[index] ??= {
                  index,
                  error: {
                    policy,
                    code: failure.error!.code,
                    message: failure.error!.message,
                    details: failure.error!.details,
                  },
                };
              }
            }
            if (batch[index] !== undefined) continue;
            const valueA = extractResultValue(a.stdout);
            const valueB = extractResultValue(b.stdout);
            const changedPaths = diffValues(
              extractResultValue(a.stdout, true),
              extractResultValue(b.stdout, true),
            );
            batch[index] =
              changedPaths.length === 0
                ? { index, equal: true, result: valueA }
                : {
                    index,
                    equal: false,
                    definedA: valueA !== undefined,
                    definedB: valueB !== undefined,
                    resultA: valueA,
                    resultB: valueB,
                    changedPaths,
                  };
          }
        };
        await Promise.all(
          Array.from({ length: Math.min(DIFF_CONCURRENCY, docs.length) }, () => worker()),
        );
        if (fatal !== undefined) return fatal;
        const differing = batch.filter((e) => 'equal' in e && !e.equal).length;
        const errorCount = batch.filter((e) => 'error' in e).length;
        return ok<RegoPolicyDiffBatchOutput>({
          query,
          equal: differing === 0 && errorCount === 0,
          differing,
          errorCount,
          batch,
        });
      };

      return withToolEnvelope<RegoPolicyDiffOutput | RegoPolicyDiffBatchOutput>(
        config,
        async () => {
          // ── Input validation ──────────────────────────────────────────────
          if (sourceA === undefined && pathA === undefined) {
            return err('INVALID_INPUT', 'One of sourceA or pathA is required.');
          }
          if (sourceA !== undefined && pathA !== undefined) {
            return err('INVALID_INPUT', 'Provide either sourceA or pathA, not both.');
          }
          if (sourceB === undefined && pathB === undefined) {
            return err('INVALID_INPUT', 'One of sourceB or pathB is required.');
          }
          if (sourceB !== undefined && pathB !== undefined) {
            return err('INVALID_INPUT', 'Provide either sourceB or pathB, not both.');
          }
          if (input !== undefined && inputPath !== undefined) {
            return err('INVALID_INPUT', 'Provide either input or inputPath, not both.');
          }
          if (inputs !== undefined && (input !== undefined || inputPath !== undefined)) {
            return err('INVALID_INPUT', 'Provide `inputs` or `input`/`inputPath`, not both.');
          }

          // ── Path validation ───────────────────────────────────────────────
          let resolvedPathA: string | undefined;
          if (pathA !== undefined) {
            const v = validatePaths([pathA], config, { mustExist: true });
            if (!v.ok) return v.error;
            resolvedPathA = v.resolved[0];
          }

          let resolvedPathB: string | undefined;
          if (pathB !== undefined) {
            const v = validatePaths([pathB], config, { mustExist: true });
            if (!v.ok) return v.error;
            resolvedPathB = v.resolved[0];
          }

          let resolvedInputPath: string | undefined;
          if (inputPath !== undefined) {
            const v = validateInputFile(inputPath, config);
            if (!v.ok) return v.error;
            resolvedInputPath = v.resolved;
          }

          let resolvedDataPaths: string[] = [];
          if (dataPaths && dataPaths.length > 0) {
            const v = validatePaths(dataPaths, config, { mustExist: true });
            if (!v.ok) return v.error;
            resolvedDataPaths = v.resolved;
          }

          // ── Build eval inputs ─────────────────────────────────────────────
          const commonOpts = {
            query,
            ...(input !== undefined ? { input } : {}),
            ...(resolvedInputPath !== undefined ? { inputPath: resolvedInputPath } : {}),
          };

          const evalInputA = {
            ...(sourceA !== undefined
              ? { ...commonOpts, source: sourceA, paths: resolvedDataPaths }
              : { ...commonOpts, paths: [...resolvedDataPaths, resolvedPathA!] }),
            ...(v0CompatibleA ? { v0Compatible: true } : {}),
          };

          const evalInputB = {
            ...(sourceB !== undefined
              ? { ...commonOpts, source: sourceB, paths: resolvedDataPaths }
              : { ...commonOpts, paths: [...resolvedDataPaths, resolvedPathB!] }),
            ...(v0CompatibleB ? { v0Compatible: true } : {}),
          };

          if (inputs !== undefined) {
            return diffBatch(inputs, evalInputA, evalInputB);
          }

          // ── Run both evals in parallel ─────────────────────────────────────
          const [resultA, resultB] = await Promise.all([
            opa.eval(evalInputA, signal),
            opa.eval(evalInputB, signal),
          ]);

          // ── Error mapping (check A first, then B) ─────────────────────────
          const binaryFailure = mapSubprocessFailure(resultA, 'opa');
          if (binaryFailure) return binaryFailure;

          if (resultA.exitCode !== 0) return sideFailure('A', resultA, v0CompatibleA);

          const binaryFailureB = mapSubprocessFailure(resultB, 'opa');
          if (binaryFailureB) return binaryFailureB;

          if (resultB.exitCode !== 0) return sideFailure('B', resultB, v0CompatibleB);

          // ── Extract and compare ───────────────────────────────────────────
          const valueA = extractResultValue(resultA.stdout);
          const valueB = extractResultValue(resultB.stdout);
          const changedPaths = diffValues(
            extractResultValue(resultA.stdout, true),
            extractResultValue(resultB.stdout, true),
          );

          return ok<RegoPolicyDiffOutput>({
            query,
            equal: changedPaths.length === 0,
            definedA: valueA !== undefined,
            definedB: valueB !== undefined,
            resultA: valueA,
            resultB: valueB,
            changedPaths,
            // Shown as JavaScript reads them, the two values look the same.
            ...(changedPaths.length > 0 && JSON.stringify(valueA) === JSON.stringify(valueB)
              ? {
                  note: 'The results differ in a number past what a double holds exactly; both are shown rounded, but OPA compares them as different.',
                }
              : {}),
          });
        },
      );
    },
  );
}
