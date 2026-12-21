/**
 * `rego_bench` -- benchmark a query via `opa bench`.
 *
 * Returns iteration count plus statistical timing data (ns/op,
 * allocations, etc.).
 */
import { z } from 'zod';

import type { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../../config.js';
import { OpaCli } from '../../lib/opa-cli.js';
import { err, ok } from '../../lib/errors.js';
import { parseJsonValues } from '../../lib/json-stream.js';
import {
  mapSubprocessFailure,
  tryParseJson,
  inputParseFailure,
  validateInputFile,
  validatePaths,
  withToolEnvelope,
} from '../../lib/tool-helpers.js';
import { mentionsPreV1, PRE_V1_HINT, v0CompatibleField } from '../_rego-version.js';
import { compileErrors } from './_shared.js';

const RegoBenchInput = {
  query: z.string().min(1).describe('Rego query to benchmark.'),
  paths: z
    .array(z.string())
    .optional()
    .describe('Policy / data paths to load. Each must be in an allowed root.'),
  input: z.unknown().optional().describe('Inline input document.'),
  inputPath: z.string().optional().describe('Path to a JSON input file.'),
  count: z
    .number()
    .int()
    .positive()
    .optional()
    .describe(
      "Number of times to repeat the benchmark (`--count N`). Defaults to OPA's built-in default of one. Above one, every repetition is returned in `runs`, `fastest` indexes the one the top-level figures come from, and `raw` is omitted since that document is in `runs`.",
    ),
  v0Compatible: v0CompatibleField,
};

/** One repetition as OPA reports it: Go's testing.BenchmarkResult. */
interface BenchRun {
  /** Iterations run. */
  N?: number;
  /** Total nanoseconds across those iterations. */
  T?: number;
  MemAllocs?: number;
  MemBytes?: number;
  [key: string]: unknown;
}

export interface RegoBenchOutput {
  /** Iterations opa ran, `N` in the document it prints. */
  iterations?: number;
  nsPerOp?: number;
  allocsPerOp?: number;
  bytesPerOp?: number;
  /** The document as opa printed it; for a single run only, since with
   * `count` above one it is `runs[fastest]`. */
  raw?: BenchRun;
  /**
   * Every repetition, in the order OPA ran them, present only when `count` was
   * above 1. The figures above come from the fastest of them by nanoseconds per
   * iteration, which is the run least disturbed by whatever else the machine
   * was doing.
   */
  runs?: BenchRun[];
  /** How many repetitions ran, present only when more than one did. */
  repetitions?: number;
  /** Index into `runs` of the repetition the figures above come from. */
  fastest?: number;
}

/** Nanoseconds per iteration, or Infinity when the run says nothing useful. */
function nsPerOp(run: BenchRun): number {
  const n = typeof run.N === 'number' ? run.N : 0;
  const t = typeof run.T === 'number' ? run.T : 0;
  return n > 0 ? t / n : Number.POSITIVE_INFINITY;
}

/** The per-iteration figures of one run, each present only when derivable. */
function summarize(run: BenchRun): RegoBenchOutput {
  const n = typeof run.N === 'number' && run.N > 0 ? run.N : undefined;
  // Whole numbers, as Go's BenchmarkResult reports them.
  const per = (total: unknown): number | undefined =>
    n !== undefined && typeof total === 'number' ? Math.floor(total / n) : undefined;
  const out: RegoBenchOutput = { raw: run };
  if (n !== undefined) out.iterations = n;
  const ns = per(run.T);
  if (ns !== undefined) out.nsPerOp = ns;
  const allocs = per(run.MemAllocs);
  if (allocs !== undefined) out.allocsPerOp = allocs;
  const bytes = per(run.MemBytes);
  if (bytes !== undefined) out.bytesPerOp = bytes;
  return out;
}

export function registerRegoBench(server: McpServer, config: Config): void {
  const opa = new OpaCli(config);

  server.registerTool(
    'rego_bench',
    {
      title: 'Benchmark Rego query',
      description:
        'Benchmark a Rego query against a policy + input with `opa bench`. Returns statistical timing data: iterations, ns/op, and allocation counts. Use this to spot slow rules.',
      inputSchema: z.strictObject(RegoBenchInput),
      annotations: {
        readOnlyHint: false,
        // Runs Rego supplied by the caller; a policy can reach the network through http.send.
        openWorldHint: true,
      },
    },
    async ({ query, paths, input, inputPath, count, v0Compatible }, { mcpReq: { signal } }) => {
      return withToolEnvelope<RegoBenchOutput>(config, async () => {
        if (input !== undefined && inputPath) {
          return err(
            'INVALID_INPUT',
            'rego_bench accepts either `input` or `inputPath`, not both.',
          );
        }
        let resolvedPaths: string[] | undefined;
        if (paths?.length) {
          const validation = validatePaths(paths, config, { mustExist: true });
          if (!validation.ok) return validation.error;
          resolvedPaths = validation.resolved;
        }
        let resolvedInputPath: string | undefined;
        if (inputPath) {
          const validation = validateInputFile(inputPath, config);
          if (!validation.ok) return validation.error;
          resolvedInputPath = validation.resolved;
        }

        const result = await opa.bench(
          {
            query,
            paths: resolvedPaths,
            input,
            inputPath: resolvedInputPath,
            count,
            v0Compatible,
          },
          signal,
        );
        const subprocessFailure = mapSubprocessFailure(result, 'opa');
        if (subprocessFailure) return subprocessFailure;

        if (result.exitCode !== 0) {
          // `opa bench --format=json` writes its diagnostics to stdout as an
          // `errors` array and leaves stderr empty, so reporting stderr alone
          // handed back an error with nothing in it.
          const diagnostics = tryParseJson<{ errors?: Array<{ message?: unknown }> }>(
            result.stdout,
          );
          const unparsed = inputParseFailure(result.stderr, diagnostics?.errors);
          if (unparsed) return unparsed;
          // opa bench refuses a query with no value, and says only
          // "undefined result".
          const undefinedQuery = (diagnostics?.errors ?? []).some(
            (e) => e?.message === 'undefined result',
          );
          if (undefinedQuery) {
            return err(
              'EVAL_ERROR',
              'The query is undefined, and opa bench times only a query that has a value.',
              {
                hint: 'Check that `paths` or `source` load the policy and that the input makes the query defined; rego_explain_undefined says why it is not.',
              },
            );
          }
          const compile = compileErrors(diagnostics?.errors);
          const preV1 =
            !v0Compatible &&
            mentionsPreV1(...(diagnostics?.errors ?? []).map((e) => e?.message), result.stderr);
          return err(
            compile ? 'INVALID_REGO' : 'EVAL_ERROR',
            compile ? 'The policy or query does not compile.' : 'opa bench exited with an error.',
            {
              ...(preV1 ? { hint: PRE_V1_HINT } : {}),
              details: {
                ...(diagnostics?.errors !== undefined
                  ? { errors: diagnostics.errors }
                  : { stdout: result.stdout.trim() }),
                stderr: result.stderr.trim(),
              },
            },
          );
        }

        // With `--count N` OPA prints one JSON document per repetition, back to
        // back, which `JSON.parse` rejects outright.
        const runs = parseJsonValues<BenchRun>(result.stdout).filter(
          (v): v is BenchRun => typeof v === 'object' && v !== null && !Array.isArray(v),
        );
        if (runs.length === 0) {
          return err('UNKNOWN_ERROR', 'opa bench produced no parseable JSON output.', {
            details: { stdout: result.stdout.trim() },
          });
        }

        if (runs.length === 1) return ok<RegoBenchOutput>(summarize(runs[0]!));

        let fastest = 0;
        for (let i = 1; i < runs.length; i++) {
          if (nsPerOp(runs[i]!) < nsPerOp(runs[fastest]!)) fastest = i;
        }
        const { raw: _raw, ...figures } = summarize(runs[fastest]!);
        return ok<RegoBenchOutput>({ ...figures, runs, repetitions: runs.length, fastest });
      });
    },
  );
}
