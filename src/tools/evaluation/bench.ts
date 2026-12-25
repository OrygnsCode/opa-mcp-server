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
import { noSuchRule } from '../../lib/loaded-rules.js';
import { mapSubprocessFailure, withToolEnvelope } from '../../lib/tool-helpers.js';
import { v0CompatibleField } from '../_rego-version.js';
import {
  evalFailure,
  INPUT_DESCRIPTION,
  LoadFields,
  nothingLoadedHint,
  prepareEval,
  roundedInputWarning,
  unreadDocumentsHint,
  withDataPrefixHint,
} from './_shared.js';

const RegoBenchInput = {
  query: z
    .string()
    .min(1)
    .describe('Query to time; a rule with its full name: "data.example.allow".'),
  paths: z
    .array(z.string())
    .optional()
    .describe('Policy and data files or folders. Inside an allowed root.'),
  ...LoadFields,
  input: z.unknown().optional().describe(INPUT_DESCRIPTION),
  inputPath: z.string().optional().describe('JSON or YAML input file. Not with `input`.'),
  count: z
    .number()
    .int()
    .positive()
    .optional()
    .describe(
      'Repeat the benchmark, a few seconds each. Default 1. All are in `runs`; the figures beside it are of the fastest.',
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
  /** Set when the input file held more documents than the one opa read. */
  hint?: string;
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
        'Time a Rego query against a policy and input with `opa bench`: iterations, nanoseconds and allocations per evaluation. Which expressions take the time: rego_eval with `profile: true`.',
      inputSchema: z.strictObject(RegoBenchInput),
      annotations: {
        readOnlyHint: false,
        // Runs Rego supplied by the caller; a policy can reach the network through http.send.
        openWorldHint: true,
      },
    },
    async ({ count, ...args }, { mcpReq: { signal } }) => {
      return withToolEnvelope<RegoBenchOutput>(config, async () => {
        const prepared = prepareEval(config, args, {}, 'rego_bench');
        if (!prepared.ok) return prepared.error;
        const { evalInput } = prepared;

        const result = await opa.bench({ ...evalInput, count }, signal);
        const subprocessFailure = mapSubprocessFailure(result, 'opa');
        if (subprocessFailure?.error?.code === 'TIMEOUT') {
          return err('TIMEOUT', subprocessFailure.error.message, {
            hint:
              count !== undefined && count > 1
                ? `Each of the ${count} repetitions takes a few seconds. Lower \`count\`, or raise OPA_MCP_TIMEOUT_MS.`
                : 'A benchmark runs the query many times over. Benchmark a smaller query or input, or raise OPA_MCP_TIMEOUT_MS.',
            details: subprocessFailure.error.details,
          });
        }
        if (subprocessFailure) return subprocessFailure;

        if (result.exitCode !== 0) {
          const failure = evalFailure('opa bench', result, evalInput);
          // opa bench refuses a query with no value, and says only
          // "undefined result".
          const errors = (failure.error?.details as { errors?: unknown } | undefined)?.errors;
          if (
            Array.isArray(errors) &&
            errors.some((e: { message?: unknown } | null) => e?.message === 'undefined result')
          ) {
            return err(
              'EVAL_ERROR',
              'The query is undefined, and opa bench times only a query that has a value.',
              {
                hint:
                  nothingLoadedHint(evalInput) ??
                  (await noSuchRule(opa, evalInput.query, evalInput, signal)) ??
                  'Check that `paths` load the policy and that the input makes the query defined; rego_explain_undefined says why it is not.',
              },
            );
          }
          return withDataPrefixHint(opa, failure, evalInput, signal);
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

        const hint = await unreadDocumentsHint(evalInput.inputPath);
        const head = hint === undefined ? {} : { hint };
        const rounded = roundedInputWarning(args.input, 'input');
        const warnings = rounded === undefined ? [] : [rounded];

        if (runs.length === 1) {
          return ok<RegoBenchOutput>({ ...head, ...summarize(runs[0]!) }, warnings);
        }

        let fastest = 0;
        for (let i = 1; i < runs.length; i++) {
          if (nsPerOp(runs[i]!) < nsPerOp(runs[fastest]!)) fastest = i;
        }
        const { raw: _raw, ...figures } = summarize(runs[fastest]!);
        return ok<RegoBenchOutput>(
          { ...head, ...figures, runs, repetitions: runs.length, fastest },
          warnings,
        );
      });
    },
  );
}
