/**
 * One term evaluated for many inputs in one `opa eval`.
 *
 * The inputs go in as one array and the term is evaluated under
 * `with input as` for each, so a thousand small inputs cost one process. An
 * error OPA raises while evaluating, such as two definitions of a rule that
 * give different values, ends the whole query; the inputs are then split
 * until the ones that raise it stand alone.
 */
import { wholeFiles, type FileCoverage } from './coverage.js';
import type { OpaCli, EvalInput } from './opa-cli.js';
import { parseExactJson, parseForComparison } from './json-numbers.js';
import { mapLimit } from './map-limit.js';
import type { SpawnResult } from './subprocess.js';
import { tryParseJson } from './tool-helpers.js';

/** What the term gives for one input. */
export type Outcome =
  | {
      kind: 'value';
      value: unknown;
      /** Equal only when OPA calls the values equal. */
      key: string;
    }
  | { kind: 'undefined' }
  | { kind: 'error'; code: string; message: string }
  /** The policy raised more errors than were worth splitting the inputs for. */
  | { kind: 'not evaluated' };

/** A policy as `opa eval` loads it. */
export type EvalSide = Pick<EvalInput, 'source' | 'paths' | 'v0Compatible' | 'compatible'>;

export interface EvalInputs {
  outcomes: Outcome[];
  /** Time OPA spent evaluating, without starting and loading. */
  evalMs: number;
}

/** Processes one call may start to separate the inputs that raise an error. */
const MAX_SPLITS = 24;
/** The same for a batch that prints too much, where each half costs as much as the whole. */
const MAX_OUTPUT_SPLITS = 6;

export const sameOutcome = (a: Outcome, b: Outcome): boolean =>
  a.kind === b.kind &&
  (a.kind !== 'value' || a.key === (b as typeof a).key) &&
  // The message names files and lines, which differ between two copies of one rule.
  (a.kind !== 'error' || a.code === (b as typeof a).code);

/** A term to evaluate for each of its inputs. */
export interface EvalJob {
  /** A reference such as `data.app.allow`, or any other term. */
  term: string;
  inputs: readonly unknown[];
  /** Base data to replace for each input: the references, and per input their values. */
  mocks?: { refs: readonly string[]; values: ReadonlyArray<readonly unknown[]> };
  /** The time `time.now_ns` gives, so that two runs see the same clock. */
  now?: string;
}

/** The job as an array comprehension over the inputs at `from`. */
function comprehension({ term, mocks, now }: EvalJob, from: string): string {
  // The replacements are bound to variables first: OPA evaluates an expression
  // written after `as` under the replacement itself.
  const bound = (mocks?.refs ?? []).map((_, i) => `d${i} := x.d[${i}]; `).join('');
  const replaced = [
    ...(mocks?.refs ?? []).map((ref, i) => ` with ${ref} as d${i}`),
    now === undefined ? '' : ` with time.now_ns as ${now}`,
  ].join('');
  return `[[v | i := x.i; ${bound}v := ${term} with input as i${replaced}] | x := ${from}[_]]`;
}

/** No input at all is given as null, which a policy cannot read anything from either. */
const documents = ({ inputs, mocks }: EvalJob): unknown[] =>
  inputs.map((i, n) => ({ i: i ?? null, d: mocks?.values[n] ?? [] }));

/** Rows of `[value]`, or `[]` where the term was undefined, one per input. */
type Rows = unknown[][];

interface EvalOutput {
  result?: Array<{ expressions?: Array<{ value?: unknown }> }>;
  metrics?: Record<string, number>;
  errors?: Array<{ message?: string; code?: string }>;
}

const firstValue = (output: unknown): unknown =>
  (output as EvalOutput | undefined)?.result?.[0]?.expressions?.[0]?.value;

function outcomesOf(rows: Rows, exact: Rows): Outcome[] {
  return rows.map((row, i) =>
    row.length === 0
      ? { kind: 'undefined' }
      : { kind: 'value', value: row[0], key: JSON.stringify(exact[i]![0]) },
  );
}

/** An error raised by evaluating, not by loading or compiling. */
function runtimeError(stdout: string): { code: string; message: string } | undefined {
  const errors = parseExactJson<EvalOutput>(stdout)?.errors ?? [];
  const isRuntime = errors.length > 0 && errors.every((e) => e.code?.startsWith('eval_') === true);
  const code = errors[0]?.code ?? '';
  return isRuntime ? { code, message: errors[0]!.message ?? code } : undefined;
}

export async function evalInputs(
  opa: OpaCli,
  side: EvalSide,
  job: EvalJob,
  signal?: AbortSignal,
): Promise<{ ok: true; data: EvalInputs } | { ok: false; failed: SpawnResult }> {
  const query = comprehension(job, 'input');
  const all = documents(job);
  const outcomes = new Array<Outcome>(all.length).fill({ kind: 'not evaluated' });
  let evalMs = 0;
  let splits = 0;

  const run = async (from: number, to: number): Promise<SpawnResult | undefined> => {
    if (from >= to) return undefined;
    const input = all.slice(from, to);
    const result = await opa.eval({ ...side, query, input, metrics: true }, signal);
    if (result.exitCode === 0) {
      const parsed = parseExactJson<EvalOutput>(result.stdout);
      const rows = firstValue(parsed) as Rows | undefined;
      if (rows?.length !== to - from) return result;
      const exact = firstValue(parseForComparison(result.stdout)) as Rows;
      outcomes.splice(from, rows.length, ...outcomesOf(rows, exact));
      evalMs += (parsed?.metrics?.['timer_rego_query_eval_ns'] ?? 0) / 1e6;
      return undefined;
    }
    const error = runtimeError(result.stdout);
    if (to - from === 1 && error !== undefined) {
      outcomes[from] = { kind: 'error', ...error };
      return undefined;
    }
    // Too much output for one batch may be fine in two.
    const isTooMuch = result.outputTruncated === true && splits < MAX_OUTPUT_SPLITS;
    if ((error === undefined && !isTooMuch) || to - from === 1) return result;
    splits += 2;
    if (splits > MAX_SPLITS) return undefined;
    const middle = Math.ceil((from + to) / 2);
    return (await run(from, middle)) ?? (await run(middle, to));
  };

  const failed = await run(0, all.length);
  return failed === undefined ? { ok: true, data: { outcomes, evalMs } } : { ok: false, failed };
}

/** Inputs in one run when the coverage of all of them at once cannot be had. */
const COVERAGE_BATCH = 20;

/**
 * What evaluating the term covers, over all its inputs together. An input that
 * raises an error is left out, with those it is evaluated with.
 */
export async function coverageOf(
  opa: OpaCli,
  side: EvalSide,
  job: EvalJob,
  signal?: AbortSignal,
): Promise<Array<Record<string, FileCoverage>>> {
  const query = comprehension(job, 'input');
  const all = documents(job);
  const run = async (input: unknown[]): Promise<Record<string, FileCoverage> | undefined> => {
    const result = await opa.eval({ ...side, query, input, coverage: true }, signal);
    if (result.exitCode !== 0) return undefined;
    const files = tryParseJson<{ coverage?: { files?: Record<string, FileCoverage> } }>(
      result.stdout,
    )?.coverage?.files;
    return files && wholeFiles(files);
  };
  const whole = await run(all);
  if (whole !== undefined) return [whole];
  const batches = Array.from({ length: Math.ceil(all.length / COVERAGE_BATCH) }, (_, i) =>
    all.slice(i * COVERAGE_BATCH, (i + 1) * COVERAGE_BATCH),
  );
  return (await mapLimit(batches, run)).filter((files) => files !== undefined);
}

/** Terms in one query: it is a command-line argument, which Windows limits to 32,000 characters. */
const JOBS_PER_QUERY = 25;

/**
 * Several terms, each for its own inputs, in as few processes as they fit
 * in. When one of them raises an error, each is evaluated by itself.
 */
export async function evalJobs(
  opa: OpaCli,
  side: EvalSide,
  jobs: readonly EvalJob[],
  signal?: AbortSignal,
): Promise<{ ok: true; outcomes: Outcome[][] } | { ok: false; failed: SpawnResult }> {
  const outcomes: Outcome[][] = [];
  for (let at = 0; at < jobs.length; at += JOBS_PER_QUERY) {
    const batch = jobs.slice(at, at + JOBS_PER_QUERY);
    const query = `[${batch.map((job, i) => comprehension(job, `input[${i}]`)).join(', ')}]`;
    const result = await opa.eval({ ...side, query, input: batch.map(documents) }, signal);
    const rows = firstValue(parseExactJson(result.stdout)) as Rows[] | undefined;
    if (result.exitCode === 0 && rows !== undefined) {
      const exact = firstValue(parseForComparison(result.stdout)) as Rows[];
      outcomes.push(...rows.map((r, i) => outcomesOf(r, exact[i]!)));
      continue;
    }
    if (runtimeError(result.stdout) === undefined && result.outputTruncated !== true) {
      return { ok: false, failed: result };
    }
    for (const job of batch) {
      const alone = await evalInputs(opa, side, job, signal);
      if (!alone.ok) return alone;
      outcomes.push(alone.data.outcomes);
    }
  }
  return { ok: true, outcomes };
}
