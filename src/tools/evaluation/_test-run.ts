/**
 * One run of `opa test` read into counts, records and coverage, shared by
 * `rego_test` and `rego_test_multiroot`.
 *
 * A suite can take up to three processes. The first gives the records. When a
 * test failed, a second runs only the failing ones with tracing on: in JSON
 * mode opa traces passing tests as well, so four passing tests of a 70-line
 * policy came to 3 MB. When coverage is wanted and nothing failed, one more
 * run gives it: opa's coverage output is a report with no records in it, and
 * it prints none for a run in which a test fails.
 */
import { err } from '../../lib/errors.js';
import { parseExactJson } from '../../lib/json-numbers.js';
import { parseJsonValues } from '../../lib/json-stream.js';
import type { OpaCli, TestInput } from '../../lib/opa-cli.js';
import type { SpawnResult } from '../../lib/subprocess.js';
import { lastJsonObject, mapSubprocessFailure } from '../../lib/tool-helpers.js';
import { renderTrace, type TraceEvent } from '../../lib/trace-render.js';
import type { ToolEnvelope, ToolError } from '../../types.js';
import { mentionsPreV1, PRE_V1_HINT } from '../_rego-version.js';
import { badArgument, MERGE_ERROR, withoutRanges, type CoverageReport } from './_shared.js';
import { allOrNone, type CutStep } from './_shrink.js';

/** Outcomes of a parameterized test's cases, nested one level per bracket. */
export interface SubResult {
  name?: string;
  fail?: boolean;
  skip?: boolean;
  sub_results?: Record<string, SubResult>;
}

/** A test as `opa test --format=json` prints it. */
interface OpaTestRecord {
  location?: { file?: string; row?: number; col?: number };
  package?: string;
  name?: string;
  pass?: boolean;
  fail?: boolean;
  skip?: boolean;
  error?: { code?: string; message?: string; location?: unknown };
  duration?: number;
  /** What the test printed, in base64. */
  output?: string;
  trace?: TraceEvent[];
  sub_results?: Record<string, SubResult>;
}

export interface TestRecord extends Omit<OpaTestRecord, 'output' | 'trace'> {
  /**
   * Present when the test could not be evaluated: a conflicting rule, a
   * built-in raising with strict errors, and so on. OPA sets this INSTEAD of
   * `fail`, so a record carrying it is neither passed nor failed. Counting
   * `total - failed - skipped` reported such a test as passing.
   */
  error?: OpaTestRecord['error'];
  /** Lines the test wrote with `print()`. */
  printed?: string[];
  /** How the test failed, as readable lines: see `renderTrace`. */
  trace?: string[];
}

export interface SuiteCounts {
  /** Number of passing tests. */
  passed: number;
  /** Number of failing tests. */
  failed: number;
  /** Number of skipped (todo_*) tests. */
  skipped: number;
  /**
   * Number of tests that could not be evaluated, each carrying `error` in its
   * record. A suite with even one of these has not been proven to pass.
   */
  errored: number;
  /** Total test records. */
  total: number;
}

export interface CaseCounts {
  total: number;
  passed: number;
  failed: number;
  skipped: number;
}

export interface SuiteResult extends SuiteCounts {
  /**
   * How many repetitions of the suite actually ran, present only when more than
   * one did. OPA stops repeating at the first run with a failure, so this can be
   * lower than the requested `count`. Each test appears once in `results`,
   * carrying its worst outcome across the repetitions that ran, so a test that
   * fails intermittently is reported as failing.
   */
  repetitions?: number;
  /**
   * Totals over the cases of parameterized tests, present only when the run
   * had one. The counts above take such a test as one, however many cases it
   * holds; `opa test` counts the cases in the summary it prints.
   */
  caseCounts?: CaseCounts;
  /** Per-test records. */
  results: TestRecord[];
  /**
   * The cases of each parameterized test (`test_x[case]`), by the name of the
   * test. A case under two brackets is named `outer/inner`.
   */
  parameterizedGroups?: Record<string, TestRecord[]>;
  /** Per-file coverage. */
  coverage?: CoverageReport;
  /** Overall coverage percentage (convenience alias for `coverage.coverage`). */
  coveragePct?: number;
  /** Whether `threshold` was met; absent when coverage was not measured. */
  thresholdMet?: boolean;
}

/** A test that could not run is neither a pass nor a failure. */
export function isErrored(r: Pick<TestRecord, 'error'>): boolean {
  return r.error !== undefined && r.error !== null;
}

/** A test that is not a pass and not skipped. */
const isBroken = (r: Pick<TestRecord, 'fail' | 'error'>): boolean =>
  r.fail === true || isErrored(r);

export interface SuiteOptions extends TestInput {
  /** Whether coverage is wanted, by itself or for `threshold`. */
  coverage?: boolean;
}

export type SuiteRun =
  | { ok: false; error: ToolError }
  | {
      ok: true;
      data: SuiteResult;
      /** Why there is no coverage although it was asked for. */
      note?: string;
      /** Set when coverage fell below `threshold`. */
      below?: ToolError;
    };

const failed = (envelope: ToolEnvelope<never>): SuiteRun => ({ ok: false, error: envelope.error! });

/** Run a suite, and once more for traces or coverage where that is needed. */
export async function runSuite(
  opa: OpaCli,
  options: SuiteOptions,
  signal?: AbortSignal,
): Promise<SuiteRun> {
  const { coverage, threshold, verbose, varValues, explain, count, ...selection } = options;
  // `full`, `debug` and `notes` ask for more than failures, so for them every
  // test is traced in the first run.
  const traceAll = explain !== undefined && explain !== 'fails';

  const result = await opa.test(
    { ...selection, count, ...(traceAll ? { explain, varValues } : {}) },
    signal,
  );
  const failure = mapSubprocessFailure(result, 'opa');
  if (failure) return failed(failure);

  const { records, repetitions } = readRecords(result.stdout);
  if (records.length === 0) {
    // A non-zero exit with no test records means opa never got as far as
    // running tests -- typically the policies failed to load or compile.
    // Reporting that as a successful run of zero tests would tell the caller
    // everything is fine while their policies are broken.
    return failed(
      result.exitCode !== 0
        ? (strictBuiltinErrorsUnsupported(result.stderr) ??
            badArgument(result.stderr) ??
            loadFailure(result.stderr, options))
        : err('NO_TESTS_FOUND', 'opa test found no test in the paths it loaded.', {
            hint: options.runPattern
              ? `No test matched the pattern "${options.runPattern}". It is matched against the full name, e.g. data.authz_test.test_allow.`
              : 'A test is a rule whose name starts with test_, normally in a *_test.rego file.',
          }),
    );
  }

  if (!traceAll) {
    const all = verbose === true || varValues === true || explain === 'fails';
    await addFailureTraces(opa, records, { ...selection, count }, all, signal);
  }
  const data = summarize(records, repetitions);

  if (coverage !== true && threshold === undefined) return { ok: true, data };
  if (data.failed > 0 || data.errored > 0) return { ok: true, data, note: COVERAGE_SKIPPED };

  // One repetition is enough for coverage, and tracing does not apply to it.
  const run = await opa.test({ ...selection, coverage: true, threshold }, signal);
  if (run.aborted) return failed(mapSubprocessFailure(run, 'opa')!);
  return withCoverage(data, run, threshold);
}

// ─── Reading records ─────────────────────────────────────────────────────────

/**
 * OPA emits a JSON array. With `--count N` it emits one such array per
 * repetition, back to back, which is neither a single JSON value nor NDJSON;
 * reading only the first form reported a repeated run as no tests at all.
 * Older versions may emit NDJSON (one object per line).
 */
function readRecords(stdout: string): { records: TestRecord[]; repetitions: number } {
  const single = parseExactJson<OpaTestRecord[]>(stdout);
  if (Array.isArray(single)) return { records: single.map(readable), repetitions: 1 };
  const runs = parseJsonValues<OpaTestRecord[] | OpaTestRecord>(stdout).filter(
    (v): v is OpaTestRecord[] => Array.isArray(v),
  );
  if (runs.length > 0) {
    return {
      records: mergeRepetitions(runs.map((r) => r.map(readable))),
      repetitions: runs.length,
    };
  }
  const lines = stdout.split(/\r?\n/).map((line) => parseExactJson<OpaTestRecord>(line));
  return { records: lines.filter((r) => r !== undefined).map(readable), repetitions: 1 };
}

function readable({ output, trace, ...record }: OpaTestRecord): TestRecord {
  const printed = Buffer.from(output ?? '', 'base64')
    .toString('utf8')
    .split(/\r?\n/)
    .filter((line) => line.trim() !== '');
  const lines = trace?.length ? traceLines(trace) : [];
  return {
    ...record,
    ...(printed.length > 0 ? { printed } : {}),
    ...(lines.length > 0 ? { trace: lines } : {}),
  };
}

/** How bad an outcome is: pass 0, fail 1, error 2. */
const severity = (r: TestRecord): number => (isErrored(r) ? 2 : r.fail === true ? 1 : 0);

/**
 * Collapse the repetitions of `opa test --count N` into one record per test.
 *
 * The flag exists to surface tests that do not behave the same way every time,
 * so a test keeps its worst outcome across the runs, along with what that run
 * printed: an error beats a failure, a failure beats a pass, and a test
 * skipped in every run stays skipped. A case keeps its own worst outcome. The
 * longest duration is kept, since that is the one a timeout would hit.
 *
 * OPA stops repeating once a run fails, so `runs` can be shorter than the
 * requested count; the caller reports the length rather than the request.
 */
function mergeRepetitions(runs: TestRecord[][]): TestRecord[] {
  const merged = new Map<string, TestRecord>();
  for (const record of runs.flat()) {
    const key = testKey(record);
    const seen = merged.get(key);
    if (seen === undefined) {
      merged.set(key, record);
      continue;
    }
    // A test skipped in one run but executed in another is not skipped.
    const executed = seen.skip === true && record.skip !== true;
    const next = { ...(executed || severity(record) > severity(seen) ? record : seen) };
    const duration = Math.max(seen.duration ?? 0, record.duration ?? 0);
    if (duration > 0) next.duration = duration;
    const cases = mergeCases(seen.sub_results, record.sub_results);
    if (cases !== undefined) next.sub_results = cases;
    merged.set(key, next);
  }
  return [...merged.values()];
}

function mergeCases(
  a: Record<string, SubResult> | undefined,
  b: Record<string, SubResult> | undefined,
): Record<string, SubResult> | undefined {
  if (a === undefined || b === undefined) return a ?? b;
  const out: Record<string, SubResult> = { ...a };
  for (const [name, second] of Object.entries(b)) {
    const first = Object.hasOwn(out, name) ? out[name] : undefined;
    if (first === undefined) {
      out[name] = second;
      continue;
    }
    const { skip: _skip, ...worse } = second.fail === true ? second : first;
    const inner = mergeCases(first.sub_results, second.sub_results);
    out[name] = {
      ...worse,
      ...(first.skip === true && second.skip === true ? { skip: true } : {}),
      ...(inner !== undefined ? { sub_results: inner } : {}),
    };
  }
  return out;
}

const testKey = (r: TestRecord): string =>
  JSON.stringify([r.location?.file ?? '', r.package ?? '', r.name ?? '']);

/**
 * Bucket the cases of a parameterized test under the rule they belong to.
 *
 * OPA reports a `test_x[case]` rule as one record carrying a `sub_results`
 * object, not as one record per case, and nests one such object per further
 * bracket; the innermost are the cases. A version that emitted one record per
 * case named it `test_x[{"k":"v"}]`, which is still read.
 */
function groupParameterized(records: TestRecord[]): {
  groups: Record<string, TestRecord[]>;
  counts: CaseCounts;
} {
  const groups: Record<string, TestRecord[]> = {};
  const counts: CaseCounts = { total: 0, passed: 0, failed: 0, skipped: 0 };

  const add = (test: string, record: TestRecord): void => {
    (groups[test] ??= []).push(record);
    counts.total++;
    if (record.skip === true) counts.skipped++;
    else if (isBroken(record)) counts.failed++;
    else counts.passed++;
  };

  const addCases = (record: TestRecord, cases: Record<string, SubResult>, path: string): void => {
    for (const [key, outcome] of Object.entries(cases)) {
      const name = path + (outcome.name ?? key);
      if (outcome.sub_results && Object.keys(outcome.sub_results).length > 0) {
        addCases(record, outcome.sub_results, `${name}/`);
        continue;
      }
      add(record.name!, {
        name,
        ...(record.package !== undefined ? { package: record.package } : {}),
        ...(record.location !== undefined ? { location: record.location } : {}),
        ...(outcome.fail === true ? { fail: true } : {}),
        ...(outcome.skip === true ? { skip: true } : {}),
      });
    }
  };

  for (const record of records) {
    if (record.name === undefined) continue;
    if (record.sub_results) {
      addCases(record, record.sub_results, '');
      continue;
    }
    const match = /^(test_[a-zA-Z0-9_]+)\[/.exec(record.name);
    if (match) {
      const { trace: _trace, printed: _printed, ...outcome } = record;
      add(match[1]!, outcome);
    }
  }
  return { groups, counts };
}

/**
 * OPA does NOT emit `pass: true` for passing tests; only `fail: true` for
 * failures, `skip: true` for todo_* tests, and `error` for a test that could
 * not be evaluated. Passing is what is left after all three: subtracting only
 * failures and skips counted an errored test as a pass.
 */
export function countRecords(records: readonly TestRecord[]): SuiteCounts {
  const failing = records.filter((r) => r.fail).length;
  const skipped = records.filter((r) => r.skip).length;
  const errored = records.filter(isErrored).length;
  return {
    passed: records.length - failing - skipped - errored,
    failed: failing,
    skipped,
    errored,
    total: records.length,
  };
}

function summarize(records: TestRecord[], repetitions: number): SuiteResult {
  const { groups, counts } = groupParameterized(records);
  // What needs attention first; opa lists tests in no particular order.
  const rank = (r: TestRecord): number => (isBroken(r) ? 0 : r.skip === true ? 1 : 2);
  const sorted = [...records].sort((a, b) => rank(a) - rank(b));
  return {
    ...countRecords(records),
    ...(repetitions > 1 ? { repetitions } : {}),
    ...(counts.total > 0 ? { caseCounts: counts } : {}),
    results: sorted,
    ...(counts.total > 0 ? { parameterizedGroups: groups } : {}),
  };
}

// ─── Traces ──────────────────────────────────────────────────────────────────

/** Failing tests traced, and lines kept of each, when no trace was asked for. */
const TRACED_TESTS = 10;
const TRACE_HEAD = 20;
const TRACE_TAIL = 10;
/** Failing tests traced on request: each adds its name to one argument. */
const TRACED_TESTS_MAX = 200;

/**
 * A trace as lines, without the events of the query opa wraps around a test:
 * they say that the test was entered and that it failed. Backtracking is left
 * out where the trace holds everything; in one filtered to failures a Redo
 * event stands for the attempt that failed.
 */
function traceLines(trace: readonly TraceEvent[]): string[] {
  const events = trace.filter((e) => (e.Location?.file ?? '') !== '' || e.Op === 'Note');
  const everything = events.some((e) => e.Op === 'Eval');
  const { lines } = renderTrace(events, { keepRedo: !everything });
  return lines.filter((line, i) => line !== lines[i - 1]);
}

function shorten(lines: string[]): string[] {
  const omitted = lines.length - TRACE_HEAD - TRACE_TAIL;
  if (omitted <= 1) return lines;
  return [
    ...lines.slice(0, TRACE_HEAD),
    `... ${omitted} lines left out; \`verbose\` returns them ...`,
    ...lines.slice(-TRACE_TAIL),
  ];
}

const escapeRegExp = (text: string): string => text.replace(/[\\^$.*+?()[\]{}|]/g, '\\$&');

/**
 * Run the failing tests again with tracing and put the trace on their records.
 * The outcome is already known, so when this run brings nothing, because it
 * timed out or because a flaky test passes this time, the record stays as it is.
 */
async function addFailureTraces(
  opa: OpaCli,
  records: TestRecord[],
  selection: TestInput,
  all: boolean,
  signal: AbortSignal | undefined,
): Promise<void> {
  const names = records
    .filter((r) => r.fail === true && r.name !== undefined)
    // A case named in the record itself is not part of the rule's name.
    .map(
      (r) => `${r.package === undefined ? '' : `${r.package}.`}${r.name!.replace(/\[.*$/s, '')}`,
    );
  const traced = [...new Set(names)].slice(0, all ? TRACED_TESTS_MAX : TRACED_TESTS);
  if (traced.length === 0) return;
  const run = await opa.test(
    { ...selection, verbose: true, runPattern: `^(?:${traced.map(escapeRegExp).join('|')})$` },
    signal,
  );
  if (run.exitCode === null) return;
  const traces = new Map(readRecords(run.stdout).records.map((r) => [testKey(r), r.trace]));
  for (const record of records) {
    const trace = record.fail === true ? traces.get(testKey(record)) : undefined;
    if (trace !== undefined) record.trace = all ? trace : shorten(trace);
  }
}

// ─── Failures ────────────────────────────────────────────────────────────────

/** An opa before 1.23, asked for `--strict-builtin-errors` on `opa test`. */
function strictBuiltinErrorsUnsupported(stderr: string): ToolEnvelope<never> | undefined {
  if (!/unknown flag: --strict-builtin-errors/.test(stderr)) return undefined;
  return err(
    'OPA_VERSION_UNSUPPORTED',
    '`strictBuiltinErrors` needs OPA 1.23 or later for opa test, and this opa does not have it.',
    {
      hint: 'Point OPA_BINARY at OPA 1.23 or later, or leave strictBuiltinErrors off. rego_eval takes strictBuiltinErrors on earlier versions too.',
      details: { stderr: stderr.trim() },
    },
  );
}

/** Two modules that cannot be loaded together. */
const CONFLICT = /multiple default rules|conflicting rules|package .* conflicts with rule/;

/** opa never reached the tests: the policies under the paths did not load or compile. */
function loadFailure(stderr: string, options: SuiteOptions): ToolEnvelope<never> {
  let hint = 'Fix the reported policy errors, then re-run the tests.';
  if (!options.v0Compatible && mentionsPreV1(stderr)) hint = PRE_V1_HINT;
  else if (MERGE_ERROR.test(stderr)) {
    hint =
      'Every JSON and YAML file in a folder is loaded as data, so two files setting the same key conflict. Test fixtures are the usual cause: leave them out with `ignorePatterns`, e.g. ["testdata"], or set `bundle` to load only data.json and data.yaml files.';
  } else if (CONFLICT.test(stderr)) {
    hint =
      'Two of the loaded files declare the same package and rule. When the folder holds policies that are not meant to load together, rego_test_multiroot tests each on its own.';
  }
  return err('INVALID_REGO', 'opa test could not load the policies under the provided paths.', {
    hint,
    details: { stderr: stderr.trim() },
  });
}

// ─── Coverage ────────────────────────────────────────────────────────────────

const COVERAGE_SKIPPED =
  'Coverage was not measured: opa reports coverage only for a run in which no test fails or errors.';

/**
 * Add the report from `opa test --coverage` (and `--threshold`) to the results
 * of the run that came before it, in which every test passed or was skipped.
 *
 *   exit 0, report on stdout       -- coverage, threshold met if one was set
 *   exit 2, empty stderr, report   -- the same; a `todo_` test exits non-zero
 *   "got X instead of Y" on stderr -- threshold not met; stdout is empty
 *
 * Anything else means the coverage run failed where the results run passed,
 * by timing out or because a test does not pass every time. The results
 * stand; the coverage is reported missing rather than as a failure.
 */
function withCoverage(
  data: SuiteResult,
  run: SpawnResult,
  threshold: number | undefined,
): SuiteRun {
  const stderr = run.stderr.trim();
  const below = /got\s+([\d.]+)\s+instead\s+of\s+([\d.]+)/i.exec(stderr);
  if (below) {
    const actualCoverage = parseFloat(below[1]!);
    const requiredThreshold = parseFloat(below[2]!);
    const { error } = err('COVERAGE_BELOW_THRESHOLD', stderr, {
      hint: `Increase test coverage to at least ${requiredThreshold}%. Currently at ${actualCoverage}%.`,
      details: { actualCoverage, requiredThreshold },
    });
    return {
      ok: true,
      data: { ...data, coveragePct: actualCoverage, thresholdMet: false },
      below: error!,
    };
  }

  const report = lastJsonObject<CoverageReport>(
    run.stdout,
    (v) => typeof (v as { coverage?: unknown }).coverage === 'number',
  );
  if (report !== undefined && (run.exitCode === 0 || (run.exitCode !== null && stderr === ''))) {
    return {
      ok: true,
      data: {
        ...data,
        coverage: report,
        coveragePct: report.coverage,
        ...(threshold !== undefined ? { thresholdMet: true } : {}),
      },
    };
  }

  const failure = mapSubprocessFailure(run, 'opa')?.error;
  const reason = failure?.message ?? (stderr.split(/\r?\n/)[0] || `exit code ${run.exitCode}`);
  return {
    ok: true,
    data,
    note: `Coverage was not measured${threshold === undefined ? '' : ', so `threshold` was not checked'}: the coverage run did not complete (${reason}).`,
  };
}

// ─── Fitting the response ────────────────────────────────────────────────────

/** What a suite gave up to fit the response cap. */
export interface SuiteOmissions {
  /** Records whose `trace` was removed. */
  tracesOmitted?: number;
  /** Passing tests left out of `results`; the counts still include them. */
  passingOmitted?: number;
  /** Cases of parameterized tests left out; `caseCounts` still includes them. */
  casesOmitted?: number;
  /** Skipped tests left out of `results`. */
  skippedOmitted?: number;
  /** Failing and errored tests left out of `results`. */
  failingOmitted?: number;
}

type Suite = Pick<SuiteResult, 'results' | 'parameterizedGroups' | 'coverage'>;

const isPass = (r: Pick<TestRecord, 'fail' | 'skip' | 'error'>): boolean =>
  !isBroken(r) && r.skip !== true;

/** The first `kept` that match, counted across the suites, stay as they are; `drop` handles the rest. */
function forEachBeyond(
  suites: readonly Suite[],
  kept: number,
  matches: (r: TestRecord) => boolean,
  drop: (r: TestRecord) => TestRecord | undefined,
): Suite[] {
  let seen = 0;
  return suites.map((suite) => ({
    ...suite,
    results: suite.results
      .map((r) => (matches(r) && ++seen > kept ? drop(r) : r))
      .filter((r) => r !== undefined),
  }));
}

const leaves = (cases: Record<string, SubResult>): SubResult[] =>
  Object.values(cases).flatMap((c) =>
    Object.keys(c.sub_results ?? {}).length > 0 ? leaves(c.sub_results!) : [c],
  );

/** The cases of a suite, from its groups or, where the result has none, from its records. */
const casesOf = (suite: Suite): SubResult[] =>
  suite.parameterizedGroups !== undefined
    ? Object.values(suite.parameterizedGroups).flat()
    : suite.results.flatMap((r) => leaves(r.sub_results ?? {}));

/** A suite whose groups hold only the cases that match, and whose records hold the same or none. */
function withCases(
  suite: Suite,
  matches: (c: TestRecord) => boolean,
  inRecord?: (cases: Record<string, SubResult>) => Record<string, SubResult>,
): Suite {
  const groups = Object.entries(suite.parameterizedGroups ?? {})
    .map(([name, cases]) => [name, cases.filter(matches)] as const)
    .filter(([, cases]) => cases.length > 0);
  return {
    ...suite,
    results: suite.results.map(({ sub_results: cases, ...r }) =>
      cases === undefined || inRecord === undefined ? r : { ...r, sub_results: inRecord(cases) },
    ),
    parameterizedGroups: groups.length > 0 ? Object.fromEntries(groups) : undefined,
  };
}

function brokenCases(cases: Record<string, SubResult>): Record<string, SubResult> {
  return Object.fromEntries(
    Object.entries(cases)
      .filter(([, outcome]) => outcome.fail === true)
      .map(([name, outcome]) => [
        name,
        outcome.sub_results === undefined
          ? outcome
          : { ...outcome, sub_results: brokenCases(outcome.sub_results) },
      ]),
  );
}

function withoutTrace({ trace: _trace, ...record }: TestRecord): TestRecord {
  return record;
}

/**
 * What a test result gives up over the response cap, in order: traces of
 * passing tests, covered line ranges, passing tests, passing cases, traces of
 * failing tests, uncovered line ranges, coverage by file, skipped tests,
 * failing cases, and at the very end failing tests.
 * Counts, `allPassed` and the coverage percentages always stay. `suites` and
 * `rebuild` say where the suites sit in the result.
 */
export function suiteCuts<T extends SuiteOmissions>(
  suites: (data: T) => readonly Suite[],
  rebuild: (data: T, suites: Suite[]) => T,
): Array<CutStep<T>> {
  const count = (data: T, matches: (r: TestRecord) => boolean): number =>
    suites(data).reduce((n, suite) => n + suite.results.filter(matches).length, 0);

  const cutTraces =
    (matches: (r: TestRecord) => boolean): CutStep<T> =>
    (data) => {
      const traced = (r: TestRecord): boolean => r.trace !== undefined && matches(r);
      const total = count(data, traced);
      return {
        count: total,
        keep: (kept) => ({
          ...rebuild(data, forEachBeyond(suites(data), kept, traced, withoutTrace)),
          tracesOmitted: (data.tracesOmitted ?? 0) + total - kept,
        }),
      };
    };

  const cutRecords =
    (matches: (r: TestRecord) => boolean, field: keyof SuiteOmissions): CutStep<T> =>
    (data) => {
      const total = count(data, matches);
      return {
        count: total,
        keep: (kept) => ({
          ...rebuild(
            data,
            forEachBeyond(suites(data), kept, matches, () => undefined),
          ),
          [field]: total - kept,
        }),
      };
    };

  const casesIn = (data: T): SubResult[] => suites(data).flatMap(casesOf);
  const cutPassingCases: CutStep<T> = (data) => {
    const passing = casesIn(data).filter(isPass).length;
    return {
      count: passing > 0 ? 1 : 0,
      keep: () => ({
        ...rebuild(
          data,
          suites(data).map((s) => withCases(s, (c) => !isPass(c), brokenCases)),
        ),
        casesOmitted: passing,
      }),
    };
  };
  const cutBrokenCases: CutStep<T> = (data) => {
    const total = casesIn(data).length;
    // Without groups the cases sit in the records, and go or stay together.
    const grouped = suites(data).some((s) => s.parameterizedGroups !== undefined);
    return {
      count: grouped ? total : Math.min(1, total),
      keep: (kept) => {
        let seen = 0;
        return {
          ...rebuild(
            data,
            suites(data).map((s) => withCases(s, () => ++seen <= kept)),
          ),
          casesOmitted: (data.casesOmitted ?? 0) + total - (grouped ? kept : 0),
        };
      },
    };
  };

  const files = (data: T): number =>
    suites(data).reduce((n, s) => n + Object.keys(s.coverage?.files ?? {}).length, 0);
  const cutCoverage =
    (cut: (report: CoverageReport, kept: number) => CoverageReport): CutStep<T> =>
    (data) => ({
      count: files(data),
      keep: (kept) => {
        let left = kept;
        return rebuild(
          data,
          suites(data).map((suite) => {
            if (suite.coverage === undefined) return suite;
            const here = Math.max(0, left);
            left -= Object.keys(suite.coverage.files ?? {}).length;
            return { ...suite, coverage: cut(suite.coverage, here) };
          }),
        );
      },
    });

  return [
    cutTraces(isPass),
    allOrNone(cutCoverage((report, kept) => withoutRanges(report, 'covered', kept))),
    allOrNone(cutRecords(isPass, 'passingOmitted')),
    cutPassingCases,
    cutTraces(() => true),
    cutCoverage((report, kept) => withoutRanges(report, 'not_covered', kept)),
    cutCoverage((report, kept) => ({
      ...report,
      files: Object.fromEntries(Object.entries(report.files ?? {}).slice(0, kept)),
    })),
    cutRecords((r) => r.skip === true, 'skippedOmitted'),
    cutBrokenCases,
    cutRecords(isBroken, 'failingOmitted'),
  ];
}
