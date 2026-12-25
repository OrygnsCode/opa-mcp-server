/**
 * Why a query has the value it has.
 *
 * Three questions are asked of OPA, each in one process:
 *
 *  1. the query as the user would run it, for the result and the built-in
 *     errors, with how often each expression ran (the caller does this one);
 *  2. the same query traced, with rule indexing and early exit off, so that
 *     every definition of every rule involved is entered and shows where it
 *     stopped. The trace is read as text: see `trace.ts` for why;
 *  3. the operands of the conditions that failed: see `values.ts`.
 *
 * Between 2 and 3 the modules the trace names are parsed, one `opa parse`
 * each, for the author's text of a condition and the definitions the trace
 * cannot show (an `else` never reached). The rest is in the trace, so a
 * module that cannot be read, in a bundle archive for example, only costs
 * the wording.
 *
 * Evaluating one condition at a time instead takes a process per condition
 * and cannot follow a failure into another rule. Tracing only the failures
 * (`--explain fails`) is four times smaller, but leaves out what held, which
 * is the answer for `not exempt` and `count(deny) == 0`.
 *
 * A trace grows with the iterations and OPA holds all of it in memory: 1.8 GB
 * for 300 services compared pairwise. So the counts from the first run decide
 * whether to take one. Without, the counts themselves say where each
 * definition stopped: see `counts.ts`.
 */
import { lstat, readdir } from 'node:fs/promises';
import { extname, join } from 'node:path';

import type { Config } from '../../config.js';
import type { ToolEnvelope } from '../../types.js';
import { OpaCli, type EvalInput } from '../opa-cli.js';
import { loadedRegoPaths } from '../rego-files.js';
import { mapSubprocessFailure } from '../tool-helpers.js';
import { Analyzer, byPlace, MAX_POINTS, type Pending } from './causes.js';
import type { Clause, SourceExpr } from './clauses.js';
import { analyseByCounts } from './counts.js';
import { finish, reportText, type Analysed } from './report.js';
import { Sources } from './sources.js';
import { cut, oneLine, pathKey, readVars } from './text.js';
import { parsePrettyTrace, type Frame, type PrettyTrace } from './trace.js';
import type { BuiltinError, Cause, ConditionResult, QueryResult, RuleAnalysis } from './types.js';
import { describeRows, fetchValues, isEmpty, maskSecrets } from './values.js';

export type { QueryResult, RuleAnalysis } from './types.js';

/**
 * Expressions evaluated, as counted by the first run, up to which the second
 * is traced. OPA keeps about 13 KB for each: 60,000 of them take 800 MB.
 */
const MAX_TRACED_EVALS = 60_000;
/** The same limit in time, for a policy that indexing or early exit kept fast. */
const TRACE_MS = 12_000;
/**
 * With `--var-values` OPA formats every variable of an expression in full
 * before cutting it, for each event: 5,000 users held in one variable and
 * looped over take 13 s, and 1 s without. So evaluations times bytes of data
 * decide whether to ask; the values query answers most of it anyway.
 */
const MAX_VALUES_WORK = 500_000_000;
/** Past this, the values are not fetched: the answer is better soon than complete. */
const VALUES_DEADLINE_MS = 20_000;
/** Rules explained for one query, such as one for a whole package. */
const MAX_TARGETS = 8;

export interface Explanation {
  queryResult: QueryResult;
  /** The answer in the first line, then each definition. Empty when no rule is involved. */
  text: string;
  /** The rules the query reads, by path. */
  targets: string[];
  /** The first target's default, when it is a constant. */
  defaultValue?: unknown;
  rules: RuleAnalysis[];
  /** What was left out or could not be done. */
  notes: string[];
  source: Sources;
  /** The traced evaluation, unless it was too large for one. */
  analyzer?: Analyzer;
}

/** What `opa eval` said about the query, run as the user would. */
export interface PlainResult {
  result?: unknown[];
  errors?: unknown[];
  profile?: unknown[];
}

interface ProfileEntry {
  num_eval?: number;
}

type Outcome<T> = { ok: true; value: T } | { ok: false; error: ToolEnvelope<never> };

/** What the first run has to ask for besides the result. */
export const FIRST_RUN = {
  showBuiltinErrors: true,
  profile: true,
} satisfies Partial<EvalInput>;

/** The query's value in each row of the result. */
export const valuesOf = (plain: PlainResult): unknown[] =>
  (plain.result ?? []).map(
    (row) => (row as { expressions?: Array<{ value?: unknown }> }).expressions?.[0]?.value,
  );

// ─── The trace ──────────────────────────────────────────────────────────────

/** Trace the query, or return no trace when it is too large for one. */
async function traceQuery(
  config: Config,
  policy: EvalInput,
  evals: number,
  dataBytes: number,
  signal: AbortSignal | undefined,
): Promise<Outcome<PrettyTrace | undefined>> {
  if (evals > MAX_TRACED_EVALS) return { ok: true, value: undefined };
  const opa = new OpaCli({
    ...config,
    subprocessTimeoutMs: Math.min(config.subprocessTimeoutMs, TRACE_MS),
  });
  const run = (varValues: boolean): ReturnType<OpaCli['eval']> =>
    opa.eval({ ...policy, format: 'pretty', explain: 'full', varValues, exhaustive: true }, signal);
  const wanted = evals * dataBytes <= MAX_VALUES_WORK;
  let result = await run(wanted);
  if (wanted && result.exitCode !== 0 && result.stderr.includes('--var-values')) {
    // OPA before 0.66 has no such flag.
    result = await run(false);
  }
  if (result.aborted) return { ok: false, error: mapSubprocessFailure(result, 'opa')! };
  return { ok: true, value: result.exitCode === 0 ? parsePrettyTrace(result.stdout) : undefined };
}

/** The rules the query itself reads, in the order it reads them. */
function targetsOf(trace: PrettyTrace): string[] {
  const inQuery = (frame: Frame | undefined): boolean =>
    frame?.kind === 'query' || (frame?.kind === 'body' && inQuery(frame.caller?.step.frame));
  const targets = new Map<string, string>();
  for (const frame of trace.ruleFrames) {
    const key = pathKey(frame.text);
    if (!targets.has(key) && inQuery(frame.caller?.step.frame)) targets.set(key, frame.text);
  }
  return [...targets.values()];
}

// ─── The definitions of a rule ──────────────────────────────────────────────

interface Tally {
  failed: number;
  held: number;
}

/** How a definition's conditions went, over every time it was evaluated. */
function conditionsOf(
  clause: Clause | undefined,
  frames: readonly Frame[],
  analyzer: Analyzer,
): ConditionResult[] {
  const tallies = new Map<SourceExpr | string, Tally>();
  const unread = new Map<string, Omit<ConditionResult, 'index' | 'result'>>();
  for (const frame of frames) {
    const last = new Map<SourceExpr | string, number>();
    for (const step of frame.steps) {
      if (step.text === 'true') continue;
      let key: SourceExpr | string | undefined = analyzer.source.textOf(step);
      if (key === undefined) {
        key = `${step.row} ${step.text}`;
        unread.set(key, { text: analyzer.conditionText(step), row: step.row, col: 0 });
      }
      const tally = tallies.get(key) ?? { failed: 0, held: 0 };
      tally.failed += step.fails;
      tallies.set(key, tally);
      // Only the last of its compiled parts says whether a condition held.
      last.set(key, step.runs.length - step.fails);
    }
    for (const [key, held] of last) tallies.get(key)!.held += held;
  }
  const outcome = (key: SourceExpr | string): Pick<ConditionResult, 'result' | 'failed'> => {
    const tally = tallies.get(key);
    if (tally === undefined) return { result: 'unevaluable' };
    if (tally.held <= 0) return { result: 'false' };
    return { result: 'true', ...(tally.failed > 0 ? { failed: tally.failed } : {}) };
  };
  if (clause === undefined) {
    return [...unread].map(([key, text], index) => ({ index, ...text, ...outcome(key) }));
  }
  return clause.body.map((e, index) => ({
    index,
    text: e.text,
    row: e.row,
    col: e.col,
    ...outcome(e),
  }));
}

function analyseRule(
  target: string,
  analyzer: Analyzer,
  first: number,
  named: boolean,
): Analysed[] {
  const { source } = analyzer;
  const groups = byPlace(analyzer.framesOf(target), source);
  const definitions: Array<{ clause?: Clause; frames: Frame[] }> = source
    .definitions(target)
    .map((clause) => ({
      clause,
      frames: groups.filter(([f]) => source.clauseOf(f!) === clause).flat(),
    }));
  // Those of a module that could not be read, from the trace alone.
  for (const frames of groups) {
    if (source.clauseOf(frames[0]!) === undefined) definitions.push({ frames });
  }
  return definitions.map(({ clause, frames }, i): Analysed => {
    const [frame] = frames;
    const isDefault = clause?.isDefault === true;
    const conditions = conditionsOf(clause, frames, analyzer);
    const rule: Analysed['rule'] = {
      ruleIndex: first + i,
      ...(named ? { rule: target } : {}),
      status: !frame ? 'not-evaluated' : frames.some((f) => f.exits > 0) ? 'fired' : 'blocked',
      isDefault,
      ...(clause?.elseOf === undefined ? {} : { elseOf: clause.elseOf }),
      location: {
        file: source.fileName(clause, frame),
        row: clause?.row ?? frame?.row ?? 0,
        col: clause?.col ?? 0,
      },
      conditions,
      source: 'trace',
    };
    if (isDefault || frame === undefined) return { rule, index: -1, others: [] };

    const points = analyzer.pointsOf(frames);
    const causes = points
      // That an element is not compared with itself is no news.
      .filter((p, n) => n === 0 || p.error !== undefined || !p.step.text.startsWith('neq('))
      .slice(0, MAX_POINTS)
      .map((point) => analyzer.causeOf(point, 0));
    if (rule.status === 'fired') return { rule, index: -1, others: causes };
    const [main, ...others] = causes;
    if (main === undefined) return { rule, index: -1, others: [] };
    const { step } = points[0]!;
    const text = source.textOf(step);
    let index = clause?.body.findIndex((e) => e === text) ?? -1;
    // Not for the value in the head, which may share the row of a condition that held.
    const isHead = text !== undefined && clause?.computed.includes(text) === true;
    if (index < 0 && !isHead) index = conditions.findIndex((c) => c.row === step.row);
    return { rule, main, index, others };
  });
}

// ─── Values ─────────────────────────────────────────────────────────────────

/** Put the values into the causes that asked for them. */
async function fillValues(
  pending: readonly Pending[],
  opa: OpaCli,
  policy: EvalInput,
  signal: AbortSignal | undefined,
): Promise<void> {
  const asked = pending.filter((p) => p.request.text !== '');
  const answers =
    asked.length === 0
      ? []
      : await fetchValues(
          opa,
          policy,
          asked.map((p) => p.request),
          signal,
        );
  for (const p of pending) {
    const { operands, holds } = p.request;
    const rows = answers[asked.indexOf(p)];
    let finding = rows && describeRows(p.piece, operands, rows, holds);
    if (finding === undefined && p.run !== undefined) {
      // What the trace itself shows of them.
      const vars = readVars(p.run.vars);
      const texts = operands.flatMap((o, i) => {
        const value = o.hidden === undefined ? vars.get(p.args[i] ?? '') : undefined;
        return value === undefined ? [] : [`${o.label} is ${maskSecrets(value)}`];
      });
      if (texts.length > 0) finding = { text: texts.join(', '), weight: 0 };
    }
    if (finding === undefined) continue;
    p.cause.why = finding.text;
    p.cause.weight = Math.max(p.cause.weight, finding.weight);
  }
}

/**
 * Asked for one element (`deny["a"]`), OPA stops at the others where their key
 * is computed: `msg := c.name` with "b". That says less than the condition
 * the element itself failed, so it goes last.
 */
function otherElementsLast(a: Analysed, clauses: readonly Clause[]): Analysed {
  const { row, col } = a.rule.location;
  const key = clauses.find((c) => c.row === row && c.col === col)?.key;
  const isKey = ({ condition, error, weight }: Cause): boolean =>
    error === undefined &&
    weight < 30 &&
    (condition === key || condition?.startsWith(`${key} := `) === true);
  const next = a.others.findIndex((c) => !isKey(c));
  if (key === undefined || a.main === undefined || !isKey(a.main)) return a;
  if (next === -1) {
    const why = a.main.why ?? 'gives no such element for any that gets this far';
    return { ...a, main: { ...a.main, why } };
  }
  const main = a.others[next]!;
  return {
    ...a,
    main,
    index: a.rule.conditions.findIndex((c) => cut(oneLine(c.text), 160) === main.condition),
    others: [...a.others.filter((c) => c !== main), a.main],
  };
}

// ─── All of it ──────────────────────────────────────────────────────────────

/** The query traced and ready to be read, or undefined when it is too large for that. */
export async function traceRun(
  config: Config,
  evalInput: EvalInput,
  plain: PlainResult,
  source: Sources,
  signal: AbortSignal | undefined,
): Promise<Outcome<{ analyzer: Analyzer; targets: string[] } | undefined>> {
  // A built-in error must not end the traced run where it only left a
  // condition undefined in the first.
  const { strictBuiltinErrors, ...policy } = evalInput;
  void strictBuiltinErrors;
  const evals = ((plain.profile ?? []) as ProfileEntry[]).reduce(
    (sum, p) => sum + (p.num_eval ?? 0),
    0,
  );
  const traced = await traceQuery(config, policy, evals, await documentBytes(policy), signal);
  if (!traced.ok) return traced;
  const trace = traced.value;
  if (trace === undefined) return { ok: true, value: undefined };
  const targets = targetsOf(trace);
  // The queried rule's modules first: there is a limit to how many are read.
  const own = trace.ruleFrames.filter((f) => targets.includes(f.text));
  const failure = await source.load(
    [...own, ...trace.ruleFrames].map((f) => f.file),
    new OpaCli(config),
    policy,
    signal,
  );
  if (failure) return { ok: false, error: failure };
  const analyzer = new Analyzer(trace, source, builtinErrors(plain));
  return { ok: true, value: { analyzer, targets } };
}

/** The modules a policy is loaded from. */
export async function sourcesOf(evalInput: EvalInput): Promise<Sources> {
  const files = await loadedRegoPaths(evalInput.paths ?? []).catch(() => []);
  return new Sources(files, evalInput.source);
}

/**
 * Explain a query that has been evaluated once already. `plain` is that
 * evaluation, made with `FIRST_RUN`.
 */
export async function explainQuery(
  config: Config,
  evalInput: EvalInput,
  plain: PlainResult,
  signal?: AbortSignal,
): Promise<Outcome<Explanation>> {
  const started = Date.now();
  const opa = new OpaCli(config);
  const { strictBuiltinErrors, ...policy } = evalInput;
  void strictBuiltinErrors;
  const { query } = evalInput;
  const values = valuesOf(plain);
  const [value] = values;
  const source = await sourcesOf(evalInput);
  const notes: string[] = [];
  const traced = await traceRun(config, evalInput, plain, source, signal);
  if (!traced.ok) return traced;

  const analyzer = traced.value?.analyzer;
  let targets = traced.value?.targets ?? [];
  let analysed: Analysed[] = [];
  if (analyzer === undefined) {
    const counting = { ...policy, ...FIRST_RUN, coverage: true, exhaustive: true };
    const counted = await analyseByCounts(value, opa, counting, policy, source, signal);
    if (!counted.ok) return counted;
    const { target, definitions } = counted.value;
    if (target !== undefined) targets = [target];
    analysed = definitions;
    notes.push(
      'The evaluation could not be traced, most likely for its size, so a condition is not followed into the rules it reads. Ask about those rules by name, or again with less data.',
    );
  } else {
    for (const target of targets.slice(0, MAX_TARGETS)) {
      analysed.push(...analyseRule(target, analyzer, analysed.length, targets.length > 1));
    }
    const unread = analysed.find((a) => a.rule.location.col === 0);
    if (unread) {
      notes.push(
        `The source of ${unread.rule.location.file} could not be read, so its conditions are shown as OPA compiles them, and a default as one of the definitions.`,
      );
    }
    if (targets.length > MAX_TARGETS) {
      notes.push(
        `The query reads ${targets.length} rules; the first ${MAX_TARGETS} are explained.`,
      );
    }
  }

  const [target] = targets;
  const isPlain = target !== undefined && pathKey(query.trim()) === pathKey(target);
  const queryCause = isPlain || target === undefined ? undefined : analyzer?.queryCause();
  if (analyzer !== undefined) {
    if (Date.now() - started > VALUES_DEADLINE_MS) {
      notes.push('The values behind the conditions were not fetched: this evaluation is slow.');
    } else await fillValues(analyzer.pending, opa, policy, signal);
  }

  const clauses = target === undefined ? [] : source.definitions(target);
  if (target !== undefined && !isPlain && pathKey(query.trim()).startsWith(pathKey(target))) {
    analysed = analysed.map((a) => otherElementsLast(a, clauses));
  }
  const defaultValue = clauses.find((c) => c.isDefault)?.constant;
  const own = analysed.filter((a) => a.rule.rule === undefined || a.rule.rule === target);
  const fired = own.find((a) => !a.rule.isDefault && a.rule.status === 'fired');
  let queryResult: QueryResult = values.length === 0 ? 'undefined' : 'defined';
  if (isPlain && values.length > 0) {
    const same = JSON.stringify(value) === JSON.stringify(defaultValue ?? value);
    if (fired === undefined && clauses.some((c) => c.isDefault) && same) queryResult = 'default';
    else if (isEmpty(value) && clauses.every((c) => c.isDefault || c.isPartial))
      queryResult = 'empty';
  }
  if (isPlain && fired !== undefined && ['undefined', 'empty'].includes(queryResult)) {
    const { file, row } = fired.rule.location;
    notes.push(
      `Evaluated without the rule index, the definition at ${source.place(file === '<inline>' ? undefined : file, row)} does match. The index of this OPA version skips it; a newer OPA may not.`,
    );
  }
  return {
    ok: true,
    value: {
      queryResult,
      text:
        target === undefined
          ? ''
          : reportText({
              query,
              values,
              queryResult,
              targets,
              definitions: analysed,
              ...(queryCause === undefined ? {} : { queryCause }),
              source,
            }),
      targets,
      ...(defaultValue === undefined ? {} : { defaultValue }),
      rules: finish(analysed),
      notes,
      source,
      ...(analyzer === undefined ? {} : { analyzer }),
    },
  };
}

/** Bytes of input and data the policy may hold in a variable. */
async function documentBytes(policy: EvalInput): Promise<number> {
  const input = policy.input === undefined ? 0 : (JSON.stringify(policy.input)?.length ?? 0);
  const sizes = await Promise.all(
    [...(policy.paths ?? []), ...(policy.inputPath ? [policy.inputPath] : [])].map(fileBytes),
  );
  return sizes.reduce((sum, n) => sum + n, input);
}

/** The size of a data file, or of those in a folder; a module is not data. */
async function fileBytes(path: string): Promise<number> {
  try {
    const info = await lstat(path);
    if (info.isFile()) return extname(path) === '.rego' ? 0 : info.size;
    if (!info.isDirectory()) return 0;
    const names = await readdir(path);
    const sizes = await Promise.all(names.map((name) => fileBytes(join(path, name))));
    return sizes.reduce((sum, n) => sum + n, 0);
  } catch {
    return 0;
  }
}

function builtinErrors(plain: PlainResult): BuiltinError[] {
  return (plain.errors ?? []).flatMap((e): BuiltinError[] => {
    const { message, location } = e as {
      message?: string;
      location?: { file?: string; row?: number };
    };
    return message !== undefined && location?.row !== undefined
      ? [{ message, file: location.file ?? '', row: location.row }]
      : [];
  });
}
