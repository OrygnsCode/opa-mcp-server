/**
 * An explanation without a trace, for an evaluation too large for one.
 *
 * OPA's profiler counts how often each expression was evaluated, which costs
 * nothing however large the data. A condition that was reached and whose
 * successor never was is where the definition stopped. Whether the last one
 * held is in the coverage of the same run: the head of a definition is covered
 * when its body held. The values come from
 * a query made of the author's own text, evaluated in the rule's package.
 * What this cannot do is follow the condition into another rule.
 */
import { readFile } from 'node:fs/promises';

import type { ToolEnvelope } from '../../types.js';
import { wholeFiles, type CoverageRange, type FileCoverage } from '../coverage.js';
import { dataQuerySegments, dataRef } from '../loaded-rules.js';
import type { EvalInput, OpaCli } from '../opa-cli.js';
import { declaredPackage } from '../rego-files.js';
import { mapSubprocessFailure, tryParseJson } from '../tool-helpers.js';
import type { Clause, SourceExpr } from './clauses.js';
import type { Analysed } from './report.js';
import type { Sources } from './sources.js';
import { oneLine, refsIn, splitTop, type Piece } from './text.js';
import type { Cause, ConditionResult } from './types.js';
import {
  describeRows,
  fetchValues,
  isEmpty,
  isSecretName,
  type Operand,
  type ValueRequest,
} from './values.js';

interface ProfileEntry {
  num_eval?: number;
  location?: { file?: string; row?: number; col?: number };
}

/** Did the body of a definition hold? Undefined when the coverage does not say. */
function headCovered(clause: Clause, coverage: FileCoverage | undefined): boolean | undefined {
  if (coverage === undefined) return undefined;
  const at = ({ start }: CoverageRange): boolean =>
    start.row === clause.row && start.col === clause.col;
  if (coverage.covered?.some(at)) return true;
  if (coverage.not_covered?.some(at)) return false;
  // An older OPA gives lines without columns, so the line has to be the head's alone.
  const hasColumns = [...(coverage.covered ?? []), ...(coverage.not_covered ?? [])].some(
    ({ start }) => start.col !== undefined,
  );
  if (hasColumns || clause.body.some((e) => e.row === clause.row)) return undefined;
  return coverage.covered?.some((r) => r.start.row <= clause.row && r.end.row >= clause.row);
}

/** Modules read to find the queried rule: with no trace, none is named. */
const MAX_CANDIDATES = 200;

/** How often each condition of a definition was evaluated. */
function evaluations(clause: Clause, entries: readonly ProfileEntry[]): number[] {
  return clause.body.map((e, i) => {
    const next = clause.body[i + 1];
    let most = 0;
    for (const { num_eval = 0, location: { row = 0, col = 0 } = {} } of entries) {
      const inside = row >= e.row && row <= e.endRow && (row > e.row || col >= e.col);
      if (inside && !(next?.row === row && col >= next.col)) most = Math.max(most, num_eval);
    }
    return most;
  });
}

const COMPARISONS: Array<[string, string]> = [
  [' == ', '='],
  [' != ', 'neq'],
  [' <= ', 'lte'],
  [' >= ', 'gte'],
  [' < ', 'lt'],
  [' > ', 'gt'],
  [' in ', 'internal.member_2'],
];

/** The operands of a condition as the author wrote it. */
function readCondition(text: string): { piece: Piece; operands: Operand[] } {
  const body = text.replace(/^some\s+.*?\sin\s/, '').replace(/^[\w\s[\],]+:=\s*/, '');
  const compared = COMPARISONS.map(([sign, op]) => ({ op, args: splitTop(body, sign) })).find(
    ({ args }) => args.length === 2,
  );
  const operandOf = (part: string): Operand => {
    const [ref] = refsIn(part);
    if (ref === undefined) return { label: part };
    const whole = ref.start === 0 && ref.end === part.length && !ref.call;
    const path = whole ? [ref.root] : [];
    for (const segment of whole ? ref.path : []) path.push(path.at(-1)! + segment);
    const last = (ref.path.at(-1) ?? ref.root).replace(/^\.|^\["|"\]$/g, '');
    return {
      label: part,
      text: part,
      ...(whole
        ? { path: path.filter((p) => p !== 'data').map((p) => ({ label: p, text: p })) }
        : {}),
      ...(whole && isSecretName(last) ? { hidden: 'its name says it is a secret' } : {}),
    };
  };
  const outermost = refsIn(body).filter(
    (r, i, all) => !r.call && !all.some((o, j) => j !== i && o.start <= r.start && o.end >= r.end),
  );
  const parts = compared?.args ?? [
    ...new Set(outermost.slice(0, 4).map((r) => body.slice(r.start, r.end))),
  ];
  return {
    piece: {
      text,
      ...(compared ? { op: compared.op } : {}),
      args: parts,
      with: '',
      block: false,
    },
    operands: parts.map(operandOf),
  };
}

/** A comment would swallow the rest of a query put on one line. */
const isPlain = (e: SourceExpr): boolean => !/[#`]/.test(e.text);

/** Ask for the values behind the conditions that stopped each definition. */
async function fillValues(
  stops: ReadonlyArray<{ clause: Clause; at: number; cause: Cause }>,
  opa: OpaCli,
  policy: EvalInput,
  signal: AbortSignal | undefined,
): Promise<ReadonlySet<Cause>> {
  /** Those whose condition never failed after all. */
  const held = new Set<Cause>();
  const asked = stops.flatMap(({ clause, at, cause }) => {
    const before = clause.body.slice(0, at + 1);
    // The value a policy takes from opa.runtime() is not for showing.
    if (!before.every(isPlain) || before.some((e) => e.text.includes('opa.runtime'))) return [];
    const { piece, operands } = readCondition(oneLine(clause.body[at]!.text));
    if (/^(?:not|every)\b/.test(piece.text) || operands.every((o) => o.text === undefined)) {
      return [];
    }
    const request: ValueRequest = {
      context: before.slice(0, -1).map((e) => oneLine(e.text)),
      text: piece.text,
      holds: false,
      operands,
      loops: [],
      v2: false,
    };
    return [{ request, piece, cause, clause }];
  });
  const [first] = asked;
  if (first === undefined) return held;
  const answers = await fetchValues(
    opa,
    {
      ...policy,
      package: first.clause.pkg.replace(/^data\./, ''),
      imports: [...new Set(asked.flatMap((a) => a.clause.imports))],
    },
    asked.map((a) => a.request),
    signal,
  );
  for (const [i, { piece, request, cause }] of asked.entries()) {
    const rows = answers[i];
    const finding = rows && describeRows(piece, request.operands, rows, false);
    // OPA's counts are per place, and a condition compiled into two
    // expressions is counted twice there.
    if (rows && rows.total > 1) cause.iterations = { failed: rows.total, of: rows.total };
    if (rows?.total === 0) held.add(cause);
    if (!finding) continue;
    cause.why = finding.text;
    cause.weight = Math.max(cause.weight, finding.weight);
  }
  return held;
}

/** Every condition held, and yet the definition did not: the value in its head has none. */
function stoppedInHead(d: Analysed, clause: Clause, source: Sources): Analysed {
  const value = clause.computed.at(-1);
  if (value === undefined || d.index !== clause.body.length - 1) return d;
  return {
    ...d,
    rule: { ...d.rule, conditions: d.rule.conditions.map((c) => ({ ...c, result: 'true' })) },
    index: -1,
    main: {
      at: source.place(clause.file, value.row),
      condition: oneLine(value.text),
      why: 'has no value',
      weight: 30,
      because: [],
    },
  };
}

export async function analyseByCounts(
  /** The query's value, undefined when it has none. */
  value: unknown,
  opa: OpaCli,
  /** The query, with what makes OPA count its evaluations. */
  counting: EvalInput,
  policy: EvalInput,
  source: Sources,
  signal: AbortSignal | undefined,
): Promise<
  | { ok: true; value: { target?: string; definitions: Analysed[] } }
  | { ok: false; error: ToolEnvelope<never> }
> {
  const segments = dataQuerySegments(policy.query);
  if (segments === undefined || segments.length < 2)
    return { ok: true, value: { definitions: [] } };
  let target = dataRef(segments);
  const holding: string[] = [];
  for (const file of source.files.slice(0, MAX_CANDIDATES)) {
    const pkg = declaredPackage(await readFile(file, 'utf8').catch(() => ''));
    if (pkg === undefined || target.startsWith(`${pkg}.`)) holding.push(file);
  }
  // The empty name is the module given as text, when there is one.
  const failure = await source.load([...holding, ''], opa, policy, signal);
  if (failure) return { ok: false, error: failure };
  let clauses = source.definitions(target);
  // One element of a set, or a field of a rule's value: `deny["a"]`, `decision.allow`.
  for (let n = segments.length - 1; clauses.length === 0 && n >= 2; n--) {
    target = dataRef(segments.slice(0, n));
    clauses = source.definitions(target);
  }
  if (clauses.length === 0) return { ok: true, value: { definitions: [] } };

  const run = await opa.eval(counting, signal);
  if (run.aborted) return { ok: false, error: mapSubprocessFailure(run, 'opa')! };
  const output = tryParseJson<{
    profile?: ProfileEntry[];
    coverage?: { files?: Record<string, FileCoverage> };
  }>(run.stdout);
  const entries = output?.profile ?? [];
  const coverage = Object.entries(wholeFiles(output?.coverage?.files ?? {}));
  if (entries.length === 0) return { ok: true, value: { definitions: [] } };

  // For an OPA whose coverage leaves it open: some definition gave this value.
  const byDefault = clauses.find((c) => c.isDefault)?.constant;
  const matched =
    value !== undefined && !isEmpty(value) && JSON.stringify(value) !== JSON.stringify(byDefault);

  const stops: Array<{ clause: Clause; at: number; cause: Cause }> = [];
  const definitions = clauses.map((clause, ruleIndex): Analysed => {
    const place = source.place(clause.file, 0);
    const counts = evaluations(
      clause,
      entries.filter((e) => source.at(e.location?.file ?? '', 0) === place),
    );
    const last = counts.reduce((at, n, i) => (n > 0 ? i : at), -1);
    // The counts say that the last condition was reached, not that it held.
    const covered = coverage.find(([file]) => source.at(file, 0) === place)?.[1];
    const held = headCovered(clause, covered) ?? (matched && last === clause.body.length - 1);
    const fired = !clause.isDefault && held;
    const stop = clause.isDefault || fired ? undefined : clause.body[last];
    const cause: Cause | undefined = stop && {
      at: source.place(clause.file, stop.row),
      condition: oneLine(stop.text),
      weight: 10,
      because: [],
    };
    if (cause) stops.push({ clause, at: last, cause });
    return {
      rule: {
        ruleIndex,
        status: fired ? 'fired' : stop === undefined ? 'not-evaluated' : 'blocked',
        isDefault: clause.isDefault,
        ...(clause.elseOf === undefined ? {} : { elseOf: clause.elseOf }),
        location: { file: source.fileName(clause), row: clause.row, col: clause.col },
        conditions: clause.body.map(({ text, row, col }, index): ConditionResult => ({
          index,
          text,
          row,
          col,
          result: index < last || fired ? 'true' : index === last ? 'false' : 'unevaluable',
        })),
        source: 'counts',
      },
      index: last,
      others: [],
      ...(cause === undefined ? {} : { main: cause }),
    };
  });
  const held = await fillValues(stops, opa, policy, signal);
  return {
    ok: true,
    value: {
      target,
      definitions: definitions.map((d, i) =>
        d.main !== undefined && held.has(d.main) ? stoppedInHead(d, clauses[i]!, source) : d,
      ),
    },
  };
}
