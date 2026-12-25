/**
 * Looking for an input on which two policies, or one policy read two ways,
 * give different answers.
 *
 * It starts from the inputs it is given and from inputs built to meet the
 * conditions of each rule definition behind the query. From each it makes one
 * change at a time: a field the policies read goes missing, becomes null,
 * takes another type, is emptied, or takes a value next to a constant one of
 * the policies compares it with. Everything is evaluated in a few `opa eval`
 * runs per side. A difference is reported with the one change that causes it,
 * cut down to the fields that matter.
 *
 * Finding nothing is not a proof: only these inputs were tried.
 */
import { evalInputs, sameOutcome, type EvalSide, type Outcome } from './eval-inputs.js';
import { buildCase } from './input-cases.js';
import {
  DISTANCES,
  changesTo,
  describeChange,
  fieldsOf,
  places,
  type Field,
} from './input-changes.js';
import {
  ANY,
  KEY,
  isTestRule,
  pathKey,
  policyShape,
  verdictOf,
  type PolicyShape,
  type RuleShape,
} from './input-shape.js';
import { parseExactJson } from './json-numbers.js';
import {
  ABSENT,
  isContainer,
  isPlainObject,
  startsWith,
  valueAt,
  withValueAt,
  type JsonPath,
} from './json-paths.js';
import { dataQuerySegments, dataRef } from './loaded-rules.js';
import type { OpaCli } from './opa-cli.js';
import { loadModules, type PolicyModule } from './policy-modules.js';
import { expandRegoPaths } from './rego-files.js';
import type { SpawnResult } from './subprocess.js';
import type { ToolEnvelope } from '../types.js';

export interface ExploreRequest {
  a: EvalSide;
  /** May be the same files as `a` with another `compatible`. */
  b: EvalSide;
  /** What both sides define, when they are the same files and it is known already. */
  shape?: PolicyShape;
  /** A rule or package, such as `data.app.allow`. */
  query: string;
  /** Inputs to start from, besides the ones built from the policies. */
  inputs?: readonly unknown[];
  /** Most inputs to try. */
  maxInputs?: number;
  /** Most differences to report. */
  maxDifferences?: number;
  /**
   * `smallest`: the smallest input first. `loosened`: first the inputs `b`
   * lets through and `a` does not, the smallest of them first.
   */
  rank?: 'smallest' | 'loosened';
}

/** What the change from `a` to `b` does to a decision, judged by the rule's name and value. */
export type Effect = 'loosened' | 'tightened' | 'changed';

export interface InputDifference {
  /**
   * The one change that turns an input on which both sides agree into this
   * one, `without input.suspended`; absent when no such neighbour was tried.
   */
  change?: string;
  /** Position in the inputs given, for one of them, changed or not. */
  from?: number;
  input: unknown;
  a: Outcome;
  b: Outcome;
  effect: Effect;
  /** Inputs tried that differ in the same way through a change to the same field. */
  count: number;
}

export interface Exploration {
  /** The query, without a trailing `[_]`. */
  ref: string;
  tried: number;
  /** The inputs tried, those the caller gave marked. */
  inputs: ReadonlyArray<{ doc: unknown; isGiven: boolean }>;
  /** How many inputs of each kind were tried. */
  kinds: Record<string, number>;
  /** More inputs could have been made; the limit on number, size or time ended the search. */
  limited: boolean;
  /** Inputs among them OPA could not answer for, one of the sides raising too many errors. */
  notEvaluated: number;
  differing: number;
  loosened: number;
  differences: InputDifference[];
  /** Whether each side gave a value for any input at all. */
  definedA: boolean;
  definedB: boolean;
  /** Built-ins the rules call that answer at random or by host, so a difference may be chance. */
  chance: string[];
  /** Whether each side defines a rule at the query. */
  ruleInA: boolean;
  ruleInB: boolean;
  /** Base data the rules read that nothing loaded defines. */
  missingData: string[];
  /**
   * With no difference in the query: a rule it relies on that does differ,
   * which something else in the inputs tried may have hidden.
   */
  behind?: { ref: string; differing: number; difference: InputDifference };
}

/** What both sides define and load, read once for every query asked of them. */
interface Prepared {
  /** One entry when the sides are the same files. */
  shapes: PolicyShape[];
  data: Record<string, unknown>;
  missingData: string[];
}

export type ExploreResult =
  | { kind: 'explored'; data: Exploration }
  /** The query is not a plain reference to a rule or package. */
  | { kind: 'unsupported query' }
  /** The rules call a built-in that reaches the network, once per input tried. */
  | { kind: 'network'; builtin: string }
  /** Neither side defines a rule there. */
  | { kind: 'no such rule' }
  /** `opa eval` failed for one side: it does not compile, was stopped, ... */
  | { kind: 'failed'; side: 'A' | 'B'; result: SpawnResult }
  | { kind: 'error'; error: ToolEnvelope<never> };

export const DEFAULT_MAX_INPUTS = 2000;
const DEFAULT_MAX_DIFFERENCES = 5;
/** Inputs built from the policies to start from. */
const MAX_BUILT = 40;
/** Inputs that changed an answer without a difference, to start from once more. */
const MAX_SECOND_STARTS = 12;
/** Bounds on what goes to one `opa eval`: serialised size, and time by a first measurement. */
const MAX_BYTES = 8 * 1024 * 1024;
const MAX_EVAL_MS = 5000;
/** Entries of loaded data that fit a definition's conditions, each a way to start. */
const DATA_VARIANTS = 3;
/** A difference is cut down when its input is longer than this. */
const SMALL_INPUT = 200;
/** Parts of an input tried to be left out at once. */
const MAX_CUTS = 60;
/** Rules behind the query looked at when the query itself does not differ. */
const MAX_BEHIND = 4;

// ─── What the policies read ───────────────────────────────────────────────────

/** The rules a query reaches, the ones it names first. */
function reachable(shape: PolicyShape, segments: readonly string[]): RuleShape[] {
  const byPath = new Map(shape.rules.map((r) => [pathKey(r.path), r]));
  const found = new Set(
    shape.rules.filter((r) => {
      const shared = Math.min(r.path.length, segments.length);
      return !isTestRule(r) && r.path.slice(0, shared).every((s, i) => s === segments[i]);
    }),
  );
  for (const rule of found) {
    for (const used of rule.uses) {
      const next = byPath.get(pathKey(used));
      if (next !== undefined) found.add(next);
    }
  }
  return [...found];
}

/**
 * The base data the rules read, as one document, for inputs that match it,
 * and the parts of it nothing loaded defines.
 */
async function readData(
  opa: OpaCli,
  side: EvalSide,
  rules: RuleShape[],
  signal: AbortSignal | undefined,
): Promise<{ data: Record<string, unknown>; missing: string[] } | SpawnResult> {
  const read = new Map<string, string[]>();
  for (const path of rules.flatMap((r) => r.data)) {
    const computed = path.findIndex((s) => typeof s !== 'string' || s === ANY || s === KEY);
    const names = path.slice(1, computed === -1 ? undefined : computed) as string[];
    if (names.length > 0) read.set(dataRef(names), names);
  }
  // `data.config` covers `data.config.ttl`.
  const roots = [...read.values()].filter(
    (names) => ![...read.values()].some((n) => n.length < names.length && startsWith(names, n)),
  );
  if (roots.length === 0) return { data: {}, missing: [] };
  const query = `[${roots.map((names) => `[v | v := ${dataRef(names)}]`).join(', ')}]`;
  const result = await opa.eval({ ...side, query }, signal);
  // Too large to read here is only a loss of starting points.
  if (result.outputTruncated === true) return { data: {}, missing: [] };
  if (result.exitCode !== 0) return result;
  const values = parseExactJson<{
    result?: Array<{ expressions?: Array<{ value?: unknown[][] }> }>;
  }>(result.stdout)?.result?.[0]?.expressions?.[0]?.value;
  let data: unknown = {};
  const missing: string[] = [];
  roots.forEach((names, i) => {
    const found = values?.[i] ?? [];
    if (found.length === 0) missing.push(dataRef(names));
    else data = withValueAt(data, names, found[0]);
  });
  return { data: data as Record<string, unknown>, missing };
}

// ─── What a difference means ──────────────────────────────────────────────────

/** Whether a decision says yes: `true`, or an object that carries `allow` or `allowed`. */
function saysYes(outcome: Outcome): boolean | undefined {
  if (outcome.kind === 'undefined') return false;
  if (outcome.kind !== 'value') return undefined;
  const { value } = outcome;
  if (typeof value === 'boolean') return value;
  if (!isPlainObject(value)) return undefined;
  const flag = value['allow'] ?? value['allowed'];
  return typeof flag === 'boolean' ? flag : undefined;
}

const members = (outcome: Outcome): Set<string> | undefined => {
  if (outcome.kind === 'undefined') return new Set();
  if (outcome.kind !== 'value' || !Array.isArray(outcome.value)) return undefined;
  return new Set((JSON.parse(outcome.key) as unknown[]).map((v) => JSON.stringify(v)));
};

export function effectOf(name: string, a: Outcome, b: Outcome): Effect {
  // An object that carries `allow` says what it means whatever the rule is called.
  const carriesAllow = [a, b].some((o) => o.kind === 'value' && isPlainObject(o.value));
  const verdict = carriesAllow ? 'yes' : verdictOf(name);
  if (verdict === undefined) return 'changed';
  const more = verdict === 'no' ? 'tightened' : 'loosened';
  const less = verdict === 'no' ? 'loosened' : 'tightened';
  const [yesA, yesB] = [saysYes(a), saysYes(b)];
  if (yesA !== undefined && yesB !== undefined && yesA !== yesB) return yesB ? more : less;
  const [inA, inB] = [members(a), members(b)];
  if (inA === undefined || inB === undefined) return 'changed';
  const lost = [...inA].some((m) => !inB.has(m));
  const gained = [...inB].some((m) => !inA.has(m));
  if (lost === gained) return 'changed';
  return gained ? more : less;
}

// ─── Cutting a difference down ────────────────────────────────────────────────

/** An input on which both sides agree, and where it differs from one on which they do not. */
interface Neighbour {
  doc: unknown;
  path: JsonPath;
}

interface Found {
  doc: unknown;
  before?: Neighbour;
  a: Outcome;
  b: Outcome;
}

/** Parts of an input that could go, the largest first. */
function removable(doc: unknown, keep: JsonPath | undefined): JsonPath[] {
  const found: Array<{ path: JsonPath; size: number }> = [];
  const visit = (value: unknown, at: JsonPath): void => {
    if (!isContainer(value) || found.length > 400) return;
    const keys: Array<string | number> = Array.isArray(value)
      ? value.map((_, i) => i)
      : Object.keys(value);
    for (const key of keys) {
      const path = [...at, key];
      const inside = (value as Record<string | number, unknown>)[key];
      const onTheWay = keep !== undefined && startsWith(keep, path);
      // Taking an element out would move the one the change is in.
      const moves = keep !== undefined && typeof key === 'number' && startsWith(keep, at);
      if (!onTheWay && !moves) found.push({ path, size: JSON.stringify(inside)?.length ?? 0 });
      visit(inside, path);
    }
  };
  visit(doc, []);
  return found
    .sort((x, y) => y.size - x.size)
    .slice(0, MAX_CUTS)
    .map((f) => f.path);
}

/** `doc` without these parts, a list's last elements first so that the others stay in place. */
function without(doc: unknown, paths: readonly JsonPath[]): unknown {
  const later = (x: JsonPath, y: JsonPath): number => {
    const at = x.findIndex((s, i) => s !== y[i]);
    return at === -1 ? 0 : Number(y[at]) - Number(x[at]) || 0;
  };
  return [...paths].sort(later).reduce((d, path) => withValueAt(d, path, ABSENT), doc);
}

// ─── The search ───────────────────────────────────────────────────────────────

interface Tried {
  doc: unknown;
  key: string;
  kind: string;
  /** Position in the inputs given that this one comes from. */
  from?: number;
  a: Outcome;
  b: Outcome;
}

/** Differences through a change to the same field with the same effect. */
interface Group {
  /** The one with the smallest input. */
  found: Found;
  tried: Tried;
  effect: Effect;
  count: number;
  /** How much the change says about the cause; see `weigh`. */
  weight: number;
}

const NETWORK = ['http.send', 'net.lookup_ip_addr', 'json.match_schema', 'json.verify_schema'];

const NOT_YET: Outcome = { kind: 'not evaluated' };

class Failure extends Error {
  constructor(
    readonly side: 'A' | 'B',
    readonly result: SpawnResult,
  ) {
    super('opa eval failed');
  }
}

export async function exploreInputs(
  opa: OpaCli,
  request: ExploreRequest,
  signal?: AbortSignal,
): Promise<ExploreResult> {
  const segments = dataQuerySegments(request.query);
  if (segments === undefined || segments.length === 0) return { kind: 'unsupported query' };
  try {
    const prepared = await prepare(opa, request, segments, signal);
    if ('ok' in prepared) return { kind: 'error', error: prepared };
    const search = new Search(opa, request, segments, prepared, signal);
    const builtin = search.volatile.find((name) => NETWORK.includes(name));
    if (builtin !== undefined) return { kind: 'network', builtin };
    const data = await search.run();
    if (!data.ruleInA && !data.ruleInB) return { kind: 'no such rule' };
    if (data.differing === 0) data.behind = await search.behind();
    return { kind: 'explored', data };
  } catch (e) {
    if (e instanceof Failure) return { kind: 'failed', side: e.side, result: e.result };
    throw e;
  }
}

async function prepare(
  opa: OpaCli,
  { a, b, shape }: ExploreRequest,
  segments: readonly string[],
  signal: AbortSignal | undefined,
): Promise<Prepared | ToolEnvelope<never>> {
  const shapes: PolicyShape[] = shape === undefined ? [] : [shape];
  const sameFiles = JSON.stringify([a.source, a.paths]) === JSON.stringify([b.source, b.paths]);
  const unread = sameFiles && a.v0Compatible === b.v0Compatible ? [a] : [a, b];
  for (const side of shape === undefined ? unread : []) {
    const paths = await expandRegoPaths(
      (side.paths ?? []).filter((p) => !/\.(?:json|ya?ml)$/i.test(p)),
    );
    const modules: PolicyModule[] = [];
    for (const input of [
      ...(side.source !== undefined ? [{ source: side.source }] : []),
      ...(paths.length > 0 ? [{ paths }] : []),
    ]) {
      const parsed = await loadModules(opa, { ...input, v0Compatible: side.v0Compatible }, signal);
      if (!parsed.ok) return parsed.error;
      modules.push(...parsed.loaded.modules);
    }
    shapes.push(policyShape(modules));
  }

  // Loading the data is also the first time a side is compiled.
  const [shapeA, shapeB = shapeA!] = shapes;
  const [dataA, dataB] = await Promise.all([
    readData(opa, a, reachable(shapeA!, segments), signal),
    readData(opa, b, reachable(shapeB, segments), signal),
  ]);
  if ('exitCode' in dataA) throw new Failure('A', dataA);
  if ('exitCode' in dataB) throw new Failure('B', dataB);
  return {
    shapes,
    data: { ...dataB.data, ...dataA.data },
    missingData: [...new Set([...dataA.missing, ...dataB.missing])],
  };
}

/** Both sides' answers to some inputs, in their order. */
interface Answers {
  a: Outcome[];
  b: Outcome[];
  /** The slower side's evaluation time. */
  ms: number;
}

/** The size of an input, one with an unlikely value counted as larger than it is. */
const cost = (t: Tried): number =>
  t.key.length + (['null', 'other type', 'empty', 'other value'].includes(t.kind) ? 20 : 0);

const agree = (t: Pick<Tried, 'a' | 'b'>): boolean => sameOutcome(t.a, t.b);

/** One query asked of both sides. */
class Search {
  readonly volatile: string[];
  private readonly rules: RuleShape[][];
  private readonly sides: Array<{ shape: PolicyShape; rules: RuleShape[] }>;
  private readonly fields: Field[];
  private readonly ref: string;
  private readonly tried: Tried[] = [];
  private readonly byKey = new Map<string, number>();
  /** Which input tried became which other by one change. */
  private readonly edges: Array<{ from: number; to: number; path: JsonPath }> = [];
  private bytes = 0;
  private evaluated = 0;
  private limit: number;
  /** Evaluation time one input takes, by the last measurement. */
  private msEach = 0;
  private limited = false;
  /** One time for both sides, for a policy that reads the clock. */
  private readonly now: string | undefined;

  constructor(
    private readonly opa: OpaCli,
    private readonly request: ExploreRequest,
    private readonly segments: readonly string[],
    private readonly prepared: Prepared,
    private readonly signal: AbortSignal | undefined,
  ) {
    this.ref = dataRef(segments);
    this.sides = prepared.shapes.map((shape) => ({ shape, rules: reachable(shape, segments) }));
    this.rules = [this.sides[0]!.rules, (this.sides[1] ?? this.sides[0]!).rules];
    this.volatile = [...new Set(this.rules.flat().flatMap((r) => r.volatile))];
    this.now = this.volatile.includes('time.now_ns')
      ? String(BigInt(Date.now()) * 1_000_000n)
      : undefined;
    this.fields = fieldsOf(this.sides);
    this.limit = request.maxInputs ?? DEFAULT_MAX_INPUTS;
  }

  async run(): Promise<Exploration> {
    const { inputs = [] } = this.request;
    inputs.forEach((doc, i) => this.add(doc, 'given', i));
    this.add({}, 'empty input');
    for (const doc of builtInputs(this.sides, this.prepared.data)) {
      if (this.tried.length > MAX_BUILT + inputs.length) break;
      this.add(doc, 'built from the rules');
    }
    const starts = this.tried.length;
    await this.evaluateNew();

    this.change(this.tried.map((_, i) => i));
    await this.evaluateNew();
    if (this.tried.every(agree)) {
      // Nothing yet: go on from inputs that got a new answer out of either side.
      const answer = (t: Tried): string => JSON.stringify([t.a, t.b]);
      const answers = new Set(this.tried.slice(0, starts).map(answer));
      const next = this.tried.flatMap((t, i) => {
        if (answers.has(answer(t))) return [];
        answers.add(answer(t));
        return [i];
      });
      this.change(next.slice(0, MAX_SECOND_STARTS));
      await this.evaluateNew();
    }
    return this.report();
  }

  /** Queue an input unless it is known or over a limit; its position when there is one. */
  private add(doc: unknown, kind: string, from?: number): number | undefined {
    const key = JSON.stringify(doc) ?? 'null';
    const seen = this.byKey.get(key);
    if (seen !== undefined) return seen;
    if (this.tried.length >= this.limit || this.bytes + key.length > MAX_BYTES) {
      this.limited = true;
      return undefined;
    }
    this.bytes += key.length;
    this.byKey.set(key, this.tried.length);
    const position = from === undefined ? {} : { from };
    return this.tried.push({ doc, key, kind, ...position, a: NOT_YET, b: NOT_YET }) - 1;
  }

  /** One change to each of these, turn by turn, so that a limit cuts all of them alike. */
  private change(starts: readonly number[]): void {
    for (const distance of DISTANCES) {
      let turns = starts.map((from) => ({
        from,
        changes: changesTo(this.tried[from]!.doc, this.fields, distance, this.prepared.data)[
          Symbol.iterator
        ](),
      }));
      while (turns.length > 0 && !this.limited) {
        turns = turns.filter(({ from, changes }) => {
          const next = changes.next();
          if (next.done === true) return false;
          const { path, value, kind } = next.value;
          const start = this.tried[from]!;
          const to = this.add(withValueAt(start.doc, path, value), kind, start.from);
          if (to !== undefined && to !== from) this.edges.push({ from, to, path });
          return true;
        });
      }
    }
  }

  private readonly evaluate = async (
    docs: readonly unknown[],
    ref: string = this.ref,
  ): Promise<Answers> => {
    const { a, b } = this.request;
    const job = { term: ref, inputs: docs, now: this.now };
    const [onA, onB] = await Promise.all([
      evalInputs(this.opa, a, job, this.signal),
      evalInputs(this.opa, b, job, this.signal),
    ]);
    if (!onA.ok) throw new Failure('A', onA.failed);
    if (!onB.ok) throw new Failure('B', onB.failed);
    const ms = Math.max(onA.data.evalMs, onB.data.evalMs);
    return { a: onA.data.outcomes, b: onB.data.outcomes, ms };
  };

  private async evaluateNew(): Promise<void> {
    const queued = this.tried.slice(this.evaluated);
    if (queued.length === 0) return;
    const { a, b, ms } = await this.evaluate(queued.map((t) => t.doc));
    queued.forEach((t, i) => Object.assign(t, { a: a[i], b: b[i] }));
    this.evaluated = this.tried.length;
    this.msEach = ms / queued.length;
    const affordable = this.evaluated + Math.floor(MAX_EVAL_MS / Math.max(this.msEach, 0.001));
    this.limit = Math.min(this.limit, affordable);
  }

  /** The differences, one per field and effect, each with the change that causes it. */
  private async report(): Promise<Exploration> {
    const { tried } = this;
    const name = this.segments.at(-1)!;
    const silent = (t: Tried): boolean => [t.a.kind, t.b.kind].includes('not evaluated');
    const differing = tried.filter((t) => !agree(t) && !silent(t));

    const max = this.request.maxDifferences ?? DEFAULT_MAX_DIFFERENCES;
    const explained = differing.length === 0 ? [] : await this.explain(differing, name);
    explained.sort((x, y) => cost(x.tried) - cost(y.tried) || y.weight - x.weight);
    const groups = distinct(explained);
    if (this.request.rank === 'loosened') {
      groups.sort((x, y) => Number(y.effect === 'loosened') - Number(x.effect === 'loosened'));
    }
    const shown = groups.slice(0, max);
    // Whatever the order, an input that now gets through is not left out.
    const opened = groups.find((g) => g.effect === 'loosened');
    if (opened !== undefined && !shown.includes(opened)) shown.splice(-1, 1, opened);
    const small = await cutDown(
      shown.map((g) => g.found),
      this.evaluate,
    );
    // Two ways to get to one input: the change that says more explains it.
    const differences = new Map<string, InputDifference & { weight: number }>();
    shown.forEach((g, i) => {
      const next = { ...described(small[i]!, g), weight: g.weight };
      const key = JSON.stringify(next.input);
      const same = differences.get(key);
      const count = next.count + (same?.count ?? 0);
      const kept = same !== undefined && same.weight >= next.weight ? same : next;
      differences.set(key, { ...kept, count });
    });

    const kinds: Record<string, number> = {};
    for (const t of tried) kinds[t.kind] = (kinds[t.kind] ?? 0) + 1;
    const isDefined = (o: Outcome): boolean => o.kind === 'value' || o.kind === 'error';
    return {
      ref: this.ref,
      tried: tried.length,
      inputs: tried.map(({ doc, kind }) => ({ doc, isGiven: kind === 'given' })),
      kinds,
      limited: this.limited,
      notEvaluated: tried.filter(silent).length,
      differing: differing.length,
      loosened: differing.filter((t) => effectOf(name, t.a, t.b) === 'loosened').length,
      differences: [...differences.values()].map(({ weight: _, ...d }) => d),
      definedA: tried.some((t) => isDefined(t.a)),
      definedB: tried.some((t) => isDefined(t.b)),
      chance: this.volatile.filter((name) => name !== 'time.now_ns'),
      ruleInA: this.rules[0]!.length > 0,
      ruleInB: this.rules[1]!.length > 0,
      missingData: this.prepared.missingData,
    };
  }

  private async explain(differing: readonly Tried[], name: string): Promise<Group[]> {
    const keyOf = (path: JsonPath): string => pathKey(['input', ...path]);
    const weights = new Map(
      this.fields.map((f) => [pathKey(f.path), f.disputed ? 2 : f.isParent ? 0 : 1]),
    );
    /** A change to a field the sides treat differently says most, one to an object least. */
    const weigh = (change: Neighbour | undefined): number =>
      change === undefined ? -1 : (weights.get(keyOf(change.path)) ?? 0);
    const best = (options: Neighbour[]): Neighbour | undefined =>
      options.sort((x, y) => weigh(y) - weigh(x) || y.path.length - x.path.length)[0];
    const neighbours = new Map<Tried, Neighbour[]>();
    for (const { from, to, path } of this.edges) {
      for (const [here, there] of [
        [this.tried[to]!, this.tried[from]!],
        [this.tried[from]!, this.tried[to]!],
      ] as const) {
        if (agree(here) || !agree(there)) continue;
        neighbours.set(here, [...(neighbours.get(here) ?? []), { doc: there.doc, path }]);
      }
    }

    const groups = new Map<string, Group>();
    const group = (t: Tried, before: Neighbour | undefined, count: number): void => {
      const effect = effectOf(name, t.a, t.b);
      // `volumeMounts[].readOnly` of a Pod and of a CronJob is one finding.
      const field = before?.path.filter((s) => typeof s === 'string').slice(-2) ?? null;
      const key = JSON.stringify([field, effect, t.a.kind === 'error', t.b.kind === 'error']);
      const found: Found = { doc: t.doc, a: t.a, b: t.b, ...(before ? { before } : {}) };
      const known = groups.get(key);
      const weight = weigh(before);
      if (known === undefined) groups.set(key, { found, tried: t, effect, count, weight });
      else {
        known.count += count;
        if (cost(t) < cost(known.tried)) Object.assign(known, { found, tried: t, weight });
      }
    };
    for (const t of differing) group(t, best(neighbours.get(t) ?? []), 1);

    // One that no input tried explains: does leaving out a field settle it?
    for (const [key, { found, tried, count }] of [...groups]) {
      if (found.before !== undefined) continue;
      const cuts = this.fields
        .flatMap((f) => places(found.doc, f.path))
        .filter((path) => valueAt(found.doc, path) !== ABSENT)
        .slice(0, MAX_CUTS)
        .map((path) => ({ path, doc: withValueAt(found.doc, path, ABSENT) }));
      if (cuts.length === 0) continue;
      const { a, b } = await this.evaluate(cuts.map((c) => c.doc));
      const before = best(cuts.filter((_, i) => sameOutcome(a[i]!, b[i]!)));
      if (before === undefined) continue;
      groups.delete(key);
      group(tried, before, count);
    }
    return [...groups.values()];
  }

  /**
   * A rule the query relies on that does differ on the inputs tried. The
   * query can hide it: `allow if count(deny) == 0` stays false whichever of
   * two violations an input has.
   */
  async behind(): Promise<Exploration['behind']> {
    const [inA, inB] = this.rules as [RuleShape[], RuleShape[]];
    const own = pathKey([...this.segments]);
    const shared = inA.filter(
      (r) =>
        r.kind !== 'function' &&
        pathKey(r.path) !== own &&
        // A constant gives every input the same.
        reachable(this.sides[0]!.shape, r.path).some((used) => used.input.length > 0) &&
        inB.some((o) => pathKey(o.path) === pathKey(r.path)),
    );
    const affordable = MAX_EVAL_MS / Math.max(this.msEach * this.tried.length, 1);
    for (const rule of shared.slice(0, Math.min(MAX_BEHIND, Math.floor(affordable)))) {
      const docs = this.tried.map((t) => t.doc);
      const answers = await this.evaluate(docs, dataRef(rule.path)).catch((e: unknown) => {
        // More than one process may print, for instance: the query itself is answered.
        if (e instanceof Failure && e.result.aborted !== true) return undefined;
        throw e;
      });
      if (answers === undefined) continue;
      const { a, b } = answers;
      const inputs = this.tried
        .filter((_, i) => agree({ a: a[i]!, b: b[i]! }) === false)
        .map((t) => t.doc)
        .sort((x, y) => JSON.stringify(x).length - JSON.stringify(y).length);
      if (inputs.length === 0) continue;
      const request = { ...this.request, inputs: inputs.slice(0, 1), maxDifferences: 1 };
      const inner = new Search(this.opa, request, rule.path, this.prepared, this.signal);
      const { ref, differences } = await inner.run();
      const [difference] = differences;
      if (difference === undefined) continue;
      delete difference.from;
      return { ref, differing: inputs.length, difference };
    }
    return undefined;
  }
}

/**
 * The findings without the ones that say what a smaller one said: the same
 * two answers, where the answers tell what was lost, or where one of the
 * changes takes away an object with the field of the other in it.
 */
function distinct(groups: readonly Group[]): Group[] {
  const isTelling = ({ a, b }: Found): boolean =>
    [a, b].some((o) => o.kind === 'value' && isContainer(o.value) && o.key.length > 2);
  const kept: Group[] = [];
  for (const group of groups) {
    const path = group.found.before?.path;
    const same = kept.find((k) => {
      const { a, b, before } = k.found;
      if (!sameOutcome(a, group.found.a) || !sameOutcome(b, group.found.b)) return false;
      if (isTelling(k.found)) return true;
      if (path === undefined || before === undefined) return false;
      return startsWith(path, before.path) || startsWith(before.path, path);
    });
    if (same === undefined) kept.push({ ...group });
    else {
      const { found, tried, weight } = group;
      // The change that says more about the cause explains them both.
      if (weight > same.weight) Object.assign(same, { found, tried, weight });
      same.count += group.count;
    }
  }
  return kept;
}

function described({ doc, before, a, b }: Found, { tried, effect, count }: Group): InputDifference {
  const change =
    before &&
    describeChange(before.path, valueAt(before.doc, before.path), valueAt(doc, before.path));
  return {
    ...(change !== undefined ? { change } : {}),
    ...(tried.from !== undefined ? { from: tried.from } : {}),
    input: doc,
    a,
    b,
    effect,
    count,
  };
}

/** Inputs that meet the conditions of each definition behind the query, both sides in turn. */
function* builtInputs(
  sides: ReadonlyArray<{ shape: PolicyShape; rules: readonly RuleShape[] }>,
  data: Record<string, unknown>,
): Iterable<unknown> {
  const variants = Object.keys(data).length > 0 ? DATA_VARIANTS : 1;
  let live = sides.map(({ shape, rules }) =>
    (function* () {
      const cases = rules
        .filter((r) => r.kind !== 'function')
        .flatMap((r) =>
          r.clauses.filter((c) => !c.isDefault).map((clause) => shape.conditions(r, clause)),
        );
      // The first way to meet every definition before the second way to meet any.
      for (let way = 0; way < Math.max(0, ...cases.map((c) => c.length)); way++) {
        for (let variant = 0; variant < variants; variant++) {
          for (const tests of cases) {
            const wanted = tests[way];
            if (wanted !== undefined) yield buildCase(wanted, shape, { data, variant }).input;
          }
        }
      }
    })(),
  );
  while (live.length > 0) {
    const still: typeof live = [];
    for (const queue of live) {
      const next = queue.next();
      if (next.done === true) continue;
      yield next.value;
      still.push(queue);
    }
    live = still;
  }
}

/**
 * Take out of each input whatever the difference does not need: both sides
 * keep giving what they gave, and where a change explains the difference the
 * input without that change still gets one answer from both.
 */
async function cutDown(
  differences: readonly Found[],
  evaluate: (docs: readonly unknown[]) => Promise<Answers>,
): Promise<Found[]> {
  const out = [...differences];
  for (let round = 0; round < 2; round++) {
    const large = out.filter((d) => JSON.stringify(d.doc).length > SMALL_INPUT);
    if (large.length === 0) break;

    /** Which of these ways to cut each input keep its difference. */
    const holding = async (ways: JsonPath[][][]): Promise<boolean[][]> => {
      const docs: unknown[] = [];
      const plan = large.map(({ doc, before }, i) =>
        ways[i]!.map((paths) => ({
          at: docs.push(without(doc, paths)) - 1,
          before: before && docs.push(without(before.doc, paths)) - 1,
        })),
      );
      if (docs.length === 0) return plan.map(() => []);
      const { a, b } = await evaluate(docs);
      return plan.map((cuts, i) =>
        cuts.map(
          ({ at, before }) =>
            sameOutcome(a[at]!, large[i]!.a) &&
            sameOutcome(b[at]!, large[i]!.b) &&
            (before === undefined || sameOutcome(a[before]!, b[before]!)),
        ),
      );
    };

    const single = large.map((d) => removable(d.doc, d.before?.path));
    const holds = await holding(single.map((paths) => paths.map((p) => [p])));
    // What is inside a part that goes, goes with it.
    const parts = single.map((paths, i) => {
      const ok = paths.filter((_, n) => holds[i]![n]);
      return ok.filter((p) => !ok.some((q) => q.length < p.length && startsWith(p, q)));
    });
    // Each can go alone; how many can go together?
    const together = await holding(parts.map((p) => p.map((_, n) => p.slice(0, n + 1))));
    let changed = false;
    large.forEach((d, i) => {
      const most = together[i]!.lastIndexOf(true);
      if (most === -1) return;
      const paths = parts[i]!.slice(0, most + 1);
      const { doc, before } = d;
      changed = true;
      out[out.indexOf(d)] = {
        ...d,
        doc: without(doc, paths),
        ...(before && { before: { ...before, doc: without(before.doc, paths) } }),
      };
    });
    if (!changed) break;
  }
  return out;
}
