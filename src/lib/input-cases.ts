/**
 * An input, and the data it is checked against, that meets a list of
 * conditions: `input.user.role == "admin"` gives `{"user":{"role":"admin"}}`.
 *
 * What the conditions leave open is filled with something recognisable
 * (`"some-name"`), and places a policy compares with each other get the same
 * value. It is a guess at what makes a clause hold, not a solver: whoever
 * uses the result runs OPA on it.
 */
import { edgesOf, isInside } from './cidr.js';
import { ExactNumber, isExactNumber } from './json-numbers.js';
import { ABSENT, isPlainObject, valueAt, withValueAt, type JsonPath } from './json-paths.js';
import {
  ANY,
  KEY,
  pathKey,
  type DocPath,
  type PathTest,
  type PolicyShape,
  type Segment,
  type TestOp,
} from './input-shape.js';
import type { AstTerm } from './rego-names.js';

export interface BuiltCase {
  input: unknown;
  /** The base data the clause reads, for a `with data.x as` or a `--data` file. */
  data: Record<string, unknown>;
}

type Hints = Pick<PolicyShape, 'types' | 'samples'>;

/** A constant of the policy as JSON, its number exact; undefined when it is not JSON. */
export function literalValue(term: AstTerm): unknown {
  const { type, value } = term;
  switch (type) {
    case 'null':
      return null;
    case 'string':
    case 'boolean':
      return value;
    case 'number': {
      if (typeof value === 'number') return value;
      const exact = (value as { exactNumber?: string } | null)?.exactNumber;
      return exact === undefined ? undefined : new ExactNumber(exact);
    }
    case 'array':
      return (value as AstTerm[]).map(literalValue);
    case 'object':
      return Object.fromEntries(
        (value as Array<[AstTerm, AstTerm]>).map(([k, v]) => [String(k.value), literalValue(v)]),
      );
    default:
      return undefined;
  }
}

/** `n + by`, exact for an integer of any size; undefined for anything not a number. */
export function shifted(n: unknown, by: 1 | -1): unknown {
  if (typeof n === 'number') return n + by;
  if (!isExactNumber(n) || !/^-?\d+$/.test(String(n))) return undefined;
  return new ExactNumber(String(BigInt(String(n)) + BigInt(by)));
}

/** Tests between two places that say nothing of which is the larger. */
const UNORDERED: ReadonlySet<TestOp> = new Set(['neq', 'inside', 'outside']);

const OPPOSITE: Partial<Record<TestOp, TestOp>> = {
  equal: 'neq',
  neq: 'equal',
  lt: 'gte',
  lte: 'gt',
  gt: 'lte',
  gte: 'lt',
  inside: 'outside',
  outside: 'inside',
};

const same = (a: unknown, b: unknown): boolean => JSON.stringify(a) === JSON.stringify(b);

function meets(value: unknown, op: TestOp, against: readonly unknown[]): boolean {
  switch (op) {
    case 'equal':
      return against.some((v) => same(value, v));
    case 'neq':
      return !against.some((v) => same(value, v));
    case 'lt':
    case 'lte':
    case 'gt':
    case 'gte': {
      const [a, b] = [Number(value), Number(against[0])];
      if (typeof value === 'string' || Number.isNaN(a) || Number.isNaN(b)) return true;
      if (op === 'lt') return a < b;
      if (op === 'lte') return a <= b;
      return op === 'gt' ? a > b : a >= b;
    }
    case 'startswith':
      return against.some((v) => String(value).startsWith(String(v)));
    case 'endswith':
      return against.some((v) => String(value).endsWith(String(v)));
    case 'contains':
      return against.some((v) => String(value).includes(String(v)));
    case 'inside':
      return against.some((v) => isInside(value, v) !== false);
    case 'outside':
      return against.every((v) => isInside(value, v) !== true);
    case 'truthy':
      return value !== false;
    case 'present':
      return true;
  }
}

/** Places that have to hold one value, because the policy compares them for equality. */
interface Group {
  paths: DocPath[];
  tests: Array<{ op: TestOp; against: unknown[]; other?: DocPath }>;
  /** Compared for order with another place, so most likely a number. */
  ordered?: boolean;
  value?: unknown;
}

const exactKey = (path: DocPath): string => JSON.stringify(path);

/** What to call a place nothing is known about: its last name, or its parent's. */
function placeholder(paths: readonly DocPath[]): string {
  const first =
    paths.find((p) => p[0] === 'input') ?? paths.find((p) => p.at(-1) !== KEY) ?? paths[0]!;
  const names = first.filter((s) => typeof s === 'string' && s !== ANY && s !== KEY);
  const name = String(names.at(-1));
  return first.at(-1) === KEY ? `some-${name}-key` : `some-${name}`;
}

/** The candidates for a group's value, the most telling first. */
function* candidates(group: Group, hints: Hints): Iterable<unknown> {
  const hinted = (map: Map<string, Set<string>>): Set<string> =>
    new Set(group.paths.flatMap((p) => [...(map.get(pathKey(p)) ?? [])]));
  const text = (op: TestOp): string => {
    const found = group.tests.find((t) => t.op === op);
    return found === undefined ? '' : String(found.against[0]);
  };

  for (const t of group.tests) if (t.op === 'equal') yield* t.against;
  for (const t of group.tests) {
    if (!['lt', 'lte', 'gt', 'gte'].includes(t.op)) continue;
    for (const v of t.against) {
      yield v;
      yield shifted(v, 1);
      yield shifted(v, -1);
    }
  }
  for (const t of group.tests) {
    if (t.op === 'inside' || t.op === 'outside') yield* t.against.flatMap(edgesOf);
  }
  const [prefix, middle, suffix] = [text('startswith'), text('contains'), text('endswith')];
  if (prefix + middle + suffix !== '') yield `${prefix}${middle || 'x'}${suffix}`;

  const types = hinted(hints.types);
  if (types.has('boolean')) yield* [true, false];
  if (types.has('number') || (types.size === 0 && group.ordered)) yield* [1, 0, 2];
  if (types.has('array')) yield [];
  if (types.has('object')) yield {};
  for (const p of group.paths) {
    const sample = hints.samples.get(pathKey(p));
    if (sample !== undefined) yield sample;
  }
  if (types.size === 0 && group.tests.some((t) => t.op === 'truthy')) yield true;
  const name = placeholder(group.paths);
  yield name;
  yield `${name}-2`;
}

function choose(group: Group, hints: Hints): unknown {
  let first: unknown;
  for (const value of candidates(group, hints)) {
    if (value === undefined) continue;
    first ??= value;
    if (group.tests.every((t) => t.other !== undefined || meets(value, t.op, t.against))) {
      return value;
    }
  }
  return first;
}

// ─── Loaded data ──────────────────────────────────────────────────────────────

/** Bounds on the search for data that fits: keys tried in one container, and steps in all. */
const MAX_KEYS = 50;
const MAX_STEPS = 5000;

const isOpen = (segment: Segment | undefined): boolean => segment === null || segment === ANY;

/** Values the loaded data has at a place, over every element, up to `limit` different ones. */
export function valuesIn(data: unknown, path: DocPath, limit: number): unknown[] {
  const found = new Map<string, unknown>();
  const visit = (value: unknown, i: number): void => {
    if (found.size >= limit || value === ABSENT) return;
    if (i === path.length) {
      if (value !== undefined) found.set(JSON.stringify(value), value);
      return;
    }
    const segment = path[i]!;
    if (segment === KEY) for (const key of keysIn(value)) visit(key, i + 1);
    else if (isOpen(segment)) for (const key of keysIn(value)) visit(valueAt(value, [key]), i + 1);
    else visit(valueAt(value, [segment]), i + 1);
  };
  visit(data, 1);
  return [...found.values()];
}

function keysIn(value: unknown): Array<string | number> {
  if (Array.isArray(value)) return value.slice(0, MAX_KEYS).map((_, i) => i);
  return isPlainObject(value) ? Object.keys(value).slice(0, MAX_KEYS) : [];
}

/**
 * Entries of the loaded data that fit together: the grant whose scope is
 * `team`, a binding whose role that grant is filed under. Each open step of
 * the paths is given one key, the same wherever the path is used, so that
 * every condition on data holds; the values found are what the input has to
 * match. `variant` asks for another fit. Undefined when there is none.
 */
function fitData(
  groups: readonly Group[],
  data: unknown,
  variant: number,
): Map<Group, unknown> | undefined {
  const isData = (p: DocPath): boolean => p[0] === 'data';
  const open = new Map<string, DocPath>();
  for (const path of groups.flatMap((g) => g.paths.filter(isData))) {
    path.forEach((segment, i) => {
      if (!isOpen(segment) && segment !== KEY) return;
      const prefix = [...path.slice(0, i), segment === KEY ? ANY : segment];
      open.set(exactKey(prefix), prefix);
    });
  }
  const steps = [...open.values()].sort((a, b) => a.length - b.length);
  const chosen = new Map<string, string | number>();

  /** The value at a place, or undefined while a step of it has no key yet. */
  const resolve = (path: DocPath): { value: unknown } | undefined => {
    let value = data;
    for (let i = 1; i < path.length; i++) {
      const segment = path[i]!;
      let key: string | number;
      if (typeof segment === 'number' || (segment !== null && segment !== ANY && segment !== KEY)) {
        key = segment;
      } else {
        const step = [...path.slice(0, i), segment === KEY ? ANY : segment];
        const picked = chosen.get(exactKey(step));
        if (picked === undefined) return undefined;
        if (segment === KEY) return { value: picked };
        key = picked;
      }
      value = valueAt(value, [key]);
    }
    return { value };
  };
  const fits = (group: Group): boolean => {
    const values = group.paths.filter(isData).flatMap((p) => resolve(p) ?? []);
    return values.every(
      ({ value }) =>
        value !== ABSENT &&
        same(value, values[0]!.value) &&
        group.tests.every((t) => t.other !== undefined || meets(value, t.op, t.against)),
    );
  };

  let left = MAX_STEPS;
  let skip = variant;
  let last: Map<Group, unknown> | undefined;
  const search = (n: number): boolean => {
    if (--left < 0 || !groups.every(fits)) return false;
    const step = steps[n];
    if (step === undefined) {
      last = new Map();
      for (const group of groups) {
        const path = group.paths.find(isData);
        if (path !== undefined) last.set(group, resolve(path)!.value);
      }
      return skip-- === 0;
    }
    for (const key of keysIn(resolve(step.slice(0, -1))?.value)) {
      chosen.set(exactKey(step), key);
      if (search(n + 1)) return true;
    }
    chosen.delete(exactKey(step));
    return false;
  };
  search(0);
  return last;
}

// ─── Building ─────────────────────────────────────────────────────────────────

export function buildCase(
  tests: readonly PathTest[],
  hints: Hints,
  /** The base data loaded with the policy, for the input to fit; `variant` picks another entry of it. */
  loaded?: { data: unknown; variant: number },
): BuiltCase {
  const groups = new Map<string, Group>();
  const groupOf = (path: DocPath): Group => {
    const key = exactKey(path);
    let group = groups.get(key);
    if (group === undefined) groups.set(key, (group = { paths: [path], tests: [] }));
    return group;
  };
  const elements = new Map<string, unknown[]>();
  const lengths: Array<{ path: DocPath; op: TestOp; against: unknown }> = [];

  for (const { path, op: asked, values, other, negated, count } of tests) {
    const op = negated === true ? OPPOSITE[asked] : asked;
    // What has to be missing, or must not start with something, needs nothing here.
    if (op === undefined || (negated === true && (asked === 'truthy' || asked === 'present'))) {
      continue;
    }
    const against = (values ?? []).map(literalValue).filter((v) => v !== undefined);
    if (count === true) {
      if (against.length > 0) lengths.push({ path, op, against: against[0] });
      continue;
    }
    const group = groupOf(path);
    if (other === undefined) {
      group.tests.push({ op, against });
      // `"read" in input.scopes; "write" in input.scopes` asks for two elements.
      if (op === 'equal' && path.at(-1) === null && against.length > 0) {
        const key = exactKey(path);
        const wanted = elements.get(key) ?? [];
        if (!against.some((v) => wanted.some((w) => same(v, w)))) wanted.push(against[0]);
        elements.set(key, wanted);
      }
    } else if (op === 'equal') {
      const joined = groupOf(other);
      if (joined !== group) {
        group.paths.push(...joined.paths);
        group.tests.push(...joined.tests);
        group.ordered ||= joined.ordered;
        for (const p of joined.paths) groups.set(exactKey(p), group);
      }
    } else {
      if (!UNORDERED.has(op)) groupOf(other).ordered = group.ordered = true;
      group.tests.push({ op, against: [], other });
    }
  }

  // A place compared with another (`input.expires > input.now`) is settled after it.
  const all = [...new Set(groups.values())];
  const given = loaded && fitData(all, loaded.data, loaded.variant);
  for (const [group, value] of given ?? []) group.value = value;
  const related = (g: Group): boolean => g.tests.some((t) => t.other !== undefined);
  for (const group of [...all.filter((g) => !related(g)), ...all.filter(related)]) {
    group.tests = group.tests.map((t) => {
      const value = t.other === undefined ? undefined : groups.get(exactKey(t.other))?.value;
      if (value === undefined) return t;
      const ordered = !UNORDERED.has(t.op) && typeof value !== 'number' && !isExactNumber(value);
      return ordered ? t : { op: t.op, against: [value] };
    });
    if (given?.has(group) !== true) group.value = choose(group, hints);
  }

  // Shorter paths first, so an object is made before what goes into it.
  const placed = [...groups.entries()]
    .map(([key, group]) => ({ key, path: JSON.parse(key) as DocPath, group }))
    .filter(({ path }) => path.at(-1) !== KEY)
    .sort(
      (a, b) =>
        a.path.length - b.path.length || Number(a.path.at(-1) ?? 0) - Number(b.path.at(-1) ?? 0),
    );
  let docs: unknown = { input: {}, data: {} };

  /** Where a path is in this case: a computed key takes the value of what computes it. */
  const locate = (path: DocPath): JsonPath => {
    const at: JsonPath = [];
    path.forEach((segment: Segment, i) => {
      if (segment === null) at.push(0);
      else if (segment !== ANY) at.push(segment);
      else {
        const key = groups.get(exactKey([...path.slice(0, i), KEY]))?.value;
        if (typeof key === 'string') at.push(key);
        else if (typeof key === 'number') at.push(0);
        else at.push(Array.isArray(valueAt(docs, at)) ? 0 : placeholder([path.slice(0, i + 1)]));
      }
    });
    return at;
  };

  /** Places the conditions read something below, missing or not, and what that makes them. */
  const below = new Map<string, 'list' | 'object'>();
  for (const path of tests.flatMap((t) => (t.other === undefined ? [t.path] : [t.path, t.other]))) {
    path.forEach((segment, i) => {
      if (i === 0) return;
      const isList = segment === null || typeof segment === 'number';
      const key = exactKey(path.slice(0, i));
      if (!isList || !below.has(key)) below.set(key, isList ? 'list' : 'object');
    });
  }

  for (const { key, path, group } of placed) {
    const at = locate(path);
    const wanted = elements.get(key);
    if (wanted !== undefined && wanted.length > 1) {
      docs = withValueAt(docs, at.slice(0, -1), wanted);
      continue;
    }
    const isWhole = group.tests.some((t) => t.op === 'equal' && t.against.length > 0);
    const inside = below.get(key);
    if (inside !== undefined && !isWhole) {
      // What is read below it follows, or has to be missing; either way it is
      // an object or a list.
      docs = withValueAt(docs, at, inside === 'list' ? [] : {});
    } else docs = withValueAt(docs, at, group.value);
  }

  for (const { path, op, against } of lengths) {
    const length = [against, shifted(against, 1), shifted(against, -1)].find(
      (n): n is number => typeof n === 'number' && n >= 0 && meets(n, op, [against]),
    );
    // A policy that wants more than this is not going to be shown it.
    if (length === undefined || length > 100) continue;
    const at = locate(path);
    const current = valueAt(docs, at);
    if (typeof current === 'string' && hints.types.get(pathKey(path))?.has('string')) {
      docs = withValueAt(docs, at, 'x'.repeat(length));
    } else {
      const have = Array.isArray(current) ? (current as unknown[]) : [];
      const more = Array.from({ length: Math.max(0, length - have.length) }, (_, i) =>
        isPlainObject(have[0]) ? have[0] : `${placeholder([path])}-${i + 1}`,
      );
      docs = withValueAt(docs, at, [...have, ...more].slice(0, length));
    }
  }

  const { input, data } = docs as { input: unknown; data: Record<string, unknown> };
  return { input: input === ABSENT ? {} : input, data };
}
