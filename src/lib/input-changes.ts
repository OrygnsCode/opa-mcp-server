/**
 * The single changes worth making to an input when looking for one that a
 * policy treats differently: a field it reads goes missing, becomes null,
 * takes another type, is emptied, or takes a value next to a constant the
 * policy compares it with.
 */
import { edgesOf } from './cidr.js';
import { literalValue, shifted, valuesIn } from './input-cases.js';
import {
  ANY,
  pathKey,
  type DocPath,
  type PathTest,
  type PolicyShape,
  type RuleShape,
  type ScalarType,
} from './input-shape.js';
import { isExactNumber } from './json-numbers.js';
import {
  ABSENT,
  isContainer,
  isPlainObject,
  renderPath,
  valueAt,
  type JsonPath,
} from './json-paths.js';

/** Values taken from loaded data for one place. */
const MAX_FROM_DATA = 6;

/** The fields the rules read, and the objects and lists on the way to them. */
export function fieldsOf(
  shapes: ReadonlyArray<{ shape: PolicyShape; rules: readonly RuleShape[] }>,
): Field[] {
  const fields = new Map<string, Field>();
  const add = (path: DocPath, isParent: boolean): void => {
    const key = pathKey(path);
    const known = fields.get(key);
    if (known !== undefined) known.isParent &&= isParent;
    else fields.set(key, { path, tests: [], disputed: false, types: new Set(), isParent });
  };
  for (const { rules } of shapes) {
    for (const path of rules.flatMap((r) => r.input)) add(path, false);
  }
  for (const { path } of [...fields.values()]) {
    for (let n = path.length - 1; n > 1; n--) add(path.slice(0, n), true);
  }
  for (const [key, field] of fields) {
    // The places it is compared with differ in name only when a rule is moved.
    const asked = shapes.map(({ shape }) =>
      [...new Set((shape.tests.get(key) ?? []).map((t) => JSON.stringify({ ...t, path: null })))]
        .sort()
        .join(),
    );
    field.disputed = asked.length > 1 && asked[0] !== asked[1];
    for (const { shape } of shapes) {
      field.tests.push(...(shape.tests.get(key) ?? []));
      for (const t of shape.types.get(key) ?? []) field.types.add(t);
    }
  }
  return [...fields.values()];
}

export interface Field {
  path: DocPath;
  tests: PathTest[];
  /** The two sides do not test it alike, so it is where a difference most likely comes from. */
  disputed: boolean;
  types: Set<ScalarType>;
  /** Only passed through on the way to a field that is read. */
  isParent: boolean;
}

export interface Change {
  path: JsonPath;
  value: unknown;
  kind: string;
}

/** The order the kinds are tried in, the ones that find most first. */
const KINDS = [
  'field missing',
  'value from the policies',
  'null',
  'other type',
  'empty',
  'other value',
  'list element added',
] as const;

/** Where a field sits in this input: every element for `[_]`, up to two. */
export function places(doc: unknown, path: DocPath): JsonPath[] {
  let found: JsonPath[] = [[]];
  for (const segment of path.slice(1)) {
    found = found.flatMap((at): JsonPath[] => {
      if (typeof segment === 'number') return [[...at, segment]];
      if (segment !== null && segment !== ANY) return [[...at, segment]];
      const here = valueAt(doc, at);
      if (Array.isArray(here) && here.length > 0) {
        return here.slice(0, 2).map((_, i) => [...at, i]);
      }
      if (isPlainObject(here) && Object.keys(here).length > 0) {
        return Object.keys(here)
          .slice(0, 2)
          .map((k) => [...at, k]);
      }
      return [[...at, segment === null ? 0 : 'some-key']];
    });
  }
  return found;
}

/** A wish for a list or string of this length, for a test on `count(...)`. */
class Length {
  constructor(readonly length: number) {}

  /** `value` cut or filled up to the length. */
  applyTo(value: unknown): unknown {
    const { length } = this;
    if (typeof value === 'string') return value.slice(0, length).padEnd(length, 'x');
    const have: unknown[] = Array.isArray(value) ? (value as unknown[]) : [];
    return Array.from({ length }, (_, i) => have[i] ?? have[0] ?? 'x');
  }
}

/** Values next to what the policies compare a field with. */
function* boundaries(field: Field, doc: unknown, data: unknown): Iterable<unknown> {
  for (const { op, values, other, count, converted } of field.tests) {
    for (const literal of values ?? []) {
      const value = literalValue(literal);
      if (value === undefined) continue;
      const text = typeof value === 'string' ? value : '';
      if (count === true) {
        const n = Number(value);
        if (Number.isInteger(n) && n < 50) {
          for (const length of [n - 1, n, n + 1]) if (length >= 0) yield new Length(length);
        }
      } else if (op === 'startswith') yield* [value, `${text}x`];
      else if (op === 'endswith' || op === 'contains') yield* [value, `x${text}`];
      else if (op === 'inside') yield* edgesOf(value);
      else {
        yield value;
        if (literal.type === 'number') yield* [shifted(value, -1), shifted(value, 1)];
        if (literal.type === 'boolean') yield value !== true;
        if (converted === true && typeof value === 'string') {
          yield* [value.toUpperCase(), value.toLowerCase(), ` ${value} `];
        }
      }
    }
    if (op === 'truthy') yield* [true, false];
    if (other?.[0] === 'input' && count !== true) {
      const at = places(doc, other)[0]!;
      const value = valueAt(doc, at);
      if (value !== ABSENT) yield value;
    } else if (other !== undefined && count !== true) {
      for (const value of valuesIn(data, other, MAX_FROM_DATA)) {
        if (op === 'inside') {
          yield* edgesOf(value);
          continue;
        }
        yield value;
        if (op !== 'equal' && op !== 'neq') yield* [shifted(value, -1), shifted(value, 1)];
      }
    }
  }
}

function otherTypes(value: unknown, types: Set<ScalarType>): unknown[] {
  if (typeof value === 'boolean') return [String(value), 1];
  if (typeof value === 'number' || isExactNumber(value)) return [String(value)];
  if (typeof value === 'string') {
    const n = value.trim() === '' ? NaN : Number(value);
    return [[value], Number.isNaN(n) ? 1 : n];
  }
  if (Array.isArray(value)) {
    const first: unknown = value[0];
    return [first === undefined || isContainer(first) ? 'x' : first];
  }
  if (isContainer(value)) return ['x', [value]];
  // Absent or null: a value of the type the policies show, or a string.
  if (types.has('boolean')) return [true, false, 'false'];
  if (types.has('number')) return [1, '1'];
  if (types.has('array')) return [['x']];
  return ['x'];
}

function emptied(value: unknown): unknown {
  if (typeof value === 'string') return '';
  if (Array.isArray(value)) return [];
  return isPlainObject(value) ? {} : ABSENT;
}

/**
 * How many levels of a place are not in this input yet; undefined when
 * something that is no object or list is in the way, where a change to the
 * place would be a change to that as well.
 */
function levelsMissing(doc: unknown, path: JsonPath): number | undefined {
  let n = 0;
  while (n < path.length && valueAt(doc, path.slice(0, path.length - n)) === ABSENT) n++;
  const parent = n === 0 ? doc : valueAt(doc, path.slice(0, path.length - n));
  return n === 0 || isContainer(parent) ? n : undefined;
}

function* changesOf(
  kind: (typeof KINDS)[number],
  { field, path }: { field: Field; path: JsonPath },
  doc: unknown,
  data: unknown,
): Iterable<Change> {
  const value = valueAt(doc, path);
  // An object on the way to a field is only taken away or emptied: what is in
  // it has its own turn.
  if (field.isParent && (value === ABSENT || !['field missing', 'null', 'empty'].includes(kind))) {
    return;
  }
  switch (kind) {
    case 'field missing':
      if (value !== ABSENT) yield { path, value: ABSENT, kind };
      return;
    case 'value from the policies':
      for (const v of boundaries(field, doc, data)) {
        if (v === undefined) continue;
        yield { path, value: v instanceof Length ? v.applyTo(value) : v, kind };
      }
      return;
    case 'null':
      yield { path, value: null, kind };
      return;
    case 'other type':
      for (const v of otherTypes(value, field.types)) yield { path, value: v, kind };
      return;
    case 'empty':
      if (isContainer(value) || typeof value === 'string') {
        yield { path, value: emptied(value), kind };
      }
      return;
    case 'other value':
      if (typeof value === 'string') yield { path, value: 'other-value', kind };
      return;
    case 'list element added':
      if (Array.isArray(value)) {
        const first: unknown = value[0];
        const extra = isPlainObject(first) ? [{}, first] : ['other-value'];
        for (const v of extra) yield { path: [...path, value.length], value: v, kind };
      }
  }
}

/**
 * How far a field may be from what an input holds to be changed in it, tried
 * in this order over all inputs: a policy that reads a Pod and a CronJob has as
 * many paths for the one as for the other, and an input is only one of them.
 */
export const DISTANCES = [
  [0, 1],
  [2, 3],
  [4, Infinity],
] as const;

/** Every single change worth making to an input, to fields at that distance. */
export function* changesTo(
  doc: unknown,
  fields: readonly Field[],
  [from, to]: (typeof DISTANCES)[number],
  data: unknown,
): Iterable<Change> {
  const near = fields.flatMap((field) =>
    places(doc, field.path)
      .map((path) => ({ field, path }))
      .filter(({ path }) => {
        const away = levelsMissing(doc, path);
        return away !== undefined && away >= from && away <= to;
      }),
  );
  for (const kind of KINDS) {
    for (const place of near) yield* changesOf(kind, place, doc, data);
  }
}

const shortened = (text: string): string => (text.length > 80 ? `${text.slice(0, 77)}...` : text);

/** `without input.x`, `input.x = 3 (was 2)`. */
export function describeChange(path: JsonPath, before: unknown, after: unknown): string {
  const place = renderPath('input', path);
  if (after === ABSENT) return `without ${place}`;
  const now = `${place} = ${shortened(JSON.stringify(after))}`;
  return before === ABSENT ? now : `${now} (was ${shortened(JSON.stringify(before))})`;
}
