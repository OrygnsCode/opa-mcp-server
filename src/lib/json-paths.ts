/**
 * Reading and changing one place in a JSON document. A change returns a new
 * document and leaves the original as it was, since the same input is the
 * start of many.
 */
import { isExactNumber } from './json-numbers.js';
import { keySegment } from './rego-names.js';

export type JsonPath = Array<string | number>;

/** Most elements added to an array so that one further on can be set. */
const MAX_FILL = 1000;

/** What a place holds when there is nothing there, which `null` is not. */
export const ABSENT = Symbol('absent');

export const isContainer = (value: unknown): value is object =>
  typeof value === 'object' && value !== null && !isExactNumber(value);

export const isPlainObject = (value: unknown): value is Record<string, unknown> =>
  isContainer(value) && !Array.isArray(value);

/** Whether `path` is at or below `prefix`. */
export const startsWith = (path: JsonPath, prefix: JsonPath): boolean =>
  prefix.every((key, i) => key === path[i]);

export function valueAt(doc: unknown, path: JsonPath): unknown {
  let at = doc;
  for (const key of path) {
    if (!isContainer(at) || !Object.hasOwn(at, key)) return ABSENT;
    at = (at as Record<string | number, unknown>)[key];
  }
  return at;
}

/**
 * `doc` with `value` at `path`, or with nothing there for `ABSENT`: a key is
 * dropped, an element of an array is taken out. Objects and arrays missing on
 * the way are created, and anything else in the way is replaced. An element
 * far past the end of an array is not added: `input.items[30000000]` in a
 * policy would take gigabytes.
 */
export function withValueAt(doc: unknown, path: JsonPath, value: unknown): unknown {
  const [key, ...rest] = path;
  if (key === undefined) return value;
  if (value === ABSENT && valueAt(doc, path) === ABSENT) return doc;
  const old = valueAt(doc, [key]);
  const next = withValueAt(old === ABSENT ? undefined : old, rest, value);
  if (typeof key === 'number' && !isPlainObject(doc)) {
    const length = Array.isArray(doc) ? doc.length : 0;
    if (next !== ABSENT && key > length + MAX_FILL) return doc;
    const array: unknown[] = Array.isArray(doc) ? [...(doc as unknown[])] : [];
    if (next === ABSENT) array.splice(key, 1);
    else {
      while (array.length < key) array.push(null);
      array[key] = next;
    }
    return array;
  }
  const from = isPlainObject(doc) ? doc : {};
  if (next !== ABSENT) return { ...from, [key]: next };
  return Object.fromEntries(Object.entries(from).filter(([name]) => name !== String(key)));
}

/** `input.user["a-b"][0]`. */
export function renderPath(root: string, path: JsonPath): string {
  return root + path.map((s) => (typeof s === 'number' ? `[${s}]` : keySegment(s))).join('');
}
