import { describe, expect, it } from 'vitest';

import { ExactNumber } from '../../../src/lib/json-numbers.js';
import { ABSENT, renderPath, valueAt, withValueAt } from '../../../src/lib/json-paths.js';

describe('withValueAt', () => {
  const doc = { user: { roles: ['a', 'b'], id: 1 }, ok: true };

  it('sets, creates what is missing on the way, and leaves the original alone', () => {
    expect(withValueAt(doc, ['user', 'roles', 1], 'c')).toEqual({
      user: { roles: ['a', 'c'], id: 1 },
      ok: true,
    });
    expect(withValueAt({}, ['a', 0, 'b'], 1)).toEqual({ a: [{ b: 1 }] });
    expect(withValueAt({}, ['a', 2], 1)).toEqual({ a: [null, null, 1] });
    expect(doc).toEqual({ user: { roles: ['a', 'b'], id: 1 }, ok: true });
  });

  it('does not fill a list up to an index far away', () => {
    expect(withValueAt({}, ['items', 3], 1)).toEqual({ items: [null, null, null, 1] });
    expect(withValueAt({ a: 1 }, ['items', 30_000_000, 'name'], 'x')).toEqual({ a: 1 });
  });

  it('drops a key and takes an element out of a list', () => {
    expect(withValueAt(doc, ['user', 'id'], ABSENT)).toEqual({
      user: { roles: ['a', 'b'] },
      ok: true,
    });
    expect(withValueAt(doc, ['user', 'roles', 0], ABSENT)).toEqual({
      user: { roles: ['b'], id: 1 },
      ok: true,
    });
    // Nothing there to drop: nothing is created on the way either.
    expect(withValueAt(doc, ['team', 'id'], ABSENT)).toBe(doc);
  });

  it('treats __proto__ as a key like any other', () => {
    const out = withValueAt({}, ['__proto__', 'admin'], true);
    expect(JSON.stringify(out)).toBe('{"__proto__":{"admin":true}}');
    expect(({} as Record<string, unknown>)['admin']).toBeUndefined();
    expect(valueAt({}, ['constructor'])).toBe(ABSENT);
  });

  it('takes a number a double does not hold as one value', () => {
    const big = new ExactNumber('9007199254740993');
    expect(valueAt({ n: big }, ['n', 'x'])).toBe(ABSENT);
    expect(JSON.stringify(withValueAt({ n: big }, ['m'], 1))).toBe('{"n":9007199254740993,"m":1}');
  });
});

it('renders a path the way Rego spells it', () => {
  expect(renderPath('input', ['a', 'b-c', 0, 'if'])).toBe('input.a["b-c"][0]["if"]');
});
