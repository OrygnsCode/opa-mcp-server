import { describe, expect, it } from 'vitest';

import type { Outcome } from '../../../src/lib/eval-inputs.js';
import { effectOf } from '../../../src/lib/explore-inputs.js';
import {
  DISTANCES,
  changesTo,
  describeChange,
  type Field,
} from '../../../src/lib/input-changes.js';
import { ANY, verdictOf, type DocPath, type PathTest } from '../../../src/lib/input-shape.js';
import { ABSENT, withValueAt } from '../../../src/lib/json-paths.js';

const field = (path: DocPath, tests: Array<Omit<PathTest, 'path'>> = [], extra = {}): Field => ({
  ...{ path: ['input', ...path], tests: tests.map((t) => ({ path: ['input', ...path], ...t })) },
  ...{ disputed: false, types: new Set(), isParent: false },
  ...extra,
});

/** Every input one change away, as `kind: json`. */
const changed = (doc: unknown, fields: Field[], data: unknown = {}): string[] =>
  DISTANCES.flatMap((d) => [...changesTo(doc, fields, d, data)]).map(
    ({ path, value, kind }) => `${kind}: ${JSON.stringify(withValueAt(doc, path, value))}`,
  );

describe('changesTo', () => {
  it('takes a number to both sides of what it is compared with', () => {
    const level = field(['level'], [{ op: 'lt', values: [{ type: 'number', value: 4 }] }]);
    expect(changed({ level: 1 }, [level])).toEqual([
      'field missing: {}',
      'value from the policies: {"level":4}',
      'value from the policies: {"level":3}',
      'value from the policies: {"level":5}',
      'null: {"level":null}',
      'other type: {"level":"1"}',
    ]);
  });

  it('changes every element there is, and adds one', () => {
    const ok = field(['cs', null, 'ok'], [{ op: 'truthy' }]);
    const parent = field(['cs'], [], { isParent: true });
    const all = changed({ cs: [{ ok: true }, { ok: false }] }, [parent, ok]);
    expect(all).toContain('field missing: {"cs":[{},{"ok":false}]}');
    expect(all).toContain('value from the policies: {"cs":[{"ok":true},{"ok":true}]}');
    expect(all).toContain('empty: {"cs":[]}');
    const list = field(['cs']);
    expect(changed({ cs: [{ ok: true }] }, [list])).toEqual(
      expect.arrayContaining([
        'list element added: {"cs":[{"ok":true},{}]}',
        'list element added: {"cs":[{"ok":true},{"ok":true}]}',
      ]),
    );
  });

  it('takes values from another field and from loaded data', () => {
    const user = field(
      ['user'],
      [
        { op: 'equal', other: ['input', 'owner'] },
        { op: 'equal', other: ['data', 'admins', null] },
        { op: 'gt', other: ['data', 'limits', ANY] },
      ],
    );
    const data = { admins: ['ann'], limits: { a: 7 } };
    const values = changed({ user: 'x', owner: 'bob' }, [user], data)
      .filter((c) => c.startsWith('value from'))
      .map((c) => (JSON.parse(c.slice(c.indexOf('{'))) as { user: unknown }).user);
    expect(values).toEqual(['bob', 'ann', 7, 6, 8]);
  });

  it('asks for lists and strings of the lengths around the one counted', () => {
    const count = [{ op: 'gte' as const, values: [{ type: 'number', value: 2 }], count: true }];
    const lengths = (doc: unknown, path: string) =>
      changed(doc, [field([path], count)])
        .filter((c) => c.startsWith('value from'))
        .map((c) => c.slice(c.indexOf('{')));
    expect(lengths({ a: ['q'] }, 'a')).toEqual([
      '{"a":["q"]}',
      '{"a":["q","q"]}',
      '{"a":["q","q","q"]}',
    ]);
    expect(lengths({ p: 'secret' }, 'p')).toEqual(['{"p":"s"}', '{"p":"se"}', '{"p":"sec"}']);
  });

  it('leaves alone a field below something that is no object', () => {
    expect(changed({ user: 'x' }, [field(['user', 'id'])])).toEqual([]);
    expect(changed(null, [field(['user'])])).toEqual([]);
  });
});

it('describeChange says what is different, shortly', () => {
  expect(describeChange(['a', 'b-c'], 1, ABSENT)).toBe('without input.a["b-c"]');
  expect(describeChange(['a', 0], ABSENT, 'x')).toBe('input.a[0] = "x"');
  expect(describeChange(['a'], 1, null)).toBe('input.a = null (was 1)');
  expect(describeChange(['a'], ABSENT, 'x'.repeat(500)).length).toBeLessThan(100);
});

describe('verdictOf', () => {
  it('reads what a rule says from its name', () => {
    const named = (verdict: 'yes' | 'no' | undefined, names: string) =>
      expect(names.split(' ').map((n) => [n, verdictOf(n)])).toEqual(
        names.split(' ').map((n) => [n, verdict]),
      );
    named('no', 'deny denied denies violation violations warn is_denied has_error errors');
    named('no', 'not_allowed disallowed insecure_images missing_labels findings issues unsafe');
    named('no', 'isDenied unauthorized invalid failures forbidden blocked reject');
    named('yes', 'allow allowed is_allowed authz authorized permit approved valid');
    named('yes', 'no_violations not_blocked canRead without_errors');
    named('no', 'can_not_access may_not_enter');
    named(undefined, 'result response msgs public candidates okta safeguard cancelled');
    named(undefined, 'validation_errors authorization_failed compliance_violations may_not_deny');
  });
});

describe('effectOf', () => {
  const value = (v: unknown): Outcome => ({ kind: 'value', value: v, key: JSON.stringify(v) });
  const none: Outcome = { kind: 'undefined' };

  it('judges a yes or no by the name of the rule', () => {
    expect(effectOf('allow', value(false), value(true))).toBe('loosened');
    expect(effectOf('allow', none, value(true))).toBe('loosened');
    expect(effectOf('allow', value(true), none)).toBe('tightened');
    expect(effectOf('deny', value(true), none)).toBe('loosened');
    expect(effectOf('decision', value({ allowed: false }), value({ allowed: true }))).toBe(
      'loosened',
    );
    expect(effectOf('allow', none, value(false))).toBe('changed');
    expect(effectOf('public', none, value(true))).toBe('changed');
    expect(effectOf('missing_labels', value([]), value(['x']))).toBe('tightened');
  });

  it('judges a set by what it lost or gained', () => {
    expect(effectOf('deny', value(['a', 'b']), value(['b']))).toBe('loosened');
    expect(effectOf('violations', value([]), value([{ msg: 'x' }]))).toBe('tightened');
    expect(effectOf('allowed_actions', value(['read']), value(['read', 'write']))).toBe('loosened');
    expect(effectOf('deny', value(['a']), value(['b']))).toBe('changed');
  });
});
