import { describe, expect, it } from 'vitest';

import { buildCase, valuesIn } from '../../../src/lib/input-cases.js';
import { ANY, KEY, pathKey, type PathTest } from '../../../src/lib/input-shape.js';
import type { AstTerm } from '../../../src/lib/rego-names.js';

const str = (value: string): AstTerm => ({ type: 'string', value });
const num = (value: number): AstTerm => ({ type: 'number', value });
const none = { types: new Map(), samples: new Map() };
const input = (tests: PathTest[], hints = none) => buildCase(tests, hints).input;

describe('buildCase', () => {
  it('meets comparisons, orderings and string tests', () => {
    expect(
      input([
        { path: ['input', 'role'], op: 'equal', values: [str('admin'), str('owner')] },
        { path: ['input', 'level'], op: 'gt', values: [num(3)] },
        { path: ['input', 'age'], op: 'gte', values: [num(18)] },
        { path: ['input', 'age'], op: 'lt', values: [num(19)] },
        { path: ['input', 'image'], op: 'startswith', values: [str('gcr.io/')] },
        { path: ['input', 'image'], op: 'endswith', values: [str(':v1')] },
        { path: ['input', 'mfa'], op: 'truthy' },
      ]),
    ).toEqual({ role: 'admin', level: 4, age: 18, image: 'gcr.io/x:v1', mfa: true });
  });

  it('turns a negated comparison round, and leaves out what has to be missing', () => {
    expect(
      input([
        { path: ['input', 'env'], op: 'present' },
        { path: ['input', 'env'], op: 'equal', values: [str('prod')], negated: true },
        { path: ['input', 'level'], op: 'gte', values: [num(5)], negated: true },
        { path: ['input', 'suspended'], op: 'truthy', negated: true },
      ]),
    ).toEqual({ env: 'some-env', level: 4 });
  });

  it('gives places the policy compares with each other one value', () => {
    const built = buildCase(
      [
        { path: ['input', 'user', 'id'], op: 'equal', other: ['data', 'bindings', null, 'user'] },
        { path: ['data', 'bindings', null, 'role'], op: 'equal', other: ['data', 'grants', KEY] },
        { path: ['data', 'grants', ANY, null], op: 'equal', other: ['input', 'action'] },
      ],
      none,
    );
    expect(built.input).toEqual({ user: { id: 'some-id' }, action: 'some-action' });
    const { bindings, grants } = built.data as {
      bindings: Array<{ user: string; role: string }>;
      grants: Record<string, string[]>;
    };
    expect(bindings[0]!.user).toBe('some-id');
    expect(grants[bindings[0]!.role]).toEqual(['some-action']);
  });

  it('takes from loaded data the entries that fit together', () => {
    const data = {
      bindings: [
        { user: 'bob', role: 'viewer' },
        { user: 'alice', role: 'editor' },
      ],
      grants: {
        viewer: [{ action: 'read', scope: 'any' }],
        editor: [
          { action: 'read', scope: 'any' },
          { action: 'update', scope: 'team' },
        ],
      },
    };
    const tests: PathTest[] = [
      { path: ['data', 'bindings', null, 'user'], op: 'equal', other: ['input', 'user'] },
      { path: ['data', 'bindings', null, 'role'], op: 'equal', other: ['data', 'grants', KEY] },
      { path: ['data', 'grants', ANY, null, 'action'], op: 'equal', other: ['input', 'action'] },
      { path: ['data', 'grants', ANY, null, 'scope'], op: 'equal', values: [str('team')] },
    ];
    expect(buildCase(tests, none, { data, variant: 0 }).input).toEqual({
      user: 'alice',
      action: 'update',
    });
    // Asked for more fits than there are, it stays with the last one.
    expect(buildCase(tests, none, { data, variant: 3 }).input).toEqual({
      user: 'alice',
      action: 'update',
    });
  });

  it('makes a list as long, and with the elements, that the policy asks for', () => {
    expect(
      input([
        { path: ['input', 'approvers'], op: 'gte', values: [num(2)], count: true },
        { path: ['input', 'scopes', null], op: 'equal', values: [str('read')] },
        { path: ['input', 'scopes', null], op: 'equal', values: [str('write')] },
        { path: ['input', 'path', 0], op: 'equal', values: [str('users')] },
        { path: ['input', 'path', 1], op: 'equal', other: ['input', 'user'] },
      ]),
    ).toEqual({
      approvers: ['some-approvers-1', 'some-approvers-2'],
      scopes: ['read', 'write'],
      path: ['users', 'some-path'],
      user: 'some-path',
    });
  });

  it('uses the type and the sample the policy shows', () => {
    const hints = {
      types: new Map([[pathKey(['input', 'flag']), new Set(['boolean' as const])]]),
      samples: new Map([[pathKey(['input', 'at']), '2026-01-01T00:00:00Z']]),
    };
    expect(
      input(
        [
          { path: ['input', 'flag'], op: 'present' },
          { path: ['input', 'at'], op: 'present' },
        ],
        hints,
      ),
    ).toEqual({ flag: true, at: '2026-01-01T00:00:00Z' });
  });

  it('keeps an integer past what a double holds exact', () => {
    const big: AstTerm = { type: 'number', value: { exactNumber: '9007199254740993' } };
    const built = input([{ path: ['input', 'n'], op: 'gt', values: [big] }]);
    expect(JSON.stringify(built)).toBe('{"n":9007199254740994}');
  });
});

it('valuesIn lists what loaded data has at a place, each value once', () => {
  const data = { grants: { a: [{ v: 1 }, { v: 2 }], b: [{ v: 1 }, {}] } };
  expect(valuesIn(data, ['data', 'grants', ANY, null, 'v'], 10)).toEqual([1, 2]);
  expect(valuesIn(data, ['data', 'grants', KEY], 10)).toEqual(['a', 'b']);
  expect(valuesIn(data, ['data', 'none', null], 10)).toEqual([]);
});
