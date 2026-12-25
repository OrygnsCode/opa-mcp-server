import { describe, expect, it, vi } from 'vitest';

import type { EvalInput, OpaCli } from '../../../../src/lib/opa-cli.js';
import { readPiece } from '../../../../src/lib/explain/text.js';
import {
  describeRows,
  fetchValues,
  maskSecrets,
  type Operand,
  type OperandResult,
  type ValueRequest,
} from '../../../../src/lib/explain/values.js';
import { spawnFailure, spawnSuccess } from '../../tools/_helpers.js';

const operand = (label: string, more: Partial<Operand> = {}): Operand => {
  const path = label
    .split('.')
    .reduce<string[]>((all, s) => [...all, [...all.slice(-1), s].join('.')], []);
  return { label, text: label, path: path.map((p) => ({ label: p, text: p })), ...more };
};
const constant = (label: string): Operand => ({ label });
const has = (type: string, json: string): OperandResult => ({ value: { type, json }, parts: [] });
const lacks = (...parts: OperandResult['parts']): OperandResult => ({ parts });
const object = (...keys: string[]) => ({ type: 'object', keys });

const say = (text: string, operands: Operand[], ...rows: OperandResult[][]) =>
  describeRows(
    readPiece(text),
    operands,
    { rows: rows.map((r) => ({ operands: r })), all: true },
    false,
  );

describe('describeRows', () => {
  it('names a missing field, and the near one that is there', () => {
    const c = operand('c.context.privilaged');
    const near = say(
      'c.context.privilaged = true',
      [c, constant('true')],
      [lacks(object('context'), object('caps', 'privileged')), lacks()],
    );
    expect(near?.text).toBe('c.context.privilaged is missing; c.context has "privileged"');
    expect(near?.weight).toBeGreaterThanOrEqual(60);

    const plain = say(
      'input.url = "x"',
      [operand('input.url'), constant('"x"')],
      [lacks(object('method')), lacks()],
    );
    expect(plain?.text).toBe('input.url is missing (input has method)');
    expect(plain?.weight).toBeLessThan(60);
  });

  it('does not take a one-letter field for a slip of another', () => {
    const found = say('input.z', [operand('input.z')], [lacks(object('a', 'b'))]);
    expect(found?.text).toBe('input.z is missing (input has a, b)');
  });

  it('says what is in the way of a path: null, a string, a short array', () => {
    const name = operand('input.user.name');
    expect(
      say('input.user.name', [name], [lacks(object('user'), { type: 'null', keys: [] })])?.text,
    ).toBe('input.user is null, so input.user.name is undefined');
    expect(
      say('input.user.name', [name], [lacks(object('user'), { type: 'string', keys: [] })])?.text,
    ).toBe('input.user is a string, not an object, so input.user.name is undefined');
    const second: Operand = {
      label: 'parts[1]',
      text: 'parts[1]',
      path: ['parts', 'parts[1]'].map((p) => ({ label: p, text: p })),
    };
    expect(
      say(
        'parts[1] = "x"',
        [second, constant('"x"')],
        [lacks({ type: 'array', keys: [], size: 1 }), lacks()],
      )?.text,
    ).toBe('parts[1] does not exist: parts has one element');
  });

  it('points at a value of another type, and at one that differs only in case', () => {
    const mfa = say(
      'input.mfa = true',
      [operand('input.mfa'), constant('true')],
      [has('string', '"true"'), lacks()],
    );
    expect(mfa?.text).toBe('input.mfa is the string "true", compared with the boolean true');
    const aud = say(
      'claims.aud = "api"',
      [operand('claims.aud'), constant('"api"')],
      [has('array', '["api","web"]'), lacks()],
    );
    expect(aud?.text).toBe('claims.aud is the array ["api","web"], compared with the string "api"');
    const role = say(
      'role = "admin"',
      [operand('role'), constant('"admin"')],
      [has('string', '"Admin"'), lacks()],
    );
    expect(role?.text).toMatch(/only in case or spaces$/);
    for (const found of [mfa, aud, role]) expect(found?.weight).toBeGreaterThanOrEqual(60);
  });

  it('points at a value looked for among values of another type', () => {
    const found = say(
      'internal.member_2(input.id, data.ids)',
      [operand('input.id'), operand('data.ids')],
      [has('number', '7'), has('array', '["7","8"]')],
    );
    expect(found?.text).toBe('input.id is the number 7, and data.ids holds strings');
  });

  it('puts the odd element before the ordinary ones, with its name', () => {
    const operands = [operand('c.privileged'), constant('true')];
    const rows = Array.from({ length: 20 }, (_, i) => ({
      operands: [i === 15 ? has('string', '"true"') : has('boolean', 'false'), lacks()],
      element: `c${i}`,
    }));
    const found = describeRows(
      readPiece('c.privileged = true'),
      operands,
      { rows, all: true },
      false,
    );
    expect(found?.text).toBe(
      'c.privileged is the string "true", compared with the boolean true (for "c15"); c.privileged is false',
    );
  });

  it('counts further values only when it has seen them all', () => {
    const operands = [operand('p'), constant('1')];
    const rows = [2, 3, 4, 5].map((n) => ({ operands: [has('number', String(n)), lacks()] }));
    const text = (all: boolean) =>
      describeRows(readPiece('lt(p, 1)'), operands, { rows, all }, false)?.text;
    expect(text(true)).toBe('p is 2, 3, 4 or 1 more');
    expect(text(false)).toBe('p is 2, 3, 4 or others');
  });

  it('names a hidden value without showing it', () => {
    const secret = operand('input.password', { hidden: 'its name says it is a secret' });
    const found = say('input.password = "x"', [secret, constant('"x"')], [lacks(), lacks()]);
    expect(found?.text).toBe('input.password is not shown (its name says it is a secret)');
  });
});

it('masks fields named like secrets, in JSON cut short too', () => {
  expect(maskSecrets('{"user":"a","password":"hunter2","n":{"api_key":"k')).toBe(
    '{"user":"a","password":"***","n":{"api_key":"***"',
  );
  expect(maskSecrets('{"secretName":"tls","tokens":3}')).toBe('{"secretName":"tls","tokens":3}');
});

describe('fetchValues', () => {
  const request = (text: string): ValueRequest => ({
    context: ['v0_x = input.xs[_]'],
    text,
    holds: false,
    operands: [{ label: 'x', text: 'v0_x' }],
    loops: [],
    v2: false,
  });
  const answer = (value: number) => [
    [
      1,
      [[[{ v: [['number', String(value)]], p: [] }], []]],
      [[{ v: [['number', String(value)]], p: [] }]],
    ],
  ];
  const opaWith = (...results: unknown[]) => {
    const evaluate = vi.fn<(input: EvalInput) => unknown>();
    for (const r of results) evaluate.mockResolvedValueOnce(r);
    return { evaluate, opa: { eval: evaluate } as unknown as OpaCli };
  };

  it('asks for everything in one query, and again without what OPA refused', async () => {
    const { opa, evaluate } = opaWith(
      spawnFailure(2, '', JSON.stringify({ errors: [{ location: { file: '', row: 3 } }] })),
      spawnSuccess(JSON.stringify({ result: [{ expressions: [{ value: { 0: answer(5) } }] }] })),
    );
    const found = await fetchValues(opa, { query: 'data.x' }, [
      request('v0_x = 1'),
      request('bad('),
    ]);
    expect(evaluate).toHaveBeenCalledTimes(2);
    expect(evaluate.mock.calls[1]![0].query).not.toContain('bad(');
    expect(found[0]?.rows[0]?.operands[0]?.value).toEqual({ type: 'number', json: '5' });
    expect(found[1]).toBeUndefined();
  });

  it('does not repeat a call that reaches the network', async () => {
    const { opa, evaluate } = opaWith();
    const found = await fetchValues(opa, { query: 'data.x' }, [
      request('http.send({"url": v0_x}, v0_r)'),
    ]);
    expect(evaluate).not.toHaveBeenCalled();
    expect(found).toEqual([undefined]);
  });
});
