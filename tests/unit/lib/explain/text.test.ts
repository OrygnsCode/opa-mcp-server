import { describe, expect, it } from 'vitest';

import {
  bindingsIn,
  callText,
  readPiece,
  readVars,
  refsIn,
  renameVars,
  ruleRefsIn,
  splitTop,
} from '../../../../src/lib/explain/text.js';

const vars = (block: string) => Object.fromEntries(readVars(block));

describe('readVars', () => {
  it('reads whole values, with braces and commas inside them', () => {
    expect(vars('{a: 1, b: {"x": [1, 2]}, c: "p, q: {"}')).toEqual({
      a: '1',
      b: '{"x": [1, 2]}',
      c: '"p, q: {"',
    });
  });

  it('ends a value where OPA cut it, inside a string or an object', () => {
    expect(
      vars('{__local9__: 0, binding: {"roles": ["editor"], "subjec..., role: "editor"}'),
    ).toEqual({ __local9__: '0', binding: '{"roles": ["editor"], "subjec...', role: '"editor"' });
    expect(vars('{d: "2026-12-24T18:44:38.000000Z...}')).toEqual({
      d: '"2026-12-24T18:44:38.000000Z...',
    });
  });

  it('keeps dots that are part of a short value', () => {
    expect(vars('{a: "x...", b: 2}')).toEqual({ a: '"x..."', b: '2' });
  });

  it('reads a value named by a rule', () => {
    expect(vars('{_: false, data.app["my-pkg"].allow: false}')).toEqual({
      _: 'false',
      'data.app["my-pkg"].allow': 'false',
    });
  });
});

describe('readPiece', () => {
  it('takes comparisons, calls, negation and modifiers apart', () => {
    expect(readPiece('grant.scope = "a = b"')).toMatchObject({
      op: '=',
      args: ['grant.scope', '"a = b"'],
    });
    expect(readPiece('count(data.x.deny, __local1__)')).toMatchObject({
      op: 'count',
      args: ['data.x.deny', '__local1__'],
    });
    expect(readPiece('not data.x.ok')).toMatchObject({ negated: 'data.x.ok', block: false });
    expect(readPiece('data.x.allow with input as {"a": [1, 2]} with data.y as z')).toMatchObject({
      args: ['data.x.allow'],
      with: ' with input as {"a": [1, 2]} with data.y as z',
    });
  });

  it('marks what holds bodies of its own', () => {
    for (const text of [
      'every x in xs { gt(x, 1) }',
      'not {x = input.xs[_]; gt(x, 3)}',
      'input.a = 1 or input.b = 2',
    ]) {
      expect(readPiece(text).block, text).toBe(true);
    }
    expect(readPiece('x = " or "').block).toBe(false);
  });
});

describe('refs and variables', () => {
  it('finds refs outside strings, those inside brackets included', () => {
    const found = refsIn('data.a["b.c"][input.k] = f(x, "input.no")').map((r) => [
      r.root,
      r.path.join(''),
      r.call,
    ]);
    expect(found).toEqual([
      ['data', '.a["b.c"][input.k]', false],
      ['input', '.k', false],
      ['f', '', true],
      ['x', '', false],
    ]);
  });

  it('renames variables and nothing else', () => {
    const up = (name: string) => name.toUpperCase();
    expect(renameVars('every x in xs { x.y = input.x; f(x, "x") }', up)).toBe(
      'every X in XS { X.y = input.x; f(X, "x") }',
    );
  });

  it('leaves the variables of a comprehension out of what an expression binds', () => {
    expect(bindingsIn('names = {n | n = input.xs[i]; n != m}')).toEqual(['names']);
    expect(bindingsIn('x = xs[i]')).toEqual(['x', 'xs', 'i']);
    expect(bindingsIn('every l in xs { l = 1 }')).toEqual([]);
  });

  it('tells a whole rule value from a part of it', () => {
    const isRule = (p: string) => ['data.p.deny', 'data.p.spec'].includes(p);
    expect([...ruleRefsIn('f(data.p.deny, data.p.spec.host, data.p.other)', isRule)]).toEqual([
      ['data.p.deny', true],
      ['data.p.spec', false],
    ]);
  });

  it('splits only where nothing is open', () => {
    expect(splitTop('[1, 2], "a, b", {"k": (3, 4)}', ', ')).toEqual([
      '[1, 2]',
      '"a, b"',
      '{"k": (3, 4)}',
    ]);
  });
});

it('writes a call the way a person does', () => {
  expect(callText('gt', ['count(x)', '3'])).toBe('count(x) > 3');
  expect(callText('internal.member_2', ['x', 'xs'])).toBe('x in xs');
  expect(callText('internal.template_string', ['[{_ | _ = input.name}, "-x"]'])).toBe(
    '$"{input.name}-x"',
  );
});
