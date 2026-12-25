import { describe, expect, it } from 'vitest';

import {
  brokenInput,
  coerceJsonArg,
  firstRoundedInteger,
  jsonArgText,
} from '../../../src/lib/json-coerce.js';

describe('brokenInput', () => {
  // As a string it has no fields: `allow if not input.blocked` allowed it.
  it.each(['{"user": "bob",}', "{'user': 'bob'}", '{"user": "bob"', ' [1, 2', '{\n  "a": 1,\n}'])(
    'refuses %j as an input',
    (text) => {
      const refused = brokenInput(text, 'inputs[2]');
      expect(refused?.error?.code).toBe('INVALID_INPUT');
      expect(refused?.error?.message).toMatch(/^`inputs\[2\]` begins as JSON and is not: /);
    },
  );

  it.each(['{"a": 1}', '[]', 'bob', '"{"', '', { a: '{' }, null, 3])('lets %j be', (value) => {
    expect(brokenInput(value, 'input')).toBeUndefined();
  });
});

describe('coerceJsonArg', () => {
  it('re-parses a stringified JSON object into an object', () => {
    expect(coerceJsonArg('{"role":"admin","n":42}')).toEqual({ role: 'admin', n: 42 });
  });

  it('re-parses a stringified JSON array into an array', () => {
    expect(coerceJsonArg('["alice","bob"]')).toEqual(['alice', 'bob']);
  });

  it('returns an already-structured object or array unchanged (idempotent)', () => {
    const obj = { a: 1 };
    expect(coerceJsonArg(obj)).toBe(obj);
    const arr = [1, 2];
    expect(coerceJsonArg(arr)).toBe(arr);
  });

  it('leaves a non-JSON string as-is', () => {
    expect(coerceJsonArg('hello world')).toBe('hello world');
    expect(coerceJsonArg('{not valid json')).toBe('{not valid json');
  });

  it('never retypes scalar JSON strings (a genuine string argument is preserved)', () => {
    expect(coerceJsonArg('42')).toBe('42');
    expect(coerceJsonArg('true')).toBe('true');
    expect(coerceJsonArg('null')).toBe('null');
    expect(coerceJsonArg('"quoted"')).toBe('"quoted"');
  });

  it('passes through non-string scalars untouched', () => {
    expect(coerceJsonArg(42)).toBe(42);
    expect(coerceJsonArg(true)).toBe(true);
    expect(coerceJsonArg(undefined)).toBeUndefined();
    expect(coerceJsonArg(null)).toBeNull();
  });

  it('keeps every digit of a number in the string', () => {
    const text = '{"id":9007199254740993,"tags":[0.10000000000000000001]}';
    expect(JSON.stringify(coerceJsonArg(text))).toBe(text);
  });

  it('does not take a string holding a single large number for a document', () => {
    expect(coerceJsonArg('9007199254740993')).toBe('9007199254740993');
  });
});

describe('jsonArgText', () => {
  it('passes an object or array that arrived as text through as that text', () => {
    const text = ' {"id": 9007199254740993, "id2": 1.0} ';
    expect(jsonArgText(text)).toBe(text);
  });

  it('serialises everything else', () => {
    expect(jsonArgText({ a: 1 })).toBe('{"a":1}');
    expect(jsonArgText('alice')).toBe('"alice"');
    expect(jsonArgText('42')).toBe('"42"');
    expect(jsonArgText('9007199254740993')).toBe('"9007199254740993"');
    expect(jsonArgText(null)).toBe('null');
  });
});

describe('firstRoundedInteger', () => {
  it('names where a number too large for a double sits', () => {
    // What a client's JSON.parse makes of 9007199254740993.
    const id = 9007199254740992;
    expect(firstRoundedInteger({ user: { 'my-id': id } })).toEqual({
      path: '.user["my-id"]',
      number: id,
    });
    expect(firstRoundedInteger([1, [id]])).toEqual({ path: '[1][0]', number: id });
    expect(firstRoundedInteger(id)).toEqual({ path: '', number: id });
  });

  it('has nothing to say about numbers a double holds, or that nobody writes out', () => {
    expect(
      firstRoundedInteger({
        a: 9007199254740991,
        b: 0.1,
        c: 1e300,
        d: '9007199254740993',
        e: null,
      }),
    ).toBeUndefined();
  });
});
