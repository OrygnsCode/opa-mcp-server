import { describe, expect, it } from 'vitest';

import {
  decimalKey,
  impreciseNumberLiterals,
  isExactNumber,
  parseExactJson,
  parseForComparison,
} from '../../../src/lib/json-numbers.js';

describe('decimalKey', () => {
  it('gives one key to every spelling of a value', () => {
    for (const same of [
      ['1', '1.0', '1e0', '10e-1', '1.000'],
      ['0', '0.0', '-0'],
      ['1500', '1.5e3', '1.5E+3'],
    ]) {
      expect(new Set(same.map(decimalKey)).size, same.join(' ')).toBe(1);
    }
  });

  it('tells apart values a double rounds together', () => {
    expect(decimalKey('9007199254740993')).not.toBe(decimalKey('9007199254740992'));
    expect(decimalKey('0.1')).not.toBe(decimalKey('0.10000000000000001'));
  });
});

describe('impreciseNumberLiterals', () => {
  it('names the literals a double does not hold exactly', () => {
    expect(
      impreciseNumberLiterals('{"a": 9007199254740993, "b": 1.5, "c": [0.10000000000000001, 7]}'),
    ).toEqual(['9007199254740993', '0.10000000000000001']);
  });

  it('accepts the literals it does hold, and text that is not JSON', () => {
    expect(impreciseNumberLiterals('{"a": 0.1, "b": 1e300, "c": -3}')).toEqual([]);
    expect(impreciseNumberLiterals('not json')).toEqual([]);
  });
});

describe('parseForComparison', () => {
  it('makes two documents equal only when their numbers are', () => {
    const key = (t: string) => JSON.stringify(parseForComparison(t));
    expect(key('{"r": 9007199254740993}')).not.toBe(key('{"r": 9007199254740992}'));
    expect(key('{"r": 1.0}')).toBe(key('{"r": 1}'));
    expect(key('{"s": "1"}')).not.toBe(key('{"s": 1}'));
  });
});

describe('parseExactJson', () => {
  const again = (json: string) => JSON.stringify(parseExactJson(json));

  it.each([
    '9007199254740993',
    '1704067200123456789',
    '12345678901234567891',
    '0.10000000000000000001',
    '1e400',
    '-9007199254740993',
    '{"a":[1,{"b":9007199254740993}],"c":"9007199254740993"}',
  ])('gives back %s as it was written', (json) => {
    expect(again(json)).toBe(json);
  });

  it('leaves a number a double holds a plain number', () => {
    expect(parseExactJson('[1, 1.0, 0.1, 1e3, 9007199254740992, 0.30000000000000004]')).toEqual([
      1, 1, 0.1, 1000, 9007199254740992, 0.30000000000000004,
    ]);
  });

  it('gives the rest as an object that reads as its digits', () => {
    const value = parseExactJson('9007199254740993');
    expect(isExactNumber(value)).toBe(true);
    expect(`${value as string}`).toBe('9007199254740993');
    expect(isExactNumber(9007199254740992)).toBe(false);
  });

  it('keeps a __proto__ key', () => {
    expect(again('{"__proto__":{"n":9007199254740993}}')).toBe(
      '{"__proto__":{"n":9007199254740993}}',
    );
  });

  it('is undefined for text that is blank or not JSON', () => {
    expect(parseExactJson(' \n')).toBeUndefined();
    expect(parseExactJson('[1')).toBeUndefined();
    expect(parseExactJson('[9007199254740993')).toBeUndefined();
  });
});
