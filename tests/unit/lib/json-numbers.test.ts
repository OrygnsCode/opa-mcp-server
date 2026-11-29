import { describe, expect, it } from 'vitest';

import {
  decimalKey,
  impreciseNumberLiterals,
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
