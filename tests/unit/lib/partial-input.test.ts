/**
 * Partial evaluation does not use an input value at or under an unknown, nor
 * one at a prefix of an unknown (checked against OPA 1.23.0: with unknowns
 * `input.region.x`, a reference to `input.region` stays in the residual
 * whatever the input gives there).
 */
import { describe, expect, it } from 'vitest';

import { checkPartialInput, inputRefPath } from '../../../src/lib/partial-input.js';

describe('inputRefPath', () => {
  it('reads dotted, quoted and indexed input references', () => {
    expect(inputRefPath('input')).toEqual([]);
    expect(inputRefPath('input.region')).toEqual(['region']);
    expect(inputRefPath('input["a-b"].c[0]')).toEqual(['a-b', 'c', 0]);
  });

  it('leaves other references and unreadable ones alone', () => {
    expect(inputRefPath('data.users')).toBeUndefined();
    expect(inputRefPath('inputs.x')).toBeUndefined();
    expect(inputRefPath('input[x]')).toBeUndefined();
  });
});

describe('checkPartialInput', () => {
  it('reports the whole input ignored when input itself is unknown', () => {
    expect(checkPartialInput({ role: 'admin' }, ['input'])).toEqual({
      wholeInputIgnored: true,
      overlaps: [],
    });
  });

  it('has nothing to report without an input, or with an empty one', () => {
    expect(checkPartialInput(undefined, ['input'])).toEqual({
      wholeInputIgnored: false,
      overlaps: [],
    });
    expect(checkPartialInput({}, ['input']).wholeInputIgnored).toBe(false);
  });

  it('names a value given at an unknown, or on the way to one', () => {
    const input = { role: 'admin', region: 'eu', team: { name: 'a' } };
    expect(checkPartialInput(input, ['input.region']).overlaps).toEqual([
      { unknown: 'input.region', given: 'input.region' },
    ]);
    // A scalar where the unknown goes deeper is unknown too.
    expect(checkPartialInput(input, ['input.region.x']).overlaps).toEqual([
      { unknown: 'input.region.x', given: 'input.region' },
    ]);
    // So is an object that lacks the unknown key.
    expect(checkPartialInput(input, ['input.team.id']).overlaps).toEqual([
      { unknown: 'input.team.id', given: 'input.team' },
    ]);
  });

  it('reports nothing for an unknown the input does not reach', () => {
    expect(checkPartialInput({ role: 'admin' }, ['input.region', 'data.x'])).toEqual({
      wholeInputIgnored: false,
      overlaps: [],
    });
  });
});
