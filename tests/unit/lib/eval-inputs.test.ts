import { describe, expect, it } from 'vitest';

import { evalInputs, evalJobs, sameOutcome, type Outcome } from '../../../src/lib/eval-inputs.js';
import type { EvalInput, OpaCli } from '../../../src/lib/opa-cli.js';
import type { SpawnResult } from '../../../src/lib/subprocess.js';

const spawned = { exitCode: 0, stdout: '', stderr: '', timedOut: false, aborted: false };
const failed = (code: string): Partial<SpawnResult> => ({
  exitCode: 2,
  stdout: JSON.stringify({ errors: [{ code, message: `${code} at p.rego:3` }] }),
});

/** An OPA whose answer to each input is `answer`: a value, undefined, or an error code thrown. */
function fake(answer: (input: unknown) => unknown): { opa: OpaCli; runs: number[] } {
  const runs: number[] = [];
  const opa = {
    eval: ({ input }: EvalInput) => {
      const rows = input as Array<{ i: unknown }>;
      runs.push(rows.length);
      try {
        const value = rows.map(({ i }) => {
          const v = answer(i);
          return v === undefined ? [] : [v];
        });
        const stdout = JSON.stringify({ result: [{ expressions: [{ value }] }] });
        return Promise.resolve({ ...spawned, durationMs: 1, stdout });
      } catch (e) {
        return Promise.resolve({ ...spawned, durationMs: 1, ...failed((e as Error).message) });
      }
    },
  } as unknown as OpaCli;
  return { opa, runs };
}

const raise = (code: string): never => {
  throw new Error(code);
};

describe('evalInputs', () => {
  const inputs = Array.from({ length: 16 }, (_, i) => i);

  it('asks once for all inputs, and tells undefined from false and null', async () => {
    const { opa, runs } = fake((i) => (i === 1 ? undefined : i === 2 ? null : i === 3));
    const result = await evalInputs(opa, {}, { term: 'data.p.x', inputs });
    if (!result.ok) throw new Error('failed');
    expect(runs).toEqual([16]);
    expect(result.data.outcomes.slice(0, 4).map((o) => [o.kind, 'key' in o && o.key])).toEqual([
      ['value', 'false'],
      ['undefined', false],
      ['value', 'null'],
      ['value', 'true'],
    ]);
  });

  it('finds the inputs that raise an error, and answers for the others', async () => {
    const { opa, runs } = fake((i) => (i === 5 || i === 6 ? raise('eval_conflict_error') : true));
    const result = await evalInputs(opa, {}, { term: 'data.p.x', inputs });
    if (!result.ok) throw new Error('failed');
    const kinds = result.data.outcomes.map((o) => o.kind);
    expect(kinds.filter((k) => k === 'error')).toHaveLength(2);
    expect([kinds[5], kinds[6]]).toEqual(['error', 'error']);
    expect(runs.length).toBeLessThan(16);
  });

  it('gives up on a policy that raises one for every input, and says for which', async () => {
    const many = Array.from({ length: 500 }, (_, i) => i);
    const { opa, runs } = fake(() => raise('eval_conflict_error'));
    const result = await evalInputs(opa, {}, { term: 'data.p.x', inputs: many });
    if (!result.ok) throw new Error('failed');
    expect(result.data.outcomes).toHaveLength(500);
    expect(result.data.outcomes.at(-1)).toEqual({ kind: 'not evaluated' });
    expect(runs.length).toBeLessThan(40);
  });

  it('fails at once when the policy does not compile', async () => {
    const { opa, runs } = fake(() => raise('rego_parse_error'));
    const result = await evalInputs(opa, {}, { term: 'data.p.x', inputs });
    expect(result.ok).toBe(false);
    expect(runs).toHaveLength(1);
  });
});

it('evalJobs asks each job by itself once one of them raises an error', async () => {
  const calls: string[] = [];
  const opa = {
    eval: ({ query }: EvalInput) => {
      calls.push(query);
      const isBatch = query.includes('input[1]');
      const value = [[true]];
      return Promise.resolve({
        ...spawned,
        durationMs: 1,
        ...(isBatch
          ? failed('eval_conflict_error')
          : { stdout: JSON.stringify({ result: [{ expressions: [{ value }] }] }) }),
      });
    },
  } as unknown as OpaCli;
  const jobs = ['data.p.a', 'data.p.b'].map((term) => ({ term, inputs: [{}] }));
  const result = await evalJobs(opa, {}, jobs);
  if (!result.ok) throw new Error('failed');
  expect(result.outcomes.map((o) => o.map(({ kind }) => kind))).toEqual([['value'], ['value']]);
  expect(calls).toHaveLength(3);
});

it('sameOutcome compares values as OPA does, and errors by their kind', () => {
  const value = (v: unknown): Outcome => ({ kind: 'value', value: v, key: JSON.stringify(v) });
  const conflict = (message: string): Outcome => ({
    kind: 'error',
    code: 'eval_conflict_error',
    message,
  });
  expect(sameOutcome(value(false), { kind: 'undefined' })).toBe(false);
  expect(sameOutcome(value([1]), value([1]))).toBe(true);
  expect(sameOutcome(conflict('at a.rego:3'), conflict('at b.rego:9'))).toBe(true);
});
