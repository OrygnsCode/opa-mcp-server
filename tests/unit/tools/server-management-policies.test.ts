/**
 * Policies on a running OPA that are large or oddly named.
 */
import { beforeEach, describe, expect, it } from 'vitest';

import { call, fakeOpa } from './_fake-opa.js';

const { routes, sent } = fakeOpa();

describe('opa_get_policy', () => {
  const source = Array.from({ length: 200 }, (_, i) => `r${i} := ${i}`).join('\n') + '\n';
  beforeEach(() => {
    routes['*'] = { result: { id: 'big', raw: source, ast: { rules: [] } } };
  });

  it.each([
    [{ startLine: 3, endLine: 4 }, 'r2 := 2\nr3 := 3', { from: 3, to: 4, total: 200 }],
    [{ startLine: 200 }, 'r199 := 199', { from: 200, to: 200, total: 200 }],
    [{ endLine: 1 }, 'r0 := 0', { from: 1, to: 1, total: 200 }],
    [
      { startLine: 199, endLine: 999 },
      'r198 := 198\nr199 := 199',
      { from: 199, to: 200, total: 200 },
    ],
  ])('returns the lines asked for: %j', async (range, raw, lines) => {
    const env = await call('opa_get_policy', { id: 'big', ...range });
    expect(env.data).toEqual({ policy: { id: 'big', raw }, lines });
  });

  it('refuses a range outside the policy', async () => {
    const past = await call('opa_get_policy', { id: 'big', startLine: 201 });
    expect(past.error?.message).toBe('The policy has 200 lines.');
    const turned = await call('opa_get_policy', { id: 'big', startLine: 5, endLine: 2 });
    expect(turned.error?.code).toBe('INVALID_INPUT');
  });

  it('keeps the head of a policy too large to return, and says how long it is', async () => {
    const env = await call<{ policy: { raw: string }; lines: { to: number; total: number } }>(
      'opa_get_policy',
      { id: 'big', includeAst: true },
      { maxResponseBytes: 1_000 },
    );
    expect(env.truncated).toBe(true);
    expect(env.data).toMatchObject({ astOmitted: true, lines: { from: 1, total: 200 } });
    const { policy, lines } = env.data!;
    expect(policy.raw.split('\n')).toHaveLength(lines.to);
    expect(source.startsWith(policy.raw)).toBe(true);
    // The next call carries on where this one stopped.
    const next = await call<{ policy: { raw: string } }>('opa_get_policy', {
      id: 'big',
      startLine: lines.to + 1,
    });
    expect(`${policy.raw}\n${next.data!.policy.raw}\n`).toBe(source);
  });

  it('serves ids that hold dots between slashes', async () => {
    for (const id of ['../policies/dd.rego', 'a/./b', 'a/..']) {
      expect((await call('opa_get_policy', { id })).ok, id).toBe(true);
      expect(sent.at(-1)!.call).toBe(`GET /v1/policies/${id}`);
    }
  });
});

describe('opa_list_policies over the response cap', () => {
  it('keeps every id and the sources that fit', async () => {
    const raw = 'x'.repeat(300);
    routes['GET /v1/policies'] = {
      result: Array.from({ length: 10 }, (_, i) => ({ id: `p${i}`, raw })),
    };
    const env = await call<{
      policies: Array<{ id: string; raw?: string }>;
      bodiesOmitted: number;
    }>('opa_list_policies', { includeSource: true }, { maxResponseBytes: 1_500 });
    expect(env.data?.policies.map((p) => p.id)).toEqual(
      Array.from({ length: 10 }, (_, i) => `p${i}`),
    );
    const whole = env.data!.policies.filter((p) => p.raw !== undefined).length;
    expect(whole).toBeGreaterThan(0);
    expect(env.data?.bodiesOmitted).toBe(10 - whole);
  });
});
