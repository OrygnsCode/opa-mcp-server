/**
 * Reading and writing data on a running OPA.
 */
import { beforeEach, describe, expect, it } from 'vitest';

import { call, CONFIG, fakeOpa, reply } from './_fake-opa.js';

const { routes, sent, calls } = fakeOpa();

describe('opa_get_data', () => {
  it('lists the names at the root and not the documents', async () => {
    routes['POST /v1/query'] = { result: [{ k: 'users' }, { k: 'rbac' }, { k: 'rbac' }] };
    for (const path of ['data', '/', '/v1/data', '/v1/data/']) {
      expect((await call('opa_get_data', { path })).data, path).toEqual({
        defined: true,
        keys: ['rbac', 'users'],
      });
    }
    expect(new Set(calls())).toEqual(new Set(['POST /v1/query']));
  });

  it('reads the names off the root where ad hoc queries are refused', async () => {
    routes['POST /v1/query'] = reply(403, {
      code: 'invalid_operation',
      message: 'Query API is disabled',
    });
    routes['GET /v1/data'] = { result: { users: { alice: 1 }, rbac: {} } };
    expect((await call('opa_get_data', { path: 'data' })).data).toEqual({
      defined: true,
      keys: ['rbac', 'users'],
    });
  });

  it('reports a rule that breaks the listing instead of trying again', async () => {
    routes['POST /v1/query'] = reply(500, {
      code: 'internal_error',
      message: 'error(s) occurred while evaluating query',
      errors: [
        { code: 'eval_conflict_error', message: 'rule data.x.y produced conflicting values' },
      ],
    });
    const env = await call('opa_get_data', { path: 'data' });
    expect(env.error?.code).toBe('EVAL_ERROR');
    expect(calls()).toEqual(['POST /v1/query']);
  });

  it.each([
    [[['object'], []], 'data.users exists but has no "zed".'],
    [[[], []], 'Nothing is at data.users.'],
    [[['array'], []], 'data.users is an array and has no element zed.'],
    [[['object'], ['boolean']], 'data.users.zed is a boolean, so there is nothing below it.'],
  ])('says how far a missing path goes: %j', async (types, reason) => {
    routes['GET /v1/data/users/zed/x'] = {};
    routes['POST /v1/query'] = { result: [{ types }] };
    const env = await call<{ defined: boolean; reason: string }>('opa_get_data', {
      path: 'users/zed/x',
    });
    expect(env.data?.defined).toBe(false);
    expect(env.data?.reason.startsWith(reason), env.data?.reason).toBe(true);
    expect(sent).toHaveLength(2);
  });

  it('tries a key that could be an array index both ways', async () => {
    routes['*'] = {};
    await call('opa_get_data', { path: 'arr[1].x' });
    expect(sent[1]!.body).toEqual({
      query:
        'types := [[t | t := type_name(data["arr"])], [t | k1 := ["1", 1][_]; t := type_name(data["arr"][k1])]]',
    });
  });

  it('needs no second request for a top-level name', async () => {
    routes['GET /v1/data/nope'] = {};
    const env = await call('opa_get_data', { path: 'nope' });
    expect(env.data?.['reason']).toMatch(/^Nothing is at data\.nope\./);
    expect(sent).toHaveLength(1);
  });

  it('still answers when the second request fails', async () => {
    routes['GET /v1/data/a/b'] = {};
    routes['POST /v1/query'] = new TypeError('fetch failed');
    expect(await call('opa_get_data', { path: 'a/b' })).toEqual({
      ok: true,
      data: { defined: false },
    });
  });

  it('gives the keys of an object too large to return', async () => {
    const users = Object.fromEntries(
      Array.from({ length: 40 }, (_, i) => [`user${i}`, 'x'.repeat(100)]),
    );
    routes['GET /v1/data/users'] = { result: users };
    const env = await call<{ keys: string[]; reason: string }>(
      'opa_get_data',
      { path: 'users' },
      { maxResponseBytes: 1_000 },
    );
    expect(env.truncated).toBe(true);
    expect(env.data?.keys).toEqual(Object.keys(users));
    expect(env.data?.reason).toMatch(/^Too large to return whole/);
  });

  it('keeps null, false and 0 apart from nothing', async () => {
    for (const result of [null, false, 0, '']) {
      routes['GET /v1/data/x'] = { result };
      expect((await call('opa_get_data', { path: 'x' })).data).toEqual({ defined: true, result });
    }
  });
});

describe('writes', () => {
  beforeEach(() => {
    routes['GET /v1/config'] = CONFIG;
  });
  const done = reply(204, null);

  it('replaces the element at an array index, which a PUT would push along', async () => {
    routes['PATCH /v1/data/arr'] = done;
    const env = await call('opa_put_data', { path: 'arr[0]', value: 99 });
    expect(env.data).toEqual({ path: 'arr[0]', segments: ['arr', '0'], written: true });
    expect(sent.at(-1)).toMatchObject({
      call: 'PATCH /v1/data/arr',
      body: [{ op: 'replace', path: '/0', value: 99 }],
    });
  });

  it('creates a numeric key that is not there yet', async () => {
    routes['PATCH /v1/data/users'] = reply(404, {
      code: 'resource_not_found',
      message: 'storage_not_found_error: x',
    });
    routes['PUT /v1/data/users/42'] = done;
    expect((await call('opa_put_data', { path: 'users/42', value: {} })).ok).toBe(true);
    expect(calls().slice(-2)).toEqual(['PATCH /v1/data/users', 'PUT /v1/data/users/42']);
  });

  it.each([
    [{ '41': {} }, true],
    [[1, 2], false],
  ])(
    'falls back to PUT for a token that may not PATCH, unless into an array: %j',
    async (parent, ok) => {
      routes['PATCH /v1/data/users'] = reply(401, { code: 'unauthorized', message: 'no PATCH' });
      routes['GET /v1/data/users'] = { result: parent };
      routes['PUT /v1/data/users/42'] = done;
      const env = await call('opa_put_data', { path: 'users/42', value: 1 });
      expect(env.ok).toBe(ok);
      expect(calls().includes('PUT /v1/data/users/42')).toBe(ok);
      if (!ok) expect(env.error?.message).toContain('no PATCH');
    },
  );

  it('falls back to PUT behind a proxy that blocks PATCH', async () => {
    routes['PATCH /v1/data/users'] = reply(405, '<h1>Not Allowed</h1>', 'text/html');
    routes['GET /v1/data/users'] = { result: { '41': {} } };
    routes['PUT /v1/data/users/42'] = done;
    expect((await call('opa_put_data', { path: 'users/42', value: 1 })).ok).toBe(true);
  });

  it('does not patch where the last key is no index', async () => {
    routes['PUT /v1/data/users/alice'] = done;
    await call('opa_put_data', { path: 'users/alice', value: 1 });
    expect(calls()).toEqual(['GET /v1/config', 'PUT /v1/data/users/alice']);
  });

  it('refuses an operation OPA would read as null', async () => {
    const env = await call('opa_patch_data', {
      path: 'users',
      operations: [{ op: 'add', path: '/bob' }],
    });
    expect(env.error?.message).toMatch(/add operation at "\/bob" has no value/);
    expect(sent).toHaveLength(0);
  });

  it('does not report a write to a server that is not OPA', async () => {
    // It answers everything, a write included, with an empty success.
    routes['*'] = done;
    routes['GET /v1/config'] = done;
    for (const [tool, args] of [
      ['opa_put_data', { value: 1 }],
      ['opa_patch_data', { operations: [{ op: 'remove', path: '/x' }] }],
      ['opa_delete_data', {}],
    ] as const) {
      const env = await call(tool, { path: 'users', ...args });
      expect(env.error?.code, tool).toBe('OPA_URL_INVALID');
    }
    expect(new Set(calls())).toEqual(new Set(['GET /v1/config']));
  });
});
