import { afterEach, beforeEach, describe, expect, it, type Mock, vi } from 'vitest';

import { baseConfig, callTool, makeServer } from './_helpers.js';
import { patchRootKey } from '../../../src/tools/server-management/data.js';
import { registerServerManagementTools } from '../../../src/tools/server-management/index.js';

/**
 * Mock the global fetch so we exercise the real OpaClient code paths
 * (URL construction, header handling, body serialization, error
 * mapping) and only stub the network boundary.
 */
type FetchMock = Mock<(url: string | URL, init?: RequestInit) => Promise<Response>>;
let fetchMock: FetchMock;
const realFetch = globalThis.fetch;

const okResponse = (body: unknown, init: { status?: number; contentType?: string } = {}) =>
  new Response(typeof body === 'string' ? body : JSON.stringify(body), {
    status: init.status ?? 200,
    headers: { 'Content-Type': init.contentType ?? 'application/json' },
  });

/**
 * The server's configuration, which the policy and data tools read to learn
 * its authorization decision. Answered apart from `fetchMock`, so the
 * responses queued there stay in the order of the calls a test is about.
 */
let configMock: Mock<() => Response>;
/** Off where a test is about the tools that read /v1/config themselves. */
let routeConfig = true;

beforeEach(() => {
  fetchMock = vi.fn();
  configMock = vi.fn(() =>
    okResponse({ result: { default_authorization_decision: '/system/authz/allow' } }),
  );
  routeConfig = true;
  globalThis.fetch = ((url: string | URL, init?: RequestInit) =>
    routeConfig && String(url).endsWith('/v1/config')
      ? Promise.resolve(configMock())
      : fetchMock(url, init)) as typeof fetch;
});

afterEach(() => {
  globalThis.fetch = realFetch;
  vi.restoreAllMocks();
});

const lastFetchCall = (): { url: string; init: RequestInit } => {
  const call = fetchMock.mock.calls.at(-1)!;
  const [url, init] = call;
  return { url: String(url), init: init ?? {} };
};

// ─── Policies ─────────────────────────────────────────────────────────────

describe('opa_list_policies', () => {
  it('GETs /v1/policies and returns the array', async () => {
    fetchMock.mockResolvedValueOnce(okResponse({ result: [{ id: 'rbac', raw: 'package rbac' }] }));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool<{ policies: Array<{ id: string }> }>(
      server,
      'opa_list_policies',
      {},
    );
    expect(env.ok).toBe(true);
    expect(env.data?.policies).toHaveLength(1);
    expect(env.data?.policies[0]?.id).toBe('rbac');

    const { url, init } = lastFetchCall();
    expect(url).toBe('http://localhost:8181/v1/policies');
    expect(init.method).toBe('GET');
  });

  it('leaves out source and AST unless asked, and reports the count', async () => {
    // OPA answers with the parsed AST alongside the source, and it dwarfs the
    // text it came from, so a list of any real size hit the response cap and
    // returned nothing but a notice telling the caller to narrow a scope this
    // tool has no argument for.
    fetchMock.mockResolvedValueOnce(
      okResponse({
        result: [
          { id: 'rbac', raw: 'package rbac', ast: { package: {}, rules: [] } },
          { id: 'auth', raw: 'package auth', ast: { package: {}, rules: [] } },
        ],
      }),
    );
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool<{ policies: Array<Record<string, unknown>>; count: number }>(
      server,
      'opa_list_policies',
      {},
    );
    expect(env.ok).toBe(true);
    expect(env.data?.count).toBe(2);
    expect(env.data?.policies).toEqual([{ id: 'rbac' }, { id: 'auth' }]);
  });

  it('includes source and AST when asked', async () => {
    const result = [{ id: 'rbac', raw: 'package rbac', ast: { rules: [] } }];
    fetchMock.mockResolvedValueOnce(okResponse({ result }));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const withBoth = await callTool<{ policies: Array<Record<string, unknown>> }>(
      server,
      'opa_list_policies',
      { includeSource: true, includeAst: true },
    );
    expect(withBoth.data?.policies[0]).toEqual(result[0]);

    fetchMock.mockResolvedValueOnce(okResponse({ result }));
    const sourceOnly = await callTool<{ policies: Array<Record<string, unknown>> }>(
      server,
      'opa_list_policies',
      { includeSource: true },
    );
    expect(sourceOnly.data?.policies[0]).toEqual({ id: 'rbac', raw: 'package rbac' });
  });

  it('maps connection failure to OPA_UNREACHABLE', async () => {
    fetchMock.mockRejectedValueOnce(new Error('ECONNREFUSED'));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool(server, 'opa_list_policies', {});
    expect(env.error?.code).toBe('OPA_UNREACHABLE');
  });

  it('maps 401 to OPA_AUTH_FAILED', async () => {
    fetchMock.mockResolvedValueOnce(okResponse({ error: 'unauthorized' }, { status: 401 }));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool(server, 'opa_list_policies', {});
    expect(env.error?.code).toBe('OPA_AUTH_FAILED');
  });
});

describe('opa_get_policy', () => {
  it('URL-encodes the policy ID and returns the policy', async () => {
    fetchMock.mockResolvedValueOnce(
      okResponse({ result: { id: 'auth/main', raw: 'package auth' } }),
    );
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool<{ policy: { id: string } }>(server, 'opa_get_policy', {
      id: 'auth/main',
    });
    expect(env.ok).toBe(true);
    expect(env.data?.policy.id).toBe('auth/main');

    const { url } = lastFetchCall();
    expect(url).toBe('http://localhost:8181/v1/policies/auth%2Fmain');
  });

  it('returns the source without the AST unless asked', async () => {
    const record = { id: 'rbac', raw: 'package rbac', ast: { rules: [{ head: {} }] } };
    fetchMock.mockResolvedValueOnce(okResponse({ result: record }));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool<{ policy: Record<string, unknown> }>(server, 'opa_get_policy', {
      id: 'rbac',
    });
    expect(env.data?.policy).toEqual({ id: 'rbac', raw: 'package rbac' });

    fetchMock.mockResolvedValueOnce(okResponse({ result: record }));
    const withAst = await callTool<{ policy: Record<string, unknown> }>(server, 'opa_get_policy', {
      id: 'rbac',
      includeAst: true,
    });
    expect(withAst.data?.policy).toEqual(record);
  });

  it('maps 404 to POLICY_NOT_FOUND', async () => {
    fetchMock.mockResolvedValueOnce(okResponse({ message: 'not found' }, { status: 404 }));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool(server, 'opa_get_policy', { id: 'missing' });
    expect(env.error?.code).toBe('POLICY_NOT_FOUND');
  });
});

describe('opa_put_policy', () => {
  const notFound = () => okResponse({ code: 'resource_not_found' }, { status: 404 });

  it('PUTs raw Rego source as text/plain, and says a new id replaced nothing', async () => {
    fetchMock.mockResolvedValueOnce(notFound()).mockResolvedValueOnce(okResponse({}));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const source = 'package rbac\nimport rego.v1\nallow := true';
    const env = await callTool<{ id: string; replaced: boolean }>(server, 'opa_put_policy', {
      id: 'rbac',
      source,
    });

    expect(env.data).toEqual({ id: 'rbac', replaced: false });
    expect(fetchMock.mock.calls[0]![1]?.method).toBe('GET');
    const { url, init } = lastFetchCall();
    expect(url).toBe('http://localhost:8181/v1/policies/rbac');
    expect(init.method).toBe('PUT');
    const headers = init.headers as Record<string, string>;
    expect(headers['Content-Type']).toBe('text/plain');
    expect(init.body).toBe(source);
  });

  it('says replaced: true when a policy with that id existed', async () => {
    fetchMock
      .mockResolvedValueOnce(okResponse({ result: { id: 'rbac', raw: 'package rbac' } }))
      .mockResolvedValueOnce(okResponse({}));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool<{ replaced: boolean }>(server, 'opa_put_policy', {
      id: 'rbac',
      source: 'package rbac',
    });
    expect(env.data?.replaced).toBe(true);
  });

  it('reports a policy OPA cannot compile as INVALID_REGO, with the v0 hint', async () => {
    fetchMock.mockResolvedValueOnce(notFound()).mockResolvedValueOnce(
      okResponse(
        {
          code: 'invalid_parameter',
          message: 'error(s) occurred while compiling module(s)',
          errors: [
            {
              code: 'rego_parse_error',
              message: '`if` keyword is required before rule body',
              location: { file: 'rbac', row: 3, col: 1 },
            },
          ],
        },
        { status: 400 },
      ),
    );
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool(server, 'opa_put_policy', {
      id: 'rbac',
      source: 'package rbac\n\nallow {\n\ttrue\n}\n',
    });
    expect(env.error?.code).toBe('INVALID_REGO');
    expect(env.error?.message).toBe('error(s) occurred while compiling module(s)');
    expect(env.error?.hint).toMatch(/rego_migrate_v1.*--v0-compatible/);
    expect((env.error?.details as { errors: unknown[] }).errors).toHaveLength(1);
  });

  it('attaches the bearer token when OPA_TOKEN is set', async () => {
    fetchMock.mockResolvedValueOnce(notFound()).mockResolvedValueOnce(okResponse({}));
    const server = makeServer();
    registerServerManagementTools(server, { ...baseConfig, opaToken: 'secret-token' });
    await callTool(server, 'opa_put_policy', { id: 'rbac', source: 'package rbac' });

    const { init } = lastFetchCall();
    const headers = init.headers as Record<string, string>;
    expect(headers['Authorization']).toBe('Bearer secret-token');
  });

  it('surfaces a connection failure as OPA_UNREACHABLE through the catch path', async () => {
    fetchMock.mockRejectedValueOnce(new Error('ECONNREFUSED'));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool(server, 'opa_put_policy', {
      id: 'rbac',
      source: 'package rbac',
    });
    expect(env.error?.code).toBe('OPA_UNREACHABLE');
  });

  describe('a policy in package system or below', () => {
    // What OPA 1.23.3 answers for one, by default (GHSA-vr2q-gvqr-8546).
    const protectedAnswer = () =>
      okResponse(
        {
          code: 'invalid_parameter',
          message: 'policy API access to protected packages is not allowed',
        },
        { status: 400 },
      );

    it.each([
      ['system.authz', 'package system.authz\n\ndefault allow := true\n'],
      ['bare system', 'package system\n\nx := 1\n'],
      ['a ref', 'package system["authz"]\n\nx := 1\n'],
      [
        'after comments and a BOM',
        '\uFEFF# the server authz\r\n\r\npackage\nsystem.authz\nx := 1\n',
      ],
    ])('is refused without allowSystemPackage, before any request (%s)', async (_name, source) => {
      const server = makeServer();
      registerServerManagementTools(server, baseConfig);
      const env = await callTool(server, 'opa_put_policy', { id: 'authz', source });
      expect(env.error?.code).toBe('INVALID_INPUT');
      expect(env.error?.message).toMatch(/package `system`.*data\.system\.authz/);
      expect(env.error?.hint).toMatch(/allowSystemPackage: true/);
      expect(fetchMock).not.toHaveBeenCalled();
    });

    it.each([
      ['systemd', 'package systemd\n\nx := 1\n'],
      ['data.system', 'package data.system.authz\n\nx := 1\n'],
      ['a nested system', 'package app.system\n\nx := 1\n'],
    ])('is not what %s is', async (_name, source) => {
      fetchMock.mockResolvedValueOnce(notFound()).mockResolvedValueOnce(okResponse({}));
      const server = makeServer();
      registerServerManagementTools(server, baseConfig);
      const env = await callTool(server, 'opa_put_policy', { id: 'p', source });
      expect(env.ok).toBe(true);
      expect(lastFetchCall().init.method).toBe('PUT');
    });

    it('is uploaded with allowSystemPackage: true', async () => {
      fetchMock.mockResolvedValueOnce(notFound()).mockResolvedValueOnce(okResponse({}));
      const server = makeServer();
      registerServerManagementTools(server, baseConfig);
      const env = await callTool(server, 'opa_put_policy', {
        id: 'authz',
        source: 'package system.authz\n\ndefault allow := true\n',
        allowSystemPackage: true,
      });
      expect(env.data).toEqual({ id: 'authz', replaced: false });
      expect(lastFetchCall().init.method).toBe('PUT');
    });

    it('says why when the server protects the package itself', async () => {
      fetchMock.mockResolvedValueOnce(notFound()).mockResolvedValueOnce(protectedAnswer());
      const server = makeServer();
      registerServerManagementTools(server, baseConfig);
      const env = await callTool(server, 'opa_put_policy', {
        id: 'authz',
        source: 'package system.authz\n\ndefault allow := true\n',
        allowSystemPackage: true,
      });
      expect(env.error?.code).toBe('INVALID_INPUT');
      expect(env.error?.message).toMatch(/the policy uploaded is in a protected package/);
      expect(env.error?.hint).toMatch(/server\.apis\.policy\.allowed_packages/);
    });

    it('says why when the existing policy under that id is protected', async () => {
      fetchMock.mockResolvedValueOnce(protectedAnswer());
      const server = makeServer();
      registerServerManagementTools(server, baseConfig);
      const env = await callTool(server, 'opa_put_policy', {
        id: 'authz',
        source: 'package app\n\nx := 1\n',
      });
      expect(env.error?.code).toBe('INVALID_INPUT');
      expect(env.error?.message).toMatch(
        /the policy stored under this id is in a protected package/,
      );
      expect(env.error?.hint).toMatch(/use another id/);
      expect(fetchMock).toHaveBeenCalledTimes(1);
    });

    it.each(['opa_get_policy', 'opa_delete_policy'])(
      'says why when %s is refused for one',
      async (tool) => {
        fetchMock.mockResolvedValueOnce(protectedAnswer());
        const server = makeServer();
        registerServerManagementTools(server, baseConfig);
        const env = await callTool(server, tool, { id: 'authz' });
        expect(env.error?.code).toBe('INVALID_INPUT');
        expect(env.error?.message).toMatch(/in a protected package/);
      },
    );

    it('still reports any other 400 as before', async () => {
      fetchMock.mockResolvedValueOnce(
        okResponse({ code: 'invalid_parameter', message: 'something else' }, { status: 400 }),
      );
      const server = makeServer();
      registerServerManagementTools(server, baseConfig);
      const env = await callTool(server, 'opa_get_policy', { id: 'x' });
      expect(env.error?.code).toBe('UNKNOWN_ERROR');
    });
  });

  it('surfaces a 5xx as UNKNOWN_ERROR with status in details', async () => {
    fetchMock
      .mockResolvedValueOnce(notFound())
      .mockResolvedValueOnce(okResponse({ message: 'internal error' }, { status: 500 }));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool(server, 'opa_put_policy', {
      id: 'rbac',
      source: 'package rbac',
    });
    expect(env.error?.code).toBe('UNKNOWN_ERROR');
    const details = env.error?.details as { status?: number };
    expect(details.status).toBe(500);
  });
});

describe('opa_delete_policy', () => {
  it('reads the policy, then issues DELETE and reports deletion', async () => {
    fetchMock
      .mockResolvedValueOnce(okResponse({ result: { id: 'rbac', raw: 'package rbac\n' } }))
      .mockResolvedValueOnce(okResponse({}));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool<{ deleted: boolean }>(server, 'opa_delete_policy', {
      id: 'rbac',
    });
    expect(env.ok).toBe(true);
    expect(env.data?.deleted).toBe(true);
    expect(lastFetchCall().init.method).toBe('DELETE');
  });

  it('maps 404 to POLICY_NOT_FOUND', async () => {
    fetchMock.mockResolvedValueOnce(okResponse({ message: 'not found' }, { status: 404 }));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool(server, 'opa_delete_policy', { id: 'missing' });
    expect(env.error?.code).toBe('POLICY_NOT_FOUND');
  });
});

// ─── Data ─────────────────────────────────────────────────────────────────

describe('opa_get_data', () => {
  it('translates dotted path to slash form', async () => {
    fetchMock.mockResolvedValueOnce(okResponse({ result: { id: 'alice' } }));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    await callTool(server, 'opa_get_data', { path: 'users.alice' });
    expect(lastFetchCall().url).toBe('http://localhost:8181/v1/data/users/alice');
  });

  it('handles slash-form paths transparently', async () => {
    fetchMock.mockResolvedValueOnce(okResponse({ result: 'ok' }));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    await callTool(server, 'opa_get_data', { path: '/users/alice' });
    expect(lastFetchCall().url).toBe('http://localhost:8181/v1/data/users/alice');
  });

  it('strips a leading data. prefix', async () => {
    fetchMock.mockResolvedValueOnce(okResponse({ result: 'ok' }));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    await callTool(server, 'opa_get_data', { path: 'data.users.alice' });
    expect(lastFetchCall().url).toBe('http://localhost:8181/v1/data/users/alice');
  });
});

describe('opa_put_data', () => {
  it('PUTs JSON body at the data path', async () => {
    fetchMock.mockResolvedValueOnce(okResponse({}));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    await callTool(server, 'opa_put_data', {
      path: 'users.alice',
      value: { roles: ['admin'] },
    });
    const { url, init } = lastFetchCall();
    expect(url).toBe('http://localhost:8181/v1/data/users/alice');
    expect(init.method).toBe('PUT');
    expect(JSON.parse(init.body as string)).toEqual({ roles: ['admin'] });
  });

  it('re-hydrates a JSON-string array value before PUT (MCP client stringification)', async () => {
    // ["alice"] arrives as the string '["alice"]'; without re-hydration OPA
    // would store the literal string, corrupting the data document.
    fetchMock.mockResolvedValueOnce(okResponse({}));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    await callTool(server, 'opa_put_data', { path: 'config.admins', value: '["alice"]' });
    expect(JSON.parse(lastFetchCall().init.body as string)).toEqual(['alice']);
  });
});

describe('opa_delete_data', () => {
  it('issues DELETE to the correct URL and returns { path, deleted: true }', async () => {
    fetchMock.mockResolvedValueOnce(okResponse({}));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool<{ path: string; deleted: boolean }>(server, 'opa_delete_data', {
      path: 'users.alice',
    });
    expect(env.ok).toBe(true);
    expect(env.data?.path).toBe('users.alice');
    expect(env.data?.deleted).toBe(true);

    const { url, init } = lastFetchCall();
    expect(url).toBe('http://localhost:8181/v1/data/users/alice');
    expect(init.method).toBe('DELETE');
  });

  it('translates dotted path to slash form', async () => {
    fetchMock.mockResolvedValueOnce(okResponse({}));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    await callTool(server, 'opa_delete_data', { path: 'rbac.roles.admin' });
    expect(lastFetchCall().url).toBe('http://localhost:8181/v1/data/rbac/roles/admin');
  });

  it('handles slash-form paths transparently', async () => {
    fetchMock.mockResolvedValueOnce(okResponse({}));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    await callTool(server, 'opa_delete_data', { path: '/users/alice' });
    expect(lastFetchCall().url).toBe('http://localhost:8181/v1/data/users/alice');
  });

  it('strips a leading data. prefix', async () => {
    fetchMock.mockResolvedValueOnce(okResponse({}));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    await callTool(server, 'opa_delete_data', { path: 'data.users.alice' });
    expect(lastFetchCall().url).toBe('http://localhost:8181/v1/data/users/alice');
  });

  it('sends no request body and no Content-Type header', async () => {
    // DELETE /v1/data/{path} must be a bodyless request. A body on a
    // DELETE can confuse intermediate proxies and is not part of the
    // OPA REST API contract.
    fetchMock.mockResolvedValueOnce(okResponse({}));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    await callTool(server, 'opa_delete_data', { path: 'users.alice' });

    const { init } = lastFetchCall();
    expect(init.body).toBeUndefined();
    const headers = init.headers as Record<string, string>;
    expect(headers['Content-Type']).toBeUndefined();
  });

  it('attaches the bearer token when OPA_TOKEN is configured', async () => {
    fetchMock.mockResolvedValueOnce(okResponse({}));
    const server = makeServer();
    registerServerManagementTools(server, { ...baseConfig, opaToken: 'my-secret-token' });
    await callTool(server, 'opa_delete_data', { path: 'users.alice' });

    const headers = lastFetchCall().init.headers as Record<string, string>;
    expect(headers['Authorization']).toBe('Bearer my-secret-token');
  });

  it('maps a 404 response to DATA_NOT_FOUND', async () => {
    fetchMock.mockResolvedValueOnce(
      okResponse({ message: 'document does not exist' }, { status: 404 }),
    );
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool(server, 'opa_delete_data', { path: 'users.nonexistent' });
    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('DATA_NOT_FOUND');
    const details = env.error?.details as { status?: number; body?: unknown };
    expect(details.status).toBe(404);
  });

  it('maps a connection failure to OPA_UNREACHABLE', async () => {
    fetchMock.mockRejectedValueOnce(new Error('ECONNREFUSED'));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool(server, 'opa_delete_data', { path: 'users.alice' });
    expect(env.error?.code).toBe('OPA_UNREACHABLE');
    expect(env.error?.hint).toMatch(/curl/);
  });

  it('maps a 401 response to OPA_AUTH_FAILED', async () => {
    fetchMock.mockResolvedValueOnce(okResponse({ error: 'unauthorized' }, { status: 401 }));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool(server, 'opa_delete_data', { path: 'users.alice' });
    expect(env.error?.code).toBe('OPA_AUTH_FAILED');
    expect(env.error?.hint).toMatch(/OPA_TOKEN/);
  });

  it('maps a 5xx response to UNKNOWN_ERROR with status in details', async () => {
    fetchMock.mockResolvedValueOnce(
      okResponse({ message: 'internal server error' }, { status: 500 }),
    );
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool(server, 'opa_delete_data', { path: 'users.alice' });
    expect(env.error?.code).toBe('UNKNOWN_ERROR');
    expect(env.error?.message).toContain('HTTP 500');
    const details = env.error?.details as { status?: number };
    expect(details.status).toBe(500);
  });

  it('rejects a percent-encoded path traversal and issues no fetch', async () => {
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool(server, 'opa_delete_data', { path: '%2e%2e/v1/config' });
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('rejects a double percent-encoded traversal and issues no fetch', async () => {
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool(server, 'opa_delete_data', {
      path: '%2e%2e/%2e%2e/v1/policies',
    });
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe('data tools — path traversal rejection', () => {
  it('opa_get_data rejects percent-encoded traversal', async () => {
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool(server, 'opa_get_data', { path: '%2e%2e/v1/config' });
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('opa_put_data rejects percent-encoded traversal', async () => {
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool(server, 'opa_put_data', {
      path: '%2e%2e/%2e%2e/v1/data',
      value: {},
    });
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('opa_patch_data rejects percent-encoded traversal', async () => {
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool(server, 'opa_patch_data', {
      path: '%2e%2e/v1/policies',
      operations: [{ op: 'add', path: '/x', value: 1 }],
    });
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('opa_query_decision says whether the decision is defined', async () => {
    fetchMock
      .mockResolvedValueOnce(okResponse({}))
      .mockResolvedValueOnce(okResponse({ result: false }));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const none = await callTool<{ defined: boolean; result?: unknown }>(
      server,
      'opa_query_decision',
      { path: 'rbac/allow', input: {} },
    );
    expect(none.data?.defined).toBe(false);
    expect(none.data?.result).toBeUndefined();
    const decided = await callTool<{ defined: boolean; result?: unknown }>(
      server,
      'opa_query_decision',
      { path: 'rbac/allow', input: {} },
    );
    // false is a decision; only a missing result is undefined.
    expect(decided.data?.defined).toBe(true);
    expect(decided.data?.result).toBe(false);
  });

  it('opa_query_decision rejects percent-encoded traversal', async () => {
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool(server, 'opa_query_decision', {
      path: '%2e%2e/v1/config',
    });
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe('data tools — error paths', () => {
  it('opa_get_data surfaces OPA_UNREACHABLE on connection failure', async () => {
    fetchMock.mockRejectedValueOnce(new Error('ECONNREFUSED'));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool(server, 'opa_get_data', { path: 'users.alice' });
    expect(env.error?.code).toBe('OPA_UNREACHABLE');
  });

  it('opa_put_data surfaces a 5xx as UNKNOWN_ERROR with details', async () => {
    fetchMock.mockResolvedValueOnce(okResponse({ error: 'oops' }, { status: 500 }));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool(server, 'opa_put_data', {
      path: 'users.alice',
      value: { roles: ['admin'] },
    });
    expect(env.error?.code).toBe('UNKNOWN_ERROR');
    expect((env.error?.details as { status?: number }).status).toBe(500);
  });

  it('opa_patch_data surfaces a 4xx as UNKNOWN_ERROR', async () => {
    fetchMock.mockResolvedValueOnce(okResponse({ error: 'bad patch' }, { status: 400 }));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool(server, 'opa_patch_data', {
      path: 'users',
      operations: [{ op: 'add', path: '/x', value: 1 }],
    });
    expect(env.error?.code).toBe('UNKNOWN_ERROR');
  });
});

describe('opa_query_decision and opa_compile_query — error paths', () => {
  it('opa_query_decision surfaces OPA_UNREACHABLE on connection failure', async () => {
    fetchMock.mockRejectedValueOnce(new Error('ECONNREFUSED'));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool(server, 'opa_query_decision', {
      path: 'rbac.allow',
      input: { user: 'alice' },
    });
    expect(env.error?.code).toBe('OPA_UNREACHABLE');
  });

  it('opa_query_decision sends an empty body when no input is provided', async () => {
    fetchMock.mockResolvedValueOnce(okResponse({ result: true }));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    await callTool(server, 'opa_query_decision', { path: 'rbac.allow' });
    const body = JSON.parse(lastFetchCall().init.body as string) as Record<string, unknown>;
    expect(body).toEqual({});
  });

  it('opa_compile_query surfaces OPA_AUTH_FAILED on 401', async () => {
    fetchMock.mockResolvedValueOnce(okResponse({ error: 'no auth' }, { status: 401 }));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool(server, 'opa_compile_query', {
      query: 'data.rbac.allow',
    });
    expect(env.error?.code).toBe('OPA_AUTH_FAILED');
  });
});

describe('opa_patch_data', () => {
  it('sends application/json-patch+json with the operations array', async () => {
    fetchMock.mockResolvedValueOnce(okResponse({}));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    await callTool(server, 'opa_patch_data', {
      path: 'users',
      operations: [{ op: 'add', path: '/alice', value: { roles: ['admin'] } }],
    });
    const { init } = lastFetchCall();
    expect(init.method).toBe('PATCH');
    const headers = init.headers as Record<string, string>;
    expect(headers['Content-Type']).toBe('application/json-patch+json');
    expect(JSON.parse(init.body as string)).toEqual([
      { op: 'add', path: '/alice', value: { roles: ['admin'] } },
    ]);
  });

  it('re-hydrates a JSON-string op value before PATCH', async () => {
    fetchMock.mockResolvedValueOnce(okResponse({}));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    await callTool(server, 'opa_patch_data', {
      path: 'users',
      operations: [{ op: 'add', path: '/alice', value: '{"roles":["admin"]}' }],
    });
    expect(JSON.parse(lastFetchCall().init.body as string)).toEqual([
      { op: 'add', path: '/alice', value: { roles: ['admin'] } },
    ]);
  });
});

// ─── Decisions ────────────────────────────────────────────────────────────

describe('opa_query_decision', () => {
  it('POSTs {input} to the data path and returns result + explanation + metrics', async () => {
    fetchMock.mockResolvedValueOnce(
      okResponse({ result: true, explanation: ['enter'], metrics: { eval_ns: 12345 } }),
    );
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool<{
      result: unknown;
      explanation?: unknown;
      metrics?: unknown;
    }>(server, 'opa_query_decision', {
      path: 'rbac.allow',
      input: { user: 'alice' },
      explain: 'full',
      metrics: true,
    });
    expect(env.ok).toBe(true);
    expect(env.data?.result).toBe(true);
    expect(env.data?.explanation).toEqual(['enter']);

    const { url, init } = lastFetchCall();
    expect(url).toContain('/v1/data/rbac/allow');
    expect(url).toContain('explain=full');
    expect(url).toContain('metrics=true');
    expect(JSON.parse(init.body as string)).toEqual({ input: { user: 'alice' } });
  });

  it('re-hydrates a JSON-string input before POSTing (MCP client stringification)', async () => {
    // The MCP client serializes a z.unknown() input arg into a JSON string.
    // Without re-hydration the body would carry input as a quoted string and
    // the server would evaluate against an undefined input (wrong decision).
    fetchMock.mockResolvedValueOnce(okResponse({ result: true }));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    await callTool(server, 'opa_query_decision', {
      path: 'rbac.allow',
      input: '{"user":"alice"}',
    });
    expect(JSON.parse(lastFetchCall().init.body as string)).toEqual({
      input: { user: 'alice' },
    });
  });
});

describe('opa_compile_query (server-side partial eval)', () => {
  it('POSTs to /v1/compile with default unknowns ["input"]', async () => {
    fetchMock.mockResolvedValueOnce(okResponse({ result: { queries: [] } }));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    await callTool(server, 'opa_compile_query', { query: 'data.rbac.allow == true' });
    const { url, init } = lastFetchCall();
    expect(url).toBe('http://localhost:8181/v1/compile');
    const body = JSON.parse(init.body as string) as { unknowns: string[] };
    expect(body.unknowns).toEqual(['input']);
  });

  it('honors caller-provided unknowns', async () => {
    fetchMock.mockResolvedValueOnce(okResponse({ result: {} }));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    await callTool(server, 'opa_compile_query', {
      query: 'data.rbac.allow',
      unknowns: ['input.user', 'input.action'],
    });
    const body = JSON.parse(lastFetchCall().init.body as string) as { unknowns: string[] };
    expect(body.unknowns).toEqual(['input.user', 'input.action']);
  });

  // OPA does not use an input value under an unknown, so with the default
  // ["input"] the residual still asked for every field the input gave.
  it('refuses an input with the default unknowns, without calling the server', async () => {
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool(server, 'opa_compile_query', {
      query: 'data.rbac.allow == true',
      input: { user: 'alice' },
    });
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('warns about an input value that an unknown covers, with or without a target', async () => {
    fetchMock.mockResolvedValueOnce(okResponse({ result: { queries: [] } }));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool(server, 'opa_compile_query', {
      query: 'data.rbac.allow == true',
      input: { user: 'alice', action: 'read' },
      unknowns: ['input.action'],
    });
    expect(env.ok).toBe(true);
    expect(env.warnings?.[0]).toContain('input.action');

    fetchMock.mockResolvedValueOnce(
      okResponse(
        { result: { query: '' } },
        { contentType: 'application/vnd.opa.sql.postgresql+json' },
      ),
    );
    const filtered = await callTool(server, 'opa_compile_query', {
      target: 'sql.postgresql',
      path: 'filters/include',
      input: { fruits: { colour: 'green' } },
      unknowns: ['input.fruits'],
    });
    expect(filtered.ok).toBe(true);
    expect(filtered.warnings?.[0]).toContain('input.fruits');
  });
});

describe('opa_compile_query with a data filter target', () => {
  // Responses as OPA 1.23.0 sends them, content type included.
  const filterResponse = (target: string, body: unknown, status = 200) =>
    okResponse(body, { status, contentType: `application/vnd.opa.${target}+json` });

  it('POSTs to /v1/compile/{path} with the target as the Accept header', async () => {
    fetchMock.mockResolvedValueOnce(
      filterResponse('sql.postgresql', {
        result: { query: "WHERE fruits.colour = E'green'" },
      }),
    );
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool<{ target: string; result: { query: string } }>(
      server,
      'opa_compile_query',
      {
        target: 'sql.postgresql',
        path: 'filters.include',
        input: { colour: 'green' },
        unknowns: ['input.fruits'],
        tableMappings: { postgresql: { fruits: { $self: 'f' } } },
        maskRule: 'data.filters.masks',
      },
    );
    expect(env.data).toEqual({
      target: 'sql.postgresql',
      result: { query: "WHERE fruits.colour = E'green'" },
    });
    const { url, init } = lastFetchCall();
    expect(url).toBe('http://localhost:8181/v1/compile/filters/include');
    expect((init.headers as Record<string, string>)['Accept']).toBe(
      'application/vnd.opa.sql.postgresql+json',
    );
    expect(JSON.parse(init.body as string)).toEqual({
      input: { colour: 'green' },
      unknowns: ['input.fruits'],
      options: {
        targetSQLTableMappings: { postgresql: { fruits: { $self: 'f' } } },
        maskRule: 'data.filters.masks',
      },
    });
  });

  it('adds no unknowns of its own, leaving them to the policy annotation', async () => {
    fetchMock.mockResolvedValueOnce(filterResponse('ucast.all', { result: { query: {} } }));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    await callTool(server, 'opa_compile_query', { target: 'ucast.all', path: 'filters/include' });
    expect(JSON.parse(lastFetchCall().init.body as string)).toEqual({});
  });

  it('passes dialects for multitarget and returns the result per dialect', async () => {
    fetchMock.mockResolvedValueOnce(
      filterResponse('multitarget', {
        result: { ucast: { query: {} }, postgresql: { query: '' } },
      }),
    );
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool<{ result: unknown }>(server, 'opa_compile_query', {
      target: 'multitarget',
      path: 'filters/include',
      dialects: ['ucast+prisma', 'sql+postgresql'],
    });
    expect(env.data?.result).toEqual({ ucast: { query: {} }, postgresql: { query: '' } });
    const body = JSON.parse(lastFetchCall().init.body as string) as {
      options: { targetDialects: string[] };
    };
    expect(body.options.targetDialects).toEqual(['ucast+prisma', 'sql+postgresql']);
  });

  it('says a multitarget filter matches nothing when OPA returns an empty result', async () => {
    // What OPA 1.23 answers: {"result": {}}, not a missing result.
    fetchMock.mockResolvedValueOnce(filterResponse('multitarget', { result: {} }));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool(server, 'opa_compile_query', {
      target: 'multitarget',
      path: 'filters/include',
      dialects: ['sql+postgresql', 'ucast+all'],
    });
    expect(env.data).toEqual({ target: 'multitarget', matchesNothing: true });
  });

  it('says when OPA returned no filter, which is no matching row or no rule', async () => {
    fetchMock.mockResolvedValueOnce(filterResponse('sql.mysql', {}));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool(server, 'opa_compile_query', {
      target: 'sql.mysql',
      path: 'filters/include',
    });
    expect(env.data).toEqual({ target: 'sql.mysql', matchesNothing: true });
  });

  it('reports expressions the target cannot translate as EVAL_ERROR with their locations', async () => {
    const errors = [
      {
        code: 'pe_fragment_error',
        message: 'invalid builtin `startswith`: unsupported for SQL (mysql)',
        location: { file: 'bad', row: 8, col: 3 },
      },
    ];
    fetchMock.mockResolvedValueOnce(
      okResponse(
        { code: 'evaluation_error', message: 'error(s) occurred while evaluating query', errors },
        { status: 400 },
      ),
    );
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool(server, 'opa_compile_query', {
      target: 'sql.mysql',
      path: 'filters/include',
    });
    expect(env.error?.code).toBe('EVAL_ERROR');
    expect(env.error?.message).toContain('startswith');
    expect(env.error?.details).toEqual({ errors });
  });

  it('reports a target the server does not have as OPA_VERSION_UNSUPPORTED', async () => {
    // What OPA 1.22.4 answers for the Lucene target, added in 1.23.
    fetchMock.mockResolvedValueOnce(
      okResponse(
        {
          code: 'invalid_parameter',
          message: 'Accept header: unsupported header: application/vnd.opa.lucene.solr+json',
        },
        { status: 400 },
      ),
    );
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool(server, 'opa_compile_query', {
      target: 'lucene.solr',
      path: 'filters/include',
    });
    expect(env.error?.code).toBe('OPA_VERSION_UNSUPPORTED');
    expect(env.error?.hint).toMatch(/1\.23/);
  });

  it('refuses inconsistent arguments without calling OPA', async () => {
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const cases: Array<[Record<string, unknown>, RegExp]> = [
      [{ target: 'sql.mysql' }, /needs `path`/],
      [{ target: 'sql.mysql', path: 'f/include', query: 'data.x' }, /`query` is not used/],
      [{ target: 'multitarget', path: 'f/include' }, /needs `dialects`/],
      [{ target: 'sql.mysql', path: 'f/include', dialects: ['sql+mysql'] }, /only to `target/],
      [{ query: 'data.x', path: 'f/include' }, /only with `target`/],
      [{}, /Pass `query`/],
      [{ target: 'sql.mysql', path: '../v1/config' }, /traversal/],
    ];
    for (const [args, message] of cases) {
      const env = await callTool(server, 'opa_compile_query', args);
      expect(env.error?.code, JSON.stringify(args)).toBe('INVALID_INPUT');
      expect(env.error?.message, JSON.stringify(args)).toMatch(message);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

// ─── Status ───────────────────────────────────────────────────────────────

describe('opa_health', () => {
  it('hits /health on success and returns healthy: true', async () => {
    fetchMock.mockResolvedValueOnce(okResponse({}));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool<{ healthy: boolean }>(server, 'opa_health', {});
    expect(env.ok).toBe(true);
    expect(env.data?.healthy).toBe(true);
    expect(lastFetchCall().url).toMatch(/\/health/);
  });

  it('appends bundles=true when set', async () => {
    fetchMock.mockResolvedValueOnce(okResponse({}));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    await callTool(server, 'opa_health', { bundles: true });
    expect(lastFetchCall().url).toContain('bundles=true');
  });

  it('reports OPA_UNREACHABLE when the connection is refused', async () => {
    fetchMock.mockRejectedValueOnce(new Error('ECONNREFUSED'));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool(server, 'opa_health', {});
    expect(env.error?.code).toBe('OPA_UNREACHABLE');
  });

  it('reports a reachable but unhealthy server as a result, not an error', async () => {
    // A server that answers is reachable. Reporting an unactivated bundle as
    // OPA_UNREACHABLE told the caller to go start a server already running,
    // and the `healthy: false` the output type allows was unreachable.
    fetchMock.mockResolvedValueOnce(
      okResponse({ error: 'one or more bundles are not activated' }, { status: 500 }),
    );
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool<{ healthy: boolean; reason?: string }>(server, 'opa_health', {
      bundles: true,
    });
    expect(env.ok).toBe(true);
    expect(env.data?.healthy).toBe(false);
    expect(env.data?.reason).toBe('one or more bundles are not activated');
  });

  it('still reports an unreachable server as OPA_UNREACHABLE', async () => {
    fetchMock.mockRejectedValueOnce(new Error('ECONNREFUSED'));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool(server, 'opa_health', {});
    expect(env.error?.code).toBe('OPA_UNREACHABLE');
  });

  it('reports a 401 as an authentication failure, not a health result', async () => {
    fetchMock.mockResolvedValueOnce(okResponse({ error: 'unauthorized' }, { status: 401 }));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool(server, 'opa_health', {});
    expect(env.error?.code).toBe('OPA_AUTH_FAILED');
  });

  it('reports unhealthy without a reason when OPA gives no body', async () => {
    fetchMock.mockResolvedValueOnce(okResponse({}, { status: 503 }));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool<{ healthy: boolean; reason?: string }>(server, 'opa_health', {});
    expect(env.ok).toBe(true);
    expect(env.data?.healthy).toBe(false);
  });

  it('forwards both bundles and plugins when both are set', async () => {
    fetchMock.mockResolvedValueOnce(okResponse({}));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    await callTool(server, 'opa_health', { bundles: true, plugins: true });
    const url = lastFetchCall().url;
    expect(url).toContain('bundles=true');
    expect(url).toContain('plugins=true');
  });
});

describe('service header redaction', () => {
  beforeEach(() => {
    routeConfig = false;
  });

  // OPA drops the `credentials` block from GET /v1/config but returns
  // `headers` verbatim, and a header is the ordinary place to put an API key.
  const configDoc = {
    result: {
      services: {
        s1: {
          url: 'https://bundles.example.com',
          headers: { Authorization: 'Bearer live-token', 'X-Api-Key': 'live-key' },
        },
        s2: { url: 'https://other.example.com' },
      },
      bundles: { authz: { service: 's1' } },
    },
  };

  for (const tool of ['opa_config', 'opa_status'] as const) {
    it(`${tool} redacts header values and keeps the names`, async () => {
      fetchMock.mockResolvedValueOnce(okResponse(configDoc));
      const server = makeServer();
      registerServerManagementTools(server, baseConfig);
      const env = await callTool<Record<string, unknown>>(server, tool, {});
      const text = JSON.stringify(env.data);
      expect(text).not.toContain('live-token');
      expect(text).not.toContain('live-key');
      expect(text).toContain('Authorization');
      expect(text).toContain('X-Api-Key');
      expect(text).toContain('https://bundles.example.com');
      expect(text).toContain('https://other.example.com');
      expect(text).toContain('authz');
    });
  }

  // OPA also takes `services` as a list of named services and returns it as
  // written; that form went out with its headers intact.
  for (const tool of ['opa_config', 'opa_status'] as const) {
    it(`${tool} redacts headers in a services list, and a password in a service URL`, async () => {
      fetchMock.mockResolvedValueOnce(
        okResponse({
          result: {
            services: [
              { name: 's1', headers: { Authorization: 'Bearer LEAK-LIST-HEADER' } },
              { name: 's2', url: 'https://bob:LEAK-URL-PASSWORD@bundles.example.com/v1' },
            ],
          },
        }),
      );
      const server = makeServer();
      registerServerManagementTools(server, baseConfig);
      const env = await callTool<Record<string, unknown>>(server, tool, {});
      const text = JSON.stringify(env.data);
      expect(text).not.toContain('LEAK-LIST-HEADER');
      expect(text).not.toContain('LEAK-URL-PASSWORD');
      expect(text).not.toContain('bob');
      expect(text).toContain('Authorization');
      expect(text).toContain('"name":"s1"');
      expect(text).toContain('bundles.example.com/v1');
    });
  }

  it('leaves a document with no services alone', async () => {
    fetchMock.mockResolvedValueOnce(okResponse({ result: { labels: { id: 'x' } } }));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool<{ config: unknown }>(server, 'opa_config', {});
    expect(env.data?.config).toEqual({ labels: { id: 'x' } });
  });
});
describe('opa_status and opa_config', () => {
  beforeEach(() => {
    routeConfig = false;
  });

  it('opa_status fetches /v1/config and returns the result under the status key', async () => {
    const configBody = {
      default_decision: '/system/main',
      plugins: { bundle: {} },
    };
    fetchMock.mockResolvedValueOnce(okResponse({ result: configBody }));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool<{ status: typeof configBody }>(server, 'opa_status', {});
    expect(env.ok).toBe(true);
    expect(lastFetchCall().url).toBe('http://localhost:8181/v1/config');
    expect(env.data?.status).toEqual(configBody);
  });

  it('opa_status falls back to the raw response when there is no result wrapper', async () => {
    const rawConfig = { default_decision: '/system/main' };
    fetchMock.mockResolvedValueOnce(okResponse(rawConfig));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool<{ status: typeof rawConfig }>(server, 'opa_status', {});
    expect(env.ok).toBe(true);
    expect(env.data?.status).toEqual(rawConfig);
  });

  it('opa_status surfaces OPA_UNREACHABLE through the catch path', async () => {
    fetchMock.mockRejectedValueOnce(new Error('ECONNREFUSED'));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool(server, 'opa_status', {});
    expect(env.error?.code).toBe('OPA_UNREACHABLE');
  });

  it('opa_config returns the unwrapped result', async () => {
    fetchMock.mockResolvedValueOnce(okResponse({ result: { plugins: { bundle: {} } } }));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool<{ config: { plugins?: unknown } }>(server, 'opa_config', {});
    expect(env.ok).toBe(true);
    expect(env.data?.config).toEqual({ plugins: { bundle: {} } });
  });

  it('opa_config falls back to the raw response when there is no result wrapper', async () => {
    fetchMock.mockResolvedValueOnce(okResponse({ default_decision: '/system/main' }));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool<{ config: { default_decision?: string } }>(server, 'opa_config', {});
    expect(env.ok).toBe(true);
    expect(env.data?.config.default_decision).toBe('/system/main');
  });

  it('opa_config surfaces OPA_AUTH_FAILED on 401', async () => {
    fetchMock.mockResolvedValueOnce(okResponse({ error: 'no auth' }, { status: 401 }));
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    const env = await callTool(server, 'opa_config', {});
    expect(env.error?.code).toBe('OPA_AUTH_FAILED');
  });
});

// ─── Protected namespaces ─────────────────────────────────────────────────

describe('protected namespaces', () => {
  const notFound = () => okResponse({ code: 'resource_not_found' }, { status: 404 });
  const stored = (raw: string) => okResponse({ result: { id: 'p', raw } });
  const authzElsewhere = () =>
    configMock.mockImplementation(() =>
      okResponse({ result: { default_authorization_decision: '/authz/allow' } }),
    );
  const setup = () => {
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    return server;
  };

  describe('opa_put_policy', () => {
    it('does not replace a system policy stored under the id', async () => {
      fetchMock.mockResolvedValueOnce(stored('package system.authz\n\ndefault allow := true\n'));
      const env = await callTool(setup(), 'opa_put_policy', {
        id: 'p',
        source: 'package app\n\nx := 1\n',
      });
      expect(env.error?.code).toBe('INVALID_INPUT');
      expect(env.error?.message).toMatch(/stored under id `p` is in package `system`/);
      expect(fetchMock).toHaveBeenCalledTimes(1);
    });

    it('replaces it with allowSystemPackage: true', async () => {
      fetchMock
        .mockResolvedValueOnce(stored('package system.authz\n\ndefault allow := true\n'))
        .mockResolvedValueOnce(okResponse({}));
      const env = await callTool(setup(), 'opa_put_policy', {
        id: 'p',
        source: 'package app\n\nx := 1\n',
        allowSystemPackage: true,
      });
      expect(env.data).toEqual({ id: 'p', replaced: true });
    });

    it("refuses the package of the server's configured authorization decision", async () => {
      authzElsewhere();
      const env = await callTool(setup(), 'opa_put_policy', {
        id: 'p',
        source: 'package authz\n\ndefault allow := true\n',
      });
      expect(env.error?.code).toBe('INVALID_INPUT');
      expect(env.error?.message).toMatch(
        /package `authz`.*default_authorization_decision \/authz\/allow/,
      );
      expect(fetchMock).not.toHaveBeenCalled();
    });

    it('uploads any other package on that server', async () => {
      authzElsewhere();
      fetchMock.mockResolvedValueOnce(notFound()).mockResolvedValueOnce(okResponse({}));
      const env = await callTool(setup(), 'opa_put_policy', {
        id: 'p',
        source: 'package app\n\nx := 1\n',
      });
      expect(env.ok).toBe(true);
    });

    it('knows only system when the configuration cannot be read', async () => {
      configMock.mockImplementation(() => okResponse({ code: 'unauthorized' }, { status: 403 }));
      fetchMock.mockResolvedValueOnce(notFound()).mockResolvedValueOnce(okResponse({}));
      const env = await callTool(setup(), 'opa_put_policy', {
        id: 'p',
        source: 'package authz\n\nx := 1\n',
      });
      expect(env.ok).toBe(true);
    });

    it('does not read the configuration for a system package', async () => {
      await callTool(setup(), 'opa_put_policy', { id: 'p', source: 'package system\n\nx := 1\n' });
      expect(configMock).not.toHaveBeenCalled();
    });
  });

  describe('opa_delete_policy', () => {
    it('does not delete a system policy', async () => {
      fetchMock.mockResolvedValueOnce(stored('package system.authz\n\ndefault allow := true\n'));
      const env = await callTool(setup(), 'opa_delete_policy', { id: 'p' });
      expect(env.error?.code).toBe('INVALID_INPUT');
      expect(env.error?.message).toMatch(/stored under id `p` is in package `system`/);
      expect(fetchMock).toHaveBeenCalledTimes(1);
    });

    it('deletes it with allowSystemPackage: true, without reading it first', async () => {
      fetchMock.mockResolvedValueOnce(okResponse({}));
      const env = await callTool(setup(), 'opa_delete_policy', {
        id: 'p',
        allowSystemPackage: true,
      });
      expect(env.data).toEqual({ id: 'p', deleted: true });
      expect(fetchMock).toHaveBeenCalledTimes(1);
      expect(lastFetchCall().init.method).toBe('DELETE');
    });

    it('says a missing policy is not found, from the read', async () => {
      fetchMock.mockResolvedValueOnce(notFound());
      const env = await callTool(setup(), 'opa_delete_policy', { id: 'p' });
      expect(env.error?.code).toBe('POLICY_NOT_FOUND');
      expect(fetchMock).toHaveBeenCalledTimes(1);
    });
  });

  describe('data tools', () => {
    it.each([
      ['opa_put_data', { path: 'system/authz/tokens', value: ['agent'] }],
      ['opa_put_data', { path: 'system.authz', value: {} }],
      ['opa_put_data', { segments: ['system', 'authz'], value: {} }],
      ['opa_delete_data', { path: 'system/authz' }],
      ['opa_patch_data', { path: 'system', operations: [{ op: 'add', path: '/x', value: 1 }] }],
      ['opa_patch_data', { operations: [{ op: 'add', path: '/system/authz/x', value: 1 }] }],
      ['opa_patch_data', { operations: [{ op: 'replace', path: '', value: {} }] }],
      // OPA trims the pointer of `/` at both ends and percent-decodes it.
      ['opa_patch_data', { operations: [{ op: 'replace', path: '/', value: { app: 1 } }] }],
      ['opa_patch_data', { operations: [{ op: 'add', path: 'system', value: {} }] }],
      ['opa_patch_data', { operations: [{ op: 'add', path: '//system', value: {} }] }],
      ['opa_patch_data', { operations: [{ op: 'add', path: '/system//', value: {} }] }],
      ['opa_patch_data', { operations: [{ op: 'add', path: '/%73ystem', value: {} }] }],
      [
        'opa_patch_data',
        { operations: [{ op: 'add', path: 'system/authz/tokens/-', value: 'x' }] },
      ],
      [
        'opa_patch_data',
        {
          operations: [
            { op: 'add', path: '/app', value: 1 },
            { op: 'remove', path: '/system' },
          ],
        },
      ],
    ])('%s refuses %j under system', async (tool, args) => {
      const env = await callTool(setup(), tool, args);
      expect(env.error?.code).toBe('INVALID_INPUT');
      expect(env.error?.hint).toMatch(/allowSystemData: true/);
      expect(fetchMock).not.toHaveBeenCalled();
    });

    it("refuses the configured authorization decision's data too", async () => {
      authzElsewhere();
      const env = await callTool(setup(), 'opa_put_data', { path: 'authz/users', value: [] });
      expect(env.error?.code).toBe('INVALID_INPUT');
      expect(env.error?.message).toMatch(/`authz`.*default_authorization_decision/);
    });

    it.each([
      ['opa_put_data', { path: 'system/authz/tokens', value: ['agent'], allowSystemData: true }],
      ['opa_delete_data', { path: 'system/authz', allowSystemData: true }],
      [
        'opa_patch_data',
        { operations: [{ op: 'remove', path: '/system' }], allowSystemData: true },
      ],
    ])('%s writes with allowSystemData: true', async (tool, args) => {
      fetchMock.mockResolvedValueOnce(okResponse({}));
      const env = await callTool(setup(), tool, args);
      expect(env.ok).toBe(true);
      expect(fetchMock).toHaveBeenCalledTimes(1);
    });

    it.each([
      ['opa_put_data', { path: 'systemd/x', value: 1 }],
      ['opa_put_data', { segments: ['app', 'system'], value: 1 }],
      ['opa_patch_data', { operations: [{ op: 'add', path: '/sys~1tem', value: 1 }] }],
    ])('%s leaves %j alone', async (tool, args) => {
      fetchMock.mockResolvedValueOnce(okResponse({}));
      const env = await callTool(setup(), tool, args);
      expect(env.ok).toBe(true);
    });
  });
});

describe('protected namespaces, round two', () => {
  const setup = () => {
    const server = makeServer();
    registerServerManagementTools(server, baseConfig);
    return server;
  };

  it('reads patch pointers the way OPA does', () => {
    expect(patchRootKey('/system/authz')).toBe('system');
    expect(patchRootKey('system')).toBe('system');
    expect(patchRootKey('//system//')).toBe('system');
    expect(patchRootKey('/%73ystem')).toBe('system');
    expect(patchRootKey('/%zz')).toBe('%zz');
    expect(patchRootKey('/sys~1tem')).toBe('sys/tem');
    expect(patchRootKey('/~01')).toBe('~1');
    expect(patchRootKey('/')).toBeUndefined();
    expect(patchRootKey('')).toBeUndefined();
    expect(patchRootKey('///')).toBeUndefined();
  });

  it("refuses a root patch into the configured decision's data without a leading slash", async () => {
    configMock.mockImplementation(() =>
      okResponse({ result: { default_authorization_decision: '/authz/allow' } }),
    );
    const env = await callTool(setup(), 'opa_patch_data', {
      operations: [{ op: 'add', path: 'authz/users/-', value: 'agent' }],
    });
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('reads the configuration on every write that needs it, so a restart counts at once', async () => {
    fetchMock.mockResolvedValue(okResponse({}));
    const server = setup();
    configMock.mockImplementationOnce(() =>
      okResponse({ result: { default_authorization_decision: '/a/allow' } }),
    );
    expect((await callTool(server, 'opa_put_data', { path: 'b/users', value: [] })).ok).toBe(true);
    // OPA restarted with another authorization decision.
    configMock.mockImplementation(() =>
      okResponse({ result: { default_authorization_decision: '/b/allow' } }),
    );
    const refused = await callTool(server, 'opa_put_data', { path: 'b/users', value: [] });
    expect(refused.error?.code).toBe('INVALID_INPUT');
    expect(configMock).toHaveBeenCalledTimes(2);
  });

  it('does not ask again for a minute after the Config API is refused', async () => {
    configMock.mockImplementation(() => okResponse({ code: 'unauthorized' }, { status: 403 }));
    fetchMock.mockResolvedValue(okResponse({}));
    const server = setup();
    await callTool(server, 'opa_put_data', { path: 'app/a', value: 1 });
    await callTool(server, 'opa_put_data', { path: 'app/b', value: 2 });
    expect(configMock).toHaveBeenCalledTimes(1);
  });

  it("reads a stored policy's package from its AST when the source cannot be read", async () => {
    fetchMock.mockResolvedValueOnce(
      okResponse({
        result: {
          id: 'p',
          raw: '',
          ast: { package: { path: [{ value: 'data' }, { value: 'system' }, { value: 'authz' }] } },
        },
      }),
    );
    const env = await callTool(setup(), 'opa_put_policy', {
      id: 'p',
      source: 'package app\n\nx := 1\n',
    });
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(env.error?.message).toMatch(/stored under id `p` is in package `system`/);
  });

  it('treats a stored-policy answer without its policy as protected', async () => {
    fetchMock.mockResolvedValueOnce(okResponse({}));
    const env = await callTool(setup(), 'opa_put_policy', {
      id: 'p',
      source: 'package app\n\nx := 1\n',
    });
    expect(env.error?.code).toBe('INVALID_INPUT');
  });

  it('gives a configuration read that does not answer two seconds, then knows only system', async () => {
    configMock.mockImplementation(() => new Promise<Response>(() => {}) as unknown as Response);
    globalThis.fetch = ((url: string | URL, init?: RequestInit) =>
      String(url).endsWith('/v1/config')
        ? new Promise<Response>((_resolve, reject) => {
            init?.signal?.addEventListener('abort', () =>
              reject(new DOMException('aborted', 'AbortError')),
            );
          })
        : fetchMock(url, init)) as typeof fetch;
    fetchMock.mockResolvedValue(okResponse({}));
    let asked = 0;
    const answer = globalThis.fetch;
    globalThis.fetch = ((url: string | URL, init?: RequestInit) => {
      if (String(url).endsWith('/v1/config')) asked++;
      return answer(url, init);
    }) as typeof fetch;
    const server = setup();
    const started = Date.now();
    const env = await callTool(server, 'opa_put_data', { path: 'authz/users', value: [] });
    expect(env.ok).toBe(true);
    expect(Date.now() - started).toBeLessThan(5_000);
    // A timeout says nothing about the next request, so that one asks again.
    await callTool(server, 'opa_put_data', { path: 'authz/users', value: [] });
    expect(asked).toBe(2);
  }, 15_000);

  it('treats a stored policy it cannot read the package of as protected', async () => {
    fetchMock.mockResolvedValueOnce(okResponse({ result: { id: 'p' } }));
    const env = await callTool(setup(), 'opa_put_policy', {
      id: 'p',
      source: 'package app\n\nx := 1\n',
    });
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(env.error?.message).toMatch(/stored under id `p`/);
  });

  it("reads a stored policy's package from its AST when the source is missing", async () => {
    fetchMock
      .mockResolvedValueOnce(
        okResponse({
          result: { id: 'p', ast: { package: { path: [{ value: 'data' }, { value: 'app' }] } } },
        }),
      )
      .mockResolvedValueOnce(okResponse({}));
    const env = await callTool(setup(), 'opa_put_policy', {
      id: 'p',
      source: 'package app\n\nx := 1\n',
    });
    expect(env.ok).toBe(true);
  });

  it.each(['.', '..', 'a/./b', 'a/..', '../system'])(
    'refuses the policy id %s before any request',
    async (id) => {
      for (const tool of ['opa_get_policy', 'opa_put_policy', 'opa_delete_policy']) {
        const env = await callTool(setup(), tool, { id, source: 'package app\n' });
        expect(env.error?.code).toBe('INVALID_INPUT');
      }
      expect(fetchMock).not.toHaveBeenCalled();
    },
  );

  it('does not tell the caller about OPA 1.23.3 for a package OPA does not protect', async () => {
    configMock.mockImplementation(() =>
      okResponse({ result: { default_authorization_decision: '/authz/allow' } }),
    );
    const env = await callTool(setup(), 'opa_put_policy', {
      id: 'p',
      source: 'package authz\n\nx := 1\n',
    });
    expect(env.error?.hint).not.toMatch(/1\.23\.3/);
  });
});
