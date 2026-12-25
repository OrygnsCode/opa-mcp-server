/**
 * Servers at OPA_URL that are not OPA, or that stand in front of it.
 */
import { describe, expect, it } from 'vitest';

import { call, fakeOpa, reply, type Sent } from './_fake-opa.js';

const { routes } = fakeOpa();

describe('servers that are not OPA', () => {
  const TOOLS: Array<[string, Record<string, unknown>]> = [
    ['opa_health', {}],
    ['opa_list_policies', {}],
    ['opa_get_policy', { id: 'x' }],
    ['opa_put_policy', { id: 'x', source: 'package x\n' }],
    ['opa_delete_policy', { id: 'x' }],
    ['opa_get_data', { path: 'users' }],
    ['opa_get_data', { path: 'data' }],
    ['opa_put_data', { path: 'users', value: 1 }],
    ['opa_patch_data', { path: 'users', operations: [{ op: 'remove', path: '/x' }] }],
    ['opa_delete_data', { path: 'users' }],
    ['opa_query_decision', { path: 'rbac/allow' }],
    ['opa_compile_query', { query: 'data.rbac.allow == true' }],
    ['opa_compile_query', { target: 'sql.mysql', path: 'f/include' }],
    ['opa_status', {}],
    ['opa_config', {}],
  ];

  it.each(TOOLS)('%s %j does not take a web page for an answer', async (tool, args) => {
    routes['*'] = reply(200, '<!doctype html><title>Sign in</title>', 'text/html');
    const env = await call(tool, args);
    expect(env.error?.code).toBe('OPA_URL_INVALID');
    expect(env.error?.message).toMatch(/is not OPA: it answered with text\/html/);
  });

  it.each(TOOLS)('%s %j does not follow a redirect', async (tool, args) => {
    routes['*'] = (s: Sent) =>
      new Response(null, {
        status: 301,
        headers: { Location: `https://bob:pw@localhost${s.call.split(' ')[1]}` },
      });
    const env = await call(tool, args);
    expect(env.error?.code).toBe('OPA_URL_INVALID');
    expect(env.error?.hint).toContain('Set OPA_URL to https://localhost,');
    expect(JSON.stringify(env)).not.toMatch(/bob|pw@/);
  });

  it.each(TOOLS.slice(1))('%s %j does not take other JSON for an answer', async (tool, args) => {
    routes['*'] = { status: 'UP' };
    expect((await call(tool, args)).error?.code).toBe('OPA_URL_INVALID');
  });

  it('says when a health page is not the one OPA has', async () => {
    routes['*'] = { status: 'UP' };
    const env = await call('opa_health', {});
    expect(env.data).toEqual({ healthy: true });
    expect(env.warnings?.[0]).toMatch(/fields OPA does not send \(status\)/);
  });

  it('names the API path in OPA_URL as the mistake', async () => {
    for (const opaUrl of ['http://localhost:8181/v1', 'http://localhost:8181/v1/data/']) {
      const env = await call('opa_get_policy', { id: 'x' }, { opaUrl });
      expect(env.error?.code).toBe('OPA_URL_INVALID');
      expect(env.error?.hint).toContain('set it to http://localhost:8181.');
    }
  });

  it.each([
    [
      '502',
      reply(502, '<h1>Bad Gateway</h1>', 'text/html'),
      'OPA_UNREACHABLE',
      /could not reach OPA/,
    ],
    [
      'a gateway without a route',
      reply(404, { message: 'no Route matched' }),
      'OPA_URL_INVALID',
      /no OPA API/,
    ],
    [
      'TLS on the port',
      reply(400, 'Client sent an HTTP request to an HTTPS server.\n', 'text/plain'),
      'OPA_URL_INVALID',
      /speaks TLS/,
    ],
  ])('tells apart: %s', async (_name, answer, code, message) => {
    routes['*'] = answer;
    const env = await call('opa_get_policy', { id: 'x' });
    expect(env.error?.code).toBe(code);
    expect(env.error?.message).toMatch(message);
  });

  it('reports a proxy that cannot reach OPA as unhealthy, without its page', async () => {
    routes['*'] = reply(503, '<h1>Unavailable</h1>', 'text/html');
    expect((await call('opa_health', {})).data).toEqual({
      healthy: false,
      reason: 'HTTP 503 from something other than OPA',
    });
  });
});
