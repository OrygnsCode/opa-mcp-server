/**
 * The state of a running OPA.
 */
import { describe, expect, it } from 'vitest';

import { redactServiceHeaders } from '../../../src/tools/server-management/status.js';
import { call, CONFIG, fakeOpa, reply } from './_fake-opa.js';

const { routes } = fakeOpa();

describe('opa_status', () => {
  const RUNNING = {
    result: {
      labels: { id: 'x', version: '1.23.3' },
      bundles: {
        bad: {
          name: 'bad',
          last_successful_activation: '0001-01-01T00:00:00Z',
          code: 'bundle_error',
          http_code: '403',
          message:
            'bundle read failed: Get "https://bob:pw@b.example.com/bad.tar.gz?X-Amz-Signature=5ec": forbidden',
          metrics: {},
        },
        good: {
          name: 'good',
          active_revision: 'rev-42',
          last_successful_activation: '2026-12-25T00:40:15.2133773Z',
          metrics: { timer_rego_load_bundles_ns: 1 },
        },
      },
      plugins: { bundle: { state: 'NOT_READY' }, status: { state: 'OK' } },
      metrics: { prometheus: { go_threads: {} } },
    },
  };
  const BUNDLES = { result: { bundles: { good: {}, bad: {} } } };

  it('shows plugins and bundles, short and without URL secrets', async () => {
    routes['GET /v1/config'] = BUNDLES;
    routes['GET /v1/status'] = RUNNING;
    const env = await call('opa_status', {});
    expect(env).toEqual({
      ok: true,
      data: {
        plugins: { bundle: 'NOT_READY', status: 'OK' },
        bundles: {
          bad: {
            lastActivation: 'never',
            error:
              'bundle_error: HTTP 403: bundle read failed: Get "https://b.example.com/bad.tar.gz?...": forbidden',
          },
          good: { activeRevision: 'rev-42', lastActivation: '2026-12-25T00:40:15.2133773Z' },
        },
        status: BUNDLES.result,
      },
    });
  });

  it('says what is missing when the server has bundles and no status plugin', async () => {
    routes['GET /v1/config'] = BUNDLES;
    routes['GET /v1/status'] = reply(500, {
      code: 'internal_error',
      message: 'status plugin not enabled',
    });
    const env = await call('opa_status', {});
    expect(env.data).toEqual({ status: BUNDLES.result });
    expect(env.warnings).toEqual([expect.stringMatching(/without the status plugin.*opa_health/)]);
    routes['GET /v1/config'] = CONFIG;
    expect((await call('opa_status', {})).warnings).toBeUndefined();
  });

  it('shows the state to a token that may not read the configuration', async () => {
    routes['GET /v1/config'] = reply(401, { code: 'unauthorized', message: 'not for readers' });
    routes['GET /v1/status'] = RUNNING;
    const env = await call('opa_status', {});
    expect(env.data?.['plugins']).toEqual({ bundle: 'NOT_READY', status: 'OK' });
    expect(env.data).not.toHaveProperty('status');
    expect(env.warnings).toEqual([expect.stringContaining('not for readers')]);
  });

  it('gives up the configuration before the state when both do not fit', async () => {
    routes['GET /v1/config'] = { result: { labels: { note: 'x'.repeat(2_000) } } };
    routes['GET /v1/status'] = RUNNING;
    const env = await call('opa_status', {}, { maxResponseBytes: 1_500 });
    expect(env.truncated).toBe(true);
    expect(env.data).toHaveProperty('bundles');
    expect(env.data).not.toHaveProperty('status');
  });
});

describe('the configuration shown', () => {
  it('leaves out the query of an address, which can be a signature', () => {
    expect(
      redactServiceHeaders({
        bundles: {
          a: { service: 's', resource: 'b/a.tar.gz?X-Amz-Signature=secret' },
          b: { resource: 'plain.tar.gz' },
        },
        discovery: { resource: '/discovery?sig=secret', service: 's' },
        decision_logs: { resource: '/logs?sig=secret', service: 's' },
        services: { s: { url: 'https://u:p@host/base?sig=secret' }, t: { url: 'https://host/' } },
      }),
    ).toEqual({
      bundles: { a: { service: 's', resource: 'b/a.tar.gz?...' }, b: { resource: 'plain.tar.gz' } },
      discovery: { resource: '/discovery?...', service: 's' },
      decision_logs: { resource: '/logs?...', service: 's' },
      services: {
        s: { url: 'https://redacted:redacted@host/base?...' },
        t: { url: 'https://host/' },
      },
    });
  });
});
