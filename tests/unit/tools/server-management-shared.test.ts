/**
 * Direct tests for the server-management _shared error mapper.
 *
 * Covers the branches the per-tool tests don't explicitly hit:
 * non-404 HTTP errors, plain Error objects (not OpaClient-typed),
 * and non-Error throws (string, number, undefined).
 */
import { describe, expect, it } from 'vitest';

import {
  OpaAuthError,
  OpaHttpError,
  OpaTimeoutError,
  OpaUnreachableError,
  OpaUrlCredentialsError,
} from '../../../src/lib/opa-client.js';
import { parseOpaDataPath } from '../../../src/tools/server-management/_paths.js';
import {
  mapOpaClientError,
  unreachableHint,
} from '../../../src/tools/server-management/_shared.js';

describe('parseOpaDataPath', () => {
  it('converts dotted form to slash API path', () => {
    const result = parseOpaDataPath('users.alice');
    expect(result.ok).toBe(true);
    if (result.ok) expect(result.apiPath).toBe('/v1/data/users/alice');
  });

  it('strips leading data. prefix', () => {
    const result = parseOpaDataPath('data.rbac.roles');
    expect(result.ok).toBe(true);
    if (result.ok) expect(result.apiPath).toBe('/v1/data/rbac/roles');
  });

  it('strips leading slashes', () => {
    const result = parseOpaDataPath('/users/alice');
    expect(result.ok).toBe(true);
    if (result.ok) expect(result.apiPath).toBe('/v1/data/users/alice');
  });

  it('rejects the root, which no data tool addresses through a path', () => {
    const result = parseOpaDataPath('');
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error.error?.code).toBe('INVALID_INPUT');
  });

  it('keeps a dot inside a key when the path is slash-separated', () => {
    // Splitting on both separators turned `example.com` into two segments and
    // read a different document than the one asked for.
    const result = parseOpaDataPath('hosts/example.com');
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.segments).toEqual(['hosts', 'example.com']);
      expect(result.apiPath).toBe('/v1/data/hosts/example.com');
    }
  });

  it('reads a path with no slash as dotted', () => {
    const result = parseOpaDataPath('hosts.example.com');
    expect(result.ok).toBe(true);
    if (result.ok) expect(result.segments).toEqual(['hosts', 'example', 'com']);
  });

  it('takes array segments literally, separators and all', () => {
    const result = parseOpaDataPath(['labels', 'app.kubernetes.io/name']);
    expect(result.ok).toBe(true);
    // OPA decodes the segment, so the slash stays part of the key.
    if (result.ok) expect(result.apiPath).toBe('/v1/data/labels/app.kubernetes.io%2Fname');
  });

  it('encodes characters that would otherwise end the path', () => {
    const cases: Array<[string, string]> = [
      ['a?b', '/v1/data/k/a%3Fb'],
      ['a#b', '/v1/data/k/a%23b'],
      ['100%', '/v1/data/k/100%25'],
      ['a b', '/v1/data/k/a%20b'],
      ['caf\u00e9', '/v1/data/k/caf%C3%A9'],
    ];
    for (const [key, expected] of cases) {
      const result = parseOpaDataPath(['k', key]);
      expect(result.ok, key).toBe(true);
      if (result.ok) expect(result.apiPath, key).toBe(expected);
    }
  });

  it.each<[string, string[]]>([
    ['a/b', ['a', 'b']],
    ['a.b', ['a', 'b']],
    ['data.a.b', ['a', 'b']],
    ['data/a/b/', ['a', 'b']],
    ['a["b.c"][0]', ['a', 'b.c', '0']],
    ['data["a"]["b"]', ['a', 'b']],
    ['data.labels["app.kubernetes.io/name"].x', ['labels', 'app.kubernetes.io/name', 'x']],
    ['a[`b"c`]', ['a', 'b"c']],
    ['a["q\\"uote"]', ['a', 'q"uote']],
    ['arr[ 1 ].x', ['arr', '1', 'x']],
    ['/v1/data/a/b', ['a', 'b']],
    ['v1/data/a', ['a']],
    // From the REST API, so a slash separates and escapes stand for characters.
    ['/v1/data/hosts.d', ['hosts.d']],
    ['/v1/data/a/b%2Fc%20d', ['a', 'b/c d']],
    // Everywhere else a percent sign is part of the key.
    ['hosts/a%20b', ['hosts', 'a%20b']],
    ['my-pkg.allow', ['my-pkg', 'allow']],
    ['data/data/x', ['data', 'x']],
    ['v1.data.x', ['v1', 'data', 'x']],
  ])('reads %s', (path, segments) => {
    const result = parseOpaDataPath(path);
    expect(result.ok && result.segments).toEqual(segments);
  });

  it.each([
    ['arr[0', /bracket or a quote/],
    ['a"b"', /bracket or a quote/],
    ['a/b[0]', /bracket or a quote/],
    ['a[-1]', /bracket or a quote/],
    ['a["b"]c', /bracket or a quote/],
    ['a["\\x"]', /bracket or a quote/],
    ['"a.b"', /bracket or a quote/],
    ['data.rbac.deny[msg]', /variable in brackets, \[msg\]/],
    ['/v1/data/a?pretty=true', /query string/],
    ['http://localhost:8181/v1/data/a', /is a URL/],
    ['a["b"][""]', /empty segment/],
    ['a..b', /empty segment/],
    ['/v1/data/a/%2e%2e/b', /traversal/],
  ])('refuses %s instead of guessing a document', (path, message) => {
    const result = parseOpaDataPath(path);
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.error.error?.code).toBe('INVALID_INPUT');
      expect(result.error.error?.message).toMatch(message);
      expect(result.error.error?.message).toContain(path);
    }
  });

  it('refuses keys that repeat the data root, which would name data.data', () => {
    const result = parseOpaDataPath(['data', 'rbac', 'allow']);
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error.error?.hint).toMatch(/Leave the first "data" out/);
  });

  it('gives the root only to a caller that can use it', () => {
    for (const path of ['data', '/', '/v1/data', 'data.']) {
      expect(parseOpaDataPath(path).ok, path).toBe(false);
      expect(parseOpaDataPath(path, { root: true }), path).toMatchObject({
        ok: true,
        apiPath: '/v1/data',
        segments: [],
      });
    }
  });

  it('reads a long run of slashes and brackets in good time', () => {
    const started = Date.now();
    parseOpaDataPath(`a${'/'.repeat(100_000)}b`);
    parseOpaDataPath(`a${'["b"]'.repeat(20_000)}[`);
    expect(Date.now() - started).toBeLessThan(2_000);
  });

  it('rejects a literal .. segment', () => {
    const result = parseOpaDataPath('../../v1/config');
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error.error?.message).toMatch(/traversal/);
  });

  it('rejects a .. segment supplied as an array element', () => {
    expect(parseOpaDataPath(['..', 'v1', 'config']).ok).toBe(false);
  });

  it('rejects an empty segment', () => {
    expect(parseOpaDataPath('users//alice').ok).toBe(false);
  });

  it('does not strip a prefix that merely starts with data', () => {
    const result = parseOpaDataPath('database/rows');
    expect(result.ok).toBe(true);
    if (result.ok) expect(result.segments).toEqual(['database', 'rows']);
  });

  it('strips a leading data/ root in slash form', () => {
    const result = parseOpaDataPath('data/rbac/roles');
    expect(result.ok).toBe(true);
    if (result.ok) expect(result.apiPath).toBe('/v1/data/rbac/roles');
  });

  it('rejects percent-encoded single .. traversal (%2e%2e)', () => {
    // Segments are encoded before they reach the wire, so this could not
    // escape /v1/data/ any more; a caller writing it still means to traverse.
    const result = parseOpaDataPath('%2e%2e/v1/config');
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error.error?.code).toBe('INVALID_INPUT');
  });

  it('rejects percent-encoded double .. traversal (%2e%2e/%2e%2e)', () => {
    const result = parseOpaDataPath('%2e%2e/%2e%2e/v1/config');
    expect(result.ok).toBe(false);
  });

  it('rejects uppercase percent-encoded .. traversal (%2E%2E)', () => {
    const result = parseOpaDataPath('%2E%2E/v1/config');
    expect(result.ok).toBe(false);
  });
});

describe('mapOpaClientError', () => {
  it('maps OpaUrlCredentialsError to OPA_URL_INVALID with the secret redacted', () => {
    const env = mapOpaClientError(
      new OpaUrlCredentialsError('http://alice:s3cret@opa.example.com'),
    );
    expect(env.error?.code).toBe('OPA_URL_INVALID');
    expect(JSON.stringify(env)).not.toContain('s3cret');
    expect(env.error?.hint).toMatch(/OPA_TOKEN/);
  });

  it('maps OpaTimeoutError to TIMEOUT, naming the limit, not to unreachable', () => {
    const env = mapOpaClientError(new OpaTimeoutError('http://opa.example.com', 15_000));
    expect(env.error?.code).toBe('TIMEOUT');
    expect(env.error?.message).toContain('15000 ms');
    expect(env.error?.hint).toMatch(/OPA_MCP_HTTP_TIMEOUT_MS/);
    expect(env.error?.hint).not.toMatch(/opa run --server/);
    expect(env.error?.details).toMatchObject({ url: 'http://opa.example.com', timeoutMs: 15_000 });
  });

  it('maps OpaUnreachableError with url + cause and helpful hint', () => {
    const err = new OpaUnreachableError('http://opa.example.com', new Error('refused'));
    const env = mapOpaClientError(err);
    expect(env.error?.code).toBe('OPA_UNREACHABLE');
    expect(env.error?.message).toContain('http://opa.example.com');
    expect(env.error?.hint).toMatch(/curl/);
    const details = env.error?.details as { url?: string };
    expect(details.url).toBe('http://opa.example.com');
  });

  it('in the Docker image, says localhost is the container and names host.docker.internal', () => {
    for (const url of ['http://localhost:8181', 'http://127.0.0.1:8181', 'http://[::1]:8181']) {
      expect(unreachableHint(url, 'docker'), url).toContain('host.docker.internal');
    }
    expect(unreachableHint('http://opa.internal:8181', 'docker')).toMatch(/curl/);
    expect(unreachableHint('http://localhost:8181', undefined)).toMatch(/curl/);
    expect(unreachableHint('not a url', 'docker')).toMatch(/curl/);
  });

  it.each([
    ['ENOTFOUND', 'http://opa:8181', /does not resolve/],
    ['DEPTH_ZERO_SELF_SIGNED_CERT', 'https://opa', /NODE_EXTRA_CA_CERTS/],
    ['UNABLE_TO_VERIFY_LEAF_SIGNATURE', 'https://opa', /NODE_EXTRA_CA_CERTS/],
    ['CERT_HAS_EXPIRED', 'https://opa', /renewed/],
    ['ERR_TLS_CERT_ALTNAME_INVALID', 'https://opa', /another host name/],
    ['ERR_SSL_PACKET_LENGTH_TOO_LONG', 'https://opa', /set OPA_URL to http:/],
    ['ERR_SSL_WRONG_VERSION_NUMBER', 'https://opa', /set OPA_URL to http:/],
    ['UND_ERR_SOCKET', 'http://opa', /set OPA_URL to https:/],
    // OPA with --authentication=tls ends a TLS 1.3 connection like this.
    ['UND_ERR_SOCKET', 'https://opa', /client certificate/],
    ['ERR_SSL_SSLV3_ALERT_HANDSHAKE_FAILURE', 'https://opa', /client certificate/],
    ['ECONNREFUSED', 'http://opa', /opa run --server/],
  ])('says what to do about %s at %s', (code, url, hint) => {
    const cause = Object.assign(new Error('the reason'), { code });
    const env = mapOpaClientError(
      new OpaUnreachableError(url, new TypeError('fetch failed', { cause })),
    );
    expect(env.error?.code).toBe('OPA_UNREACHABLE');
    expect(env.error?.message).toBe(`OPA server unreachable at ${url} (the reason, ${code})`);
    expect(env.error?.hint).toMatch(hint);
    expect(env.error?.details).toEqual({ url, cause: code });
  });

  it("gives a 401's reason, and tells a refused token from a missing one", () => {
    const refused = mapOpaClientError(new OpaAuthError('reader may not write', true));
    expect(refused.error?.message).toContain('401 Unauthorized: reader may not write.');
    expect(refused.error?.hint).toMatch(/was sent and refused/);
    expect(mapOpaClientError(new OpaAuthError()).error?.hint).toMatch(/Set OPA_TOKEN/);
    for (const env of [refused, mapOpaClientError(new OpaAuthError())]) {
      expect(env.error?.hint).not.toMatch(/remove the auth/i);
    }
  });

  it('tells an API that is turned off from a request that is refused', () => {
    // What `opa serve` answers for the policy API.
    const off = mapOpaClientError(
      new OpaHttpError(403, { code: 'invalid_operation', message: 'Policy API is disabled' }),
    );
    expect(off.error?.code).toBe('OPA_AUTH_FAILED');
    expect(off.error?.message).toBe(
      'The server does not offer this API (HTTP 403): Policy API is disabled.',
    );
    expect(off.error?.hint).toMatch(/opa serve/);
    const refused = mapOpaClientError(new OpaHttpError(403, '<h1>Forbidden</h1>'));
    expect(refused.error?.message).toBe('The request was refused with HTTP 403 Forbidden.');
    expect(refused.error?.hint).toMatch(/proxy in front/);
  });

  it.each<[string, number, Record<string, unknown>, string, RegExp]>([
    [
      'conflicting rule values',
      500,
      {
        code: 'internal_error',
        message: 'error(s) occurred while evaluating query',
        errors: [
          {
            code: 'eval_conflict_error',
            message: 'rule data.a.b produced conflicting values:\n  1 at a.rego:8\n  2 at a.rego:9',
            location: { file: 'a.rego', row: 9, col: 1 },
          },
        ],
      },
      'EVAL_ERROR',
      /conflicting values: 1 at a\.rego:8; 2 at a\.rego:9 \(a\.rego:9\)/,
    ],
    [
      'a path into the value of a rule',
      500,
      {
        code: 'internal_error',
        message:
          '1 error occurred: 1:1: rego_type_error: undefined ref: data.a.b.c\n\tdata.a.b.c\n\t^^^^^^^^^^\n\thave: boolean',
      },
      'EVAL_ERROR',
      /^rego_type_error: undefined ref: data\.a\.b\.c; have: boolean\.$/,
    ],
    [
      'a query that does not parse',
      400,
      {
        code: 'invalid_parameter',
        message: 'error(s) occurred while parsing query',
        errors: [
          {
            code: 'rego_parse_error',
            message: 'unexpected eq token',
            location: { row: 1, col: 10 },
          },
        ],
      },
      'INVALID_REGO',
      /unexpected eq token \(line 1\)/,
    ],
    [
      'a path a bundle owns',
      400,
      { code: 'invalid_parameter', message: 'path app is owned by bundle "good"' },
      'INVALID_INPUT',
      /owned by bundle "good"/,
    ],
    [
      'a write through a scalar',
      404,
      { code: 'resource_conflict', message: 'storage_write_conflict_error: /flag' },
      'INVALID_INPUT',
      /cannot write there: storage_write_conflict_error: \/flag/,
    ],
    [
      'a debug option `opa serve` refuses',
      400,
      { code: 'invalid_parameter', message: 'explain parameter is disabled' },
      'INVALID_INPUT',
      /explain parameter is disabled/,
    ],
  ])("leads with OPA's own message: %s", (_name, status, body, code, message) => {
    const env = mapOpaClientError(new OpaHttpError(status, body));
    expect(env.error?.code).toBe(code);
    expect(env.error?.message).toMatch(message);
  });

  it('maps OpaAuthError to OPA_AUTH_FAILED with a token-related hint', () => {
    const env = mapOpaClientError(new OpaAuthError());
    expect(env.error?.code).toBe('OPA_AUTH_FAILED');
    expect(env.error?.hint).toMatch(/OPA_TOKEN/);
  });

  it('maps OpaHttpError 404 to the caller-supplied notFoundCode', () => {
    const env = mapOpaClientError(
      new OpaHttpError(404, { code: 'resource_not_found', message: 'policy id "x"' }),
      'POLICY_NOT_FOUND',
    );
    expect(env.error?.code).toBe('POLICY_NOT_FOUND');
    const details = env.error?.details as { status?: number; body?: unknown };
    expect(details.status).toBe(404);
    expect(details.body).toEqual({ code: 'resource_not_found', message: 'policy id "x"' });
    expect(env.error?.message).toContain('policy id "x"');
  });

  it('maps OpaHttpError 404 to UNKNOWN_ERROR when no notFoundCode is provided', () => {
    const env = mapOpaClientError(new OpaHttpError(404, { code: 'resource_not_found' }));
    expect(env.error?.code).toBe('UNKNOWN_ERROR');
  });

  it('maps OpaHttpError 5xx to UNKNOWN_ERROR with status + body in details', () => {
    const env = mapOpaClientError(new OpaHttpError(500, { error: 'internal' }));
    expect(env.error?.code).toBe('UNKNOWN_ERROR');
    expect(env.error?.message).toContain('HTTP 500');
    const details = env.error?.details as { status?: number; body?: unknown };
    expect(details.status).toBe(500);
    expect(details.body).toEqual({ error: 'internal' });
  });

  it('maps OpaHttpError 400/422 the same way (any non-401 non-404 non-2xx)', () => {
    const bad = mapOpaClientError(new OpaHttpError(400, 'bad request'));
    const unproc = mapOpaClientError(new OpaHttpError(422, 'unprocessable'));
    expect(bad.error?.code).toBe('UNKNOWN_ERROR');
    expect(unproc.error?.code).toBe('UNKNOWN_ERROR');
    expect((bad.error?.details as { status?: number }).status).toBe(400);
    expect((unproc.error?.details as { status?: number }).status).toBe(422);
  });

  it('wraps a plain Error with its message but does not leak a stack trace to the client', () => {
    const env = mapOpaClientError(new TypeError('something went wrong'));
    expect(env.error?.code).toBe('UNKNOWN_ERROR');
    expect(env.error?.message).toBe('something went wrong');
    // The stack is logged server-side, never returned to the client (it would
    // leak absolute filesystem paths).
    expect(env.error?.details).toBeUndefined();
  });

  it('wraps a string throw with the value preserved in details', () => {
    const env = mapOpaClientError('oops a string was thrown');
    expect(env.error?.code).toBe('UNKNOWN_ERROR');
    expect(env.error?.message).toBe('Unknown error');
    expect(env.error?.details).toEqual({ value: 'oops a string was thrown' });
  });

  it('wraps a number throw without crashing', () => {
    const env = mapOpaClientError(42);
    expect(env.error?.code).toBe('UNKNOWN_ERROR');
    expect(env.error?.details).toEqual({ value: 42 });
  });

  it('wraps undefined / null without crashing', () => {
    const undef = mapOpaClientError(undefined);
    expect(undef.error?.code).toBe('UNKNOWN_ERROR');
    expect(undef.error?.details).toEqual({ value: undefined });

    const nullEnv = mapOpaClientError(null);
    expect(nullEnv.error?.code).toBe('UNKNOWN_ERROR');
    expect(nullEnv.error?.details).toEqual({ value: null });
  });

  it('preserves an empty body on OpaHttpError', () => {
    const env = mapOpaClientError(new OpaHttpError(503, ''));
    const details = env.error?.details as { body?: unknown };
    expect(details.body).toBe('');
  });
});
