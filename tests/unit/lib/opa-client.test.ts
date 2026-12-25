/**
 * Direct unit tests for OpaClient.
 *
 * The tool-layer tests already exercise OpaClient through fetch
 * mocks. These tests pin the wire-level details - URL construction,
 * header propagation, body serialization, error mapping - so a future
 * refactor of OpaClient can't silently change them.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import type { Config } from '../../../src/config.js';
import {
  OpaAuthError,
  OpaClient,
  OpaHttpError,
  OpaNotOpaError,
  OpaRedirectError,
  OpaTimeoutError,
  OpaTokenError,
  OpaUnreachableError,
  OpaUrlCredentialsError,
  redactUrlCredentials,
} from '../../../src/lib/opa-client.js';

const baseConfig: Config = {
  opaUrl: 'http://opa.example.com:8181',
  opaBinary: 'opa',
  regalBinary: 'regal',
  conftestBinary: 'conftest',
  subprocessTimeoutMs: 30_000,
  httpTimeoutMs: 5_000,
  allowedPaths: [],
  logFile: '/tmp/test.log',
  logLevel: 'error',
  maxResponseBytes: 100_000,
  maxSubprocessBytes: 32 * 1024 * 1024,
};

let fetchMock: ReturnType<typeof vi.fn<(...args: unknown[]) => Promise<Response>>>;
const realFetch = globalThis.fetch;

const okJson = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });

beforeEach(() => {
  fetchMock = vi.fn();
  globalThis.fetch = fetchMock;
});

afterEach(() => {
  globalThis.fetch = realFetch;
  vi.restoreAllMocks();
});

const lastCall = (): { url: string; init: RequestInit } => {
  const [url, init] = fetchMock.mock.calls.at(-1)!;
  return {
    url: typeof url === 'string' ? url : (url as URL).toString(),
    init: init as RequestInit,
  };
};

describe('URL construction', () => {
  it('joins base URL and path correctly with leading slash', async () => {
    fetchMock.mockResolvedValueOnce(okJson({ result: [] }));
    const client = new OpaClient(baseConfig);
    await client.request({ method: 'GET', path: '/v1/policies' });
    expect(lastCall().url).toBe('http://opa.example.com:8181/v1/policies');
  });

  it('prepends a slash when path is missing one', async () => {
    fetchMock.mockResolvedValueOnce(okJson({}));
    const client = new OpaClient(baseConfig);
    await client.request({ method: 'GET', path: 'health' });
    expect(lastCall().url).toBe('http://opa.example.com:8181/health');
  });

  it('strips a trailing slash from the configured base URL', async () => {
    fetchMock.mockResolvedValueOnce(okJson({}));
    const client = new OpaClient({ ...baseConfig, opaUrl: 'http://opa.example.com:8181/' });
    await client.request({ method: 'GET', path: '/v1/policies' });
    expect(lastCall().url).toBe('http://opa.example.com:8181/v1/policies');
  });

  it('strips multiple trailing slashes from the configured base URL', async () => {
    fetchMock.mockResolvedValueOnce(okJson({}));
    const client = new OpaClient({ ...baseConfig, opaUrl: 'http://opa.example.com:8181///' });
    await client.request({ method: 'GET', path: '/v1/policies' });
    expect(lastCall().url).toBe('http://opa.example.com:8181/v1/policies');
  });

  it('appends query string parameters from the query option', async () => {
    fetchMock.mockResolvedValueOnce(okJson({}));
    const client = new OpaClient(baseConfig);
    await client.request({
      method: 'GET',
      path: '/v1/data/x',
      query: { explain: 'full', metrics: true, count: 10 },
    });
    const url = new URL(lastCall().url);
    expect(url.searchParams.get('explain')).toBe('full');
    expect(url.searchParams.get('metrics')).toBe('true');
    expect(url.searchParams.get('count')).toBe('10');
  });

  it('drops query params with undefined values', async () => {
    fetchMock.mockResolvedValueOnce(okJson({}));
    const client = new OpaClient(baseConfig);
    await client.request({
      method: 'GET',
      path: '/v1/data/x',
      query: { explain: undefined, metrics: true },
    });
    const url = new URL(lastCall().url);
    expect(url.searchParams.has('explain')).toBe(false);
    expect(url.searchParams.has('metrics')).toBe(true);
  });
});

describe('Headers', () => {
  it('always sends Accept: application/json', async () => {
    fetchMock.mockResolvedValueOnce(okJson({}));
    const client = new OpaClient(baseConfig);
    await client.request({ method: 'GET', path: '/v1/policies' });
    const headers = lastCall().init.headers as Record<string, string>;
    expect(headers['Accept']).toBe('application/json');
  });

  it('attaches a bearer token when opaToken is set', async () => {
    fetchMock.mockResolvedValueOnce(okJson({}));
    const client = new OpaClient({ ...baseConfig, opaToken: 'secret' });
    await client.request({ method: 'GET', path: '/v1/policies' });
    const headers = lastCall().init.headers as Record<string, string>;
    expect(headers['Authorization']).toBe('Bearer secret');
  });

  it('does not attach Authorization when opaToken is unset', async () => {
    fetchMock.mockResolvedValueOnce(okJson({}));
    const client = new OpaClient(baseConfig);
    await client.request({ method: 'GET', path: '/v1/policies' });
    const headers = lastCall().init.headers as Record<string, string>;
    expect(headers['Authorization']).toBeUndefined();
  });

  it('caller-supplied headers override the defaults', async () => {
    fetchMock.mockResolvedValueOnce(okJson({}));
    const client = new OpaClient(baseConfig);
    await client.request({
      method: 'POST',
      path: '/v1/data',
      body: { x: 1 },
      headers: { 'Content-Type': 'application/json-patch+json' },
    });
    const headers = lastCall().init.headers as Record<string, string>;
    expect(headers['Content-Type']).toBe('application/json-patch+json');
  });
});

describe('Body serialization', () => {
  it('JSON-stringifies the body and sets application/json by default', async () => {
    fetchMock.mockResolvedValueOnce(okJson({}));
    const client = new OpaClient(baseConfig);
    await client.request({
      method: 'POST',
      path: '/v1/data/x',
      body: { input: { user: 'alice' } },
    });
    const init = lastCall().init;
    expect((init.headers as Record<string, string>)['Content-Type']).toBe('application/json');
    expect(JSON.parse(init.body as string)).toEqual({ input: { user: 'alice' } });
  });

  it('sends rawBody verbatim with text/plain when configured', async () => {
    fetchMock.mockResolvedValueOnce(okJson({}));
    const client = new OpaClient(baseConfig);
    const rego = 'package x\nimport rego.v1\nallow := true';
    await client.request({
      method: 'PUT',
      path: '/v1/policies/x',
      rawBody: rego,
    });
    const init = lastCall().init;
    expect((init.headers as Record<string, string>)['Content-Type']).toBe('text/plain');
    expect(init.body).toBe(rego);
  });

  it('honors a custom rawContentType', async () => {
    fetchMock.mockResolvedValueOnce(okJson({}));
    const client = new OpaClient(baseConfig);
    await client.request({
      method: 'POST',
      path: '/v1/things',
      rawBody: '<xml>',
      rawContentType: 'application/xml',
    });
    const headers = lastCall().init.headers as Record<string, string>;
    expect(headers['Content-Type']).toBe('application/xml');
  });

  it('throws if both body and rawBody are provided', async () => {
    const client = new OpaClient(baseConfig);
    await expect(
      client.request({
        method: 'POST',
        path: '/v1/x',
        body: { a: 1 },
        rawBody: 'raw',
      }),
    ).rejects.toThrow(/either `body` or `rawBody`/);
  });

  it('omits the body entirely on GET when neither is set', async () => {
    fetchMock.mockResolvedValueOnce(okJson({}));
    const client = new OpaClient(baseConfig);
    await client.request({ method: 'GET', path: '/v1/policies' });
    expect(lastCall().init.body).toBeUndefined();
  });
});

describe('Response handling', () => {
  it('parses JSON responses', async () => {
    fetchMock.mockResolvedValueOnce(okJson({ result: [{ id: 'x' }] }));
    const client = new OpaClient(baseConfig);
    const data = await client.request<{ result: Array<{ id: string }> }>({
      method: 'GET',
      path: '/v1/policies',
    });
    expect(data.result[0]?.id).toBe('x');
  });

  it('reads the document whatever type a gateway puts on it', async () => {
    fetchMock.mockResolvedValueOnce(new Response('{"result":true}'));
    const client = new OpaClient(baseConfig);
    expect(await client.request({ method: 'POST', path: '/v1/data/x' })).toEqual({ result: true });
  });

  it.each([
    ['a sign-in page', '<html>Sign in</html>', 'text/html; charset=utf-8', 'text/html'],
    ['plain text', 'OK', 'text/plain', 'text/plain'],
    ['no body', '', 'application/json', 'HTTP 200 without a body'],
    ['JSON that is no object', '["ok"]', 'application/json', 'JSON that is not an OPA answer'],
  ])('refuses a success with %s: the server is not OPA', async (_name, body, type, got) => {
    fetchMock.mockResolvedValueOnce(
      new Response(body, { status: 200, headers: { 'Content-Type': type } }),
    );
    const failure = await new OpaClient(baseConfig)
      .request({ method: 'GET', path: '/health' })
      .catch((e: unknown) => e);
    expect(failure).toBeInstanceOf(OpaNotOpaError);
    expect((failure as OpaNotOpaError).got).toBe(got);
  });

  it('takes an answer without a body only where OPA gives one', async () => {
    fetchMock.mockImplementation(() => Promise.resolve(new Response(null, { status: 204 })));
    const client = new OpaClient(baseConfig);
    await expect(
      client.request({ method: 'PUT', path: '/v1/data/x', body: 1, emptyOk: true }),
    ).resolves.toBeUndefined();
    await expect(client.request({ method: 'GET', path: '/v1/data/x' })).rejects.toBeInstanceOf(
      OpaNotOpaError,
    );
  });

  it('asks the caller what the endpoint can answer', async () => {
    fetchMock.mockResolvedValueOnce(okJson({ status: 'UP' }));
    await expect(
      new OpaClient(baseConfig).request({
        method: 'GET',
        path: '/v1/policies',
        accepts: (body) => Array.isArray(body['result']),
      }),
    ).rejects.toBeInstanceOf(OpaNotOpaError);
  });
});

describe('redirects', () => {
  const redirected = async (
    location: string | undefined,
    path = '/v1/data/f2/allow',
    opaUrl = 'http://opa.example.com',
  ): Promise<OpaRedirectError> => {
    fetchMock.mockResolvedValueOnce(
      new Response(null, {
        status: 301,
        ...(location === undefined ? {} : { headers: { Location: location } }),
      }),
    );
    const failure = await new OpaClient({ ...baseConfig, opaUrl })
      .request({ method: 'POST', path, body: { input: { suspended: true } } })
      .catch((e: unknown) => e);
    expect(failure).toBeInstanceOf(OpaRedirectError);
    // Followed, a 301 would turn the POST into a GET without its input.
    expect(lastCall().init.redirect).toBe('manual');
    expect(fetchMock).toHaveBeenCalledTimes(1);
    fetchMock.mockClear();
    return failure as OpaRedirectError;
  };

  it('is never followed, and names the OPA_URL it points to', async () => {
    const e = await redirected('https://opa.example.com/v1/data/f2/allow');
    expect(e.status).toBe(301);
    expect(e.target?.opaUrl).toBe('https://opa.example.com');
    const prefixed = await redirected('/opa/v1/data/f2/allow');
    expect(prefixed.target?.opaUrl).toBe('http://opa.example.com/opa');
  });

  it('shows no user name, password or query of the address', async () => {
    const e = await redirected('https://bob:hunter2@sso.example.com/login?state=s3cret#t');
    expect(e.target).toEqual({ address: 'https://sso.example.com/login' });
    expect(JSON.stringify(e) + e.message).not.toMatch(/hunter2|bob|s3cret/);
  });

  it('suggests nothing for a redirect to the same address, or without one', async () => {
    const same = await redirected('/v1/data/f2/allow');
    expect(same.target).toEqual({ address: 'http://opa.example.com/v1/data/f2/allow' });
    expect((await redirected(undefined)).target).toBeUndefined();
    expect((await redirected('http://[')).target).toBeUndefined();
  });

  it('knows the one OPA sends for a name that ends in a slash', async () => {
    const e = await redirected('/v1/data/odd/trail', '/v1/data/odd/trail%2F');
    expect(e.target?.dropsSlash).toBe(true);
  });
});

describe('Error mapping', () => {
  it('throws OpaUnreachableError on fetch network failure', async () => {
    fetchMock.mockRejectedValueOnce(new Error('ECONNREFUSED'));
    const client = new OpaClient(baseConfig);
    await expect(client.request({ method: 'GET', path: '/x' })).rejects.toBeInstanceOf(
      OpaUnreachableError,
    );
  });

  it('OpaUnreachableError carries the configured opaUrl and the underlying cause', async () => {
    const cause = new Error('ETIMEDOUT');
    fetchMock.mockRejectedValueOnce(cause);
    const client = new OpaClient(baseConfig);
    try {
      await client.request({ method: 'GET', path: '/x' });
      expect.fail('expected throw');
    } catch (e) {
      const err = e as OpaUnreachableError;
      expect(err).toBeInstanceOf(OpaUnreachableError);
      expect(err.url).toBe(baseConfig.opaUrl);
      expect((err as { cause?: unknown }).cause).toBe(cause);
    }
  });

  it('throws OpaAuthError on 401 response', async () => {
    fetchMock.mockResolvedValueOnce(okJson({ message: 'no auth' }, 401));
    const client = new OpaClient(baseConfig);
    await expect(client.request({ method: 'GET', path: '/x' })).rejects.toBeInstanceOf(
      OpaAuthError,
    );
  });

  it.each([
    [
      'a refused connection',
      Object.assign(new Error('connect ECONNREFUSED 127.0.0.1:8181'), { code: 'ECONNREFUSED' }),
      { code: 'ECONNREFUSED', reason: 'connect ECONNREFUSED 127.0.0.1:8181' },
    ],
    [
      // localhost, which has two addresses.
      'an error per address',
      Object.assign(new AggregateError([new Error('connect ECONNREFUSED ::1:8181')], ''), {
        code: 'ECONNREFUSED',
      }),
      { code: 'ECONNREFUSED', reason: 'connect ECONNREFUSED ::1:8181' },
    ],
    [
      'OpenSSL',
      Object.assign(
        new Error(
          '00550100:error:0A0000C6:SSL routines:tls_get_more_records:packet length too long:ssl\\record.c:663:\n',
        ),
        { code: 'ERR_SSL_PACKET_LENGTH_TOO_LONG' },
      ),
      { code: 'ERR_SSL_PACKET_LENGTH_TOO_LONG', reason: 'packet length too long' },
    ],
  ])('says why the connection failed: %s', async (_name, cause, expected) => {
    fetchMock.mockRejectedValueOnce(new TypeError('fetch failed', { cause }));
    const failure = (await new OpaClient(baseConfig)
      .request({ method: 'GET', path: '/x' })
      .catch((e: unknown) => e)) as OpaUnreachableError;
    expect({ code: failure.code, reason: failure.reason }).toEqual(expected);
  });

  it("does not repeat fetch's own message, which can quote the token", async () => {
    fetchMock.mockRejectedValueOnce(new TypeError('"Bearer s3cret" is an invalid header value.'));
    const failure = (await new OpaClient(baseConfig)
      .request({ method: 'GET', path: '/x' })
      .catch((e: unknown) => e)) as OpaUnreachableError;
    expect(failure.reason).toBeUndefined();
    expect(failure.message).not.toContain('s3cret');
  });

  it('refuses a token no header can carry before sending anything', async () => {
    const client = new OpaClient({ ...baseConfig, opaToken: 'one\ntwo' });
    await expect(client.request({ method: 'GET', path: '/x' })).rejects.toBeInstanceOf(
      OpaTokenError,
    );
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("carries the 401's reason, whether a token was sent, and never the token", async () => {
    fetchMock.mockResolvedValueOnce(
      okJson({ code: 'unauthorized', message: 'reader-token-1 may not write' }, 401),
    );
    const failure = (await new OpaClient({ ...baseConfig, opaToken: 'reader-token-1' })
      .request({ method: 'PUT', path: '/v1/policies/x', rawBody: '' })
      .catch((e: unknown) => e)) as OpaAuthError;
    expect(failure.reason).toBe('<OPA_TOKEN> may not write');
    expect(failure.tokenSent).toBe(true);
  });

  it('throws OpaHttpError with status and body for non-2xx non-401 responses', async () => {
    fetchMock.mockResolvedValueOnce(okJson({ message: 'bad request' }, 400));
    const client = new OpaClient(baseConfig);
    try {
      await client.request({ method: 'POST', path: '/x', body: {} });
      expect.fail('expected throw');
    } catch (e) {
      const err = e as OpaHttpError;
      expect(err).toBeInstanceOf(OpaHttpError);
      expect(err.status).toBe(400);
      expect(err.body).toEqual({ message: 'bad request' });
    }
  });

  it('throws OpaHttpError on 5xx', async () => {
    fetchMock.mockResolvedValueOnce(okJson({ message: 'oops' }, 500));
    const client = new OpaClient(baseConfig);
    await expect(client.request({ method: 'GET', path: '/x' })).rejects.toBeInstanceOf(
      OpaHttpError,
    );
  });
});

describe('Timeouts', () => {
  it('aborts the request when httpTimeoutMs elapses', async () => {
    // Build a fetch mock that ignores the abort signal and never
    // resolves on its own - but fetch in real Node does respect the
    // AbortSignal, so we simulate it by rejecting when aborted.
    fetchMock.mockImplementation(
      (_url, init) =>
        new Promise((_resolve, reject) => {
          (init as RequestInit).signal?.addEventListener('abort', () => {
            reject(new DOMException('This operation was aborted', 'AbortError'));
          });
        }),
    );
    const client = new OpaClient({ ...baseConfig, httpTimeoutMs: 50 });
    // The server may well be up: this is a timeout, not an unreachable host.
    const failure = await client.request({ method: 'GET', path: '/x' }).catch((e: unknown) => e);
    expect(failure).toBeInstanceOf(OpaTimeoutError);
    expect((failure as OpaTimeoutError).timeoutMs).toBe(50);
    expect((failure as OpaTimeoutError).url).toBe(baseConfig.opaUrl);
  });

  it('bounds a response whose body stalls after the headers arrived', async () => {
    // Headers come back at once; the body never does. The timer used to be
    // cleared as soon as fetch resolved, so this waited forever.
    fetchMock.mockImplementation((_url, init) =>
      Promise.resolve({
        ok: true,
        status: 200,
        headers: new Headers({ 'content-type': 'application/json' }),
        body: new ReadableStream({
          start: (controller) => {
            (init as RequestInit).signal?.addEventListener('abort', () => {
              controller.error(new DOMException('This operation was aborted', 'AbortError'));
            });
          },
        }),
      } as unknown as Response),
    );
    const client = new OpaClient({ ...baseConfig, httpTimeoutMs: 50 });
    await expect(client.request({ method: 'GET', path: '/x' })).rejects.toBeInstanceOf(
      OpaTimeoutError,
    );
  });

  it('stops reading an answer that is larger than the limit', async () => {
    let sent = 0;
    let cancelled = false;
    const endless = new ReadableStream<Uint8Array>({
      pull: (controller) => {
        sent += 1000;
        controller.enqueue(new Uint8Array(1000).fill(0x20));
      },
      cancel: () => {
        cancelled = true;
      },
    });
    fetchMock.mockResolvedValue(new Response(endless));
    const client = new OpaClient({ ...baseConfig, maxSubprocessBytes: 10_000 });
    await expect(client.request({ method: 'GET', path: '/x' })).rejects.toThrow(
      /more than 10000 bytes/,
    );
    expect(cancelled).toBe(true);
    expect(sent).toBeLessThan(15_000);
  });

  it('keeps the token out of an answer that quotes the request', async () => {
    fetchMock.mockResolvedValue(okJson({ result: { header: 'Bearer s3cret-token' } }));
    const client = new OpaClient({ ...baseConfig, opaToken: 's3cret-token' });
    const answer = await client.request({ method: 'GET', path: '/x' });
    expect(answer).toEqual({ result: { header: 'Bearer <OPA_TOKEN>' } });
  });

  it('does not blame the timer for a refusal that lands after it fired', async () => {
    // The connection attempt fails on its own just as the deadline passes:
    // the timer has aborted, but the rejection is not an abort.
    fetchMock.mockImplementation(
      (_url, init) =>
        new Promise((_resolve, reject) => {
          (init as RequestInit).signal?.addEventListener('abort', () => {
            setTimeout(() => reject(new TypeError('fetch failed')), 0);
          });
        }),
    );
    const client = new OpaClient({ ...baseConfig, httpTimeoutMs: 20 });
    await expect(client.request({ method: 'GET', path: '/x' })).rejects.toBeInstanceOf(
      OpaUnreachableError,
    );
  });

  it('still reports a refused connection as unreachable', async () => {
    fetchMock.mockRejectedValueOnce(new TypeError('fetch failed'));
    const client = new OpaClient({ ...baseConfig, httpTimeoutMs: 50 });
    await expect(client.request({ method: 'GET', path: '/x' })).rejects.toBeInstanceOf(
      OpaUnreachableError,
    );
  });
});

describe('credentials in OPA_URL', () => {
  it('refuses the URL with its own error before any request is made', async () => {
    const client = new OpaClient({
      ...baseConfig,
      opaUrl: 'http://alice:s3cret@opa.example.com:8181',
    });
    await expect(client.request({ method: 'GET', path: '/x' })).rejects.toBeInstanceOf(
      OpaUrlCredentialsError,
    );
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('never shows the secret, in the refusal or in an unreachable error', () => {
    const e = new OpaUrlCredentialsError('http://alice:s3cret@opa.example.com:8181');
    expect(e.message).not.toContain('s3cret');
    expect(e.url).toBe('http://opa.example.com:8181');
    const u = new OpaUnreachableError('https://bob:pw@opa.example.com/', new Error('refused'));
    expect(u.message).not.toContain('pw');
    expect(u.url).not.toContain('bob');
  });

  it('redacts only what is there', () => {
    expect(redactUrlCredentials('http://localhost:8181')).toBe('http://localhost:8181');
    expect(redactUrlCredentials('http://u:p@h:1/x?y=1')).toBe('http://h:1/x?y=1');
    // Only the userinfo goes; case, port and path stay as written.
    expect(redactUrlCredentials('HTTP://User:Pw@LOCALHOST:80/x')).toBe('HTTP://LOCALHOST:80/x');
    expect(redactUrlCredentials('http://user:p@ss@host:8181/v1')).toBe('http://host:8181/v1');
    expect(redactUrlCredentials('http://us%40er:p%40ss@[::1]:8181/')).toBe('http://[::1]:8181/');
    expect(redactUrlCredentials('http://host:8181/path@x?q=a@b')).toBe(
      'http://host:8181/path@x?q=a@b',
    );
    expect(redactUrlCredentials('not a url')).toBe('not a url');
  });
});

describe('OpaTimeoutError', () => {
  it('carries and prints the URL without its credentials', () => {
    const e = new OpaTimeoutError('http://user:secret@opa.internal:8181/v1', 5000);
    expect(e.url).toBe('http://opa.internal:8181/v1');
    expect(e.message).not.toContain('secret');
    expect(e.message).toContain('http://opa.internal:8181/v1');
  });
});
