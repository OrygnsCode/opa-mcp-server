/**
 * HTTP client for a running OPA server (the `opa run --server` REST API).
 *
 * Used by tools in the `opa_*` server-management category. CLI-only
 * tools (`rego_*`) do not touch this module.
 *
 * Connection failures map to `OPA_UNREACHABLE`, the client's own timeout to
 * `TIMEOUT`, 401s to `OPA_AUTH_FAILED`, and a redirect or an answer OPA does
 * not give to `OPA_URL_INVALID`.
 * Per-tool error mapping happens at the call site.
 */
import type { Config } from '../config.js';
import { isExactNumber, parseExactJson } from './json-numbers.js';

/**
 * The URL with any username and password removed. OPA_URL is shown in error
 * envelopes and in the startup log; a credential embedded in it must not
 * travel with it. Returns the input unchanged when it holds none, or does
 * not parse.
 */
export function redactUrlCredentials(url: string): string {
  if (!urlHasCredentials(url)) return url;
  // Drop the userinfo textually rather than re-serialising through the
  // parser, which would lowercase the scheme and host and drop a default
  // port; the operator should recognise the URL they set. The authority
  // ends at the first `/`, `?` or `#`, and its last `@` closes the userinfo,
  // so a password holding `@` is removed whole.
  return url.replace(/^([A-Za-z][A-Za-z0-9+.-]*:\/\/)[^/?#]*@/, '$1');
}

/** Whether the URL carries a username or password. */
export function urlHasCredentials(url: string): boolean {
  try {
    const parsed = new URL(url);
    return parsed.username !== '' || parsed.password !== '';
  } catch {
    return false;
  }
}

export class OpaUnreachableError extends Error {
  public readonly url: string;
  /** The system's or the TLS library's code, such as ECONNREFUSED. */
  public readonly code: string | undefined;
  /** What went wrong, in the words of whichever of them refused. */
  public readonly reason: string | undefined;
  constructor(url: string, cause?: unknown) {
    const shown = redactUrlCredentials(url);
    super(`OPA server unreachable at ${shown}`);
    this.name = 'OpaUnreachableError';
    this.url = shown;
    if (cause !== undefined) this.cause = cause;
    const failure = connectFailure(cause);
    this.code = failure.code;
    this.reason = failure.reason;
  }
}

/**
 * Why `fetch` could not connect. Only the error's `cause` is read: the
 * message of the error itself can quote a request header, and one of them is
 * the token. A host with several addresses fails with one error per address
 * and an empty message of its own. OpenSSL prefixes its text with an error
 * number and follows it with a source location.
 */
function connectFailure(e: unknown): { code?: string; reason?: string } {
  const cause = e instanceof Error ? (e.cause as Record<string, unknown> | undefined) : undefined;
  if (typeof cause !== 'object' || cause === null) return {};
  const each = Array.isArray(cause['errors']) ? (cause['errors'] as unknown[]) : [];
  const own = cause['message'] || (each[0] as { message?: unknown } | undefined)?.message;
  const text = typeof own === 'string' ? own.trim() : '';
  // Node follows some of its own with advice on command-line flags.
  const reason = /^[0-9A-F]+:error:/i.test(text)
    ? text.split(':')[5]
    : text.split(/[;\n]/)[0]!.replace(/[:\s]+$/, '');
  return {
    ...(typeof cause['code'] === 'string' ? { code: cause['code'] } : {}),
    ...(reason ? { reason: reason.slice(0, 300) } : {}),
  };
}

/**
 * OPA_URL holds a username and password. The HTTP client refuses such a
 * URL outright, so every call failed as "unreachable" with a hint to start a
 * server; the real fix is to move the secret to OPA_TOKEN.
 */
export class OpaUrlCredentialsError extends Error {
  public readonly url: string;
  constructor(url: string) {
    const shown = redactUrlCredentials(url);
    super(`OPA_URL holds a username and password, which the HTTP client refuses (${shown})`);
    this.name = 'OpaUrlCredentialsError';
    this.url = shown;
  }
}

export class OpaAuthError extends Error {
  constructor(
    /** The reason in the answer, which an authorization policy can set. */
    public readonly reason?: string,
    /** Whether the refused request carried OPA_TOKEN. */
    public readonly tokenSent = false,
  ) {
    super('OPA rejected the request with 401 Unauthorized');
    this.name = 'OpaAuthError';
  }
}

/**
 * OPA_TOKEN holds a character no HTTP header can carry. `fetch` throws for
 * it with the whole header, token included, in its message.
 */
export class OpaTokenError extends Error {
  constructor() {
    super('OPA_TOKEN holds a character that an HTTP header cannot carry');
    this.name = 'OpaTokenError';
  }
}

export class OpaHttpError extends Error {
  /** The configured OPA_URL, with any credentials removed. */
  public readonly url: string | undefined;
  constructor(
    public readonly status: number,
    /** The parsed JSON document, or the text of an answer that is not JSON. */
    public readonly body: unknown,
    url?: string,
  ) {
    super(`OPA returned HTTP ${status}`);
    this.name = 'OpaHttpError';
    this.url = url === undefined ? undefined : redactUrlCredentials(url);
  }
}

/** Where a redirect points, without anything secret a URL may hold. */
export interface RedirectTarget {
  /** Scheme, host, port and path; no user name, password, query or fragment. */
  address: string;
  /** The OPA_URL that would reach the same place, when the target ends in the path asked for. */
  opaUrl?: string;
  /** OPA itself, dropping the slash a document key or policy id ends in. */
  dropsSlash?: true;
}

/**
 * The server answered with a redirect. It is not followed: on a 301 or 302 a
 * POST becomes a GET without its body, so a decision would be evaluated
 * without its input, and the answer would look like any other.
 */
export class OpaRedirectError extends Error {
  public readonly url: string;
  constructor(
    url: string,
    public readonly status: number,
    public readonly target?: RedirectTarget,
  ) {
    const shown = redactUrlCredentials(url);
    super(`${shown} answered with a redirect (HTTP ${status})`);
    this.name = 'OpaRedirectError';
    this.url = shown;
  }
}

function redirectTarget(
  location: string | null,
  requested: URL,
  apiPath: string,
): RedirectTarget | undefined {
  if (!location) return undefined;
  let to: URL;
  try {
    to = new URL(location, requested);
  } catch {
    return undefined;
  }
  const address = `${to.protocol}//${to.host}${to.pathname}`;
  if (to.origin === requested.origin) {
    const trimmed = requested.pathname.replace(/(?:%2F|\/)+$/i, '');
    if (trimmed !== requested.pathname && to.pathname.replace(/\/+$/, '') === trimmed) {
      return { address, dropsSlash: true };
    }
  }
  const base = address.endsWith(apiPath) ? address.slice(0, -apiPath.length) : undefined;
  // A redirect back to the address asked for (a proxy that sets a cookie)
  // names no better OPA_URL.
  const same = address === `${requested.origin}${requested.pathname}`;
  return base !== undefined && !same ? { address, opaUrl: base } : { address };
}

/** A 2xx answer that is not what OPA gives for the request: some other server. */
export class OpaNotOpaError extends Error {
  public readonly url: string;
  /** What came instead, such as "text/html". */
  public readonly got: string;
  constructor(url: string, got: string) {
    const shown = redactUrlCredentials(url);
    super(`The server at ${shown} did not answer as OPA does`);
    this.name = 'OpaNotOpaError';
    this.url = shown;
    this.got = got;
  }
}

/** The answer is larger than this server reads (`maxSubprocessBytes`). */
export class OpaTooLargeError extends Error {
  constructor(public readonly maxBytes: number) {
    super(`OPA answered with more than ${maxBytes} bytes`);
    this.name = 'OpaTooLargeError';
  }
}

/** The body as text, read no further than `maxBytes`. */
async function readText(response: Response, maxBytes: number): Promise<string> {
  if (response.body === null) return '';
  const chunks: Uint8Array[] = [];
  let size = 0;
  // Leaving the loop by the throw cancels the rest of the body.
  for await (const chunk of response.body as unknown as AsyncIterable<Uint8Array>) {
    size += chunk.byteLength;
    if (size > maxBytes) throw new OpaTooLargeError(maxBytes);
    chunks.push(chunk);
  }
  return new TextDecoder().decode(Buffer.concat(chunks));
}

/** The server did not answer within `httpTimeoutMs`. It may well be up. */
export class OpaTimeoutError extends Error {
  /** The URL with any credentials removed, like every error here. */
  readonly url: string;
  constructor(
    url: string,
    public readonly timeoutMs: number,
  ) {
    const shown = redactUrlCredentials(url);
    super(`OPA at ${shown} did not answer within ${timeoutMs} ms`);
    this.name = 'OpaTimeoutError';
    this.url = shown;
  }
}

export class OpaCancelledError extends Error {
  constructor() {
    super('OPA request was cancelled by the client');
    this.name = 'OpaCancelledError';
  }
}

export interface RequestOptions {
  method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  path: string;
  /**
   * JSON body to serialize. Mutually exclusive with `rawBody`.
   */
  body?: unknown;
  /**
   * Raw string body sent verbatim. Used for endpoints that accept
   * non-JSON content -- notably `PUT /v1/policies/{id}` which expects
   * Rego source as `text/plain`.
   */
  rawBody?: string;
  /** Content-Type for `rawBody`. Defaults to `text/plain`. */
  rawContentType?: string;
  query?: Record<string, string | number | boolean | undefined>;
  headers?: Record<string, string>;
  /** External cancellation signal from the MCP client. */
  signal?: AbortSignal;
  /** The endpoint answers a success without a body, as data writes do. */
  emptyOk?: boolean;
  /**
   * Whether a success is a document this endpoint can give. Every endpoint
   * answers a JSON object, which is checked first; this checks what is in it.
   */
  accepts?: (body: Record<string, unknown>) => boolean;
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return (
    typeof value === 'object' && value !== null && !Array.isArray(value) && !isExactNumber(value)
  );
}

/** Shorter than this, a token could be an ordinary word of the text it is cut from. */
const MIN_SCRUBBED_TOKEN = 8;

export class OpaClient {
  constructor(private readonly config: Config) {}

  async request<T = unknown>(opts: RequestOptions): Promise<T> {
    // Refuse before anything is built from the URL: fetch would throw with the
    // credentials in its message.
    if (urlHasCredentials(this.config.opaUrl)) {
      throw new OpaUrlCredentialsError(this.config.opaUrl);
    }
    const url = this.buildUrl(opts.path, opts.query);

    const headers: Record<string, string> = {
      Accept: 'application/json',
      ...(opts.headers ?? {}),
    };
    const token = this.config.opaToken;
    if (token) {
      if (/[^\t\x20-\x7e\x80-\xff]/.test(token)) throw new OpaTokenError();
      headers['Authorization'] = `Bearer ${token}`;
    }

    let bodyToSend: string | undefined;
    if (opts.rawBody !== undefined) {
      if (opts.body !== undefined) {
        throw new Error('OpaClient.request: pass either `body` or `rawBody`, not both.');
      }
      bodyToSend = opts.rawBody;
      if (!headers['Content-Type']) {
        headers['Content-Type'] = opts.rawContentType ?? 'text/plain';
      }
    } else if (opts.body !== undefined) {
      bodyToSend = JSON.stringify(opts.body);
      if (!headers['Content-Type']) {
        headers['Content-Type'] = 'application/json';
      }
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.config.httpTimeoutMs);

    const combinedSignal = opts.signal
      ? AbortSignal.any([controller.signal, opts.signal])
      : controller.signal;

    const init: RequestInit = {
      method: opts.method,
      headers,
      signal: combinedSignal,
      redirect: 'manual',
    };
    if (bodyToSend !== undefined) {
      init.body = bodyToSend;
    }

    // The client's own timer and the caller's signal both surface as an
    // abort. Which one fired decides the answer: a cancellation, a server
    // that is up but slow, or no server at all. Reporting the slow case as
    // unreachable sent people to start a server that was already running.
    // The caller's signal is trusted as is (a caller may abort with a reason
    // of its own); the timer is blamed only for a rejection that is an abort,
    // so a refusal or a parse error that lands just after it fired keeps its
    // own name.
    const isAbort = (e: unknown): boolean => e instanceof Error && e.name === 'AbortError';
    const classifyAbort = (e: unknown): Error | undefined => {
      if (opts.signal?.aborted) return new OpaCancelledError();
      if (controller.signal.aborted && isAbort(e)) {
        return new OpaTimeoutError(this.config.opaUrl, this.config.httpTimeoutMs);
      }
      return undefined;
    };

    let response: Response;
    let text: string;
    try {
      try {
        response = await fetch(url, init);
      } catch (e) {
        throw classifyAbort(e) ?? new OpaUnreachableError(this.config.opaUrl, e);
      }

      if (response.status >= 300 && response.status < 400) {
        void response.body?.cancel().catch(() => {});
        const target = redirectTarget(
          response.headers.get('location'),
          url,
          this.apiPathname(opts.path),
        );
        throw new OpaRedirectError(this.config.opaUrl, response.status, target);
      }

      // The body is read under the same timer: a server that sends headers
      // and then stalls is as slow as one that never answers.
      try {
        text = await readText(response, this.config.maxSubprocessBytes);
      } catch (e) {
        throw classifyAbort(e) ?? e;
      }
    } finally {
      clearTimeout(timer);
    }

    // An authorization policy or a debugging proxy can quote the request, and
    // what comes back is shown to the client.
    if (token && token.length >= MIN_SCRUBBED_TOKEN) {
      text = text.replaceAll(token, '<OPA_TOKEN>');
    }
    if (!response.ok) {
      const body = parseExactJson(text) ?? text;
      if (response.status === 401) {
        const reason = isRecord(body) ? body['message'] : undefined;
        throw new OpaAuthError(
          typeof reason === 'string' ? reason : undefined,
          token !== undefined && token !== '',
        );
      }
      throw new OpaHttpError(response.status, body, this.config.opaUrl);
    }

    if (opts.emptyOk && text.trim() === '') return undefined as T;
    // The type a gateway puts on the answer is not relied on; the document is.
    const document = parseExactJson(text);
    if (!isRecord(document) || opts.accepts?.(document) === false) {
      const type = (response.headers.get('content-type') ?? '').split(';')[0]!.trim();
      const got =
        text.trim() === ''
          ? `HTTP ${response.status} without a body`
          : document !== undefined
            ? 'JSON that is not an OPA answer'
            : type || 'text';
      throw new OpaNotOpaError(this.config.opaUrl, got);
    }
    return document as T;
  }

  /** The path of the API call as it stands in a URL, without OPA_URL's own prefix. */
  private apiPathname(path: string): string {
    return new URL(path.startsWith('/') ? path : `/${path}`, 'http://opa').pathname;
  }

  private buildUrl(path: string, query?: RequestOptions['query']): URL {
    const base = this.config.opaUrl.replace(/\/+$/, '');
    const normalizedPath = path.startsWith('/') ? path : `/${path}`;
    const url = new URL(`${base}${normalizedPath}`);
    if (query) {
      for (const [key, value] of Object.entries(query)) {
        if (value !== undefined) url.searchParams.set(key, String(value));
      }
    }
    return url;
  }
}
