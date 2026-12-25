/**
 * Shared helpers for the server-management tool category. Maps the
 * OpaClient's exception classes to the structured error codes the tool
 * envelope contract defines.
 */
import { err } from '../../lib/errors.js';
import { logger } from '../../lib/logger.js';
import {
  isRecord,
  OpaAuthError,
  OpaCancelledError,
  OpaHttpError,
  OpaNotOpaError,
  OpaRedirectError,
  OpaTooLargeError,
  OpaTimeoutError,
  OpaTokenError,
  OpaUnreachableError,
  OpaUrlCredentialsError,
} from '../../lib/opa-client.js';
import { packagedAs } from '../../lib/usage-stats.js';
import type { ToolEnvelope, ToolErrorCode } from '../../types.js';
import { mentionsPreV1 } from '../_rego-version.js';

const UNREACHABLE_HINT =
  'No running OPA server was found at OPA_URL. To start one locally: `opa run --server`. For production, OPA is typically deployed as a sidecar or standalone service. Verify the address with `curl $OPA_URL/health`. Set OPA_URL to the correct base URL if needed.';

/** What a connection failure means for the person who set OPA_URL, by its code. */
function connectionHint(url: string, code: string): string | undefined {
  if (/^(?:ENOTFOUND|EAI_\w+)$/.test(code)) {
    return 'The host name in OPA_URL does not resolve from here. Check its spelling; a name from a Docker or Kubernetes network resolves only inside that network.';
  }
  if (code === 'ERR_TLS_CERT_ALTNAME_INVALID') {
    return 'The TLS certificate is for another host name. Use a name it lists in OPA_URL.';
  }
  if (code === 'CERT_HAS_EXPIRED' || code === 'CERT_NOT_YET_VALID') {
    return "The server's TLS certificate is not valid today. It has to be renewed on the server.";
  }
  if (/CERT|SELF_SIGNED|UNABLE_TO_|HOSTNAME_MISMATCH/.test(code) && !/ALERT/.test(code)) {
    return 'The TLS certificate is not signed by an authority opa-mcp trusts. Next to OPA_URL in the client configuration, set NODE_EXTRA_CA_CERTS to a PEM file with the certificate that signed it, and restart the client.';
  }
  const closed = /^(?:HPE_\w+|ECONNRESET|UND_ERR_SOCKET)$/.test(code);
  if (closed && !/^https:/i.test(url)) {
    return 'The connection was closed without an HTTP answer. If the server uses TLS, set OPA_URL to https://.';
  }
  if (closed || /ALERT.*(?:CERTIFICATE|HANDSHAKE)/.test(code)) {
    return 'The server closed the TLS connection, as OPA does when it requires a client certificate (--authentication=tls), which opa-mcp cannot send. Use a token, or a proxy that adds the certificate.';
  }
  if (/^(?:ERR_SSL_|EPROTO)/.test(code)) {
    return 'The server does not speak TLS on that port. If it serves plain HTTP, set OPA_URL to http://.';
  }
  return undefined;
}

/**
 * In the Docker image, localhost is the container itself, so an OPA running
 * on the user's machine is never there; the usual address for it is
 * host.docker.internal.
 */
export function unreachableHint(
  url: string,
  packaged: ReturnType<typeof packagedAs> = packagedAs(),
  code?: string,
): string {
  let host = '';
  try {
    host = new URL(url).hostname;
  } catch {
    // An unparseable URL gets the general hint.
  }
  const specific = code === undefined ? undefined : connectionHint(url, code);
  if (specific !== undefined) return specific;
  if (packaged === 'docker' && /^(?:localhost|127\.\d+\.\d+\.\d+|\[::1\])$/.test(host)) {
    return `OPA_URL points at ${host}, which inside this container is the container itself. To reach an OPA running on your machine, set OPA_URL to http://host.docker.internal:8181 (on Linux, also start the container with --add-host=host.docker.internal:host-gateway).`;
  }
  return UNREACHABLE_HINT;
}

const BASE_URL_HINT =
  'OPA_URL is the address OPA itself answers at, with the path prefix when a proxy serves it under one. Check it with `curl $OPA_URL/health`, which OPA answers with {}.';

/** OPA_URL with an API path on its end, a common way to miss the API. */
export function withoutApiPath(url: string): string | undefined {
  const base = url.replace(/\/v1(?:\/(?:data|policies|query|compile|config|status)\b.*)?\/*$/, '');
  return base === url ? undefined : base;
}

function redirectFailure(e: OpaRedirectError): ToolEnvelope<never> {
  const { target } = e;
  if (target?.dropsSlash) {
    return err('INVALID_INPUT', 'This OPA cannot address a name that ends in a slash.', {
      hint: 'It redirects to the name without the slash. For data, read the document above it, or patch that one with `/` written as `~1`.',
    });
  }
  const address = target === undefined ? 'another address' : cut(target.address, 200);
  return err(
    'OPA_URL_INVALID',
    `OPA_URL (${e.url}) redirects to ${target?.opaUrl === undefined ? address : cut(target.opaUrl, 200)} (HTTP ${e.status}). Redirects are not followed: a request can lose its input on the way.`,
    {
      hint:
        target?.opaUrl === undefined
          ? 'A proxy in front of OPA seems to ask for a sign-in or a cookie, which this server cannot give. Set OPA_URL to an address that reaches OPA itself.'
          : `Set OPA_URL to ${cut(target.opaUrl, 200)}, if that is the OPA you mean.`,
      details: { url: e.url, status: e.status, location: address },
    },
  );
}

const cut = (text: string, max: number): string =>
  text.length > max ? `${text.slice(0, max)}...` : text;

/**
 * An OPA message on one line: without the count in front, and without the
 * source line and the carets it draws under a type error.
 */
function oneLine(message: string): string {
  const lines = message.replace(/^1 error occurred: (?:\d+:\d+: )?/, '').split('\n');
  return lines
    .filter((line, i) => !/^\s*\^+\s*$/.test(line) && !/^\s*\^+\s*$/.test(lines[i + 1] ?? ''))
    .map((line) => line.trim())
    .filter((line) => line !== '')
    .reduce(
      (text, line) => (text === '' ? line : `${text}${text.endsWith(':') ? '' : ';'} ${line}`),
      '',
    );
}

/** OPA's own words for a failure: its message, then what each error adds. */
export function opaSays(body: unknown): string | undefined {
  if (!isRecord(body)) return undefined;
  const errors = Array.isArray(body['errors']) ? (body['errors'] as unknown[]) : [];
  const each = errors.flatMap((x) => {
    if (!isRecord(x) || typeof x['message'] !== 'string' || x['message'] === '') return [];
    const at = isRecord(x['location']) ? x['location'] : {};
    const row = typeof at['row'] === 'number' ? at['row'] : undefined;
    const file = typeof at['file'] === 'string' ? at['file'] : '';
    const where = row === undefined ? '' : file === '' ? ` (line ${row})` : ` (${file}:${row})`;
    return [oneLine(x['message']) + where];
  });
  const shown = each.slice(0, 3).join('; ');
  const parts = [typeof body['message'] === 'string' ? oneLine(body['message']) : '', shown];
  const text = parts.filter((part) => part !== '').join(': ');
  if (text === '') return undefined;
  return cut(text, 600) + (each.length > 3 ? ` (${each.length} errors)` : '');
}

/** Turns "text" into "text." unless it ends a sentence already. */
const sentence = (text: string): string => (/[.!?)]$/.test(text) ? text : `${text}.`);

/** An error answer that is not one of OPA's documents. */
function foreignAnswer(e: OpaHttpError): ToolEnvelope<never> | undefined {
  const url = e.url ?? 'OPA_URL';
  const text = typeof e.body === 'string' ? e.body : JSON.stringify(e.body);
  const details = { status: e.status, body: cut(text, 300) };
  if (e.status === 400 && /HTTP request to an HTTPS server/i.test(text)) {
    return err('OPA_URL_INVALID', `The server at ${url} speaks TLS, and OPA_URL is plain http.`, {
      hint: `Set OPA_URL to ${url.replace(/^http:/i, 'https:')}.`,
      details,
    });
  }
  if (e.status === 404) {
    const base = withoutApiPath(url);
    return err('OPA_URL_INVALID', `There is no OPA API at ${url}: it answered 404 Not Found.`, {
      hint:
        base === undefined
          ? BASE_URL_HINT
          : `OPA_URL must not hold the API path: set it to ${base}.`,
      details,
    });
  }
  if ([502, 503, 504].includes(e.status)) {
    return err(
      'OPA_UNREACHABLE',
      `A proxy at ${url} answered HTTP ${e.status}: it could not reach OPA.`,
      { hint: 'OPA behind it is down, or the proxy points at the wrong place.', details },
    );
  }
  return undefined;
}

/**
 * A 403. OPA's authorization refuses with 401; a 403 comes from an API that
 * is turned off, as `opa serve` starts with, or from something in front.
 */
function refusedApi(e: OpaHttpError): ToolEnvelope<never> {
  const said = opaSays(e.body);
  const off = isRecord(e.body) && e.body['code'] === 'invalid_operation';
  return err(
    'OPA_AUTH_FAILED',
    off
      ? `The server does not offer this API (HTTP 403): ${sentence(said ?? 'it is turned off')}`
      : `The request was refused with HTTP 403 Forbidden${said === undefined ? '.' : `: ${sentence(said)}`}`,
    {
      hint: off
        ? 'No token changes this. `opa serve` keeps the APIs that change or inspect the server off unless it is started with the --enable-* flag for them (`opa serve --help`).'
        : "OPA's own authorization answers 401, so this comes from a proxy in front of it. Its operator decides who may use this API.",
      details: { status: e.status, body: e.body },
    },
  );
}

function httpFailure(e: OpaHttpError, notFoundCode: ToolErrorCode): ToolEnvelope<never> {
  if (e.status === 403) return refusedApi(e);
  // Every error document of OPA's names a code; a gateway without a route has its own.
  const own = isRecord(e.body) && typeof e.body['code'] === 'string';
  const foreign = own || e.body === '' ? undefined : foreignAnswer(e);
  if (foreign) return foreign;
  const rego = compileFailure(e);
  if (rego) return rego;

  const details = { status: e.status, body: e.body };
  const said = opaSays(e.body);
  const code = isRecord(e.body) ? e.body['code'] : undefined;
  const errors = isRecord(e.body) && Array.isArray(e.body['errors']) ? e.body['errors'] : [];
  const evaluation =
    errors.some((x) => isRecord(x) && /^eval_/.test(String(x['code']))) ||
    code === 'evaluation_error' ||
    // A function named as if it were a rule.
    (e.status === 500 && /rego_type_error/.test(said ?? ''));
  if (said !== undefined && evaluation) {
    const into = /undefined ref: (?!.*=>)/.test(said);
    return err('EVAL_ERROR', sentence(said), {
      ...(into ? { hint: 'The path goes into the value of a rule, which has nothing there.' } : {}),
      details,
    });
  }

  if (code === 'resource_conflict') {
    return err('INVALID_INPUT', `OPA cannot write there: ${sentence(said!)}`, {
      hint: 'The path goes through a value that is not an object, or past the end of an array. opa_patch_data with the operation path "/-" appends to an array.',
      details,
    });
  }
  if (/is owned by bundle/.test(said ?? '')) {
    return err('INVALID_INPUT', `OPA refused the change: ${sentence(said!)}`, {
      hint: 'What a bundle owns changes only when a new revision of that bundle is published. opa_status shows the bundles.',
      details,
    });
  }
  if (/conflicting rule for data path/.test(said ?? '')) {
    return err('INVALID_INPUT', `OPA refused the change: ${sentence(said!)}`, {
      hint: 'A policy defines a rule at this path, and data cannot be stored where a rule is.',
      details,
    });
  }
  if (/parameter is disabled/.test(said ?? '')) {
    return err('INVALID_INPUT', `OPA refused the request: ${sentence(said!)}`, {
      hint: 'This server takes no debug options (`opa serve` without --enable-debug-params). Ask again without `explain`, `metrics` and `provenance`.',
      details,
    });
  }
  if (e.status === 404) {
    return err(
      notFoundCode,
      said === undefined
        ? 'OPA returned 404 Not Found.'
        : `OPA returned 404 Not Found: ${sentence(said)}`,
      { details },
    );
  }
  if (e.status === 400 && (code === 'invalid_parameter' || code === 'invalid_operation')) {
    return err('INVALID_INPUT', `OPA refused the request: ${sentence(said ?? String(code))}`, {
      details,
    });
  }
  return err(
    'UNKNOWN_ERROR',
    `OPA returned HTTP ${e.status}${said === undefined ? '.' : `: ${sentence(said)}`}`,
    { details },
  );
}

/**
 * Translate an exception thrown by OpaClient into a structured error
 * envelope. `notFoundCode` lets a tool override the default 404
 * mapping (which is generic) with something specific like
 * `POLICY_NOT_FOUND`.
 */
export function mapOpaClientError(
  e: unknown,
  notFoundCode: ToolErrorCode = 'UNKNOWN_ERROR',
): ToolEnvelope<never> {
  if (e instanceof OpaCancelledError) {
    return err('CANCELLED', 'OPA request was cancelled by the client.');
  }
  if (e instanceof OpaUrlCredentialsError) {
    return err('OPA_URL_INVALID', e.message + '.', {
      hint: 'Remove the username and password from OPA_URL and pass the bearer token through OPA_TOKEN instead.',
      details: { url: e.url },
    });
  }
  if (e instanceof OpaRedirectError) return redirectFailure(e);
  if (e instanceof OpaNotOpaError) {
    const base = withoutApiPath(e.url);
    return err(
      'OPA_URL_INVALID',
      `The server at OPA_URL (${e.url}) is not OPA: it answered with ${e.got}.`,
      {
        hint:
          base === undefined
            ? BASE_URL_HINT
            : `OPA_URL must not hold the API path: set it to ${base}.`,
        details: { url: e.url },
      },
    );
  }
  if (e instanceof OpaTimeoutError) {
    return err('TIMEOUT', `OPA at ${e.url} did not answer within ${e.timeoutMs} ms.`, {
      hint: 'Either OPA is up but slow, or nothing is answering at OPA_URL and the connection attempt is being dropped rather than refused, which looks the same from here. Check OPA_URL and the server load, or raise OPA_MCP_HTTP_TIMEOUT_MS.',
      details: { url: e.url, timeoutMs: e.timeoutMs },
    });
  }
  if (e instanceof OpaUnreachableError) {
    const named = e.code !== undefined && e.reason?.includes(e.code);
    const why = [e.reason, named ? undefined : e.code].filter(Boolean).join(', ');
    return err('OPA_UNREACHABLE', `OPA server unreachable at ${e.url}${why ? ` (${why})` : ''}`, {
      hint: unreachableHint(e.url, undefined, e.code),
      details: { url: e.url, ...(e.code === undefined ? {} : { cause: e.code }) },
    });
  }
  if (e instanceof OpaTokenError) {
    return err('OPA_AUTH_FAILED', `${e.message}, such as a line break. Nothing was sent.`, {
      hint: 'Set OPA_TOKEN to the token alone.',
    });
  }
  if (e instanceof OpaAuthError) {
    const reason = e.reason === undefined ? '' : `: ${cut(e.reason.replace(/\s+/g, ' '), 600)}`;
    return err(
      'OPA_AUTH_FAILED',
      sentence(`OPA rejected the request with 401 Unauthorized${reason}`),
      {
        hint: e.tokenSent
          ? 'OPA_TOKEN was sent and refused for this request: the server does not know it, or does not let it do this. Ask whoever runs the server.'
          : 'The server wants a token. Set OPA_TOKEN to one it accepts.',
      },
    );
  }
  if (e instanceof OpaTooLargeError) {
    return err('OUTPUT_TOO_LARGE', `${e.message}, and it was not read to the end.`, {
      hint: 'Ask for a smaller part of the document, or raise OPA_MCP_MAX_SUBPROCESS_BYTES.',
    });
  }
  if (e instanceof OpaHttpError) return httpFailure(e, notFoundCode);
  const message = e instanceof Error ? e.message : 'Unknown error';
  if (e instanceof Error) {
    // Log the stack server-side; never return it to the client (path leak).
    logger.error('Unmapped OPA client error', { message, stack: e.stack });
    return err('UNKNOWN_ERROR', message);
  }
  return err('UNKNOWN_ERROR', message, { details: { value: e } });
}

/**
 * OPA 1.23.3 and later refuse Policy API requests for modules in protected
 * packages, `system` and below by default (GHSA-vr2q-gvqr-8546), with an HTTP
 * 400 that read as an unknown error.
 */
export function protectedPackageFailure(
  e: unknown,
  request: 'upload' | 'stored' | 'stored-put',
): ToolEnvelope<never> | undefined {
  if (!(e instanceof OpaHttpError) || e.status !== 400) return undefined;
  const message = (e.body as { message?: unknown } | undefined)?.message;
  if (typeof message !== 'string' || !/protected packages/i.test(message)) return undefined;
  const which =
    request === 'upload' ? 'the policy uploaded is' : 'the policy stored under this id is';
  return err(
    'INVALID_INPUT',
    `The OPA server refuses Policy API access here: ${which} in a protected package (\`system\` and below by default).`,
    {
      hint:
        request === 'stored-put'
          ? 'That policy configures the server itself. To upload a policy of your own, use another id.'
          : request === 'upload'
            ? 'Policies in protected packages configure the server itself, such as data.system.authz, which decides who may call its API. Load them at startup from files or a bundle, or admit the package with server.apis.policy.allowed_packages in the server configuration.'
            : 'The server keeps policies in protected packages out of the Policy API. Change it where it was loaded from (a file or bundle at startup), or admit the package with server.apis.policy.allowed_packages in the server configuration.',
      details: { status: e.status, body: e.body },
    },
  );
}

/**
 * Rego OPA refused to compile, a policy or a query: HTTP 400 carrying OPA's
 * error list, reported as INVALID_REGO with those errors.
 */
export function compileFailure(e: unknown): ToolEnvelope<never> | undefined {
  if (!(e instanceof OpaHttpError) || e.status !== 400) return undefined;
  const body = e.body as
    { message?: unknown; errors?: Array<{ code?: unknown; message?: unknown }> } | undefined;
  const errors = Array.isArray(body?.errors) ? body.errors : [];
  if (!errors.some((x) => typeof x.code === 'string' && x.code.startsWith('rego_'))) {
    return undefined;
  }
  const preV1 = mentionsPreV1(...errors.map((x) => x.message));
  return err('INVALID_REGO', sentence(opaSays(body) ?? 'OPA could not compile the policy'), {
    ...(preV1
      ? {
          hint: 'This looks like Rego v0, the syntax before OPA 1.0, which the server reads as v1. Convert it with rego_migrate_v1, or start the server with --v0-compatible.',
        }
      : {}),
    details: { errors },
  });
}
