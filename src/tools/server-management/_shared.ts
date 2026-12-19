/**
 * Shared helpers for the server-management tool category. Maps the
 * OpaClient's exception classes to the structured error codes the tool
 * envelope contract defines.
 */
import { err } from '../../lib/errors.js';
import { logger } from '../../lib/logger.js';
import {
  OpaAuthError,
  OpaCancelledError,
  OpaHttpError,
  OpaTimeoutError,
  OpaUnreachableError,
  OpaUrlCredentialsError,
} from '../../lib/opa-client.js';
import { packagedAs } from '../../lib/usage-stats.js';
import type { ToolEnvelope, ToolErrorCode } from '../../types.js';
import { mentionsPreV1 } from '../_rego-version.js';

/**
 * Split a user-supplied OPA data path into its key segments.
 *
 * A path arrives either dotted (`users.alice`, the Rego spelling) or slashed
 * (`users/alice`, the REST spelling). Data keys are free to contain the other
 * separator: hostnames, image references and semver strings carry dots, so
 * treating both characters as separators addressed a document that was not the
 * one asked for. A slash anywhere therefore makes the slash the only separator,
 * and a path with no slash is read as dotted.
 *
 * A key holding both characters, such as a Kubernetes label key, cannot be
 * written either way. Callers pass an array of literal segments for that.
 */
function decodeSegment(segment: string): string {
  try {
    return decodeURIComponent(segment);
  } catch {
    // A stray `%` is a literal character in a key, not an escape.
    return segment;
  }
}

function splitDataPath(path: string): string[] {
  const trimmed = path.trim().replace(/^[/]+/, '').replace(/[/]+$/, '');
  // Drop a leading `data.` or `data/` root, but not a key named `database`.
  const withoutRoot = trimmed.replace(/^data(?=$|[./])[./]?/, '');
  if (withoutRoot.length === 0) return [];
  return withoutRoot.includes('/') ? withoutRoot.split('/') : withoutRoot.split('.');
}

/**
 * The data root. OPA answers `PATCH /v1/data` but redirects `/v1/data/`, so the
 * root has no trailing slash while every deeper path is built by joining onto
 * `${OPA_DATA_ROOT}/`.
 */
export const OPA_DATA_ROOT = '/v1/data';

/**
 * Convert a user-supplied OPA data path to the `/v1/data/...` REST API path.
 *
 * Accepts the dotted or slash string form, or an array whose elements are
 * literal keys. Every segment is percent-encoded, which OPA decodes, so a key
 * may hold a dot, a slash, a question mark or any non-ASCII character. Rejects
 * `.` and `..` segments so a crafted input cannot traverse to unrelated OPA
 * endpoints such as `/v1/config`.
 */
export function parseOpaDataPath(
  path: string | readonly string[],
): { ok: true; apiPath: string; segments: string[] } | { ok: false; error: ToolEnvelope<never> } {
  const segments = typeof path === 'string' ? splitDataPath(path) : [...path];
  const shown = typeof path === 'string' ? path : JSON.stringify(path);

  if (segments.length === 0) {
    return {
      ok: false,
      error: err('INVALID_INPUT', `Data path must name at least one segment: ${shown}`, {
        hint: 'The root of the data hierarchy is not addressable here. Supply a path such as "users" or "users/alice".',
      }),
    };
  }

  for (const segment of segments) {
    if (segment.length === 0) {
      return {
        ok: false,
        error: err('INVALID_INPUT', `Data path has an empty segment: ${shown}`, {
          hint: 'Remove the repeated separator, or pass `segments` if a key is genuinely empty.',
        }),
      };
    }
    // Encoding below already stops `%2e%2e` reaching the wire as a traversal,
    // but a caller writing one means to traverse, so say no rather than look up
    // a key of that literal name.
    const decoded = decodeSegment(segment);
    if (decoded === '.' || decoded === '..') {
      return { ok: false, error: err('INVALID_INPUT', `Path traversal not allowed: ${shown}`) };
    }
  }

  const apiPath = `${OPA_DATA_ROOT}/${segments.map(encodeURIComponent).join('/')}`;

  // Backstop. Encoding already neutralises `%2e%2e` and friends, but a resolved
  // path outside the data prefix must never reach the server.
  if (!new URL(`http://h${apiPath}`).pathname.startsWith(`${OPA_DATA_ROOT}/`)) {
    return { ok: false, error: err('INVALID_INPUT', `Path traversal not allowed: ${shown}`) };
  }
  return { ok: true, apiPath, segments };
}

const UNREACHABLE_HINT =
  'No running OPA server was found at OPA_URL. To start one locally: `opa run --server`. For production, OPA is typically deployed as a sidecar or standalone service. Verify the address with `curl $OPA_URL/health`. Set OPA_URL to the correct base URL if needed.';

/**
 * In the Docker image, localhost is the container itself, so an OPA running
 * on the user's machine is never there; the usual address for it is
 * host.docker.internal.
 */
export function unreachableHint(
  url: string,
  packaged: ReturnType<typeof packagedAs> = packagedAs(),
): string {
  let host = '';
  try {
    host = new URL(url).hostname;
  } catch {
    // An unparseable URL gets the general hint.
  }
  if (packaged === 'docker' && /^(?:localhost|127\.\d+\.\d+\.\d+|\[::1\])$/.test(host)) {
    return `OPA_URL points at ${host}, which inside this container is the container itself. To reach an OPA running on your machine, set OPA_URL to http://host.docker.internal:8181 (on Linux, also start the container with --add-host=host.docker.internal:host-gateway).`;
  }
  return UNREACHABLE_HINT;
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
  if (e instanceof OpaTimeoutError) {
    return err('TIMEOUT', `OPA at ${e.url} did not answer within ${e.timeoutMs} ms.`, {
      hint: 'Either OPA is up but slow, or nothing is answering at OPA_URL and the connection attempt is being dropped rather than refused, which looks the same from here. Check OPA_URL and the server load, or raise OPA_MCP_HTTP_TIMEOUT_MS.',
      details: { url: e.url, timeoutMs: e.timeoutMs },
    });
  }
  if (e instanceof OpaUnreachableError) {
    return err('OPA_UNREACHABLE', `OPA server unreachable at ${e.url}`, {
      hint: unreachableHint(e.url),
      details: { url: e.url },
    });
  }
  if (e instanceof OpaAuthError) {
    return err('OPA_AUTH_FAILED', 'OPA rejected the request with 401 Unauthorized.', {
      hint: 'Set OPA_TOKEN to a valid bearer token, or remove the auth requirement on the OPA server.',
    });
  }
  if (e instanceof OpaHttpError) {
    if (e.status === 404) {
      return err(notFoundCode, `OPA returned 404 Not Found.`, {
        details: { status: e.status, body: e.body },
      });
    }
    return err('UNKNOWN_ERROR', `OPA returned HTTP ${e.status}.`, {
      details: { status: e.status, body: e.body },
    });
  }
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
 * A policy OPA refused to compile: HTTP 400 carrying OPA's error list.
 * Reported as INVALID_REGO with those errors, where it was UNKNOWN_ERROR.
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
  return err(
    'INVALID_REGO',
    typeof body?.message === 'string' ? body.message : 'OPA could not compile the policy.',
    {
      ...(preV1
        ? {
            hint: 'This looks like Rego v0, the syntax before OPA 1.0, which the server reads as v1. Convert it with rego_migrate_v1, or start the server with --v0-compatible.',
          }
        : {}),
      details: { errors },
    },
  );
}
