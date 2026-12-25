/**
 * The part of an OPA server's policy and data that configures the server
 * itself, which the policy and data tools leave alone unless asked:
 * `system` and below, where data.system.authz decides who may call the API by
 * default, and the package of the server's configured authorization decision
 * when it is somewhere else.
 *
 * OPA before 1.23.3 lets any Policy API client replace or delete those
 * policies (GHSA-vr2q-gvqr-8546), and no OPA protects the data under them, so
 * a tool call could lock every client out of the server or let every request
 * through.
 */
import { err } from '../../lib/errors.js';
import {
  isRecord,
  OpaAuthError,
  OpaHttpError,
  OpaNotOpaError,
  type OpaClient,
} from '../../lib/opa-client.js';
import type { ToolEnvelope } from '../../types.js';

export const SYSTEM_ROOT = 'system';

/** A protected namespace a request reaches: its first name, and the decision that put it there. */
export interface ProtectedHit {
  root: string;
  /** The server's default_authorization_decision, when that is what protects `root`. */
  decision?: string;
}

/** How long the Config API may take before only `system` is assumed. */
export const CONFIG_READ_TIMEOUT_MS = 2_000;
/**
 * How long a server that refuses the Config API (401, 403, 404) is not asked
 * again. Only that answer is reused: a reading that worked is not, since OPA
 * restarted with another authorization decision must not be judged by the old
 * one, and neither is a timeout or a server that did not answer, which says
 * nothing about the next request.
 */
const CONFIG_REFUSED_TTL_MS = 60_000;

type Roots = { roots: Set<string>; decision?: string };
const refused = new WeakMap<OpaClient, number>();

/**
 * The first names of the protected namespaces. `system` always; the
 * configured authorization decision's, read from the Config API on every call
 * that needs it, under its own time limit. When the API is off, slow or needs
 * rights the token lacks, only `system` is known. A server that answers it
 * with something else is not OPA, and must not be reported as written to.
 */
async function protectedRoots(opa: OpaClient): Promise<Roots> {
  const roots = new Set([SYSTEM_ROOT]);
  const since = refused.get(opa);
  if (since !== undefined && performance.now() - since < CONFIG_REFUSED_TTL_MS) return { roots };
  try {
    const config = await opa.request<{ result?: { default_authorization_decision?: unknown } }>({
      method: 'GET',
      path: '/v1/config',
      signal: AbortSignal.timeout(CONFIG_READ_TIMEOUT_MS),
      accepts: (body) => isRecord(body['result']),
    });
    refused.delete(opa);
    const decision = config.result?.default_authorization_decision;
    if (typeof decision === 'string') {
      const root = decision.replace(/^\/+/, '').split('/')[0];
      if (root) roots.add(root);
      return { roots, decision };
    }
  } catch (e) {
    if (e instanceof OpaNotOpaError) throw e;
    if (
      e instanceof OpaAuthError ||
      (e instanceof OpaHttpError && [401, 403, 404].includes(e.status))
    ) {
      refused.set(opa, performance.now());
    }
  }
  return { roots };
}

/**
 * A check for one tool call: is a namespace, by its first name, protected?
 * `system` is answered at once; anything else reads the server's
 * configuration, once per call.
 */
export function protectedCheck(
  opa: OpaClient,
): (root: string | undefined) => Promise<ProtectedHit | undefined> {
  let loaded: ReturnType<typeof protectedRoots> | undefined;
  return async (root) => {
    if (root === undefined) return undefined;
    if (root === SYSTEM_ROOT) return { root };
    loaded ??= protectedRoots(opa);
    const { roots, decision } = await loaded;
    return roots.has(root) ? { root, ...(decision !== undefined ? { decision } : {}) } : undefined;
  };
}

/** The refusal for a request that reaches a protected namespace without the caller's say-so. */
export function protectedRefusal(
  subject: string,
  hit: ProtectedHit,
  flag: 'allowSystemPackage' | 'allowSystemData',
): ToolEnvelope<never> {
  const kind = flag === 'allowSystemPackage' ? 'package ' : '';
  const where =
    hit.root === SYSTEM_ROOT
      ? `${kind}\`system\` or below, which configures the OPA server itself: data.system.authz decides who may call its API by default`
      : `${kind}\`${hit.root}\`, where this server's authorization policy lives (default_authorization_decision ${hit.decision ?? ''}): it decides who may call the API`;
  return err('INVALID_INPUT', `${subject} is in ${where}.`, {
    hint:
      `Changing it can lock every client out of the server or let every request through. If that is the intent, call again with ${flag}: true.` +
      (flag === 'allowSystemPackage' && hit.root === SYSTEM_ROOT
        ? ' OPA 1.23.3 and later refuse system packages through the Policy API unless server.apis.policy.allowed_packages admits them.'
        : ''),
  });
}

/**
 * The first name of a stored policy's package: from its source, or from the
 * AST OPA sends alongside it when the source is missing or cannot be read.
 * `null` when neither gives it, which a real OPA never sends; callers treat
 * that as protected.
 */
export function storedPackageHead(
  record: { raw?: string; ast?: unknown } | undefined,
  readSource: (source: string) => string | undefined,
): string | null {
  const fromSource = typeof record?.raw === 'string' ? readSource(record.raw) : undefined;
  if (fromSource !== undefined) return fromSource;
  const path = (record?.ast as { package?: { path?: Array<{ value?: unknown }> } } | undefined)
    ?.package?.path;
  if (Array.isArray(path) && typeof path[1]?.value === 'string') return path[1].value;
  return null;
}
