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
import type { OpaClient } from '../../lib/opa-client.js';
import type { ToolEnvelope } from '../../types.js';

export const SYSTEM_ROOT = 'system';

/** A protected namespace a request reaches: its first name, and the decision that put it there. */
export interface ProtectedHit {
  root: string;
  /** The server's default_authorization_decision, when that is what protects `root`. */
  decision?: string;
}

/**
 * The first names of the protected namespaces. `system` always; the
 * configured authorization decision's, read from the Config API, which may be
 * off or need rights the token lacks, in which case only `system` is known.
 */
async function protectedRoots(
  opa: OpaClient,
  signal?: AbortSignal,
): Promise<{ roots: Set<string>; decision?: string }> {
  const roots = new Set([SYSTEM_ROOT]);
  try {
    const config = await opa.request<{ result?: { default_authorization_decision?: unknown } }>({
      method: 'GET',
      path: '/v1/config',
      signal,
    });
    const decision = config?.result?.default_authorization_decision;
    if (typeof decision === 'string') {
      const root = decision.replace(/^\/+/, '').split('/')[0];
      if (root) roots.add(root);
      return { roots, decision };
    }
  } catch {
    // Only `system` is known.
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
  signal?: AbortSignal,
): (root: string | undefined) => Promise<ProtectedHit | undefined> {
  let loaded: ReturnType<typeof protectedRoots> | undefined;
  return async (root) => {
    if (root === undefined) return undefined;
    if (root === SYSTEM_ROOT) return { root };
    loaded ??= protectedRoots(opa, signal);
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
      (flag === 'allowSystemPackage'
        ? ' OPA 1.23.3 and later refuse system packages through the Policy API by default; load such policies at startup instead.'
        : ''),
  });
}
