/**
 * The policy directory conftest uses when it is given none: `policy` in the
 * working directory it runs in. Left to conftest, that folder was never
 * checked against the allowed roots, and conftest_test and conftest_verify
 * ran whatever policies sat in a `policy` folder next to the server. The
 * tools resolve it themselves, check it like any other path and pass it on.
 */
import { resolve } from 'node:path';

import type { Config } from '../../config.js';
import { err } from '../../lib/errors.js';
import { validatePaths } from '../../lib/tool-helpers.js';
import type { ToolEnvelope } from '../../types.js';

/**
 * `policy` in the server's working directory, as an absolute path. Worked
 * out when asked: at load time it took the server down at start when that
 * directory had been deleted. Undefined when it no longer exists.
 */
export function defaultPolicyPath(): string | undefined {
  try {
    return resolve('policy');
  } catch {
    return undefined;
  }
}

/**
 * The default policy directory, validated, or the error to return. `mustExist`
 * is for the tools that read it; conftest_pull creates it and writes there.
 * `inline` says whether the tool also takes `inlinePolicy`, for the hints.
 */
export function defaultPolicyDir(
  config: Config,
  options: { mustExist?: boolean; write?: boolean; inline?: boolean } = {},
): { ok: true; path: string } | { ok: false; error: ToolEnvelope<never> } {
  const { inline = false, ...pathOptions } = options;
  const passPolicy = `Pass \`policy\` with a policy directory inside the allowed roots${inline ? ', or `inlinePolicy`' : ''}.`;
  const DEFAULT_POLICY_DIR = defaultPolicyPath();
  if (DEFAULT_POLICY_DIR === undefined) {
    return {
      ok: false,
      error: err(
        'PATH_NOT_FOUND',
        "No policy was given, and the server's working directory no longer exists.",
        { hint: passPolicy },
      ),
    };
  }
  const v = validatePaths([DEFAULT_POLICY_DIR], config, pathOptions);
  if (v.ok) return { ok: true, path: v.resolved[0]! };
  const code = v.error.error?.code;
  if (code === 'PATH_NOT_FOUND') {
    return {
      ok: false,
      error: err(
        'PATH_NOT_FOUND',
        `No policy was given, and ${DEFAULT_POLICY_DIR} does not exist.`,
        {
          hint: passPolicy,
          details: { defaultPolicyDir: DEFAULT_POLICY_DIR },
        },
      ),
    };
  }
  // A refusal for another reason (no allowed folders at all, a protected
  // folder) says so itself.
  if (!/outside allowed roots/.test(v.error.error?.message ?? '')) {
    return v;
  }
  return {
    ok: false,
    error: err(
      'PATH_NOT_ALLOWED',
      'The conftest default policy directory is outside the allowed roots.',
      {
        hint: 'Pass `policy` with a directory inside OPA_MCP_ALLOWED_PATHS, or a folder the client shares when that is unset.',
        details: { defaultPolicyDir: DEFAULT_POLICY_DIR, reason: v.error.error?.message },
      },
    ),
  };
}
