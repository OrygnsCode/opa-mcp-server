/**
 * The policy directory conftest uses when it is given none: `policy` in the
 * working directory it runs in. Left to conftest, that folder was never
 * checked against the allowed roots, and conftest_test and conftest_verify
 * ran whatever policies sat in a `policy` folder next to the server. The
 * tools look it up themselves, as the relative path it is, and pass it on.
 */
import { join, resolve } from 'node:path';

import type { Config } from '../../config.js';
import { err } from '../../lib/errors.js';
import { validatePaths } from '../../lib/tool-helpers.js';
import type { ToolEnvelope } from '../../types.js';

/**
 * The default policy directory, validated, or the error to return. `mustExist`
 * is for the tools that read it; conftest_pull creates it and writes there.
 * `exact` takes only the folder conftest itself would use, never a `policy`
 * found in another allowed folder: a pull replaces what the folder holds, and
 * a push publishes it. `inline` says whether the tool also takes
 * `inlinePolicy`, for the hints.
 */
export function defaultPolicyDir(
  config: Config,
  options: { mustExist?: boolean; write?: boolean; exact?: boolean; inline?: boolean } = {},
): { ok: true; path: string } | { ok: false; error: ToolEnvelope<never> } {
  const { inline = false, exact = false, ...pathOptions } = options;
  let folder = 'policy';
  if (exact) {
    try {
      folder = resolve('policy');
    } catch {
      // The working directory is gone; the relative path is refused below.
      folder = join('..', 'policy');
    }
  }
  const v = validatePaths([folder], config, pathOptions);
  if (v.ok) return { ok: true, path: v.resolved[0]! };
  if (exact && /outside allowed roots/.test(v.error.error?.message ?? '')) {
    return {
      ok: false,
      error: err('PATH_NOT_ALLOWED', 'No `policy` was given to say which folder to use.', {
        hint: options.write
          ? 'Pass `policy` with the folder to pull into, inside the allowed roots. What it holds is replaced.'
          : 'Pass `policy` with the folder to publish, inside the allowed roots.',
        details: { reason: v.error.error?.message },
      }),
    };
  }
  if (v.error.error?.code !== 'PATH_NOT_FOUND') return v;
  return {
    ok: false,
    error: err(
      'PATH_NOT_FOUND',
      'No policy was given, and the allowed folders hold no `policy` folder.',
      {
        hint: `Pass \`policy\` with a policy directory inside the allowed roots${inline ? ', or `inlinePolicy`' : ''}.`,
        details: v.error.error.details,
      },
    ),
  };
}
