/**
 * The policy argument of the tools that read Rego without running it: inline
 * `source`, or files and folders in `paths`, parsed to syntax trees.
 */
import { z } from 'zod';

import type { Config } from '../../config.js';
import { err } from '../../lib/errors.js';
import type { OpaCli } from '../../lib/opa-cli.js';
import { loadModules, type LoadedModules } from '../../lib/policy-modules.js';
import { validatePaths } from '../../lib/tool-helpers.js';
import type { ToolEnvelope } from '../../types.js';
import { mentionsPreV1, PRE_V1_HINT } from '../_rego-version.js';
import { pathAsSource } from '../evaluation/_shared.js';

export const policySourceField = z.string().optional().describe('Rego source. Not with `paths`.');

export const policyPathsField = z
  .array(z.string())
  .optional()
  .describe('Policy files or folders, searched for *.rego. Not with `source`.');

export interface PolicyInput {
  source?: string;
  paths?: string[];
  v0Compatible?: boolean;
}

export interface LoadedPolicyInput extends LoadedModules {
  /** What to load the policy from with `opa`: the source, or the validated paths. */
  policy: { source: string } | { paths: string[] };
  /** About files that were left out; empty when every file parsed. */
  warnings: string[];
}

/**
 * Parse the policy, or say what is wrong with the argument. A folder may hold
 * a file that does not parse, which is left out with a warning; with nothing
 * parsed the call fails, since an empty answer would read as an empty policy.
 */
export async function loadPolicyInput(
  opa: OpaCli,
  config: Config,
  { source, paths, v0Compatible }: PolicyInput,
  options: { locations?: boolean },
  signal: AbortSignal | undefined,
): Promise<{ ok: true; loaded: LoadedPolicyInput } | { ok: false; error: ToolEnvelope<never> }> {
  const invalid = (message: string) => ({
    ok: false as const,
    error: err('INVALID_INPUT', message),
  });
  const hasPaths = paths !== undefined && paths.length > 0;
  if (source === undefined && !hasPaths)
    return invalid('Give the policy as `source` or in `paths`.');
  if (source !== undefined && hasPaths) return invalid('Give `source` or `paths`, not both.');

  const named = pathAsSource(source);
  if (named !== undefined) return { ok: false, error: named };

  let resolved: string[] = [];
  if (hasPaths) {
    const validation = validatePaths(paths, config, { mustExist: true });
    if (!validation.ok) return validation;
    resolved = validation.resolved;
  }
  const policy = source !== undefined ? { source } : { paths: resolved };
  const result = await loadModules(opa, { ...policy, v0Compatible, ...options }, signal);
  if (!result.ok) return result;

  const { modules, unparsed } = result.loaded;
  const names = unparsed.map((u) => u.file).join(', ');
  const preV1 = v0Compatible !== true && mentionsPreV1(...unparsed.map((u) => u.error));
  if (modules.length === 0) {
    if (unparsed.length === 0) return invalid('There is no .rego file under the paths given.');
    const message =
      source !== undefined ? 'The policy does not parse.' : `No policy file parses: ${names}.`;
    return {
      ok: false,
      error: err('INVALID_REGO', message, {
        hint: preV1 ? PRE_V1_HINT : 'Fix the syntax at the line opa names.',
        details: { stderr: unparsed[0]!.error },
      }),
    };
  }
  const warnings =
    unparsed.length === 0
      ? []
      : [
          `${unparsed.length} file(s) did not parse and were left out: ${names}.${preV1 ? ` ${PRE_V1_HINT}` : ''}`,
        ];
  return { ok: true, loaded: { modules, unparsed, policy, warnings } };
}
