/**
 * The `v0Compatible` input shared by every tool that has `opa` load Rego.
 *
 * OPA 1.x parses Rego v1 by default and refuses a policy written for 0.x
 * (`deny[msg] { ... }`, rules without `if`) until it is told to read v0. Each
 * tool declares the same field with the same text, so an agent comparing a
 * legacy policy with its migrated copy sees one option, not a dozen variants.
 */
import { z } from 'zod';

/**
 * What OPA says about a pre-1.0 policy read as v1: a rule body without `if`,
 * a partial set without `contains`, or a call to a built-in v1 removed.
 */
export const PRE_V1_ERRORS =
  /`(if|contains)` keyword is required|deprecated built-in function calls/;

/** What to do about a policy that failed for being pre-1.0 Rego. */
export const PRE_V1_HINT =
  'This looks like Rego v0, the syntax before OPA 1.0. Pass `v0Compatible: true` to read it as v0, or convert it with rego_migrate_v1.';

/** Whether any of these diagnostics (strings, or objects with a message) is a pre-1.0 failure. */
export function mentionsPreV1(...diagnostics: unknown[]): boolean {
  return diagnostics.some((d) =>
    PRE_V1_ERRORS.test(typeof d === 'string' ? d : JSON.stringify(d ?? '')),
  );
}

/**
 * The hint for a failed call, as an object to spread into a result or into the
 * options of `err`: set when the diagnostics say the policy is pre-1.0 Rego
 * and it was read as v1, empty otherwise.
 */
export function preV1Hint(
  v0Compatible: boolean | undefined,
  ...diagnostics: unknown[]
): { hint?: string } {
  return !v0Compatible && mentionsPreV1(...diagnostics) ? { hint: PRE_V1_HINT } : {};
}

export const v0CompatibleField = z
  .boolean()
  .optional()
  .describe(
    'Read pre-1.0 Rego (`deny[msg] { ... }`, rules without `if`), which OPA 1.x otherwise refuses (`--v0-compatible`).',
  );
