/** Input fields that conftest_test and conftest_verify share. */
import { z } from 'zod';

/** One policy path or several; each tool describes it. */
export const policyField = z.union([z.string(), z.array(z.string()).min(1)]).optional();

export const capabilitiesField = z
  .string()
  .optional()
  .describe('OPA version (`v1.20.0`) or capabilities JSON file to restrict the policies to.');

export const v0Field = z
  .boolean()
  .optional()
  .describe(
    'Read the policies as Rego v0, the syntax before OPA 1.0: rules without `if`, `deny[msg] { ... }`. conftest reads v1 by default and refuses such a policy.',
  );
