/**
 * `rego_verify` -- formal SMT-based policy verification.
 *
 * Uses Microsoft Z3 (via WASM) to mathematically prove or disprove
 * a property about a Rego rule for ALL possible inputs. Returns a
 * concrete counterexample when the property fails.
 */
import { z } from 'zod';

import type { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../../config.js';
import { OpaCli } from '../../lib/opa-cli.js';
import { err, ok } from '../../lib/errors.js';
import { impreciseNumberLiterals } from '../../lib/json-numbers.js';
import { mapSubprocessFailure, tryParseJson, withToolEnvelope } from '../../lib/tool-helpers.js';
import { v0CompatibleField } from '../_rego-version.js';
import { parseProperty } from '../../lib/rego-property-parser.js';
import { inconclusive, runVerify, type VerifyResult } from '../../lib/rego-verify-engine.js';
import type { OpaModule } from '../../lib/rego-ast-types.js';

const RegoVerifyInput = {
  source: z.string().min(1).describe('Rego source to verify.'),
  rule: z.string().min(1).describe('Name of the rule to verify (e.g. "allow", "deny").'),
  kind: z
    .enum(['always_true', 'never_true', 'satisfiable'])
    .describe(
      'Property to prove:\n' +
        '  always_true  - rule is true for every possible input (finds inputs that violate this)\n' +
        '  never_true   - rule is never true for any input (finds inputs that trigger it)\n' +
        '  satisfiable  - at least one input exists where rule is true (returns a witness)',
    ),
  v0Compatible: v0CompatibleField,
};

/**
 * Does OPA agree with the model? true when it does, or a short reason.
 * A counterexample to always_true must leave the rule anything but true;
 * one to never_true, and a satisfiable witness, must make it true.
 */
async function checkModelOnOpa(
  opa: OpaCli,
  source: string,
  ast: OpaModule,
  rule: string,
  kind: 'always_true' | 'never_true' | 'satisfiable',
  input: unknown,
  v0Compatible: boolean | undefined,
  signal: AbortSignal | undefined,
): Promise<true | string> {
  const pkg = (ast.package?.path ?? [])
    .slice(1)
    .map((t) => JSON.stringify(String((t as { value?: unknown }).value)));
  const query = `data${pkg.map((p) => `[${p}]`).join('')}[${JSON.stringify(rule)}]`;
  const run = await opa.eval({ query, source, input, v0Compatible }, signal);
  if (run.exitCode !== 0)
    return `opa eval failed: ${(run.stderr || run.stdout).trim().slice(0, 200)}`;
  const parsed = tryParseJson<{ result?: Array<{ expressions?: Array<{ value?: unknown }> }> }>(
    run.stdout,
  );
  if (parsed === undefined) return 'opa eval printed no JSON';
  const value = parsed.result?.[0]?.expressions?.[0]?.value;
  const isTrue = value === true;
  const wanted = kind !== 'always_true';
  if (isTrue === wanted) return true;
  return `OPA gives ${value === undefined ? 'undefined' : JSON.stringify(value)}`;
}

export function registerRegoVerify(server: McpServer, config: Config): void {
  const opa = new OpaCli(config);

  server.registerTool(
    'rego_verify',
    {
      title: 'Formally verify a Rego policy rule',
      description:
        'Formally verify a property about a Rego rule using SMT solving (Microsoft Z3). ' +
        'Unlike testing, this checks ALL possible inputs and either proves the property holds or ' +
        'returns a concrete counterexample input that falsifies it. ' +
        'Supports equality, comparison, startswith, endswith, contains, and simple regex.match patterns ' +
        '(prefix: ^lit.*, suffix: .*lit$, exact: ^lit$, contains: .*lit.*, wildcard: .*). ' +
        'Complex regex patterns (character classes, quantifiers, alternation) return INCONCLUSIVE. ' +
        'Also reports INCONCLUSIVE for negation-as-failure (not), comprehensions, partial set and ' +
        'object rules (deny contains msg), functions, else chains, and any operand it cannot encode. ' +
        'A body that reads an absent field is undefined rather than true, so always_true holds only ' +
        'if the rule is also true for an empty input: a rule requiring input.x will be answered with ' +
        'the counterexample {}.',
      inputSchema: z.strictObject(RegoVerifyInput),
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async ({ source, rule, kind, v0Compatible }, { mcpReq: { signal } }) => {
      return withToolEnvelope<VerifyResult>(config, async () => {
        // Parse property spec
        const { property, errors: propErrors } = parseProperty({ rule, kind });
        if (propErrors.length > 0) {
          return err('INVALID_INPUT', 'Invalid property specification.', {
            details: { errors: propErrors },
          });
        }

        // Parse the Rego source via OPA
        const parseResult = await opa.parse({ source, v0Compatible }, signal);
        const subprocessFailure = mapSubprocessFailure(parseResult, 'opa');
        if (subprocessFailure) return subprocessFailure;
        if (parseResult.exitCode !== 0) {
          return err('INVALID_REGO', 'opa parse rejected the policy source.', {
            hint: 'Fix syntax errors before verifying.',
            details: { stderr: parseResult.stderr.trim() },
          });
        }

        const ast = tryParseJson<OpaModule>(parseResult.stdout);
        if (ast === undefined) {
          return err('UNKNOWN_ERROR', 'opa parse produced no parseable JSON AST.');
        }

        // OPA keeps a number literal exact; read into a double, two distinct
        // literals can become one, and `x == 9007199254740993; x !=
        // 9007199254740992` was proved never true.
        const imprecise = impreciseNumberLiterals(parseResult.stdout);
        if (imprecise.length > 0) {
          return ok<VerifyResult>(
            inconclusive(
              property!,
              `The policy holds a number a double cannot store exactly (${imprecise.join(', ')}), so the solver would compare a different value than OPA does. Verification is inconclusive.`,
              imprecise.map((n) => ({ constructType: 'imprecise_number', description: n })),
              [],
            ),
          );
        }

        // Run the verification pipeline
        let result = await runVerify(ast, property!, signal);

        // A model is only as faithful as the encoding behind it, so it is run
        // on OPA before it is reported. One OPA does not reproduce is not
        // evidence of anything, and the answer becomes inconclusive.
        if (result.counterexample !== undefined) {
          const checked = await checkModelOnOpa(
            opa,
            source,
            ast,
            rule,
            kind,
            result.counterexample,
            v0Compatible,
            signal,
          );
          if (checked !== true) {
            result = inconclusive(
              property!,
              `The solver produced ${kind === 'satisfiable' ? 'a witness' : 'a counterexample'}, ${JSON.stringify(result.counterexample)}, that OPA does not reproduce (${checked}), so neither it nor the property is reported. Verification is inconclusive.`,
              [
                ...result.unsupportedConstructs,
                { constructType: 'unconfirmed_model', description: checked },
              ],
              result.warnings,
            );
          }
        }

        const warnings: string[] = [...result.warnings];
        if (result.unsupportedConstructs.length > 0) {
          warnings.push(
            `${result.unsupportedConstructs.length} unsupported construct(s) were skipped: ` +
              result.unsupportedConstructs.map((u) => u.constructType).join(', '),
          );
        }

        return ok<VerifyResult>(result, warnings.length > 0 ? warnings : undefined);
      });
    },
  );
}
