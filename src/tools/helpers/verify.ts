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
import { pathKey, policyShape, type RuleShape } from '../../lib/input-shape.js';
import { impreciseNumberLiterals } from '../../lib/json-numbers.js';
import { closeNames, dataQuerySegments, dataRef, describeRules } from '../../lib/loaded-rules.js';
import { packagePath, type PolicyModule } from '../../lib/policy-modules.js';
import { tryParseJson, withToolEnvelope } from '../../lib/tool-helpers.js';
import type { ToolEnvelope } from '../../types.js';
import { v0CompatibleField } from '../_rego-version.js';
import { parseProperty } from '../../lib/rego-property-parser.js';
import { inconclusive, runVerify, type VerifyResult } from '../../lib/rego-verify-engine.js';
import type { OpaModule } from '../../lib/rego-ast-types.js';
import { loadPolicyInput, policyPathsField, policySourceField } from './_policy-input.js';

const RegoVerifyInput = {
  source: policySourceField,
  paths: policyPathsField,
  rule: z.string().min(1).describe('The rule, as "allow" or in full as "data.authz.allow".'),
  kind: z
    .enum(['always_true', 'never_true', 'satisfiable'])
    .describe(
      'What to prove of the rule: true for every input, true for none, or true for at least one. A counterexample or a witness comes back as an input.',
    ),
  v0Compatible: v0CompatibleField,
};

export type RegoVerifyOutput = VerifyResult & {
  /** What to do instead, when the result is inconclusive. */
  nextStep?: string;
};

const NEXT_STEP =
  'This says nothing about the rule. Try it on inputs: rego_eval with `inputs`, each field absent, null or of the wrong type, or rego_policy_diff with `explore` to compare it with another version.';

/** The rule a caller means, by its name or its full path. */
function namedRule(rules: readonly RuleShape[], name: string): RuleShape | ToolEnvelope<never> {
  const segments = dataQuerySegments(name);
  const found = rules.filter((r) =>
    segments === undefined ? r.name === name : pathKey(r.path) === pathKey(segments),
  );
  if (found.length === 1) return found[0]!;
  const paths = (found.length > 0 ? found : rules).map((r) => r.path);
  if (found.length > 1) {
    return err('INVALID_INPUT', `More than one package has a rule ${name}.`, {
      hint: `Name it in full: ${paths.map(dataRef).join(' or ')}.`,
    });
  }
  const close =
    segments === undefined
      ? closeNames(
          name,
          rules.map((r) => r.name),
        )
      : closeNames(dataRef(segments), paths.map(dataRef));
  return err('INVALID_INPUT', `The policy has no rule ${name}.`, {
    hint:
      close.length > 0
        ? `Did you mean ${close.join(' or ')}?`
        : paths.length > 0
          ? `Its rules: ${describeRules(paths)}.`
          : 'It has no rules.',
  });
}

/**
 * The package of a rule as one module: its files share their rules. The
 * walker reads a name as the package's own rule, so an import that takes the
 * place of one is returned for the caller to refuse.
 */
function packageModule(modules: readonly PolicyModule[]): { ast: OpaModule; shadowed: string[] } {
  const parts = modules.map((m) => tryParseJson<OpaModule>(m.json)!);
  const rules = parts.flatMap((p) => p.rules ?? []);
  const names = new Set(rules.map((r) => r.head.name));
  const shadowed = modules.flatMap((m) =>
    (m.ast.imports ?? []).flatMap(({ path, alias }) => {
      const terms = Array.isArray(path?.value) ? (path.value as Array<{ value?: unknown }>) : [];
      const name = alias ?? terms.at(-1)?.value;
      return typeof name === 'string' && names.has(name) ? [name] : [];
    }),
  );
  return { ast: { ...parts[0]!, rules }, shadowed };
}

/**
 * Does OPA agree with the model? true when it does, or a short reason.
 * A counterexample to always_true must leave the rule anything but true;
 * one to never_true, and a satisfiable witness, must make it true.
 */
async function checkModelOnOpa(
  opa: OpaCli,
  policy: { source: string } | { paths: string[] },
  rule: RuleShape,
  kind: 'always_true' | 'never_true' | 'satisfiable',
  input: unknown,
  v0Compatible: boolean | undefined,
  signal: AbortSignal | undefined,
): Promise<true | string> {
  const run = await opa.eval({ ...policy, query: dataRef(rule.path), input, v0Compatible }, signal);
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
  const opa = new OpaCli(config, { offline: true });

  server.registerTool(
    'rego_verify',
    {
      title: 'Formally verify a Rego policy rule',
      description:
        'Prove, for every possible input, that a rule which only compares `input` fields with constants (`==`, `<`, startswith, contains, simple regexes) is always true, never true, or true for some input, or return an input that shows otherwise. ' +
        'Rules with `not`, loops, sets, `data` or functions come back `inconclusive`, as most real policies do; that says nothing about them. ' +
        'A rule that needs a field is not always true: the counterexample is an input without it.',
      inputSchema: z.strictObject(RegoVerifyInput),
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async ({ source, paths, rule: name, kind, v0Compatible }, { mcpReq: { signal } }) => {
      return withToolEnvelope<RegoVerifyOutput>(config, async () => {
        const input = { source, paths, v0Compatible };
        const loaded = await loadPolicyInput(opa, config, input, {}, signal);
        if (!loaded.ok) return loaded.error;
        const { modules, policy, warnings: about } = loaded.loaded;
        const rule = namedRule(policyShape(modules).rules, name.trim());
        if ('ok' in rule) return rule;

        const { property, errors: propErrors } = parseProperty({
          // The walker knows a rule by the first name of its head.
          rule: rule.path[rule.package.length],
          kind,
        });
        if (propErrors.length > 0) {
          return err('INVALID_INPUT', 'Invalid property specification.', {
            details: { errors: propErrors },
          });
        }
        const answer = (result: VerifyResult, warnings: string[]): ToolEnvelope<RegoVerifyOutput> =>
          ok<RegoVerifyOutput>(
            result.verdict === 'inconclusive' ? { ...result, nextStep: NEXT_STEP } : result,
            [...about, ...warnings],
          );

        const own = modules.filter((m) => pathKey(packagePath(m.ast)) === pathKey(rule.package));
        const { ast, shadowed } = packageModule(own);
        // What the solver does not see could change the answer, so none is given.
        const unsure = (constructType: string, reason: string): ToolEnvelope<RegoVerifyOutput> =>
          answer(
            inconclusive(
              property!,
              `${reason} Verification is inconclusive.`,
              [{ constructType, description: reason }],
              [],
            ),
            [],
          );
        if (loaded.loaded.unparsed.length > 0) {
          return unsure(
            'unparsed_file',
            'A file under the paths given does not parse, and it may add to the rule.',
          );
        }
        const definitions = policyShape(own).rules.find(
          (r) => pathKey(r.path) === pathKey(rule.path),
        );
        if (definitions?.clauses.length !== rule.clauses.length) {
          return unsure('split_rule', 'More than one package adds to the rule.');
        }
        if (shadowed.length > 0) {
          return unsure(
            'shadowed_rule',
            `An import takes the name of a rule of the package (${shadowed.join(', ')}).`,
          );
        }

        // OPA keeps a number literal exact; read into a double, two distinct
        // literals can become one, and `x == 9007199254740993; x !=
        // 9007199254740992` was proved never true.
        const imprecise = [...new Set(own.flatMap((m) => impreciseNumberLiterals(m.json)))];
        if (imprecise.length > 0) {
          return answer(
            inconclusive(
              property!,
              `The policy holds a number a double cannot store exactly (${imprecise.join(', ')}), so the solver would compare a different value than OPA does. Verification is inconclusive.`,
              imprecise.map((n) => ({ constructType: 'imprecise_number', description: n })),
              [],
            ),
            [],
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
            policy,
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
        return answer(result, warnings);
      });
    },
  );
}
