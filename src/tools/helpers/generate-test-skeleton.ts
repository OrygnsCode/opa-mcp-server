/**
 * `rego_generate_test_skeleton` -- a `*_test.rego` file to start from: for
 * each definition of the rules a policy offers, a test with an input that
 * makes it hold, and tests with one field of that input missing.
 *
 * What the tests expect is read off the policy, so each is a `todo_test_`
 * until someone has looked at it. The file is formatted and, where the policy
 * may be run, tried before it is returned.
 */
import { basename } from 'node:path';

import { z } from 'zod';

import type { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../../config.js';
import { OpaCli } from '../../lib/opa-cli.js';
import { err, ok } from '../../lib/errors.js';
import type { EvalSide } from '../../lib/eval-inputs.js';
import {
  ANY,
  isTestRule,
  pathKey,
  policyShape,
  type InputPath,
  type RuleShape,
} from '../../lib/input-shape.js';
import { packagePath } from '../../lib/policy-modules.js';
import { chooseRules, planTests, type PlannedRule, type TestPlan } from '../../lib/test-plan.js';
import { testPackage, writeTests, type WriteOptions } from '../../lib/test-writer.js';
import { mapSubprocessFailure, tryParseJson, withToolEnvelope } from '../../lib/tool-helpers.js';
import type { ToolEnvelope } from '../../types.js';
import { v0CompatibleField } from '../_rego-version.js';
import { loadPolicyInput, policyPathsField, policySourceField } from './_policy-input.js';

const RegoGenerateTestSkeletonInput = {
  source: policySourceField,
  paths: policyPathsField,
  tableStyle: z
    .boolean()
    .optional()
    .describe('One table of cases per rule (`every tc in cases`) instead of one test per case.'),
  v0Compatible: v0CompatibleField,
};

/** Fields of the input, a list as a list of one element, with null where a value goes. */
type InputTemplate = { [key: string]: InputTemplate } | InputTemplate[] | null;

interface TestFile {
  package: string;
  /** Where the file goes, next to the policy. */
  file: string;
  testFile: string;
}

export interface RegoGenerateTestSkeletonOutput {
  /** The test file; absent when the policy has several packages with rules to test. */
  testFile?: string;
  /** One test file per package, when there are several. */
  testFiles?: TestFile[];
  /** The rules that have tests. */
  ruleNames: string[];
  /** Rules without: constants, and rules tested through the ones that use them. */
  skipped?: Partial<TestPlan['skipped']>;
  /** Input fields the policy reads. */
  inferredInputShape: InputTemplate;
}

function inputTemplate(paths: readonly InputPath[]): InputTemplate {
  const add = (at: InputTemplate, [segment, ...rest]: InputPath): InputTemplate => {
    if (segment === undefined) return at;
    if (typeof segment !== 'string') {
      return Array.isArray(at) ? [add(at[0] ?? null, rest)] : at === null ? [add(null, rest)] : at;
    }
    if (segment === ANY && Array.isArray(at)) return [add(at[0] ?? null, rest)];
    const fields = at === null || Array.isArray(at) ? {} : at;
    const inside = Object.hasOwn(fields, segment) ? fields[segment]! : null;
    return { ...fields, [segment]: add(inside, rest) };
  };
  return paths.reduce(add, {} as InputTemplate);
}

/** The bytes of a response other than the test files, generously. */
const ENVELOPE_BYTES = 4000;

export function registerRegoGenerateTestSkeleton(server: McpServer, config: Config): void {
  const opa = new OpaCli(config, { offline: true });

  /**
   * Run the tests of a file as if they were renamed, and name the ones that
   * fail, or say why none ran. The test package gets another name, so that
   * tests next to the policy stay out of it.
   */
  const tryOut = async (
    testFile: string,
    pkg: readonly string[],
    policy: { source: string } | { paths: string[] },
    v0Compatible: boolean | undefined,
    signal: AbortSignal | undefined,
  ): Promise<{ wrong: Set<string> } | { problem: string }> => {
    const own = 'orygn_skeleton_test';
    const tests = testFile
      .replace(`package ${testPackage(pkg)}`, `package ${own}`)
      .replace(/^todo_test_/gm, 'test_');
    const run = await opa.test(
      { paths: [], ...policy, tests, runPattern: `^data\\.${own}\\.`, v0Compatible },
      signal,
    );
    const records = tryParseJson<Array<{ name?: string; fail?: boolean; error?: unknown }>>(
      run.stdout,
    );
    if (!Array.isArray(records)) return { problem: run.stderr.trim() || run.stdout.trim() };
    const failed = records.filter((r) => r.fail === true || r.error !== undefined);
    return { wrong: new Set(failed.map((r) => `todo_${r.name}`)) };
  };

  server.registerTool(
    'rego_generate_test_skeleton',
    {
      title: 'Generate Rego test skeleton',
      description:
        'Write a `*_test.rego` file for a policy: one test for each definition of each rule, with an input (and the `data` it needs) that makes the definition hold, and tests with one field missing, which show where the policy fails open. Runs the policy to see what to expect, unless it calls http.send. Every test is a `todo_test_`, which `opa test` skips and exits non-zero for: check what it expects, then rename it to `test_`. Constants and rules only used by other rules get no tests of their own.',
      inputSchema: z.strictObject(RegoGenerateTestSkeletonInput),
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async ({ tableStyle, ...input }, { mcpReq: { signal } }) => {
      return withToolEnvelope<RegoGenerateTestSkeletonOutput>(config, async () => {
        const loaded = await loadPolicyInput(opa, config, input, { locations: true }, signal);
        if (!loaded.ok) return loaded.error;
        const { policy, warnings } = loaded.loaded;
        const { v0Compatible } = input;
        const side: EvalSide = { ...policy, ...(v0Compatible === true ? { v0Compatible } : {}) };

        // Test files next to the policy hold inputs and helpers of their own.
        const modules = loaded.loaded.modules.filter((m) => !m.file.endsWith('_test.rego'));
        const shape = policyShape(modules);
        const packages = new Map(modules.map((m) => [pathKey(packagePath(m.ast)), m] as const));

        const files: Array<TestFile & { ruleNames: string[] }> = [];
        const skipped: TestPlan['skipped'] = { constants: [], usedByOthers: [] };
        const cap = Math.max(config.maxResponseBytes - ENVELOPE_BYTES, 1000);
        for (const [key, module] of packages) {
          const pkg = packagePath(module.ast);
          const chosen = chooseRules(shape, (r) => pathKey(r.package) === key);
          skipped.constants.push(...chosen.skipped.constants);
          skipped.usedByOthers.push(...chosen.skipped.usedByOthers);
          // A package that only serves the others is tested through them.
          const isLibrary =
            packages.size > 1 && chosen.rules.every((r) => isUsedOutside(shape.rules, r));
          if (chosen.rules.length === 0 || isLibrary) {
            skipped.usedByOthers.push(...chosen.rules.map((r) => r.name));
            continue;
          }

          const planned = await planTests(opa, side, shape, chosen.rules, signal);
          if (!planned.ok) return evalFailure(planned.failed);
          const { rules, notRun } = planned.plan;
          if (notRun !== undefined) {
            warnings.push(
              `The policy calls ${notRun}, so it was not run: what the tests expect is a guess.`,
            );
          }
          const functions = chosen.rules.filter((r) => r.kind === 'function');

          let options: WriteOptions = { tableStyle: tableStyle === true };
          let kept: PlannedRule[] = rules;
          const write = (): string => writeTests(pkg, kept, functions, options);
          const isTooLong = (): boolean => Buffer.byteLength(JSON.stringify(write())) > cap;
          if (isTooLong()) options = { ...options, brief: true };
          while (kept.length > 1 && isTooLong()) kept = kept.slice(0, Math.ceil(kept.length / 2));
          if (options.brief === true) {
            const left = rules.slice(kept.length).map((r) => r.rule.name);
            warnings.push(
              `The file would not fit in one response, so the tests with a field missing are left out${left.length > 0 ? `, and so are the rules ${left.join(', ')}` : ''}. Ask for fewer files at a time.`,
            );
          }

          let testFile = await formatted(write(), v0Compatible, signal);
          if (notRun === undefined) {
            const tried = await tryOut(testFile, pkg, policy, v0Compatible, signal);
            if ('problem' in tried) {
              warnings.push(`The tests were not tried out: ${tried.problem.split('\n')[0]}`);
            } else if (tried.wrong.size > 0) {
              // A function's stub fails on purpose.
              options = { ...options, wrong: tried.wrong };
              testFile = await formatted(write(), v0Compatible, signal);
            }
          }
          files.push({
            package: pkg.join('.'),
            file: module.path === undefined ? '' : testName(module.path),
            testFile,
            ruleNames: [...kept.map((r) => r.rule.name), ...functions.map((f) => f.name)],
          });
        }

        if (files.length === 0) {
          const { constants } = skipped;
          return err('INVALID_INPUT', 'There is no rule to test in the policy.', {
            ...(constants.length > 0
              ? { hint: `It only defines constants: ${constants.join(', ')}.` }
              : {}),
          });
        }
        const left = {
          ...(skipped.constants.length > 0 ? { constants: skipped.constants } : {}),
          ...(skipped.usedByOthers.length > 0 ? { usedByOthers: skipped.usedByOthers } : {}),
        };
        return ok<RegoGenerateTestSkeletonOutput>(
          {
            ...(files.length === 1
              ? { testFile: files[0]!.testFile }
              : { testFiles: files.map(({ ruleNames: _, ...f }) => f) }),
            ruleNames: files.flatMap((f) => f.ruleNames),
            ...(Object.keys(left).length > 0 ? { skipped: left } : {}),
            inferredInputShape: inputTemplate(shape.paths),
          },
          warnings,
        );
      });
    },
  );

  const formatted = async (
    text: string,
    v0Compatible: boolean | undefined,
    signal: AbortSignal | undefined,
  ): Promise<string> => {
    const result = await opa.fmt({ source: text, v0Compatible }, signal);
    return result.exitCode === 0 && result.stdout !== '' ? result.stdout : text;
  };

  const evalFailure = (failed: Awaited<ReturnType<OpaCli['eval']>>): ToolEnvelope<never> =>
    mapSubprocessFailure(failed, 'opa') ??
    err('INVALID_REGO', 'The policy parses, but opa cannot evaluate it.', {
      hint: 'Run rego_check on it for the errors.',
      details: tryParseJson(failed.stdout) ?? { stderr: failed.stderr.trim() },
    });
}

/** Whether a rule of another package uses this one. */
const isUsedOutside = (rules: readonly RuleShape[], rule: RuleShape): boolean =>
  rules.some(
    (r) =>
      !isTestRule(r) &&
      pathKey(r.package) !== pathKey(rule.package) &&
      r.uses.some((path) => pathKey(path) === pathKey(rule.path)),
  );

const testName = (path: string): string => basename(path).replace(/\.rego$/, '_test.rego');
