/**
 * `rego_test` -- run Rego unit tests via `opa test`.
 *
 * See `_test-run.ts` for how a suite is run and read.
 */
import { z } from 'zod';

import type { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../../config.js';
import { err, ok } from '../../lib/errors.js';
import { OpaCli } from '../../lib/opa-cli.js';
import type { Shrink } from '../../lib/output.js';
import { validatePaths, withToolEnvelope } from '../../lib/tool-helpers.js';
import { v0CompatibleField } from '../_rego-version.js';
import { unloadedPolicy, unloadedTestFiles } from './_missing-files.js';
import { pathAsSource } from './_shared.js';
import { shrinkInSteps } from './_shrink.js';
import { runSuite, suiteCuts, type SuiteOmissions, type SuiteResult } from './_test-run.js';

export type { TestRecord } from './_test-run.js';

export const STRICT_BUILTIN_ERRORS_DESCRIPTION =
  'Report a test as errored at its first built-in error (OPA 1.23+). Without it a call such as `to_number("ten")` leaves its rule undefined, so a must-deny test can pass for that reason alone.';

export const RUN_PATTERN_DESCRIPTION =
  'Run only tests whose full name, e.g. `data.authz_test.test_allow`, matches this regular expression.';

const RegoTestInput = {
  paths: z
    .array(z.string())
    .optional()
    .describe(
      'Files or folders to load: the policy as well as its tests. Only what is listed is loaded. Inside an allowed root.',
    ),
  source: z.string().optional().describe('Policy text, with or without `paths`.'),
  tests: z.string().optional().describe('Text of a test module, with or without `paths`.'),
  verbose: z
    .boolean()
    .optional()
    .describe(
      'Return the whole trace of every failing test. Without it the first ten get a shortened one.',
    ),
  coverage: z
    .boolean()
    .optional()
    .describe(
      'Add `coverage` and `coveragePct`. Runs the suite twice; left out, with a warning, when a test fails or errors.',
    ),
  runPattern: z.string().optional().describe(RUN_PATTERN_DESCRIPTION),
  threshold: z
    .number()
    .min(0)
    .max(100)
    .optional()
    .describe(
      'Minimum coverage percentage; below it the call returns COVERAGE_BELOW_THRESHOLD. Implies `coverage`.',
    ),
  varValues: z
    .boolean()
    .optional()
    .describe('Same as `verbose`: traces carry the values of the variables they name.'),
  ignorePatterns: z
    .array(z.string())
    .optional()
    .describe('File and folder names to leave out, `*` allowed, e.g. ["testdata", "*_gen.rego"].'),
  bundle: z
    .boolean()
    .optional()
    .describe('Load the paths as bundle roots (`--bundle`), for a folder with a `.manifest`.'),
  count: z
    .number()
    .int()
    .min(1)
    .optional()
    .describe(
      'Repeat the suite, to catch flaky tests. Stops at the first failing repetition; `repetitions` says how many ran.',
    ),
  timeout: z
    .string()
    .optional()
    .describe('Limit per test as a Go duration, e.g. "30s". OPA\'s default is 5s.'),
  explain: z
    .enum(['fails', 'full', 'notes', 'debug'])
    .optional()
    .describe(
      'Trace level: `fails` failing tests, `full` every test, `notes` trace() notes, `debug` everything.',
    ),
  v1Compatible: z
    .boolean()
    .optional()
    .describe('`--v1-compatible`: v1 behaviour on an OPA older than 1.0.'),
  v0Compatible: v0CompatibleField,
  strictBuiltinErrors: z.boolean().optional().describe(STRICT_BUILTIN_ERRORS_DESCRIPTION),
};

export interface RegoTestOutput extends SuiteResult, SuiteOmissions {
  /**
   * Whether the suite passes: at least one test ran and none failed, errored
   * or was skipped (a `todo_test_`).
   */
  allPassed: boolean;
  /** Set when failing tests refer to a policy that was not loaded. */
  hint?: string;
}

const shrinkTestResult: Shrink<RegoTestOutput> = shrinkInSteps(
  suiteCuts<RegoTestOutput>(
    (data) => [data],
    (data, [suite]) => ({ ...data, ...suite }),
  ),
);

export function registerRegoTest(server: McpServer, config: Config): void {
  const opa = new OpaCli(config);

  server.registerTool(
    'rego_test',
    {
      title: 'Run Rego tests',
      description:
        'Run Rego unit tests (`test_*` rules, normally in `*_test.rego`) with `opa test`, from `paths`, or inline from `source` and `tests`. Returns `allPassed`, pass/fail/skip/error counts and a record per test; a failing one carries what it printed and a short trace of what failed, with values. An `errored` test (a rule conflict or a raising built-in) is not a pass, and `allPassed` is false with any. A parameterized `test_x[case]` rule counts as one test; `parameterizedGroups` and `caseCounts` say which case failed. Uncovered lines: rego_coverage_gaps. Several independent policy roots in one repository: rego_test_multiroot.',
      inputSchema: z.strictObject(RegoTestInput),
      annotations: {
        readOnlyHint: false,
        // Runs Rego supplied by the caller; a policy can reach the network through http.send.
        openWorldHint: true,
      },
    },
    async ({ paths, source, tests, ...options }, { mcpReq: { signal } }) => {
      return withToolEnvelope<RegoTestOutput>(
        config,
        async () => {
          if (options.v0Compatible && options.v1Compatible) {
            return err(
              'INVALID_INPUT',
              '`v0Compatible` and `v1Compatible` ask for opposite Rego versions; set one.',
            );
          }
          if (options.count !== undefined && options.count < 1) {
            return err('INVALID_INPUT', '`count` must be at least 1.');
          }
          if (!paths?.length && !source?.trim() && !tests?.trim()) {
            return err('INVALID_INPUT', 'rego_test needs `paths`, or `source` and `tests`.');
          }
          if (options.bundle && (source?.trim() || tests?.trim())) {
            return err(
              'INVALID_INPUT',
              '`bundle` loads every path as a bundle, which inline `source` and `tests` are not. Leave it off, or put the modules in the bundle folder.',
            );
          }
          const misplaced = pathAsSource(source) ?? pathAsSource(tests, 'tests');
          if (misplaced) return misplaced;
          const validation = validatePaths(paths ?? [], config, {
            mustExist: true,
            ignore: options.ignorePatterns,
          });
          if (!validation.ok) return validation.error;
          const loaded = validation.resolved;

          const run = await runSuite(opa, { ...options, paths: loaded, source, tests }, signal);
          if (!run.ok) {
            const { code, message, hint, details } = run.error;
            const missing =
              code === 'NO_TESTS_FOUND' && options.runPattern === undefined
                ? unloadedTestFiles(loaded)
                : undefined;
            return err(code, message, { hint: missing ?? hint, details });
          }
          if (run.below !== undefined) {
            const { code, message, hint, details } = run.below;
            return err(code, message, { hint, details });
          }

          const { data } = run;
          const passed = data.failed === 0 && data.errored === 0 && data.skipped === 0;
          const hint = data.failed > 0 ? await unloadedPolicy(loaded, config) : undefined;
          return ok<RegoTestOutput>(
            {
              // A skipped (todo_test_) or errored test is not a pass; opa test
              // exits non-zero for both.
              allPassed: passed && data.passed > 0,
              ...(hint !== undefined ? { hint } : {}),
              ...data,
            },
            run.note !== undefined ? [run.note] : undefined,
          );
        },
        { shrink: shrinkTestResult },
      );
    },
  );
}
