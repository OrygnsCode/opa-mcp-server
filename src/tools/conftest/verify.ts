/**
 * `conftest_verify` -- run the `_test.rego` unit tests that live inside
 * a conftest policy directory.
 *
 * Conftest verify is conftest's equivalent of `opa test`: it evaluates
 * rules whose names begin with `test_` inside `*_test.rego` files within
 * the policy directory. Use this to confirm that the policies themselves
 * are correct before deploying them.
 *
 * Exit code mapping:
 *   null  -- binary not found → CONFTEST_NOT_FOUND
 *   0     -- all tests pass
 *   1     -- test failures when stdout holds results, a command error when it
 *            does not
 * `conftest verify` has no --fail-on-warn, so the exit code 2 that
 * conftest_test handles does not occur here; the results-on-stdout rule is
 * shared so a command error reaches the caller with conftest's own message.
 * A run whose tests are all skipped exits 0 as well, and is not a pass.
 */
import { z } from 'zod';

import type { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../../config.js';
import { conftestCapabilities } from '../../lib/conftest-capabilities.js';
import {
  ConftestCli,
  parseConftestResults,
  type ConftestFileResult,
} from '../../lib/conftest-cli.js';
import { conftestFileReadsAllowed, scanForFileReads } from '../../lib/conftest-file-reads.js';
import { err, ok } from '../../lib/errors.js';
import { mapSubprocessFailure, validatePaths, withToolEnvelope } from '../../lib/tool-helpers.js';
import type { ToolEnvelope } from '../../types.js';
import { runShowingErrors } from './_builtin-errors.js';
import { listed } from './_configs.js';
import { defaultPolicyDir } from './_default-policy.js';
import { conftestFailure } from './_failure.js';
import { capabilitiesField, policyField, v0Field } from './_policy-options.js';
import { inNamespaces, namespacesWithTests, readPolicyModules } from './_policy-rules.js';
import { projectSettingsWarning } from './_project-settings.js';
import { shrinkResults, type Omitted } from './_shrink.js';

const ConftestVerifyFields = {
  policy: policyField.describe(
    'Folder with the Rego policies and their `*_test.rego` files, or several, inside an allowed ' +
      'root (OPA_MCP_ALLOWED_PATHS). Defaults to `./policy`.',
  ),
  namespace: z
    .string()
    .optional()
    .describe('Package whose tests to run, e.g. `main_test`. Omit to run them all.'),
  data: z
    .array(z.string())
    .optional()
    .describe('Folders or files of YAML and JSON data for the policies, inside an allowed root.'),
  strictBuiltinErrors: z
    .boolean()
    .optional()
    .describe('A built-in error during a test makes `passed` false. Off by default.'),
  capabilities: capabilitiesField,
  v0Compatible: v0Field,
};

type Input = z.infer<z.ZodObject<typeof ConftestVerifyFields>>;

export interface ConftestVerifyOutput {
  /** `true` when at least one `test_*` rule ran and every one passed. */
  passed: boolean;
  /** Why `passed` is false although no test failed, with what to change. */
  notChecked?: string[];
  /**
   * One entry per test outcome as conftest reports them: a test file
   * produces one entry per passing rule (`successes: 1`) and one per
   * failing rule (`failures: [{msg}]`), with `namespace` empty.
   */
  results: ConftestFileResult[];
  /** What the response cap left out of `results`. */
  omitted?: Omitted;
  summary: {
    /** Distinct test files with no failing rule. */
    passed: number;
    /** Distinct test files with at least one failing rule. */
    failed: number;
    /** Test rules that passed, across all files. */
    totalPassed: number;
    /** Test rules that failed, across all files. */
    totalFailed: number;
    /** Test rules skipped for their `todo_` prefix, across all files. */
    totalSkipped?: number;
  };
}

export function registerConftestVerify(server: McpServer, config: Config): void {
  const conftest = new ConftestCli(config);

  server.registerTool(
    'conftest_verify',
    {
      title: 'Conftest verify',
      description:
        'Run the tests (`test_*` rules in `*_test.rego`) of a conftest policy folder with `conftest verify`, which loads policies as `conftest_test` does. For plain Rego tests use rego_test. NO_TESTS_FOUND when the folder holds none. Policies may not read files by name unless the operator allows it.',
      inputSchema: z.strictObject(ConftestVerifyFields),
      annotations: {
        // Runs Rego supplied by the caller; a policy can reach, and write to, a remote system through http.send.
        readOnlyHint: false,
        openWorldHint: true,
      },
    },
    async (input, { mcpReq: { signal } }) => {
      return withToolEnvelope<ConftestVerifyOutput>(
        config,
        () => conftestVerify(conftest, config, input, signal),
        { shrink: shrinkResults<ConftestVerifyOutput>() },
      );
    },
  );
}

async function conftestVerify(
  conftest: ConftestCli,
  config: Config,
  input: Input,
  signal: AbortSignal,
): Promise<ToolEnvelope<ConftestVerifyOutput>> {
  // ── Path validation ──────────────────────────────────────────────────
  let policy: string[];
  if (input.policy !== undefined) {
    const v = validatePaths([input.policy].flat(), config, { mustExist: true });
    if (!v.ok) return v.error;
    policy = v.resolved;
  } else {
    const d = defaultPolicyDir(config, { mustExist: true });
    if (!d.ok) return d.error;
    policy = [d.path];
  }
  let data: string[] = [];
  if (input.data?.length) {
    const v = validatePaths(input.data, config, { mustExist: true });
    if (!v.ok) return v.error;
    data = v.resolved;
  }

  // ── What the policies may read ───────────────────────────────────────
  const fileReads = conftestFileReadsAllowed() && !config.isolatePolicies;
  const capabilities = await conftestCapabilities(conftest, config, {
    requested: input.capabilities,
    fileReads,
    signal,
  });
  if (!capabilities.ok) return capabilities.error;
  if (!fileReads && !capabilities.enforced) {
    const refused = await scanForFileReads({ paths: policy });
    if (refused) return refused;
  }

  // ── Run conftest verify ──────────────────────────────────────────────
  const namespaces = (input.namespace ?? '')
    .split(',')
    .map((n) => n.trim())
    .filter((n) => n !== '');
  const run = await runShowingErrors(
    (showBuiltinErrors) =>
      conftest.verify(
        {
          policy,
          ...(namespaces.length > 0 && { namespace: namespaces }),
          ...(data.length > 0 && { data }),
          ...(input.v0Compatible && { regoV0: true }),
          ...(capabilities.json !== undefined && { capabilities: capabilities.json }),
          showBuiltinErrors,
        },
        signal,
      ),
    input.strictBuiltinErrors ?? false,
  );
  const { result } = run;

  const subprocessFailure = mapSubprocessFailure(result, 'conftest');
  if (subprocessFailure) return subprocessFailure;

  // Results on stdout are an outcome whatever the exit code; see
  // conftest_test for the measured codes.
  const results = parseConftestResults(result.stdout);
  if (results === null) {
    return conftestFailure('verify', result, { v0Compatible: input.v0Compatible });
  }

  // conftest prints `null` and exits 0 when it finds no test rules.
  // A clean pass over nothing is not a pass.
  if (results.length === 0) return noTests(policy, namespaces);

  const notChecked: string[] = [];
  const warnings: string[] = [];
  const summary = buildVerifySummary(results);
  if (summary.totalPassed + summary.totalFailed === 0) {
    notChecked.push(
      'Every test is skipped, so nothing was verified: rename a rule from todo_test_* to test_* to run it.',
    );
  }
  if (run.errors.length > 0) {
    notChecked.push(
      `A built-in failed during a test, which leaves the rule that called it without a result: ${listed(run.errors, 3)}. conftest stops at the first one.`,
    );
  }
  if (run.unsupported) {
    warnings.push(
      '`strictBuiltinErrors` had no effect: this conftest cannot report built-in errors (0.46 and later can).',
    );
  }
  const settings = await projectSettingsWarning('verify', policy, input, config);
  if (settings !== undefined) warnings.push(settings);

  return ok<ConftestVerifyOutput>(
    {
      passed: result.exitCode === 0 && summary.totalFailed === 0 && notChecked.length === 0,
      ...(notChecked.length > 0 && { notChecked }),
      results,
      summary,
    },
    warnings,
  );
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

/** No test ran: there are none, or `namespace` names a package without any. */
async function noTests(policy: string[], namespaces: string[]): Promise<ToolEnvelope<never>> {
  const withTests =
    namespaces.length === 0 ? [] : namespacesWithTests(await readPolicyModules({ paths: policy }));
  if (withTests.length > 0 && !withTests.some((name) => inNamespaces(name, namespaces))) {
    return err(
      'NO_TESTS_FOUND',
      `No test is in package ${namespaces.join(', ')}. The tests are in ${listed(withTests)}.`,
      {
        hint: '`namespace` is the package of the tests, not of the rules they test. Omit it to run them all.',
        details: { namespacesWithTests: withTests },
      },
    );
  }
  return err('NO_TESTS_FOUND', 'conftest verify found no test rules in the policy directory.', {
    hint: 'Tests live in *_test.rego files inside the policy directory, with rules named test_*.',
  });
}

function buildVerifySummary(results: ConftestFileResult[]): ConftestVerifyOutput['summary'] {
  // conftest verify reports one entry per test rule, all carrying the test
  // file's name, so a file with one pass and one failure arrives as two
  // entries. Files are counted by name, rules by entry.
  const allFiles = new Set<string>();
  const failedFiles = new Set<string>();
  let totalPassed = 0;
  let totalFailed = 0;
  let totalSkipped = 0;

  for (const r of results) {
    allFiles.add(r.filename);
    if (r.failures.length > 0) failedFiles.add(r.filename);
    totalPassed += r.successes;
    totalFailed += r.failures.length;
    totalSkipped += r.skipped.length;
  }

  return {
    passed: allFiles.size - failedFiles.size,
    failed: failedFiles.size,
    totalPassed,
    totalFailed,
    ...(totalSkipped > 0 && { totalSkipped }),
  };
}
