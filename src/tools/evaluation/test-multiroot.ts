/**
 * `rego_test_multiroot` -- run Rego tests across multiple independent package roots.
 *
 * OPA auto-recurses into subdirectories when given a directory path, which
 * causes package-conflict errors in repos with multiple independent module
 * namespaces (OPA issue #4724). This tool runs `opa test` once per root and
 * aggregates the results, solving the problem at the MCP layer.
 *
 * Two modes:
 *   explicit -- caller supplies the root list; each root can carry per-root
 *               `include` paths (e.g., shared libraries) and an optional name.
 *   scan     -- finds the folders holding tests; see `_test-roots.ts`.
 */
import { z } from 'zod';

import type { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../../config.js';
import { err, ok } from '../../lib/errors.js';
import { OpaCli } from '../../lib/opa-cli.js';
import type { Shrink } from '../../lib/output.js';
import { validatePaths, withToolEnvelope } from '../../lib/tool-helpers.js';
import type { ToolEnvelope, ToolErrorCode } from '../../types.js';
import { v0CompatibleField } from '../_rego-version.js';
import { shrinkInSteps } from './_shrink.js';
import { discoverTestRoots, type TestRoot } from './_test-roots.js';
import {
  countRecords,
  isErrored,
  runSuite,
  suiteCuts,
  type SuiteCounts,
  type SuiteOmissions,
  type SuiteResult,
  type SuiteRun,
  type TestRecord,
} from './_test-run.js';
import { RUN_PATTERN_DESCRIPTION, STRICT_BUILTIN_ERRORS_DESCRIPTION } from './test.js';

// ─── Types ───────────────────────────────────────────────────────────────────

export interface RootTestResult extends Omit<
  SuiteResult,
  'parameterizedGroups' | 'repetitions' | 'results'
> {
  path: string;
  name?: string;
  /** Further paths loaded with the root. */
  include?: string[];
  /** File and folder names left out of it (`--ignore`). */
  ignore?: string[];
  results: TestRecord[];
  /** Why the root has no coverage or no tests, or what its failing tests may lack. */
  note?: string;
  error?: { code: ToolErrorCode; message: string; hint?: string };
}

export interface MultiRootTestOutput extends SuiteOmissions {
  mode: 'explicit' | 'scan';
  /**
   * Every root ran, loaded, and passed every test it has, with none failed,
   * errored or skipped, and in a scan no folder holding tests was left out. A
   * root whose tests all errored has no failures, so the root counts alone
   * said nothing was wrong.
   */
  allPassed: boolean;
  /**
   * The totals count a test once, by its worst outcome, however many roots
   * load it: one in a shared library runs with each.
   */
  totalPassed: number;
  totalFailed: number;
  totalSkipped: number;
  /** Tests OPA could not evaluate, across every root. */
  totalErrored: number;
  totalTests: number;
  rootsRun: number;
  /** Roots that did not load or finish, or that missed the coverage threshold. */
  rootsWithErrors: number;
  rootsWithFailures: number;
  /** Roots with a test OPA could not evaluate. */
  rootsWithErroredTests: number;
  overallCoveragePct?: number;
  /** Folders that hold tests and were not run. */
  notRun?: string[];
  roots: RootTestResult[];
}

interface ResolvedRoot extends TestRoot {
  name?: string;
}

// ─── Input schema ────────────────────────────────────────────────────────────

const RootEntrySchema = z.strictObject({
  path: z.string().describe('Folder of the root. Inside an allowed root.'),
  include: z
    .array(z.string())
    .optional()
    .describe('Further paths to load with it, such as a library its policies import.'),
  name: z.string().optional().describe('Label for the output.'),
});

const RegoTestMultirootInput = {
  roots: z
    .array(RootEntrySchema)
    .min(1)
    .optional()
    .describe('The roots to test. Not with `scanDir`.'),
  scanDir: z.string().optional().describe('Folder to search for roots. Not with `roots`.'),
  sharedPaths: z
    .array(z.string())
    .optional()
    .describe('With `scanDir`: libraries loaded with every root and never treated as a root.'),
  maxDepth: z
    .number()
    .int()
    .min(1)
    .max(20)
    .optional()
    .describe('With `scanDir`: how deep to look. Default 10.'),
  maxRoots: z
    .number()
    .int()
    .min(1)
    .max(200)
    .optional()
    .describe('With `scanDir`: INVALID_INPUT when more roots than this are found. Default 50.'),
  ignorePatterns: z
    .array(z.string())
    .optional()
    .describe('File and folder names to leave out of every root, `*` allowed, e.g. ["testdata"].'),
  verbose: z
    .boolean()
    .optional()
    .describe(
      'Return the whole trace of every failing test. Without it the first ten of a root get a shortened one.',
    ),
  coverage: z
    .boolean()
    .optional()
    .describe(
      'Add coverage per root. Each root runs twice; a root where a test fails gets none, and a `note`.',
    ),
  runPattern: z.string().optional().describe(RUN_PATTERN_DESCRIPTION),
  threshold: z
    .number()
    .min(0)
    .max(100)
    .optional()
    .describe(
      'Minimum coverage percentage per root; one below it gets `thresholdMet: false` and COVERAGE_BELOW_THRESHOLD. Implies `coverage`.',
    ),
  varValues: z
    .boolean()
    .optional()
    .describe('Same as `verbose`: traces carry the values of the variables they name.'),
  v0Compatible: v0CompatibleField,
  strictBuiltinErrors: z.boolean().optional().describe(STRICT_BUILTIN_ERRORS_DESCRIPTION),
};

// ─── Helpers ─────────────────────────────────────────────────────────────────

/** Failures that come from the call or the installation, so no other root would fare better. */
const FAILS_EVERY_ROOT: ReadonlySet<ToolErrorCode> = new Set([
  'INVALID_INPUT',
  'OPA_BINARY_NOT_FOUND',
  'OPA_VERSION_UNSUPPORTED',
]);

const NO_TESTS: SuiteCounts = { passed: 0, failed: 0, skipped: 0, errored: 0, total: 0 };

/** A root's entry in the result. */
function rootResult(
  root: ResolvedRoot,
  run: SuiteRun,
  runPattern: string | undefined,
): RootTestResult {
  const about = {
    path: root.path,
    ...(root.name !== undefined ? { name: root.name } : {}),
    ...(root.include.length > 0 ? { include: root.include } : {}),
    ...(root.ignore.length > 0 ? { ignore: root.ignore } : {}),
  };
  if (!run.ok) {
    // A pattern picks tests out of the whole tree, and most roots have none of them.
    if (run.error.code === 'NO_TESTS_FOUND' && runPattern !== undefined) {
      return { ...about, ...NO_TESTS, results: [], note: 'No test here matches `runPattern`.' };
    }
    const { code, message, hint, details } = run.error;
    const stderr = (details as { stderr?: string } | undefined)?.stderr;
    return {
      ...about,
      ...NO_TESTS,
      results: [],
      error: {
        code,
        message: code === 'INVALID_REGO' && stderr ? stderr : message,
        ...(hint !== undefined ? { hint } : {}),
      },
    };
  }
  const { parameterizedGroups: _cases, repetitions: _one, ...data } = run.data;
  const below = run.below;
  // Data kept in another folder is not looked for: which folder it belongs
  // under decides where it is mounted, and only the caller knows.
  const undeclared =
    data.failed > 0 && root.undeclared !== undefined
      ? `Nothing loaded here holds ${root.undeclared.slice(0, 5).join(', ')}. ${
          root.heldBy === undefined
            ? 'If that is data kept in another folder, list this root in `roots` with `include`.'
            : `${root.heldBy} may, when the folder above it is loaded as a whole: run rego_test on that.`
        }`
      : undefined;
  const notes = [run.note, undeclared].filter((n) => n !== undefined);
  return {
    ...about,
    ...data,
    ...(notes.length > 0 ? { note: notes.join(' ') } : {}),
    ...(below !== undefined
      ? { error: { code: below.code, message: below.message, hint: below.hint } }
      : {}),
  };
}

/**
 * Every test that ran, once. A library loaded with several roots brings its
 * tests to each; the worst outcome stands for all of them.
 */
function distinctTests(roots: readonly RootTestResult[]): TestRecord[] {
  const worst = new Map<string, TestRecord>();
  const rank = (r: TestRecord): number => (isErrored(r) ? 3 : r.fail ? 2 : r.skip ? 1 : 0);
  roots.forEach((root, i) => {
    root.results.forEach((r, j) => {
      const file = r.location?.file;
      const key = JSON.stringify(file === undefined ? [i, j] : [file, r.package, r.name]);
      const seen = worst.get(key);
      if (seen === undefined || rank(r) > rank(seen)) worst.set(key, r);
    });
  });
  return [...worst.values()];
}

function computeOverallCoveragePct(roots: RootTestResult[]): number | undefined {
  const values = roots.filter((r) => r.coveragePct !== undefined).map((r) => r.coveragePct!);
  if (values.length === 0) return undefined;
  const mean = values.reduce((s, v) => s + v, 0) / values.length;
  return Math.round(mean * 100) / 100;
}

const shrinkRoots: Shrink<MultiRootTestOutput> = shrinkInSteps(
  suiteCuts<MultiRootTestOutput>(
    (data) => data.roots,
    (data, suites) => ({
      ...data,
      roots: data.roots.map((root, i) => {
        const { parameterizedGroups: _none, ...suite } = suites[i]!;
        return { ...root, ...suite };
      }),
    }),
  ),
);

type Found = { roots: ResolvedRoot[]; notRun: string[] };

/** The roots given, with every path checked. */
function givenRoots(
  roots: ReadonlyArray<z.infer<typeof RootEntrySchema>>,
  ignore: string[],
  config: Config,
): { ok: true; found: Found } | { ok: false; error: ToolEnvelope<never> } {
  const resolved: ResolvedRoot[] = [];
  for (const root of roots) {
    const given = [root.path, ...(root.include ?? [])];
    const paths = validatePaths(given, config, { mustExist: true, ignore });
    if (!paths.ok) return paths;
    const [path, ...include] = paths.resolved;
    resolved.push({ path: path!, include, ignore, name: root.name });
  }
  return { ok: true, found: { roots: resolved, notRun: [] } };
}

const MAX_ROOTS = 50;
const MAX_DEPTH = 10;

/** The roots found below `scanDir`. */
async function scannedRoots(
  args: {
    scanDir: string;
    sharedPaths?: string[];
    maxDepth?: number;
    maxRoots?: number;
    ignorePatterns: string[];
  },
  config: Config,
): Promise<{ ok: true; found: Found } | { ok: false; error: ToolEnvelope<never> }> {
  const { scanDir, ignorePatterns, maxRoots = MAX_ROOTS, maxDepth = MAX_DEPTH } = args;
  const checks = { mustExist: true, ignore: ignorePatterns };
  const scanned = validatePaths([scanDir], config, checks);
  if (!scanned.ok) return scanned;
  const shared = validatePaths(args.sharedPaths ?? [], config, checks);
  if (!shared.ok) return shared;

  const { roots, notRun } = await discoverTestRoots(scanned.resolved[0]!, {
    maxDepth,
    ignorePatterns,
    sharedPaths: shared.resolved,
  });
  if (roots.length > maxRoots) {
    return {
      ok: false,
      error: err(
        'INVALID_INPUT',
        `Scan found more than ${maxRoots} test roots in ${scanDir} (${roots.length}). Narrow the scan with a more specific scanDir, sharedPaths, or ignorePatterns, or raise maxRoots.`,
        { hint: 'Use explicit roots mode to enumerate roots manually.' },
      ),
    };
  }
  if (roots.length === 0) {
    return {
      ok: false,
      error: err(
        'NO_TESTS_FOUND',
        notRun.length > 0
          ? `No test roots found under ${scanDir}, other than in folders a scan leaves out: ${notRun.join(', ')}.`
          : `No test roots found under ${scanDir}: no .rego file there has a rule whose name starts with test_.`,
        {
          hint: 'If shared libraries hold tests, or the folders with tests were left out, list them explicitly with `roots`.',
        },
      ),
    };
  }
  return {
    ok: true,
    found: {
      roots: roots.map((root) => ({ ...root, include: [...root.include, ...shared.resolved] })),
      notRun,
    },
  };
}

// ─── Registration ─────────────────────────────────────────────────────────────

export function registerRegoTestMultiroot(server: McpServer, config: Config): void {
  const opa = new OpaCli(config);

  server.registerTool(
    'rego_test_multiroot',
    {
      title: 'Run Rego tests across multiple roots',
      description:
        'Run `opa test` once per policy root and add up the results, for a repository whose folders declare conflicting packages, where one `opa test .` fails. Give the roots in `roots`, or `scanDir` to find them: each folder that directly holds tests is run on its own, together with the policy its tests refer to when that lies above or beside it. In a scan, `allPassed` means every test below `scanDir` passed; `notRun` names folders that hold tests and were skipped (tool folders such as node_modules). Coverage is per root; `overallCoveragePct` is the mean.',
      inputSchema: z.strictObject(RegoTestMultirootInput),
      annotations: {
        readOnlyHint: false,
        // Runs Rego supplied by the caller; a policy can reach the network through http.send.
        openWorldHint: true,
      },
    },
    async (
      { roots, scanDir, sharedPaths, maxDepth, maxRoots, ignorePatterns = [], ...options },
      { mcpReq: { signal } },
    ) => {
      return withToolEnvelope<MultiRootTestOutput>(
        config,
        async () => {
          // Exactly one of roots or scanDir is required.
          const hasRoots = roots !== undefined && roots.length > 0;
          const hasScanDir = scanDir !== undefined && scanDir.length > 0;
          if (!hasRoots && !hasScanDir) {
            return err(
              'INVALID_INPUT',
              'rego_test_multiroot requires either `roots` or `scanDir`.',
              {
                hint: 'Provide an explicit root list via `roots` or a top-level scan directory via `scanDir`.',
              },
            );
          }
          if (hasRoots && hasScanDir) {
            return err(
              'INVALID_INPUT',
              'rego_test_multiroot accepts either `roots` or `scanDir`, not both.',
            );
          }

          const planned = hasRoots
            ? givenRoots(roots, ignorePatterns, config)
            : await scannedRoots(
                { scanDir: scanDir!, sharedPaths, maxDepth, maxRoots, ignorePatterns },
                config,
              );
          if (!planned.ok) return planned.error;
          const { found } = planned;

          // Sequential per-root execution.
          const rootResults: RootTestResult[] = [];
          let cancelled = false;
          for (const root of found.roots) {
            const run = signal.aborted
              ? undefined
              : await runSuite(
                  opa,
                  {
                    ...options,
                    paths: [root.path, ...root.include],
                    ignorePatterns: [...root.ignore, ...(hasRoots ? [] : ignorePatterns)],
                  },
                  signal,
                );
            // Client cancellation: return what is there, with a warning.
            if (run === undefined || (!run.ok && run.error.code === 'CANCELLED')) {
              cancelled = true;
              break;
            }
            // Anything else that goes wrong, a timeout included, belongs to
            // its root: the ones before it have results to keep.
            if (!run.ok && FAILS_EVERY_ROOT.has(run.error.code)) {
              const { code, message, hint, details } = run.error;
              return err(code, message, { hint, details });
            }
            rootResults.push(rootResult(root, run, options.runPattern));
          }

          const totals = countRecords(distinctTests(rootResults));
          if (options.runPattern !== undefined && !cancelled && totals.total === 0) {
            const failure = rootResults.find((r) => r.error !== undefined);
            if (failure === undefined) {
              return err(
                'NO_TESTS_FOUND',
                `No test in any of the ${rootResults.length} roots matched the pattern "${options.runPattern}".`,
                { hint: 'It is matched against the full name, e.g. data.authz_test.test_allow.' },
              );
            }
          }

          const warnings: string[] = [];
          if (cancelled) {
            const planned = found.roots.length;
            warnings.push(
              `Run was cancelled after ${rootResults.length} of ${planned} root${planned === 1 ? '' : 's'}.`,
            );
          }
          if (found.notRun.length > 0) {
            warnings.push(
              '`notRun` lists folders that hold tests a scan does not run. Name them in `roots` to run them, or in `ignorePatterns` if they are not yours to test.',
            );
          }

          const overallCoveragePct = computeOverallCoveragePct(rootResults);
          return ok<MultiRootTestOutput>(
            {
              mode: hasRoots ? 'explicit' : 'scan',
              allPassed:
                !cancelled &&
                found.notRun.length === 0 &&
                rootResults.every((r) => r.error === undefined) &&
                totals.failed === 0 &&
                totals.errored === 0 &&
                totals.skipped === 0 &&
                totals.passed > 0,
              totalPassed: totals.passed,
              totalFailed: totals.failed,
              totalSkipped: totals.skipped,
              totalErrored: totals.errored,
              totalTests: totals.total,
              rootsRun: rootResults.length,
              // A root whose policies did not load ran no tests and carries
              // zeros; one that missed the coverage threshold ran them, and
              // they count.
              rootsWithErrors: rootResults.filter((r) => r.error !== undefined).length,
              rootsWithFailures: rootResults.filter((r) => r.failed > 0).length,
              rootsWithErroredTests: rootResults.filter((r) => r.errored > 0).length,
              ...(overallCoveragePct !== undefined ? { overallCoveragePct } : {}),
              ...(found.notRun.length > 0 ? { notRun: found.notRun } : {}),
              roots: rootResults,
            },
            warnings,
          );
        },
        { shrink: shrinkRoots },
      );
    },
  );
}
