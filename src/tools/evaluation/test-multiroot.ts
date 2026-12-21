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
 *   scan     -- auto-discovers leaf test roots using the leaf rule: a directory
 *               is a root only if it directly contains `*_test.rego` files AND
 *               none of its eligible subdirectories do. Prevents OPA's automatic
 *               recursion from double-running descendant roots.
 */
import * as fs from 'node:fs/promises';
import { join, sep } from 'node:path';

import { z } from 'zod';

import type { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../../config.js';
import { OpaCli } from '../../lib/opa-cli.js';
import { err, ok } from '../../lib/errors.js';
import {
  lastJsonObject,
  mapSubprocessFailure,
  tryParseJson,
  validatePaths,
  withToolEnvelope,
} from '../../lib/tool-helpers.js';
import { mentionsPreV1, PRE_V1_HINT, v0CompatibleField } from '../_rego-version.js';
import type { SpawnResult } from '../../lib/subprocess.js';
import type { ToolErrorCode } from '../../types.js';
import type { Shrink } from '../../lib/output.js';
import {
  isErrored,
  STRICT_BUILTIN_ERRORS_DESCRIPTION,
  strictBuiltinErrorsUnsupported,
  withoutTrace,
  type CoverageReport,
  type TestRecord,
} from './test.js';

// ─── Constants ───────────────────────────────────────────────────────────────

// Minimal interface for the directory entries we care about.
// Using a local interface avoids the Dirent<string> vs Dirent<Buffer> overload
// complexity introduced in newer versions of @types/node.
interface DirEntry {
  name: string;
  isFile(): boolean;
  isDirectory(): boolean;
  isSymbolicLink(): boolean;
}

const ALWAYS_IGNORE = new Set([
  '.git',
  'node_modules',
  'vendor',
  '.next',
  'dist',
  'build',
  'target',
  '__pycache__',
  '.tox',
  'coverage',
]);

// ─── Types ───────────────────────────────────────────────────────────────────

export interface RootTestResult {
  path: string;
  name?: string;
  include?: string[];
  passed: number;
  failed: number;
  skipped: number;
  /** Tests OPA could not evaluate. Neither passed nor failed. */
  errored: number;
  total: number;
  results: TestRecord[];
  coverage?: CoverageReport;
  coveragePct?: number;
  thresholdMet?: boolean;
  /** Why the root has no coverage when coverage was asked for. */
  note?: string;
  error?: { code: ToolErrorCode; message: string; hint?: string };
}

export interface MultiRootTestOutput {
  mode: 'explicit' | 'scan';
  roots: RootTestResult[];
  totalPassed: number;
  totalFailed: number;
  totalSkipped: number;
  /** Tests OPA could not evaluate, across every root. */
  totalErrored: number;
  totalTests: number;
  rootsRun: number;
  /**
   * Every root ran, loaded, and passed every test it has, with none failed,
   * errored or skipped. A root whose tests all errored has no failures, so
   * the root counts alone said nothing was wrong.
   */
  allPassed: boolean;
  /** Roots whose policies did not load, or that missed the coverage threshold. */
  rootsWithErrors: number;
  rootsWithFailures: number;
  /** Roots with a test OPA could not evaluate. */
  rootsWithErroredTests: number;
  /** Traces removed to keep the response under OPA_MCP_MAX_RESPONSE_BYTES. */
  tracesOmitted?: number;
  overallCoveragePct?: number;
  ancestorSkipped?: string[];
}

interface ResolvedRoot {
  path: string;
  name?: string;
  include: string[];
}

interface RootOutcome {
  passed: number;
  failed: number;
  skipped: number;
  errored: number;
  total: number;
  results: TestRecord[];
  coverage?: CoverageReport;
  coveragePct?: number;
  thresholdMet?: boolean;
  /** Why the root has no coverage when coverage was asked for. */
  note?: string;
  error?: { code: ToolErrorCode; message: string; hint?: string };
}

interface WalkState {
  roots: string[];
  ancestorSkipped: string[];
  tooMany: boolean;
}

interface WalkOpts {
  maxDepth: number;
  maxRoots: number;
  ignorePatterns: string[];
  sharedPathsResolved: string[];
  scanDirReal: string;
}

// ─── Input schema ────────────────────────────────────────────────────────────

const RootEntrySchema = z.strictObject({
  path: z.string().describe('Absolute or allowed-relative path to the test root directory.'),
  include: z
    .array(z.string())
    .optional()
    .describe(
      "Extra paths to add to this root's `opa test` invocation (e.g., shared library directories). These paths are passed after the root path so OPA can resolve imports.",
    ),
  name: z.string().optional().describe('Human-readable label for this root (appears in output).'),
});

const RegoTestMultirootInput = {
  roots: z
    .array(RootEntrySchema)
    .min(1)
    .optional()
    .describe(
      'Explicit list of test root directories. Use when roots are known upfront or when scan mode cannot determine the correct roots. Mutually exclusive with `scanDir`.',
    ),
  scanDir: z
    .string()
    .optional()
    .describe(
      'Top-level directory to scan for test roots. Uses the leaf rule: a directory is a root only if it directly contains `*_test.rego` files and none of its eligible subdirectories do. Mutually exclusive with `roots`.',
    ),
  sharedPaths: z
    .array(z.string())
    .optional()
    .describe(
      "Paths added to every root's `opa test` invocation and excluded from auto-discovery. Use for shared library directories that all roots import from.",
    ),
  maxDepth: z
    .number()
    .int()
    .min(1)
    .max(20)
    .optional()
    .describe('Maximum directory depth to scan. Default: 10. Only used with `scanDir`.'),
  maxRoots: z
    .number()
    .int()
    .min(1)
    .max(200)
    .optional()
    .describe(
      'Maximum number of test roots allowed. Returns INVALID_INPUT if scan finds more. Default: 50. Only used with `scanDir`.',
    ),
  ignorePatterns: z
    .array(z.string())
    .optional()
    .describe(
      'Additional directory name patterns to skip during scan (e.g., ["vendor", "*.generated"]). Supports `*` wildcards. Only used with `scanDir`.',
    ),
  verbose: z
    .boolean()
    .optional()
    .describe(
      'Add the evaluation trace (`opa test -v`) to each failing or erroring test. Pass/fail for every test is reported without it. OPA traces passing tests too, which runs to megabytes, so those traces are dropped; over the response cap the rest go before any result does, and `tracesOmitted` counts them.',
    ),
  coverage: z
    .boolean()
    .optional()
    .describe(
      'Add per-line coverage (`coverage`, `coveragePct`, and `overallCoveragePct` across roots) to the test results. Each root runs twice, once for the results and once for coverage. A root where a test fails or errors gets no coverage, and a `note` saying so: opa reports none for such a run.',
    ),
  runPattern: z
    .string()
    .optional()
    .describe(
      'Run only tests whose names match this regular expression (passed as `--run` to each root).',
    ),
  threshold: z
    .number()
    .min(0)
    .max(100)
    .optional()
    .describe(
      'Minimum coverage percentage required per root (0-100). A root whose tests pass below it gets `thresholdMet: false` and a COVERAGE_BELOW_THRESHOLD error. Implies `coverage`.',
    ),
  varValues: z
    .boolean()
    .optional()
    .describe(
      'Include local variable bindings in trace output (`--var-values`). Only useful with `verbose: true`.',
    ),
  v0Compatible: v0CompatibleField,
  strictBuiltinErrors: z.boolean().optional().describe(STRICT_BUILTIN_ERRORS_DESCRIPTION),
};

// ─── Helpers ─────────────────────────────────────────────────────────────────

function matchesIgnorePattern(name: string, patterns: string[]): boolean {
  return patterns.some((p) => {
    if (p === name) return true;
    if (p.includes('*')) {
      const escaped = p.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '[^/\\\\]*');
      return new RegExp(`^${escaped}$`).test(name);
    }
    return false;
  });
}

async function walk(
  dir: string,
  depth: number,
  opts: WalkOpts,
  state: WalkState,
): Promise<boolean> {
  if (state.tooMany) return false;

  // Symlink escape guard: realpath the dir and confirm it stays under scanDirReal.
  let realDir: string;
  try {
    realDir = await fs.realpath(dir);
  } catch {
    return false;
  }
  if (realDir !== opts.scanDirReal && !realDir.startsWith(opts.scanDirReal + sep)) {
    return false;
  }

  // Skip if this directory is or lives under a sharedPath (handled separately).
  for (const sp of opts.sharedPathsResolved) {
    if (dir === sp || dir.startsWith(sp + sep)) {
      return false;
    }
  }

  let entries: DirEntry[];
  try {
    // Cast: readdir with withFileTypes always returns name-addressable Dirent objects;
    // the as-unknown-as-DirEntry[] cast avoids the Dirent<Buffer> vs Dirent<string>
    // overload ambiguity present in newer @types/node versions.
    entries = await fs.readdir(dir, { withFileTypes: true });
  } catch {
    return false;
  }

  const hasDirectTestFiles = entries.some((e) => e.isFile() && e.name.endsWith('_test.rego'));

  const subdirs = entries.filter((e) => {
    if (!e.isDirectory()) return false;
    if (e.name.startsWith('.')) return false;
    if (ALWAYS_IGNORE.has(e.name)) return false;
    if (matchesIgnorePattern(e.name, opts.ignorePatterns)) return false;
    return true;
  });

  let descendantsHaveTestFiles = false;

  if (depth < opts.maxDepth) {
    for (const subdir of subdirs) {
      if (state.tooMany) break;
      const subdirPath = join(dir, subdir.name);
      const subHas = await walk(subdirPath, depth + 1, opts, state);
      if (subHas) descendantsHaveTestFiles = true;
    }
  }

  if (hasDirectTestFiles) {
    if (!descendantsHaveTestFiles) {
      // Leaf rule: has test files directly; no eligible descendant has test files.
      if (state.roots.length >= opts.maxRoots) {
        state.tooMany = true;
        return true;
      }
      state.roots.push(dir);
    } else {
      // Ancestor: has test files alongside descendant test dirs. Running `opa test`
      // from here would double-execute descendant tests -- record as skipped.
      state.ancestorSkipped.push(dir);
    }
  }

  return hasDirectTestFiles || descendantsHaveTestFiles;
}

async function discoverLeafTestRoots(
  scanDir: string,
  opts: {
    maxDepth: number;
    maxRoots: number;
    ignorePatterns: string[];
    sharedPathsResolved: string[];
  },
): Promise<{ roots: string[]; tooMany: boolean; ancestorSkipped: string[] }> {
  let scanDirReal: string;
  try {
    scanDirReal = await fs.realpath(scanDir);
  } catch {
    scanDirReal = scanDir;
  }

  const state: WalkState = { roots: [], ancestorSkipped: [], tooMany: false };
  await walk(scanDir, 0, { ...opts, scanDirReal }, state);
  return { roots: state.roots, tooMany: state.tooMany, ancestorSkipped: state.ancestorSkipped };
}

/**
 * A root whose policies did not load or compile, so opa never reached its
 * tests; rego_test reports the same as INVALID_REGO.
 */
function loadFailure(stderr: string, v0Compatible: boolean | undefined): RootOutcome {
  return {
    passed: 0,
    failed: 0,
    skipped: 0,
    errored: 0,
    total: 0,
    results: [],
    error: {
      code: 'INVALID_REGO',
      message: stderr.trim() || 'opa test could not load the policies in this root.',
      hint:
        !v0Compatible && mentionsPreV1(stderr)
          ? PRE_V1_HINT
          : 'Check for package conflicts, import errors, or syntax errors in this root.',
    },
  };
}

const COVERAGE_SKIPPED =
  'Coverage was not measured: opa reports coverage only for a run in which no test fails or errors.';

/**
 * Read a root's `opa test --coverage` run, made after its results run passed.
 * The same reading as rego_test: a report on stdout with exit 0, or with an
 * empty stderr (a `todo_` test exits non-zero); a threshold miss on stderr;
 * anything else is a coverage run that failed where the results run passed.
 */
function readCoverage(run: SpawnResult, threshold: number | undefined): Partial<RootOutcome> {
  const report = lastJsonObject<CoverageReport>(
    run.stdout,
    (v) => typeof (v as { coverage?: unknown }).coverage === 'number',
  );
  const stderr = run.stderr.trim();

  const below = /got\s+([\d.]+)\s+instead\s+of\s+([\d.]+)/i.exec(stderr);
  if (below) {
    const actualCoverage = parseFloat(below[1]!);
    const requiredThreshold = parseFloat(below[2]!);
    return {
      coveragePct: actualCoverage,
      thresholdMet: false,
      error: {
        code: 'COVERAGE_BELOW_THRESHOLD',
        message: stderr,
        hint: `Increase test coverage to at least ${requiredThreshold}%. Currently at ${actualCoverage}%.`,
      },
    };
  }

  if (report !== undefined && (run.exitCode === 0 || stderr.length === 0)) {
    return {
      coverage: report,
      coveragePct: report.coverage,
      ...(threshold !== undefined ? { thresholdMet: true } : {}),
    };
  }

  const reason = stderr.split(/\r?\n/)[0] || `exit code ${run.exitCode}`;
  return { note: `Coverage was not measured: the coverage run did not complete (${reason}).` };
}

/** Read a root's results run: the test-record array opa prints without coverage. */
function processRootOutput(result: SpawnResult, v0Compatible: boolean | undefined): RootOutcome {
  let records: TestRecord[] = [];
  const arrayParsed = tryParseJson<TestRecord[]>(result.stdout);
  if (Array.isArray(arrayParsed)) {
    records = arrayParsed;
  } else {
    for (const line of result.stdout.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (trimmed.length === 0) continue;
      const parsed = tryParseJson<TestRecord>(trimmed);
      if (parsed) records.push(parsed);
    }
  }

  if (records.length === 0) {
    if (result.exitCode === 0) {
      return {
        passed: 0,
        failed: 0,
        skipped: 0,
        errored: 0,
        total: 0,
        results: [],
        error: {
          code: 'NO_TESTS_FOUND',
          message: 'opa test did not discover any test rules in the provided paths.',
          hint: 'Tests live in *_test.rego files with rules named test_*.',
        },
      };
    }
    // Non-zero exit with no records: package conflict, import error, parse error, etc.
    return loadFailure(result.stderr, v0Compatible);
  }

  // `error` marks a test OPA could not evaluate; OPA sets it instead of
  // `fail`, so it has to come out of the total alongside failures and skips.
  // With -v or --var-values OPA traces passing tests wherever a
  // sub-expression failed: four of them over one input came to 4.5 MB, and
  // the response was then cut to nothing. A trace explains a failure.
  records = records.map((r) => (r.fail === true || isErrored(r) ? r : withoutTrace(r)));

  const failed = records.filter((r) => r.fail).length;
  const skipped = records.filter((r) => r.skip).length;
  const errored = records.filter(isErrored).length;
  const passed = records.length - failed - skipped - errored;
  return { passed, failed, skipped, errored, total: records.length, results: records };
}

function computeOverallCoveragePct(roots: RootTestResult[]): number | undefined {
  const values = roots.filter((r) => r.coveragePct !== undefined).map((r) => r.coveragePct!);
  if (values.length === 0) return undefined;
  const mean = values.reduce((s, v) => s + v, 0) / values.length;
  return Math.round(mean * 100) / 100;
}

// ─── Registration ─────────────────────────────────────────────────────────────

export function registerRegoTestMultiroot(server: McpServer, config: Config): void {
  const opa = new OpaCli(config);

  server.registerTool(
    'rego_test_multiroot',
    {
      title: 'Run Rego tests across multiple roots',
      description:
        "Run `opa test` once per root and aggregate results. Solves the package-conflict problem that occurs when `opa test .` is run on a repo with multiple independent package namespaces (OPA issue #4724). Two modes: `explicit` (supply root list with optional per-root `include` paths for shared libraries) and `scan` (auto-discover leaf test roots using the leaf rule -- a directory is a root only if it directly contains `*_test.rego` files and none of its eligible subdirectories do, preventing OPA's automatic recursion from double-running tests). Use `sharedPaths` in scan mode to add shared library directories to every root's invocation without including them in discovery. Coverage and threshold work per-root; `overallCoveragePct` is the mean across roots that have coverage data.",
      inputSchema: z.strictObject(RegoTestMultirootInput),
      annotations: {
        readOnlyHint: false,
        // Runs Rego supplied by the caller; a policy can reach the network through http.send.
        openWorldHint: true,
      },
    },
    async (
      {
        roots,
        scanDir,
        sharedPaths,
        maxDepth,
        maxRoots,
        ignorePatterns,
        verbose,
        coverage,
        runPattern,
        threshold,
        varValues,
        v0Compatible,
        strictBuiltinErrors,
      },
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

          const coverageMode = coverage === true || threshold !== undefined;
          const warnings: string[] = [];
          let resolvedRoots: ResolvedRoot[];
          let mode: 'explicit' | 'scan';
          let ancestorSkippedPaths: string[] | undefined;

          if (hasRoots) {
            // Explicit mode: validate each root path and its include paths.
            mode = 'explicit';
            resolvedRoots = [];
            for (const root of roots) {
              const pathValidation = validatePaths([root.path], config, { mustExist: true });
              if (!pathValidation.ok) return pathValidation.error;
              const resolvedPath = pathValidation.resolved[0]!;

              const resolvedIncludes: string[] = [];
              if (root.include?.length) {
                const includeValidation = validatePaths(root.include, config, { mustExist: true });
                if (!includeValidation.ok) return includeValidation.error;
                resolvedIncludes.push(...includeValidation.resolved);
              }

              resolvedRoots.push({
                path: resolvedPath,
                name: root.name,
                include: resolvedIncludes,
              });
            }
          } else {
            // Scan mode: validate scanDir and sharedPaths, then discover leaf roots.
            mode = 'scan';

            const scanDirValidation = validatePaths([scanDir!], config, { mustExist: true });
            if (!scanDirValidation.ok) return scanDirValidation.error;
            const resolvedScanDir = scanDirValidation.resolved[0]!;

            const resolvedSharedPaths: string[] = [];
            if (sharedPaths?.length) {
              const spValidation = validatePaths(sharedPaths, config, { mustExist: true });
              if (!spValidation.ok) return spValidation.error;
              resolvedSharedPaths.push(...spValidation.resolved);
            }

            const effectiveMaxRoots = maxRoots ?? 50;
            const discovery = await discoverLeafTestRoots(resolvedScanDir, {
              maxDepth: maxDepth ?? 10,
              maxRoots: effectiveMaxRoots,
              ignorePatterns: ignorePatterns ?? [],
              sharedPathsResolved: resolvedSharedPaths,
            });

            if (discovery.tooMany) {
              return err(
                'INVALID_INPUT',
                `Scan found more than ${effectiveMaxRoots} test roots in ${scanDir}. Narrow the scan with a more specific scanDir, sharedPaths, or ignorePatterns, or raise maxRoots.`,
                { hint: 'Use explicit roots mode to enumerate roots manually.' },
              );
            }

            if (discovery.roots.length === 0) {
              return err(
                'NO_TESTS_FOUND',
                `No test roots found under ${scanDir}. Ensure *_test.rego files exist.`,
                {
                  hint: 'Tests live in *_test.rego files with rules named test_*. If shared libraries hold tests, list them explicitly with `roots`.',
                },
              );
            }

            if (discovery.ancestorSkipped.length > 0) {
              const count = discovery.ancestorSkipped.length;
              warnings.push(
                `${count} director${count === 1 ? 'y has' : 'ies have'} test files alongside subdirectories that also have test files and were skipped to avoid double-running: ${discovery.ancestorSkipped.join(', ')}. Use explicit roots mode with per-root include paths to run these.`,
              );
              ancestorSkippedPaths = discovery.ancestorSkipped;
            }

            resolvedRoots = discovery.roots.map((r) => ({
              path: r,
              include: resolvedSharedPaths,
            }));
          }

          // Sequential per-root execution.
          const rootResults: RootTestResult[] = [];
          let abortedAt: number | undefined;

          for (let i = 0; i < resolvedRoots.length; i++) {
            if (signal?.aborted) {
              abortedAt = i;
              break;
            }

            const root = resolvedRoots[i]!;
            const paths = [root.path, ...root.include];

            const result = await opa.test(
              { paths, verbose, runPattern, varValues, v0Compatible, strictBuiltinErrors },
              signal,
            );

            // Client cancellation: break loop and return partial results with a warning.
            if (result.aborted) {
              abortedAt = i;
              break;
            }
            // Systemic failures (binary missing, timeout, output over the capture
            // limit) abort the entire run. Share the ladder in mapSubprocessFailure
            // rather than repeating it: every one of these is killed and so reports
            // a null exit code, and a local copy silently misses whichever case is
            // added next. Cancellation is handled above, so it never reaches here.
            const failure = mapSubprocessFailure(result, 'opa');
            if (failure) return failure;
            // The same opa runs every root, so a missing flag fails them all.
            const tooOld = strictBuiltinErrorsUnsupported(result.stderr);
            if (tooOld) return tooOld;

            let outcome = processRootOutput(result, v0Compatible);

            // opa's coverage output has no test records in it, so coverage comes
            // from a second run, and only for a root whose tests all passed or
            // were skipped: opa prints no report for a run with a failure.
            if (coverageMode && outcome.error === undefined) {
              if (outcome.failed > 0 || outcome.errored > 0) {
                outcome = { ...outcome, note: COVERAGE_SKIPPED };
              } else {
                const coverageRun = await opa.test(
                  {
                    paths,
                    coverage: true,
                    runPattern,
                    threshold,
                    v0Compatible,
                    strictBuiltinErrors,
                  },
                  signal,
                );
                if (coverageRun.aborted) {
                  abortedAt = i;
                  break;
                }
                const coverageFailure = mapSubprocessFailure(coverageRun, 'opa');
                if (coverageFailure) return coverageFailure;
                outcome = { ...outcome, ...readCoverage(coverageRun, threshold) };
              }
            }

            const rootResult: RootTestResult = {
              path: root.path,
              ...outcome,
            };
            if (root.name !== undefined) rootResult.name = root.name;
            if (root.include.length > 0) rootResult.include = root.include;
            rootResults.push(rootResult);
          }

          if (abortedAt !== undefined) {
            warnings.push(
              `Run was cancelled after ${rootResults.length} of ${resolvedRoots.length} root${resolvedRoots.length === 1 ? '' : 's'}.`,
            );
          }

          // Aggregate totals across all roots. A root whose policies did not load
          // ran no tests and carries zeros; one that missed the coverage threshold
          // ran them, and they count.
          const totalPassed = rootResults.reduce((s, r) => s + r.passed, 0);
          const totalFailed = rootResults.reduce((s, r) => s + r.failed, 0);
          const totalSkipped = rootResults.reduce((s, r) => s + r.skipped, 0);
          const totalErrored = rootResults.reduce((s, r) => s + r.errored, 0);
          const totalTests = rootResults.reduce((s, r) => s + r.total, 0);
          const rootsWithErrors = rootResults.filter((r) => r.error !== undefined).length;
          const rootsWithFailures = rootResults.filter((r) => r.failed > 0).length;
          const rootsWithErroredTests = rootResults.filter((r) => r.errored > 0).length;
          const allPassed =
            abortedAt === undefined &&
            rootResults.length > 0 &&
            rootResults.every(
              (r) => r.error === undefined && r.failed === 0 && r.errored === 0 && r.skipped === 0,
            ) &&
            totalPassed > 0;

          const output: MultiRootTestOutput = {
            mode,
            roots: rootResults,
            totalPassed,
            totalFailed,
            totalSkipped,
            totalErrored,
            totalTests,
            rootsRun: rootResults.length,
            allPassed,
            rootsWithErrors,
            rootsWithFailures,
            rootsWithErroredTests,
          };

          if (coverageMode) {
            const overallCoveragePct = computeOverallCoveragePct(rootResults);
            if (overallCoveragePct !== undefined) {
              output.overallCoveragePct = overallCoveragePct;
            }
          }

          if (ancestorSkippedPaths !== undefined && ancestorSkippedPaths.length > 0) {
            output.ancestorSkipped = ancestorSkippedPaths;
          }

          return ok<MultiRootTestOutput>(output, warnings.length > 0 ? warnings : undefined);
        },
        { shrink: shrinkRootTraces },
      );
    },
  );
}

/**
 * Over the response cap, give up traces before anything else, as rego_test
 * does: every trace comes off, then those of failing and erroring tests go
 * back, root by root, while they fit. Undefined when even the bare records
 * do not fit, which leaves the generic truncation to the caller.
 */
export const shrinkRootTraces: Shrink<MultiRootTestOutput> = (data, fits) => {
  const traced = data.roots.reduce(
    (n, root) => n + root.results.filter((r) => r.trace !== undefined).length,
    0,
  );
  if (traced === 0) return undefined;
  const roots = data.roots.map((root) => ({ ...root, results: root.results.map(withoutTrace) }));
  const candidate: MultiRootTestOutput = { ...data, roots, tracesOmitted: traced };
  if (!fits(candidate)) return undefined;
  data.roots.forEach((root, i) => {
    root.results.forEach((original, j) => {
      if (original.trace === undefined || !(original.fail === true || isErrored(original))) return;
      roots[i]!.results[j] = original;
      candidate.tracesOmitted! -= 1;
      if (!fits(candidate)) {
        roots[i]!.results[j] = withoutTrace(original);
        candidate.tracesOmitted! += 1;
      }
    });
  });
  return candidate;
};
