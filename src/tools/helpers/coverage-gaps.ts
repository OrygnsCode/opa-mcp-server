/**
 * `rego_coverage_gaps` -- run opa test --coverage and surface what the
 * tests never reach, per file and per rule, with the text of each line.
 *
 * OPA emits two JSON documents on stdout when --coverage is set: a
 * test-results array followed by a coverage report object. Both are
 * parsed here; files with uncovered ranges are returned sorted by
 * coverage ascending so the worst-covered files appear first.
 */
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';

import { z } from 'zod';

import type { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../../config.js';
import { OpaCli } from '../../lib/opa-cli.js';
import { rewriteLoadPaths } from '../../lib/opa-paths.js';
import { fitPrefix, type Shrink } from '../../lib/output.js';
import { loadModules, type AstRule } from '../../lib/policy-modules.js';
import { expandRegoPaths } from '../../lib/rego-files.js';
import { ruleRefName } from '../../lib/rego-names.js';
import { err, ok } from '../../lib/errors.js';
import {
  mapSubprocessFailure,
  tryParseJson,
  validatePaths,
  withToolEnvelope,
} from '../../lib/tool-helpers.js';
import { mentionsPreV1, PRE_V1_HINT, v0CompatibleField } from '../_rego-version.js';
import { COMPILE_ERROR_TEXT } from '../evaluation/_shared.js';

const RegoCoverageGapsInput = {
  paths: z
    .array(z.string())
    .min(1)
    .describe('Files or folders holding the policy and its tests. Only what is listed is loaded.'),
  threshold: z
    .number()
    .min(0)
    .max(100)
    .optional()
    .describe('Report only files below this coverage percentage (0-100).'),
  runPattern: z.string().optional().describe('Run only tests whose names match this regex.'),
  v0Compatible: v0CompatibleField,
};

interface CoverageRange {
  start: { row: number; col?: number };
  end: { row: number; col?: number };
}

interface OpaFileReport {
  covered?: CoverageRange[];
  not_covered?: CoverageRange[];
  coverage?: number;
}

interface OpaCoverageReport {
  files?: Record<string, OpaFileReport>;
  coverage?: number;
}

// OPA never emits `pass: true` on passing records -- they simply have no
// status field. Only failing and skipped records carry an explicit marker.
interface OpaTestRecord {
  fail?: boolean;
  skip?: boolean;
}

/** The lines of one rule definition that no test reaches. */
export interface RuleCoverageGap {
  /** The rule's name below its package; absent for lines outside any rule. */
  rule?: string;
  /** Where the definition starts. */
  row?: number;
  /** `12: input.role == "root"`. The definition's first line is there when it never held. */
  lines: string[];
}

export interface FileCoverageGap {
  file: string;
  coveragePercent: number;
  /** What to test next, in the order of the file. */
  gaps?: RuleCoverageGap[];
  uncoveredRanges: CoverageRange[];
  uncoveredLineCount: number;
}

export interface RegoCoverageGapsOutput {
  overallCoverage: number;
  totalFiles: number;
  filesWithGaps: FileCoverageGap[];
  /**
   * Test counts, present only when OPA reported per-test records.
   *
   * It does not do so in coverage mode: `opa test --coverage` emits the
   * coverage report alone. These were therefore always zero, which reads as
   * "no tests ran" rather than "not reported". Absent means unknown; run
   * `rego_test` without coverage for the counts.
   */
  testsPassed?: number;
  testsFailed?: number;
  testsSkipped?: number;
}

/**
 * Parse the combined stdout of `opa test --coverage --format=json`.
 *
 * OPA emits a JSON test-results array followed by a JSON coverage
 * report object. They may appear on separate lines or concatenated.
 * We scan lines and classify each by shape: arrays are test records,
 * objects with a `files` key are coverage reports.
 */
function parseTestAndCoverage(stdout: string): {
  testRecords: OpaTestRecord[];
  coverageReport: OpaCoverageReport | undefined;
} {
  const testRecords: OpaTestRecord[] = [];
  let coverageReport: OpaCoverageReport | undefined;

  // Fast path: entire stdout is already a coverage-only object.
  const full = tryParseJson<unknown>(stdout);
  if (full && typeof full === 'object' && !Array.isArray(full) && 'files' in full) {
    return { testRecords, coverageReport: full as OpaCoverageReport };
  }

  // Scan line-by-line for the two documents.
  for (const line of stdout.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const parsed = tryParseJson<unknown>(trimmed);
    if (!parsed) continue;
    if (Array.isArray(parsed)) {
      testRecords.push(...(parsed as OpaTestRecord[]));
    } else if (typeof parsed === 'object' && 'files' in parsed) {
      coverageReport = parsed as OpaCoverageReport;
    }
  }
  return { testRecords, coverageReport };
}

/** The lines the ranges touch; several may lie on one. */
function rowsOf(ranges: readonly CoverageRange[]): Set<number> {
  const rows = new Set<number>();
  for (const { start, end } of ranges) {
    for (let row = start.row; row <= end.row; row++) rows.add(row);
  }
  return rows;
}

/** Longest line of source quoted, and most lines quoted for one definition. */
const MAX_LINE = 160;
const MAX_LINES = 20;

/** Where each rule definition starts, an `else` as a definition of its own. */
function definitions(rules: readonly AstRule[]): Array<{ row: number; rule: string }> {
  const found: Array<{ row: number; rule: string }> = [];
  for (const top of rules) {
    const rule = ruleRefName(top.head)?.name;
    for (let r: AstRule | undefined = top; r !== undefined; r = r.else) {
      if (rule !== undefined && r.location?.row !== undefined) {
        found.push({ row: r.location.row, rule });
      }
    }
  }
  return found.sort((a, b) => a.row - b.row);
}

function gapsByRule(
  ranges: readonly CoverageRange[],
  source: readonly string[],
  starts: ReadonlyArray<{ row: number; rule: string }>,
): RuleCoverageGap[] {
  const gaps = new Map<{ row: number; rule: string } | undefined, RuleCoverageGap>();
  for (const row of [...rowsOf(ranges)].sort((a, b) => a - b)) {
    const text = (source[row - 1] ?? '').trim();
    // A line with only a brace on it says nothing.
    if (!/[^\s{}()[\],]/.test(text)) continue;
    const from = starts.filter((s) => s.row <= row).at(-1);
    let gap = gaps.get(from);
    if (gap === undefined) gaps.set(from, (gap = { ...from, lines: [] }));
    const quoted = text.length > MAX_LINE ? `${text.slice(0, MAX_LINE - 3)}...` : text;
    if (gap.lines.length < MAX_LINES) gap.lines.push(`${row}: ${quoted}`);
    else if (gap.lines.length === MAX_LINES) gap.lines.push('...');
  }
  return [...gaps.values()];
}

/**
 * Add to each file the rules and lines its uncovered ranges stand for. OPA
 * names a file the way it was given, or relative to the folder the command
 * ran in. One that cannot be read keeps its ranges alone.
 */
async function addGaps(
  opa: OpaCli,
  files: FileCoverageGap[],
  paths: readonly string[],
  v0Compatible: boolean | undefined,
  signal: AbortSignal | undefined,
): Promise<void> {
  const loaded = new Set((await expandRegoPaths(paths)).map((p) => resolve(p)));
  const { cwd } = rewriteLoadPaths([...paths], paths);
  const known = new Map<string, FileCoverageGap>();
  for (const file of files) {
    const path = cwd === undefined ? resolve(file.file) : resolve(cwd, file.file);
    if (loaded.has(path)) known.set(path, file);
  }
  const input = { paths: [...known.keys()], v0Compatible, locations: true };
  const parsed = await loadModules(opa, input, signal);
  if (!parsed.ok) return;
  for (const { path, ast } of parsed.loaded.modules) {
    const file = known.get(path!)!;
    const source = await readFile(path!, 'utf8').catch(() => undefined);
    if (source === undefined) continue;
    file.gaps = gapsByRule(
      file.uncoveredRanges,
      source.split(/\r?\n/),
      definitions(ast.rules ?? []),
    );
  }
}

const noTests = (runPattern: string | undefined) =>
  err('NO_TESTS_FOUND', 'opa test ran no test, so there is no coverage to report.', {
    hint:
      runPattern === undefined
        ? 'Tests are rules named test_*, normally in *_test.rego files; todo_test_* ones are skipped. List the test files as well as the policy, or write a first test with rego_generate_test_skeleton.'
        : `No test ran that matches "${runPattern}". It is a regular expression on the test's full name, data.<package>.test_x.`,
  });

/** The percentages and the worst files stay; bare ranges go first, then the best covered files. */
const shrink: Shrink<RegoCoverageGapsOutput> = (data, fits) => {
  const files = data.filesWithGaps.map((f) =>
    f.gaps === undefined ? f : { ...f, uncoveredRanges: [] },
  );
  return fitPrefix(files, (filesWithGaps) => ({ ...data, filesWithGaps }), fits);
};

export function registerRegoCoverageGaps(server: McpServer, config: Config): void {
  const opa = new OpaCli(config);

  server.registerTool(
    'rego_coverage_gaps',
    {
      title: 'Rego test coverage gaps',
      description:
        'Run the Rego tests with coverage and list what they never reach: per file, worst first, each rule with the text of its uncovered lines, so you know which test to write next. The tests have to pass; counts and failures are in rego_test.',
      inputSchema: z.strictObject(RegoCoverageGapsInput),
      annotations: {
        readOnlyHint: false,
        // Runs Rego supplied by the caller; a policy can reach the network through http.send.
        openWorldHint: true,
      },
    },
    async ({ paths, threshold, runPattern, v0Compatible }, { mcpReq: { signal } }) => {
      return withToolEnvelope<RegoCoverageGapsOutput>(
        config,
        async () => {
          const validation = validatePaths(paths, config, { mustExist: true });
          if (!validation.ok) return validation.error;

          const result = await opa.test(
            {
              paths: validation.resolved,
              coverage: true,
              runPattern,
              v0Compatible,
            },
            signal,
          );

          const subprocessFailure = mapSubprocessFailure(result, 'opa');
          if (subprocessFailure) return subprocessFailure;

          const { testRecords, coverageReport } = parseTestAndCoverage(result.stdout);

          if (!coverageReport) {
            // Policies that do not compile never reach the tests; rego_test
            // reports that as INVALID_REGO too.
            if (result.exitCode !== 0 && COMPILE_ERROR_TEXT.test(result.stderr)) {
              return err(
                'INVALID_REGO',
                'opa test could not load the policies under the provided paths.',
                {
                  hint:
                    !v0Compatible && mentionsPreV1(result.stderr)
                      ? PRE_V1_HINT
                      : 'Fix the reported policy errors, then re-run.',
                  details: { stderr: result.stderr.trim() },
                },
              );
            }
            if (result.exitCode !== 0) {
              return err(
                'EVAL_ERROR',
                'opa test reported failures; coverage is only emitted when all tests pass. Fix the failing tests first.',
                { details: { stderr: result.stderr.trim() } },
              );
            }
            return noTests(runPattern);
          }
          // OPA reports 0% as readily when nothing ran as when a test missed
          // everything; but a test that ran has at least covered itself.
          const reached = Object.values(coverageReport.files ?? {}).some((f) => f.covered?.length);
          if (testRecords.length === 0 && !reached && !coverageReport.coverage) {
            return noTests(runPattern);
          }

          const testsFailed = testRecords.filter((r) => r.fail).length;
          const testsSkipped = testRecords.filter((r) => r.skip).length;
          // Passed = total minus explicit failures and skips. OPA never marks
          // passing records with any status field, so filtering for pass: true
          // always produces zero. Subtraction is the correct approach.
          const testsPassed = testRecords.length - testsFailed - testsSkipped;
          // OPA emits no test records in coverage mode, so reporting three zeros
          // stated that no tests ran when the truth is that it did not say.
          const counts = testRecords.length > 0 ? { testsPassed, testsFailed, testsSkipped } : {};
          const overallCoverage = coverageReport.coverage ?? 0;

          const filesWithGaps: FileCoverageGap[] = [];
          for (const [file, report] of Object.entries(coverageReport.files ?? {})) {
            const coveragePercent = report.coverage ?? 0;
            const notCovered = report.not_covered ?? [];

            // Apply threshold filter: skip files already above the target.
            if (threshold !== undefined && coveragePercent >= threshold) continue;
            // Skip files with no uncovered ranges at all.
            if (notCovered.length === 0) continue;

            filesWithGaps.push({
              file,
              coveragePercent,
              uncoveredRanges: notCovered,
              uncoveredLineCount: rowsOf(notCovered).size,
            });
          }

          // Sort worst-covered first so the agent sees the biggest gaps immediately.
          filesWithGaps.sort((a, b) => a.coveragePercent - b.coveragePercent);
          if (filesWithGaps.length > 0) {
            await addGaps(opa, filesWithGaps, validation.resolved, v0Compatible, signal);
          }

          return ok<RegoCoverageGapsOutput>({
            overallCoverage,
            totalFiles: Object.keys(coverageReport.files ?? {}).length,
            filesWithGaps,
            ...counts,
          });
        },
        { shrink },
      );
    },
  );
}
