import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import {
  baseConfig,
  callTool,
  fixturePath,
  makeServer,
  spawnFailure,
  spawnSuccess,
  spawnTimedOut,
  spawnUnreachable,
} from './_helpers.js';

vi.mock('../../../src/lib/subprocess.js', () => ({
  runBinary: vi.fn(),
}));

import { runBinary } from '../../../src/lib/subprocess.js';

import { registerRegoCoverageGaps } from '../../../src/tools/helpers/coverage-gaps.js';
import { registerRegoSecurityAudit } from '../../../src/tools/helpers/security-audit.js';
import type {
  FileCoverageGap,
  RegoCoverageGapsOutput,
} from '../../../src/tools/helpers/coverage-gaps.js';
import type { RegoSecurityAuditOutput } from '../../../src/tools/helpers/security-audit.js';

const mockRun = vi.mocked(runBinary);

beforeEach(() => {
  mockRun.mockReset();
});

afterEach(() => {
  vi.restoreAllMocks();
});

// ─── Helpers ──────────────────────────────────────────────────────────────────

/** Build the two-document stdout that opa test --coverage emits. */
function coverageStdout(
  testRecords: unknown[],
  coverage: {
    files: Record<
      string,
      {
        covered?: Array<{ start: { row: number }; end: { row: number } }>;
        not_covered?: Array<{ start: { row: number }; end: { row: number } }>;
        coverage: number;
      }
    >;
    coverage: number;
  },
): string {
  return JSON.stringify(testRecords) + '\n' + JSON.stringify(coverage);
}

// OPA never emits `pass: true` on passing records. A passing record carries
// only its package and name (and a `duration` in real output). Status fields
// (`fail`, `skip`) appear only when the test explicitly fails or is skipped.
const passingTestRecord = { package: 'data.rbac_test', name: 'test_allow' };
const failingTestRecord = { fail: true, package: 'data.rbac_test', name: 'test_deny' };

const singleFileCoverage = (coveragePercent: number, hasGap = true) => ({
  files: {
    'policy.rego': {
      covered: [{ start: { row: 1 }, end: { row: 5 } }],
      not_covered: hasGap ? [{ start: { row: 10 }, end: { row: 12 } }] : [],
      coverage: coveragePercent,
    },
  },
  coverage: coveragePercent,
});

// ─── rego_coverage_gaps ────────────────────────────────────────────────────

describe('rego_coverage_gaps', () => {
  it('returns coverage gaps for files with uncovered ranges', async () => {
    mockRun.mockResolvedValueOnce(
      spawnSuccess(coverageStdout([passingTestRecord], singleFileCoverage(62.5))),
    );
    const server = makeServer();
    registerRegoCoverageGaps(server, baseConfig);
    const env = await callTool<RegoCoverageGapsOutput>(server, 'rego_coverage_gaps', {
      paths: [fixturePath('policies', 'valid')],
    });

    expect(env.ok).toBe(true);
    expect(env.data?.overallCoverage).toBe(62.5);
    expect(env.data?.totalFiles).toBe(1);
    expect(env.data?.filesWithGaps).toHaveLength(1);
    expect(env.data?.filesWithGaps[0]?.file).toBe('policy.rego');
    expect(env.data?.filesWithGaps[0]?.coveragePercent).toBe(62.5);
    expect(env.data?.filesWithGaps[0]?.uncoveredRanges).toHaveLength(1);
    expect(env.data?.filesWithGaps[0]?.uncoveredLineCount).toBe(3); // rows 10-12 inclusive
    expect(env.data?.testsPassed).toBe(1);
    expect(env.data?.testsFailed).toBe(0);
    expect(env.data?.testsSkipped).toBe(0);
  });

  it('returns empty filesWithGaps when all files are fully covered', async () => {
    mockRun.mockResolvedValueOnce(
      spawnSuccess(coverageStdout([passingTestRecord], singleFileCoverage(100, false))),
    );
    const server = makeServer();
    registerRegoCoverageGaps(server, baseConfig);
    const env = await callTool<RegoCoverageGapsOutput>(server, 'rego_coverage_gaps', {
      paths: [fixturePath('policies', 'valid')],
    });

    expect(env.ok).toBe(true);
    expect(env.data?.filesWithGaps).toHaveLength(0);
    expect(env.data?.totalFiles).toBe(1);
  });

  it('filters out files at or above the threshold', async () => {
    const coverage = {
      files: {
        'low.rego': {
          covered: [],
          not_covered: [{ start: { row: 1 }, end: { row: 10 } }],
          coverage: 40,
        },
        'high.rego': {
          covered: [{ start: { row: 1 }, end: { row: 10 } }],
          not_covered: [{ start: { row: 11 }, end: { row: 12 } }],
          coverage: 85,
        },
      },
      coverage: 62.5,
    };
    mockRun.mockResolvedValueOnce(spawnSuccess(coverageStdout([passingTestRecord], coverage)));
    const server = makeServer();
    registerRegoCoverageGaps(server, baseConfig);
    const env = await callTool<RegoCoverageGapsOutput>(server, 'rego_coverage_gaps', {
      paths: [fixturePath('policies', 'valid')],
      threshold: 80,
    });

    expect(env.ok).toBe(true);
    // high.rego (85%) is at or above threshold 80 -- filtered out.
    // low.rego (40%) is below threshold -- included.
    expect(env.data?.filesWithGaps).toHaveLength(1);
    expect(env.data?.filesWithGaps[0]?.file).toBe('low.rego');
  });

  it('sorts filesWithGaps by coverage ascending (worst first)', async () => {
    const coverage = {
      files: {
        'medium.rego': {
          covered: [],
          not_covered: [{ start: { row: 1 }, end: { row: 5 } }],
          coverage: 60,
        },
        'worst.rego': {
          covered: [],
          not_covered: [{ start: { row: 1 }, end: { row: 10 } }],
          coverage: 10,
        },
        'better.rego': {
          covered: [],
          not_covered: [{ start: { row: 1 }, end: { row: 2 } }],
          coverage: 80,
        },
      },
      coverage: 50,
    };
    mockRun.mockResolvedValueOnce(spawnSuccess(coverageStdout([passingTestRecord], coverage)));
    const server = makeServer();
    registerRegoCoverageGaps(server, baseConfig);
    const env = await callTool<RegoCoverageGapsOutput>(server, 'rego_coverage_gaps', {
      paths: [fixturePath('policies', 'valid')],
    });

    expect(env.ok).toBe(true);
    const files = env.data?.filesWithGaps.map((f: FileCoverageGap) => f.file);
    expect(files).toEqual(['worst.rego', 'medium.rego', 'better.rego']);
  });

  it('counts failed and skipped tests correctly', async () => {
    const skippedRecord = { skip: true, package: 'data.x_test', name: 'test_skipped' };
    mockRun.mockResolvedValueOnce(
      spawnSuccess(
        coverageStdout(
          [passingTestRecord, failingTestRecord, skippedRecord],
          singleFileCoverage(50),
        ),
      ),
    );
    const server = makeServer();
    registerRegoCoverageGaps(server, baseConfig);
    const env = await callTool<RegoCoverageGapsOutput>(server, 'rego_coverage_gaps', {
      paths: [fixturePath('policies', 'valid')],
    });

    expect(env.ok).toBe(true);
    expect(env.data?.testsPassed).toBe(1);
    expect(env.data?.testsFailed).toBe(1);
    expect(env.data?.testsSkipped).toBe(1);
  });

  it('counts testsPassed as total minus failed and skipped (OPA never emits pass:true)', async () => {
    // Real OPA passing records have no status field at all. This test uses
    // two bare records (no fail/skip) alongside one failing record to confirm
    // that testsPassed is derived from subtraction, not from a pass field.
    const realPassing1 = { package: 'data.x_test', name: 'test_one', duration: 123 };
    const realPassing2 = { package: 'data.x_test', name: 'test_two', duration: 456 };
    const realFailing = { fail: true, package: 'data.x_test', name: 'test_three' };
    mockRun.mockResolvedValueOnce(
      spawnSuccess(
        coverageStdout([realPassing1, realPassing2, realFailing], singleFileCoverage(67)),
      ),
    );
    const server = makeServer();
    registerRegoCoverageGaps(server, baseConfig);
    const env = await callTool<RegoCoverageGapsOutput>(server, 'rego_coverage_gaps', {
      paths: [fixturePath('policies', 'valid')],
    });

    expect(env.ok).toBe(true);
    expect(env.data?.testsPassed).toBe(2); // total(3) - failed(1) - skipped(0)
    expect(env.data?.testsFailed).toBe(1);
    expect(env.data?.testsSkipped).toBe(0);
  });

  it('returns NO_TESTS_FOUND when stdout has no coverage report and exit is 0', async () => {
    // Simulate opa test returning test records but no coverage object
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify([passingTestRecord])));
    const server = makeServer();
    registerRegoCoverageGaps(server, baseConfig);
    const env = await callTool(server, 'rego_coverage_gaps', {
      paths: [fixturePath('policies', 'valid')],
    });

    expect(env.error?.code).toBe('NO_TESTS_FOUND');
  });

  it('returns NO_TESTS_FOUND when the report covers nothing at all', async () => {
    // What OPA prints for a folder without tests: every line uncovered, 0%.
    const nothing = {
      files: { 'policy.rego': { not_covered: [{ start: { row: 3 }, end: { row: 9 } }] } },
      covered_lines: 0,
      not_covered_lines: 7,
    };
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify(nothing)));
    const server = makeServer();
    registerRegoCoverageGaps(server, baseConfig);
    const env = await callTool(server, 'rego_coverage_gaps', {
      paths: [fixturePath('policies', 'valid')],
      runPattern: 'test_nothing',
    });
    expect(env.error?.code).toBe('NO_TESTS_FOUND');
    expect(env.error?.hint).toContain('test_nothing');
  });

  it('returns EVAL_ERROR when tests fail and there is no coverage report', async () => {
    mockRun.mockResolvedValueOnce(spawnFailure(2, 'data.authz_test.test_x: FAIL (1ms)'));
    const server = makeServer();
    registerRegoCoverageGaps(server, baseConfig);
    const env = await callTool(server, 'rego_coverage_gaps', {
      paths: [fixturePath('policies', 'valid')],
    });

    expect(env.error?.code).toBe('EVAL_ERROR');
  });

  it('returns INVALID_REGO when the policies do not compile, as rego_test does', async () => {
    mockRun.mockResolvedValueOnce(
      spawnFailure(1, '1 error occurred: authz.rego:3: rego_parse_error: unexpected eof token'),
    );
    const server = makeServer();
    registerRegoCoverageGaps(server, baseConfig);
    const env = await callTool(server, 'rego_coverage_gaps', {
      paths: [fixturePath('policies', 'valid')],
    });

    expect(env.error?.code).toBe('INVALID_REGO');
  });

  it('returns OPA_BINARY_NOT_FOUND when opa is unreachable', async () => {
    mockRun.mockResolvedValueOnce(spawnUnreachable());
    const server = makeServer();
    registerRegoCoverageGaps(server, baseConfig);
    const env = await callTool(server, 'rego_coverage_gaps', {
      paths: [fixturePath('policies', 'valid')],
    });

    expect(env.error?.code).toBe('OPA_BINARY_NOT_FOUND');
  });

  it('returns TIMEOUT when opa test times out', async () => {
    mockRun.mockResolvedValueOnce(spawnTimedOut());
    const server = makeServer();
    registerRegoCoverageGaps(server, baseConfig);
    const env = await callTool(server, 'rego_coverage_gaps', {
      paths: [fixturePath('policies', 'valid')],
    });

    expect(env.error?.code).toBe('TIMEOUT');
  });

  it('omits the test counts when OPA reported no test records', async () => {
    // OPA emits only the coverage object in coverage mode, so the three counts
    // were always zero, stating that no tests ran rather than that it did not
    // say. Absent means unknown.
    const coverageOnly = {
      files: {
        'policy.rego': { not_covered: [{ start: { row: 5 }, end: { row: 8 } }], coverage: 50 },
      },
      coverage: 50,
    };
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify(coverageOnly)));
    const server = makeServer();
    registerRegoCoverageGaps(server, baseConfig);
    const env = await callTool<RegoCoverageGapsOutput>(server, 'rego_coverage_gaps', {
      paths: [fixturePath('policies', 'valid')],
    });

    expect(env.ok).toBe(true);
    expect(env.data?.filesWithGaps).toHaveLength(1);
    expect(env.data?.testsPassed).toBeUndefined();
    expect(env.data?.testsFailed).toBeUndefined();
    expect(env.data?.testsSkipped).toBeUndefined();
  });

  it('reports the counts when OPA did emit test records', async () => {
    const withRecords = [
      JSON.stringify([
        { name: 'test_a' },
        { name: 'test_b', fail: true },
        { name: 'todo_test_c', skip: true },
      ]),
      JSON.stringify({ files: {}, coverage: 75 }),
    ].join('\n');
    mockRun.mockResolvedValueOnce(spawnSuccess(withRecords));
    const server = makeServer();
    registerRegoCoverageGaps(server, baseConfig);
    const env = await callTool<RegoCoverageGapsOutput>(server, 'rego_coverage_gaps', {
      paths: [fixturePath('policies', 'valid')],
    });
    expect(env.data).toMatchObject({ testsPassed: 1, testsFailed: 1, testsSkipped: 1 });
  });

  it('passes --coverage flag to opa test', async () => {
    mockRun.mockResolvedValueOnce(
      spawnSuccess(coverageStdout([passingTestRecord], singleFileCoverage(100, false))),
    );
    const server = makeServer();
    registerRegoCoverageGaps(server, baseConfig);
    await callTool(server, 'rego_coverage_gaps', {
      paths: [fixturePath('policies', 'valid')],
    });

    const args = mockRun.mock.calls[0]![1].args;
    expect(args).toContain('--coverage');
  });

  it('passes runPattern to opa test when provided', async () => {
    mockRun.mockResolvedValueOnce(
      spawnSuccess(coverageStdout([passingTestRecord], singleFileCoverage(100, false))),
    );
    const server = makeServer();
    registerRegoCoverageGaps(server, baseConfig);
    await callTool(server, 'rego_coverage_gaps', {
      paths: [fixturePath('policies', 'valid')],
      runPattern: 'test_allow_.*',
    });

    const args = mockRun.mock.calls[0]![1].args;
    const runIdx = args.indexOf('--run');
    expect(runIdx).toBeGreaterThan(-1);
    expect(args[runIdx + 1]).toBe('test_allow_.*');
  });

  it('returns PATH_NOT_ALLOWED for paths outside allowed roots', async () => {
    const server = makeServer();
    registerRegoCoverageGaps(server, baseConfig);
    const env = await callTool(server, 'rego_coverage_gaps', {
      paths: ['/not/allowed/path'],
    });

    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
  });

  it('correctly counts uncovered lines across multiple ranges', async () => {
    const coverage = {
      files: {
        'policy.rego': {
          covered: [{ start: { row: 30 }, end: { row: 30 } }],
          not_covered: [
            { start: { row: 1 }, end: { row: 3 } }, // 3 lines
            { start: { row: 10 }, end: { row: 10 } }, // 1 line
            { start: { row: 20 }, end: { row: 24 } }, // 5 lines
          ],
          coverage: 0,
        },
      },
      coverage: 0,
    };
    mockRun.mockResolvedValueOnce(spawnSuccess(coverageStdout([], coverage)));
    const server = makeServer();
    registerRegoCoverageGaps(server, baseConfig);
    const env = await callTool<RegoCoverageGapsOutput>(server, 'rego_coverage_gaps', {
      paths: [fixturePath('policies', 'valid')],
    });

    expect(env.ok).toBe(true);
    expect(env.data?.filesWithGaps[0]?.uncoveredLineCount).toBe(9); // 3 + 1 + 5
  });
});

// ─── rego_security_audit ──────────────────────────────────────────────────

/** What regal 0.43 writes to stderr for a module it cannot parse. */
const regalParseStderr = (file: string, count = 1): string =>
  JSON.stringify({
    errors: [
      `error(s) encountered while linting: errors encountered when reading files to lint: failed to parse ${count} module(s) - first error: 1 error occurred: ${file}:4: rego_parse_error: unexpected eof token\n\tallow if {\n\t         ^`,
    ],
  });

describe('rego_security_audit', () => {
  const mockLintResult = (violations: unknown[]) =>
    JSON.stringify({
      violations,
      notices: [],
      summary: { files_scanned: 3, rules_skipped: 0, num_violations: violations.length },
    });

  const highViolation = {
    title: 'http-send-using-http',
    description: 'http.send called with http:// URL',
    category: 'security',
    level: 'error',
    location: { file: 'policy.rego', row: 12, col: 5 },
    related_resources: [],
  };

  const mediumViolation = {
    title: 'incomplete-model',
    description: 'Partial rule has no default',
    category: 'bugs',
    level: 'warning',
    location: { file: 'other.rego', row: 3, col: 1 },
    related_resources: [],
  };

  it('returns findings with correct severity levels', async () => {
    // exit code 3 = regal found violations; still produces JSON
    mockRun.mockResolvedValueOnce(
      spawnFailure(3, '', mockLintResult([highViolation, mediumViolation])),
    );
    const server = makeServer();
    registerRegoSecurityAudit(server, baseConfig);
    const env = await callTool<RegoSecurityAuditOutput>(server, 'rego_security_audit', {
      paths: [fixturePath('policies', 'valid')],
    });

    expect(env.ok).toBe(true);
    expect(env.data?.totalFindings).toBe(2);
    expect(env.data?.highSeverity).toBe(1);
    expect(env.data?.mediumSeverity).toBe(1);
    expect(env.data?.filesScanned).toBe(3);
  });

  it('returns empty findings when no violations found', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(mockLintResult([])));
    const server = makeServer();
    registerRegoSecurityAudit(server, baseConfig);
    const env = await callTool<RegoSecurityAuditOutput>(server, 'rego_security_audit', {
      paths: [fixturePath('policies', 'valid')],
    });

    expect(env.ok).toBe(true);
    expect(env.data?.totalFindings).toBe(0);
    expect(env.data?.findings).toHaveLength(0);
  });

  it('attaches a specific remediation hint for known rule titles', async () => {
    // A rule the sweep can report: regal's bugs category.
    const bugViolation = { ...highViolation, title: 'constant-condition', category: 'bugs' };
    mockRun.mockResolvedValueOnce(spawnFailure(3, '', mockLintResult([bugViolation])));
    const server = makeServer();
    registerRegoSecurityAudit(server, baseConfig);
    const env = await callTool<RegoSecurityAuditOutput>(server, 'rego_security_audit', {
      paths: [fixturePath('policies', 'valid')],
    });

    const finding = env.data?.findings[0];
    expect(finding?.title).toBe('constant-condition');
    expect(finding?.remediation).toMatch(/does not depend on the input/);
    expect(finding?.severity).toBe('high');
  });

  it('attaches specific hints for real regal bugs-category rule names', async () => {
    const cases: Array<{ title: string; match: RegExp }> = [
      { title: 'duplicate-rule', match: /identical/ },
      { title: 'rule-shadows-builtin', match: /rule is named after an OPA built-in/ },
      { title: 'var-shadows-builtin', match: /variable is named after an OPA built-in/ },
      // `not deny` never holds: the old text said the opposite.
      { title: 'impossible-not', match: /never holds.*count\(deny\) == 0/ },
      // On its own that edit opens the policy when a field is missing.
      { title: 'impossible-not', match: /field it reads is missing.*add a rule for each/ },
      { title: 'not-equals-in-loop', match: /also require `is_array\(xs\)`/ },
      { title: 'unconditional-with-conditions', match: /the value that refuses the `default`/ },
      // The rule is about names, and the call still returns text.
      { title: 'inconsistent-args', match: /name their arguments differently/ },
      { title: 'sprintf-arguments-mismatch', match: /still returns text/ },
      // New in Regal 0.45.
      { title: 'impossible-default', match: /no conditions.*default is never used/ },
      { title: 'sprintf-arguments-mismatch', match: /sprintf/i },
    ];
    for (const { title, match } of cases) {
      const violation = {
        title,
        description: 'test',
        category: 'bugs',
        level: 'error',
        location: { file: 'p.rego', row: 1, col: 1 },
      };
      mockRun.mockResolvedValueOnce(spawnFailure(3, '', mockLintResult([violation])));
      const server = makeServer();
      registerRegoSecurityAudit(server, baseConfig);
      const env = await callTool<RegoSecurityAuditOutput>(server, 'rego_security_audit', {
        paths: [fixturePath('policies', 'valid')],
      });
      expect(env.data?.findings[0]?.remediation).toMatch(match);
    }
  });

  it('links each finding to its rule documentation', async () => {
    const violation = {
      ...mediumViolation,
      related_resources: [{ description: 'documentation', ref: 'https://example.test/rule' }],
    };
    mockRun.mockResolvedValueOnce(spawnFailure(3, '', mockLintResult([violation])));
    const server = makeServer();
    registerRegoSecurityAudit(server, baseConfig);
    const env = await callTool<RegoSecurityAuditOutput>(server, 'rego_security_audit', {
      paths: [fixturePath('policies', 'valid')],
    });
    expect(env.data?.findings[0]?.docs).toBe('https://example.test/rule');
  });

  it('says that no findings is not evidence the policy holds', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(mockLintResult([])));
    const server = makeServer();
    registerRegoSecurityAudit(server, baseConfig);
    const env = await callTool<RegoSecurityAuditOutput>(server, 'rego_security_audit', {
      paths: [fixturePath('policies', 'valid')],
    });
    expect(env.warnings?.join(' ')).toMatch(/not evidence that nothing gets past.*rego_eval/);
  });

  it('leaves out a module that does not parse and audits the rest', async () => {
    const dir = fixturePath('policies', 'valid');
    const broken = join(dir, 'rbac.rego');
    mockRun
      .mockResolvedValueOnce(spawnFailure(1, regalParseStderr(broken)))
      .mockResolvedValueOnce(spawnFailure(3, '', mockLintResult([mediumViolation])))
      .mockResolvedValue(spawnUnreachable());
    const server = makeServer();
    registerRegoSecurityAudit(server, baseConfig);
    const env = await callTool<RegoSecurityAuditOutput>(server, 'rego_security_audit', {
      paths: [dir],
    });
    expect(env.ok).toBe(true);
    expect(env.data?.totalFindings).toBe(1);
    expect(env.data?.unparseable).toEqual([
      { file: broken, row: 4, message: 'unexpected eof token' },
    ]);
    expect(env.warnings?.[0]).toMatch(/1 module\(s\) do not parse and were not audited/);
    const args = mockRun.mock.calls[1]![1].args;
    expect(args[args.indexOf('--ignore-files') + 1]).toMatch(
      /^\*\*\/.+\/policies\/valid\/rbac\.rego$/,
    );
  });

  it('returns INVALID_REGO when nothing it was given parses', async () => {
    const file = fixturePath('policies', 'valid', 'rbac.rego');
    mockRun.mockResolvedValueOnce(spawnFailure(1, regalParseStderr(file)));
    const server = makeServer();
    registerRegoSecurityAudit(server, baseConfig);
    const env = await callTool<RegoSecurityAuditOutput>(server, 'rego_security_audit', {
      paths: [file],
    });
    expect(env.error?.code).toBe('INVALID_REGO');
    expect(env.error?.message).toMatch(/rbac\.rego at row 4: unexpected eof token/);
    expect(mockRun).toHaveBeenCalledTimes(1);
  });

  it('attaches the default remediation hint for unknown rule titles', async () => {
    const unknownViolation = {
      title: 'some-brand-new-rule',
      description: 'something unfamiliar',
      category: 'security',
      level: 'error',
      location: { file: 'policy.rego', row: 1, col: 1 },
    };
    mockRun.mockResolvedValueOnce(spawnFailure(3, '', mockLintResult([unknownViolation])));
    const server = makeServer();
    registerRegoSecurityAudit(server, baseConfig);
    const env = await callTool<RegoSecurityAuditOutput>(server, 'rego_security_audit', {
      paths: [fixturePath('policies', 'valid')],
    });

    expect(env.data?.findings[0]?.remediation).toMatch(/documentation/);
  });

  it('sorts high severity findings before medium', async () => {
    mockRun.mockResolvedValueOnce(
      spawnFailure(3, '', mockLintResult([mediumViolation, highViolation])),
    );
    const server = makeServer();
    registerRegoSecurityAudit(server, baseConfig);
    const env = await callTool<RegoSecurityAuditOutput>(server, 'rego_security_audit', {
      paths: [fixturePath('policies', 'valid')],
    });

    expect(env.data?.findings[0]?.severity).toBe('high');
    expect(env.data?.findings[1]?.severity).toBe('medium');
  });

  it('returns REGAL_NOT_FOUND when regal binary is unreachable', async () => {
    mockRun.mockResolvedValueOnce(spawnUnreachable());
    const server = makeServer();
    registerRegoSecurityAudit(server, baseConfig);
    const env = await callTool(server, 'rego_security_audit', {
      paths: [fixturePath('policies', 'valid')],
    });

    expect(env.error?.code).toBe('REGAL_NOT_FOUND');
  });

  it('returns TIMEOUT when regal times out', async () => {
    mockRun.mockResolvedValueOnce(spawnTimedOut());
    const server = makeServer();
    registerRegoSecurityAudit(server, baseConfig);
    const env = await callTool(server, 'rego_security_audit', {
      paths: [fixturePath('policies', 'valid')],
    });

    expect(env.error?.code).toBe('TIMEOUT');
  });

  it('returns UNKNOWN_ERROR when regal produces no JSON', async () => {
    mockRun.mockResolvedValueOnce(spawnFailure(1, 'config error', 'not json'));
    const server = makeServer();
    registerRegoSecurityAudit(server, baseConfig);
    const env = await callTool(server, 'rego_security_audit', {
      paths: [fixturePath('policies', 'valid')],
    });

    expect(env.error?.code).toBe('UNKNOWN_ERROR');
  });

  it('returns PATH_NOT_ALLOWED for paths outside allowed roots', async () => {
    const server = makeServer();
    registerRegoSecurityAudit(server, baseConfig);
    const env = await callTool(server, 'rego_security_audit', {
      paths: ['/outside/allowed'],
    });

    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
  });

  describe('in a project with a Regal configuration', () => {
    let root: string;
    beforeEach(async () => {
      root = await mkdtemp(join(tmpdir(), 'orygn-audit-unit-'));
      await mkdir(join(root, '.regal', 'rules'), { recursive: true });
      await writeFile(join(root, '.regal', 'config.yaml'), 'rules: {}\n');
      await writeFile(join(root, 'p.rego'), 'package p\n\ndefault allow := true\n');
    });
    afterEach(async () => {
      await rm(root, { recursive: true, force: true });
    });
    const run = () => {
      const server = makeServer();
      registerRegoSecurityAudit(server, { ...baseConfig, allowedPaths: [root] });
      return callTool<RegoSecurityAuditOutput>(server, 'rego_security_audit', { paths: [root] });
    };
    /** Answer each binary by what it was asked to do. */
    const answer = (replies: {
      plain: unknown[];
      forced?: unknown[] | ((categories: string[]) => ReturnType<typeof spawnFailure>);
      parse?: ReturnType<typeof spawnFailure>;
    }) =>
      mockRun.mockImplementation((_bin, { args }) => {
        if (args[0] === 'eval') {
          const value = { readable: true, project: [], ignored: [] };
          return Promise.resolve(
            spawnSuccess(JSON.stringify({ result: [{ expressions: [{ value }] }] })),
          );
        }
        if (args[0] === 'parse') return Promise.resolve(replies.parse ?? spawnFailure(1, 'killed'));
        if (!args.includes('--disable-all')) {
          return Promise.resolve(spawnFailure(3, '', mockLintResult(replies.plain)));
        }
        const categories = args.filter((_, i) => args[i - 1] === '--enable-category');
        return Promise.resolve(
          typeof replies.forced === 'function'
            ? replies.forced(categories)
            : spawnFailure(3, '', mockLintResult(replies.forced ?? replies.plain)),
        );
      });
    const bug = (title: string, level = 'error', row = 1) => ({
      title,
      description: 'd',
      category: 'bugs',
      level,
      location: { file: 'p.rego', row, col: 1 },
    });

    it('rates a finding by what the rule can do and by the level the project gives it', async () => {
      answer({
        plain: [
          bug('constant-condition'),
          bug('impossible-not', 'warning', 2),
          bug('duplicate-rule', 'error', 3),
          { ...bug('no-acme', 'error', 4), category: 'security' },
          { ...bug('opa-fmt', 'error', 5), category: 'style' },
        ],
      });
      const env = await run();
      expect(env.data?.findings.map((f) => [f.title, f.severity])).toEqual([
        ['constant-condition', 'high'],
        ['no-acme', 'high'],
        ['impossible-not', 'medium'],
        ['duplicate-rule', 'medium'],
      ]);
      expect(env.data?.findings[0]?.file).toBe(join(root, 'p.rego'));
    });

    it('counts what the project turns off, not what Regal leaves off', async () => {
      const off = [bug('not-equals-in-loop'), bug('not-equals-in-loop', 'error', 9)];
      answer({
        plain: [bug('constant-condition')],
        forced: [bug('constant-condition'), ...off, bug('zero-arity-function')],
      });
      const env = await run();
      expect(env.data?.totalFindings).toBe(1);
      expect(env.data?.disabledByProject).toEqual({ 'not-equals-in-loop': 2 });
    });

    it('counts without the security category when no rule defines it', async () => {
      answer({
        plain: [],
        forced: (categories) =>
          categories.includes('security')
            ? spawnFailure(1, 'validation failed: unknown category: security')
            : spawnFailure(3, '', mockLintResult([bug('duplicate-rule')])),
      });
      expect((await run()).data?.disabledByProject).toEqual({ 'duplicate-rule': 1 });
    });

    it('says how many modules its own checks could not read', async () => {
      answer({ plain: [] });
      const env = await run();
      expect(env.warnings?.[0]).toMatch(/^1 module\(s\) were not read for the opa-mcp checks/);
    });

    it('drops the least severe findings from a result over the size limit', async () => {
      const many = Array.from({ length: 60 }, (_, i) => bug('duplicate-rule', 'error', i + 1));
      answer({ plain: [...many, bug('constant-condition', 'error', 99)] });
      const server = makeServer();
      registerRegoSecurityAudit(server, {
        ...baseConfig,
        allowedPaths: [root],
        maxResponseBytes: 6000,
      });
      const env = await callTool<RegoSecurityAuditOutput>(server, 'rego_security_audit', {
        paths: [root],
      });
      expect(env.data?.totalFindings).toBe(61);
      expect(env.data?.findings[0]?.title).toBe('constant-condition');
      expect(env.data!.findings.length + env.data!.findingsOmitted!).toBe(61);
      expect(env.warnings?.at(-1)).toMatch(/not evidence/);
    });
  });

  it('does not run Regal a second time where no configuration can turn a rule off', async () => {
    mockRun.mockResolvedValue(spawnSuccess(mockLintResult([])));
    const server = makeServer();
    registerRegoSecurityAudit(server, baseConfig);
    await callTool(server, 'rego_security_audit', { paths: [fixturePath('policies', 'valid')] });
    const lints = mockRun.mock.calls.filter(([, { args }]) => args[0] === 'lint');
    expect(lints).toHaveLength(1);
    expect(lints[0]![1].args).not.toContain('--disable-all');
  });

  it('includes file, row, and col in each finding', async () => {
    mockRun.mockResolvedValueOnce(spawnFailure(3, '', mockLintResult([highViolation])));
    const server = makeServer();
    registerRegoSecurityAudit(server, baseConfig);
    const env = await callTool<RegoSecurityAuditOutput>(server, 'rego_security_audit', {
      paths: [fixturePath('policies', 'valid')],
    });

    const finding = env.data?.findings[0];
    expect(finding?.file).toBe('policy.rego');
    expect(finding?.row).toBe(12);
    expect(finding?.col).toBe(5);
  });

  it('rejects configFile outside allowed roots', async () => {
    const server = makeServer();
    registerRegoSecurityAudit(server, baseConfig);
    const env = await callTool(server, 'rego_security_audit', {
      paths: [fixturePath('policies', 'valid')],
      configFile: '/etc/regal/config.yaml',
    });
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
  });

  it('rejects a configFile that does not exist inside the allowed root', async () => {
    const server = makeServer();
    registerRegoSecurityAudit(server, baseConfig);
    const env = await callTool(server, 'rego_security_audit', {
      paths: [fixturePath('policies', 'valid')],
      configFile: fixturePath('nonexistent-audit-config.yaml'),
    });
    expect(env.error?.code).toBe('PATH_NOT_FOUND');
  });
});
