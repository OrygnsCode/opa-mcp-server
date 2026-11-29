/**
 * Real-binary tests for how `rego_test` and `rego_test_multiroot` count what
 * `opa test` reports.
 *
 * OPA marks a test it could not evaluate with an `error` object and does NOT
 * set `fail`, so a count derived as `total - failed - skipped` absorbed it
 * into the passing total. A suite whose tests all error read as fully passing.
 * The shapes asserted here were taken from OPA 1.19 output.
 */
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import type { Config } from '../../src/config.js';
import { registerEvaluationTools } from '../../src/tools/evaluation/index.js';
import type { RegoTestOutput, TestRecord } from '../../src/tools/evaluation/test.js';
import type { MultiRootTestOutput } from '../../src/tools/evaluation/test-multiroot.js';
import { callTool, makeServer } from '../unit/tools/_helpers.js';

/**
 * `p` is defined twice, so any test that reads it raises
 * eval_conflict_error. OPA reports that as `error` on the record, with no
 * `fail`. `test_ok` never touches `p` and passes.
 */
const CONFLICT_POLICY = `package t

p := 1 if true

p := 2 if true
`;

const CONFLICT_TESTS = `package t

test_conflict if p == 1

test_ok if true

test_really_fails if false

todo_test_skipped if false
`;

let workDir: string;
let server: ReturnType<typeof makeServer>;

const runTest = (input: Record<string, unknown>) =>
  callTool<RegoTestOutput>(server, 'rego_test', input);

beforeAll(async () => {
  workDir = await mkdtemp(join(tmpdir(), 'orygn-test-records-'));
  const conflictDir = join(workDir, 'conflict');
  await mkdir(conflictDir, { recursive: true });
  await writeFile(join(conflictDir, 'p.rego'), CONFLICT_POLICY);
  await writeFile(join(conflictDir, 'p_test.rego'), CONFLICT_TESTS);

  // A second root, so multiroot has something to aggregate.
  const cleanDir = join(workDir, 'roots', 'clean');
  await mkdir(cleanDir, { recursive: true });
  await writeFile(join(cleanDir, 'c.rego'), 'package c\n\nallow if true\n');
  await writeFile(join(cleanDir, 'c_test.rego'), 'package c\n\ntest_allow if allow\n');
  const brokenDir = join(workDir, 'roots', 'broken');
  await mkdir(brokenDir, { recursive: true });
  await writeFile(join(brokenDir, 'b.rego'), CONFLICT_POLICY.replace('package t', 'package b'));
  await writeFile(
    join(brokenDir, 'b_test.rego'),
    'package b\n\ntest_conflict if p == 1\n\ntest_ok if true\n',
  );

  const config: Config = {
    opaUrl: 'http://localhost:8181',
    opaBinary: process.env['OPA_BINARY'] ?? 'opa',
    regalBinary: 'regal',
    conftestBinary: 'conftest',
    subprocessTimeoutMs: 30_000,
    httpTimeoutMs: 15_000,
    allowedPaths: [workDir],
    logFile: join(workDir, 'server.log'),
    logLevel: 'error',
    maxResponseBytes: 200_000,
    maxSubprocessBytes: 32 * 1024 * 1024,
  };
  server = makeServer();
  registerEvaluationTools(server, config);
});

afterAll(async () => {
  await rm(workDir, { recursive: true, force: true });
});

describe('rego_test counts a test OPA could not evaluate', () => {
  it('reports it as errored rather than passed', async () => {
    const env = await runTest({ paths: [join(workDir, 'conflict')] });
    expect(env.ok, JSON.stringify(env.error)).toBe(true);

    const records = env.data!.results;
    const byName = (n: string): TestRecord | undefined => records.find((r) => r.name === n);

    // The shape this all rests on: OPA sets `error` and leaves `fail` unset.
    const conflict = byName('test_conflict');
    expect(conflict?.error).toBeDefined();
    expect(conflict?.error?.code).toBe('eval_conflict_error');
    expect(conflict?.fail).toBeUndefined();

    expect(env.data).toMatchObject({
      total: 4,
      passed: 1,
      failed: 1,
      skipped: 1,
      errored: 1,
    });
    // The sum has to account for every record exactly once.
    const { passed, failed, skipped, errored, total } = env.data!;
    expect(passed + failed + skipped + errored).toBe(total);
  }, 30_000);

  it('does not report a suite of only errored tests as passing', async () => {
    const dir = join(workDir, 'all-errors');
    await mkdir(dir, { recursive: true });
    await writeFile(join(dir, 'p.rego'), CONFLICT_POLICY);
    await writeFile(
      join(dir, 'p_test.rego'),
      'package t\n\ntest_a if p == 1\n\ntest_b if p == 2\n',
    );

    const env = await runTest({ paths: [dir] });
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    expect(env.data).toMatchObject({ total: 2, passed: 0, failed: 0, skipped: 0, errored: 2 });
  }, 30_000);

  it('still counts an ordinary failure as a failure, not an error', async () => {
    const dir = join(workDir, 'plain-fail');
    await mkdir(dir, { recursive: true });
    await writeFile(
      join(dir, 'p_test.rego'),
      'package f\n\ntest_no if false\n\ntest_yes if true\n',
    );

    const env = await runTest({ paths: [dir] });
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    expect(env.data).toMatchObject({ total: 2, passed: 1, failed: 1, skipped: 0, errored: 0 });
  }, 30_000);
});

describe('rego_test with strictBuiltinErrors', () => {
  // test_deny_low passes without the flag: to_number("ten") errors, allow is
  // undefined, so deny holds. The pass says nothing about the limit check.
  const POLICY =
    'package sbe\n\nlimit := to_number(input.limit)\n\nallow if limit > 10\n\ndeny if not allow\n';
  const TESTS =
    'package sbe_test\n\nimport data.sbe\n\ntest_deny_low if sbe.deny with input as {"limit": "ten"}\n\ntest_allow_high if sbe.allow with input as {"limit": "20"}\n';

  it('reports a test that passed only because a built-in errored, or says the OPA is too old', async () => {
    const dir = join(workDir, 'strict-builtins');
    await mkdir(dir, { recursive: true });
    await writeFile(join(dir, 'p.rego'), POLICY);
    await writeFile(join(dir, 'p_test.rego'), TESTS);

    const lax = await runTest({ paths: [dir] });
    expect(lax.data).toMatchObject({ total: 2, passed: 2, errored: 0 });

    const strict = await runTest({ paths: [dir], strictBuiltinErrors: true });
    if (!strict.ok) {
      // opa test gained the flag in OPA 1.23.
      expect(strict.error?.code).toBe('OPA_VERSION_UNSUPPORTED');
      return;
    }
    expect(strict.data).toMatchObject({ total: 2, passed: 1, errored: 1 });
    const errored = strict.data!.results.find((r) => r.name === 'test_deny_low');
    expect(errored?.error?.code).toBe('eval_builtin_error');
    expect(errored?.error?.message).toMatch(/to_number/);
  }, 30_000);
});

describe('rego_test_multiroot counts errored tests across roots', () => {
  it('aggregates errored separately from passed', async () => {
    const env = await callTool<MultiRootTestOutput>(server, 'rego_test_multiroot', {
      scanDir: join(workDir, 'roots'),
    });
    expect(env.ok, JSON.stringify(env.error)).toBe(true);

    const totals = env.data!;
    expect(totals.totalErrored).toBe(1);
    expect(totals.totalPassed).toBe(2);
    expect(
      totals.totalPassed + totals.totalFailed + totals.totalSkipped + totals.totalErrored,
    ).toBe(totals.totalTests);

    const broken = totals.roots.find((r) => r.path.endsWith('broken'));
    expect(broken?.errored).toBe(1);
    expect(broken?.passed).toBe(1);
  }, 60_000);
});

describe('rego_test repeats the suite when count is set', () => {
  it('reports results rather than finding no tests', async () => {
    // opa test --count N prints one array per repetition; reading only a
    // single JSON value made every repeated run look like an empty suite.
    const dir = join(workDir, 'repeat');
    await mkdir(dir, { recursive: true });
    await writeFile(join(dir, 'r_test.rego'), 'package r\n\ntest_a if true\n\ntest_b if true\n');

    for (const count of [2, 3]) {
      const env = await runTest({ paths: [dir], count });
      expect(env.ok, `count=${count}: ${JSON.stringify(env.error)}`).toBe(true);
      expect(env.data).toMatchObject({ total: 2, passed: 2, failed: 0, repetitions: count });
    }
  }, 60_000);

  it('reports the failure when opa stops repeating after a failed run', async () => {
    // OPA does not keep repeating past a run that fails, so a failing suite
    // emits a single array however high the count is. The failure still has to
    // come through as a failure rather than as a load error.
    const dir = join(workDir, 'repeat-fail');
    await mkdir(dir, { recursive: true });
    await writeFile(
      join(dir, 'r_test.rego'),
      'package rf\n\ntest_ok if true\n\ntest_no if false\n',
    );
    const env = await runTest({ paths: [dir], count: 3 });
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    // Two distinct tests, not six records.
    expect(env.data).toMatchObject({ total: 2, passed: 1, failed: 1 });
    // Only one repetition ran, so the field is left off.
    expect(env.data?.repetitions).toBeUndefined();
  }, 60_000);

  it('omits repetitions when count is 1', async () => {
    const dir = join(workDir, 'repeat-one');
    await mkdir(dir, { recursive: true });
    await writeFile(join(dir, 'r_test.rego'), 'package r1\n\ntest_a if true\n');
    const env = await runTest({ paths: [dir], count: 1 });
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    expect(env.data?.repetitions).toBeUndefined();
    expect(env.data?.total).toBe(1);
  }, 60_000);
});

describe('rego_test surfaces the cases of a parameterized rule', () => {
  it('reports which case failed, not just that the rule did', async () => {
    // OPA counts a `test_x[case]` rule as one test and puts the per-case
    // outcomes in `sub_results`. Without reading those, a caller sees a single
    // failing test and has to go back to the raw record to find out why.
    const dir = join(workDir, 'parameterized');
    await mkdir(dir, { recursive: true });
    await writeFile(
      join(dir, 'p_test.rego'),
      [
        'package param',
        '',
        'import rego.v1',
        '',
        'cases := {',
        '\t"admin": {"role": "admin", "want": true},',
        '\t"viewer": {"role": "viewer", "want": false},',
        '\t"wrong": {"role": "admin", "want": false},',
        '}',
        '',
        'allow if input.role == "admin"',
        '',
        'is_allowed(role) if allow with input as {"role": role}',
        '',
        'test_allow[name] if {',
        '\tsome name, tc in cases',
        '\tis_allowed(tc.role) == tc.want',
        '}',
        '',
      ].join('\n'),
    );

    const env = await runTest({ paths: [dir] });
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    // OPA treats the rule as one test, and so does the summary.
    expect(env.data?.total).toBe(1);
    expect(env.data?.failed).toBe(1);

    expect(env.data?.caseCounts?.total).toBe(3);
    expect(env.data?.caseCounts?.failed).toBeGreaterThan(0);

    const group = env.data?.parameterizedGroups?.['test_allow'];
    expect(group, 'parameterizedGroups should name the rule').toBeDefined();
    expect(group).toHaveLength(3);
    expect(group?.find((c) => c.name === 'wrong')?.fail).toBe(true);
  }, 60_000);
});
