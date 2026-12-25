import { mkdir, mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, dirname, join, relative, sep } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../../src/lib/subprocess.js', () => ({
  runBinary: vi.fn(),
}));

import { runBinary } from '../../../src/lib/subprocess.js';

import { registerRegoTestMultiroot } from '../../../src/tools/evaluation/test-multiroot.js';
import type { MultiRootTestOutput } from '../../../src/tools/evaluation/test-multiroot.js';

import {
  baseConfig,
  callTool,
  fixturePath,
  fixturesDir,
  makeServer,
  resolvedArgs,
  spawnFailure,
  spawnSuccess,
  spawnTimedOut,
  spawnUnreachable,
} from './_helpers.js';

const mockRun = vi.mocked(runBinary);

// ─── Fixture helpers ─────────────────────────────────────────────────────────

// Paths that exist on disk and pass validatePaths({ mustExist: true }).
const root1 = () => fixturePath('policies', 'valid');
const root2 = () => fixturePath('inputs');
const sharedLib = () => fixturePath('policies');

const testRecordsPass = (pkg = 'data.example') =>
  JSON.stringify([{ package: pkg, name: 'test_allow', duration: 1 }]);

const testRecordsFail = (pkg = 'data.example') =>
  JSON.stringify([{ package: pkg, name: 'test_deny', fail: true, duration: 1 }]);

const coverageJson = (pct = 85) =>
  JSON.stringify({ coverage: pct, covered_lines: 17, not_covered_lines: 3 });

beforeEach(() => {
  mockRun.mockReset();
  // A run beyond the ones a test sets up, such as the look for a mistyped rule
  // name or for the traces of failing tests, finds nothing.
  mockRun.mockResolvedValue(spawnFailure(1));
});

afterEach(() => {
  vi.restoreAllMocks();
});

// ─── Explicit mode ────────────────────────────────────────────────────────────

describe('rego_test_multiroot (explicit mode)', () => {
  it('aggregates pass counts across two passing roots', async () => {
    mockRun
      .mockResolvedValueOnce(spawnSuccess(testRecordsPass('data.a')))
      .mockResolvedValueOnce(spawnSuccess(testRecordsPass('data.b')));

    const server = makeServer();
    registerRegoTestMultiroot(server, baseConfig);

    const env = await callTool<MultiRootTestOutput>(server, 'rego_test_multiroot', {
      roots: [{ path: root1() }, { path: root2() }],
    });

    expect(env.ok).toBe(true);
    expect(env.data?.mode).toBe('explicit');
    expect(env.data?.totalPassed).toBe(2);
    expect(env.data?.totalFailed).toBe(0);
    expect(env.data?.totalTests).toBe(2);
    expect(env.data?.rootsRun).toBe(2);
    expect(env.data?.rootsWithErrors).toBe(0);
    expect(env.data?.rootsWithFailures).toBe(0);
    expect(env.data?.roots).toHaveLength(2);
    expect(env.data?.roots[0]!.path).toBe(root1());
    expect(env.data?.roots[1]!.path).toBe(root2());
  });

  it('counts rootsWithFailures when one root has failing tests', async () => {
    mockRun
      .mockResolvedValueOnce(spawnSuccess(testRecordsPass()))
      .mockResolvedValueOnce(spawnSuccess(testRecordsFail(), ''));

    const server = makeServer();
    registerRegoTestMultiroot(server, baseConfig);

    const env = await callTool<MultiRootTestOutput>(server, 'rego_test_multiroot', {
      roots: [{ path: root1() }, { path: root2() }],
    });

    expect(env.ok).toBe(true);
    expect(env.data?.totalPassed).toBe(1);
    expect(env.data?.totalFailed).toBe(1);
    expect(env.data?.rootsWithFailures).toBe(1);
    expect(env.data?.rootsWithErrors).toBe(0);
    // Failing root still has its test records.
    expect(env.data?.roots[1]!.failed).toBe(1);
    expect(env.data?.roots[1]!.error).toBeUndefined();
  });

  it('records a root that does not load as INVALID_REGO and runs the remaining roots', async () => {
    // Root 1: compilation error (package conflict on stderr, empty stdout, exit 1).
    mockRun
      .mockResolvedValueOnce(spawnFailure(1, '1 error occurred: package conflict', ''))
      .mockResolvedValueOnce(spawnSuccess(testRecordsPass()));

    const server = makeServer();
    registerRegoTestMultiroot(server, baseConfig);

    const env = await callTool<MultiRootTestOutput>(server, 'rego_test_multiroot', {
      roots: [{ path: root1() }, { path: root2() }],
    });

    expect(env.ok).toBe(true);
    expect(env.data?.rootsWithErrors).toBe(1);
    expect(env.data?.rootsWithFailures).toBe(0);
    // Errored root contributes 0 to totals.
    expect(env.data?.totalPassed).toBe(1);
    // As rego_test reports a run that never reached the tests.
    expect(env.data?.roots[0]!.error?.code).toBe('INVALID_REGO');
    expect(env.data?.roots[0]!.error?.message).toContain('package conflict');
    // Second root ran and succeeded.
    expect(env.data?.roots[1]!.passed).toBe(1);
    expect(env.data?.roots[1]!.error).toBeUndefined();
  });

  it('aborts all roots and returns OPA_BINARY_NOT_FOUND when binary is unreachable', async () => {
    mockRun.mockResolvedValueOnce(spawnUnreachable());

    const server = makeServer();
    registerRegoTestMultiroot(server, baseConfig);

    const env = await callTool(server, 'rego_test_multiroot', {
      roots: [{ path: root1() }, { path: root2() }],
    });

    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('OPA_BINARY_NOT_FOUND');
    // Should abort on first root -- second root never ran.
    expect(mockRun).toHaveBeenCalledTimes(1);
  });

  it.each([
    ['TIMEOUT', spawnTimedOut()],
    // A killed child reports a null exit code whichever reason killed it, so
    // this used to surface as OPA_BINARY_NOT_FOUND and send the user hunting
    // for an install problem that did not exist.
    ['OUTPUT_TOO_LARGE', { ...spawnTimedOut(), timedOut: false, outputTruncated: true }],
  ])('puts %s on the root it happened to and runs the others', async (code, killed) => {
    mockRun
      .mockResolvedValueOnce(spawnSuccess(testRecordsPass()))
      .mockResolvedValueOnce(killed)
      .mockResolvedValueOnce(spawnSuccess(testRecordsPass()));

    const server = makeServer();
    registerRegoTestMultiroot(server, baseConfig);

    const env = await callTool<MultiRootTestOutput>(server, 'rego_test_multiroot', {
      roots: [{ path: root1() }, { path: root2() }, { path: sharedLib() }],
    });

    expect(env.ok).toBe(true);
    expect(env.data).toMatchObject({ allPassed: false, rootsRun: 3, rootsWithErrors: 1 });
    expect(env.data?.roots.map((r) => r.error?.code)).toEqual([undefined, code, undefined]);
    expect(env.data?.totalPassed).toBe(2);
  });

  it('keeps the results of a root whose coverage run timed out', async () => {
    mockRun
      .mockResolvedValueOnce(spawnSuccess(testRecordsPass()))
      .mockResolvedValueOnce(spawnTimedOut());
    const server = makeServer();
    registerRegoTestMultiroot(server, baseConfig);
    const env = await callTool<MultiRootTestOutput>(server, 'rego_test_multiroot', {
      roots: [{ path: root1() }],
      threshold: 50,
    });
    expect(env.data).toMatchObject({ allPassed: true, totalPassed: 1 });
    expect(env.data?.roots[0]!.thresholdMet).toBeUndefined();
    expect(env.data?.roots[0]!.note).toMatch(/`threshold` was not checked/);
  });

  it('counts a test of a shared library once, however many roots load it', async () => {
    const shared = (fail: boolean) => ({
      location: { file: '/w/lib/lib_test.rego', row: 3 },
      package: 'data.lib_test',
      name: 'test_shared',
      ...(fail ? { fail: true } : {}),
    });
    const own = (root: string) => ({
      location: { file: `/w/${root}/x_test.rego`, row: 3 },
      package: 'data.x_test',
      name: 'test_x',
    });
    mockRun
      .mockResolvedValueOnce(spawnSuccess(JSON.stringify([own('a'), shared(false)])))
      .mockResolvedValueOnce(spawnFailure(2, '', JSON.stringify([own('b'), shared(true)])));
    const server = makeServer();
    registerRegoTestMultiroot(server, baseConfig);
    const env = await callTool<MultiRootTestOutput>(server, 'rego_test_multiroot', {
      roots: [
        { path: root1(), include: [sharedLib()] },
        { path: root2(), include: [sharedLib()] },
      ],
    });
    // Three tests, and the shared one failed somewhere.
    expect(env.data).toMatchObject({ totalTests: 3, totalPassed: 2, totalFailed: 1 });
    expect(env.data?.rootsWithFailures).toBe(1);
    expect(env.data?.roots.map((r) => r.total)).toEqual([2, 2]);
  });

  it('does not hold it against a root that runPattern picks none of its tests', async () => {
    const empty = spawnSuccess('[]');
    mockRun
      .mockResolvedValueOnce(empty)
      .mockResolvedValueOnce(spawnSuccess(testRecordsPass()))
      .mockResolvedValueOnce(empty)
      .mockResolvedValueOnce(empty);
    const server = makeServer();
    registerRegoTestMultiroot(server, baseConfig);
    const run = () =>
      callTool<MultiRootTestOutput>(server, 'rego_test_multiroot', {
        roots: [{ path: root1() }, { path: root2() }],
        runPattern: 'test_allow',
      });
    const env = await run();
    expect(env.data).toMatchObject({ allPassed: true, rootsWithErrors: 0, totalTests: 1 });
    expect(env.data?.roots[0]!.note).toMatch(/runPattern/);
    // None anywhere is no pass.
    expect((await run()).error?.code).toBe('NO_TESTS_FOUND');
  });

  it('fails the call once for a pattern opa cannot read', async () => {
    mockRun.mockResolvedValueOnce(
      spawnFailure(1, 'error parsing regexp: missing closing ): `(`\nUsage: ...'),
    );
    const server = makeServer();
    registerRegoTestMultiroot(server, baseConfig);
    const env = await callTool(server, 'rego_test_multiroot', {
      roots: [{ path: root1() }, { path: root2() }],
      runPattern: '(',
    });
    expect(env.error).toMatchObject({
      code: 'INVALID_INPUT',
      message: expect.stringContaining('runPattern'),
    });
    expect(mockRun).toHaveBeenCalledTimes(1);
  });

  it('appends include paths after the root path in opa test argv', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(testRecordsPass()));

    const server = makeServer();
    registerRegoTestMultiroot(server, baseConfig);

    const env = await callTool<MultiRootTestOutput>(server, 'rego_test_multiroot', {
      roots: [{ path: root1(), include: [sharedLib()] }],
    });

    const call = mockRun.mock.calls[0]![1];
    expect(call.args.indexOf('test')).toBeGreaterThanOrEqual(0);
    // A load path may be spelled relative to the call's working directory.
    const resolved = resolvedArgs(call);
    expect(resolved).toContain(root1());
    expect(resolved).toContain(sharedLib());
    // root path must appear before include path.
    expect(resolved.indexOf(root1())).toBeLessThan(resolved.indexOf(sharedLib()));
    // include paths propagate to the result.
    expect(env.data?.roots[0]!.include).toContain(sharedLib());
  });

  it('preserves optional root name in output', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(testRecordsPass()));

    const server = makeServer();
    registerRegoTestMultiroot(server, baseConfig);

    const env = await callTool<MultiRootTestOutput>(server, 'rego_test_multiroot', {
      roots: [{ path: root1(), name: 'auth-service' }],
    });

    expect(env.data?.roots[0]!.name).toBe('auth-service');
  });

  // opa's coverage output has no test records in it, so each root in coverage
  // mode makes two runs: the results, then the coverage report.
  it('handles coverage mode -- real per-root counts, coveragePct and overallCoveragePct', async () => {
    mockRun
      .mockResolvedValueOnce(spawnSuccess(testRecordsPass()))
      .mockResolvedValueOnce(spawnSuccess(coverageJson(80)))
      .mockResolvedValueOnce(spawnSuccess(testRecordsPass('data.other')))
      .mockResolvedValueOnce(spawnSuccess(coverageJson(90)));

    const server = makeServer();
    registerRegoTestMultiroot(server, baseConfig);

    const env = await callTool<MultiRootTestOutput>(server, 'rego_test_multiroot', {
      roots: [{ path: root1() }, { path: root2() }],
      coverage: true,
    });

    expect(env.ok).toBe(true);
    expect(env.data?.roots[0]).toMatchObject({ passed: 1, total: 1, coveragePct: 80 });
    expect(env.data?.roots[1]).toMatchObject({ passed: 1, total: 1, coveragePct: 90 });
    expect(env.data?.totalPassed).toBe(2);
    // Mean of 80 and 90 = 85.
    expect(env.data?.overallCoveragePct).toBe(85);
    expect(mockRun.mock.calls[0]![1].args).not.toContain('--coverage');
    expect(mockRun.mock.calls[1]![1].args).toContain('--coverage');
  });

  it('keeps the counts and report of a root holding a todo test', async () => {
    // A `todo_` test exits non-zero, with an empty stderr, in both runs.
    const withTodo = JSON.stringify([
      { package: 'data.other', name: 'test_allow', duration: 1 },
      { package: 'data.other', name: 'todo_test_later', skip: true, duration: 0 },
    ]);
    mockRun
      .mockResolvedValueOnce(spawnSuccess(testRecordsPass()))
      .mockResolvedValueOnce(spawnSuccess(coverageJson(80)))
      .mockResolvedValueOnce({ ...spawnSuccess(withTodo), exitCode: 2 })
      .mockResolvedValueOnce({ ...spawnSuccess(coverageJson(90)), exitCode: 2 });

    const server = makeServer();
    registerRegoTestMultiroot(server, baseConfig);
    const env = await callTool<MultiRootTestOutput>(server, 'rego_test_multiroot', {
      roots: [{ path: root1() }, { path: root2() }],
      coverage: true,
    });

    expect(env.ok).toBe(true);
    expect(env.data?.roots[1]).toMatchObject({ passed: 1, skipped: 1, total: 2, coveragePct: 90 });
    expect(env.data?.roots[1]!.error).toBeUndefined();
    expect(env.data?.roots[1]!.note).toBeUndefined();
    expect(env.data?.overallCoveragePct).toBe(85);
  });

  it('records thresholdMet: false on a root that misses the threshold, and still counts its tests', async () => {
    const thresholdMsg = 'Code coverage threshold not met: got 70.00 instead of 80.00';
    mockRun
      .mockResolvedValueOnce(spawnSuccess(testRecordsPass()))
      .mockResolvedValueOnce(spawnFailure(2, thresholdMsg, ''))
      .mockResolvedValueOnce(spawnSuccess(testRecordsPass('data.other')))
      .mockResolvedValueOnce(spawnSuccess(coverageJson(90)));

    const server = makeServer();
    registerRegoTestMultiroot(server, baseConfig);

    const env = await callTool<MultiRootTestOutput>(server, 'rego_test_multiroot', {
      roots: [{ path: root1() }, { path: root2() }],
      threshold: 80,
    });

    expect(env.ok).toBe(true);
    expect(env.data?.roots[0]!.error?.code).toBe('COVERAGE_BELOW_THRESHOLD');
    expect(env.data?.roots[0]!.thresholdMet).toBe(false);
    expect(env.data?.roots[0]!.coveragePct).toBe(70);
    expect(env.data?.roots[0]!.passed).toBe(1);
    expect(env.data?.roots[1]!.thresholdMet).toBe(true);
    expect(env.data?.roots[1]!.coveragePct).toBe(90);
    expect(env.data?.totalPassed).toBe(2);
    expect(env.data?.rootsWithErrors).toBe(1);
    // overallCoveragePct only from roots that have coverage data.
    expect(env.data?.overallCoveragePct).toBeCloseTo(80, 1);
  });

  it('tells a root that does not compile from one whose tests fail, in coverage mode', async () => {
    // Neither root gets a coverage run: one never reached its tests, and opa
    // prints no coverage report for a run with a failing test.
    mockRun
      .mockResolvedValueOnce(
        spawnFailure(1, '1 error occurred: a.rego:3: rego_parse_error: unexpected eof token', ''),
      )
      .mockResolvedValueOnce(spawnFailure(2, '', testRecordsFail('data.b')));

    const server = makeServer();
    registerRegoTestMultiroot(server, baseConfig);

    const env = await callTool<MultiRootTestOutput>(server, 'rego_test_multiroot', {
      roots: [{ path: root1() }, { path: root2() }],
      coverage: true,
    });

    expect(env.ok).toBe(true);
    expect(env.data?.roots[0]!.error?.code).toBe('INVALID_REGO');
    expect(env.data?.roots[1]!.error).toBeUndefined();
    expect(env.data?.roots[1]).toMatchObject({ failed: 1, total: 1 });
    expect(env.data?.roots[1]!.note).toMatch(/Coverage was not measured/);
    expect(env.data?.rootsWithFailures).toBe(1);
    for (const [, { args }] of mockRun.mock.calls) expect(args).not.toContain('--coverage');
  });

  it('keeps the results of a root and notes it when its coverage run fails after the results run passed', async () => {
    mockRun
      .mockResolvedValueOnce(spawnSuccess(testRecordsPass()))
      .mockResolvedValueOnce(spawnFailure(1, 'data.example.test_allow: FAIL (0s)', ''));

    const server = makeServer();
    registerRegoTestMultiroot(server, baseConfig);

    const env = await callTool<MultiRootTestOutput>(server, 'rego_test_multiroot', {
      roots: [{ path: root1() }],
      coverage: true,
    });

    expect(env.ok).toBe(true);
    expect(env.data?.roots[0]).toMatchObject({ passed: 1, total: 1 });
    expect(env.data?.roots[0]!.coverage).toBeUndefined();
    expect(env.data?.roots[0]!.note).toContain('test_allow: FAIL');
    expect(env.data?.overallCoveragePct).toBeUndefined();
  });

  it('emits a warning and partial results when a subprocess returns aborted', async () => {
    // root1 succeeds; root2's subprocess was killed (signal fired during run).
    mockRun.mockResolvedValueOnce(spawnSuccess(testRecordsPass())).mockResolvedValueOnce({
      exitCode: 137,
      stdout: '',
      stderr: '',
      timedOut: false,
      aborted: true,
      durationMs: 10,
    });

    const server = makeServer();
    registerRegoTestMultiroot(server, baseConfig);

    const env = await callTool<MultiRootTestOutput>(server, 'rego_test_multiroot', {
      roots: [{ path: root1() }, { path: root2() }],
    });

    expect(env.ok).toBe(true);
    // Only root1 completed before the abort.
    expect(env.data?.rootsRun).toBe(1);
    expect(env.warnings?.some((w) => /cancelled/i.test(w))).toBe(true);
  });

  it('returns PATH_NOT_ALLOWED when a root path is outside allowed roots', async () => {
    const server = makeServer();
    registerRegoTestMultiroot(server, baseConfig);

    const env = await callTool(server, 'rego_test_multiroot', {
      roots: [{ path: '/outside/not-allowed' }],
    });

    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
  });

  it('returns INVALID_INPUT when neither roots nor scanDir is provided', async () => {
    const server = makeServer();
    registerRegoTestMultiroot(server, baseConfig);

    const env = await callTool(server, 'rego_test_multiroot', {});

    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('INVALID_INPUT');
  });

  it('returns INVALID_INPUT when both roots and scanDir are provided', async () => {
    const server = makeServer();
    registerRegoTestMultiroot(server, baseConfig);

    const env = await callTool(server, 'rego_test_multiroot', {
      roots: [{ path: root1() }],
      scanDir: fixturesDir,
    });

    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('INVALID_INPUT');
  });
});

// ─── Scan mode ────────────────────────────────────────────────────────────────

describe('rego_test_multiroot (scan mode)', () => {
  let dir: string;
  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'orygn-scan-'));
    // Each folder given to opa passes one test of its own.
    mockRun.mockImplementation((_binary, { args, cwd }) =>
      Promise.resolve(
        spawnSuccess(
          JSON.stringify([
            {
              location: { file: `${cwd ?? ''}/${args.at(-1)}/x_test.rego` },
              package: 'data.x',
              name: 'test_x',
            },
          ]),
        ),
      ),
    );
  });
  afterEach(() => rm(dir, { recursive: true, force: true }));

  /** Write files below the scanned folder: path to content. */
  const write = async (files: Record<string, string>) => {
    for (const [name, text] of Object.entries(files)) {
      await mkdir(dirname(join(dir, name)), { recursive: true });
      await writeFile(join(dir, name), text);
    }
  };
  const test = (pkg: string, ...refs: string[]) =>
    [`package ${pkg}_test`, ...refs.map((r) => `import data.${r}`), 'test_a if true', ''].join(
      '\n',
    );
  const policy = (pkg: string, ...refs: string[]) =>
    [`package ${pkg}`, ...refs.map((r) => `import data.${r}`), 'allow := true', ''].join('\n');

  const scan = async (args: Record<string, unknown> = {}) => {
    const server = makeServer();
    registerRegoTestMultiroot(server, { ...baseConfig, allowedPaths: [dir] });
    return callTool<MultiRootTestOutput>(server, 'rego_test_multiroot', { scanDir: dir, ...args });
  };
  const short = (path: string) => relative(dir, path).split(sep).join('/') || '.';
  /** The roots as `path +include -ignored`. */
  const rootsOf = (env: Awaited<ReturnType<typeof scan>>) =>
    env.data?.roots.map((r) =>
      [
        short(r.path),
        ...(r.include ?? []).map((i) => `+${short(i)}`),
        ...(r.ignore ?? []).map((i) => `-${i}`),
      ].join(' '),
    );

  it('runs each folder that holds tests on its own', async () => {
    await write({
      'a/a.rego': policy('main'),
      'a/a_test.rego': test('main', 'main'),
      'b/b.rego': policy('main'),
      'b/b_test.rego': test('main', 'main'),
      'c/no-tests.rego': policy('c'),
    });
    const env = await scan();
    expect(rootsOf(env)).toEqual(['a', 'b']);
    expect(env.data).toMatchObject({ mode: 'scan', allPassed: true, rootsRun: 2, totalPassed: 2 });
    expect(env.warnings).toBeUndefined();
    const given = mockRun.mock.calls.map(([, call]) => resolvedArgs(call).at(-1));
    expect(given).toEqual([join(dir, 'a'), join(dir, 'b')]);
  });

  it('finds tests by the name of the rule, not of the file', async () => {
    await write({
      'named/checks.rego': 'package n\ntest_x if true\n',
      'misnamed/helpers_test.rego': 'package m\nhelper := 1\n',
    });
    expect(rootsOf(await scan())).toEqual(['named']);
  });

  it('runs a folder above another one with tests, leaving that one out by name', async () => {
    await write({
      'b/b_test.rego': test('b'),
      'b/sub/s_test.rego': test('s'),
    });
    const env = await scan();
    expect(rootsOf(env)).toEqual(['b -sub', 'b/sub']);
    expect(env.data?.allPassed).toBe(true);
    const { args } = mockRun.mock.calls[0]![1];
    expect(args[args.indexOf('--ignore') + 1]).toBe('sub');
  });

  it('runs both together when the one above refers to the one below', async () => {
    await write({
      'policy/main.rego': policy('main', 'lib.util'),
      'policy/main_test.rego': test('main', 'main'),
      'policy/lib/util.rego': policy('lib.util'),
      'policy/lib/util_test.rego': test('lib.util', 'lib.util'),
    });
    expect(rootsOf(await scan())).toEqual(['policy']);
  });

  it('moves the root up to the folder that holds the policy', async () => {
    await write({
      'd/d.rego': policy('d'),
      'd/tests/d_test.rego': test('d', 'd'),
      'd/other/o_test.rego': test('o'),
      // The rest of the same package, named by none of its rules.
      'e/e.rego': policy('e'),
      'e/tests/e_test.rego': 'package e\ntest_a if allow\n',
    });
    expect(rootsOf(await scan())).toEqual(['d/other', 'd -other', 'e']);
  });

  it('says what failing tests refer to that nothing in the tree declares', async () => {
    await write({
      'a/a.rego': policy('a', 'settings.limits'),
      'a/a_test.rego': test('a', 'a'),
      'b/b.rego': policy('b', 'settings.limits'),
      'b/b_test.rego': test('b', 'b'),
      'b/data.json': '{}',
    });
    const failing = [{ name: 'test_a', fail: true, duration: 1 }];
    mockRun.mockResolvedValue(spawnFailure(2, '', JSON.stringify(failing)));
    const env = await scan();
    expect(env.data?.roots[0]!.note).toMatch(/data\.settings\.limits.*`include`/);
    // b loads a data file, which may hold it.
    expect(env.data?.roots[1]!.note).toBeUndefined();
  });

  it('takes in a policy that lies beside the tests, the nearest one', async () => {
    await write({
      'svc-a/policy/p.rego': policy('authz', 'lib.jwt'),
      'svc-a/tests/p_test.rego': test('authz', 'authz'),
      'svc-b/policy/p.rego': policy('authz'),
      'svc-b/tests/p_test.rego': test('authz', 'authz'),
      'lib/jwt.rego': policy('lib.jwt'),
      'lib/jwt_test.rego': test('lib.jwt', 'lib.jwt'),
    });
    expect(rootsOf(await scan())).toEqual([
      'lib',
      'svc-a/tests +svc-a/policy +lib',
      'svc-b/tests +svc-b/policy',
    ]);
  });

  it('keeps a folder in when leaving it out by name would take another with it', async () => {
    await write({
      'r/r_test.rego': test('r', 'r.checks'),
      'r/x/sub/s_test.rego': test('s'),
      'r/sub/checks.rego': policy('r.checks'),
    });
    // `--ignore sub` would drop r/sub too, which the tests of r need.
    expect(rootsOf(await scan())).toEqual(['r']);
  });

  it('quotes what a name means to a shell pattern', async () => {
    await write({ 'b/b_test.rego': test('b'), 'b/x[1]/s_test.rego': test('s') });
    expect(rootsOf(await scan())![0]).toBe('b -x[[]1]');
  });

  it('runs build, dist and vendor folders like any other', async () => {
    await write(
      Object.fromEntries(
        ['build', 'dist', 'vendor'].map((name) => [`${name}/x_test.rego`, test(name)]),
      ),
    );
    expect(rootsOf(await scan())).toEqual(['build', 'dist', 'vendor']);
  });

  it('is no pass while a folder it skips holds tests, and names the folder', async () => {
    await write({
      'a_test.rego': test('a'),
      'node_modules/pkg/deep/p_test.rego': test('p'),
      'node_modules/pkg/package.json': '{}',
      '.git/config': '',
      '.cache/plain.rego': policy('plain'),
    });
    const env = await scan();
    expect(env.data?.notRun).toEqual([join(dir, 'node_modules')]);
    expect(env.data).toMatchObject({ allPassed: false, totalFailed: 0 });
    expect(env.warnings?.[0]).toMatch(/ignorePatterns/);
    // opa is told to stay out of them as well: package.json is data to it.
    expect(rootsOf(env)).toEqual(['. -.cache -.git -node_modules']);

    const asked = await scan({ ignorePatterns: ['node_modules'] });
    expect(asked.data?.notRun).toBeUndefined();
    expect(asked.data?.allPassed).toBe(true);
    const { args } = mockRun.mock.lastCall![1];
    expect(args.filter((_, i) => args[i - 1] === '--ignore')).toContain('node_modules');
  });

  it('names a folder too deep to look into, unless a root around it runs it', async () => {
    await write({
      'a/b/c/deep_test.rego': test('deep'),
      'r/r_test.rego': test('r'),
      'r/b/c/deep_test.rego': test('deep'),
    });
    const env = await scan({ maxDepth: 2 });
    expect(rootsOf(env)).toEqual(['r']);
    expect(env.data?.notRun).toEqual([join(dir, 'a', 'b', 'c')]);
    expect(env.data?.allPassed).toBe(false);
  });

  it('leaves out folders matching ignorePatterns', async () => {
    await write({ 'api.generated/g_test.rego': test('g'), 'auth/a_test.rego': test('a') });
    const env = await scan({ ignorePatterns: ['*.generated'] });
    expect(rootsOf(env)).toEqual(['auth']);
    expect(env.data?.allPassed).toBe(true);
  });

  it('loads sharedPaths with every root and makes none of them', async () => {
    await write({
      'a/a_test.rego': test('a', 'lib'),
      'shared/lib.rego': policy('lib'),
      'shared/lib_test.rego': test('lib', 'lib'),
    });
    expect(rootsOf(await scan({ sharedPaths: [join(dir, 'shared')] }))).toEqual(['a +shared']);
  });

  it('does not follow a link back into the scanned folder', async (ctx) => {
    await write({ 'a/a_test.rego': test('a') });
    try {
      await symlink(join(dir, 'a'), join(dir, 'again'), 'junction');
    } catch {
      ctx.skip('links cannot be made here');
    }
    expect(rootsOf(await scan())).toEqual(['a']);
  });

  it('does not look behind a link it was told to leave out', async (ctx) => {
    const outside = await mkdtemp(join(tmpdir(), 'orygn-outside-'));
    try {
      await writeFile(join(outside, 'o_test.rego'), test('o'));
      await write({ 'a/a_test.rego': test('a') });
      try {
        await symlink(outside, join(dir, 'vendor'), 'junction');
      } catch {
        ctx.skip('links cannot be made here');
      }
      expect((await scan()).error?.code).toBe('PATH_NOT_ALLOWED');
      const env = await scan({ ignorePatterns: ['vendor'] });
      expect(rootsOf(env)).toEqual(['a']);
      expect(env.data).toMatchObject({ allPassed: true });
      expect(env.data?.notRun).toBeUndefined();
    } finally {
      await rm(outside, { recursive: true, force: true });
    }
  });

  it('returns INVALID_INPUT when it finds more roots than maxRoots', async () => {
    await write({ 'a/a_test.rego': test('a'), 'b/b_test.rego': test('b') });
    const env = await scan({ maxRoots: 1 });
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(env.error?.message).toContain('more than 1');
    expect(mockRun).not.toHaveBeenCalled();
  });

  it('returns NO_TESTS_FOUND when there are none, and says where it did not look', async () => {
    await write({ 'lib/lib.rego': policy('lib') });
    expect((await scan()).error?.code).toBe('NO_TESTS_FOUND');
    await write({ '.hidden/h_test.rego': test('h') });
    const env = await scan();
    expect(env.error?.code).toBe('NO_TESTS_FOUND');
    expect(env.error?.message).toContain(basename(join(dir, '.hidden')));
    expect(mockRun).not.toHaveBeenCalled();
  });
});

describe('rego_test_multiroot errored records', () => {
  it('aggregates errored separately from passed', async () => {
    // One root, two tests: one passes, one carries `error` and no `fail`.
    mockRun.mockResolvedValueOnce(
      spawnFailure(
        2,
        '',
        JSON.stringify([
          { name: 'test_ok', duration: 1 },
          { name: 'test_conflict', error: { code: 'eval_conflict_error', message: 'x' } },
        ]),
      ),
    );
    const server = makeServer();
    registerRegoTestMultiroot(server, baseConfig);
    const env = await callTool<{
      totalPassed: number;
      totalErrored: number;
      totalTests: number;
      roots: Array<{ passed: number; errored: number }>;
    }>(server, 'rego_test_multiroot', { roots: [{ path: root1() }] });
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    expect(env.data?.totalPassed).toBe(1);
    expect(env.data?.totalErrored).toBe(1);
    expect(env.data?.totalTests).toBe(2);
    expect(env.data?.roots[0]).toMatchObject({ passed: 1, errored: 1 });
  });
});

describe('rego_test_multiroot summary', () => {
  it('is not allPassed when a root has only errored tests, and counts that root', async () => {
    // Neither rootsWithErrors (a root that did not load) nor rootsWithFailures
    // (a failed test) covered it, so both read 0 while tests errored.
    mockRun
      .mockResolvedValueOnce(
        spawnFailure(
          2,
          '',
          JSON.stringify([
            { name: 'test_conflict', error: { code: 'eval_conflict_error', message: 'x' } },
          ]),
        ),
      )
      .mockResolvedValueOnce(spawnSuccess(testRecordsPass()));
    const server = makeServer();
    registerRegoTestMultiroot(server, baseConfig);
    const env = await callTool<MultiRootTestOutput>(server, 'rego_test_multiroot', {
      roots: [{ path: root1() }, { path: root2() }],
    });
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    expect(env.data).toMatchObject({
      allPassed: false,
      rootsWithErrors: 0,
      rootsWithFailures: 0,
      rootsWithErroredTests: 1,
      totalErrored: 1,
    });
  });

  it('is allPassed only when every root passed every test', async () => {
    mockRun
      .mockResolvedValueOnce(spawnSuccess(testRecordsPass()))
      .mockResolvedValueOnce(spawnSuccess(testRecordsPass('data.other')));
    const server = makeServer();
    registerRegoTestMultiroot(server, baseConfig);
    const env = await callTool<MultiRootTestOutput>(server, 'rego_test_multiroot', {
      roots: [{ path: root1() }, { path: root2() }],
    });
    expect(env.data?.allPassed).toBe(true);

    mockRun.mockResolvedValueOnce(
      spawnFailure(2, '', JSON.stringify([{ name: 'todo_test_x', skip: true }])),
    );
    const skipped = await callTool<MultiRootTestOutput>(server, 'rego_test_multiroot', {
      roots: [{ path: root1() }],
    });
    expect(skipped.data?.allPassed).toBe(false);
  });
});

describe('rego_test_multiroot traces', () => {
  const trace = (n: number) =>
    Array.from({ length: n }, (_, i) => ({
      Op: 'Fail',
      Node: { index: 0, terms: { type: 'var', value: 'x'.repeat(40) } },
      Location: { file: '/w/p_test.rego', row: i, col: 1 },
      QueryID: 1,
      ParentID: 0,
    }));

  it('traces the failing tests of a root', async () => {
    const records = (n: number) =>
      JSON.stringify([
        { name: 'test_ok', duration: 1 },
        { name: 'test_bad', fail: true, duration: 1, ...(n > 0 ? { trace: trace(n) } : {}) },
      ]);
    mockRun
      .mockResolvedValueOnce(spawnFailure(2, '', records(0)))
      .mockResolvedValueOnce(spawnFailure(2, '', records(3)));
    const server = makeServer();
    registerRegoTestMultiroot(server, baseConfig);
    const env = await callTool<MultiRootTestOutput>(server, 'rego_test_multiroot', {
      roots: [{ path: root1() }],
    });
    const [bad, ok] = env.data!.roots[0]!.results;
    expect(ok!.trace).toBeUndefined();
    expect(bad!.trace).toHaveLength(3);
    expect(env.data?.tracesOmitted).toBeUndefined();
  });

  it('over the response cap gives up traces, not the results', async () => {
    // Each failing trace is about 4 KB; the cap holds the records and one or two.
    mockRun.mockResolvedValue(
      spawnFailure(
        2,
        '',
        JSON.stringify([
          { name: 'test_a', fail: true, duration: 1, trace: trace(60) },
          { name: 'test_b', fail: true, duration: 1, trace: trace(60) },
          { name: 'test_c', fail: true, duration: 1, trace: trace(60) },
        ]),
      ),
    );
    const server = makeServer();
    registerRegoTestMultiroot(server, { ...baseConfig, maxResponseBytes: 9_000 });
    const env = await callTool<MultiRootTestOutput>(server, 'rego_test_multiroot', {
      roots: [{ path: root1() }],
      verbose: true,
    });
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    expect(env.data?.totalFailed).toBe(3);
    const traced = env.data!.roots[0]!.results.filter((r) => r.trace !== undefined).length;
    expect(traced).toBeGreaterThan(0);
    expect(traced).toBeLessThan(3);
    expect(env.data?.tracesOmitted).toBe(3 - traced);
  });
});
