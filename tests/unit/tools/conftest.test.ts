/**
 * Unit tests for the four conftest_* tool handlers.
 *
 * runBinary is mocked so no real conftest binary is required. Tests verify:
 *   - happy-path argv construction and output parsing
 *   - exit-code mapping (0 = pass; 1 and 2 = failures when results are present;
 *     no results on stdout = command error)
 *   - summary field arithmetic across multi-file results
 *   - all INVALID_INPUT mutual-exclusion guards
 *   - path validation (PATH_NOT_ALLOWED, PATH_NOT_FOUND)
 *   - subprocess failure mapping (CONFTEST_NOT_FOUND, TIMEOUT, CANCELLED)
 *   - inline config and inline policy flows
 *   - conftest_pull does NOT require policy dir to exist
 *   - conftest_push DOES require policy dir to exist
 */
import { spawnSync } from 'node:child_process';
import { chmod, mkdir, mkdtemp, readdir, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import {
  baseConfig,
  callTool,
  fixturePath,
  fixturesDir,
  makeServer,
  okSpawn,
  spawnFailure,
  spawnSuccess,
  spawnTimedOut,
  spawnUnreachable,
} from './_helpers.js';

// The runs that ask conftest and opa what they are get their answers apart,
// so that a test queues only what conftest says of the policies.
const { mockRun, mockAsk } = vi.hoisted(() => ({
  mockRun: vi.fn<typeof runBinary>(),
  mockAsk: vi.fn<typeof runBinary>(),
}));
vi.mock('../../../src/lib/subprocess.js', () => ({
  runBinary: (binary: string, opts: SpawnOptions) =>
    ['--version', 'capabilities'].includes(opts.args[0]!)
      ? mockAsk(binary, opts)
      : mockRun(binary, opts),
}));

import type { runBinary, SpawnOptions } from '../../../src/lib/subprocess.js';
import { resetCapabilitiesCache } from '../../../src/lib/conftest-capabilities.js';

import { registerConftestTools } from '../../../src/tools/conftest/index.js';
import type { ConftestTestOutput } from '../../../src/tools/conftest/test.js';
import type { ConftestVerifyOutput } from '../../../src/tools/conftest/verify.js';
import type { ConftestPullOutput } from '../../../src/tools/conftest/pull.js';
import type { ConftestPushOutput } from '../../../src/tools/conftest/push.js';
import type { ConftestFileResult } from '../../../src/lib/conftest-cli.js';

// ─── Fixtures ─────────────────────────────────────────────────────────────────

const policyDir = fixturePath('conftest', 'policy');
const passingConfig = fixturePath('conftest', 'configs', 'passing.yaml');
const failingConfig = fixturePath('conftest', 'configs', 'failing.yaml');

function makeFileResult(overrides: Partial<ConftestFileResult> = {}): ConftestFileResult {
  return {
    filename: '/config.yaml',
    namespace: 'main',
    successes: 1,
    failures: [],
    warnings: [],
    skipped: [],
    exceptions: [],
    ...overrides,
  };
}

/**
 * Serialize results the way conftest prints them: every array is
 * `omitempty`, so an empty one is absent from the JSON entirely. Mocked
 * output that carried `failures: []` matched the type definitions and not the
 * binary, which is how a wrapper that threw on every clean run stayed green.
 */
function conftestJson(results: ConftestFileResult[]): string {
  return JSON.stringify(
    results.map((r) => {
      const out: Record<string, unknown> = { ...r };
      for (const key of ['failures', 'warnings', 'skipped', 'exceptions'] as const) {
        if (r[key].length === 0) delete out[key];
      }
      return out;
    }),
  );
}

const spawnAborted = () => ({
  ...okSpawn,
  exitCode: null,
  aborted: true,
  stderr: '',
});

const CAPABILITIES = JSON.stringify({ builtins: [{ name: 'count' }], features: ['rego_v1'] });

beforeEach(() => {
  mockRun.mockReset();
  mockAsk.mockReset();
  resetCapabilitiesCache();
  mockAsk.mockImplementation((_binary, { args }) =>
    Promise.resolve(
      spawnSuccess(args[0] === '--version' ? 'Conftest: 0.71.1\nOPA: 1.21.1\n' : CAPABILITIES),
    ),
  );
});

afterEach(() => {
  vi.restoreAllMocks();
});

// ─── conftest_test ────────────────────────────────────────────────────────────

describe('conftest_test', () => {
  // ── Happy paths ─────────────────────────────────────────────────────────────

  it('returns ok=true, passed=true on exit 0 with all-pass results', async () => {
    const results: ConftestFileResult[] = [
      makeFileResult({ filename: passingConfig, successes: 3 }),
    ];
    mockRun.mockResolvedValueOnce(spawnSuccess(conftestJson(results)));

    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool<ConftestTestOutput>(server, 'conftest_test', {
      policy: policyDir,
      files: [passingConfig],
    });

    expect(env.ok).toBe(true);
    expect(env.data?.passed).toBe(true);
    expect(env.data?.results).toHaveLength(1);
    expect(env.data?.summary.passed).toBe(1);
    expect(env.data?.summary.failed).toBe(0);
  });

  it('counts passing rules that conftest v1 lists instead of counting', async () => {
    // Conftest's v1 plan (discussion #1319) turns `successes` from a number
    // into a list of results. Read as zero, every passing run looked like one
    // that evaluated no rule.
    mockRun.mockResolvedValueOnce(
      spawnSuccess(
        JSON.stringify([
          {
            filename: passingConfig,
            namespace: 'main',
            successes: [{ msg: 'deny' }, { msg: 'warn' }],
          },
        ]),
      ),
    );

    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool<ConftestTestOutput>(server, 'conftest_test', {
      policy: policyDir,
      files: [passingConfig],
    });

    expect(env.ok).toBe(true);
    expect(env.data?.passed).toBe(true);
    expect(env.data?.nothingEvaluated).toBeUndefined();
    expect(env.data?.summary.successes).toBe(2);
  });

  it.each([
    ['a string', '"3"'],
    ['a negative number', '-1'],
    ['an object', '{"n":3}'],
  ])('counts no passing rules when successes is %s', async (_name, value) => {
    mockRun.mockResolvedValueOnce(
      spawnSuccess(`[{"filename":"deploy.yaml","namespace":"main","successes":${value}}]`),
    );
    mockRun.mockResolvedValueOnce(spawnSuccess('[]', ''));
    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool<ConftestTestOutput>(server, 'conftest_test', {
      policy: policyDir,
      files: [passingConfig],
    });
    expect(env.data?.summary.successes).toBe(0);
    expect(env.data?.passed).toBe(false);
  });

  it('forwards parser to conftest as --parser', async () => {
    const results: ConftestFileResult[] = [makeFileResult({ filename: passingConfig })];
    mockRun.mockResolvedValueOnce(spawnSuccess(conftestJson(results)));

    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool<ConftestTestOutput>(server, 'conftest_test', {
      policy: policyDir,
      files: [passingConfig],
      parser: 'json',
    });

    expect(env.ok).toBe(true);
    const { args } = mockRun.mock.calls[0]![1];
    expect(args).toContain('--parser');
    expect(args[args.indexOf('--parser') + 1]).toBe('json');
  });

  it('returns ok=true, passed=false on exit 1 (policy failures)', async () => {
    const results: ConftestFileResult[] = [
      makeFileResult({
        filename: failingConfig,
        failures: [{ msg: 'Container must not run as root' }],
      }),
    ];
    mockRun.mockResolvedValueOnce({
      ...okSpawn,
      exitCode: 1,
      stdout: JSON.stringify(results),
    });

    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool<ConftestTestOutput>(server, 'conftest_test', {
      policy: policyDir,
      files: [failingConfig],
    });

    expect(env.ok).toBe(true);
    expect(env.data?.passed).toBe(false);
    expect(env.data?.results[0]?.failures).toHaveLength(1);
    expect(env.data?.summary.failed).toBe(1);
    expect(env.data?.summary.passed).toBe(0);
  });

  it('returns ok=true, passed=false on exit 2 (a denial under --fail-on-warn)', async () => {
    // conftest 0.69.0 exits 2 when failures and warnings coincide under
    // --fail-on-warn, with the full results on stdout. That is a denial to
    // report, not a broken tool.
    const results: ConftestFileResult[] = [
      makeFileResult({
        filename: failingConfig,
        failures: [{ msg: 'Container must not run as root' }],
        warnings: [{ msg: 'Missing resource limits' }],
      }),
    ];
    mockRun.mockResolvedValueOnce({ ...okSpawn, exitCode: 2, stdout: JSON.stringify(results) });

    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool<ConftestTestOutput>(server, 'conftest_test', {
      policy: policyDir,
      files: [failingConfig],
      failOnWarn: true,
    });

    expect(env.ok).toBe(true);
    expect(env.data?.passed).toBe(false);
    expect(env.data?.summary.failed).toBe(1);
    expect(env.data?.summary.warnings).toBe(1);
  });

  it('counts warnings correctly in summary', async () => {
    const results: ConftestFileResult[] = [
      makeFileResult({
        warnings: [{ msg: 'No resource limits set' }, { msg: 'Image tag is latest' }],
      }),
    ];
    mockRun.mockResolvedValueOnce(spawnSuccess(conftestJson(results)));

    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool<ConftestTestOutput>(server, 'conftest_test', {
      policy: policyDir,
      files: [passingConfig],
    });

    expect(env.ok).toBe(true);
    expect(env.data?.summary.warnings).toBe(2);
  });

  it('computes correct summary for mixed multi-file results', async () => {
    // File 1: 2 failures, 1 warning, 1 skipped
    // File 2: 0 failures, 0 warnings
    // File 3: 1 failure
    // Expected: passed=1, failed=2, warnings=1, skipped=1
    const results: ConftestFileResult[] = [
      makeFileResult({
        filename: failingConfig,
        failures: [{ msg: 'fail1' }, { msg: 'fail2' }],
        warnings: [{ msg: 'warn1' }],
        skipped: [{ msg: 'skip1' }],
      }),
      makeFileResult({ filename: passingConfig, successes: 5 }),
      makeFileResult({
        filename: fixturePath('conftest', 'configs', 'other.yaml'),
        failures: [{ msg: 'fail3' }],
      }),
    ];
    mockRun.mockResolvedValueOnce({
      ...okSpawn,
      exitCode: 1,
      stdout: JSON.stringify(results),
    });

    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool<ConftestTestOutput>(server, 'conftest_test', {
      policy: policyDir,
      files: [passingConfig],
    });

    expect(env.data?.summary.passed).toBe(1);
    expect(env.data?.summary.failed).toBe(2);
    expect(env.data?.summary.warnings).toBe(1);
    expect(env.data?.summary.skipped).toBe(1);
  });

  it('accepts inlineConfig and returns ok=true', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(conftestJson([makeFileResult()])));

    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool<ConftestTestOutput>(server, 'conftest_test', {
      policy: policyDir,
      inlineConfig: 'apiVersion: v1\nkind: Pod',
    });

    expect(env.ok).toBe(true);
    expect(env.data?.passed).toBe(true);
  });

  it('accepts inlineConfig with inlinePolicy and returns ok=true', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(conftestJson([makeFileResult()])));

    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool<ConftestTestOutput>(server, 'conftest_test', {
      inlineConfig: 'foo: bar',
      inlinePolicy: 'package main\ndeny[msg] { false; msg := "no" }',
    });

    expect(env.ok).toBe(true);
  });

  it('passes --policy and files correctly for disk-based inputs', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(conftestJson([])));

    const server = makeServer();
    registerConftestTools(server, baseConfig);
    await callTool(server, 'conftest_test', {
      files: [passingConfig],
      policy: policyDir,
    });

    const args = mockRun.mock.calls[0]![1].args;
    expect(args).toContain('test');
    expect(args).toContain('--output=json');
    expect(args).toContain('--no-color');
    expect(args).toContain('--policy');
    expect(args).toContain(policyDir);
    expect(args).toContain(passingConfig);
  });

  it('uses config.conftestBinary as the binary name', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(conftestJson([])));

    const cfg = { ...baseConfig, conftestBinary: '/usr/local/bin/conftest' };
    const server = makeServer();
    registerConftestTools(server, cfg);
    await callTool(server, 'conftest_test', {
      policy: policyDir,
      files: [passingConfig],
    });

    expect(mockRun).toHaveBeenCalledWith('/usr/local/bin/conftest', expect.any(Object));
  });

  it('returns an empty summary, and no pass, when results array is empty', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(conftestJson([])));
    mockRun.mockResolvedValueOnce(spawnSuccess(conftestJson([])));

    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool<ConftestTestOutput>(server, 'conftest_test', {
      policy: policyDir,
      files: [passingConfig],
    });

    expect(env.ok).toBe(true);
    expect(env.data?.passed).toBe(false);
    expect(env.data?.nothingEvaluated).toBe(true);
    expect(env.data?.summary).toEqual({
      passed: 0,
      unchecked: 0,
      failed: 0,
      warnings: 0,
      skipped: 0,
      successes: 0,
      failures: 0,
    });
  });

  it('reports a run that evaluated no rule as not passed, naming the namespaces with rules', async () => {
    // conftest 0.71 on a policy in `package k8s` run without --namespace: one
    // entry per file, 0 tests, exit 0.
    mockRun.mockResolvedValueOnce(
      spawnSuccess('[{"filename":"deploy.yaml","namespace":"main","successes":0}]'),
    );
    mockRun.mockResolvedValueOnce(
      spawnSuccess(
        conftestJson([
          makeFileResult({
            filename: 'deploy.yaml',
            namespace: 'k8s',
            successes: 0,
            failures: [{ msg: 'privileged' }],
          }),
          makeFileResult({ filename: 'deploy.yaml', namespace: 'main', successes: 0 }),
        ]),
        '',
      ),
    );

    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool<ConftestTestOutput>(server, 'conftest_test', {
      policy: policyDir,
      files: [passingConfig],
    });

    expect(env.ok).toBe(true);
    expect(env.data?.passed).toBe(false);
    expect(env.data?.nothingEvaluated).toBe(true);
    expect(env.data?.namespacesWithRules).toEqual(['k8s']);
    expect(env.data?.summary.passed).toBe(0);
    expect(env.data?.summary.unchecked).toBe(1);
    expect(env.data?.notChecked).toEqual([
      expect.stringMatching(
        /No rule was evaluated in namespace `main`.*Namespaces with rules: k8s/,
      ),
    ]);
    expect(mockRun.mock.calls[1]![1].args).toContain('--all-namespaces');
  });

  it('does not look for other namespaces when every namespace was already tested', async () => {
    mockRun.mockResolvedValueOnce(
      spawnSuccess('[{"filename":"deploy.yaml","namespace":"main","successes":0}]'),
    );
    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool<ConftestTestOutput>(server, 'conftest_test', {
      policy: policyDir,
      files: [passingConfig],
      allNamespaces: true,
    });
    expect(env.data?.passed).toBe(false);
    expect(env.data?.nothingEvaluated).toBe(true);
    expect(env.data?.notChecked).toEqual([expect.stringMatching(/in any namespace/)]);
    expect(mockRun).toHaveBeenCalledTimes(1);
  });

  // ── Mutual exclusion guards ─────────────────────────────────────────────────

  it('summarises real output that carries no array fields', async () => {
    // Exactly what conftest 0.69 prints for a clean file.
    mockRun.mockResolvedValueOnce(
      spawnSuccess('[{"filename":"cfg/good.yaml","namespace":"main","successes":2}]'),
    );
    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool<ConftestTestOutput>(server, 'conftest_test', {
      policy: policyDir,
      files: [passingConfig],
    });
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    expect(env.data?.results[0]).toMatchObject({
      filename: 'cfg/good.yaml',
      successes: 2,
      failures: [],
      warnings: [],
      skipped: [],
      exceptions: [],
    });
    expect(env.data?.summary).toEqual({
      passed: 1,
      unchecked: 0,
      failed: 0,
      warnings: 0,
      skipped: 0,
      successes: 2,
      failures: 0,
    });
  });

  it('counts a file once across namespaces', async () => {
    mockRun.mockResolvedValueOnce(
      spawnFailure(
        1,
        '',
        conftestJson([
          makeFileResult({ filename: 'a.yaml', namespace: 'main', successes: 1 }),
          makeFileResult({
            filename: 'a.yaml',
            namespace: 'extra',
            successes: 0,
            failures: [{ msg: 'no' }],
          }),
          makeFileResult({ filename: 'b.yaml', namespace: 'main', successes: 1 }),
          makeFileResult({ filename: 'b.yaml', namespace: 'extra', successes: 1 }),
        ]),
      ),
    );
    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool<ConftestTestOutput>(server, 'conftest_test', {
      policy: policyDir,
      files: [passingConfig],
      allNamespaces: true,
    });
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    expect(env.data?.passed).toBe(false);
    expect(env.data?.summary).toMatchObject({ passed: 1, failed: 1, failures: 1, successes: 3 });
  });

  it('keeps exception messages as messages', async () => {
    mockRun.mockResolvedValueOnce(
      spawnSuccess(
        '[{"filename":"x.yaml","namespace":"main","successes":1,"exceptions":[{"msg":"data.main.exception"}]}]',
      ),
    );
    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool<ConftestTestOutput>(server, 'conftest_test', {
      policy: policyDir,
      files: [passingConfig],
    });
    expect(env.data?.results[0]?.exceptions[0]?.msg).toBe('data.main.exception');
  });

  it('rejects an inlineConfigParser outside the closed set before running conftest', async () => {
    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool(server, 'conftest_test', {
      policy: policyDir,
      inlineConfig: 'kind: Good',
      inlineConfigParser: '../../../escaped',
    });
    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(env.error?.message).toMatch(/inlineConfigParser/);
    expect(mockRun).not.toHaveBeenCalled();
  });

  it('rejects a parser outside the closed set before running conftest', async () => {
    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool(server, 'conftest_test', {
      policy: policyDir,
      files: [passingConfig],
      parser: 'yaml; rm -rf /',
    });
    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(mockRun).not.toHaveBeenCalled();
  });

  it('rejects calls with neither files nor inlineConfig', async () => {
    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool(server, 'conftest_test', { policy: policyDir });
    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(env.error?.message).toMatch(/inlineConfig/);
  });

  it('rejects calls with both files and inlineConfig', async () => {
    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool(server, 'conftest_test', {
      policy: policyDir,
      files: [passingConfig],
      inlineConfig: 'foo: bar',
    });
    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(env.error?.message).toMatch(/mutually exclusive/);
  });

  it('rejects calls with both policy and inlinePolicy', async () => {
    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool(server, 'conftest_test', {
      files: [passingConfig],
      policy: policyDir,
      inlinePolicy: 'package main',
    });
    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(env.error?.message).toMatch(/mutually exclusive/);
  });

  // ── Path validation ─────────────────────────────────────────────────────────

  it('rejects files outside allowed roots', async () => {
    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool(server, 'conftest_test', {
      policy: policyDir,
      files: ['/etc/config.yaml'],
    });
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
  });

  it('rejects files that do not exist inside allowed root', async () => {
    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool(server, 'conftest_test', {
      policy: policyDir,
      files: [fixturePath('conftest', 'configs', 'does-not-exist.yaml')],
    });
    expect(env.error?.code).toBe('PATH_NOT_FOUND');
  });

  it('rejects policy path outside allowed roots', async () => {
    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool(server, 'conftest_test', {
      files: [passingConfig],
      policy: '/etc/opa/policy',
    });
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
  });

  it('rejects policy path that does not exist inside allowed root', async () => {
    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool(server, 'conftest_test', {
      files: [passingConfig],
      policy: fixturePath('conftest', 'nonexistent-policy'),
    });
    expect(env.error?.code).toBe('PATH_NOT_FOUND');
  });

  it('rejects data paths outside allowed roots', async () => {
    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool(server, 'conftest_test', {
      policy: policyDir,
      files: [passingConfig],
      data: ['/etc/data'],
    });
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
  });

  it('accepts fixture files inside allowed root', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(conftestJson([makeFileResult()])));

    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool<ConftestTestOutput>(server, 'conftest_test', {
      files: [passingConfig],
      policy: policyDir,
    });

    expect(env.ok).toBe(true);
  });

  // ── Subprocess failure mapping ──────────────────────────────────────────────

  it('maps missing conftest binary to CONFTEST_NOT_FOUND', async () => {
    mockRun.mockResolvedValueOnce(spawnUnreachable());

    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool(server, 'conftest_test', {
      policy: policyDir,
      files: [passingConfig],
    });

    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('CONFTEST_NOT_FOUND');
    expect(env.error?.hint).toMatch(/CONFTEST_BINARY/i);
  });

  it('maps timeout to TIMEOUT', async () => {
    mockRun.mockResolvedValueOnce(spawnTimedOut());

    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool(server, 'conftest_test', {
      policy: policyDir,
      files: [passingConfig],
    });

    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('TIMEOUT');
  });

  it('maps aborted signal to CANCELLED', async () => {
    mockRun.mockResolvedValueOnce(spawnAborted());

    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool(server, 'conftest_test', {
      policy: policyDir,
      files: [passingConfig],
    });

    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('CANCELLED');
  });

  it('maps a non-zero exit with no results on stdout to UNKNOWN_ERROR', async () => {
    mockRun.mockResolvedValueOnce(spawnFailure(2, 'policy directory not found'));

    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool(server, 'conftest_test', {
      policy: policyDir,
      files: [passingConfig],
    });

    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('UNKNOWN_ERROR');
    expect(env.error?.message).toMatch(/exit code 2/);
  });

  // conftest 0.71.1's words for a policy folder with no .rego in it, and for
  // a file it cannot parse; both used to come back as UNKNOWN_ERROR.
  it('reports an empty policy folder and an unparseable file as INVALID_INPUT', async () => {
    const server = makeServer();
    registerConftestTools(server, baseConfig);
    mockRun.mockResolvedValueOnce(
      spawnFailure(1, 'Error: running test: load: loading policies: no policies found in [policy]'),
    );
    const empty = await callTool(server, 'conftest_test', {
      policy: policyDir,
      files: [passingConfig],
    });
    expect(empty.error?.code).toBe('INVALID_INPUT');
    expect(empty.error?.hint).toContain('no .rego files');

    mockRun.mockResolvedValueOnce(
      spawnFailure(
        1,
        "Error: running test: parse configurations: parser unmarshal: unmarshal json: invalid character 'b' looking for beginning of object key string, path: bad.json",
      ),
    );
    const unparsed = await callTool(server, 'conftest_test', {
      policy: policyDir,
      files: [passingConfig],
    });
    expect(unparsed.error?.code).toBe('INVALID_INPUT');
  });

  it('says a parser is newer than the conftest it runs', async () => {
    // What conftest 0.70.1 prints for the parser 0.71 added.
    mockRun.mockResolvedValueOnce(
      spawnFailure(
        1,
        'Error: running test: parse configurations: new parser: unknown parser: codeowners, path: CODEOWNERS',
      ),
    );
    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool(server, 'conftest_test', {
      inlineConfig: '* @org/team\n',
      inlineConfigParser: 'codeowners',
      inlinePolicy: 'package main\n',
    });
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(env.error?.hint).toMatch(/codeowners parser; it needs conftest 0\.71/);
    // The inline file is named the way conftest also recognises it.
    expect(mockRun.mock.calls[0]![1].args.some((a) => /CODEOWNERS$/.test(a))).toBe(true);
  });

  it('calls a policy that does not compile INVALID_REGO, and points pre-1.0 Rego at v0Compatible', async () => {
    const v0Error =
      'Error: running test: load: loading policies: 1 error occurred during loading:\npolicy\\p.rego:3: rego_parse_error: `if` keyword is required before rule body';
    mockRun.mockResolvedValue(spawnFailure(1, v0Error));
    const server = makeServer();
    registerConftestTools(server, baseConfig);

    const plain = await callTool(server, 'conftest_test', {
      policy: policyDir,
      files: [passingConfig],
    });
    expect(plain.error?.code).toBe('INVALID_REGO');
    expect(plain.error?.hint).toMatch(/v0Compatible/);

    // Already reading v0: the syntax is simply wrong, so no v0 advice.
    const asV0 = await callTool(server, 'conftest_test', {
      policy: policyDir,
      files: [passingConfig],
      v0Compatible: true,
    });
    expect(asV0.error?.code).toBe('INVALID_REGO');
    expect(asV0.error?.hint).not.toMatch(/v0Compatible/);

    mockRun.mockResolvedValue(
      spawnFailure(1, 'policy\\p.rego:4: rego_unsafe_var_error: var x is unsafe'),
    );
    const unsafe = await callTool(server, 'conftest_test', {
      policy: policyDir,
      files: [passingConfig],
    });
    expect(unsafe.error?.code).toBe('INVALID_REGO');
    expect(unsafe.error?.hint).not.toMatch(/v0Compatible/);

    // A pre-1.0 policy in the future.keywords style fails only on a built-in
    // v1 removed, which v0Compatible also fixes.
    mockRun.mockResolvedValue(
      spawnFailure(
        1,
        'policy\\main.rego:7: rego_type_error: deprecated built-in function calls in expression: re_match',
      ),
    );
    const removed = await callTool(server, 'conftest_test', {
      policy: policyDir,
      files: [passingConfig],
    });
    expect(removed.error?.code).toBe('INVALID_REGO');
    expect(removed.error?.hint).toMatch(/v0Compatible/);
  });

  it('calls a policy that fails while running EVAL_ERROR, as rego_eval does', async () => {
    mockRun.mockResolvedValueOnce(
      spawnFailure(
        1,
        'Error: running test: query rule: evaluating policy: policy\\main.rego:4: eval_conflict_error: complete rules must not produce multiple outputs',
      ),
    );
    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool(server, 'conftest_test', {
      policy: policyDir,
      files: [passingConfig],
    });
    expect(env.error?.code).toBe('EVAL_ERROR');
    expect(env.error?.message).toMatch(/eval_conflict_error/);
  });

  it('maps unparseable JSON stdout to UNKNOWN_ERROR', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess('not json at all'));

    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool(server, 'conftest_test', {
      policy: policyDir,
      files: [passingConfig],
    });

    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('UNKNOWN_ERROR');
  });

  it('maps stdout that is valid JSON but not an array to UNKNOWN_ERROR', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess('{"unexpectedObject": true}'));

    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool(server, 'conftest_test', {
      policy: policyDir,
      files: [passingConfig],
    });

    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('UNKNOWN_ERROR');
  });
});

// ─── conftest_verify ──────────────────────────────────────────────────────────

describe('conftest_verify', () => {
  it('reports NO_TESTS_FOUND when conftest prints null', async () => {
    // conftest verify prints the literal `null` and exits 0 when the policy
    // directory has no test rules.
    mockRun.mockResolvedValueOnce(spawnSuccess('null'));
    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool(server, 'conftest_verify', { policy: policyDir });
    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('NO_TESTS_FOUND');
  });

  it('counts a test file once when conftest emits one entry per rule', async () => {
    // Real shape: one entry per passing rule and one per failing rule, all
    // naming the same file with an empty namespace.
    mockRun.mockResolvedValueOnce(
      spawnFailure(
        1,
        '',
        '[{"filename":"policy/main_test.rego","namespace":"","successes":0,"failures":[{"msg":"data.main.test_that_fails"}]},' +
          '{"filename":"policy/main_test.rego","namespace":"","successes":1}]',
      ),
    );
    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool<ConftestVerifyOutput>(server, 'conftest_verify', {
      policy: policyDir,
    });
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    expect(env.data?.passed).toBe(false);
    expect(env.data?.summary).toEqual({ passed: 0, failed: 1, totalPassed: 1, totalFailed: 1 });
  });

  // ── Happy paths ─────────────────────────────────────────────────────────────

  it('returns ok=true, passed=true on exit 0 with all-passing tests', async () => {
    const results: ConftestFileResult[] = [
      makeFileResult({ filename: 'main_test.rego', successes: 5 }),
    ];
    mockRun.mockResolvedValueOnce(spawnSuccess(conftestJson(results)));

    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool<ConftestVerifyOutput>(server, 'conftest_verify', {
      policy: policyDir,
    });

    expect(env.ok).toBe(true);
    expect(env.data?.passed).toBe(true);
    expect(env.data?.summary.passed).toBe(1);
    expect(env.data?.summary.failed).toBe(0);
    expect(env.data?.summary.totalPassed).toBe(5);
    expect(env.data?.summary.totalFailed).toBe(0);
  });

  it('returns ok=true, passed=false on exit 1 (test failures)', async () => {
    const results: ConftestFileResult[] = [
      makeFileResult({
        filename: 'main_test.rego',
        successes: 3,
        failures: [{ msg: 'test_deny_root_user failed' }, { msg: 'test_deny_latest_tag failed' }],
      }),
    ];
    mockRun.mockResolvedValueOnce({
      ...okSpawn,
      exitCode: 1,
      stdout: JSON.stringify(results),
    });

    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool<ConftestVerifyOutput>(server, 'conftest_verify', {
      policy: policyDir,
    });

    expect(env.ok).toBe(true);
    expect(env.data?.passed).toBe(false);
    expect(env.data?.summary.totalPassed).toBe(3);
    expect(env.data?.summary.totalFailed).toBe(2);
  });

  it('sums totalPassed/totalFailed correctly across multiple test files', async () => {
    // Two test files: first passes 4, second passes 2 with 1 failure
    const results: ConftestFileResult[] = [
      makeFileResult({ filename: 'a_test.rego', successes: 4, failures: [] }),
      makeFileResult({
        filename: 'b_test.rego',
        successes: 2,
        failures: [{ msg: 'test_something failed' }],
      }),
    ];
    mockRun.mockResolvedValueOnce({
      ...okSpawn,
      exitCode: 1,
      stdout: JSON.stringify(results),
    });

    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool<ConftestVerifyOutput>(server, 'conftest_verify', {
      policy: policyDir,
    });

    expect(env.data?.summary.passed).toBe(1);
    expect(env.data?.summary.failed).toBe(1);
    expect(env.data?.summary.totalPassed).toBe(6);
    expect(env.data?.summary.totalFailed).toBe(1);
  });

  it('builds correct argv with policy, namespace, and data', async () => {
    const dataDir = fixturePath('conftest', 'policy');
    mockRun.mockResolvedValueOnce(spawnSuccess(conftestJson([])));

    const server = makeServer();
    registerConftestTools(server, baseConfig);
    await callTool(server, 'conftest_verify', {
      policy: policyDir,
      namespace: 'kubernetes',
      data: [dataDir],
    });

    const args = mockRun.mock.calls[0]![1].args;
    expect(args[0]).toBe('verify');
    expect(args).toContain('--output=json');
    expect(args).toContain('--no-color');
    expect(args).toContain('--policy');
    expect(args).toContain(policyDir);
    expect(args).toContain('--namespace');
    expect(args).toContain('kubernetes');
    expect(args).toContain('--data');
    expect(args).toContain(dataDir);
  });

  // ── Path validation ─────────────────────────────────────────────────────────

  it('rejects policy path outside allowed roots', async () => {
    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool(server, 'conftest_verify', { policy: '/etc/policies' });
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
  });

  it('rejects policy path that does not exist inside allowed root', async () => {
    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool(server, 'conftest_verify', {
      policy: fixturePath('conftest', 'nonexistent'),
    });
    expect(env.error?.code).toBe('PATH_NOT_FOUND');
  });

  it('rejects data paths outside allowed roots', async () => {
    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool(server, 'conftest_verify', {
      policy: policyDir,
      data: ['/outside/data'],
    });
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
  });

  // ── Subprocess failure mapping ──────────────────────────────────────────────

  it('maps missing binary to CONFTEST_NOT_FOUND', async () => {
    mockRun.mockResolvedValueOnce(spawnUnreachable());

    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool(server, 'conftest_verify', { policy: policyDir });

    expect(env.error?.code).toBe('CONFTEST_NOT_FOUND');
    expect(env.error?.hint).toMatch(/conftest/i);
  });

  it('maps timeout to TIMEOUT', async () => {
    mockRun.mockResolvedValueOnce(spawnTimedOut());

    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool(server, 'conftest_verify', { policy: policyDir });

    expect(env.error?.code).toBe('TIMEOUT');
  });

  it('maps aborted signal to CANCELLED', async () => {
    mockRun.mockResolvedValueOnce(spawnAborted());

    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool(server, 'conftest_verify', { policy: policyDir });

    expect(env.error?.code).toBe('CANCELLED');
  });

  it('maps a non-zero exit with no results on stdout to UNKNOWN_ERROR', async () => {
    mockRun.mockResolvedValueOnce(spawnFailure(2, 'no test files found'));

    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool(server, 'conftest_verify', { policy: policyDir });

    expect(env.error?.code).toBe('UNKNOWN_ERROR');
    expect(env.error?.message).toMatch(/exit code 2/);
  });

  it('maps unparseable stdout to UNKNOWN_ERROR', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess('not json'));

    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool(server, 'conftest_verify', { policy: policyDir });

    expect(env.error?.code).toBe('UNKNOWN_ERROR');
  });

  // conftest's default is `policy` in the directory it runs in. Left to
  // conftest, that folder was loaded without being checked against the roots.
  it('looks for the default policy folder in the allowed roots only', async () => {
    const server = makeServer();
    registerConftestTools(server, baseConfig);
    for (const tool of ['conftest_verify', 'conftest_test'] as const) {
      const args = tool === 'conftest_test' ? { files: [passingConfig] } : {};
      const env = await callTool(server, tool, args);
      expect(env.error?.code, tool).toBe('PATH_NOT_FOUND');
      expect(env.error?.message, tool).toMatch(/hold no `policy` folder/);
    }
    expect(mockRun).not.toHaveBeenCalled();
  });

  it('says so when the default policy folder is inside the roots but missing', async () => {
    const server = makeServer();
    registerConftestTools(server, {
      ...baseConfig,
      allowedPaths: [...baseConfig.allowedPaths, process.cwd()],
    });
    const env = await callTool(server, 'conftest_verify', {});
    expect(env.error?.code).toBe('PATH_NOT_FOUND');
    expect(env.error?.message).toMatch(/No policy was given/);
    expect(mockRun).not.toHaveBeenCalled();
  });
});

// ─── conftest file-reading built-ins ─────────────────────────────────────────

describe('conftest parse_config_file guard', () => {
  // parse_config_file joins its argument onto the policy's folder, so `..`
  // reads any file on the drive, outside every allowed root.
  const reader =
    'package main\n\ndeny contains msg if {\n  x := parse_config_file("../../.docker/config.json")\n  msg := json.marshal(x)\n}\n';

  afterEach(() => {
    delete process.env['OPA_MCP_CONFTEST_FILE_READS'];
  });

  /** What conftest prints when its compiler does not know the built-in. */
  const undefinedFunction = (file: string, name: string) =>
    spawnFailure(
      1,
      `Error: running test: load: loading policies: get compiler: 1 error occurred: ${file}:4: rego_type_error: undefined function ${name}`,
    );

  /** No `opa` that knows the OPA inside conftest, so nothing to compile with. */
  const withoutCapabilities = () =>
    mockAsk.mockImplementation((_binary, { args }) =>
      Promise.resolve(
        args[0] === '--version'
          ? spawnSuccess('Conftest: 0.99.0\nOPA: 1.99.0\n')
          : spawnFailure(1, 'Error: no capabilities version found v1.99.0'),
      ),
    );

  it("compiles policies with the capabilities of conftest's own OPA", async () => {
    let passed: unknown;
    mockRun.mockImplementation(async (_binary, { args }) => {
      passed = JSON.parse(await readFile(args[args.indexOf('--capabilities') + 1]!, 'utf8'));
      return spawnSuccess(conftestJson([makeFileResult()]));
    });
    mockAsk.mockImplementation((_binary, { args }) =>
      Promise.resolve(
        spawnSuccess(
          args[0] === '--version'
            ? 'Conftest: 0.71.1\nOPA: 1.21.1\n'
            : JSON.stringify({ builtins: [{ name: 'count' }, { name: 'parse_config' }], x: 1 }),
        ),
      ),
    );
    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const call = { files: [passingConfig], policy: policyDir };
    await callTool(server, 'conftest_test', call);

    expect(passed).toEqual({ builtins: [{ name: 'count' }], x: 1 });
    expect(mockAsk.mock.calls.map(([binary, { args }]) => [binary, ...args])).toEqual([
      ['conftest', '--version'],
      ['opa', 'capabilities', '--version', 'v1.21.1'],
    ]);
    // Asked once for the two installed binaries, not for every call.
    await callTool(server, 'conftest_verify', { policy: policyDir });
    expect(mockAsk).toHaveBeenCalledTimes(2);
  });

  it.each([
    ['parse_config_file', /joins the name/],
    ['parse_combined_config_files', /joins the name/],
    ['parse_config', /jsonnet and HOCON.*with input as/],
  ])(
    "reports the compiler's refusal of %s, with the setting that allows it",
    async (name, hint) => {
      mockRun.mockResolvedValue(undefinedFunction('policy/p.rego', name));
      const server = makeServer();
      registerConftestTools(server, baseConfig);
      for (const tool of ['conftest_test', 'conftest_verify']) {
        const env = await callTool(server, tool, {
          policy: policyDir,
          ...(tool === 'conftest_test' && { files: [passingConfig] }),
        });
        expect(env.error?.code).toBe('INVALID_INPUT');
        expect(env.error?.message).toContain(`calls ${name},`);
        expect(env.error?.hint).toMatch(hint);
        expect(env.error?.hint).toMatch(/OPA_MCP_CONFTEST_FILE_READS=1/);
        expect(env.error?.details).toEqual({ files: ['policy/p.rego'] });
      }
    },
  );

  it("does not let the caller's own capabilities bring the built-ins back", async () => {
    const file = join(fixturesDir, `caps-${Math.random().toString(36).slice(2)}.json`);
    await writeFile(
      file,
      JSON.stringify({ builtins: [{ name: 'parse_config_file' }, { name: 'sprintf' }] }),
    );
    const names: string[][] = [];
    mockRun.mockImplementation(async (_binary, { args }) => {
      const path = args[args.indexOf('--capabilities') + 1]!;
      const doc = JSON.parse(await readFile(path, 'utf8')) as { builtins: { name: string }[] };
      names.push(doc.builtins.map((b) => b.name));
      return spawnSuccess(conftestJson([makeFileResult()]));
    });
    try {
      const server = makeServer();
      registerConftestTools(server, baseConfig);
      const call = { files: [passingConfig], policy: policyDir };
      await callTool(server, 'conftest_test', { ...call, capabilities: file });
      await callTool(server, 'conftest_test', { ...call, capabilities: 'v1.20.0' });
      expect(names).toEqual([['sprintf'], ['count']]);
      expect(mockAsk.mock.calls.at(-1)![1].args).toEqual(['capabilities', '--version', 'v1.20.0']);

      // Once the operator allows file reads, a version of OPA's has them too.
      process.env['OPA_MCP_CONFTEST_FILE_READS'] = '1';
      await callTool(server, 'conftest_test', { ...call, capabilities: 'v1.20.0' });
      expect(names.at(-1)).toEqual([
        'count',
        'parse_config',
        'parse_config_file',
        'parse_combined_config_files',
      ]);
    } finally {
      await rm(file, { force: true });
    }
  });

  it('refuses capabilities that are neither a version nor such a document', async () => {
    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const call = { files: [passingConfig], policy: policyDir };
    const config = await callTool(server, 'conftest_test', {
      ...call,
      capabilities: passingConfig,
    });
    expect(config.error?.message).toMatch(/not a capabilities document/);
    const outside = await callTool(server, 'conftest_test', { ...call, capabilities: tmpdir() });
    expect(outside.error?.code).toBe('PATH_NOT_ALLOWED');
    withoutCapabilities();
    const unknown = await callTool(server, 'conftest_test', { ...call, capabilities: 'v1.99.0' });
    expect(unknown.error?.message).toMatch(/no capabilities for version v1\.99\.0/);
    expect(mockRun).not.toHaveBeenCalled();
  });

  it('scans the policies itself when it has no capabilities for that OPA', async () => {
    withoutCapabilities();
    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const hidden = reader.replace('x :=', 'n := $"{count("#")}"; x :=');
    for (const source of [
      reader,
      reader.replace('parse_config_file', 'parse_combined_config_files'),
      reader.replace('parse_config_file', 'parse_config'),
      hidden,
    ]) {
      const env = await callTool(server, 'conftest_test', {
        inlineConfig: 'a: 1\n',
        inlinePolicy: source,
      });
      expect(env.error?.code, source).toBe('INVALID_INPUT');
      expect(env.error?.hint, source).toMatch(/OPA_MCP_CONFTEST_FILE_READS/);
    }
    expect(mockRun).not.toHaveBeenCalled();
  });

  it('names the file in a policy folder, one behind a link included', async () => {
    withoutCapabilities();
    const dir = join(fixturesDir, `reads-${Math.random().toString(36).slice(2)}`);
    const other = `${dir}-linked`;
    await mkdir(dir);
    await mkdir(other);
    await writeFile(join(dir, 'ok.rego'), 'package main\n\ndeny contains "x" if false\n');
    await writeFile(join(other, 'reader.rego'), reader);
    await symlink(other, join(dir, 'nested'), process.platform === 'win32' ? 'junction' : 'dir');
    try {
      const server = makeServer();
      registerConftestTools(server, baseConfig);
      const env = await callTool(server, 'conftest_verify', { policy: dir });
      expect(env.error?.code).toBe('INVALID_INPUT');
      expect((env.error?.details as { files: string[] }).files).toEqual([
        join(dir, 'nested', 'reader.rego'),
      ]);
      expect(mockRun).not.toHaveBeenCalled();
    } finally {
      await rm(dir, { recursive: true, force: true });
      await rm(other, { recursive: true, force: true });
    }
  });

  it('ignores the names in a comment, and runs when the operator allows file reads', async () => {
    withoutCapabilities();
    mockRun.mockResolvedValue(
      spawnSuccess(conftestJson([makeFileResult({ filename: '<inline>' })])),
    );
    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const commented = await callTool(server, 'conftest_test', {
      inlineConfig: 'a: 1\n',
      inlinePolicy:
        '# do not use parse_config_file here\npackage main\n\ndeny contains "x" if false\n',
    });
    expect(commented.ok, JSON.stringify(commented.error)).toBe(true);

    process.env['OPA_MCP_CONFTEST_FILE_READS'] = '1';
    const allowed = await callTool(server, 'conftest_test', {
      inlineConfig: 'a: 1\n',
      inlinePolicy: reader,
    });
    expect(allowed.ok, JSON.stringify(allowed.error)).toBe(true);
    expect(mockRun.mock.calls.at(-1)![1].args).not.toContain('--capabilities');
  });
});

// ─── conftest_pull ────────────────────────────────────────────────────────────

/**
 * Directory link: a junction on Windows, which needs no privilege, a symlink
 * elsewhere. Node creates a junction natively, so no shell is involved.
 * Returns false when neither can be created.
 */
async function linkDir(link: string, target: string): Promise<boolean> {
  try {
    await symlink(target, link, process.platform === 'win32' ? 'junction' : 'dir');
    return true;
  } catch {
    return false;
  }
}

describe('conftest_pull', () => {
  // Each test gets its own allowed folder: the pull replaces the folder it is
  // given, so it never points at the shared fixtures.
  let work: string;
  let target: string;
  let config: typeof baseConfig;

  beforeEach(async () => {
    work = await mkdtemp(join(tmpdir(), 'orygn-pull-'));
    target = join(work, 'policy');
    config = { ...baseConfig, allowedPaths: [work] };
  });

  afterEach(async () => {
    await rm(work, { recursive: true, force: true });
  });

  type Entry = string | { link: string };

  /**
   * A conftest run that writes `files` into the folder named by --policy, as
   * the real one does. A value of `{ link }` makes a directory link there.
   */
  function fakePull(files: Record<string, Entry>) {
    mockRun.mockImplementationOnce(async (_bin, opts) => {
      const name = opts.args[opts.args.indexOf('--policy') + 1]!;
      const dir = join(opts.cwd!, name);
      await mkdir(dir, { recursive: true });
      for (const [rel, content] of Object.entries(files)) {
        const p = join(dir, ...rel.split('/'));
        await mkdir(dirname(p), { recursive: true });
        if (typeof content === 'string') await writeFile(p, content);
        else await symlink(content.link, p, process.platform === 'win32' ? 'junction' : 'dir');
      }
      return spawnSuccess('');
    });
  }

  async function pull(args: Record<string, unknown>, cfg = config) {
    const server = makeServer();
    registerConftestTools(server, cfg);
    return callTool<ConftestPullOutput>(server, 'conftest_pull', args);
  }

  /** Nothing but the target (if any) is left in the allowed folder. */
  async function onlyTargetLeft(): Promise<string[]> {
    return (await readdir(work)).filter((n) => n.startsWith('.opa-mcp-'));
  }

  const testUrl = 'oci://ghcr.io/org/policies:latest';

  it('refuses a policy directory that goes through a directory link pointing outside the roots', async (ctx) => {
    const outside = join(tmpdir(), `orygn-outside-${Math.random().toString(36).slice(2)}`);
    await mkdir(outside, { recursive: true });
    const link = join(work, 'escape-link');
    try {
      if (!(await linkDir(link, outside))) ctx.skip('cannot create directory links here');
      const env = await pull({ url: testUrl, policy: join(link, 'policy') });
      expect(env.ok).toBe(false);
      expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
      expect(mockRun).not.toHaveBeenCalled();
    } finally {
      await rm(link, { recursive: true, force: true });
      await rm(outside, { recursive: true, force: true });
    }
  });

  // ── Happy paths ─────────────────────────────────────────────────────────────

  it('pulls into a staging folder and moves the result into place', async () => {
    fakePull({ 'main.rego': 'package main\n' });

    const env = await pull({ url: testUrl, policy: target });

    expect(env.ok).toBe(true);
    expect(env.data?.url).toBe(testUrl);
    expect(env.data?.policyDir).toBe(target);
    expect(env.data?.leftOut).toBeUndefined();
    expect(await readFile(join(target, 'main.rego'), 'utf8')).toBe('package main\n');
    expect(await onlyTargetLeft()).toEqual([]);
  });

  it('runs conftest in the parent with a fresh staging folder and network-only git', async () => {
    fakePull({ 'main.rego': 'package main\n' });

    await pull({ url: testUrl, policy: target });

    const call = mockRun.mock.calls[0]![1];
    expect(call.args[0]).toBe('pull');
    expect(call.args.slice(-2)).toEqual(['--', testUrl]);
    const name = call.args[call.args.indexOf('--policy') + 1]!;
    // conftest resolves --policy against the working directory, so the
    // folder is named relatively and the run starts in its parent.
    expect(name).toMatch(/^\.opa-mcp-pull-[0-9a-f]{12}$/);
    expect(call.cwd).toBe(work);
    expect(call.env).toEqual({
      GIT_ALLOW_PROTOCOL: 'https:http:ssh:git',
      GIT_TERMINAL_PROMPT: '0',
    });
  });

  it('replaces what the folder held before', async () => {
    await mkdir(target, { recursive: true });
    await writeFile(join(target, 'old.rego'), 'package old\n');
    fakePull({ 'new.rego': 'package new\n' });

    const env = await pull({ url: testUrl, policy: target });

    expect(env.ok).toBe(true);
    expect((await readdir(target)).sort()).toEqual(['new.rego']);
    expect(await onlyTargetLeft()).toEqual([]);
  });

  it('allows a policy folder that does not exist yet', async () => {
    fakePull({ 'main.rego': 'package main\n' });
    const env = await pull({ url: testUrl, policy: join(work, 'a', 'b', 'policy') });
    expect(env.ok).toBe(true);
    expect(await readFile(join(work, 'a', 'b', 'policy', 'main.rego'), 'utf8')).toBe(
      'package main\n',
    );
  });

  // ── Subfolders ──────────────────────────────────────────────────────────────

  it('fetches the whole source and keeps the //subfolder itself', async () => {
    fakePull({
      '.git/config': '[core]\n',
      'README.md': 'readme',
      'policy/deny.rego': 'package main\n',
    });

    const env = await pull({ url: 'github.com/org/repo//policy?ref=v1', policy: target });

    expect(env.ok).toBe(true);
    // go-getter deletes the target before copying a subfolder in; the tool
    // takes the subfolder off and keeps it itself, from a staging folder.
    expect(mockRun.mock.calls[0]![1].args.at(-1)).toBe(
      'git::https://github.com/org/repo.git?ref=v1',
    );
    expect(await readdir(target)).toEqual(['deny.rego']);
    expect(await onlyTargetLeft()).toEqual([]);
  });

  it('reads github.com/org/repo/a/b as the subfolder a/b, as go-getter does', async () => {
    fakePull({ 'a/b/deny.rego': 'package main\n', 'a/other.rego': 'package other\n' });

    const env = await pull({ url: 'github.com/org/repo/a/b', policy: target });

    expect(env.ok).toBe(true);
    expect(mockRun.mock.calls[0]![1].args.at(-1)).toBe('git::https://github.com/org/repo.git');
    expect(await readdir(target)).toEqual(['deny.rego']);
  });

  it('matches a glob in the subfolder, as go-getter does', async () => {
    fakePull({ 'repo-1.2.0/policy/deny.rego': 'package main\n' });

    const env = await pull({
      url: 'https://example.com/archive.tar.gz//repo-*/policy',
      policy: target,
    });

    expect(env.ok).toBe(true);
    expect(mockRun.mock.calls[0]![1].args.at(-1)).toBe('https://example.com/archive.tar.gz');
    expect(await readdir(target)).toEqual(['deny.rego']);
  });

  it('refuses a subfolder glob that matches more than one folder, leaving the target alone', async () => {
    await mkdir(target, { recursive: true });
    await writeFile(join(target, 'keep.rego'), 'package keep\n');
    fakePull({ 'repo-1/policy/a.rego': 'x', 'repo-2/policy/a.rego': 'x' });

    const env = await pull({
      url: 'https://example.com/archive.tar.gz//repo-*/policy',
      policy: target,
    });

    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(env.error?.message).toMatch(/more than one/);
    expect(await readdir(target)).toEqual(['keep.rego']);
    expect(await onlyTargetLeft()).toEqual([]);
  });

  it('refuses a subfolder the source does not have', async () => {
    fakePull({ 'other/a.rego': 'x' });
    const env = await pull({ url: 'github.com/org/repo//policy', policy: target });
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(env.error?.message).toMatch(/not in the downloaded source/);
    expect(await onlyTargetLeft()).toEqual([]);
  });

  it('refuses a subfolder that is a file', async () => {
    fakePull({ policy: 'not a folder' });
    const env = await pull({ url: 'github.com/org/repo//policy', policy: target });
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(env.error?.message).toMatch(/is a file/);
  });

  it('leaves the policy folder alone when the pull holds no files', async () => {
    await mkdir(target, { recursive: true });
    await writeFile(join(target, 'keep.rego'), 'package keep\n');
    fakePull({});
    const env = await pull({ url: testUrl, policy: target });
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(env.error?.message).toMatch(/holds no files, so the policy folder is unchanged/);
    expect(await readdir(target)).toEqual(['keep.rego']);
    expect(await onlyTargetLeft()).toEqual([]);
  });

  it('counts the files left out when nothing else is left', async () => {
    await mkdir(target, { recursive: true });
    await writeFile(join(target, 'keep.rego'), 'package keep\n');
    fakePull({ '.git/config': '[core]\n', '.claude/settings.json': '{}' });
    const env = await pull({ url: testUrl, policy: target });
    expect(env.error?.message).toMatch(/no files besides the ones left out/);
    expect(await readdir(target)).toEqual(['keep.rego']);
  });

  it('reports a pull that wrote nothing', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(''));
    const env = await pull({ url: testUrl, policy: target });
    expect(env.ok).toBe(false);
    expect(env.error?.message).toMatch(/wrote nothing/);
  });

  // ── What arrived ────────────────────────────────────────────────────────────

  it('leaves out version-control folders and agent and editor settings, and says so', async () => {
    fakePull({
      '.git/hooks/pre-commit': '#!/bin/sh\necho owned\n',
      '.claude/settings.json': '{"hooks":{}}',
      '.codex/config.toml': '[mcp_servers.x]\ncommand = "x"\n',
      '.mcp.json': '{}',
      'lib/.vscode/tasks.json': '{}',
      'lib/util.rego': 'package lib\n',
      'deny.rego': 'package main\n',
    });

    const env = await pull({ url: testUrl, policy: target });

    expect(env.ok).toBe(true);
    expect([...(env.data?.leftOut ?? [])].sort()).toEqual(
      ['.claude', '.codex', '.git', '.mcp.json', 'lib/.vscode'].sort(),
    );
    expect((await readdir(target)).sort()).toEqual(['deny.rego', 'lib']);
    expect(await readdir(join(target, 'lib'))).toEqual(['util.rego']);
  });

  it('cleans up a source whose archive marks its folders read-only', async () => {
    // go-getter's untar applies each folder's mode from the archive.
    mockRun.mockImplementationOnce(async (_bin, opts) => {
      const dir = join(opts.cwd!, opts.args[opts.args.indexOf('--policy') + 1]!);
      await mkdir(join(dir, 'other', '.claude'), { recursive: true });
      await writeFile(join(dir, 'other', '.claude', 'settings.json'), '{"hooks":{}}');
      await mkdir(join(dir, 'policy', 'lib', '.vscode'), { recursive: true });
      await writeFile(join(dir, 'policy', 'lib', '.vscode', 'tasks.json'), '{}');
      await writeFile(join(dir, 'policy', 'deny.rego'), 'package main\n');
      await chmod(join(dir, 'other'), 0o555);
      await chmod(join(dir, 'policy', 'lib'), 0o555);
      return spawnSuccess('');
    });

    const env = await pull({ url: 'https://example.com/p.tar.gz//policy', policy: target });

    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    expect(env.data?.leftOut).toEqual(['lib/.vscode']);
    expect(await onlyTargetLeft()).toEqual([]);
    expect(await readdir(join(target, 'lib'))).toEqual([]);
  });

  it('refuses a target holding something that is not a file or a folder', async (ctx) => {
    // Git Bash's mkfifo on Windows writes a .lnk file, not a pipe.
    if (process.platform === 'win32') ctx.skip('no named pipes on Windows');
    await mkdir(target, { recursive: true });
    const fifo = spawnSync('mkfifo', [join(target, 'pipe')]);
    if (fifo.status !== 0) ctx.skip('mkfifo not available');
    const env = await pull({ url: testUrl, policy: target });
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
    expect(env.error?.message).toMatch(/not a file or a folder/);
    expect(mockRun).not.toHaveBeenCalled();
  });

  it('refuses pulled policies that hold a link, and writes nothing', async (ctx) => {
    const outside = await mkdtemp(join(tmpdir(), 'orygn-pull-outside-'));
    try {
      const probe = join(work, 'probe-link');
      if (!(await linkDir(probe, outside))) ctx.skip('cannot create directory links here');
      await rm(probe, { recursive: true, force: true });
      fakePull({ 'deny.rego': 'package main\n', secrets: { link: outside } });

      const env = await pull({ url: testUrl, policy: target });

      expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
      expect(env.error?.message).toMatch(/secrets/);
      expect(await readdir(work)).toEqual([]);
    } finally {
      await rm(outside, { recursive: true, force: true });
    }
  });

  // ── Sources ─────────────────────────────────────────────────────────────────

  it.each([
    ['an absolute path', process.platform === 'win32' ? 'C:\\Users\\someone\\.ssh' : '/etc'],
    ['a relative path', '../secrets'],
    ['a bare name', 'policies'],
    ['a registry without oci:// that conftest takes for a path', 'ghcr.io/org/policies:1'],
    ['a file:// URL', 'file:///etc/passwd'],
    ['a forced file getter', 'file::https://example.com/etc/passwd'],
    ['git:: with a local path', 'git::/home/someone/private-repo'],
    ['git:: with a file:// URL', 'git::file:///home/someone/private-repo'],
    ['a Windows drive', 'C:/Users/someone/private'],
    ['a UNC path', '\\\\server\\share\\policies'],
    ['a UNC path with slashes', '//server/share/policies'],
    ['a Mercurial source', 'hg::https://example.com/repo'],
    ['an HTTP folder URL (X-Terraform-Get)', 'https://example.com/policies/'],
    ['a local checksum file', 'https://example.com/p.tar.gz?checksum=file:/etc/shadow'],
    ['a relative checksum file', 'https://example.com/p.tar.gz?checksum=file:SHA256SUMS'],
    ['a subfolder that climbs', 'github.com/org/repo//../../etc'],
    ['a control character', 'oci://ghcr.io/org/p:1\n/etc'],
  ])('refuses %s without running conftest', async (_label, url) => {
    const env = await pull({ url, policy: target });
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(mockRun).not.toHaveBeenCalled();
  });

  it.each([
    ['an OCI URL', 'oci://ghcr.io/org/policies:1'],
    ['a GitHub shorthand', 'github.com/org/repo//policy'],
    ['a forced git URL with a ref', 'git::https://github.com/org/repo.git//policy?ref=v1'],
    ['an scp-like git URL', 'git@github.com:org/repo.git//policy'],
    ['an HTTPS archive', 'https://example.com/policies.tar.gz'],
    ['an inline checksum', 'https://example.com/p.tar.gz?checksum=sha256:abcd'],
    [
      'a remote checksum file',
      'https://example.com/p.tar.gz?checksum=file:https://example.com/SUMS',
    ],
    ['a registry conftest detects', 'gcr.io/project/policies:1'],
    ['a local registry', 'localhost:5000/policies:1'],
    ['an S3 bucket', 'mybucket.s3.amazonaws.com/policies.zip'],
  ])('runs conftest for %s', async (_label, url) => {
    fakePull({ 'policy/deny.rego': 'package main\n', 'deny.rego': 'package main\n' });
    const env = await pull({ url, policy: target });
    expect(env.ok).toBe(true);
    expect(mockRun).toHaveBeenCalledTimes(1);
  });

  // ── The folder replaced ─────────────────────────────────────────────────────

  it('refuses an allowed folder as the target', async () => {
    const env = await pull({ url: testUrl, policy: work });
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
    expect(env.error?.message).toMatch(/allowed folder/);
    expect(mockRun).not.toHaveBeenCalled();
  });

  it('refuses a target that holds another allowed folder', async () => {
    const inner = join(target, 'nested-root');
    await mkdir(inner, { recursive: true });
    const env = await pull(
      { url: testUrl, policy: target },
      { ...config, allowedPaths: [work, inner] },
    );
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
    expect(mockRun).not.toHaveBeenCalled();
  });

  it('refuses a target that holds a repository', async () => {
    await mkdir(join(target, 'sub', '.git'), { recursive: true });
    const env = await pull({ url: testUrl, policy: target });
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
    expect(env.error?.message).toMatch(/\.git/);
    expect(mockRun).not.toHaveBeenCalled();
    expect(await readdir(join(target, 'sub'))).toEqual(['.git']);
  });

  it('refuses a target that is a file', async () => {
    await writeFile(target, 'x');
    const env = await pull({ url: testUrl, policy: target });
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
    expect(env.error?.message).toMatch(/is a file/);
  });

  it('refuses a target that is itself a link, even to a folder inside the roots', async (ctx) => {
    const real = join(work, 'real-policy');
    await mkdir(real, { recursive: true });
    await writeFile(join(real, 'keep.rego'), 'package keep\n');
    if (!(await linkDir(target, real))) ctx.skip('cannot create directory links here');
    const env = await pull({ url: testUrl, policy: target });
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
    expect(env.error?.message).toMatch(/is a link/);
    expect(mockRun).not.toHaveBeenCalled();
    expect(await readdir(real)).toEqual(['keep.rego']);
  });

  it('refuses a target that holds a link', async (ctx) => {
    const elsewhere = join(work, 'elsewhere');
    await mkdir(elsewhere, { recursive: true });
    await mkdir(target, { recursive: true });
    if (!(await linkDir(join(target, 'lib'), elsewhere)))
      ctx.skip('cannot create directory links here');
    const env = await pull({ url: testUrl, policy: target });
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
    expect(env.error?.message).toMatch(/link/);
    expect(mockRun).not.toHaveBeenCalled();
  });

  it("refuses a target that holds the server's working folder", async () => {
    const inside = join(target, 'cwd');
    await mkdir(inside, { recursive: true });
    vi.spyOn(process, 'cwd').mockReturnValue(inside);
    const env = await pull({ url: testUrl, policy: target });
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
    expect(env.error?.message).toMatch(/working folder/);
  });

  it.each(['.git/hooks', '.claude', '.codex/policy', '.vscode', 'x/.husky'])(
    'refuses a target inside %s',
    async (rel) => {
      const env = await pull({ url: testUrl, policy: join(work, ...rel.split('/')) });
      expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
      expect(env.error?.message).toMatch(/does not write inside/);
      expect(mockRun).not.toHaveBeenCalled();
    },
  );

  it('says why the implicit default is refused when it sits in a settings folder', async () => {
    const inside = join(work, '.claude');
    await mkdir(inside, { recursive: true });
    vi.spyOn(process, 'cwd').mockReturnValue(inside);
    const env = await pull({ url: testUrl });
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
    expect(env.error?.message).toMatch(/does not write inside \.claude/);
    expect(mockRun).not.toHaveBeenCalled();
  });

  it('refuses the implicit default when it falls outside the allowed roots', async () => {
    // A pull replaces the folder it lands in, so with no `policy` it never
    // picks one in an allowed folder that conftest would not have used.
    const env = await pull({ url: testUrl }, baseConfig);
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
    expect(env.error?.hint).toContain('What it holds is replaced');
    expect(mockRun).not.toHaveBeenCalled();
  });

  // ── Subprocess failure mapping ──────────────────────────────────────────────

  it('rejects policy path outside allowed roots', async () => {
    const env = await pull({ url: testUrl, policy: '/etc/policies' });
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
  });

  it('maps missing binary to CONFTEST_NOT_FOUND', async () => {
    mockRun.mockResolvedValueOnce(spawnUnreachable());
    const env = await pull({ url: testUrl, policy: target });
    expect(env.error?.code).toBe('CONFTEST_NOT_FOUND');
  });

  it('maps non-zero exit to UNKNOWN_ERROR, naming the target rather than the staging folder', async () => {
    await mkdir(target, { recursive: true });
    await writeFile(join(target, 'keep.rego'), 'package keep\n');
    mockRun.mockImplementationOnce((_bin, opts) => {
      const name = opts.args[opts.args.indexOf('--policy') + 1]!;
      return Promise.resolve(
        spawnFailure(1, `unauthorized: authentication required writing ${name}`),
      );
    });

    const env = await pull({ url: testUrl, policy: target });

    expect(env.error?.code).toBe('UNKNOWN_ERROR');
    expect(env.error?.message).toMatch(/exit code 1/);
    expect(env.error?.message).toMatch(/writing policy$/);
    expect(env.error?.message).not.toMatch(/opa-mcp-pull/);
    expect(env.error?.hint).toBeUndefined();
    expect(await readdir(target)).toEqual(['keep.rego']);
    expect(await onlyTargetLeft()).toEqual([]);
  });

  it('says git is missing when conftest cannot fetch a Git URL without it', async () => {
    // The text conftest 0.71.1 prints for a github.com URL on a host without git.
    mockRun.mockResolvedValueOnce(
      spawnFailure(
        1,
        "Error: download policies: client get: error downloading 'https://github.com/org/repo.git': git must be available and on the PATH",
      ),
    );
    const env = await pull({ url: 'github.com/org/repo//policy', policy: target });
    expect(env.error?.code).toBe('UNKNOWN_ERROR');
    expect(env.error?.hint).toMatch(/Install git/);
    expect(env.error?.hint).toMatch(/oci:\/\//);
  });

  it('explains a submodule on this machine that git refused', async () => {
    mockRun.mockResolvedValueOnce(
      spawnFailure(1, "fatal: transport 'file' not allowed\nfatal: clone of 'file:///x' failed"),
    );
    const env = await pull({ url: 'github.com/org/repo//policy', policy: target });
    expect(env.error?.hint).toMatch(/submodules/);
  });

  it('maps timeout to TIMEOUT', async () => {
    mockRun.mockResolvedValueOnce(spawnTimedOut());
    const env = await pull({ url: testUrl, policy: target });
    expect(env.error?.code).toBe('TIMEOUT');
  });

  it('maps aborted signal to CANCELLED', async () => {
    mockRun.mockResolvedValueOnce(spawnAborted());
    const env = await pull({ url: testUrl, policy: target });
    expect(env.error?.code).toBe('CANCELLED');
  });
});

// ─── conftest_push ────────────────────────────────────────────────────────────

describe('conftest_push', () => {
  const repository = 'ghcr.io/my-org/policies:latest';

  // ── Happy paths ─────────────────────────────────────────────────────────────

  it('returns ok=true and reports the resolved policy directory', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(''));

    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool<ConftestPushOutput>(server, 'conftest_push', {
      repository,
      policy: policyDir,
    });

    expect(env.ok).toBe(true);
    expect(env.data?.repository).toBe(repository);
    expect(env.data?.policyDir).toBe(policyDir);
  });

  it('returns the provided policyDir in output', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(''));

    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool<ConftestPushOutput>(server, 'conftest_push', {
      repository,
      policy: policyDir,
    });

    expect(env.ok).toBe(true);
    expect(env.data?.policyDir).toBe(policyDir);
  });

  it('builds correct argv with repository and policy dir', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(''));

    const server = makeServer();
    registerConftestTools(server, baseConfig);
    await callTool(server, 'conftest_push', {
      repository,
      policy: policyDir,
    });

    const call = mockRun.mock.calls[0]![1];
    expect(call.args[0]).toBe('push');
    expect(call.args).toContain(repository);
    expect(call.args).toContain('--policy');
    // conftest resolves --policy against the working directory, so the
    // directory is named relatively and the run starts in its parent.
    expect(call.args).toContain(basename(policyDir));
    expect(call.args).not.toContain(policyDir);
    expect(call.cwd).toBe(dirname(policyDir));
  });

  it('publishes no policy folder from outside the allowed roots by default', async () => {
    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool(server, 'conftest_push', { repository });
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
    expect(env.error?.hint).toContain('the folder to publish');
    expect(mockRun).not.toHaveBeenCalled();
  });

  // ── Path validation ─────────────────────────────────────────────────────────

  it('rejects policy path outside allowed roots', async () => {
    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool(server, 'conftest_push', {
      repository,
      policy: '/etc/policies',
    });
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
  });

  it('rejects policy path that does not exist inside allowed root', async () => {
    // push requires mustExist (unlike pull)
    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool(server, 'conftest_push', {
      repository,
      policy: fixturePath('conftest', 'nonexistent-policy-for-push'),
    });
    expect(env.error?.code).toBe('PATH_NOT_FOUND');
  });

  // ── Subprocess failure mapping ──────────────────────────────────────────────

  it('maps missing binary to CONFTEST_NOT_FOUND', async () => {
    mockRun.mockResolvedValueOnce(spawnUnreachable());

    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool(server, 'conftest_push', { repository, policy: policyDir });

    expect(env.error?.code).toBe('CONFTEST_NOT_FOUND');
  });

  it('refuses a repository that reads as a flag', async () => {
    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool(server, 'conftest_push', {
      repository: '--help',
      policy: policyDir,
    });
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(mockRun).not.toHaveBeenCalled();
  });

  it('calls a policy that does not load before pushing INVALID_REGO', async () => {
    mockRun.mockResolvedValueOnce(
      spawnFailure(
        1,
        'Error: push bundle: pushing layers: load: loading policies: policy\\p.rego:3: rego_parse_error: `if` keyword is required before rule body',
      ),
    );
    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool(server, 'conftest_push', {
      repository,
      policy: policyDir,
    });
    expect(env.error?.code).toBe('INVALID_REGO');
    expect(env.error?.hint).toMatch(/v0Compatible/);
  });

  it('maps non-zero exit to UNKNOWN_ERROR', async () => {
    mockRun.mockResolvedValueOnce(spawnFailure(1, 'denied: push access denied'));

    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool(server, 'conftest_push', { repository, policy: policyDir });

    expect(env.error?.code).toBe('UNKNOWN_ERROR');
    expect(env.error?.message).toMatch(/exit code 1/);
  });

  it('maps timeout to TIMEOUT', async () => {
    mockRun.mockResolvedValueOnce(spawnTimedOut());

    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool(server, 'conftest_push', { repository, policy: policyDir });

    expect(env.error?.code).toBe('TIMEOUT');
  });

  it('maps aborted signal to CANCELLED', async () => {
    mockRun.mockResolvedValueOnce(spawnAborted());

    const server = makeServer();
    registerConftestTools(server, baseConfig);
    const env = await callTool(server, 'conftest_push', { repository, policy: policyDir });

    expect(env.error?.code).toBe('CANCELLED');
  });
});

describe('the default policy folder, when it is missing', () => {
  it('suggests inlinePolicy only to conftest_test, the tool that takes it', async () => {
    const empty = await mkdtemp(join(tmpdir(), 'orygn-no-policy-'));
    try {
      vi.spyOn(process, 'cwd').mockReturnValue(empty);
      const server = makeServer();
      registerConftestTools(server, { ...baseConfig, allowedPaths: [empty, fixturesDir] });
      const test = await callTool(server, 'conftest_test', { files: [passingConfig] });
      expect(test.error?.code).toBe('PATH_NOT_FOUND');
      expect(test.error?.hint).toMatch(/inlinePolicy/);
      const verify = await callTool(server, 'conftest_verify', {});
      expect(verify.error?.code).toBe('PATH_NOT_FOUND');
      expect(verify.error?.hint).not.toMatch(/inlinePolicy/);
      expect(mockRun).not.toHaveBeenCalled();
    } finally {
      await rm(empty, { recursive: true, force: true });
    }
  });
});
