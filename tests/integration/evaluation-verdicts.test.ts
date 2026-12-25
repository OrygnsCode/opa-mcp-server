/**
 * Real-binary tests that the evaluation tools do not say more, or less, than
 * opa found: exact numbers, every document of a manifest, a decision that
 * exists nowhere, and every test below a scanned folder.
 */
import { spawnSync } from 'node:child_process';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, isAbsolute, join, relative, sep } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import type { Config } from '../../src/config.js';
import { OpaCli } from '../../src/lib/opa-cli.js';
import type { RegoEvalOutput } from '../../src/tools/evaluation/_shared.js';
import type { OpaExecOutput } from '../../src/tools/evaluation/exec.js';
import { registerEvaluationTools } from '../../src/tools/evaluation/index.js';
import type { MultiRootTestOutput } from '../../src/tools/evaluation/test-multiroot.js';
import type { RegoTestOutput } from '../../src/tools/evaluation/test.js';
import { callTool, getToolHandler, makeServer } from '../unit/tools/_helpers.js';

const OPA = process.env['OPA_BINARY'] ?? 'opa';

let workDir: string;
let server: ReturnType<typeof makeServer>;

const at = (...parts: string[]) => join(workDir, ...parts);
const call = <T>(tool: string, args: Record<string, unknown>) => callTool<T>(server, tool, args);

/** The tool's reply as text, since JSON.parse would round what is checked. */
const text = async (tool: string, args: Record<string, unknown>): Promise<string> => {
  const context = { mcpReq: { id: 0, signal: new AbortController().signal } };
  return (await getToolHandler(server, tool)(args, context)).content[0]!.text;
};

const FILES: Record<string, string> = {
  'k8s/deny.rego': [
    'package k8s',
    'deny contains "privileged" if {',
    '\tinput.kind == "Pod"',
    '\tinput.spec.privileged',
    '}',
  ].join('\n'),
  'manifests/all.yaml':
    '# made by a template\r\n---\r\nkind: Service\r\n---\r\nkind: Pod\r\nspec:\r\n  privileged: true\r\n',
  'manifests/id.json': '{"kind": "Pod", "id": 9007199254740993}',
  'app/authz.rego':
    'package app\n\ndefault allow := false\n\nallow if input.role == data.roles.top\n',
  'app/roles/data.json': '{"top": "admin"}',
  'app/fixtures/a.json': '{"kind": "a"}',
  'app/fixtures/b.json': '{"kind": "b"}',
  'suite/p_test.rego': [
    'package p_test',
    'import data.p',
    'test_table if {',
    '\tcases := [{"role": "admin", "want": true}, {"role": "bob", "want": true}]',
    '\tprint("two cases")',
    '\tevery tc in cases { p.allow(tc.role) == tc.want }',
    '}',
    'test_nested[outer][inner] if {',
    '\tsome outer in ["x", "y"]',
    '\tsome inner in ["one", "two"]',
    '\tinner == "one"',
    '}',
  ].join('\n'),
  'suite/p.rego': 'package p\n\nallow(role) if role == "admin"\n',
  // One tree with every place a scan has overlooked a test.
  'tree/a/policy/a.rego': 'package main\ndefault allow := true\n',
  'tree/a/policy/a_test.rego': 'package main\ntest_a if allow\n',
  'tree/b/b.rego': 'package b\nallow := true\n',
  'tree/b/b_test.rego': 'package b_test\ntest_b if not data.b.allow\n',
  'tree/b/sub/s_test.rego': 'package s_test\ntest_s if true\n',
  'tree/build/x_test.rego': 'package x_test\ntest_x if false\n',
  'tree/named/checks.rego': 'package named\ntest_named if false\n',
  'tree/d/d.rego': 'package d\nallow := true\n',
  'tree/d/tests/d_test.rego': 'package d_test\ntest_d if data.d.allow\n',
  // Data above the folder with the tests, and in one beside it.
  'apart/data.json': '{"names": ["x"]}',
  'apart/a/p.rego': 'package app\nallow if input.a in data.names\n',
  'apart/a/p_test.rego': 'package app_test\ntest_ok if data.app.allow with input as {"a": "x"}\n',
  'apart/conf/limits.yaml': 'max: 3\n',
  'apart/b/q.rego': 'package b\nok if input.n < data.conf.max\n',
  'apart/b/q_test.rego': 'package b_test\ntest_b if data.b.ok with input as {"n": 1}\n',
};

beforeAll(async () => {
  workDir = await mkdtemp(join(tmpdir(), 'orygn-verdicts-'));
  for (const [name, content] of Object.entries(FILES)) {
    await mkdir(dirname(at(name)), { recursive: true });
    await writeFile(at(name), content);
  }
  const config: Config = {
    opaUrl: 'http://localhost:8181',
    opaBinary: OPA,
    regalBinary: 'regal',
    conftestBinary: 'conftest',
    subprocessTimeoutMs: 60_000,
    httpTimeoutMs: 15_000,
    allowedPaths: [workDir],
    logFile: at('server.log'),
    logLevel: 'error',
    maxResponseBytes: 100_000,
    maxSubprocessBytes: 32 * 1024 * 1024,
  };
  // As the server does when it starts.
  await new OpaCli(config).version();
  server = makeServer();
  registerEvaluationTools(server, config);
}, 60_000);

afterAll(async () => {
  await rm(workDir, { recursive: true, force: true });
});

describe('numbers a double does not hold', () => {
  it('come back as opa computed them', async () => {
    const query =
      'x := [9007199254740993, time.parse_rfc3339_ns("2024-01-01T00:00:00.123456789Z"), 12345678901234567890 + 1, 1e400]';
    expect(await text('rego_eval', { query })).toContain(
      '[9007199254740993,1704067200123456789,12345678901234567891,1e400]',
    );
  }, 60_000);

  it('reach the policy exactly from a string and from a file', async () => {
    const query = 'input.id == 9007199254740993';
    const value = async (args: object) =>
      (await call<RegoEvalOutput>('rego_eval', { query, ...args })).data?.result;
    const yes = [
      expect.objectContaining({ expressions: [expect.objectContaining({ value: true })] }),
    ];
    expect(await value({ input: '{"id": 9007199254740993}' })).toEqual(yes);
    expect(await value({ inputPath: at('manifests', 'id.json') })).toEqual(yes);
  }, 60_000);
});

describe('a multi-document manifest', () => {
  it('is checked whole by opa_exec, and fails the gate for its second document', async () => {
    const env = await call<OpaExecOutput>('opa_exec', {
      inputPaths: [at('manifests')],
      decision: 'data.k8s.deny',
      dataPaths: [at('k8s')],
      failNonEmpty: true,
    });
    expect(env.data?.failed).toBe(true);
    expect(env.data?.results.map((r) => [relative(workDir, r.path), r.result])).toEqual([
      [join('manifests', 'all.yaml#1'), []],
      [join('manifests', 'all.yaml#2'), ['privileged']],
      [join('manifests', 'id.json'), []],
    ]);
  }, 60_000);

  it('is said to be read in part by rego_eval', async () => {
    const env = await call<RegoEvalOutput>('rego_eval', {
      query: 'input.kind',
      inputPath: at('manifests', 'all.yaml'),
    });
    expect(env.data?.hint).toMatch(/2 YAML documents/);
    expect(JSON.stringify(env.data?.result)).toContain('Service');
  }, 60_000);
});

describe('what a query was run against', () => {
  it('leaves out fixtures by name, and as a bundle', async () => {
    const query = 'data.app.allow with input as {"role": "admin"}';
    const run = (args: object) =>
      call<RegoEvalOutput>('rego_eval', { query, paths: [at('app')], ...args });
    expect((await run({})).error?.hint).toContain('`ignore`');
    for (const args of [{ ignore: ['fixtures'] }, { bundle: true }]) {
      const env = await run(args);
      expect(JSON.stringify(env.data?.result), JSON.stringify(args)).toContain('"value":true');
    }
  }, 60_000);

  it('loads a file listed beside its folder once', async () => {
    const env = await call<RegoTestOutput>('rego_test', {
      paths: [at('tree', 'd'), at('tree', 'd', 'tests', 'd_test.rego')],
    });
    expect(env.data).toMatchObject({ allPassed: true, total: 1 });
    // Where it is, not where it is relative to somewhere.
    expect(isAbsolute(env.data!.results[0]!.location!.file!)).toBe(true);
  }, 60_000);

  it('says when a batch asked for a rule that does not exist', async () => {
    const env = await call<{ hint?: string }>('rego_eval', {
      source: 'package authz\n\nallow if not input.user.banned\n',
      query: 'data.main.allow',
      inputs: [{}, { user: null }],
    });
    expect(env.data?.hint).toContain('data.authz (allow)');
  }, 60_000);

  it('reads a query that starts with a dash', async () => {
    const env = await call<RegoEvalOutput>('rego_eval', { query: '-1 < 0' });
    expect(JSON.stringify(env.data?.result)).toContain('"value":true');
  }, 60_000);
});

describe('rego_compile_query', () => {
  it('says never, always or conditional, and prints what is left as Rego', async () => {
    const source = 'package a\nnever if { input.x; false }\nalways := 5\nd if input.y == 1\n';
    const run = async (rule: string, args = {}) =>
      (
        await call<Record<string, unknown>>('rego_compile_query', {
          source,
          query: `data.a.${rule}`,
          ...args,
        })
      ).data;
    expect(await run('never')).toEqual({ outcome: 'never' });
    expect(await run('always')).toEqual({ outcome: 'always' });
    const d = await run('d', { ast: true });
    expect(d).toMatchObject({ outcome: 'conditional', partial: { queries: expect.any(Array) } });
    expect(d?.['residual']).toContain('input.y = 1');
  }, 60_000);
});

describe('rego_test', () => {
  it('shows a failing test with what it printed and the values it failed on', async () => {
    const env = await call<RegoTestOutput>('rego_test', { paths: [at('suite')] });
    expect(env.data).toMatchObject({
      allPassed: false,
      failed: 2,
      caseCounts: { total: 4, passed: 2, failed: 2, skipped: 0 },
    });
    const table = env.data!.results.find((r) => r.name === 'test_table')!;
    expect(table.printed).toEqual(['two cases']);
    expect(table.trace?.join('\n')).toMatch(/tc: \{"role": "bob", "want": true\}/);
    const cases = env.data!.parameterizedGroups!['test_nested']!;
    expect(cases.filter((c) => c.fail).map((c) => c.name)).toEqual(['x/two', 'y/two']);
  }, 60_000);

  it('runs a policy and its tests from text', async () => {
    const run = (allow: string) =>
      call<RegoTestOutput>('rego_test', {
        source: `package authz\n\nallow if ${allow}\n`,
        tests: 'package authz_test\n\nimport data.authz\n\ntest_deny if not authz.allow\n',
      });
    expect((await run('input.ok')).data).toMatchObject({ allPassed: true, total: 1 });
    const env = await run('true');
    expect(env.data?.results[0]).toMatchObject({ fail: true, location: { file: 'tests.rego' } });
    const broken = await run('input.(');
    expect(JSON.stringify(broken.error)).toContain('source.rego:3');
    expect(JSON.stringify([env, broken])).not.toContain('orygn-');
  }, 60_000);
});

describe('rego_test_multiroot scanning a tree', () => {
  it('runs the tests `opa test` finds in it, each once', async () => {
    const env = await call<MultiRootTestOutput>('rego_test_multiroot', { scanDir: at('tree') });
    const found = env.data!.roots.flatMap((root) => root.results.map((r) => r.name));

    const whole = spawnSync(OPA, ['test', '--format=json', 'tree'], {
      cwd: workDir,
      encoding: 'utf8',
    });
    const expected = JSON.parse(whole.stdout) as Array<{ name: string; fail?: boolean }>;
    expect(found.sort()).toEqual(expected.map((r) => r.name).sort());
    expect(env.data).toMatchObject({
      allPassed: false,
      totalTests: 6,
      totalFailed: expected.filter((r) => r.fail).length,
    });
    // The test in d/tests passes because the policy above it was loaded.
    const d = env.data!.roots.find((root) => root.path.endsWith(`${sep}d`));
    expect(d).toMatchObject({ passed: 1, failed: 0 });
  }, 120_000);

  it('loads data kept above the tests, and names the file that holds other data', async () => {
    const env = await call<MultiRootTestOutput>('rego_test_multiroot', { scanDir: at('apart') });
    const [a, b] = ['a', 'b'].map((name) =>
      env.data!.roots.find((root) => root.path.endsWith(`${sep}${name}`)),
    );
    expect(a).toMatchObject({ passed: 1, failed: 0, include: [at('apart/data.json')] });
    expect(b).toMatchObject({ failed: 1 });
    expect(b!.note).toContain(
      `Nothing loaded here holds data.conf.max. ${at('apart/conf/limits.yaml')}`,
    );
  }, 120_000);
});
