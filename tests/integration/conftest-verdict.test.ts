/**
 * What conftest_test and conftest_verify say of runs that conftest itself
 * passes without having checked, and what they keep it from reading. Each
 * case depends on what the real conftest does.
 */
import { spawnSync } from 'node:child_process';
import { mkdir, mkdtemp, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';

import type { Config } from '../../src/config.js';
import { ConftestCli } from '../../src/lib/conftest-cli.js';
import { registerConftestTools } from '../../src/tools/conftest/index.js';
import type { ConftestTestOutput } from '../../src/tools/conftest/test.js';
import type { ConftestVerifyOutput } from '../../src/tools/conftest/verify.js';
import { readYaml } from '../../src/tools/conftest/_yaml-documents.js';
import { callTool, makeServer } from '../unit/tools/_helpers.js';

const CONFTEST = process.env['CONFTEST_BINARY'] ?? 'conftest';
const OPA = process.env['OPA_BINARY'] ?? 'opa';

const version = (binary: string, args: string[], re: RegExp): string | undefined =>
  re.exec(spawnSync(binary, args, { encoding: 'utf8', windowsHide: true }).stdout ?? '')?.[1];

/** The OPA inside conftest, and whether `opa` can print its capabilities. */
const inside = version(CONFTEST, ['--version'], /OPA:\s*v?(\S+)/);
const available = spawnSync(CONFTEST, ['--version'], { windowsHide: true }).status === 0;
const knowsCapabilities =
  inside !== undefined &&
  spawnSync(OPA, ['capabilities', '--version', `v${inside}`], { windowsHide: true }).status === 0;

let root: string;
let project: string;
let config: Config;
let server: ReturnType<typeof makeServer>;

async function put(name: string, content: string | Buffer): Promise<string> {
  const path = join(project, name);
  await mkdir(dirname(path), { recursive: true });
  await writeFile(path, content);
  return path;
}

const test = (args: Record<string, unknown>) =>
  callTool<ConftestTestOutput>(server, 'conftest_test', args);
const verify = (args: Record<string, unknown>) =>
  callTool<ConftestVerifyOutput>(server, 'conftest_verify', args);

const policy = (body: string) => `package main\n\nimport rego.v1\n\n${body}\n`;
const PRINT_INPUT = policy('deny contains json.marshal(input)');

beforeAll(async () => {
  root = await realpath(await mkdtemp(join(tmpdir(), 'orygn-verdict-')));
  project = join(root, 'project');
  await mkdir(project);
  await writeFile(join(root, 'secret.json'), '{"token": "OUTSIDE"}');
  config = {
    opaUrl: 'http://localhost:8181',
    opaBinary: OPA,
    regalBinary: 'regal',
    conftestBinary: CONFTEST,
    subprocessTimeoutMs: 30_000,
    httpTimeoutMs: 15_000,
    allowedPaths: [project],
    logFile: join(root, 'server.log'),
    logLevel: 'error',
    maxResponseBytes: 100_000,
    maxSubprocessBytes: 32 * 1024 * 1024,
  };
  server = makeServer();
  registerConftestTools(server, config);
});
afterAll(() => rm(root, { recursive: true, force: true }));
afterEach(() => {
  delete process.env['OPA_MCP_CONFTEST_FILE_READS'];
});

describe.skipIf(!available)('conftest and files outside the allowed folders', () => {
  const secret = () => join(root, 'secret.json').replaceAll('\\', '/');

  it.each([
    ['parse_config_file("../secret.json")', 'parse_config_file'],
    ['lower("../secret.json") with lower as parse_config_file', 'parse_config_file'],
    ['parse_combined_config_files(["../secret.json"])', 'parse_combined_config_files'],
    ['parse_config("jsonnet", "{a: importstr \'x\'}")', 'parse_config'],
  ])('refuses a policy that calls %s', async (call, name) => {
    await put('reads/p.rego', policy(`deny contains json.marshal(x) if x := ${call}`));
    for (const env of [
      await test({ policy: join(project, 'reads'), inlineConfig: 'a: 1' }),
      await verify({ policy: join(project, 'reads') }),
    ]) {
      expect(env.error?.code).toBe('INVALID_INPUT');
      expect(env.error?.message).toContain(name);
      expect(env.error?.hint).toContain('OPA_MCP_CONFTEST_FILE_READS=1');
      expect(JSON.stringify(env)).not.toContain('OUTSIDE');
    }
  });

  it('refuses one hidden from a scan by a template string', async () => {
    const env = await test({
      inlineConfig: 'a: 1',
      inlinePolicy: policy(
        'deny contains msg if { n := $"{count("#")}"; msg := json.marshal([n, parse_config_file("../secret.json")]) }',
      ),
    });
    expect(env.ok).toBe(false);
    expect(JSON.stringify(env)).not.toContain('OUTSIDE');
  });

  it('lets a policy use them, and parse_config in its tests, once the operator allows it', async () => {
    const dir = join(project, 'allowed-reads');
    await put('allowed-reads/p.rego', policy('deny contains "bad" if input.kind == "Bad"'));
    await put(
      'allowed-reads/p_test.rego',
      policy(
        'test_yaml if count(deny) == 1 with input as parse_config("yaml", "kind: Bad")\n\ntest_file if parse_config_file("../../secret.json").token == "OUTSIDE"',
      ),
    );
    expect((await verify({ policy: dir })).error?.hint).toMatch(/OPA_MCP_CONFTEST_FILE_READS=1/);
    process.env['OPA_MCP_CONFTEST_FILE_READS'] = '1';
    const env = await verify({ policy: dir });
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    expect(env.data?.summary).toMatchObject({ totalPassed: 2, totalFailed: 0 });
  });

  it.runIf(knowsCapabilities)(
    'takes nothing else away from a policy, and lets the caller take more',
    async () => {
      const args = {
        inlineConfig: 'a: 1',
        inlinePolicy: policy(
          'deny contains concat("", ["a", "b"]) if regex.match("^1$", format_int(input.a, 10))',
        ),
      };
      expect((await test(args)).data?.results[0]?.failures[0]?.msg).toBe('ab');
      const caps = await put('caps.json', JSON.stringify({ builtins: [], features: ['rego_v1'] }));
      const restricted = await test({ ...args, capabilities: caps });
      expect(restricted.error?.message).toMatch(/undefined function/);
      expect((await test({ ...args, capabilities: 'v1.0.0' })).data?.summary.failures).toBe(1);
    },
  );

  it('refuses a config that imports from outside, and runs one that stays inside', async () => {
    const args = { inlinePolicy: PRINT_INPUT };
    for (const [name, text] of [
      ['a.jsonnet', '{a: importstr "../../secret.json"}'],
      ['b.jsonnet', `{a: import "${secret()}"}`],
      ['c.hocon', 'x { include "../../secret.json" }'],
      ['d.hocon', `x { include "${secret()}" }`],
    ] as const) {
      const env = await test({ ...args, files: [await put(`out/${name}`, text)] });
      expect(env.error?.code, name).toBe('PATH_NOT_ALLOWED');
      const inline = await test({
        ...args,
        inlineConfig: text,
        inlineConfigParser: name.split('.')[1],
      });
      expect(inline.error?.code, name).toBe('INVALID_INPUT');
    }

    await put('js/lib/k.libsonnet', '{name: import "deep.libsonnet"}');
    await put('js/lib/deep.libsonnet', '"deep"');
    await put('js/note.txt', 'note');
    const jsonnet = await test({
      ...args,
      files: [
        await put('js/a.jsonnet', '(import "lib/k.libsonnet") + {note: importstr "note.txt"}'),
      ],
    });
    expect(jsonnet.data?.results[0]?.failures[0]?.msg).toBe('{"name":"deep","note":"note"}');

    await put('hocon/base.conf', 'b = 1');
    const hocon = await test({
      ...args,
      files: [await put('hocon/a.hocon', 'x { include "base.conf" }')],
    });
    expect(hocon.data?.results[0]?.failures[0]?.msg).toBe('{"x":{"b":1}}');
  });

  it('reads the folder it is given, comma and all', async () => {
    await put('Policies/p.rego', policy('deny contains "from Policies"'));
    const data = await put('Policies, prod/x,y/d.json', '{"d": 1}');
    await put('Policies, prod/p.rego', policy('deny contains sprintf("prod %v", [data.d])'));
    const env = await test({
      inlineConfig: 'a: 1',
      policy: join(project, 'Policies, prod', 'p.rego'),
      data: [dirname(data)],
    });
    expect(env.data?.results[0]?.failures.map((f) => f.msg)).toEqual(['prod 1']);
    const both = await test({
      inlineConfig: 'a: 1',
      policy: [join(project, 'Policies'), join(project, 'Policies, prod')],
    });
    expect(both.data?.results[0]?.failures.map((f) => f.msg)).toEqual(['from Policies']);
  });
});

describe.skipIf(!available)('conftest settings on disk', () => {
  it('do not change the verdict or what is read, and are named', async () => {
    const dir = join(project, 'settings');
    await put(
      'settings/policy/p.rego',
      policy('deny contains "denied"\n\ndeny contains data.secret.token'),
    );
    const file = await put('settings/a.yaml', 'a: 1\n');
    const text = 'no-fail = true\nquiet = true\nnamespace = ["other"]\ndata = ["../.."]\n';
    const settings = await put('settings/conftest.toml', text);
    await put('settings/policy/conftest.toml', text);

    // In the folder that holds the file, as when a client starts the server there.
    const result = await new ConftestCli(config).test({
      files: [file],
      policy: join(dir, 'policy'),
      cwd: dir,
    });
    expect(result.exitCode).toBe(1);

    await rm(join(dir, 'policy', 'conftest.toml'));
    const env = await test({ files: [file], policy: join(dir, 'policy') });
    expect(env.data?.passed).toBe(false);
    expect(env.data?.summary.failures).toBe(1);
    expect(JSON.stringify(env.data)).not.toContain('OUTSIDE');
    expect(env.warnings).toContainEqual(
      expect.stringContaining(`${settings} sets no-fail, namespace, data,`),
    );
  });
});

describe.skipIf(!available)('runs that conftest passes unchecked', () => {
  const KINDS = policy('deny contains input.kind if input.kind != "Good"');

  it('counts the documents conftest reads as conftest does', async () => {
    const doc = (n: number) => `kind: K${n}\n`;
    const shapes: Record<string, string> = {
      plain: `${doc(1)}---\n${doc(2)}---\n${doc(3)}`,
      helm: `---\n# Source: x/a.yaml\n${doc(1)}---\n# Source: x/b.yaml\n${doc(2)}`,
      crd: `# Copyright\n---\n${doc(1)}spec:\n  text: |\n    a\n    ---\n    b\n---\n${doc(2)}`,
      crlf: `${doc(1)}---\n${doc(2)}`.replaceAll('\n', '\r\n'),
      mixed: `${doc(1)}---\n${doc(2)}---\r\n${doc(3)}`,
      comment: `${doc(1)}--- # two\n${doc(2)}---\n${doc(3)}`,
      space: `${doc(1)}--- \n${doc(2)}`,
      dots: `${doc(1)}...\n${doc(2)}`,
      dotsAndDashes: `${doc(1)}...\n---\n${doc(2)}`,
      directive: `%YAML 1.1\n---\n${doc(1)}---\n${doc(2)}`,
      empties: `---\n---\n${doc(1)}---\n--- # x\n${doc(2)}`,
      flow: `{kind: K1}\n---\n{kind: K2}\n--- {kind: K3}\n`,
    };
    const files: string[] = [];
    for (const [name, text] of Object.entries(shapes)) {
      files.push(await put(`docs/${name}.yaml`, text));
    }
    const result = await new ConftestCli(config).test({ files, inlinePolicy: KINDS });
    const results = JSON.parse(result.stdout) as { filename: string; failures?: unknown[] }[];
    expect(results).toHaveLength(files.length);
    for (const { filename, failures } of results) {
      const name = basename(filename, '.yaml');
      expect(readYaml(shapes[name]!).read, name).toBe(failures?.length ?? 0);
    }
  });

  it('does not pass a file with a document conftest missed, and reads an inline one whole', async () => {
    const text = 'kind: Good\n--- # deployment\nkind: Bad\n';
    const file = await put('missed.yaml', text);
    const env = await test({ files: [file], inlinePolicy: KINDS });
    expect(env.data?.passed).toBe(false);
    expect(env.data?.notChecked?.[0]).toMatch(/missed\.yaml: conftest read 1 of 2 documents/);
    const utf16 = await put('u16.yaml', Buffer.from(`\uFEFF${text}`, 'utf16le'));
    const encoded = await test({ files: [utf16], inlinePolicy: KINDS });
    expect(encoded.data?.notChecked?.[0]).toMatch(/UTF-16/);
    const inline = await test({ inlineConfig: text, inlinePolicy: KINDS });
    expect(inline.data?.results[0]?.failures.map((f) => f.msg)).toEqual(['Bad']);
  });

  it('does not pass empty configs', async () => {
    for (const [name, text] of [
      ['zero.yaml', ''],
      ['helm.yaml', '---\n# Source: x\n---\n# Source: y\n'],
      ['list.json', '[]'],
    ] as const) {
      const env = await test({ files: [await put(name, text)], inlinePolicy: KINDS });
      expect(env.data, name).toMatchObject({ passed: false, nothingEvaluated: true });
      expect(env.data?.notChecked?.[0], name).toMatch(/nothing to check/);
    }
  });

  it.each([
    'deny := input.kind == "Bad"',
    'deny if input.kind == "Bad"',
    'default deny := false\n\ndeny := true if input.kind == "Bad"',
    'deny := "wrong" if input.kind == "Bad"',
    'deny := {"msg": "wrong"} if input.kind == "Bad"',
    'deny["wrong"] := true if input.kind == "Bad"',
    'deny.kind contains "wrong" if input.kind == "Bad"',
    'deny contains ["wrong", input.kind] if input.kind == "Bad"',
  ])('does not pass a rule conftest cannot report: %s', async (rule) => {
    const args = { inlineConfig: 'kind: Bad', inlinePolicy: policy(rule) };
    const raw = await new ConftestCli(config).test(args);
    expect(raw.exitCode, raw.stderr).toBe(0);
    const env = await test(args);
    expect(env.data).toMatchObject({ passed: false, nothingEvaluated: true });
    expect(env.data?.notChecked?.[0]).toMatch(/conftest cannot report anything from: deny/);
  });

  it('does not pass a rule that broke on a built-in error, unless told to', async () => {
    const args = {
      inlineConfig: 'name: api\nkind: Bad',
      inlinePolicy: policy(
        'deny contains "big" if to_number(input.name) > 3\n\nwarn contains "w" if input.kind == "Bad"',
      ),
    };
    const env = await test(args);
    expect(env.data?.passed).toBe(false);
    expect(env.data?.summary.warnings).toBe(1);
    expect(env.data?.notChecked?.[0]).toMatch(/to_number: .*policy\.rego:5\)/);
    expect((await test({ ...args, strictBuiltinErrors: false })).data?.passed).toBe(true);

    const dir = join(project, 'broken-test');
    await put('broken-test/p.rego', args.inlinePolicy);
    await put('broken-test/p_test.rego', policy('test_a if not deny.big with input.name as "api"'));
    expect((await verify({ policy: dir })).data?.passed).toBe(true);
    const strict = await verify({ policy: dir, strictBuiltinErrors: true });
    expect(strict.data?.passed).toBe(false);
    expect(strict.data?.notChecked?.[0]).toMatch(/to_number: .*p\.rego:5\)/);
  });

  it('does not pass a single-file policy under combine', async () => {
    const files = [await put('one.yaml', 'kind: Bad\n'), await put('two.yaml', 'kind: Bad\n')];
    const env = await test({ files, inlinePolicy: KINDS, combine: true });
    expect(env.data?.passed).toBe(false);
    expect(env.data?.notChecked?.[0]).toMatch(/reads input\.kind as for a single file/);
    const iterating = policy(
      'deny contains f.path if { some f in input; f.contents.kind == "Bad" }',
    );
    const right = await test({ files, inlinePolicy: iterating, combine: true });
    expect(right.data?.summary.failures).toBe(2);
    expect(right.data?.notChecked).toBeUndefined();
  });

  it('leaves out the files `ignore` matches, and names those conftest skips', async () => {
    const dir = join(project, 'folder');
    await put('folder/good.yaml', 'kind: Good\n');
    await put('folder/vendor/bad.yaml', 'kind: Bad\n');
    const template = await put('folder/deploy.yaml.tpl', 'kind: Bad\n');
    const all = await test({ files: [dir], inlinePolicy: KINDS });
    expect(all.data?.summary).toMatchObject({ passed: 1, failed: 1 });
    expect(all.warnings).toEqual([expect.stringContaining(template)]);
    const env = await test({ files: [dir], inlinePolicy: KINDS, ignore: 'vendor|tpl' });
    expect(env.data?.passed).toBe(true);
    expect(env.data?.results).toHaveLength(1);
    expect(env.warnings).toBeUndefined();
    const none = await test({ files: [dir], inlinePolicy: KINDS, ignore: '.' });
    expect(none.error?.hint).toMatch(/`ignore` leaves no file/);
  });

  it('tells a namespace without tests from a folder without tests', async () => {
    await put('ns/p_test.rego', 'package main_test\n\nimport rego.v1\n\ntest_a if true\n');
    await put('todo/p_test.rego', 'package main\n\nimport rego.v1\n\ntodo_test_a if true\n');
    const ns = await verify({ policy: join(project, 'ns'), namespace: 'main' });
    expect(ns.error?.message).toMatch(/The tests are in main_test/);
    const todo = await verify({ policy: join(project, 'todo') });
    expect(todo.data).toMatchObject({ passed: false, summary: { totalSkipped: 1 } });
  });

  it.each([
    ['x.tfstate', '{}', {}, /`parser` to json/],
    ['tfplan', '{}', {}, /terraform show -json/],
    ['only/readme.md', 'hi', { folder: true }, /holds no file whose name/],
  ])('has advice for %s', async (name, text, { folder }: { folder?: boolean }, hint) => {
    const file = await put(name, text);
    const env = await test({ files: [folder ? dirname(file) : file], inlinePolicy: KINDS });
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(env.error?.hint).toMatch(hint);
  });

  it.each([
    ['deny[msg] if { msg := "x" }', /`deny contains msg if/],
    ['deny contains {"id": 1}', /without a `msg` string/],
    ['deny_text(x) := x', /a function cannot have such a name/],
  ])('has advice for the policy %s', async (rule, hint) => {
    const env = await test({ inlineConfig: 'a: 1', inlinePolicy: policy(rule) });
    expect(env.error?.code).toBe('INVALID_REGO');
    expect(env.error?.hint).toMatch(hint);
  });
});
