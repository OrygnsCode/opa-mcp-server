/**
 * What conftest_test and conftest_verify make of a run: when `passed` can be
 * true, and what they say when it cannot. conftest and opa are mocked; the
 * same cases run against the real conftest in tests/integration.
 */
import { mkdir, mkdtemp, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const { mockRun } = vi.hoisted(() => ({ mockRun: vi.fn<typeof runBinary>() }));
vi.mock('../../../src/lib/subprocess.js', () => ({
  runBinary: (binary: string, opts: SpawnOptions) => {
    if (opts.args[0] === '--version') {
      return Promise.resolve(spawnSuccess('Conftest: 0.71.1\nOPA: 1.21.1\n'));
    }
    if (opts.args[0] === 'capabilities') {
      return Promise.resolve(spawnSuccess(JSON.stringify({ builtins: [] })));
    }
    return mockRun(binary, opts);
  },
}));

import type { Config } from '../../../src/config.js';
import type { runBinary, SpawnOptions, SpawnResult } from '../../../src/lib/subprocess.js';
import { registerConftestTools } from '../../../src/tools/conftest/index.js';
import type { ConftestTestOutput } from '../../../src/tools/conftest/test.js';
import type { ConftestVerifyOutput } from '../../../src/tools/conftest/verify.js';
import { baseConfig, callTool, makeServer, spawnFailure, spawnSuccess } from './_helpers.js';

let dir: string;
let config: Config;

beforeEach(async () => {
  dir = await realpath(await mkdtemp(join(tmpdir(), 'orygn-verdict-')));
  config = { ...baseConfig, allowedPaths: [dir] };
  await put('policy/main.rego', 'package main\n\ndeny contains "x" if input.x\n');
  await put('a.yaml', 'kind: A\n');
  mockRun.mockReset();
});
afterEach(() => rm(dir, { recursive: true, force: true }));

async function put(name: string, text: string): Promise<string> {
  const path = join(dir, name);
  await mkdir(dirname(path), { recursive: true });
  await writeFile(path, text);
  return path;
}

type Entry = Record<string, unknown>;
const clean = (filename: string, namespace = 'main'): Entry => ({
  filename,
  namespace,
  successes: 1,
});
const printed = (...entries: Entry[]): SpawnResult => ({
  ...spawnSuccess(JSON.stringify(entries)),
  exitCode: entries.some((e) => e['failures']) ? 1 : 0,
});

const call = <T>(tool: string, args: Entry, cfg = config) => {
  const server = makeServer();
  registerConftestTools(server, cfg);
  return callTool<T>(server, tool, { policy: join(dir, 'policy'), ...args });
};
const test = (args: Entry, cfg?: Config) => call<ConftestTestOutput>('conftest_test', args, cfg);
const testFile = (args: Entry = {}) => {
  const file = join(dir, 'a.yaml');
  mockRun.mockResolvedValueOnce(printed(clean(file)));
  return test({ files: [file], ...args });
};

describe('a clean run', () => {
  it('passes, and has nothing more to say', async () => {
    const env = await testFile();
    expect(env.data).toEqual({
      passed: true,
      results: [expect.objectContaining({ successes: 1 })],
      summary: {
        passed: 1,
        unchecked: 0,
        failed: 0,
        warnings: 0,
        skipped: 0,
        successes: 1,
        failures: 0,
      },
    });
    expect(env.warnings).toBeUndefined();
  });

  it('does not pass on the exit code alone', async () => {
    const file = join(dir, 'a.yaml');
    const failing = { ...clean(file), failures: [{ msg: 'x' }] };
    mockRun.mockResolvedValueOnce({ ...printed(failing), exitCode: 0 });
    expect((await test({ files: [file] })).data?.passed).toBe(false);
  });
});

describe('configs that were not read', () => {
  it('names the documents conftest missed', async () => {
    const file = await put('a.yaml', 'kind: A\n--- # second\nkind: B\n');
    const env = await testFile();
    expect(env.data?.passed).toBe(false);
    expect(env.data?.nothingEvaluated).toBeUndefined();
    expect(env.data?.notChecked).toEqual([
      `${file}: conftest read 1 of 2 documents. conftest splits only at a line that is exactly \`---\`; line 2 is \`--- # second\`.`,
    ]);
    expect(env.data?.summary).toMatchObject({ passed: 0, unchecked: 1 });
  });

  it('does not pass when every file is empty, and says so in passing when one is', async () => {
    const empty = await put('empty.yaml', '---\n# Source: x\n');
    mockRun.mockResolvedValueOnce(printed(clean(empty)));
    const all = await test({ files: [empty] });
    expect(all.data).toMatchObject({ passed: false, nothingEvaluated: true });
    expect(all.data?.notChecked).toEqual([expect.stringMatching(/empty\.yaml holds nothing/)]);

    const file = join(dir, 'a.yaml');
    mockRun.mockResolvedValueOnce(printed(clean(file), clean(empty)));
    const one = await test({ files: [file, empty] });
    expect(one.data).toMatchObject({ passed: true, summary: { passed: 1, unchecked: 1 } });
    expect(one.warnings).toEqual([`Nothing to check in 1 of 2 files: ${empty}.`]);
  });

  it('blames an empty list, not the policy, when no rule ran on it', async () => {
    const list = await put('l.json', '[]');
    mockRun.mockResolvedValueOnce(printed({ filename: list, namespace: 'main', successes: 0 }));
    const env = await test({ files: [list] });
    expect(env.data?.notChecked).toEqual([expect.stringMatching(/holds nothing to check/)]);
    expect(mockRun).toHaveBeenCalledTimes(1);
  });

  it('writes an inline config so that conftest splits it', async () => {
    let written = '';
    mockRun.mockImplementationOnce(async (_binary, { args }) => {
      written = await readFile(args.at(-1)!, 'utf8');
      return printed(clean('<inline>'));
    });
    const env = await test({ inlineConfig: 'kind: A\r\n--- # b\nkind: B\r\n' });
    expect(written).toBe('kind: A\n---\nkind: B\n');
    expect(env.data?.passed).toBe(true);
  });

  it('sends back inline text that is not YAML, naming the parser it needs', async () => {
    const env = await test({ inlineConfig: 'FROM alpine\nRUN apk add curl\n' });
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(env.error?.hint).toMatch(/set `inlineConfigParser` to dockerfile/);
    expect(mockRun).not.toHaveBeenCalled();

    // The same after conftest failed to read it as YAML.
    mockRun.mockResolvedValue(
      spawnFailure(
        1,
        'Error: running test: parse configurations: parser unmarshal: unmarshal yaml: mapping values are not allowed, path: x',
      ),
    );
    const failed = await test({ inlineConfig: 'FROM alpine\nLABEL a: b\n' });
    expect(failed.error?.hint).toMatch(/looks like dockerfile/);
    const named = await test({ inlineConfig: 'a\nb: c', inlineConfigParser: 'yaml' });
    expect(named.error?.hint).toMatch(/Check `parser`/);
  });

  it('lists the configs a folder holds that conftest skipped, unless they were left out', async () => {
    const skipped = await put('b.yaml.tpl', 'x');
    mockRun.mockResolvedValue(printed(clean(join(dir, 'a.yaml'))));
    const env = await test({ files: [dir] });
    expect(env.data?.passed).toBe(true);
    expect(env.warnings).toEqual([expect.stringContaining(`: ${skipped}. Render a template`)]);
    expect((await test({ files: [dir], ignore: '\\.tpl$' })).warnings).toBeUndefined();
  });
});

describe('rules that did not check', () => {
  it('does not pass on a rule conftest cannot read', async () => {
    await put(
      'policy/main.rego',
      'package main\n\ndeny if input.x\n\nwarn contains "w" if input.w\n',
    );
    const env = await testFile();
    expect(env.data?.passed).toBe(false);
    expect(env.data?.nothingEvaluated).toBeUndefined();
    expect(env.data?.notChecked).toEqual([
      expect.stringMatching(/deny \(main\.rego:3\) gives a boolean.*`deny contains msg if/),
    ]);

    await put('policy/main.rego', 'package main\n\ndeny if input.x\n');
    expect((await testFile()).data).toMatchObject({
      nothingEvaluated: true,
      summary: { passed: 0, unchecked: 1 },
    });
  });

  it('only warns about a warn rule, until warnings count', async () => {
    await put(
      'policy/main.rego',
      'package main\n\ndeny contains "x" if input.x\n\nwarn if input.w\n',
    );
    const env = await testFile();
    expect(env.data?.passed).toBe(true);
    expect(env.warnings).toEqual([expect.stringMatching(/warn \(main\.rego:5\) gives a boolean/)]);
    expect((await testFile({ failOnWarn: true })).data?.passed).toBe(false);
  });

  const stopped = spawnFailure(
    1,
    'Error: running test: query rule: check: query rule: built-in error: [{Code:eval_builtin_error Message:to_number: parsing "a" Location:p.rego:3 StackTrace: err:0x1a} {Code:eval_builtin_error Message:to_number: parsing "b" Location:p.rego:3 StackTrace: err:0x1b}]',
  );

  it('repeats a run a built-in error stopped, and does not pass it', async () => {
    mockRun.mockResolvedValueOnce(stopped);
    const env = await testFile();
    expect(env.data?.passed).toBe(false);
    expect(env.data?.results).toHaveLength(1);
    expect(env.data?.notChecked).toEqual([
      expect.stringContaining(
        'to_number: parsing "a" (p.rego:3), to_number: parsing "b" (p.rego:3). conftest stops',
      ),
    ]);
    expect(
      mockRun.mock.calls.map(([, { args }]) => args.includes('--show-builtin-errors')),
    ).toEqual([true, false]);
  });

  it('ignores built-in errors when told to', async () => {
    const env = await testFile({ strictBuiltinErrors: false });
    expect(env.data?.passed).toBe(true);
    expect(mockRun.mock.calls[0]![1].args).not.toContain('--show-builtin-errors');
  });

  it('says so when conftest is too old to show them', async () => {
    mockRun.mockResolvedValueOnce(spawnFailure(1, 'Error: unknown flag: --show-builtin-errors'));
    const env = await testFile();
    expect(env.data?.passed).toBe(true);
    expect(env.warnings).toEqual([expect.stringMatching(/cannot report built-in errors \(0\.46/)]);
  });

  it('does not pass a policy written for one file under combine', async () => {
    mockRun.mockResolvedValueOnce(printed(clean('Combined')));
    const env = await test({ files: [join(dir, 'a.yaml')], combine: true });
    expect(env.data?.passed).toBe(false);
    expect(env.data?.notChecked).toEqual([
      expect.stringMatching(/the policy reads input\.x as for a single file/),
    ]);
  });

  it('names rules in namespaces that were not tested', async () => {
    await put('policy/s3.rego', 'package terraform.s3\n\ndeny contains "x" if input.y\n');
    const env = await testFile();
    expect(env.data?.passed).toBe(true);
    expect(env.data?.namespacesWithRules).toEqual(['main', 'terraform.s3']);
    expect(env.warnings).toEqual([
      expect.stringMatching(/Only namespace main was tested\. terraform\.s3 also holds rules/),
    ]);
    // Having chosen a namespace, the caller knows there are others.
    expect((await testFile({ namespace: 'main' })).warnings).toBeUndefined();
    expect((await testFile({ allNamespaces: true })).data?.namespacesWithRules).toBeUndefined();
  });

  it('does not pass when one of several namespaces asked for has no rules', async () => {
    const file = join(dir, 'a.yaml');
    mockRun.mockResolvedValueOnce(
      printed(clean(file), { filename: file, namespace: 'typo', successes: 0 }),
    );
    const env = await test({ files: [file], namespace: 'main, typo' });
    expect(env.data?.notChecked).toEqual(['Namespace typo holds no rule that conftest runs.']);
    const { args } = mockRun.mock.calls[0]![1];
    expect(args.filter((_, i) => args[i - 1] === '--namespace')).toEqual(['main', 'typo']);
  });

  it('names data the policy reads and nothing provides', async () => {
    await put(
      'policy/main.rego',
      'package main\n\ndeny contains "x" if input.t in data.denylist.types\n',
    );
    const env = await testFile();
    expect(env.data?.passed).toBe(true);
    expect(env.warnings).toEqual([expect.stringMatching(/reads data\.denylist, which nothing/)]);
    expect((await testFile({ data: [join(dir, 'policy')] })).warnings).toBeUndefined();
  });

  it('counts waived rules', async () => {
    const file = join(dir, 'a.yaml');
    mockRun.mockResolvedValueOnce(
      printed({ ...clean(file), exceptions: [{ msg: 'q' }, { msg: 'r' }] }),
    );
    expect((await test({ files: [file] })).data?.summary.exceptions).toBe(2);
  });
});

describe("the project's settings file", () => {
  it('is named with what it sets that the call did not', async () => {
    const file = await put(
      'conftest.toml',
      '# comment\nno-fail = true\nnamespace = ["k8s"]\noutput = "table"\n[other]\ndata = 1\n',
    );
    expect((await testFile()).warnings).toEqual([
      `${file} sets no-fail, namespace, which this run did not use, so conftest's own command line can give another result. Pass \`namespace\` to match it.`,
    ]);
    await put('conftest.toml', 'namespace = ["k8s"]\npolicy = "p"\n');
    expect((await testFile({ namespace: 'main' })).warnings).toBeUndefined();
  });

  it('is found above the files, but not outside the allowed folders', async () => {
    const nested = await put('proj/k8s/b.yaml', 'kind: B\n');
    const policy = await put('proj/policy/main.rego', 'package main\n\ndeny contains "x"\n');
    await put('conftest.toml', 'no-fail = true\n');
    mockRun.mockResolvedValue(printed(clean(nested)));
    const args = { files: [nested], policy: dirname(policy) };
    expect((await test(args)).warnings).toHaveLength(1);
    const inside = { ...config, allowedPaths: [join(dir, 'proj')] };
    expect((await test(args, inside)).warnings).toBeUndefined();
  });
});

describe('a result over the response cap', () => {
  it('keeps the verdict, the counts and the failures that fit', async () => {
    const file = join(dir, 'a.yaml');
    const failures = Array.from({ length: 200 }, (_, i) => ({ msg: `failure ${i}` }));
    mockRun.mockResolvedValueOnce(
      printed(
        ...Array.from({ length: 100 }, (_, i) => clean(`/clean/${i}.yaml`)),
        { ...clean(file), warnings: [{ msg: 'warning' }] },
        { ...clean(file, 'other'), failures },
      ),
    );
    const env = await test({ files: [file] }, { ...config, maxResponseBytes: 3_000 });
    expect(env.truncated).toBe(true);
    expect(env.data).toMatchObject({
      passed: false,
      summary: { failures: 200, warnings: 1 },
      omitted: { cleanResults: 100 },
    });
    const shown = env.data!.results.flatMap((r) => r.failures.map((f) => f.msg));
    expect(shown.length).toBeGreaterThan(20);
    expect(shown).toEqual(failures.slice(0, shown.length).map((f) => f.msg));
    expect(env.data!.omitted!.messages).toBe(201 - shown.length);
  });

  it('leaves clean entries out before any message', async () => {
    const file = join(dir, 'a.yaml');
    mockRun.mockResolvedValueOnce(
      printed(...Array.from({ length: 100 }, (_, i) => clean(`/clean/${i}.yaml`)), {
        ...clean(file),
        failures: [{ msg: 'x' }],
        warnings: [{ msg: 'w' }],
      }),
    );
    const env = await test({ files: [file] }, { ...config, maxResponseBytes: 3_000 });
    expect(env.data?.omitted).toEqual({ cleanResults: 100 });
    expect(env.data?.results).toHaveLength(1);
  });
});

describe('a run that printed no results', () => {
  const failure = async (stderr: string, args: Entry = {}) => {
    mockRun.mockResolvedValueOnce(spawnFailure(1, `Error: running test: ${stderr}`));
    return (await test({ files: [join(dir, 'a.yaml')], ...args })).error;
  };
  const newParser = 'parse configurations: new parser: new: unknown parser: ';

  it.each([
    [`${newParser}tfstate, path: a.tfstate`, {}, /set `parser` to json/],
    [`${newParser}, path: /p/tfplan`, {}, /terraform show -json tfplan/],
    [`${newParser}, path: /p/config`, {}, /this name has none\. Set `parser`/],
    [`${newParser}tpl, path: a.tpl`, {}, /no parser for \.tpl/],
    [`${newParser}codeowners, path: x`, { parser: 'codeowners' }, /needs conftest 0\.71/],
    [
      "load: loading policies: rule is using 'if' keyword without 'contains' keyword: rule in p.rego at line 3",
      {},
      /`deny contains msg if \{ \.\.\. \}`, not `deny\[msg\] if/,
    ],
    ['parse files: no files found', {}, /Name the files themselves/],
    ['parse files: no files found', { ignore: '.' }, /`ignore` leaves no file/],
    ["parse files: given regexp couldn't be parsed :x", { ignore: '*.a' }, /not a glob/],
    ['query rule: new result: "msg" field must be present and a string', {}, /`msg` string/],
    [
      'evaluating policy: 1 error occurred: 1:1: rego_type_error: function data.main.deny_x used as reference, not called',
      {},
      /a function cannot have such a name/,
    ],
    ['x\nError: unknown flag: --rego-version', { v0Compatible: true }, /leave `v0Compatible` out/],
    ['x\nError: unknown flag: --config-file', {}, /too old for --config-file/],
  ])('has advice for %j', async (stderr, args, hint) => {
    const error = await failure(stderr, args);
    expect(error?.code).toMatch(/^INVALID_/);
    expect(error?.hint).toMatch(hint);
  });

  it('sees that a file it could not read is UTF-16', async () => {
    const file = join(dir, 'plan.json');
    await writeFile(file, Buffer.from('\uFEFF{"a": 1}', 'utf16le'));
    const error = await failure(
      `parse configurations: parser unmarshal: unmarshal json: invalid character, path: ${file}`,
    );
    expect(error?.hint).toMatch(/plan\.json is UTF-16.*Save it as UTF-8/);
  });

  it('leaves the stack out of a panic', async () => {
    mockRun.mockResolvedValueOnce(
      spawnFailure(2, 'panic: open x: no such file\n\ngoroutine 1 [running]:\nmain.main()'),
    );
    const env = await test({ files: [join(dir, 'a.yaml')] });
    expect(env.error?.message).toMatch(/panic: open x: no such file$/);
  });
});

describe('configs that import', () => {
  it('refuses one that reads outside the allowed folders before conftest runs', async () => {
    const file = await put('sub/a.jsonnet', '{a: importstr "../../secret"}');
    for (const files of [[file], [dir]]) {
      const env = await test({ files });
      expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
    }
    const forced = await put('b.txt', 'importstr "/etc/passwd"');
    expect((await test({ files: [forced], parser: 'jsonnet' })).ok).toBe(false);
    const inline = { inlineConfig: '{a: import "b"}', inlineConfigParser: 'jsonnet' };
    expect((await test(inline)).error?.message).toMatch(/inline config cannot read/);
    expect(mockRun).not.toHaveBeenCalled();
  });

  it('runs in the folder of a HOCON file, where its includes are looked up', async () => {
    const file = await put('conf/a.hocon', 'x { include "b.conf" }');
    await put('conf/b.conf', 'y = 1');
    mockRun.mockResolvedValueOnce(printed(clean(file)));
    expect((await test({ files: [file] })).data?.passed).toBe(true);
    expect(mockRun.mock.calls[0]![1].cwd).toBe(dirname(file));
  });
});

describe('conftest_verify', () => {
  const verify = (args: Entry = {}) => call<ConftestVerifyOutput>('conftest_verify', args);

  it('does not pass when every test is skipped', async () => {
    mockRun.mockResolvedValueOnce(
      printed({ filename: 't.rego', namespace: '', skipped: [{ msg: 'data.main.todo_test_a' }] }),
    );
    const env = await verify();
    expect(env.data?.passed).toBe(false);
    expect(env.data?.summary.totalSkipped).toBe(1);
    expect(env.data?.notChecked).toEqual([expect.stringMatching(/Every test is skipped/)]);
  });

  it('says where the tests are when the namespace has none', async () => {
    await put('policy/main_test.rego', 'package main_test\n\ntest_a if true\n');
    mockRun.mockResolvedValue(spawnSuccess('null'));
    const env = await verify({ namespace: 'main' });
    expect(env.error?.code).toBe('NO_TESTS_FOUND');
    expect(env.error?.message).toBe('No test is in package main. The tests are in main_test.');
    expect((await verify()).error?.message).toMatch(/no test rules/);
  });

  it('shows built-in errors only when asked, and then does not pass', async () => {
    const passing = printed({ filename: 't.rego', namespace: '', successes: 1 });
    mockRun.mockResolvedValueOnce(passing);
    expect((await verify()).data?.passed).toBe(true);
    expect(mockRun.mock.calls[0]![1].args).not.toContain('--show-builtin-errors');

    mockRun.mockResolvedValueOnce(
      spawnFailure(
        1,
        'Error: running verification: run test: C:\\my policy\\p.rego:3: eval_builtin_error: to_number: parsing "a"',
      ),
    );
    mockRun.mockResolvedValueOnce(passing);
    const env = await verify({ strictBuiltinErrors: true });
    expect(env.data?.passed).toBe(false);
    expect(env.data?.notChecked).toEqual([
      expect.stringContaining('to_number: parsing "a" (C:\\my policy\\p.rego:3)'),
    ]);
  });
});
