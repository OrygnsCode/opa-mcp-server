/**
 * `rego_migrate_v1` on modules that are loaded together, against the real
 * binary: libraries whose rules are renamed, calls into code that was not
 * given, and writing the result.
 */
import { spawnSync } from 'node:child_process';
import { chmodSync } from 'node:fs';
import { cp, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import type { Config } from '../../src/config.js';
import { registerAuthoringTools } from '../../src/tools/authoring/index.js';
import type {
  RegoMigrateProjectOutput,
  RegoMigrateV1Output,
} from '../../src/tools/authoring/migrate-v1.js';
import { baseConfig, callTool, fixturePath, makeServer } from '../unit/tools/_helpers.js';

const OPA = process.env['OPA_BINARY'] ?? 'opa';

let root: string;
let dir: string;
let n = 0;
let config: Config;

const call = <T>(input: Record<string, unknown>, overrides: Partial<Config> = {}) => {
  const server = makeServer();
  registerAuthoringTools(server, { ...config, ...overrides });
  return callTool<T>(server, 'rego_migrate_v1', input);
};
const migrate = (input: Record<string, unknown> = {}, overrides?: Partial<Config>) =>
  call<RegoMigrateProjectOutput>({ paths: [dir], ...input }, overrides);
const migrateSource = (input: Record<string, unknown>) => call<RegoMigrateV1Output>(input);

/** Write a project into `dir`: relative path to text. */
const project = async (files: Record<string, string>): Promise<void> => {
  for (const [name, text] of Object.entries(files)) {
    const file = join(dir, ...name.split('/'));
    await mkdir(dirname(file), { recursive: true });
    await writeFile(file, text);
  }
};
const text = (name: string) => readFile(join(dir, ...name.split('/')), 'utf8');
const opa = (args: string[]) => spawnSync(OPA, args, { cwd: dir, encoding: 'utf8' });

beforeAll(async () => {
  root = await mkdtemp(join(tmpdir(), 'opa mcp migré-'));
  config = {
    ...baseConfig,
    opaBinary: OPA,
    subprocessTimeoutMs: 60_000,
    allowedPaths: [root],
  };
});
beforeEach(async () => {
  dir = join(root, `p${n++}`);
  await mkdir(dir);
});
afterAll(() => rm(root, { recursive: true, force: true }));

const POD = {
  review: {
    object: {
      metadata: { labels: { owner: 'X' } },
      spec: {
        containers: [
          { name: 'debug', image: 'docker.io/x' },
          { name: 'agent', image: 'ghcr.io/a', securityContext: { privileged: true } },
          { name: 'b', image: 'ghcr.io/a', securityContext: { privileged: true } },
        ],
      },
    },
  },
  parameters: {
    labels: [{ key: 'owner', allowedRegex: '^[a-z]+$' }, { key: 'team' }],
    repos: ['ghcr.io/'],
    deniedNames: ['debug'],
    exempt: ['agent'],
    trusted: ['agent'],
  },
};

describe('a Gatekeeper style library', () => {
  beforeEach(() => cp(fixturePath('migrate', 'gatekeeper'), dir, { recursive: true }));

  it('is converted as one, and every rule and test decides the same', async () => {
    const env = await migrate({ inputs: [{}, POD] });
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    const out = env.data!;
    expect(out.valid, JSON.stringify(out.errors)).toBe(true);
    expect(out.summary).toEqual({ files: 7, changed: 7, unchanged: 0, failed: 0 });
    expect(out.equivalence).toMatchObject({ compared: 2, identical: true, differences: [] });
    expect(out.equivalence?.rules).toContain('data.k8srequiredlabels.test_labelled_is_allowed');
    // Files are left alone.
    expect(await text('lib/collections.rego')).toBe(
      await readFile(fixturePath('migrate', 'gatekeeper', 'lib', 'collections.rego'), 'utf8'),
    );
  });

  it('follows a renamed rule into every module that calls it', async () => {
    const { files } = (await migrate()).data!;
    const diff = (name: string) => files.find((f) => f.file === name)!.diff!;
    expect(diff('lib/collections.rego')).toContain('+contains_(arr, elem) if {');
    // The same package in the next file, where it had looked like the built-in.
    expect(diff('lib/collections_more.rego')).toContain('ok := contains_(arr, e)');
    expect(diff('allowed-repos/src.rego')).toContain(
      '+import data.lib.collections.contains_ as has',
    );
    expect(diff('privileged/src.rego')).toContain('data.lib.collections.contains_(input');
    expect(diff('privileged/src.rego')).toContain('contains_all(');
  });

  it('with write, leaves a project that passes its own tests as v1', async () => {
    const env = await migrate({ write: true, inputs: [{}] });
    expect(env.data).toMatchObject({ valid: true, written: true });
    expect(env.data?.files.every((f) => f.diff === undefined)).toBe(true);
    const tests = opa(['test', '.']);
    expect(tests.stdout).toMatch(/PASS: 3\/3/);
    // And has nothing left to do.
    const again = await migrate({ write: true });
    expect(again.data).toMatchObject({
      valid: true,
      written: false,
      summary: { files: 7, changed: 0, unchanged: 7, failed: 0 },
      files: [],
    });
  });

  it('is offered its own tests as a comparison', async () => {
    expect((await migrate()).data?.notes?.join('\n')).toMatch(/3 test\(s\).*inputs: \[\{\}\]/);
  });

  it('migrates one template against the libraries in dataPaths, as v0', async () => {
    const input = { paths: [join(dir, 'allowed-repos')], inputs: [{}, POD] };
    const without = await migrate(input);
    expect(without.data).toMatchObject({ valid: true });
    expect(without.data?.definedElsewhere).toEqual([
      'data.lib.exempt_container.is_exempt',
      'data.lib.collections["contains"]',
    ]);
    expect(without.data?.equivalence).toBeUndefined();

    const withLib = await migrate({ ...input, dataPaths: [join(dir, 'lib')] });
    expect(withLib.data).toMatchObject({
      valid: true,
      root: join(dir, 'allowed-repos'),
      summary: { files: 1 },
      equivalence: { identical: true },
    });
    expect(withLib.data).not.toHaveProperty('definedElsewhere');
    expect(withLib.data?.notes?.join('\n')).toMatch(
      /do not load together until those are migrated/,
    );
  });

  it('migrates one `source` the same way', async () => {
    const source = await text('allowed-repos/src.rego');
    const alone = await migrateSource({ source, inputs: [POD] });
    expect(alone.data).toMatchObject({ valid: true, errors: [] });
    expect(alone.data?.definedElsewhere).toHaveLength(2);
    expect(alone.data?.notes.join('\n')).toMatch(/`inputs` were not compared/);
    const withLib = await migrateSource({
      source,
      inputs: [POD],
      dataPaths: [join(dir, 'lib')],
    });
    expect(withLib.data).toMatchObject({ valid: true, equivalence: { identical: true } });
    expect(withLib.data?.migrated).toContain('import data.lib.collections.contains_ as has');
  });
});

describe('a Conftest style project', () => {
  const files = {
    'policy/deny.rego': `package main

import data.kubernetes

name = input.metadata.name

deny[msg] {
  kubernetes.is_deployment
  not input.spec.template.spec.securityContext.runAsNonRoot
  msg = sprintf("Containers must not run as root in Deployment %s", [name])
}

deny[msg] {
  kubernetes.is_deployment
  not required_deployment_selectors
  any([startswith(name, p) | p := data.protected[_]])
  msg = sprintf("Deployment %s must provide app/release labels for pod selectors", [name])
}
`,
    'policy/labels.rego': `package main

required_deployment_selectors {
  input.spec.selector.matchLabels.app
  input.spec.selector.matchLabels.release
}

warn[msg] {
  not any([true | input.metadata.labels[_]])
  not exempt[name]
  msg = sprintf("%s has no labels", [name])
}
`,
    'policy/exempt.rego': `package main

exempt[n] { n := data.exempt[_] }
`,
    'policy/kubernetes.rego': `package kubernetes

is_service { input.kind = "Service" }

is_deployment { input.kind = "Deployment" }
`,
    'policy/data.yaml': 'protected: [prod-]\nexempt: [prod-b]\n',
  };
  const deployment = (name: string) => ({ kind: 'Deployment', metadata: { name }, spec: {} });

  it('shares one helper among the modules of a package in a folder', async () => {
    // The test file comes first by name and needs the helper too, but a policy is
    // deployed without its tests.
    const uses = 'package main\n\ntest_any { any([true]) }\n';
    await project({ ...files, 'policy/a_test.rego': uses });
    const env = await migrate({
      inputs: [deployment('prod-a'), deployment('prod-b'), deployment('dev'), {}],
      dataPaths: [join(dir, 'policy')],
    });
    expect(env.data?.valid, JSON.stringify(env.data?.errors)).toBe(true);
    expect(env.data?.equivalence).toMatchObject({ compared: 4, identical: true });
    expect(env.data?.notes?.join('\n') ?? '').not.toMatch(/reads `data`/);
    const helpers = env.data!.files.filter((f) => f.diff!.includes('+any_true(xs) := r if {'));
    expect(helpers.map((f) => f.file)).toEqual(['deny.rego']);
    const labels = env.data!.files.find((f) => f.file === 'labels.rego')!;
    expect(labels.notes?.[0]).toMatch(/added to another module of the package in this folder/);
  });

  it('names a rule of the same package that is in a file it was not given', async () => {
    const env = await migrateSource({ source: files['policy/labels.rego'], inputs: [{}] });
    expect(env.data).toMatchObject({ valid: true, definedElsewhere: ['exempt', 'name'] });
    const errors = await migrateSource({
      source: `${files['policy/labels.rego']}\nbroken { x := 1 + "a"; exempt[x] }\n`,
    });
    // The stand-in lets opa get as far as the errors behind the missing rule.
    expect(errors.data).toMatchObject({ valid: false });
    expect(errors.data?.errors[0]).toMatchObject({ code: 'rego_type_error', inOriginal: true });
  });

  it('gives each folder its own helper, since either may be loaded alone', async () => {
    const rule = (i: number) => `package main\n\ndeny[m] { any(input.xs); m := "${i}" }\n`;
    await project({ 'team-a/p.rego': rule(1), 'team-b/p.rego': rule(2) });
    const env = await migrate({ write: true });
    expect(env.data?.written).toBe(true);
    for (const team of ['team-a', 'team-b']) {
      expect(opa(['check', team]).status, team).toBe(0);
    }
  });
});

describe('a project with something left to do', () => {
  it('names the file and line that could not be converted, for every such file', async () => {
    await project({
      'a.rego': 'package a\n\nallow {\n  input.x\n',
      'b.rego': 'package b\n\nimport data.x.lib\nimport data.y.lib\n\nallow { lib.f }\n',
      'c.rego': 'package c\n\nallow { input.x }\n',
    });
    const env = await migrate({ write: true });
    expect(env.data).toMatchObject({
      valid: false,
      written: false,
      summary: { files: 3, changed: 1, failed: 2 },
    });
    const [a, b] = env.data!.files;
    expect(a).toMatchObject({ file: 'a.rego', errors: [{ line: 5, in: 'original' }] });
    expect(b).toMatchObject({ file: 'b.rego', errors: [{ line: 4, code: 'rego_compile_error' }] });
    expect(await text('c.rego')).toBe('package c\n\nallow { input.x }\n');
  });

  it('locates an error by file, quotes the line, and says when the original has it', async () => {
    await project({
      'lib/a.rego': 'package lib.a\n\nf(x) { x > 1 }\n',
      'b.rego': 'package b\n\nimport data.lib.a\n\nallow { a.f(1, 2, 3) }\n',
    });
    const env = await migrate({ inputs: [{}] });
    expect(env.data?.valid).toBe(false);
    expect(env.data?.errors?.[0]).toMatchObject({
      location: { file: 'b.rego' },
      text: expect.stringContaining('a.f(1, 2, 3)'),
      inOriginal: true,
    });
    expect(JSON.stringify(env)).not.toMatch(/orygn-/);
    expect(env.data?.notes?.join('\n')).toMatch(/The original has every one of these errors too/);
  });

  it('counts a misspelled function of a module that was given as an error', async () => {
    await project({
      'lib.rego': 'package lib\n\nis_ok(x) { x == 1 }\n',
      'b.rego': 'package b\n\nallow { data.lib.isok(input.x) }\n',
    });
    const env = await migrate();
    expect(env.data?.valid).toBe(false);
    expect(env.data?.errors?.[0]?.message).toBe('undefined function data.lib.isok');
    expect(env.data).not.toHaveProperty('definedElsewhere');
  });
});

describe('modules that run on v1 already', () => {
  it('are left as they are, and follow a rule renamed elsewhere', async () => {
    const untouched =
      'package newer\n\nimport rego.v1\n\nallow if   input.x == 1 # spacing opa fmt would change\n';
    const v2 = 'package v2\n\nimport rego.v2\n\nallow if   not input.blocked\n';
    const constants = 'package constants\n\nimport future.keywords.in\n\nports := {80,443}\n';
    await project({
      'lib.rego': 'package lib\n\ncontains(xs, x) { xs[_] == x }\n',
      'constants.rego': constants,
      'newer.rego': untouched,
      'v2.rego': v2,
      'caller.rego':
        'package caller\n\nallow if data.lib["contains"](input.xs, 1)\n\nother if contains("ab", "a")\n',
    });
    const env = await migrate({ write: true });
    expect(env.data, JSON.stringify(env)).toMatchObject({
      valid: true,
      written: true,
      summary: { files: 5, changed: 2, unchanged: 3 },
    });
    expect(await text('constants.rego')).toBe(constants);
    expect(await text('newer.rego')).toBe(untouched);
    expect(await text('v2.rego')).toBe(v2);
    expect(await text('caller.rego')).toBe(
      'package caller\n\nallow if data.lib["contains_"](input.xs, 1)\n\nother if contains("ab", "a")\n',
    );
    expect(opa(['check', '.']).status).toBe(0);
  });

  it('leaves `import rego.v2` in a source', async () => {
    const source = 'package p\n\nimport rego.v2\n\nallow if not input.blocked\n';
    const env = await migrateSource({ source, inputs: [{}] });
    expect(env.data).toMatchObject({ migrated: source, changed: false, valid: true, errors: [] });
  });
});

describe('write', () => {
  const V0 = 'package p\n\nallow { input.x }\n';

  it('keeps CRLF line endings', async () => {
    await project({ 'p.rego': V0.replaceAll('\n', '\r\n') });
    expect((await migrate({ write: true })).data?.written).toBe(true);
    expect(await text('p.rego')).toBe(
      'package p\r\n\r\nimport rego.v1\r\n\r\nallow if input.x\r\n',
    );
  });

  it('writes nothing when an input is decided differently', async () => {
    // Each side makes its own identifier, so the two never agree.
    const policy = 'package p\n\nid = uuid.rfc4122("a") { input.x }\n';
    await project({ 'p.rego': policy });
    const env = await migrate({ write: true, inputs: [{ x: 1 }] });
    expect(env.data).toMatchObject({
      valid: true,
      written: false,
      equivalence: { identical: false },
    });
    expect(await text('p.rego')).toBe(policy);
  });

  it('writes nothing while the comparison or a renamed library is missing', async () => {
    const lib = 'package lib\n\ncontains(xs, x) { xs[_] == x }\n';
    const caller = 'package p\n\nallow { data.lib.contains(input.xs, 1) }\n';
    await project({ 'lib/lib.rego': lib, 'app/p.rego': caller });
    const app = { paths: [join(dir, 'app')], write: true };
    const renamed = await migrate({ ...app, dataPaths: [join(dir, 'lib')] });
    expect(renamed.data).toMatchObject({ valid: true, written: false });
    expect(renamed.data?.notes?.at(-1)).toMatch(/give those modules in `paths`/);
    const uncompared = await migrate({ ...app, inputs: [{ xs: [1] }] });
    expect(uncompared.data).toMatchObject({ valid: true, written: false });
    expect(uncompared.data?.notes?.at(-1)).toMatch(/not compared/);
    expect(await text('app/p.rego')).toBe(caller);
    expect((await migrate({ write: true, inputs: [{ xs: [1] }] })).data?.written).toBe(true);
  });

  it('does not write a file it could not read exactly', async () => {
    const latin1 = Buffer.from('package p\n\n# caf\xe9\nallow { input.x }\n', 'latin1');
    await writeFile(join(dir, 'p.rego'), latin1);
    const env = await migrate({ write: true });
    expect(env.data?.written ?? false).toBe(false);
    expect(await readFile(join(dir, 'p.rego'))).toEqual(latin1);
  });

  it('puts back what it wrote when a later file cannot be written', async (ctx) => {
    await project({ 'a.rego': V0, 'b.rego': V0.replace('package p', 'package q') });
    chmodSync(join(dir, 'b.rego'), 0o444);
    if (process.getuid?.() === 0) return ctx.skip();
    const env = await migrate({ write: true });
    chmodSync(join(dir, 'b.rego'), 0o644);
    expect(env.error).toMatchObject({
      code: 'PATH_NOT_WRITABLE',
      message: expect.stringContaining('b.rego'),
    });
    expect(await text('a.rego')).toBe(V0);
    expect(await text('b.rego')).toContain('allow { input.x }');
  });

  it('is refused for a file in a protected folder, and for a source', async () => {
    await project({ '.claude/p.rego': V0, 'q.rego': V0 });
    const env = await migrate({ write: true });
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
    expect(await text('q.rego')).toBe(V0);
    expect((await migrateSource({ source: V0, write: true })).error?.code).toBe('INVALID_INPUT');
  });
});

it('does not call two versions equal when policies are isolated and neither runs', async () => {
  const source =
    'package p\n\nvalid { json.match_schema(input, {"type": "object"})[0] }\n\nother { input.x }\n';
  const free = await migrateSource({ source, inputs: [{ x: 1 }] });
  expect(free.data).toMatchObject({ valid: true, equivalence: { identical: true } });
  const isolated = await call<RegoMigrateV1Output>(
    { source, inputs: [{ x: 1 }] },
    { isolatePolicies: true },
  );
  expect(isolated.data?.valid).toBe(true);
  expect(isolated.data?.equivalence).toBeUndefined();
  expect(isolated.data?.notes.at(-1)).toMatch(/neither version.*json\.match_schema/);
});

describe('a large project', () => {
  it('keeps the verdict and counts what it leaves out', async () => {
    const rules = Array.from({ length: 80 }, (_, i) => `r${i} { input.a${i} == ${i} }`).join(
      '\n\n',
    );
    await project(
      Object.fromEntries(
        Array.from({ length: 20 }, (_, i) => [`m${i}.rego`, `package m${i}\n\n${rules}\n`]),
      ),
    );
    const env = await migrate({ inputs: [{ a1: 1 }] });
    const out = env.data!;
    expect(out).toMatchObject({ valid: true, summary: { files: 20, changed: 20 } });
    expect(out.equivalence).toMatchObject({ identical: true });
    expect(out.equivalence!.rules.length + out.equivalence!.rulesOmitted!).toBe(1600);
    expect(out.files).toHaveLength(20);
    expect(out.diffsOmitted).toBeGreaterThan(0);
    expect(out.diffsOmitted! + out.files.filter((f) => f.diff).length).toBe(20);
    expect(JSON.stringify(env).length).toBeLessThan(50_000);

    const small = (await migrate({}, { maxResponseBytes: 500 })).data!;
    expect(small).toMatchObject({ valid: true, summary: { files: 20 } });
    expect(small.files.length + small.filesOmitted!).toBe(20);
  });
});

it('refuses a call without Rego, with both forms, or with neither', async () => {
  await project({ 'data.json': '{}' });
  expect((await migrate()).error?.message).toMatch(/no \.rego file/);
  expect((await migrate({ source: 'package p\n' })).error?.message).toMatch(/either/);
  expect((await call({})).error?.message).toMatch(/either/);
  const dataOnly = { source: 'package p\n', dataPaths: [join(dir, 'data.json')] };
  expect((await migrateSource(dataOnly)).error?.message).toMatch(/holds data only/);
});

it('reads no schema outside the allowed folders', async () => {
  const outside = join(tmpdir(), 'outside-schema.json');
  await project({
    'p.rego': `package p\n\n# METADATA\n# schemas:\n#   - input: {"$ref": "file:///${outside.replaceAll('\\', '/').replace(/^\//, '')}"}\nallow { input.x }\n`,
  });
  const env = await migrate();
  expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
  expect(env.error?.message).toContain('p.rego');
});
