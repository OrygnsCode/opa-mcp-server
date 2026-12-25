/**
 * The generated tests, run by OPA itself: they compile with the policy under
 * `opa check --strict`, `opa fmt` has nothing to change, as written `opa
 * test` skips them all, and renamed they pass, but for the ones marked TODO.
 */
import { spawnSync } from 'node:child_process';
import { cp, mkdir, mkdtemp, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { OpaCli } from '../../src/lib/opa-cli.js';
import {
  registerRegoGenerateTestSkeleton,
  type RegoGenerateTestSkeletonOutput,
} from '../../src/tools/helpers/generate-test-skeleton.js';
import { baseConfig, callTool, fixturePath, makeServer } from '../unit/tools/_helpers.js';

const OPA = process.env['OPA_BINARY'] ?? 'opa';

let workDir: string;
beforeAll(async () => {
  workDir = await mkdtemp(join(tmpdir(), 'orygn-skeleton-'));
  // The server asks at startup: an opa known to be current takes policies on one
  // drive and temp files on another.
  await new OpaCli({ ...baseConfig, opaBinary: OPA }).version();
});
afterAll(async () => {
  await rm(workDir, { recursive: true, force: true });
});

async function generate(args: Record<string, unknown>, extra: object = {}) {
  const server = makeServer();
  const allowedPaths = [workDir, fixturePath()];
  registerRegoGenerateTestSkeleton(server, {
    ...baseConfig,
    opaBinary: OPA,
    allowedPaths,
    ...extra,
  });
  return callTool<RegoGenerateTestSkeletonOutput>(server, 'rego_generate_test_skeleton', args);
}

/** The one test file for a policy given as source. */
async function fileFor(source: string, args: Record<string, unknown> = {}): Promise<string> {
  const env = await generate({ source, ...args });
  expect(env.ok, JSON.stringify(env.error)).toBe(true);
  return env.data!.testFile!;
}

const policy = (rules: string) => `package app.authz\n\nimport rego.v1\n\n${rules}\n`;

/** The name and body of each test, by name. */
function testsIn(file: string): Map<string, string> {
  const found = [...file.matchAll(/^((?:# .*\n)*)todo_test_(\w+) if \{\n([\s\S]*?)\n\}$/gm)];
  return new Map(found.map(([, comment, name, body]) => [name!, `${comment}${body}`]));
}

let runs = 0;

/** Put a policy folder and test files together, and ask OPA what it makes of them. */
async function tryTests(
  policyDir: string | undefined,
  source: string,
  files: string[],
  v0: boolean,
) {
  const dir = join(workDir, `run-${++runs}`);
  if (policyDir !== undefined) await cp(policyDir, dir, { recursive: true });
  else {
    await mkdir(dir);
    await writeFile(join(dir, 'policy.rego'), source);
  }
  const names = files.map((_, i) => `generated_${i}_test.rego`);
  const opa = (...args: string[]) => {
    const flags = v0 ? ['--v0-compatible'] : [];
    const r = spawnSync(OPA, [args[0]!, ...flags, ...args.slice(1)], {
      cwd: dir,
      encoding: 'utf8',
      windowsHide: true,
    });
    return { status: r.status, output: r.stdout + r.stderr };
  };
  await Promise.all(files.map((text, i) => writeFile(join(dir, names[i]!), text)));
  const strict = opa('check', '--strict', '.');
  const unformatted = opa('fmt', '--list', ...names);
  const skipped = opa('test', '.');
  const renamed = files.map((text) => text.replace(/^todo_test_/gm, 'test_'));
  await Promise.all(renamed.map((text, i) => writeFile(join(dir, names[i]!), text)));
  const run = opa('test', '--format=json', '.');
  const records = JSON.parse(run.output) as Array<{ name: string; fail?: boolean }>;
  return {
    strict,
    unformatted,
    skipped,
    count: records.length,
    failed: records.filter((r) => r.fail).map((r) => r.name.replace('test_', '')),
  };
}

const ROOT = fixturePath('shape');
const policies = (await readdir(ROOT)).sort();

describe('the tests generated for a policy', () => {
  for (const tableStyle of [false, true]) {
    it.each(policies)(
      `${tableStyle ? 'as tables' : 'one by one'}: %s`,
      async (name) => {
        const v0 = name.endsWith('_v0');
        const paths = [join(ROOT, name)];
        const env = await generate({ paths, tableStyle, ...(v0 ? { v0Compatible: true } : {}) });
        expect(env.ok, JSON.stringify(env.error)).toBe(true);
        expect(env.warnings).toBeUndefined();
        const files = env.data!.testFiles?.map((f) => f.testFile) ?? [env.data!.testFile!];

        const tried = await tryTests(join(ROOT, name), '', files, v0);
        // The Gatekeeper policy itself is not strict: it calls re_match.
        if (!v0) expect(tried.strict.output).toBe('');
        expect(tried.unformatted.output).toBe('');
        expect(tried.skipped.status).not.toBe(0);
        expect(tried.skipped.output).toMatch(new RegExp(`SKIPPED: ${tried.count}/${tried.count}`));
        const unfinished = files.flatMap((file) =>
          [...testsIn(file)].filter(([, text]) => text.includes('TODO')).map(([test]) => test),
        );
        expect(tried.failed.sort()).toEqual(unfinished.sort());
        expect(tried.count).toBeGreaterThan(unfinished.length);
      },
      60_000,
    );
  }
});

describe('what the tests are', () => {
  it('one per definition, named for what it checks, with the fields it needs missing in turn', async () => {
    const file = await fileFor(
      policy(`default allow := false

allow if {
	input.role == "admin"
	not input.suspended
}

# METADATA
# title: Owners read their own
allow if {
	input.action == "read"
	input.user.id == input.document.owner
}`),
    );
    const tests = testsIn(file);
    expect([...tests.keys()]).toEqual([
      'allow_role_is_admin_not_suspended',
      'allow_role_is_admin_not_suspended_without_role',
      'allow_role_is_admin_not_suspended_with_suspended',
      'allow_owners_read_their_own',
      'allow_owners_read_their_own_without_action',
      'allow_owners_read_their_own_without_id',
      'allow_owners_read_their_own_without_owner',
    ]);
    expect(tests.get('allow_role_is_admin_not_suspended')).toMatch(
      /<inline>:7: allow if[\s\S]*\n\tauthz\.allow with input as \{"role": "admin"\}$/,
    );
    expect(tests.get('allow_role_is_admin_not_suspended_with_suspended')).toBe(
      '\tnot authz.allow with input as {"role": "admin", "suspended": true}',
    );
  });

  it('points at a denial that is lost, and an approval that stays, without a field', async () => {
    const file = await fileFor(
      policy(`deny contains msg if {
	some c in input.containers
	c.privileged
	msg := sprintf("container %s is privileged", [c.name])
}

allow if not input.role == "guest"

allow if {
	input.level != 3
	object.get(input, "beta", true) == true
}`),
    );
    const tests = testsIn(file);
    // sprintf is undefined without the name, and with it the whole denial.
    expect(tests.get('deny_container_is_privileged_without_name')).toMatch(
      /^# Not reported without input\.containers\[0\]\.name: is that meant\?\n\tcount\(authz\.deny\) == 0/,
    );
    expect(tests.get('deny_container_is_privileged')).toContain(
      '"container some-name is privileged" in authz.deny',
    );
    expect([...tests].find(([name]) => name.endsWith('_without_beta'))?.[1]).toMatch(
      /^# Still holds without input\.beta: is that meant\?\n\tauthz\.allow with/,
    );
  });

  it('gives the data a rule reads next to the input that fits it', async () => {
    const file = await fileFor(
      policy(`allow if {
	some binding in data.bindings
	binding.user == input.user
	input.action in data.grants[binding.role]
}`),
    );
    const [, first] = [...testsIn(file)][0]!;
    expect(first).toContain('with input as {"user": "some-user", "action": "some-action"}');
    expect(first).toContain('with data.bindings as [{"user": "some-user", "role": "some-role"}]');
    expect(first).toContain('with data.grants as {"some-role": ["some-action"]}');
  });

  it('leaves out constants and helpers, and says which', async () => {
    const source = policy(`limits := {"cpu": 2}

allow if is_admin

is_admin if input.role in admin_roles

admin_roles := {"admin", "root"}

deny contains "too much" if input.cpu > limits.cpu

allow_reason := "denied" if count(deny) > 0`);
    const env = await generate({ source });
    expect(env.data).toMatchObject({
      ruleNames: ['allow', 'deny', 'allow_reason'],
      skipped: { constants: ['limits', 'admin_roles'], usedByOthers: ['is_admin'] },
      inferredInputShape: { role: null, cpu: null },
    });
    expect(testsIn(env.data!.testFile!).get('deny_too_much')).toContain('{"cpu": 3}');
  });

  it('compares sets, nested sets and exact numbers with what they are', async () => {
    const file = await fileFor(
      policy(`missing := {"tags": {t | some t in ["a", "b"]; not t in input.tags}, "n": 9007199254740993} if input.tags

tags contains upper(t) if some t in input.tags`),
    );
    expect(file).toContain('authz.missing == {"n": 9007199254740993, "tags": {"a", "b"}}');
    expect(file).toContain('authz.tags == {"SOME-TAGS"}');
    const { failed } = await tryTests(
      undefined,
      policy(`missing := {"tags": {t | some t in ["a", "b"]; not t in input.tags}, "n": 9007199254740993} if input.tags

tags contains upper(t) if some t in input.tags`),
      [file],
      false,
    );
    expect(failed).toEqual([]);
  });

  it('writes one file per package, next to the policy, and none for a library', async () => {
    const env = await generate({ paths: [join(ROOT, 'rbac_packages')] });
    expect(env.data?.testFile).toBeUndefined();
    expect(env.data?.testFiles?.map(({ file, package: pkg }) => [pkg, file])).toEqual([
      ['app.authz', 'main_test.rego'],
      ['app.mfa', 'mfa_test.rego'],
    ]);
    expect(env.data?.skipped?.usedByOthers).toEqual(expect.arrayContaining(['user_roles']));
  });

  it('keeps tests that are already there out of the way', async () => {
    const dir = join(workDir, 'has-tests');
    await mkdir(dir);
    await writeFile(join(dir, 'p.rego'), policy('allow if input.ok'));
    const existing =
      'package app.authz_test\n\nimport rego.v1\n\nmock := {"ok": input.never}\n\ntest_allow_ok if false\n';
    await writeFile(join(dir, 'p_test.rego'), existing);
    const env = await generate({ paths: [dir] });
    expect(env.warnings).toBeUndefined();
    expect(env.data?.ruleNames).toEqual(['allow']);
    expect(env.data?.inferredInputShape).toEqual({ ok: null });
    expect(env.data?.testFile).not.toContain('TODO');
  });
});

/**
 * Policies whose skeletons failed to compile, or tested the wrong document:
 * a quoted package wrote `package x.my-pkg_test`; a key under a variable,
 * `users[name].role`, was tested as `data.t.users.name.role`; `a.b := 2` was
 * named `a` and compared as an object; a quoted input key broke the input
 * literal; a function was called with null arguments its body rejects; and a
 * package named like a built-in hides it once imported.
 */
const CASES: Array<{ label: string; source: string; v0?: boolean; names: string[] }> = [
  {
    label: 'quoted package and rule keys',
    source: 'package x["my-pkg"]\n\nallow if input.a == 1\n\na["b-c"] := 1 if input.a == 1\n',
    names: ['allow', 'a["b-c"]'],
  },
  {
    label: 'a package named like a built-in',
    source: `package app.json\n\nallow if {\n${Array.from({ length: 9 }, (_, i) => `\tinput.field_number_${i} == ${i}`).join('\n')}\n}\n`,
    names: ['allow'],
  },
  {
    label: 'keys under variables, numbers and dotted names',
    source: [
      'package t',
      '',
      'obj[k] := v if {',
      '\tsome k, v in input.m',
      '}',
      '',
      'users[name].role := "admin" if {',
      '\tsome name in input.admins',
      '}',
      '',
      'a.b.c contains "x" if input.q',
      '',
      'a[1] := 2 if input.n',
      '',
      'a.d := 2 if input.d',
      '',
    ].join('\n'),
    names: ['obj', 'users', 'a.b.c', 'a[1]', 'a.d'],
  },
  {
    label: 'input keys that need escaping',
    source:
      'package t\n\nallow if input["x\\"y"] == 1\n\nallow if input["a\\\\b"]["c/d~e"] == 2\n\nallow if input["*"] == "a\\nb"\n',
    names: ['allow'],
  },
  {
    label: 'typed functions and computed values',
    source: [
      'package t',
      '',
      'f(x, y) := x + y',
      '',
      'g(s) := upper(s)',
      '',
      'cnt := count(input.xs)',
      '',
      'big := input.n + 9007199254740993',
      '',
    ].join('\n'),
    names: ['cnt', 'big', 'f', 'g'],
  },
  {
    label: 'v0 partial rules',
    source:
      'package t\n\ndeny[msg] {\n\tinput.bad\n\tmsg := "bad"\n}\n\nperms[k] = v {\n\tv := input.m[k]\n}\n',
    v0: true,
    names: ['deny', 'perms'],
  },
];

describe('the tests compile for ref heads, quoted names and typed functions', () => {
  for (const { label, source, v0 = false, names } of CASES) {
    it.each([false, true])(
      `${label} (tableStyle: %s)`,
      async (tableStyle) => {
        const env = await generate({ source, tableStyle, ...(v0 ? { v0Compatible: true } : {}) });
        expect(env.ok, JSON.stringify(env.error)).toBe(true);
        expect(env.warnings).toBeUndefined();
        expect(env.data?.ruleNames).toEqual(names);
        const file = env.data!.testFile!;
        const tried = await tryTests(undefined, source, [file], v0);
        expect(tried.strict.output, file).toBe('');
        expect(tried.unformatted.output).toBe('');
        const unfinished = [...testsIn(file)].filter(([, t]) => /TODO/.test(t)).map(([n]) => n);
        expect(tried.failed.sort()).toEqual(unfinished.sort());
      },
      30_000,
    );
  }
});

it('writes fewer tests rather than none when the response is too large', async () => {
  const fields = Array.from({ length: 60 }, (_, i) => `field_number_${i}`);
  const rules = Array.from(
    { length: 120 },
    (_, r) => `rule_${r} if {\n\tinput.${fields[r % 60]} == ${r}\n\tinput.common\n}`,
  );
  const env = await generate({ source: policy(rules.join('\n\n')) }, { maxResponseBytes: 40_000 });
  expect(env.ok, JSON.stringify(env.error)).toBe(true);
  expect(env.truncated).toBeUndefined();
  expect(env.warnings?.[0]).toMatch(/would not fit in one response/);
  expect(env.data!.ruleNames).toContain('rule_0');
  const { strict, failed } = await tryTests(
    undefined,
    policy(rules.join('\n\n')),
    [env.data!.testFile!],
    false,
  );
  expect(strict.output).toBe('');
  expect(failed).toEqual([]);
}, 60_000);

it('covers the helper rules a definition negates', async () => {
  const source = policy(`default allow := false

allow if {
	input.role == "editor"
	not blocked
	not data.app.authz.frozen
}

blocked if input.user.blocked == true

frozen if input.doc.state == "frozen"`);
  const file = await fileFor(source);
  const tests = testsIn(file);
  for (const helper of ['blocked', 'frozen']) {
    const [name, body] = [...tests].find(([n]) => n.endsWith(`_when_${helper}`)) ?? [];
    expect(name, file).toBeDefined();
    expect(body).toMatch(/^\tnot authz\.allow with input as/);
    expect(body).toContain('"role": "editor"');
  }
  const { strict, failed } = await tryTests(undefined, source, [file], false);
  expect(strict.output).toBe('');
  expect(failed).toEqual([]);
}, 60_000);

it('compiles for a package that ends in v1, next to `import rego.v1`', async () => {
  const source = 'package authz.v1\n\nimport rego.v1\n\nallow if input.role == "admin"\n';
  const { strict, failed } = await tryTests(undefined, source, [await fileFor(source)], false);
  expect(strict.output).toBe('');
  expect(failed).toEqual([]);
});

it('finds an address outside a network, for a `not net.cidr_contains`', async () => {
  const source = policy(`allow if {
	input.role == "guest"
	not net.cidr_contains("10.0.0.0/8", input.ip)
	not net.cidr_contains("192.168.0.0/16", input.ip)
}`);
  const file = await fileFor(source);
  expect(file).not.toContain('TODO');
  const [, ip] = /"ip": "([\d.]+)"/.exec(testsIn(file).values().next().value!) ?? [];
  expect(ip).not.toMatch(/^(?:10|192\.168)\./);
  const { strict, failed } = await tryTests(undefined, source, [file], false);
  expect(strict.output).toBe('');
  expect(failed).toEqual([]);
}, 60_000);
