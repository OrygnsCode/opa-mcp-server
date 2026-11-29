/**
 * The generated skeleton has to compile against the policy it was generated
 * for, whatever kinds of rules the policy holds. A function rule referenced
 * without arguments used to fail the whole test file, and a set rule got a
 * boolean comparison. Run against the real OPA binary.
 */
import { spawnSync } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import type { Config } from '../../src/config.js';
import { registerRegoGenerateTestSkeleton } from '../../src/tools/helpers/generate-test-skeleton.js';
import { callTool, makeServer } from '../unit/tools/_helpers.js';

const OPA = process.env['OPA_BINARY'] ?? 'opa';

const POLICY = [
  'package authz',
  '',
  'import rego.v1',
  '',
  'default allow := false',
  '',
  'allow if input.role == "admin"',
  '',
  'deny contains msg if {',
  '\tinput.role == "guest"',
  '\tmsg := "guests may not write"',
  '}',
  '',
  'perms[input.user] := "read" if input.role == "viewer"',
  '',
  'is_owner(user) if user == input.owner',
  '',
  'label := "prod" if input.env == "prod"',
  '',
].join('\n');

let workDir: string;
let config: Config;

beforeAll(async () => {
  workDir = await mkdtemp(join(tmpdir(), 'orygn-skeleton-'));
  config = {
    opaUrl: 'http://localhost:8181',
    opaBinary: OPA,
    regalBinary: 'regal',
    conftestBinary: 'conftest',
    subprocessTimeoutMs: 30_000,
    httpTimeoutMs: 15_000,
    allowedPaths: [],
    logFile: join(workDir, 'server.log'),
    logLevel: 'error',
    maxResponseBytes: 100_000,
    maxSubprocessBytes: 32 * 1024 * 1024,
  };
});

afterAll(async () => {
  if (workDir) await rm(workDir, { recursive: true, force: true });
});

async function compiles(testFile: string): Promise<{ ok: boolean; output: string }> {
  await writeFile(join(workDir, 'authz.rego'), POLICY, 'utf8');
  await writeFile(join(workDir, 'authz_test.rego'), testFile, 'utf8');
  const r = spawnSync(OPA, ['check', '--strict', 'authz.rego', 'authz_test.rego'], {
    cwd: workDir,
    encoding: 'utf8',
    windowsHide: true,
  });
  return { ok: r.status === 0, output: (r.stderr + r.stdout).trim() };
}

describe('rego_generate_test_skeleton output compiles', () => {
  for (const tableStyle of [false, true]) {
    it(`for boolean, set, object, function and value rules (tableStyle: ${tableStyle})`, async () => {
      const server = makeServer();
      registerRegoGenerateTestSkeleton(server, config);
      const env = await callTool<{ testFile: string; ruleNames: string[] }>(
        server,
        'rego_generate_test_skeleton',
        { source: POLICY, tableStyle },
      );
      expect(env.ok, JSON.stringify(env.error)).toBe(true);
      expect(env.data?.ruleNames).toEqual(
        expect.arrayContaining(['allow', 'deny', 'perms', 'is_owner', 'label']),
      );
      const file = env.data!.testFile;
      // The function is called, not referenced bare, and the set is not
      // compared to a boolean. A plain stub writes the call out for the
      // reader, since a null argument fails the type check of most functions.
      expect(file).toMatch(/data\.authz\.is_owner\((user|tc\.args\[0\])\)/);
      expect(file).toMatch(/deny with input as[\s\S]*?(set\(\)|actual == tc\.expected)/);
      const result = await compiles(file);
      expect(
        result.ok,
        `${result.output}

${file}`,
      ).toBe(true);

      // Unfilled, it must not pass: a placeholder input against a placeholder
      // expectation tests nothing, so every stub is a todo_test_ opa skips.
      const run = spawnSync(OPA, ['test', 'authz.rego', 'authz_test.rego'], {
        cwd: workDir,
        encoding: 'utf8',
        windowsHide: true,
      });
      expect(run.status, run.stdout + run.stderr).not.toBe(0);
      expect(run.stdout).toMatch(/SKIPPED: 5\/5/);
    }, 30_000);
  }
});

/**
 * Policies whose skeletons failed to compile, or tested the wrong document:
 * a quoted package wrote `package x.my-pkg_test`; a key under a variable,
 * `users[name].role`, was tested as `data.t.users.name.role`; `a.b := 2` was
 * named `a` and compared as an object; a quoted input key broke the input
 * literal; and a function was called with null arguments its body rejects.
 */
const CASES: Array<{ label: string; source: string; v0?: boolean; names: string[] }> = [
  {
    label: 'quoted package and rule keys',
    source: 'package x["my-pkg"]\n\nallow if input.a == 1\n\na["b-c"] := 1 if input.a == 1\n',
    names: ['allow', 'a["b-c"]'],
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
      'a_d := 1',
      '',
      'a.d := 2',
      '',
    ].join('\n'),
    names: ['obj', 'users', 'a.b.c', 'a[1]', 'a_d', 'a.d'],
  },
  {
    label: 'input keys that need escaping',
    source: 'package t\n\nallow if input["x\\"y"] == 1\n\nallow if input["a\\\\b"] == 2\n',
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
      'obj := {"a": 1}',
      '',
      'arr := [1]',
      '',
      'cnt := count(input.xs)',
      '',
      'huge := 9007199254740993',
      '',
    ].join('\n'),
    names: ['f', 'g', 'obj', 'arr', 'cnt', 'huge'],
  },
  {
    label: 'v0 partial rules',
    source:
      'package t\n\ndeny[msg] {\n\tinput.bad\n\tmsg := "bad"\n}\n\nperms[k] = v {\n\tv := input.m[k]\n}\n',
    v0: true,
    names: ['deny', 'perms'],
  },
];

async function opaOn(
  policy: string,
  testFile: string,
  v0: boolean,
): Promise<{ check: ReturnType<typeof spawnSync>; test: ReturnType<typeof spawnSync> }> {
  await writeFile(join(workDir, 'authz.rego'), policy, 'utf8');
  await writeFile(join(workDir, 'authz_test.rego'), testFile, 'utf8');
  const flags = v0 ? ['--v0-compatible'] : [];
  const opts = { cwd: workDir, encoding: 'utf8' as const, windowsHide: true };
  return {
    check: spawnSync(OPA, ['check', '--strict', ...flags, 'authz.rego', 'authz_test.rego'], opts),
    test: spawnSync(OPA, ['test', ...flags, 'authz.rego', 'authz_test.rego'], opts),
  };
}

describe('rego_generate_test_skeleton compiles for ref heads, quoted names and typed functions', () => {
  for (const { label, source, v0, names } of CASES) {
    for (const tableStyle of [false, true]) {
      it(`${label} (tableStyle: ${tableStyle})`, async () => {
        const server = makeServer();
        registerRegoGenerateTestSkeleton(server, config);
        const env = await callTool<{ testFile: string; ruleNames: string[] }>(
          server,
          'rego_generate_test_skeleton',
          { source, tableStyle, ...(v0 ? { v0Compatible: true } : {}) },
        );
        expect(env.ok, JSON.stringify(env.error)).toBe(true);
        expect(env.data?.ruleNames).toEqual(names);
        const file = env.data!.testFile;
        const { check, test } = await opaOn(source, file, v0 === true);
        expect(check.status, `${String(check.stderr)}${String(check.stdout)}\n\n${file}`).toBe(0);
        expect(String(test.stdout)).toMatch(new RegExp(`SKIPPED: ${names.length}/${names.length}`));
      }, 30_000);
    }
  }

  it('tests the document a ref head builds, and keeps exact number literals', async () => {
    const server = makeServer();
    registerRegoGenerateTestSkeleton(server, config);
    const env = await callTool<{ testFile: string }>(server, 'rego_generate_test_skeleton', {
      source: CASES[1]!.source + '\nhuge := 9007199254740993\n',
    });
    const file = env.data!.testFile;
    expect(file).toContain('actual := data.t.users with input as');
    expect(file).toContain('actual := data.t.a[1] with input as');
    expect(file).not.toContain('data.t.users.name');
    expect(file).toContain('actual == 9007199254740993');

    // Filled in, the stub for `users` passes against the object the rules build.
    const filled = file
      .replace('todo_test_users', 'test_users')
      .replace(
        /(test_users if \{\n\tactual := data\.t\.users with input as )[^\n]*\n\tactual == \{\}/,
        '$1{"admins": ["al"]}\n\tactual == {"al": {"role": "admin"}}',
      );
    expect(filled).toContain('test_users if');
    const { test } = await opaOn(CASES[1]!.source, filled, false);
    expect(String(test.stdout)).toMatch(/PASS: 1\/7/);
  }, 30_000);

  it('writes a large placeholder input once, so the file stays under the response cap', async () => {
    const fields = Array.from({ length: 60 }, (_, i) => `field_number_${i}`);
    const source = [
      'package big',
      '',
      ...Array.from({ length: 120 }, (_, r) => `rule_${r} if input.${fields[r % 60]} == ${r}\n`),
    ].join('\n');
    const server = makeServer();
    registerRegoGenerateTestSkeleton(server, config);
    const env = await callTool<{ testFile: string; ruleNames: string[] }>(
      server,
      'rego_generate_test_skeleton',
      { source },
    );
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    const file = env.data!.testFile;
    expect(file.match(/^todo_input := /gm)).toHaveLength(1);
    expect(file.match(/with input as todo_input/g)).toHaveLength(120);
    expect(file.length).toBeLessThan(60_000);
    const { check } = await opaOn(source, file, false);
    expect(check.status, String(check.stderr)).toBe(0);
  }, 30_000);
});
