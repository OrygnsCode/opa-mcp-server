/**
 * rego_migrate_v2 against the real opa: what changes with `import rego.v2`,
 * and that the files it writes decide as the ones it read.
 */
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';

import type { Config } from '../../src/config.js';
import {
  registerRegoMigrateV2,
  type RegoMigrateV2Output,
} from '../../src/tools/authoring/migrate-v2.js';
import { callTool, makeServer } from '../unit/tools/_helpers.js';

const root = mkdtempSync(join(tmpdir(), 'orygn-migrate-v2-'));
const opaBinary = process.env['OPA_BINARY'] ?? 'opa';
afterAll(() => rmSync(root, { recursive: true, force: true }));

const call = (args: Record<string, unknown>) => {
  const server = makeServer();
  registerRegoMigrateV2(server, {
    opaBinary,
    allowedPaths: [root],
    subprocessTimeoutMs: 60_000,
    maxResponseBytes: 100_000,
    maxSubprocessBytes: 32 * 1024 * 1024,
  } as Config);
  return callTool<RegoMigrateV2Output>(server, 'rego_migrate_v2', args);
};

/** A folder of files, by name. */
function folder(name: string, files: Record<string, string>): string {
  const dir = join(root, name);
  for (const [file, text] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, file)), { recursive: true });
    writeFileSync(join(dir, file), text);
  }
  return dir;
}

const supported = /--compatible\b/.test(
  spawnSync(opaBinary, ['eval', '--help'], { encoding: 'utf8' }).stdout,
);

describe.runIf(supported)('rego_migrate_v2', () => {
  it('finds the request that v2 lets through, and the not behind it', async () => {
    const env = await call({
      source: [
        'package app',
        'import rego.v1',
        'default allow := false',
        'allow if not blocked(input.user.name)',
        'blocked(name) if name in {"mallory"}',
      ].join('\n'),
    });
    const [decision] = env.data!.decisions;
    expect(decision).toMatchObject({ query: 'data.app.allow', through: ['<inline>:4'] });
    expect(decision!.loosened).toBeGreaterThan(0);
    expect(decision!.differences![0]).toMatchObject({
      change: 'without input.user.name: false -> true',
      effect: 'loosened',
      input: {},
    });
    expect(env.data!.negations).toEqual([
      { at: '<inline>:4', text: 'not blocked(input.user.name)' },
    ]);
    expect(env.data!.migrated).toContain('\nimport rego.v2\n');
    expect(env.data!.summary).toContain('data.app.allow (lets more through)');
  });

  it('tells a deny that starts to catch the missing value', async () => {
    const env = await call({
      source:
        'package app\n\ndeny contains "image" if not startswith(input.image, "registry.corp/")\n',
    });
    expect(env.data!.decisions[0]).toMatchObject({ loosened: 0 });
    expect(env.data!.decisions[0]!.differences![0]).toMatchObject({
      effect: 'tightened',
      change: 'without input.image: [] -> ["image"]',
    });
  });

  it('counts only a not that can have a missing value inside', async () => {
    const env = await call({
      source: [
        'package app',
        'import input.request as req',
        'limit := 10',
        'allowed_names := {"a"}',
        'user := input.user',
        // Not concerned: a rule, a plain field, a bound variable, constants.
        'a if not helper',
        'a if not input.x',
        'a if { some c in input.list; not is_string(c) }',
        'a if not limit > 5',
        'a if not "a" in allowed_names',
        'a if not user == "root"',
        'helper if input.y',
        // Concerned: a field, an import, another rule, a key looked up.
        'b if not input.n > 5',
        'b if not is_string(req.name)',
        'b if not user != "root"',
        'b if not data.blocked[input.id]',
      ].join('\n'),
    });
    expect(env.data!.negations.map((n) => n.text)).toEqual([
      'not input.n > 5',
      'not is_string(req.name)',
      'not user != "root"',
      'not data.blocked[input.id]',
    ]);
    // `a` depends on none of them, so only `b` is compared.
    expect(env.data!.decisions.map((d) => d.query)).toEqual(['data.app.b']);
  });

  // What OPA itself does is the measure: each form is flagged when, and only
  // when, reading it as v2 changes the answer for an input without the value.
  it.each([
    'not input.n == 1',
    'not input.n != 1',
    'not input.n > 5',
    'not 5 > input.n',
    'not input.n == input.m',
    'not is_string(input.n)',
    'not startswith(input.n, "a")',
    'not input.n in {1}',
    'not 1 in input.n',
    'not input.n[0] == 1',
    'not data.blocked[input.id]',
    'not input.map[input.id]',
    'not input.map[input.id] == 1',
    'not count(input.n) == 0',
    'not input.n + 1 == 2',
    'not [input.n] == [1]',
    'not user == "root"',
    'not user != "root"',
    'not user',
    'not same(input.n)',
    'not input.n',
    'not input.a.b.c',
    'not input.n == null',
    'not lower(input.n) == "a"',
    'not input.n == data.missing',
    'not limit == 3',
    'not limit > 3',
    'not "a" in names',
    'not split(input.n, "/")[1]',
    'not split(input.n, "/")[1] == "admin"',
    'not json.unmarshal(input.n).y',
    'not io.jwt.decode(input.n)[1].sub == "x"',
    'not part(input.n).b',
    'not object.get(input, "n", false) == true',
    'not object.get(input.n, "m", false)',
    'not object.get(input, input.n, false)',
    'not [input.n][0] == 1',
    'not [x | x := input.n][0]',
    'not object.get(input, "n", false)',
    'not input.map[lower(input.n)]',
    'not input.map[input.id].x == 1',
    'not data.t.user.x[input.id]',
  ])('agrees with opa on %s', async (form) => {
    const source = [
      'package t',
      'user := input.user',
      'limit := 5',
      'names := {"a"}',
      'same(x) if x == 1',
      'part(x) := {"b": x.b}',
      `r if ${form}`,
    ].join('\n');
    const file = join(root, 'form.rego');
    writeFileSync(file, source);
    const answer = (...flags: string[]): string => {
      const run = spawnSync(
        opaBinary,
        ['eval', ...flags, '--stdin-input', '-d', file, '-f', 'raw', 'count([1 | data.t.r])'],
        { input: '{"map": {}}', encoding: 'utf8' },
      );
      expect(run.stdout.trim(), run.stderr).toMatch(/^[01]$/);
      return run.stdout;
    };
    const changes = answer() !== answer('--compatible=v2');
    const env = await call({ source });
    expect(env.data!.negations).toHaveLength(changes ? 1 : 0);
  });

  it('follows helpers into other files, and leaves tests out', async () => {
    const dir = folder('files', {
      'app.rego': 'package app\n\nimport data.lib\n\nallow if lib.known(input.user)\n',
      'lib.rego': 'package lib\n\nknown(user) if not lower(user.name) == "mallory"\n',
      'app_test.rego':
        'package app_test\n\nimport data.app\n\ntest_x if not app.allow with input as {}\n',
    });
    const env = await call({ paths: [dir] });
    expect(env.data!.negations).toEqual([
      { at: 'lib.rego:3', text: 'not lower(user.name) == "mallory"' },
    ]);
    expect(env.data!.decisions).toHaveLength(1);
    expect(env.data!.decisions[0]).toMatchObject({
      query: 'data.app.allow',
      through: ['lib.rego:3'],
    });
    expect(env.data!.files).toEqual({ added: 3, replaced: 0, present: 0 });
  });

  it('writes the import only when nothing decides differently', async () => {
    const changes = { 'p.rego': 'package p\n\nallow if not f(input.x)\n\nf(x) if x == 1\n' };
    const same = {
      'p.rego':
        'package p\r\n\r\nimport rego.v1\r\n\r\nallow if not blocked\r\n\r\nblocked if input.x == 1\r\n',
      'q.rego': 'package q\n\nimport rego.v2\n\nz := 1\n',
      'data.json': '{"p": {"limit": 3}}',
    };
    const [one, two] = [folder('changes', changes), folder('same', same)];

    const refused = await call({ paths: [one], write: true });
    expect(refused.data!.written).toBe(false);
    expect(refused.warnings![0]).toContain('Nothing was written');
    expect(readFileSync(join(one, 'p.rego'), 'utf8')).toBe(changes['p.rego']);

    const dry = await call({ paths: [two] });
    expect(dry.data!.written).toBeUndefined();
    expect(readFileSync(join(two, 'p.rego'), 'utf8')).toBe(same['p.rego']);

    const written = await call({ paths: [two], write: true });
    expect(written.data).toMatchObject({
      written: true,
      files: { added: 0, replaced: 1, present: 1 },
    });
    expect(readFileSync(join(two, 'p.rego'), 'utf8')).toBe(same['p.rego'].replace('v1', 'v2'));
    expect(readFileSync(join(two, 'q.rego'), 'utf8')).toBe(same['q.rego']);
    expect(spawnSync(opaBinary, ['check', two]).status).toBe(0);
  });

  it('does not write on the strength of a comparison that says nothing', async () => {
    const jwt = {
      'p.rego': `package p

default allow := false

allow if {
	claims.sub == "bob"
	not regex.match("x", claims.role)
}

claims := io.jwt.decode(input.token)[1]
`,
    };
    const never = await call({ paths: [folder('never', jwt)], write: true });
    expect(never.data).toMatchObject({ written: false, decisions: [{ inconclusive: true }] });
    expect(never.data!.decisions[0]!.note).toContain('No input tried made a rule hold with');
    expect(never.data!.summary).not.toContain('same answers');
    expect(never.warnings![0]).toContain('data.p.allow could not be compared');

    // A rule beside it that decides both ways changes nothing about that.
    const beside = {
      'p.rego': jwt['p.rego'].replace('allow if {', 'allow if input.role == "admin"\n\nallow if {'),
    };
    const varied = await call({ paths: [folder('beside', beside)], write: true });
    expect(varied.data).toMatchObject({ written: false, decisions: [{ inconclusive: true }] });
    // With a token of its own the rule holds, and still nobody tried one without the claim.
    const token = (claims: object) =>
      ['{"alg":"none"}', JSON.stringify(claims), 'x']
        .map((part) => Buffer.from(part).toString('base64url'))
        .join('.');
    const bob = { token: token({ sub: 'bob', role: 'dev' }) };
    const held = await call({ paths: [folder('held', beside)], write: true, inputs: [bob] });
    expect(held.data).toMatchObject({ written: false, decisions: [{ inconclusive: true }] });
    expect(held.data!.decisions[0]!.note).toContain('reads a decoded value');
    const without = { token: token({ sub: 'bob' }) };
    const settled = await call({ paths: [folder('settled', beside)], inputs: [bob, without] });
    expect(settled.data!.decisions[0]).toMatchObject({
      differences: [{ effect: 'loosened', input: without }],
    });

    const library = {
      'lib.rego': 'package lib\n\ninsecure(c) if not startswith(c.image, "reg/")\n',
    };
    const alone = await call({ paths: [folder('library', library)], write: true });
    expect(alone.data).toMatchObject({ written: false, decisions: [] });
    expect(alone.warnings![0]).toContain('no compared rule depends on the `not` at lib.rego:3');
    // With a policy that uses it, and decides both ways, the question has an answer.
    const used = {
      ...library,
      'p.rego':
        'package p\n\nimport data.lib\n\ndeny contains c.image if {\n\tsome c in input.cs\n\tc.image\n\tlib.insecure(c)\n}\n',
    };
    const both = await call({ paths: [folder('used', used)], write: true });
    expect(both.data, both.warnings?.[0]).toMatchObject({ written: true });
  });

  it('tells files of one name apart by their folder', async () => {
    const rego = (name: string) => `package ${name}\n\nallow if not is_string(input.x)\n`;
    const dir = folder('namesakes', { 'a/policy.rego': rego('a'), 'b/policy.rego': rego('b') });
    const env = await call({ paths: [dir] });
    expect(env.data!.negations.map((n) => n.at).sort()).toEqual([
      'a/policy.rego:3',
      'b/policy.rego:3',
    ]);
  });

  it('does not write into a protected folder below the one it is given', async () => {
    const files = { 'p.rego': 'package p\n\nx := 1\n', '.claude/b.rego': 'package b\n\ny := 1\n' };
    const dir = folder('held', files);
    const env = await call({ paths: [dir], write: true });
    expect(env.error?.message).toContain('.claude');
    expect(readFileSync(join(dir, 'p.rego'), 'utf8')).toBe(files['p.rego']);
    expect((await call({ paths: [dir] })).ok).toBe(true);
  });

  it('does not write what it could not compare', async () => {
    const dir = folder('network', {
      'p.rego':
        'package p\n\nallow if not http.send({"method": "get", "url": input.url}).body.no\n',
    });
    const env = await call({ paths: [dir], write: true });
    expect(env.data!.decisions[0]!.note).toContain('http.send');
    expect(env.data!.written).toBe(false);
    expect(env.warnings![0]).toContain('could not be compared');
  });

  it('says what stops the policy from being read as v2, or at all', async () => {
    const named = await call({ source: 'package a\n\nor := 1\n' });
    expect(named.data).toMatchObject({ compiles: false });
    expect(named.data!.summary).toContain('or keyword cannot be used for rule name');

    const v0 = await call({ source: 'package a\n\nallow { input.x }\n' });
    expect(v0.error?.code).toBe('INVALID_REGO');
    expect(v0.error?.hint).toContain('rego_migrate_v1');

    const typo = await call({ source: 'package a\n\nallow if true\n', queries: ['data.a.alow'] });
    expect(typo.error?.hint).toContain('data.a.allow');
  });

  it('starts from the inputs given', async () => {
    const env = await call({
      source:
        'package a\n\nallow if { input.kind == "very-specific-kind"; not input.owner.team in {"ops"} }\n',
      inputs: [{ kind: 'very-specific-kind', owner: { team: 'dev' }, extra: 1 }],
    });
    expect(env.data!.decisions[0]!.differing).toBeGreaterThan(0);
  });
});
