import { mkdtempSync } from 'node:fs';
import { mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import type { Config } from '../../src/config.js';
import { loadedRules, missingDataPrefix, noSuchRule } from '../../src/lib/loaded-rules.js';
import { OpaCli } from '../../src/lib/opa-cli.js';

const root = mkdtempSync(join(tmpdir(), 'orygn-opa-mcp-rules-'));
const opa = new OpaCli({
  opaBinary: process.env['OPA_BINARY'] ?? 'opa',
  subprocessTimeoutMs: 30_000,
  maxSubprocessBytes: 32 * 1024 * 1024,
} as Config);

beforeAll(async () => {
  await mkdir(join(root, 'lib'), { recursive: true });
  await writeFile(
    join(root, 'app.rego'),
    [
      'package app',
      'import rego.v1',
      'default allow := false',
      'allow if data.rbac.allow',
      'deny contains "x" if input.x',
      'f(x) := x + 1',
      'limits.cpu.max := 4',
      'admin if data.roles.admin',
    ].join('\n'),
  );
  await writeFile(
    join(root, 'lib', 'rbac.rego'),
    'package rbac\nimport rego.v1\nallow if input.user == "a"\n',
  );
  await writeFile(
    join(root, 'lib', 'pkg.rego'),
    'package app["my-pkg"]\nimport rego.v1\nallow := true\n',
  );
  await writeFile(join(root, 'lib', 'data.json'), '{"roles": {"admin": true}}');
});

afterAll(async () => {
  await rm(root, { recursive: true, force: true });
});

describe('the rules a policy defines, from the real opa', () => {
  it('lists rules, functions, sets and nested names across files', async () => {
    const rules = await loadedRules(opa, { paths: [root] });
    expect(rules?.map((r) => r.join('/')).sort()).toEqual(
      [
        'app/admin',
        'app/allow',
        'app/deny',
        'app/f',
        'app/limits/cpu/max',
        'app/my-pkg/allow',
        'rbac/allow',
      ].sort(),
    );
  });

  it('tells a slip from a rule without a value', async () => {
    const policy = { paths: [root] };
    expect(await noSuchRule(opa, 'data.app.alow', policy)).toContain('Did you mean data.app.allow');
    expect(await noSuchRule(opa, 'data.rbac.allow', policy)).toBeUndefined();
    expect(await noSuchRule(opa, 'data.app["my-pkg"].allow', policy)).toBeUndefined();
  });

  it('reads inline source, and Rego v0 when told to', async () => {
    const v0 = 'package old\ndeny[msg] { msg := "x" }\n';
    expect(await loadedRules(opa, { source: v0, v0Compatible: true })).toEqual([['old', 'deny']]);
    expect(await loadedRules(opa, { source: 'package broken {' })).toBeUndefined();
    expect(await missingDataPrefix(opa, 'old.deny', { source: v0, v0Compatible: true })).toContain(
      'try data.old.deny',
    );
  });
});
