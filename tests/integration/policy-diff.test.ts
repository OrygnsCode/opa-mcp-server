/**
 * Integration tests for rego_policy_diff -- runs against the real OPA binary.
 * All policies use inline source so no fixture files are modified.
 */
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

import { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../../src/config.js';
import { OpaCli } from '../../src/lib/opa-cli.js';
import {
  diffValues,
  extractResultValue,
  registerRegoPolicyDiff,
  type RegoPolicyDiffOutput,
} from '../../src/tools/helpers/policy-diff.js';
import { callTool } from '../unit/tools/_helpers.js';

const makeServer = () => new McpServer({ name: 'test-server', version: '0.0.0' });

const config: Config = {
  opaUrl: 'http://localhost:8181',
  opaBinary: process.env['OPA_BINARY'] ?? 'opa',
  regalBinary: process.env['REGAL_BINARY'] ?? 'regal',
  conftestBinary: process.env['CONFTEST_BINARY'] ?? 'conftest',
  subprocessTimeoutMs: 30_000,
  httpTimeoutMs: 15_000,
  allowedPaths: [],
  logFile: join(tmpdir(), 'orygn-opa-mcp-policy-diff-it.log'),
  logLevel: 'error',
  maxResponseBytes: 100_000,
  maxSubprocessBytes: 32 * 1024 * 1024,
};

// Canonical policy allowing only "admin" role
const policyAdmin = [
  'package rbac',
  'import rego.v1',
  'default allow := false',
  'allow if { input.role == "admin" }',
].join('\n');

// Wider policy -- also allows "superuser"
const policyAdminSuperuser = [
  'package rbac',
  'import rego.v1',
  'default allow := false',
  'allow if { input.role == "admin" }',
  'allow if { input.role == "superuser" }',
].join('\n');

// Policy returning a structured object
const policyObject = [
  'package rbac',
  'import rego.v1',
  'default allow := false',
  'allow if { input.role == "admin" }',
  'roles := {"admin", "editor"}',
].join('\n');

const policyObjectV2 = [
  'package rbac',
  'import rego.v1',
  'default allow := false',
  'allow if { input.role == "admin" }',
  'roles := {"admin", "editor", "viewer"}',
].join('\n');

describe('rego_policy_diff integration (real OPA binary)', () => {
  it('returns equal: true when both policies produce the same result', async () => {
    const server = makeServer();
    registerRegoPolicyDiff(server, config);
    const env = await callTool<RegoPolicyDiffOutput>(server, 'rego_policy_diff', {
      sourceA: policyAdmin,
      sourceB: policyAdmin,
      query: 'data.rbac.allow',
      input: { role: 'admin' },
    });
    expect(env.ok).toBe(true);
    expect(env.data?.equal).toBe(true);
    expect(env.data?.resultA).toBe(true);
    expect(env.data?.resultB).toBe(true);
    expect(env.data?.changedPaths).toHaveLength(0);
  });

  it('returns equal: false when policies differ on a discriminating input', async () => {
    // superuser is allowed in B but not in A
    const server = makeServer();
    registerRegoPolicyDiff(server, config);
    const env = await callTool<RegoPolicyDiffOutput>(server, 'rego_policy_diff', {
      sourceA: policyAdmin,
      sourceB: policyAdminSuperuser,
      query: 'data.rbac.allow',
      input: { role: 'superuser' },
    });
    expect(env.ok).toBe(true);
    expect(env.data?.equal).toBe(false);
    // A: false (default allow := false fires), B: true (superuser rule matches)
    expect(env.data?.resultA).toBe(false);
    expect(env.data?.resultB).toBe(true);
  });

  it('looks for a difference by itself when no input is given', async () => {
    const server = makeServer();
    registerRegoPolicyDiff(server, config);
    const call = (query: string, extra: object = {}) =>
      callTool<RegoPolicyDiffOutput>(server, 'rego_policy_diff', {
        sourceA: policyAdmin,
        sourceB: policyAdminSuperuser,
        query,
        ...extra,
      });
    expect((await call('data.rbac.allow')).data).toMatchObject({
      equal: false,
      loosened: 1,
      differences: [{ input: { role: 'superuser' }, effect: 'loosened' }],
    });
    // One evaluation without an input decides nothing here, and says so.
    for (const env of [
      await call('data.rbac.allow', { explore: false }),
      await call('x := data.rbac.allow'),
    ]) {
      expect(env.data?.equal).toBe(true);
      expect(env.data?.note).toMatch(/^Compared once, without an input/);
    }
  }, 30_000);

  it('finds the address on which two networks differ', async () => {
    const server = makeServer();
    registerRegoPolicyDiff(server, config);
    const network = (cidr: string) =>
      `package net_rules\n\nimport rego.v1\n\nallow if net.cidr_contains("${cidr}", input.ip)\n`;
    const compare = async (a: string, b: string) =>
      (
        await callTool<RegoPolicyDiffOutput & { differences: Array<Record<string, unknown>> }>(
          server,
          'rego_policy_diff',
          { sourceA: network(a), sourceB: network(b), query: 'data.net_rules.allow' },
        )
      ).data!;
    expect((await compare('10.0.0.0/16', '10.0.0.0/8')).differences[0]).toMatchObject({
      effect: 'loosened',
      input: { ip: expect.stringMatching(/^10\.(?:255\.255\.255|1\.0\.0)$/) as string },
    });
    expect((await compare('10.0.0.0/8', '10.0.0.0/16')).differences[0]!['effect']).toBe(
      'tightened',
    );
    expect((await compare('fd00::/8', 'fd00::/9')).equal).toBe(false);
    expect((await compare('10.0.0.0/8', '10.1.1.1/8')).equal).toBe(true);
  }, 30_000);

  it('returns equal: true on a non-discriminating input (both policies agree)', async () => {
    // admin is allowed in both
    const server = makeServer();
    registerRegoPolicyDiff(server, config);
    const env = await callTool<RegoPolicyDiffOutput>(server, 'rego_policy_diff', {
      sourceA: policyAdmin,
      sourceB: policyAdminSuperuser,
      query: 'data.rbac.allow',
      input: { role: 'admin' },
    });
    expect(env.ok).toBe(true);
    expect(env.data?.equal).toBe(true);
  });

  it('surfaces changedPaths for object queries with structural differences', async () => {
    const server = makeServer();
    registerRegoPolicyDiff(server, config);
    const env = await callTool<RegoPolicyDiffOutput>(server, 'rego_policy_diff', {
      sourceA: policyObject,
      sourceB: policyObjectV2,
      query: 'data.rbac',
      input: { role: 'admin' },
    });
    expect(env.ok).toBe(true);
    expect(env.data?.equal).toBe(false);
    // allow should be same (both true for admin), roles should differ
    expect(env.data?.changedPaths).toContain('roles');
    expect(env.data?.changedPaths).not.toContain('allow');
  });

  it('refuses a query that names no rule of either policy, and says what they define', async () => {
    const server = makeServer();
    registerRegoPolicyDiff(server, config);
    for (const given of [{ input: { role: 'admin' } }, { inputs: [{}, {}] }, { explore: true }]) {
      const env = await callTool<RegoPolicyDiffOutput>(server, 'rego_policy_diff', {
        sourceA: policyAdmin,
        sourceB: policyAdminSuperuser,
        query: 'data.rbca.allow',
        ...given,
      });
      expect(env.error?.code, JSON.stringify(given)).toBe('INVALID_INPUT');
      expect(env.error?.message).toMatch(/nothing was compared/);
      expect(env.error?.hint).toMatch(/Did you mean data\.rbac\.allow/);
    }
  });

  it('says which policy lacks the rule, and does not call undefined equal', async () => {
    const server = makeServer();
    registerRegoPolicyDiff(server, config);
    const base = { sourceA: policyAdmin, query: 'data.rbac.allow', input: {} };
    const renamed = await callTool<RegoPolicyDiffOutput>(server, 'rego_policy_diff', {
      ...base,
      sourceB: policyAdmin.replaceAll('allow', 'allowed'),
    });
    expect(renamed.data).toMatchObject({ equal: false, definedA: true, definedB: false });
    expect(renamed.data?.note).toMatch(/Policy B does not define the rule/);

    const noDefault = policyAdmin.replace('default allow := false\n', '');
    const both = await callTool<RegoPolicyDiffOutput>(server, 'rego_policy_diff', {
      ...base,
      sourceA: noDefault,
      sourceB: noDefault,
    });
    expect(both.data).toMatchObject({ equal: null, definedA: false, definedB: false });
  });

  it('tells sets by their members, at the top and inside', async () => {
    const deny = (...messages: string[]) =>
      `package k\n\nimport rego.v1\n\n${messages.map((m) => `deny contains "${m}"`).join('\n')}\n\norder := ["x", "y"]\n`;
    const server = makeServer();
    registerRegoPolicyDiff(server, config);
    const run = async (query: string, extra: object = {}) =>
      (
        await callTool<RegoPolicyDiffOutput & { batch: Array<Record<string, unknown>> }>(
          server,
          'rego_policy_diff',
          { sourceA: deny('a', 'b', 'c'), sourceB: deny('b', 'c', 'd'), query, ...extra },
        )
      ).data!;
    expect(await run('data.k.deny')).toMatchObject({
      changedPaths: ['.'],
      added: ['d'],
      removed: ['a'],
    });
    expect(await run('data.k')).toMatchObject({
      changedPaths: ['deny'],
      sets: [{ path: 'deny', added: ['d'], removed: ['a'] }],
    });
    const { batch } = await run('data.k.deny', { inputs: [{}, { x: 1 }] });
    expect(batch[1]).toMatchObject({ equal: false, added: ['d'], removed: ['a'] });
  });

  it('returns INVALID_REGO when policy A has a parse error', async () => {
    const server = makeServer();
    registerRegoPolicyDiff(server, config);
    const env = await callTool(server, 'rego_policy_diff', {
      sourceA: 'package bad\n[broken syntax',
      sourceB: policyAdmin,
      query: 'data.bad.allow',
    });
    expect(env.ok).toBe(false);
    expect((env as { error: { code: string } }).error.code).toBe('INVALID_REGO');
  });
});

// ─── OpaCli.eval() round-trip sanity checks ──────────────────────────────────
// These verify that the extractResultValue parser correctly handles the
// exact stdout shape produced by the real OPA binary.

describe('extractResultValue() with real OPA output', () => {
  const opa = new OpaCli(config);

  it('extracts true from a truthy policy eval', async () => {
    const result = await opa.eval({
      source: policyAdmin,
      query: 'data.rbac.allow',
      input: { role: 'admin' },
    });
    expect(result.exitCode).toBe(0);
    expect(extractResultValue(result.stdout)).toBe(true);
  });

  it('returns undefined for an undefined query result', async () => {
    // data.rbac.allow has a default so it always returns false, not undefined.
    // Use a path that is genuinely absent from the policy to get an empty result.
    const result = await opa.eval({
      source: policyAdmin,
      query: 'data.rbac.nonexistent',
      input: { role: 'nobody' },
    });
    expect(result.exitCode).toBe(0);
    expect(extractResultValue(result.stdout)).toBeUndefined();
  });

  it('extracts an object for a package-level query', async () => {
    const result = await opa.eval({
      source: policyObject,
      query: 'data.rbac',
      input: { role: 'admin' },
    });
    expect(result.exitCode).toBe(0);
    const value = extractResultValue(result.stdout) as { allow: boolean };
    expect(typeof value).toBe('object');
    expect(value.allow).toBe(true);
  });
});

// ─── diffValues() property checks ────────────────────────────────────────────

describe('diffValues() invariants', () => {
  it('is reflexive: diffValues(x, x) === []', () => {
    expect(diffValues(true, true)).toHaveLength(0);
    expect(diffValues({ a: 1, b: [2, 3] }, { a: 1, b: [2, 3] })).toHaveLength(0);
    expect(diffValues(undefined, undefined)).toHaveLength(0);
  });

  it('is not symmetric on undefined vs defined', () => {
    const aToB = diffValues(undefined, true);
    const bToA = diffValues(true, undefined);
    expect(aToB).toEqual(['.']);
    expect(bToA).toEqual(['.']);
  });
});

describe('rego_policy_diff compares what OPA returns, bindings and exact numbers included', () => {
  const diff = async (sourceA: string, sourceB: string, query: string) => {
    const server = makeServer();
    registerRegoPolicyDiff(server, config);
    const env = await callTool<{ equal: boolean; changedPaths: string[] }>(
      server,
      'rego_policy_diff',
      { sourceA, sourceB, query },
    );
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    return env.data!;
  };

  it('tells apart two policies that grant admin to different users', async () => {
    const out = await diff(
      'package t\n\nr := {"alice": "admin"}\n',
      'package t\n\nr := {"mallory": "admin"}\n',
      'data.t.r[user] == "admin"',
    );
    expect(out.equal).toBe(false);
    expect(out.changedPaths).toEqual(['bindings.user']);
  }, 30_000);

  it('tells apart numbers a double rounds to one value', async () => {
    const out = await diff(
      'package t\n\nr := 9007199254740993\n',
      'package t\n\nr := 9007199254740992\n',
      'data.t.r',
    );
    expect(out.equal).toBe(false);
  }, 30_000);
});
