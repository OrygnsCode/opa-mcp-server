/**
 * Integration tests for rego_explain_undefined and rego_explain_decision
 * against the real OPA binary: what they say depends on the text of OPA's
 * trace, on `opa parse` locations, and on a query built from both.
 *
 * Most of the policies are common shapes with one mistake in them, or in the
 * input, and the test is that one call names it.
 */
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../../src/config.js';
import { registerRegoExplainDecision } from '../../src/tools/helpers/explain-decision.js';
import { registerRegoExplainUndefined } from '../../src/tools/helpers/explain-undefined.js';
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
  logFile: join(tmpdir(), 'orygn-opa-mcp-explain-undefined-it.log'),
  logLevel: 'error',
  maxResponseBytes: 100_000,
  maxSubprocessBytes: 32 * 1024 * 1024,
};

interface ExplainOutput {
  queryResult: 'undefined' | 'defined' | 'default' | 'empty';
  value?: unknown;
  summary: string;
  defaultValue?: unknown;
  rulesFound: number;
  rules: Array<{
    isDefault: boolean;
    location: { file: string; row: number };
    source: 'trace' | 'counts';
    status: string;
    conditions: Array<{ index: number; text: string; result: string }>;
    blockingCondition: { index: number; text: string; result: string } | null;
  }>;
}

// A realistic ABAC guard: method + path + subscription tier must all hold.
const abacPolicy = [
  'package authz',
  'import rego.v1',
  'allow if {',
  '\tinput.method == "GET"',
  '\tinput.path == "/public"',
  '\tinput.user.tier == "premium"',
  '}',
].join('\n');

const ruleWithConditions = (env: { data?: ExplainOutput | undefined }) =>
  env.data!.rules.find((r) => !r.isDefault && r.conditions.length > 0)!;

describe('rego_explain_undefined integration (real OPA binary)', () => {
  it('reports a present-but-false LAST guard as the blocker, not as satisfied', async () => {
    const server = makeServer();
    registerRegoExplainUndefined(server, config);
    const env = await callTool<ExplainOutput>(server, 'rego_explain_undefined', {
      query: 'data.authz.allow',
      source: abacPolicy,
      input: { method: 'GET', path: '/public', user: { tier: 'free' } },
    });
    expect(env.ok).toBe(true);
    expect(env.data?.queryResult).toBe('undefined');
    expect(env.data?.rulesFound).toBe(1);

    const rule = ruleWithConditions(env);
    const byText = (needle: string) => rule.conditions.find((c) => c.text.includes(needle))!;
    // OPA's rule index skips this rule; the trace is taken without the index.
    expect(byText('method').result).toBe('true');
    expect(byText('path').result).toBe('true');
    expect(byText('tier').result).toBe('false');
    expect(rule.blockingCondition).not.toBeNull();
    expect(rule.blockingCondition!.text).toContain('tier');
  });

  it('does not misreport a satisfied guard: with tier premium but method wrong, method is the blocker', async () => {
    const server = makeServer();
    registerRegoExplainUndefined(server, config);
    const env = await callTool<ExplainOutput>(server, 'rego_explain_undefined', {
      query: 'data.authz.allow',
      source: abacPolicy,
      input: { method: 'POST', path: '/public', user: { tier: 'premium' } },
    });
    expect(env.ok).toBe(true);
    expect(env.data?.queryResult).toBe('undefined');
    const rule = ruleWithConditions(env);
    expect(rule.conditions.find((c) => c.text.includes('method'))!.result).toBe('false');
    expect(rule.blockingCondition).not.toBeNull();
    expect(rule.blockingCondition!.text).toContain('method');
  });

  it('returns queryResult: defined when every guard is satisfied (no phantom blocker)', async () => {
    const server = makeServer();
    registerRegoExplainUndefined(server, config);
    const env = await callTool<ExplainOutput>(server, 'rego_explain_undefined', {
      query: 'data.authz.allow',
      source: abacPolicy,
      input: { method: 'GET', path: '/public', user: { tier: 'premium' } },
    });
    expect(env.ok).toBe(true);
    expect(env.data?.queryResult).toBe('defined');
    expect(env.data?.value).toBe(true);
  });

  it('a local assigned earlier keeps the later guard evaluable, and that guard is the blocker', async () => {
    const policy = [
      'package authz',
      'import rego.v1',
      'allow if {',
      '\tu := input.user',
      '\tu == "alice"',
      '\tinput.tier == "gold"',
      '}',
    ].join('\n');
    const server = makeServer();
    registerRegoExplainUndefined(server, config);
    const env = await callTool<ExplainOutput>(server, 'rego_explain_undefined', {
      query: 'data.authz.allow',
      source: policy,
      input: { user: 'alice', tier: 'free' },
    });
    expect(env.ok).toBe(true);
    expect(env.data?.queryResult).toBe('undefined');
    const rule = ruleWithConditions(env);
    const byText = (needle: string) => rule.conditions.find((c) => c.text.includes(needle))!;
    expect(byText('u := input.user').result).toBe('true');
    expect(byText('u == "alice"').result).toBe('true');
    expect(byText('tier').result).toBe('false');
    expect(rule.blockingCondition).not.toBeNull();
    expect(rule.blockingCondition!.text).toContain('tier');
  });

  it('a bare reference to a sibling rule resolves inside the package', async () => {
    const policy = [
      'package authz',
      'import rego.v1',
      'is_admin if input.role == "admin"',
      'allow if {',
      '\tis_admin',
      '\tinput.tier == "gold"',
      '}',
    ].join('\n');
    const server = makeServer();
    registerRegoExplainUndefined(server, config);
    const env = await callTool<ExplainOutput>(server, 'rego_explain_undefined', {
      query: 'data.authz.allow',
      source: policy,
      input: { role: 'admin', tier: 'free' },
    });
    expect(env.ok).toBe(true);
    const rule = ruleWithConditions(env);
    const byText = (needle: string) => rule.conditions.find((c) => c.text.includes(needle))!;
    expect(byText('is_admin').result).toBe('true');
    expect(byText('tier').result).toBe('false');
    expect(rule.blockingCondition!.text).toContain('tier');
  });

  it('a condition through an import is judged, and is the blocker when it fails', async () => {
    const policy = [
      'package authz',
      'import rego.v1',
      'import data.roles',
      'allow if {',
      '\troles.admin[input.user]',
      '\tinput.tier == "gold"',
      '}',
    ].join('\n');
    const server = makeServer();
    registerRegoExplainUndefined(server, config);
    const env = await callTool<ExplainOutput>(server, 'rego_explain_undefined', {
      query: 'data.authz.allow',
      source: policy,
      input: { user: 'alice', tier: 'free' },
    });
    expect(env.ok).toBe(true);
    const rule = ruleWithConditions(env);
    const byText = (needle: string) => rule.conditions.find((c) => c.text.includes(needle))!;
    // No data.roles was supplied, so the reference is undefined: a real blocker.
    expect(byText('roles.admin').result).toBe('false');
    expect(rule.blockingCondition!.text).toContain('roles.admin');
    expect(byText('tier').result).toBe('unevaluable');
  });

  it('an import alias resolves in the query', async () => {
    const policy = [
      'package a.b.c',
      'import rego.v1',
      'import input.tier as t',
      'allow if {',
      '\tinput.user == "alice"',
      '\tt == "gold"',
      '}',
    ].join('\n');
    const server = makeServer();
    registerRegoExplainUndefined(server, config);
    const env = await callTool<ExplainOutput>(server, 'rego_explain_undefined', {
      query: 'data.a.b.c.allow',
      source: policy,
      input: { user: 'alice', tier: 'free' },
    });
    expect(env.ok).toBe(true);
    const rule = ruleWithConditions(env);
    const byText = (needle: string) => rule.conditions.find((c) => c.text.includes(needle))!;
    expect(byText('alice').result).toBe('true');
    expect(byText('t == "gold"').result).toBe('false');
    expect(rule.blockingCondition!.text).toContain('t == "gold"');
  });

  it('a sibling rule that does not hold is itself the blocker, on either path', async () => {
    const policy = [
      'package authz',
      'import rego.v1',
      'is_admin if input.role == "admin"',
      'allow if {',
      '\tis_admin',
      '\tinput.tier == "gold"',
      '}',
    ].join('\n');
    const server = makeServer();
    registerRegoExplainUndefined(server, config);
    const env = await callTool<ExplainOutput>(server, 'rego_explain_undefined', {
      query: 'data.authz.allow',
      source: policy,
      input: { role: 'user', tier: 'gold' },
    });
    expect(env.ok).toBe(true);
    const rule = ruleWithConditions(env);
    const byText = (needle: string) => rule.conditions.find((c) => c.text.includes(needle))!;
    expect(byText('is_admin').result).toBe('false');
    expect(rule.blockingCondition!.text).toContain('is_admin');
  });

  it('RBAC: a comparison between two input refs that fails is correctly the blocker', async () => {
    // Ownership check: resource.owner must equal the caller. Here owner=alice,
    // caller=bob -> the guard is false (a real row with value:false), and it is
    // the blocker.
    const rbac = [
      'package authz',
      'import rego.v1',
      'allow if {',
      '\tinput.action == "delete"',
      '\tinput.resource.owner == input.user',
      '}',
    ].join('\n');
    const server = makeServer();
    registerRegoExplainUndefined(server, config);
    const env = await callTool<ExplainOutput>(server, 'rego_explain_undefined', {
      query: 'data.authz.allow',
      source: rbac,
      input: { action: 'delete', resource: { owner: 'alice' }, user: 'bob' },
    });
    expect(env.ok).toBe(true);
    expect(env.data?.queryResult).toBe('undefined');
    const rule = ruleWithConditions(env);
    // action == "delete" holds; the ownership comparison is the blocker.
    expect(rule.conditions.find((c) => c.text.includes('action'))!.result).toBe('true');
    expect(rule.conditions.find((c) => c.text.includes('owner'))!.result).toBe('false');
    expect(rule.blockingCondition!.text).toContain('owner');
  });
});

describe('rego_explain_undefined with a default rule', () => {
  // `default allow := false` gives the query a value, so it is never undefined.
  // Skipping the analysis for that meant the tool had nothing to say about the
  // shape almost every real policy is written in.
  const source = [
    'package authz',
    '',
    'import rego.v1',
    '',
    'default allow := false',
    '',
    'allow if {',
    '\tinput.user.role == "admin"',
    '\tinput.env == "prod"',
    '}',
    '',
    'allow if {',
    '\tinput.action == "read"',
    '\tinput.user.id == input.resource.owner',
    '}',
    '',
  ].join('\n');

  it('names the blocking condition in every clause', async () => {
    const server = makeServer();
    registerRegoExplainUndefined(server, config);
    const env = await callTool<ExplainOutput>(server, 'rego_explain_undefined', {
      query: 'data.authz.allow',
      source,
      input: {
        user: { role: 'viewer', id: 'u1' },
        env: 'dev',
        action: 'write',
        resource: { owner: 'u2' },
      },
    });

    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    expect(env.data?.queryResult).toBe('default');
    expect(env.data?.value).toBe(false);
    expect(env.data?.defaultValue).toBe(false);
    expect(env.data?.rulesFound).toBe(2);
    expect(env.data?.summary).toContain('data.authz.allow is false, its default');

    const clauses = (env.data?.rules ?? []).filter((r) => !r.isDefault);
    expect(clauses).toHaveLength(2);
    // Each clause is analysed on its own: matching on the rule name alone made
    // every clause look traced because the default rule was, and none of them
    // were then evaluated.
    expect(clauses[0]?.blockingCondition?.text).toBe('input.user.role == "admin"');
    expect(clauses[1]?.blockingCondition?.text).toBe('input.action == "read"');
    // Conditions up to and including the blocker are judged; the ones after
    // it are not reached, as on the traced path.
    for (const c of clauses) {
      const blocker = c.conditions.findIndex((cond) => cond.result === 'false');
      expect(blocker).toBeGreaterThanOrEqual(0);
      for (const cond of c.conditions.slice(0, blocker + 1)) {
        expect(cond.result).not.toBe('unevaluable');
      }
    }
  }, 60_000);

  it('reports the first satisfied condition as satisfied and the next as the blocker', async () => {
    const server = makeServer();
    registerRegoExplainUndefined(server, config);
    const env = await callTool<ExplainOutput>(server, 'rego_explain_undefined', {
      query: 'data.authz.allow',
      source,
      input: {
        user: { role: 'admin', id: 'u1' },
        env: 'staging',
        action: 'write',
        resource: { owner: 'u2' },
      },
    });

    expect(env.data?.queryResult).toBe('default');
    const first = (env.data?.rules ?? []).filter((r) => !r.isDefault)[0];
    expect(first?.conditions[0]?.result).toBe('true');
    expect(first?.blockingCondition?.text).toBe('input.env == "prod"');
  }, 60_000);

  it('stays "defined" when a clause actually matched', async () => {
    const server = makeServer();
    registerRegoExplainUndefined(server, config);
    const env = await callTool<ExplainOutput>(server, 'rego_explain_undefined', {
      query: 'data.authz.allow',
      source,
      input: {
        user: { role: 'admin', id: 'u1' },
        env: 'prod',
        action: 'write',
        resource: { owner: 'u2' },
      },
    });

    expect(env.data?.queryResult).toBe('defined');
    expect(env.data?.value).toBe(true);
    // Which definition gave the value, and what stopped the other.
    expect(env.data?.rulesFound).toBe(2);
    expect(env.data?.rules.filter((r) => !r.isDefault).map((r) => r.status)).toEqual([
      'fired',
      'blocked',
    ]);
  }, 60_000);
});

describe('rego_explain_undefined names the condition that actually stopped the rule', () => {
  const explain = async (query: string, source: string, input: unknown) => {
    const server = makeServer();
    registerRegoExplainUndefined(server, config);
    const env = await callTool<ExplainOutput>(server, 'rego_explain_undefined', {
      query,
      source,
      input,
    });
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    return env.data!;
  };
  const blocker = (out: ExplainOutput) =>
    out.rules.find((r) => !r.isDefault)?.blockingCondition?.text;

  it('blames the furthest condition an iteration reached, not the first failure', async () => {
    // "a" fails at x == "b"; "b" gets past it and fails at input.c > 10.
    const out = await explain(
      'data.eu.allow',
      'package eu\n\nallow if {\n\tsome x in input.items\n\tx == "b"\n\tinput.c > 10\n}\n',
      { items: ['a', 'b'], c: 1 },
    );
    expect(blocker(out)).toBe('input.c > 10');
  }, 60_000);

  it('tells two conditions on one line apart', async () => {
    const out = await explain(
      'data.eu.allow',
      'package eu\n\nallow if { input.a > 0; input.b > 5 }\n',
      { a: 1, b: 3 },
    );
    expect(blocker(out)).toBe('input.b > 5');
  }, 60_000);

  it('finds a rule written with a ref head', async () => {
    const out = await explain(
      'data.eu.rules.allow',
      'package eu\n\nrules.allow if input.role == "admin"\n',
      { role: 'user' },
    );
    expect(out.rulesFound).toBe(1);
    expect(blocker(out)).toBe('input.role == "admin"');
  }, 60_000);

  it('says an object default was the fallback, and breaks down the rule', async () => {
    const out = await explain(
      'data.eu.decision',
      'package eu\n\ndefault decision := {"allow": false, "reason": "none"}\n\ndecision := {"allow": true, "reason": "admin"} if input.user == "admin"\n',
      { user: 'bob' },
    );
    expect(out.queryResult).toBe('default');
    expect(out.defaultValue).toEqual({ allow: false, reason: 'none' });
    expect(blocker(out)).toBe('input.user == "admin"');
  }, 60_000);

  it('does not call a value a rule produced the default because they are equal', async () => {
    const out = await explain(
      'data.eu.allow',
      'package eu\n\ndefault allow := false\n\nallow := false if input.blocked\n\nallow if input.admin\n',
      { blocked: true },
    );
    expect(out.queryResult).toBe('defined');
  }, 60_000);
});

// ─── One call names the mistake ─────────────────────────────────────────────

let root: string;
beforeAll(async () => {
  root = await mkdtemp(join(tmpdir(), 'explain-it-'));
});
afterAll(async () => {
  await rm(root, { recursive: true, force: true });
});

let folders = 0;
/** Write modules and data to a folder of their own and return it. */
async function policy(files: Record<string, string | object>): Promise<string> {
  const dir = join(root, `p${folders++}`);
  for (const [name, content] of Object.entries(files)) {
    const file = join(dir, name);
    await mkdir(dirname(file), { recursive: true });
    await writeFile(file, typeof content === 'string' ? content : JSON.stringify(content));
  }
  return dir;
}

interface Asked {
  query: string;
  files: Record<string, string | object>;
  input?: unknown;
  v0Compatible?: boolean;
  /** The most opa may print, for a trace that does not fit. */
  maxSubprocessBytes?: number;
}

async function ask(tool: string, { query, files, input, v0Compatible, ...cap }: Asked) {
  const server = makeServer();
  registerRegoExplainUndefined(server, { ...config, ...cap, allowedPaths: [root] });
  registerRegoExplainDecision(server, { ...config, ...cap, allowedPaths: [root] });
  const env = await callTool<
    ExplainOutput & { explanation?: string; trace: string[]; rulesFired: string[]; note?: string }
  >(server, tool, {
    query,
    paths: [await policy(files)],
    ...(input === undefined ? {} : { input }),
    ...(v0Compatible ? { v0Compatible } : {}),
  });
  expect(env.ok, JSON.stringify(env.error)).toBe(true);
  return env.data!;
}
const explained = async (asked: Asked) => {
  const data = await ask('rego_explain_undefined', asked);
  return { ...data, headline: data.summary.split('\n')[0]! };
};

const ADMISSION = `package admission

default allow := false

allow if count(deny) == 0

kinds := {"Deployment", "Job"}

spec := input.object.spec if input.kind == "Pod"

spec := input.object.spec.template.spec if input.kind in kinds

containers contains c if some c in spec.containers

exempt if input.namespace in data.exempt

deny contains msg if {
	not exempt
	some c in containers
	c.securityContext.privileged == true
	msg := sprintf("%s is privileged", [c.name])
}

deny contains msg if {
	not exempt
	some c in containers
	not c.limits
	msg := sprintf("%s has no limits", [c.name])
}
`;
const workload = (kind: string, ...containers: object[]) => ({
  kind,
  namespace: 'shop',
  object: { spec: { template: { spec: { containers } } } },
});
const privileged = (value: unknown) => ({
  name: 'web',
  limits: 1,
  securityContext: { privileged: value },
});

describe('a cause in the head of a rule', () => {
  it('is named by the condition inside a comprehension', async () => {
    const { headline } = await explained({
      query: 'data.t.deny',
      files: {
        't.rego':
          'package t\n\nimport rego.v1\n\nkinds := {k | lower(input.kind) == "ingress"; some k in input.ks}\n\ndeny contains k if some k in kinds\n',
      },
      input: { kind: 'Pod', ks: ['a'] },
    });
    expect(headline).toContain(
      't.rego:5 `lower(input.kind) == "ingress"`: lower(input.kind) is "pod"',
    );
  });

  it('is named by the operation as it is written', async () => {
    const { headline } = await explained({
      query: 'data.t.deny',
      files: {
        't.rego':
          'package t\n\nimport rego.v1\n\na contains x if some x in input.a\n\nb contains x if some x in input.b\n\nboth := a | b\n\ndeny contains x if some x in both\n',
      },
      input: { a: [], b: [] },
    });
    expect(headline).toContain('t.rego:9 `a | b`: a is an empty set, b is an empty set');
  });
});

describe('a query for one element of a set', () => {
  it('names what that element failed before the elements it is not', async () => {
    const { headline, rules } = await explained({
      query: 'data.t.deny["a"]',
      files: {
        't.rego':
          'package t\n\nimport rego.v1\n\ndeny contains msg if {\n\tsome c in input.cs\n\tc.priv == true\n\tmsg := c.name\n}\n',
      },
      input: {
        cs: [
          { name: 'a', priv: false },
          { name: 'b', priv: true },
        ],
      },
    });
    expect(headline).toContain('Cause: t.rego:7 `c.priv == true` (1 of 2): c.priv is false');
    expect(rules[0]!.blockingCondition).toMatchObject({ index: 1, text: 'c.priv == true' });
  });
});

describe('an evaluation too large to trace', () => {
  // Reaching the last condition was taken for holding.
  it('does not say a definition matched when its last condition failed', async () => {
    const heavy = 'count([1 | some i in input.xs; some j in input.xs; i == j]) >= 0';
    const input = { xs: Array.from({ length: 300 }, (_, i) => i), role: 'dev', kind: 'a' };
    const statuses = async (name: string, rego: string) => {
      const { rules, value } = await explained({
        query: `data.t.${name}`,
        files: { 't.rego': `package t\n\nimport rego.v1\n\n${rego}\n` },
        input,
      });
      const own = rules.filter((r) => !r.isDefault);
      expect(own.map((r) => r.source)).toEqual(own.map(() => 'counts'));
      return { value, fired: own.map((r) => r.status === 'fired') };
    };
    expect(
      await statuses(
        'allow',
        `default allow := false\n\nallow if {\n\t${heavy}\n\tinput.role == "admin"\n}\n\nallow if input.role == "root"`,
      ),
    ).toEqual({ value: false, fired: [false, false] });
    expect(
      await statuses(
        'deny',
        `deny contains "x" if {\n\t${heavy}\n\tinput.role == "admin"\n}\n\ndeny contains "y" if input.kind == "a"\n\ndeny contains "z" if input.kind == "b"`,
      ),
    ).toEqual({ value: ['y'], fired: [false, true, false] });
  }, 60_000);
});

describe('data that is not where the policy looks', () => {
  const rego = 'package app\n\nimport rego.v1\n\nallow if input.user in data.admins\n';
  const look = (files: Record<string, object>) =>
    explained({
      query: 'data.app.allow',
      files: { 'policy/app.rego': rego, ...files },
      input: { user: 'ana' },
    });

  it('finds it under the folder its file is in', async () => {
    const { headline } = await look({ 'data/all.json': { admins: ['ana'] } });
    expect(headline).toContain('data.admins is not defined, but data.data.admins is');
    const both = await look({
      'eu-west/x.json': { admins: ['ana'] },
      'us/x.json': { admins: ['ana'] },
    });
    expect(both.summary).toContain('but data["eu-west"].admins and data.us.admins are');
  });

  it('does not claim it is anywhere when it is not', async () => {
    const { summary } = await look({ 'data/all.json': { administrators: ['ana'] } });
    expect(summary).toContain('data.admins is not defined: no rule or data document provides it');
    expect((await look({ 'data.json': { admins: ['bo'] } })).summary).toContain(
      'data.admins is ["bo"]',
    );
  });
});

describe('an admission policy', () => {
  const admission = (input: unknown, text = ADMISSION, exempt = ['kube-system']) =>
    explained({
      query: 'data.admission.deny',
      files: { 'a.rego': text, 'data.json': { exempt } },
      input,
    });

  it('finds a misspelt field from the field next to it', async () => {
    const typo = ADMISSION.replace('Context.privileged', 'Context.privilaged');
    const { headline } = await admission(workload('Job', privileged(true)), typo);
    expect(headline).toContain('Look at a.rego:20');
    expect(headline).toContain('c.securityContext has "privileged"');
  });

  it('finds the one container with a string for a boolean', async () => {
    const healthy = Array.from({ length: 20 }, (_, i) => ({
      ...privileged(false),
      name: `ok${i}`,
    }));
    const { headline } = await admission(workload('Job', ...healthy, privileged('true')));
    expect(headline).toContain('is the string "true", compared with the boolean true (for "web")');
  });

  it('names the exemption that made every rule stop', async () => {
    const { queryResult, headline, summary } = await admission(
      workload('Job', privileged(true)),
      ADMISSION,
      ['shop'],
    );
    expect(queryResult).toBe('empty');
    expect(headline).toContain('All of them come down to a.rego:15');
    expect(headline).toContain('input.namespace is "shop", data.exempt is ["shop"]');
    // Explained once, not once per rule.
    expect(summary).toContain('a.rego:24: the same as a.rego:17');
  });

  it('follows an empty set through two rules to the kind that is not covered', async () => {
    const { headline } = await admission(workload('CronJob', privileged(true)));
    expect(headline).toContain('`input.kind in kinds`: input.kind is "CronJob"');
  });

  it('explains the rule that stayed silent when another one fired', async () => {
    const typo = ADMISSION.replace('Context.privileged', 'Context.privilaged');
    const { limits, ...bare } = privileged(true);
    void limits;
    const { queryResult, headline, rules } = await admission(workload('Job', bare), typo);
    expect(queryResult).toBe('defined');
    expect(headline).toContain('"web has no limits"');
    expect(headline).toContain('Look at a.rego:20');
    expect(rules.map((r) => r.status)).toEqual(['blocked', 'fired']);
  });

  it('says which message kept allow from holding', async () => {
    const { headline, summary } = await explained({
      query: 'data.admission.allow',
      files: { 'a.rego': ADMISSION, 'data.json': { exempt: [] } },
      input: workload('Job', privileged(true)),
    });
    expect(headline).toContain('count(deny) is 1, deny is {"web is privileged"}');
    expect(summary).toContain('deny: a.rego:17 matched');
  });
});

describe('rules in several packages', () => {
  const files = {
    'app.rego': `package app

import data.rbac

default allow := false

allow if {
	rbac.allow
	not expired
}

expired if input.issued + data.ttl < input.now
`,
    'rbac.rego': `package rbac

default allow := false

allow if {
	some role in data.roles[input.user]
	some grant in data.grants[role]
	grant.action == input.action
	covers(grant)
}

covers(grant) if grant.scope == "any"

covers(grant) if {
	grant.scope == "own"
	input.owner == input.user
}
`,
    'data.json': {
      ttl: 60,
      roles: { ann: ['editor'] },
      grants: {
        editor: [
          { action: 'read', scope: 'any' },
          { action: 'delete', scope: 'own' },
        ],
      },
    },
  };

  it('is not taken in by a rule of the same name that did hold', async () => {
    const { queryResult, headline } = await explained({
      query: 'data.app.allow',
      files,
      input: { user: 'ann', action: 'read', issued: 1, now: 100 },
    });
    expect(queryResult).toBe('default');
    expect(headline).toContain('app.rego:12');
    expect(headline).toContain('input.issued + data.ttl is 61');
  });

  it('goes through a rule and a function to the values compared', async () => {
    const { headline, summary } = await explained({
      query: 'data.app.allow',
      files,
      input: { user: 'ann', owner: 'bob', action: 'delete', issued: 1, now: 2 },
    });
    expect(headline).toContain('rbac.rego:16 `input.owner == input.user`');
    expect(headline).toContain('input.owner is "bob", input.user is "ann"');
    expect(summary).toContain('covers: rbac.rego:12 `grant.scope == "any"`: grant.scope is "own"');
  });

  it('follows a package chosen by the input', async () => {
    const tenants = {
      'main.rego':
        'package main\n\ndefault allow := false\n\nallow if data.tenants[input.t].allow\n',
      'acme.rego': 'package tenants.acme\n\nallow if input.method in {"get"}\n',
    };
    const wrongCase = await explained({
      query: 'data.main.allow',
      files: tenants,
      input: { t: 'acme', method: 'GET' },
    });
    expect(wrongCase.headline).toContain('acme.rego:3 `input.method in {"get"}`');
    const unknown = await explained({
      query: 'data.main.allow',
      files: tenants,
      input: { t: 'x' },
    });
    expect(unknown.headline).toContain('data.tenants has no "x" (input.t); it has acme');
  });
});

describe('built-in errors', () => {
  it('names the one element that broke a rule the others went through', async () => {
    const { queryResult, headline, rules } = await explained({
      query: 'data.net.deny',
      files: {
        'n.rego':
          'package net\n\ndeny contains p if {\n\tsome r in input\n\tp := to_number(r.port)\n\tp < 1024\n}\n',
      },
      input: [{ port: '8443' }, { port: '22/tcp' }],
    });
    expect(queryResult).toBe('empty');
    expect(headline).toMatch(/Look at n\.rego:5 .*built-in error, to_number: .*22\/tcp/);
    expect(rules[0]!.blockingCondition?.text).toBe('p := to_number(r.port)');
  });

  it('finds one inside a comprehension that left the element out', async () => {
    const { headline } = await explained({
      query: 'data.repo.push',
      files: {
        'r.rego': `package repo

default push := false

push if {
	owners := {o | some o in input.owners; active(o)}
	input.user in owners
}

active(name) if time.parse_rfc3339_ns(data.until[name]) > 0
`,
        'data.json': { until: { ann: '2030-01-01', bob: '2030-01-01T00:00:00Z' } },
      },
      input: { user: 'ann', owners: ['ann', 'bob'] },
    });
    expect(headline).toMatch(/Look at r\.rego:10 .*built-in error, time\.parse_rfc3339_ns/);
    expect(headline).toContain('data.until[name] is "2030-01-01"');
  });
});

describe('bodies inside bodies', () => {
  const one = async (body: string, input: unknown, query = 'data.t.r') =>
    (await explained({ query, files: { 't.rego': `package t\n\n${body}\n` }, input })).headline;

  it('every, down to the element that did not pass', async () => {
    expect(
      await one('r if every l in input.labels { l in input.allowed }', {
        labels: ['hr', 'finance'],
        allowed: ['hr'],
      }),
    ).toContain('`l in input.allowed`: l is "finance"');
  });

  it('a comprehension that came out empty', async () => {
    expect(
      await one(
        'r if {\n\tnames := [n | some x in input.xs; x.on; n := x.name]\n\tcount(names) > 0\n}',
        {
          xs: [{ name: 'a', on: false }],
        },
      ),
    ).toContain('`x.on`: x.on is false');
  });

  it('an else that nearly matched', async () => {
    const headline = await one(
      'r := 1 if input.role == "admin"\n\nelse := 2 if {\n\tinput.role == "owner"\n\tinput.mfa == true\n}',
      { role: 'owner', mfa: 'true' },
    );
    expect(headline).toContain('Look at t.rego:7');
    expect(headline).toContain('input.mfa is the string "true", compared with the boolean true');
  });

  it('a rule asked about under a changed input', async () => {
    expect(
      await one('a if input.role == "admin"\n\nr if a with input.role as "guest"', {
        role: 'admin',
      }),
    ).toContain('`input.role == "admin"`: input.role is "guest"');
  });

  it('a key a partial object does not have, for the key that was asked', async () => {
    expect(
      await one('o[k] := v if some k, v in {"p": 1, "q": 2}\n\nr if o[input.k] == 1', { k: 'z' }),
    ).toContain('has no "z"');
  });
});

describe('not, over an argument that is missing', () => {
  const rule = 'secure if not startswith(input.url, "http://")\n';
  const about = (text: string, input: unknown) =>
    explained({ query: 'data.n.secure', files: { 'n.rego': text }, input });

  it('Rego v1: the call is undefined, and the not with it', async () => {
    const { queryResult, headline } = await about(`package n\n\n${rule}`, {});
    expect(queryResult).toBe('undefined');
    expect(headline).toContain('input.url is missing');
    expect(headline).toContain('is undefined, and so is the `not`');
  });

  it('import rego.v2: the not holds', async () => {
    const text = `package n\n\nimport rego.v2\n\n${rule}`;
    let answer: Awaited<ReturnType<typeof about>>;
    try {
      answer = await about(text, {});
    } catch {
      return; // An OPA before 1.22 does not know the import.
    }
    expect(answer.queryResult).toBe('defined');
    expect(answer.summary).toContain('n.rego:5 matched');
    const held = await about(text, { url: 'http://x' });
    expect(held.queryResult).toBe('undefined');
    expect(held.headline).toContain('input.url is "http://x"');
  });
});

describe('what the query names', () => {
  const files = {
    'q.rego':
      'package app["my-pkg"]\n\ndefault allow := false\n\nallow if input.x == 1\n\ndeny contains m if some m in input.ms\n\ncfg := {"a": input.a}\n',
  };
  const about = (query: string, input: unknown = { x: 2, ms: [], a: {} }) =>
    explained({ query, files, input });

  it('a package that needs brackets', async () => {
    const { queryResult, headline } = await about('data.app["my-pkg"].allow');
    expect(queryResult).toBe('default');
    expect(headline).toContain('`input.x == 1`: input.x is 2');
  });

  it.each([
    'data.app["my-pkg"].deny[_]',
    'data.app["my-pkg"].deny[msg]',
    'data.app["my-pkg"].deny["m"]',
  ])('elements of a set: %s', async (query) => {
    const { queryResult, headline } = await about(query);
    expect(queryResult).toBe('undefined');
    expect(headline).toContain('q.rego:7 `some m in input.ms`: ');
  });

  it('an expression over a rule, and a path below one', async () => {
    const compared = await about('data.app["my-pkg"].allow == true');
    expect(compared.headline).toMatch(/== true is false: .*input\.x is 2/);
    const below = await about('data.app["my-pkg"].cfg.a.b');
    expect(below.headline).toContain('cfg.a.b is missing');
  });

  it('a rule that does not exist', async () => {
    const { headline, rules } = await about('data.app["my-pkg"].alow');
    expect(headline).toBe(
      'Nothing is defined at data.app["my-pkg"].alow. Did you mean data.app["my-pkg"].allow?',
    );
    expect(rules).toEqual([]);
  });
});

describe('sizes a JSON trace cannot carry', () => {
  it('explains a loop over 3,000 users in a few hundred bytes', async () => {
    const users = Array.from({ length: 3_000 }, (_, i) => ({ id: `u${i}`, roles: ['dev'] }));
    const data = await explained({
      query: 'data.big.allow',
      files: {
        'b.rego':
          'package big\n\ndefault allow := false\n\nallow if {\n\tusers := data.users\n\tsome u in users\n\tu.id == input.user\n\t"admin" in u.roles\n}\n',
        'data.json': { users },
      },
      input: { user: 'u7' },
    });
    expect(data.headline).toContain('`"admin" in u.roles`: u.roles is ["dev"]');
    expect(data.summary.length).toBeLessThan(1_000);
  });

  it('says where a rule stopped, with values, when a trace would be too large', async () => {
    const xs = Array.from({ length: 100 }, (_, i) => i);
    const data = await explained({
      maxSubprocessBytes: 1024 * 1024,
      query: 'data.pairs.deny',
      files: {
        'p.rego':
          'package pairs\n\ndeny contains a if {\n\tsome a in input.xs\n\tsome b in input.xs\n\ta + b == input.sum\n}\n',
      },
      input: { xs, sum: -1 },
    });
    expect(data.note).toMatch(/could not be traced/);
    expect(data.rules[0]).toMatchObject({ source: 'counts', status: 'blocked' });
    expect(data.headline).toContain('`a + b == input.sum` (10000 of 10000)');
  });
});

it('does not show what a policy takes from the environment, or a secret', async () => {
  const { summary } = await explained({
    query: 'data.e.r',
    files: {
      'e.rego': `package e

path := opa.runtime().env.PATH

r if startswith(path, "zzz")

r if input.password == "x"

r if {
	given := input.password
	given == "y"
}

r if f(path)

f(x) if x == "q"
`,
    },
    input: { password: 'hunter2' },
  });
  expect(summary).toContain('path is not shown (it comes from opa.runtime())');
  expect(summary).toContain('`x == "q"`: x is not shown');
  expect(summary).toContain('given is not shown (its name says it is a secret)');
  expect(summary).not.toContain('hunter2');
  expect(summary).not.toContain((process.env['PATH'] ?? 'no path').slice(0, 20));
});

it('takes a policy as text beside data in files', async () => {
  const server = makeServer();
  registerRegoExplainUndefined(server, { ...config, allowedPaths: [root] });
  const env = await callTool<ExplainOutput>(server, 'rego_explain_undefined', {
    query: 'data.s.allow',
    source: 'package s\n\nallow if input.user in data.admins\n',
    paths: [await policy({ 'data.json': { admins: ['ann'] }, 'other.rego': 'package other\n' })],
    input: { user: 'bob' },
  });
  expect(env.data?.summary).toContain('line 3 `input.user in data.admins`');
  expect(env.data?.summary).toContain('data.admins is ["ann"]');
  expect(env.data?.rules[0]?.location).toMatchObject({ file: '<inline>', row: 3 });
});

it('reads v0 policies, and files with CRLF line ends', async () => {
  const { headline } = await explained({
    query: 'data.old.deny',
    files: {
      'o.rego':
        'package old\r\n\r\ndeny[msg] {\r\n\tc := input.cs[_]\r\n\tnot ok(c)\r\n\tmsg := c.name\r\n}\r\n\r\nok(c) {\r\n\tc.limits\r\n}\r\n',
    },
    input: { cs: [{ name: 'a', limits: 3 }] },
    v0Compatible: true,
  });
  expect(headline).toContain('o.rego:10 `c.limits`: c.limits is 3');
});

describe('rego_explain_decision', () => {
  const pods = (n: number) =>
    workload(
      'Job',
      ...Array.from({ length: n }, (_, i) => ({ ...privileged(false), name: `c${i}` })),
    );
  const decide = (n: number) =>
    ask('rego_explain_decision', {
      query: 'data.admission.deny',
      files: { 'a.rego': ADMISSION, 'data.json': { exempt: [] } },
      input: pods(n),
    });

  it('shows the definitions OPA would skip, and names those that fired', async () => {
    const { trace, rulesFired, explanation } = await decide(1);
    expect(explanation).toMatch(/^data\.admission\.deny is empty/);
    expect(trace).toContainEqual(expect.stringMatching(/^a\.rego:9 .*Fail input\.kind == "Pod"$/));
    expect(rulesFired).toEqual([
      'data.admission.containers (a.rego:13)',
      'data.admission.spec (a.rego:11)',
    ]);
  });

  it('is as long for 40 containers as for one', async () => {
    const [one, forty] = [await decide(1), await decide(40)];
    expect(forty.trace).toHaveLength(one.trace.length);
    expect(forty.trace).toContainEqual(
      expect.stringContaining('Fail c.securityContext.privileged == true (x40)'),
    );
  });
});
