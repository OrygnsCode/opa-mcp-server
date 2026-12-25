/**
 * The search for an input that tells two policies apart, on pairs whose
 * difference is known: each has to be found from the policies alone, with the
 * change that causes it, and a pair that does not differ has to be told so.
 */
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { exploreInputs } from '../../src/lib/explore-inputs.js';
import { OpaCli } from '../../src/lib/opa-cli.js';
import {
  registerRegoPolicyDiff,
  type RegoPolicyDiffExploreOutput,
} from '../../src/tools/helpers/policy-diff.js';
import { baseConfig, callTool, fixturePath, makeServer } from '../unit/tools/_helpers.js';

let workDir: string;
beforeAll(async () => {
  workDir = await mkdtemp(join(tmpdir(), 'orygn-explore-'));
});
afterAll(async () => {
  await rm(workDir, { recursive: true, force: true });
});

const opaBinary = process.env['OPA_BINARY'] ?? 'opa';

const policy = (rules: string): string => `package app\n\nimport rego.v1\n\n${rules}\n`;

async function diff(args: Record<string, unknown>) {
  const server = makeServer();
  const allowedPaths = [workDir, fixturePath()];
  registerRegoPolicyDiff(server, { ...baseConfig, opaBinary, allowedPaths });
  return callTool<RegoPolicyDiffExploreOutput>(server, 'rego_policy_diff', {
    query: 'data.app.allow',
    explore: true,
    ...args,
  });
}

async function explore(a: string, b: string, extra: Record<string, unknown> = {}) {
  const env = await diff({ sourceA: policy(a), sourceB: policy(b), ...extra });
  expect(env.ok, JSON.stringify(env.error)).toBe(true);
  return env.data!;
}

const GUARDED = 'allow if {\n\tinput.role == "admin"\n\tnot input.suspended\n}';

describe('explore finds what tells two policies apart, from the policies alone', () => {
  it.each<{
    name: string;
    a: string;
    b: string;
    change: string;
    input: unknown;
    effect: string;
    query?: string;
  }>([
    {
      name: '`not x` and `x == false`: the field left out',
      a: GUARDED,
      b: GUARDED.replace('not input.suspended', 'input.suspended == false'),
      change: 'without input.suspended: true -> undefined',
      input: { role: 'admin' },
      effect: 'tightened',
    },
    {
      name: 'a dropped guard',
      a: `default allow := false\n\n${GUARDED.replace('\n}', '\n\tinput.mfa == true\n}')}`,
      b: `default allow := false\n\n${GUARDED}`,
      change: 'without input.mfa: false -> true',
      input: { role: 'admin' },
      effect: 'loosened',
    },
    {
      name: '`==` and `in`: the value only one of them names',
      a: 'allow if input.role == "admin"',
      b: 'allow if input.role in {"admin", "owner"}',
      change: 'input.role = "owner": undefined -> true',
      input: { role: 'owner' },
      effect: 'loosened',
    },
    {
      name: '`<` and `<=`: the boundary',
      a: 'allow if input.level < 4',
      b: 'allow if input.level <= 4',
      change: 'input.level = 4: undefined -> true',
      input: { level: 4 },
      effect: 'loosened',
    },
    {
      name: 'a renamed field',
      a: 'allow if input.user.role == "admin"',
      b: 'allow if input.user.roles == "admin"',
      change: 'input.user.role = "admin": true -> undefined',
      input: { user: { role: 'admin' } },
      effect: 'tightened',
    },
    {
      name: '`some` and `every`: the empty list',
      a: 'allow if {\n\tsome c in input.checks\n\tc.ok\n}',
      b: 'allow if {\n\tevery c in input.checks {\n\t\tc.ok\n\t}\n}',
      change: 'without input.checks[0]: undefined -> true',
      input: { checks: [] },
      effect: 'loosened',
    },
    {
      name: 'the number of approvals',
      a: 'allow if count(input.approvers) > 2',
      b: 'allow if count(input.approvers) >= 2',
      change: 'input.approvers = ["x","x"]: undefined -> true',
      input: { approvers: ['x', 'x'] },
      effect: 'loosened',
    },
    {
      name: 'a comparison that no longer ignores case',
      a: 'allow if lower(input.role) == "admin"',
      b: 'allow if input.role == "admin"',
      change: 'input.role = "ADMIN": true -> undefined',
      input: { role: 'ADMIN' },
      effect: 'tightened',
    },
    {
      name: 'a deny set that loses a member',
      a: 'deny contains "no owner" if not input.owner\n\ndeny contains "public" if input.acl == "public"',
      b: 'deny contains "no owner" if not input.owner',
      change: 'input.acl = "public"',
      input: { acl: 'public' },
      effect: 'loosened',
      query: 'data.app.deny',
    },
  ])('$name', async ({ a, b, change, input, effect, query }) => {
    const out = await explore(a, b, query ? { query } : {});
    expect(out.equal).toBe(false);
    expect(out.differences[0]).toMatchObject({ change, input, effect });
  });

  it('compares numbers past what a double holds by their exact value', async () => {
    const out = await explore(
      'allow if input.id < 9007199254740993',
      'allow if input.id <= 9007199254740993',
    );
    expect(out.differences[0]?.change).toBe('input.id = 9007199254740993: undefined -> true');
    const results = await explore('allow := 9007199254740993', 'allow := 9007199254740992');
    expect(results.equal).toBe(false);
  });

  it('reports a rule that ends in an error on one side only', async () => {
    const out = await explore(
      'allow := input.a\n\nallow := input.b',
      'allow := input.a if input.a\n\nelse := input.b',
    );
    const conflict = out.differences.find((d) => d.errorA !== undefined);
    expect(conflict).toMatchObject({ definedA: false, definedB: true });
    expect(conflict?.errorB).toBeUndefined();
  }, 60_000);

  it('finds no difference where there is none, and says what that is worth', async () => {
    const out = await explore(
      GUARDED,
      'allow if {\n\tnot input.suspended\n\tis_admin\n}\n\nis_admin if input.role == "admin"',
    );
    expect(out).toMatchObject({ equal: true, differing: 0, differences: [] });
    expect(out.tried).toBeGreaterThan(10);
    expect(Object.values(out.kinds).reduce((n, k) => n + k, 0)).toBe(out.tried);
    expect(out.note).toMatch(/not a proof/);
  });
});

it('says what differs inside a whole package', async () => {
  const out = await explore(
    'default allow := false\n\nallow if input.ok\n\ndeny contains "x" if input.bad',
    'default allow := false\n\nallow if input.ok\n\ndeny contains "y" if input.bad',
    { query: 'data.app' },
  );
  expect(out.differences[0]).toMatchObject({
    change: 'input.bad = true',
    changedPaths: ['deny'],
    sets: [{ path: 'deny', added: ['y'], removed: ['x'] }],
  });
});

describe('explore starts from what it is given', () => {
  it('changes the inputs given, and cuts the one that differs down to what matters', async () => {
    const filler = Object.fromEntries(
      Array.from({ length: 30 }, (_, i) => [`field_${i}`, { value: 'x'.repeat(20), list: [i] }]),
    );
    const given = { ...filler, role: 'admin', suspended: false, tags: ['a', 'b'] };
    const out = await explore(GUARDED, GUARDED.replace('not input.suspended', 'true'), {
      inputs: [{ role: 'viewer' }, given],
    });
    expect(out.kinds['given']).toBe(2);
    const [first] = out.differences;
    expect(first?.input).toEqual({ role: 'admin', suspended: true });
    expect(first).toMatchObject({ change: 'input.suspended = true: undefined -> true' });
  });

  it('reads an input file, YAML included', async () => {
    const file = join(workDir, 'input.yaml');
    await writeFile(file, 'role: admin\nsuspended: false\n');
    const out = await explore(GUARDED, GUARDED, { inputPath: file });
    expect(out.kinds['given']).toBe(1);
    await writeFile(file, '{bad json');
    const bad = await diff({
      sourceA: policy(GUARDED),
      sourceB: policy(GUARDED),
      inputPath: file,
    });
    expect(bad.error?.code).toBe('INVALID_INPUT');
  });

  it('builds inputs that fit the data the policies are loaded with', async () => {
    const data = join(workDir, 'data.json');
    await writeFile(
      data,
      JSON.stringify({
        bindings: [
          { user: 'bob', role: 'viewer' },
          { user: 'alice', role: 'editor' },
        ],
        grants: {
          viewer: [{ action: 'read', scope: 'any' }],
          editor: [
            { action: 'read', scope: 'any' },
            { action: 'update', scope: 'team' },
          ],
        },
      }),
    );
    const rbac = policy(`default allow := false

allow if {
	some binding in data.bindings
	binding.user == input.user.id
	some grant in data.grants[binding.role]
	grant.action == input.action
	in_scope(grant)
}

in_scope(grant) if grant.scope == "any"

in_scope(grant) if {
	grant.scope == "team"
	input.resource.team in input.user.teams
}`);
    const env = await diff({
      sourceA: rbac,
      sourceB: rbac.replace(' in input.user.teams', ' != "secret"'),
      dataPaths: [data],
    });
    const [first] = env.data!.differences;
    expect(first?.effect).toBe('loosened');
    expect(first?.input).toMatchObject({ action: 'update', user: { id: 'alice' } });

    const withoutData = await diff({ sourceA: rbac, sourceB: rbac });
    expect(withoutData.data?.note).toMatch(/Not loaded: data\.bindings, data\.grants/);
  });
});

describe('explore looks further than one answer', () => {
  it('names a rule behind the query that differs when the query does not', async () => {
    const admission = (readOnly: string) =>
      policy(`default allow := false

allow if count(deny) == 0

deny contains "no memory limit" if {
	some c in input.containers
	not c.memory
}

deny contains "writable" if {
	some c in input.containers
	some m in c.mounts
	m.host
	${readOnly}
}

deny contains "no containers" if not input.containers

deny contains "always" if true`);
    const env = await diff({
      sourceA: admission('not m.readOnly'),
      sourceB: admission('m.readOnly == false'),
    });
    expect(env.data).toMatchObject({ equal: true, differing: 0 });
    expect(env.data?.behind).toMatchObject({
      query: 'data.app.deny',
      difference: { effect: 'loosened', removed: ['writable'] },
    });
    expect(env.data?.behind?.difference.change).toMatch(/^without input\.containers\[0\]\.mounts/);
    expect(env.data?.note).toMatch(/data\.app\.deny, which the query relies on, does differ/);
  });

  it('gives both sides one clock, and does not touch the network', async () => {
    const stamped = 'allow := {"at": time.now_ns(), "ok": input.ok}';
    expect((await explore(stamped, stamped)).equal).toBe(true);
    const fetching = policy('allow if http.send({"url": input.url, "method": "GET"}).body.ok');
    const env = await diff({ sourceA: fetching, sourceB: fetching });
    expect(env.error).toMatchObject({ code: 'INVALID_INPUT' });
    expect(env.error?.message).toMatch(/http\.send/);
  });

  it('takes one rule at a time, and names the side that does not compile', async () => {
    const query = 'data.app.allow; input.x';
    const unsupported = await diff({
      sourceA: policy(GUARDED),
      sourceB: policy(GUARDED),
      query,
    });
    expect(unsupported.error?.code).toBe('INVALID_INPUT');
    const broken = await diff({ sourceA: policy(GUARDED), sourceB: policy('allow if {') });
    expect(broken.error).toMatchObject({ code: 'INVALID_REGO' });
    expect(broken.error?.message).toMatch(/Policy B/);
  });
});

describe('exploreInputs on one policy read two ways', () => {
  const opa = new OpaCli({ ...baseConfig, opaBinary });
  const source = 'package p\n\nallow if not blocked(input.user.name)\n\nblocked(n) if n == "eve"\n';

  it('finds what `import rego.v2` lets through', async (ctx) => {
    const result = await exploreInputs(opa, {
      a: { source },
      b: { source, compatible: 'v2' },
      query: 'data.p.allow',
      rank: 'loosened',
    });
    // The flag came with OPA 1.22; an older binary says so.
    if (result.kind === 'failed' && /unknown flag/.test(result.result.stderr)) return ctx.skip();
    expect(result.kind).toBe('explored');
    if (result.kind !== 'explored') return;
    expect(result.data.differences[0]).toMatchObject({
      change: 'without input.user.name',
      input: {},
      a: { kind: 'undefined' },
      b: { kind: 'value', value: true },
      effect: 'loosened',
    });
    expect(result.data.loosened).toBe(result.data.differing);
  });
});
