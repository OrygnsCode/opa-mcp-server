/** rego_describe_policy on real `opa parse` output, from source and from files. */
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

import { registerRegoDescribePolicy } from '../../src/tools/helpers/describe-policy.js';
import { baseConfig, callTool, fixturePath, makeServer } from '../unit/tools/_helpers.js';

const config = { ...baseConfig, opaBinary: process.env['OPA_BINARY'] ?? 'opa' };

type Rule = Record<string, unknown> & { name: string };
type Package = Record<string, unknown> & { package: string; rules: Rule[] };
/** One package, or several. */
type Described = Package & { ruleCount: number; packages: Package[] };

async function describePolicy(args: Record<string, unknown>, extra: object = {}) {
  const server = makeServer();
  registerRegoDescribePolicy(server, { ...config, ...extra });
  return callTool<Described>(server, 'rego_describe_policy', args);
}

const SOURCE = `# METADATA
# title: Documents
package docs["v-2"]

import rego.v1

import data.lib.users as u
import input.doc

default allow := false

# METADATA
# title: Editors
allow if {
	doc.owner == input.user
	not archived
}

allow if data.shares[_].user == input.user

archived if doc.archived

deny contains msg if {
	some label in doc.labels
	msg := u.message(label)
}

sizes[kind] := n if some kind, n in data.sizes

level(role, "strict") := 1 if {
	role == "guest"
} else := 2 if {
	time.now_ns() > input.until
} else := 3

test_allow if allow with input as {}
`;

describe('rego_describe_policy', () => {
  it('says what each rule is, where it is, what it reads and what it uses', async () => {
    const env = await describePolicy({ source: SOURCE });
    const data = env.data!;
    expect(data['imports']).toEqual(['rego.v1', 'data.lib.users as u', 'input.doc']);
    // Annotations of a rule are the rule's, not the package's.
    expect(data['packageAnnotations']).toEqual([{ scope: 'package', title: 'Documents' }]);
    const rule = (name: string) => data.rules.find((r) => r.name === name);
    expect(rule('allow')).toMatchObject({
      kind: 'complete',
      locations: ['<inline>:10', '<inline>:14', '<inline>:19'],
      default: 'false',
      input: ['input.doc.owner', 'input.user'],
      data: ['data.shares[].user'],
      uses: ['archived'],
      isDefault: true,
      annotations: [{ title: 'Editors' }],
    });
    expect(rule('deny')).toMatchObject({ kind: 'set', input: ['input.doc.labels[]'] });
    expect(rule('sizes')).toMatchObject({ kind: 'object', data: ['data.sizes[*]'] });
    expect(rule('level')).toMatchObject({
      kind: 'function',
      args: ['role', '"strict"'],
      elseBranches: 2,
      calls: ['time.now_ns'],
      input: ['input.until'],
      clauseCount: 1,
    });
    expect(rule('archived')).not.toHaveProperty('default');
    expect(rule('archived')).not.toHaveProperty('uses');
  });

  it('reads a folder, and names what comes from another package or file', async () => {
    const env = await describePolicy({ paths: [fixturePath('shape', 'k8s_admission')] });
    const { ruleCount, packages } = env.data!;
    expect(packages.map((p) => p.package)).toEqual(['kubernetes.admission', 'lib.workloads']);
    expect(packages[0]!['files']).toEqual(['admission.rego', 'exemptions.rego']);
    expect(ruleCount).toBe(packages.reduce((n, p) => n + p.rules.length, 0));
    const deny = packages[0]!.rules.find((r) => r.name === 'deny')!;
    expect(deny['uses']).toEqual([
      'exempt',
      'data.lib.workloads.containers',
      'trusted',
      'data.lib.workloads.added_capabilities',
      'data.lib.workloads.pod_spec',
    ]);
    // Six kinds of workload hold containers; the field is one.
    expect(deny['input']).toContain(
      'input.request.object.spec.containers[].image (and 5 more places)',
    );
  });

  it('counts the tests in files instead of listing them, and says when there is no policy', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'orygn-describe-'));
    try {
      const extra = { allowedPaths: [dir] };
      const none = await describePolicy({ paths: [dir] }, extra);
      expect(none.error).toMatchObject({ code: 'INVALID_INPUT' });
      await writeFile(join(dir, 'p.rego'), 'package p\n\nallow if input.ok\n');
      await writeFile(
        join(dir, 'p_test.rego'),
        'package p\n\ntest_a if allow with input as {"ok": true}\n\ntodo_test_b if allow\n',
      );
      const env = await describePolicy({ paths: [dir] }, extra);
      expect(env.data).toMatchObject({ files: ['p.rego', 'p_test.rego'], testCount: 2 });
      expect(env.data?.rules.map((r) => r.name)).toEqual(['allow']);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('takes source or paths, and says how to read pre-1.0 Rego', async () => {
    expect((await describePolicy({})).error?.code).toBe('INVALID_INPUT');
    const both = await describePolicy({ source: SOURCE, paths: [fixturePath('shape')] });
    expect(both.error?.code).toBe('INVALID_INPUT');
    const legacy = await describePolicy({ paths: [fixturePath('shape', 'gatekeeper_v0')] });
    expect(legacy.error).toMatchObject({ code: 'INVALID_REGO' });
    expect(legacy.error?.hint).toMatch(/v0Compatible/);
  });

  it('keeps the names of the rules when the response is too large', async () => {
    const paths = [fixturePath('shape', 'k8s_admission')];
    const env = await describePolicy({ paths }, { maxResponseBytes: 2500 });
    expect(env.truncated).toBe(true);
    const { packages } = env.data!;
    expect(packages[0]!.rules.map((r) => r.name)).toContain('deny');
    expect(packages[0]!.rules[0]).not.toHaveProperty('input');
  });
});
