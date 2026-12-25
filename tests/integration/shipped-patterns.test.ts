/**
 * Real-binary tests for the Rego shipped in the `opa://patterns` resource.
 *
 * These snippets are documentation people copy into their own policies, so a
 * mistake in one ships as advice. Every pattern has to be what an expert
 * would accept: formatted, clean under Regal, with tests that pass, the same
 * decisions as Rego v1 and v2, and nothing that lets a request through when
 * one of its fields is missing or of the wrong type.
 */
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { PATTERNS } from '../../src/resources/patterns.js';

const OPA = process.env['OPA_BINARY'] ?? 'opa';
const REGAL = process.env['REGAL_BINARY'] ?? 'regal';

const work = mkdtempSync(join(tmpdir(), 'orygn-shipped-patterns-'));
afterAll(() => {
  rmSync(work, { recursive: true, force: true });
});

const run = (binary: string, args: string[], cwd: string) =>
  spawnSync(binary, args, { cwd, encoding: 'utf8', windowsHide: true });

/** Each pattern's section: its title, its policy and its test module. */
const patterns = PATTERNS.split(/^## \d+\. /m)
  .slice(1)
  .map((section) => ({
    title: section.split('\n', 1)[0]!,
    blocks: [...section.matchAll(/```rego\n([\s\S]*?)```/g)].map((m) => m[1]!),
  }));

const packageOf = (source: string): string => /^package (\S+)/m.exec(source)![1]!;

/** The folder a pattern's modules are written to. */
const folders = new Map<string, string>();

beforeAll(() => {
  for (const { blocks } of patterns) {
    const name = packageOf(blocks[0]!);
    const dir = join(work, name);
    mkdirSync(dir);
    folders.set(name, dir);
    writeFileSync(join(dir, 'policy.rego'), blocks[0]!);
    writeFileSync(join(dir, 'policy_test.rego'), blocks[1]!);
  }
});

/** The value of `query` for each input, undefined where it has none. */
function decisions(name: string, query: string, inputs: unknown[]): unknown[] {
  const dir = folders.get(name)!;
  const probe = join(dir, 'probe.json');
  writeFileSync(probe, JSON.stringify({ probe: { inputs } }));
  const r = run(
    OPA,
    [
      'eval',
      '--format=json',
      '-d',
      'policy.rego',
      '-d',
      'probe.json',
      `[[v | v := ${query} with input as i] | some i in data.probe.inputs]`,
    ],
    dir,
  );
  rmSync(probe);
  const parsed = JSON.parse(r.stdout) as {
    errors?: Array<{ message: string }>;
    result: Array<{ expressions: Array<{ value: unknown[][] }> }>;
  };
  if (parsed.errors) throw new Error(parsed.errors[0]!.message);
  return parsed.result[0]!.expressions[0]!.value.map((values) => values[0]);
}

describe.each(patterns)('$title', ({ blocks }) => {
  const name = packageOf(blocks[0]!);
  const dir = (): string => folders.get(name)!;

  it('has a policy and a test module', () => {
    expect(blocks).toHaveLength(2);
    expect(packageOf(blocks[1]!)).toBe(`${name}_test`);
  });

  it('compiles, and is formatted as opa fmt has it', () => {
    const check = run(OPA, ['check', '--strict', '.'], dir());
    expect(check.status, check.stdout + check.stderr).toBe(0);
    expect(run(OPA, ['fmt', '--diff', '.'], dir()).stdout).toBe('');
  });

  it('is clean under Regal', () => {
    // Left out: what depends on the project around a snippet.
    const around = ['unresolved-reference', 'no-defined-entrypoint', 'directory-package-mismatch'];
    const lint = run(
      REGAL,
      ['lint', '--format=json', ...around.flatMap((rule) => ['--disable', rule]), '.'],
      dir(),
    );
    const report = JSON.parse(lint.stdout) as {
      violations: Array<{ title: string; location: { file: string; row: number } }>;
    };
    expect(report.violations.map((v) => `${v.title} ${v.location.file}:${v.location.row}`)).toEqual(
      [],
    );
  });

  it('passes its own tests, as Rego v1 and as v2', () => {
    const v1 = run(OPA, ['test', '--format=json', '.'], dir());
    expect(v1.status, v1.stdout + v1.stderr).toBe(0);
    expect((JSON.parse(v1.stdout) as unknown[]).length).toBeGreaterThan(1);

    const v2 = join(work, `${name}-v2`);
    mkdirSync(v2);
    writeFileSync(join(v2, 'policy.rego'), blocks[0]!.replace('import rego.v1', 'import rego.v2'));
    writeFileSync(join(v2, 'test.rego'), blocks[1]!.replace('import rego.v1', 'import rego.v2'));
    // `import rego.v2` came with OPA 1.22.
    if (/invalid import/.test(run(OPA, ['check', '.'], v2).stderr)) return;
    const result = run(OPA, ['test', '.'], v2);
    expect(result.status, result.stdout + result.stderr).toBe(0);
  });
});

/** `value` with each part of it in turn absent, null, or of another type. */
function altered(value: unknown): unknown[] {
  const others = [null, 'x', 0, true, [], {}];
  if (typeof value !== 'object' || value === null) return others;
  const out: unknown[] = [...others];
  for (const key of Object.keys(value)) {
    const copy = (): Record<string, unknown> =>
      (Array.isArray(value) ? [...(value as unknown[])] : { ...value }) as Record<string, unknown>;
    const without = copy();
    if (Array.isArray(without)) without.splice(Number(key), 1);
    else delete without[key];
    out.push(without);
    for (const part of altered((value as Record<string, unknown>)[key])) {
      const changed = copy();
      changed[key] = part;
      out.push(changed);
    }
  }
  return out;
}

describe('an authorization pattern stays closed', () => {
  const session = {
    user: 'alice',
    workspace: '/work/alice',
    domain: 'acme.com',
    approved: ['files.write', 'mail.send'],
  };
  const mail = (args: unknown) => ({ tool: 'mail.send', args, session });

  it.each([
    ['rbac', { user: { id: 'bob', roles: ['viewer'] }, action: 'delete' }],
    [
      'abac',
      {
        action: 'read',
        user: { id: 'u1', org_id: 'o1', roles: ['admin'] },
        resource: { owner_id: 'u2', org_id: 'o2', classification: 'secret', shared: false },
      },
    ],
    [
      'api.authz',
      { method: 'PUT', path: ['users', 'bob'], user: { id: 'alice', scopes: ['write'] } },
    ],
    ['agent.tools', mail({ to: ['eve@evil.com'] })],
    ['agent.tools', { tool: 'files.read', args: { path: '/etc/passwd' }, session }],
    // Without data.requests nothing can be counted.
    ['rate', { principal: 'alice' }],
  ])('%s, with each field of a denied request altered', (name, denied) => {
    const inputs = [denied, ...altered(denied)];
    expect(inputs.length).toBeGreaterThan(5);
    const values = decisions(name, `data.${name}.allow`, inputs);
    expect(values).toHaveLength(inputs.length);
    const opened = inputs.filter((_, i) => values[i] !== false);
    expect(opened.map((i) => JSON.stringify(i))).toEqual([]);
  });

  it('agent.tools: mail to someone else hidden among good arguments', () => {
    const bad = [
      { to: ['bob@acme.com'], bcc: ['eve@evil.com'] },
      { to: ['bob@acme.com', 'eve@evil.com'] },
      { to: ['eve@evil.com,bob@acme.com'] },
      { to: 'eve@evil.com' },
    ];
    const good = [{ to: ['bob@acme.com', 'Carol@ACME.com'], subject: 'hi' }];
    expect(decisions('agent.tools', 'data.agent.tools.allow', [...bad, ...good].map(mail))).toEqual(
      [false, false, false, false, true],
    );
  });
});

describe('a deny-list pattern', () => {
  it.each(['terraform', 'k8s.admission'])('%s denies a document it does not know', (name) => {
    const inputs = [{}, null, 'x', [], { kind: 'Service', spec: {} }];
    for (const [i, value] of decisions(name, `data.${name}.deny`, inputs).entries()) {
      expect(value, JSON.stringify(inputs[i])).toHaveLength(1);
    }
  });

  it('terraform: finds an admin policy written inline on a role', () => {
    const change = (type: string, statement: unknown) => ({
      resource_changes: [
        {
          address: 'this',
          type,
          change: {
            actions: ['create'],
            after: { policy: JSON.stringify({ Statement: statement }) },
          },
        },
      ],
    });
    const all = { Effect: 'Allow', Action: '*', Resource: '*' };
    const values = decisions('terraform', 'data.terraform.deny', [
      change('aws_iam_policy', all),
      change('aws_iam_role_policy', [all]),
      change('aws_iam_policy', { ...all, Effect: 'Deny' }),
      change('aws_iam_policy', { ...all, Resource: 'arn:aws:s3:::logs/*' }),
    ]) as string[][];
    expect(values.map((v) => v.length)).toEqual([1, 1, 0, 0]);
  });
});
