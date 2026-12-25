/**
 * What the policies in tests/fixtures/shape read, checked by OPA itself: a
 * schema inferred from a policy has to accept that policy (`opa check
 * --schema` refuses a reference to a field the schema does not name), and an
 * input built from the conditions of a rule has to make that rule hold.
 */
import { spawnSync } from 'node:child_process';
import { mkdtemp, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { evalInputs, type Outcome } from '../../src/lib/eval-inputs.js';
import { buildCase } from '../../src/lib/input-cases.js';
import { policyShape, type PolicyShape, type RuleShape } from '../../src/lib/input-shape.js';
import { dataRef } from '../../src/lib/loaded-rules.js';
import { OpaCli } from '../../src/lib/opa-cli.js';
import { loadModules } from '../../src/lib/policy-modules.js';
import { registerRegoInferInputSchema } from '../../src/tools/helpers/infer-input-schema.js';
import type { RegoInferInputSchemaOutput } from '../../src/tools/helpers/infer-input-schema.js';
import { baseConfig, callTool, fixturePath, makeServer } from '../unit/tools/_helpers.js';

const OPA = process.env['OPA_BINARY'] ?? 'opa';
const config = { ...baseConfig, opaBinary: OPA };
const opa = new OpaCli(config);
const ROOT = fixturePath('shape');
const policies = (await readdir(ROOT)).sort();
const v0Flag = (name: string) => (name.endsWith('_v0') ? { v0Compatible: true } : {});

let workDir: string;
beforeAll(async () => {
  workDir = await mkdtemp(join(tmpdir(), 'orygn-input-shape-'));
});
afterAll(async () => {
  await rm(workDir, { recursive: true, force: true });
});

async function infer(
  args: Record<string, unknown>,
  maxResponseBytes = config.maxResponseBytes,
): Promise<RegoInferInputSchemaOutput> {
  const server = makeServer();
  registerRegoInferInputSchema(server, { ...config, maxResponseBytes });
  const env = await callTool<RegoInferInputSchemaOutput>(server, 'rego_infer_input_schema', args);
  expect(env.ok, JSON.stringify(env.error)).toBe(true);
  return env.data!;
}

async function checkSchema(schema: object, name: string): Promise<string> {
  const file = join(workDir, `${name}.json`);
  await writeFile(file, JSON.stringify(schema), 'utf8');
  const flags = name.endsWith('_v0') ? ['--v0-compatible'] : [];
  const run = spawnSync(OPA, ['check', ...flags, '--schema', file, join(ROOT, name)], {
    encoding: 'utf8',
    windowsHide: true,
  });
  return run.status === 0 ? '' : run.stderr + run.stdout;
}

type Node = { properties?: Record<string, Node>; items?: Node };

/** The schema without each of its fields in turn, where its parent keeps another one. */
function* withoutEach(schema: object): Iterable<{ field: string; removed: object }> {
  const fields = function* (node: Node, at: string[]): Iterable<string[]> {
    const names = Object.keys(node.properties ?? {});
    for (const name of names) {
      // An object with no properties left is an open one, which accepts any field.
      if (names.length > 1) yield [...at, 'properties', name];
      yield* fields(node.properties![name]!, [...at, 'properties', name]);
    }
    if (node.items) yield* fields(node.items, [...at, 'items']);
  };
  for (const path of fields(schema, [])) {
    const copy = JSON.parse(JSON.stringify(schema)) as Record<string, unknown>;
    const parent = path.slice(0, -1).reduce((n, k) => n[k] as Record<string, unknown>, copy);
    delete parent[path.at(-1)!];
    yield { field: path.join('.'), removed: copy };
  }
}

describe('a schema inferred from a policy accepts the policy', () => {
  it.each(policies)('%s', async (name) => {
    const { schema, inputPaths } = await infer({ paths: [join(ROOT, name)], ...v0Flag(name) });
    expect(inputPaths.length).toBeGreaterThan(0);
    expect(await checkSchema(schema, name)).toBe('');
  });

  // opa takes a schema with `items` and `additionalProperties` for an array's.
  it.each([
    'allow if { some k, v in input.data; contains(lower(k), "password") }',
    'allow if object.get(input.labels, input.key, "") == "x"',
    'allow if input.grants[input.user]["*"].ok',
    'allow if { some k; input.m[k].x; input.m["*"].x }',
    'allow if { input.l[0] == 1; input.l["a"] == 1 }',
    'allow if input.x.y == 1\n\nallow if input.x == null',
    'allow if input.p == "a/b"\n\nallow if input.p[0] == "a"',
  ])('%s', async (rule) => {
    const source = `package t\n\nimport rego.v1\n\n${rule}\n`;
    const { schema } = await infer({ source });
    const [policy, file] = [join(workDir, 'inline.rego'), join(workDir, 'inline.json')];
    await writeFile(policy, source);
    await writeFile(file, JSON.stringify(schema));
    const run = spawnSync(OPA, ['check', '--schema', file, policy], { encoding: 'utf8' });
    expect(run.stderr + run.stdout).toBe('');
  });

  it('and would not without a field the policy reads', async () => {
    const { schema } = await infer({ paths: [join(ROOT, 'tenant_documents')] });
    const accepted: string[] = [];
    for (const { field, removed } of withoutEach(schema)) {
      if ((await checkSchema(removed, 'tenant_documents')) === '') accepted.push(field);
    }
    expect(accepted).toEqual([]);
  });
});

describe('what a policy reads is found through', () => {
  it('`import input as x` and `import input.a.b as y`', async () => {
    const aliased = await infer({
      source: [
        'package p',
        '',
        'import rego.v1',
        '',
        'import input as plan',
        'import input.request.http as http',
        'import input.user',
        '',
        'allow if {',
        '\tplan.stage == "dev"',
        '\thttp.method == "GET"',
        '\t"admin" in user.roles',
        '}',
        '',
      ].join('\n'),
    });
    expect(aliased.inputPaths).toEqual([
      'input.request.http.method',
      'input.stage',
      'input.user.roles',
      'input.user.roles[]',
    ]);
  });

  it('a set built in another file of the package, or in an imported one', async () => {
    const { inputPaths } = await infer({ paths: [join(ROOT, 'k8s_admission')] });
    expect(inputPaths).toEqual(
      expect.arrayContaining([
        'input.request.object.spec.containers[].securityContext.privileged',
        'input.request.object.spec.template.spec.initContainers[].resources.limits.memory',
        'input.request.object.spec.jobTemplate.spec.template.spec.volumes[].hostPath.path',
      ]),
    );
  });

  it('a rule or function named in full, whatever imports it', async () => {
    const dir = await mkdtemp(join(workDir, 'full-'));
    await writeFile(
      join(dir, 'lib.rego'),
      'package lib.users\n\nimport rego.v1\n\ncurrent := input.session.user\n\nis_admin(u) if u.role == "admin"\n',
    );
    await writeFile(
      join(dir, 'app.rego'),
      'package app\n\nimport rego.v1\n\nallow if {\n\tu := data.lib.users.current\n\tdata.lib.users.is_admin(u)\n\tu.active\n}\n',
    );
    const server = makeServer();
    registerRegoInferInputSchema(server, { ...config, allowedPaths: [workDir] });
    const env = await callTool<RegoInferInputSchemaOutput>(server, 'rego_infer_input_schema', {
      paths: [dir],
    });
    expect(env.data?.inputPaths).toEqual([
      'input.session.user',
      'input.session.user.active',
      'input.session.user.role',
    ]);
  });

  it('an object that is both iterated and read by name, and an input that is an array', async () => {
    const labels = await infer({
      source:
        'package p\n\nimport rego.v1\n\na if input.labels.app == "x"\n\nb if input.labels[_] == "y"\n',
    });
    expect(labels.inputPaths).toEqual(['input.labels.app', 'input.labels[]']);
    const { schema } = await infer({ paths: [join(ROOT, 'dockerfile')] });
    expect(schema).toHaveProperty('anyOf[1].items.properties.Cmd', { type: 'string' });
  });

  it('names that JavaScript gives a meaning of its own', async () => {
    const { schema, inputPaths } = await infer({
      source:
        'package p\n\nimport rego.v1\n\na if input["__proto__"].admin == true\n\nb if input.constructor.name == "x"\n\nc if constructor(input.d)\n',
    });
    expect(inputPaths).toEqual(['input.__proto__.admin', 'input.constructor.name', 'input.d']);
    expect(JSON.stringify(schema)).toContain('"constructor":{"type":"object"');
    expect(({} as Record<string, unknown>)['type']).toBeUndefined();
  });

  it('functions that call each other without end, in the time of any other', async () => {
    const levels = Array.from(
      { length: 14 },
      (_, i) => `f${i + 1}(x) := [f${i}(x.a), f${i}(x.b), f${i}(x.c)]`,
    );
    const source = `package p\n\nimport rego.v1\n\nf0(x) := x.v\n\n${levels.join('\n\n')}\n\nallow if f14(input.z)\n\nlater if input.other\n`;
    const { inputPaths } = await infer({ source }, 10_000_000);
    expect(inputPaths).toContain('input.other');
    expect(inputPaths).toContain(`input.z${'.a'.repeat(14)}.v`);
    // Too much for one response, the first of them come back.
    const { schema, inputPaths: some } = await infer({ source });
    expect(some.length).toBeGreaterThan(100);
    expect(some).toEqual(inputPaths.slice(0, some.length));
    expect(schema).toEqual({});
  });

  it('a comparison with a computed number, but not one with null', async () => {
    const { schema } = await infer({
      source:
        'package p\n\nimport rego.v1\n\na if input.exp > time.now_ns() / 1000000000\n\nb if input.owner == null\n',
    });
    expect(schema).toMatchObject({ properties: { exp: { type: 'number' }, owner: {} } });
    expect(schema).not.toHaveProperty('properties.owner.type');
  });
});

describe('an input built from the conditions of a rule makes it hold', () => {
  const holds = (o: Outcome): boolean =>
    o.kind === 'value' && !['false', '[]', '{}'].includes(o.key);

  /** Rules whose conditions cannot be met this way, and why. */
  const OUT_OF_REACH: Record<string, string[]> = {
    // A token has to be decoded, or verified, first.
    envoy_jwt: ['claims', 'token_valid', 'action_allowed'],
    http_api: ['allow', 'token'],
    // A distinguished name taken apart by two splits.
    kafka_topics: ['principal', 'topic_is_owned', 'consumer_is_whitelisted_for_pii'],
    // Sums over the values of other rules.
    rbac_packages: ['session_expired'],
    terraform_plan: ['authz'],
  };

  /** Whether each definition of a rule holds on one of the inputs built for it. */
  const allHold = async (name: string, shape: PolicyShape, rule: RuleShape): Promise<boolean> => {
    const built = rule.clauses
      .filter((c) => !c.isDefault)
      .map((clause) => shape.conditions(rule, clause).map((tests) => buildCase(tests, shape)));
    const cases = built.flat();
    const roots = [...new Set(cases.flatMap((c) => Object.keys(c.data)))];
    const result = await evalInputs(
      opa,
      { paths: [join(ROOT, name)], ...v0Flag(name) },
      {
        term: dataRef(rule.path),
        inputs: cases.map((c) => c.input),
        mocks: {
          refs: roots.map((r) => dataRef([r])),
          values: cases.map((c) => roots.map((r) => c.data[r] ?? null)),
        },
      },
    );
    if (!result.ok) throw new Error(result.failed.stdout);
    const { outcomes } = result.data;
    return built.every((own) => outcomes.splice(0, own.length).some(holds));
  };

  it.each(policies)(
    '%s',
    async (name) => {
      const loaded = await loadModules(opa, { paths: [join(ROOT, name)], ...v0Flag(name) });
      if (!loaded.ok) throw new Error(JSON.stringify(loaded.error));
      const shape = policyShape(loaded.loaded.modules);
      const missed: string[] = [];
      for (const rule of shape.rules.filter((r) => r.kind !== 'function')) {
        if (!(await allHold(name, shape, rule))) missed.push(rule.name);
      }
      expect(missed.sort()).toEqual([...(OUT_OF_REACH[name] ?? [])].sort());
    },
    60_000,
  );
});
