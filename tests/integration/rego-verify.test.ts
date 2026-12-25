/**
 * Integration tests for rego_verify -- exercises the full pipeline
 * against the real OPA binary and real Z3 WASM.
 *
 * Each test calls the MCP tool through the same callTool helper used
 * by all other integration tests so the full envelope serialization
 * path is covered.
 */
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

import { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../../src/config.js';
import { registerRegoVerify, type RegoVerifyOutput } from '../../src/tools/helpers/verify.js';
import type { VerifyResult } from '../../src/lib/rego-verify-engine.js';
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
  logFile: join(tmpdir(), 'orygn-opa-mcp-verify-it.log'),
  logLevel: 'error',
  maxResponseBytes: 100_000,
  maxSubprocessBytes: 32 * 1024 * 1024,
};

// ─── Helper ──────────────────────────────────────────────────────────────────

function makeVerifyServer() {
  const server = makeServer();
  registerRegoVerify(server, config);
  return server;
}

async function verify(
  source: string,
  rule: string,
  kind: string,
): Promise<VerifyResult | undefined> {
  const server = makeVerifyServer();
  const envelope = await callTool<VerifyResult>(server, 'rego_verify', { source, rule, kind });
  if (!envelope.ok) {
    throw new Error(`Tool error: ${JSON.stringify(envelope.error)}`);
  }
  return envelope.data;
}

// ─── Policies ────────────────────────────────────────────────────────────────

const roleAdminPolicy = `
package authz
allow if {
  input.user.role == "admin"
}
`;

const tautologyPolicy = `
package authz
allow if {
  1 == 1
}
`;

const twoClausePolicy = `
package authz
allow if {
  input.user.role == "admin"
}
allow if {
  input.user.role == "editor"
  input.action == "read"
}
`;

const intPolicy = `
package authz
allow if {
  input.user.age >= 18
  input.user.age <= 120
}
`;

const nafPolicy = `
package authz
allow if {
  not input.blocked
}
`;

const regexPolicy = `
package authz
allow if {
  regex.match("^admin.*", input.user.name)
}
`;

const startsWithPolicy = `
package authz
allow if {
  startswith(input.path, "/api/v2/")
}
`;

// ─── Tests ───────────────────────────────────────────────────────────────────

describe('rego_verify - always_true', () => {
  it('finds counterexample when rule is not always true', async () => {
    const result = await verify(roleAdminPolicy, 'allow', 'always_true');
    expect(result?.verdict).toBe('counterexample');
    expect(result?.counterexample).toBeDefined();
    // Counterexample must have user.role (the path that matters)
    expect((result?.counterexample as Record<string, unknown>)?.['user']).toBeDefined();
  });

  it('proves always_true for tautology (1 == 1)', async () => {
    const result = await verify(tautologyPolicy, 'allow', 'always_true');
    expect(result?.verdict).toBe('proven');
    expect(result?.counterexample).toBeUndefined();
  });

  it('finds counterexample for two-clause rule (not all inputs covered)', async () => {
    const result = await verify(twoClausePolicy, 'allow', 'always_true');
    expect(result?.verdict).toBe('counterexample');
  });
});

describe('rego_verify - satisfiable', () => {
  it('finds a satisfying witness for role==admin rule', async () => {
    const result = await verify(roleAdminPolicy, 'allow', 'satisfiable');
    expect(result?.verdict).toBe('proven');
    // Should return a witness (the counterexample field holds the witness)
    expect(result?.counterexample).toBeDefined();
    const ce = result?.counterexample as Record<string, unknown>;
    const user = ce['user'] as Record<string, unknown>;
    expect(user?.['role']).toBe('admin');
  });

  it('finds a witness for integer range rule', async () => {
    const result = await verify(intPolicy, 'allow', 'satisfiable');
    expect(result?.verdict).toBe('proven');
    const ce = result?.counterexample as Record<string, unknown>;
    const user = ce['user'] as Record<string, unknown>;
    const age = user?.['age'] as number;
    expect(typeof age).toBe('number');
    expect(age).toBeGreaterThanOrEqual(18);
    expect(age).toBeLessThanOrEqual(120);
  });

  it('finds a witness for startswith rule', async () => {
    const result = await verify(startsWithPolicy, 'allow', 'satisfiable');
    expect(result?.verdict).toBe('proven');
    const ce = result?.counterexample as Record<string, unknown>;
    const path = ce['path'] as string;
    expect(typeof path).toBe('string');
    // Z3 should return a path starting with /api/v2/
    expect(path.startsWith('/api/v2/')).toBe(true);
  });

  it('returns unsatisfiable verdict for a rule that can never fire (contradictory conditions)', async () => {
    // input.role must equal both "admin" AND "editor" simultaneously -- impossible
    const policy = `
package authz
allow if {
  input.role == "admin"
  input.role == "editor"
}
`;
    const result = await verify(policy, 'allow', 'satisfiable');
    expect(result?.verdict).toBe('unsatisfiable');
    expect(result?.counterexample).toBeUndefined();
  });

  it('returns unsatisfiable verdict for impossible integer constraint', async () => {
    // age must be both >= 100 AND <= 50 simultaneously -- impossible
    const policy = `
package authz
allow if {
  input.age >= 100
  input.age <= 50
}
`;
    const result = await verify(policy, 'allow', 'satisfiable');
    expect(result?.verdict).toBe('unsatisfiable');
  });
});

describe('rego_verify - never_true', () => {
  it('finds counterexample when rule CAN fire', async () => {
    const result = await verify(roleAdminPolicy, 'allow', 'never_true');
    expect(result?.verdict).toBe('counterexample');
    // Should show the input that makes allow=true (admin)
    const ce = result?.counterexample as Record<string, unknown>;
    const user = ce['user'] as Record<string, unknown>;
    expect(user?.['role']).toBe('admin');
  });
});

describe('rego_verify - NAF (inconclusive)', () => {
  it('returns inconclusive for negation-as-failure', async () => {
    const result = await verify(nafPolicy, 'allow', 'always_true');
    expect(result?.verdict).toBe('inconclusive');
  });
});

describe('rego_verify - unsupported construct attribution', () => {
  it('verifying a clean allow rule in a module with a NAF deny rule does not report NAF as unsupported', async () => {
    // deny uses NAF, allow does not. Verifying allow should not attribute deny's NAF to allow.
    const policy = `
package authz
allow if {
  input.user.role == "admin"
}
deny if {
  not input.user.active
}
`;
    const result = await verify(policy, 'allow', 'satisfiable');
    expect(result?.verdict).toBe('proven');
    // unsupportedConstructs for the allow rule should be empty -- NAF is from deny, not allow
    expect(result?.unsupportedConstructs).toHaveLength(0);
  });

  it('verifying a rule WITH NAF does report NAF as unsupported', async () => {
    const policy = `
package authz
allow if {
  input.user.role == "admin"
}
allow if {
  not input.blocked
}
`;
    const result = await verify(policy, 'allow', 'always_true');
    // Second allow clause has NAF -> inconclusive, and NAF IS reported
    expect(result?.verdict).toBe('inconclusive');
    expect(result?.unsupportedConstructs.some((u) => u.constructType === 'naf')).toBe(true);
  });

  it('two completely separate rules - unsupported from rule B never bleeds into rule A results', async () => {
    const policy = `
package authz
allow if {
  input.role == "admin"
}
other_rule if {
  not input.blocked
  input.role == "guest"
}
`;
    const result = await verify(policy, 'allow', 'satisfiable');
    expect(result?.verdict).toBe('proven');
    // allow has no unsupported constructs of its own
    expect(result?.unsupportedConstructs).toHaveLength(0);
  });
});

describe('rego_verify - regex.match', () => {
  it('can verify regex-based rules (simple prefix pattern)', async () => {
    const result = await verify(regexPolicy, 'allow', 'satisfiable');
    expect(result?.verdict).toBe('proven');
    const ce = result?.counterexample as Record<string, unknown>;
    const user = ce['user'] as Record<string, unknown>;
    expect(typeof user?.['name']).toBe('string');
    expect((user?.['name'] as string).startsWith('admin')).toBe(true);
  });

  it('returns inconclusive for complex character-class pattern ([a-z]+)', async () => {
    const policy = `
package authz
allow if { regex.match("[a-z]+", input.user.name) }
`;
    const result = await verify(policy, 'allow', 'satisfiable');
    expect(result?.verdict).toBe('inconclusive');
    expect(result?.unsupportedConstructs.some((u) => u.constructType === 'complex_regex')).toBe(
      true,
    );
  });

  it('returns inconclusive for digit-quantifier pattern (\\d+)', async () => {
    const policy = `
package authz
allow if { regex.match("\\\\d+", input.code) }
`;
    const result = await verify(policy, 'allow', 'satisfiable');
    expect(result?.verdict).toBe('inconclusive');
    expect(result?.unsupportedConstructs.some((u) => u.constructType === 'complex_regex')).toBe(
      true,
    );
  });

  it('returns inconclusive for alternation pattern (admin|guest)', async () => {
    const policy = `
package authz
allow if { regex.match("admin|guest", input.role) }
`;
    const result = await verify(policy, 'allow', 'satisfiable');
    expect(result?.verdict).toBe('inconclusive');
    expect(result?.unsupportedConstructs.some((u) => u.constructType === 'complex_regex')).toBe(
      true,
    );
  });

  it('always_true: regex.match(".*", input.x) is not always true, the field can be absent', async () => {
    const policy = `
package authz
allow if { regex.match(".*", input.x) }
`;
    // NOT proven, and this is correct. The pattern matches any string, but the
    // rule still reads input.x, and a body that reads a missing field is
    // undefined rather than true. Verified against OPA 1.19.0: this rule is
    // undefined for input {}. The engine used to answer `proven` here because
    // it modelled every input path as always present.
    const result = await verify(policy, 'allow', 'always_true');
    expect(result?.verdict).toBe('counterexample');
  });

  it('always_true: regex.match("^.*$", input.x) is not always true, the field can be absent', async () => {
    const policy = `
package authz
allow if { regex.match("^.*$", input.x) }
`;
    // NOT proven, and this is correct. The pattern matches any string, but the
    // rule still reads input.x, and a body that reads a missing field is
    // undefined rather than true. Verified against OPA 1.19.0: this rule is
    // undefined for input {}. The engine used to answer `proven` here because
    // it modelled every input path as always present.
    const result = await verify(policy, 'allow', 'always_true');
    expect(result?.verdict).toBe('counterexample');
  });

  it('always_true: regex.match("^.*", input.x) is not always true, the field can be absent', async () => {
    const policy = `
package authz
allow if { regex.match("^.*", input.x) }
`;
    // NOT proven, and this is correct. The pattern matches any string, but the
    // rule still reads input.x, and a body that reads a missing field is
    // undefined rather than true. Verified against OPA 1.19.0: this rule is
    // undefined for input {}. The engine used to answer `proven` here because
    // it modelled every input path as always present.
    const result = await verify(policy, 'allow', 'always_true');
    expect(result?.verdict).toBe('counterexample');
  });

  it('always_true: regex.match(".*$", input.x) is not always true, the field can be absent', async () => {
    const policy = `
package authz
allow if { regex.match(".*$", input.x) }
`;
    // NOT proven, and this is correct. The pattern matches any string, but the
    // rule still reads input.x, and a body that reads a missing field is
    // undefined rather than true. Verified against OPA 1.19.0: this rule is
    // undefined for input {}. The engine used to answer `proven` here because
    // it modelled every input path as always present.
    const result = await verify(policy, 'allow', 'always_true');
    expect(result?.verdict).toBe('counterexample');
  });

  it('always_true: regex.match("^admin.*", input.x) is NOT tautological - counterexample', async () => {
    const policy = `
package authz
allow if { regex.match("^admin.*", input.x) }
`;
    const result = await verify(policy, 'allow', 'always_true');
    // "foo" does not start with "admin" -- counterexample exists
    expect(result?.verdict).toBe('counterexample');
  });
});

describe('rego_verify - default-only rule', () => {
  it('always_true: default=false → counterexample (rule is never true)', async () => {
    const policy = `
package authz
default allow = false
`;
    const result = await verify(policy, 'allow', 'always_true');
    expect(result?.verdict).toBe('counterexample');
  });

  it('always_true: default=true → proven (rule is always true)', async () => {
    const policy = `
package authz
default allow = true
`;
    const result = await verify(policy, 'allow', 'always_true');
    expect(result?.verdict).toBe('proven');
  });

  it('never_true: default=false → proven (rule is never true)', async () => {
    const policy = `
package authz
default allow = false
`;
    const result = await verify(policy, 'allow', 'never_true');
    expect(result?.verdict).toBe('proven');
  });

  it('never_true: default=true → counterexample (rule fires on every input)', async () => {
    const policy = `
package authz
default allow = true
`;
    const result = await verify(policy, 'allow', 'never_true');
    expect(result?.verdict).toBe('counterexample');
  });

  it('satisfiable: default=false → unsatisfiable (no input makes it true)', async () => {
    const policy = `
package authz
default allow = false
`;
    const result = await verify(policy, 'allow', 'satisfiable');
    expect(result?.verdict).toBe('unsatisfiable');
  });

  it('satisfiable: default=true → proven with empty witness', async () => {
    const policy = `
package authz
default allow = true
`;
    const result = await verify(policy, 'allow', 'satisfiable');
    expect(result?.verdict).toBe('proven');
    expect(result?.counterexample).toBeDefined();
  });
});

describe('rego_verify - the rule it is asked about', () => {
  const ask = (args: Record<string, unknown>, allowedPaths: string[] = []) => {
    const server = makeServer();
    registerRegoVerify(server, { ...config, allowedPaths });
    return callTool<RegoVerifyOutput>(server, 'rego_verify', { kind: 'never_true', ...args });
  };

  it('refuses a name the policy does not define, and lists what it does', async () => {
    const env = await ask({ source: roleAdminPolicy, rule: 'nonexistent' });
    expect(env.error).toMatchObject({ code: 'INVALID_INPUT' });
    expect(env.error?.hint).toMatch(/data\.authz \(allow\)/);
    const typo = await ask({ source: roleAdminPolicy, rule: 'data.authz.alow' });
    expect(typo.error?.hint).toBe('Did you mean data.authz.allow?');
  });

  it('takes the full path of a rule', async () => {
    const env = await ask({ source: roleAdminPolicy, rule: 'data.authz.allow' });
    expect(env.data).toMatchObject({ verdict: 'counterexample', rule: 'allow' });
    expect(env.data).not.toHaveProperty('nextStep');
  });

  it('says what to do instead when it cannot decide', async () => {
    const source = 'package authz\n\nimport rego.v1\n\nallow if not input.banned\n';
    const env = await ask({ source, rule: 'allow' });
    expect(env.data?.verdict).toBe('inconclusive');
    expect(env.data?.nextStep).toMatch(/rego_eval with `inputs`.*rego_policy_diff with `explore`/);
  });

  it('reads every file of a package, and decides nothing it has not seen whole', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'orygn-verify-paths-'));
    const write = (name: string, text: string) => writeFile(join(dir, name), text, 'utf8');
    const never =
      'package app.authz\n\nimport rego.v1\n\nallow if {\n\tinput.n > 5\n\tinput.n < 3\n}\n';
    const verdict = async (rule = 'allow') => (await ask({ paths: [dir], rule }, [dir])).data;
    try {
      await write('a.rego', never);
      expect((await verdict())?.verdict).toBe('proven');

      // A second file of the package lets `root` in.
      await write(
        'b.rego',
        'package app.authz\n\nimport rego.v1\n\nallow if input.role == "root"\n',
      );
      expect(await verdict()).toMatchObject({
        verdict: 'counterexample',
        counterexample: { role: 'root' },
      });

      // The same rule, reached from the package above.
      await write(
        'b.rego',
        'package app\n\nimport rego.v1\n\nauthz.allow if input.role == "root"\n',
      );
      expect((await verdict('data.app.authz.allow'))?.verdict).toBe('inconclusive');

      // A file that does not parse may hold anything.
      await write('b.rego', 'package app.authz\n\nallow if {\n');
      expect((await verdict())?.verdict).toBe('inconclusive');

      // OPA reads `trusted` as the import here, not as the rule next door.
      await write(
        'a.rego',
        'package app.authz\n\nimport rego.v1\n\nimport data.lib.trusted\n\nallow if trusted\n',
      );
      await write(
        'b.rego',
        'package app.authz\n\nimport rego.v1\n\ntrusted if {\n\tinput.n > 5\n\tinput.n < 3\n}\n',
      );
      expect((await verdict())?.verdict).toBe('inconclusive');

      // One name in two packages.
      await write('b.rego', 'package other\n\nimport rego.v1\n\nallow if input.role == "root"\n');
      const env = await ask({ paths: [dir], rule: 'allow' }, [dir]);
      expect(env.error?.hint).toBe('Name it in full: data.app.authz.allow or data.other.allow.');
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  }, 60_000);
});

describe('rego_verify - error handling', () => {
  it('returns INVALID_REGO for malformed Rego source', async () => {
    const server = makeVerifyServer();
    const envelope = await callTool<VerifyResult>(server, 'rego_verify', {
      source: 'this is not valid rego !!!',
      rule: 'allow',
      kind: 'always_true',
    });
    expect(envelope.ok).toBe(false);
    expect(envelope.error?.code).toBe('INVALID_REGO');
  });

  it('returns INVALID_INPUT for an unknown property kind', async () => {
    const server = makeVerifyServer();
    const envelope = await callTool<VerifyResult>(server, 'rego_verify', {
      source: roleAdminPolicy,
      rule: 'allow',
      kind: 'nonsense_kind',
    });
    // Zod schema validation happens before property parser, so either INVALID_INPUT or envelope error
    expect(envelope.ok).toBe(false);
  });

  it('returns INVALID_INPUT for empty rule name', async () => {
    const server = makeVerifyServer();
    const envelope = await callTool<VerifyResult>(server, 'rego_verify', {
      source: roleAdminPolicy,
      rule: '',
      kind: 'always_true',
    });
    expect(envelope.ok).toBe(false);
  });
});

describe('rego_verify - local variable assignment', () => {
  it('handles x := input.role; x == "admin" (string assign)', async () => {
    const policy = `
package authz
allow if {
  x := input.role
  x == "admin"
}
`;
    const result = await verify(policy, 'allow', 'satisfiable');
    expect(result?.verdict).toBe('proven');
    const ce = result?.counterexample as Record<string, unknown>;
    expect(ce?.['role']).toBe('admin');
  });

  it('handles age := input.user.age; age >= 21 (int assign propagates sort)', async () => {
    const policy = `
package authz
allow if {
  age := input.user.age
  age >= 21
  age <= 100
}
`;
    const result = await verify(policy, 'allow', 'satisfiable');
    expect(result?.verdict).toBe('proven');
    const ce = result?.counterexample as Record<string, unknown>;
    const user = ce['user'] as Record<string, unknown>;
    const age = user?.['age'] as number;
    expect(typeof age).toBe('number');
    expect(age).toBeGreaterThanOrEqual(21);
    expect(age).toBeLessThanOrEqual(100);
  });

  it('handles two-level chain: y := input.user.age; x := y; x >= 21 (transitive sort propagation)', async () => {
    const policy = `
package authz
allow if {
  y := input.user.age
  x := y
  x >= 21
  x <= 100
}
`;
    const result = await verify(policy, 'allow', 'satisfiable');
    expect(result?.verdict).toBe('proven');
    const ce = result?.counterexample as Record<string, unknown>;
    const user = ce['user'] as Record<string, unknown>;
    const age = user?.['age'] as number;
    expect(typeof age).toBe('number');
    expect(age).toBeGreaterThanOrEqual(21);
    expect(age).toBeLessThanOrEqual(100);
  });
});

describe('rego_verify - multi-expression helper rule inlining', () => {
  it('satisfiable: two-condition helper - witness satisfies both conditions', async () => {
    const policy = `
package authz
is_admin if {
  input.user.role == "admin"
  input.user.active == true
}
allow if { is_admin }
`;
    const result = await verify(policy, 'allow', 'satisfiable');
    expect(result?.verdict).toBe('proven');
    const ce = result?.counterexample as Record<string, unknown>;
    const user = ce['user'] as Record<string, unknown>;
    expect(user?.['role']).toBe('admin');
    expect(user?.['active']).toBe(true);
  });

  it('satisfiable: three-condition helper - witness satisfies all three', async () => {
    const policy = `
package authz
is_eligible if {
  input.age >= 18
  input.age <= 65
  input.active == true
}
allow if { is_eligible }
`;
    const result = await verify(policy, 'allow', 'satisfiable');
    expect(result?.verdict).toBe('proven');
    const ce = result?.counterexample as Record<string, unknown>;
    const age = ce['age'] as number;
    expect(typeof age).toBe('number');
    expect(age).toBeGreaterThanOrEqual(18);
    expect(age).toBeLessThanOrEqual(65);
    expect(ce['active']).toBe(true);
  });

  it('satisfiable: multi-expr helper plus extra condition in allow - all must hold', async () => {
    const policy = `
package authz
is_admin if {
  input.role == "admin"
  input.active == true
}
allow if {
  is_admin
  input.region == "us"
}
`;
    const result = await verify(policy, 'allow', 'satisfiable');
    expect(result?.verdict).toBe('proven');
    const ce = result?.counterexample as Record<string, unknown>;
    expect(ce['role']).toBe('admin');
    expect(ce['active']).toBe(true);
    expect(ce['region']).toBe('us');
  });

  it('always_true: multi-expr helper finds counterexample correctly', async () => {
    const policy = `
package authz
is_admin if {
  input.user.role == "admin"
  input.user.active == true
}
allow if { is_admin }
`;
    const result = await verify(policy, 'allow', 'always_true');
    // Not always true -- counterexample where role != "admin" or active != true
    expect(result?.verdict).toBe('counterexample');
    expect(result?.counterexample).toBeDefined();
  });

  it('satisfiable: nested helper inlining with multi-expr at each level', async () => {
    const policy = `
package authz
is_active if {
  input.active == true
  input.enabled == true
}
is_admin_active if {
  is_active
  input.role == "admin"
}
allow if { is_admin_active }
`;
    const result = await verify(policy, 'allow', 'satisfiable');
    expect(result?.verdict).toBe('proven');
    const ce = result?.counterexample as Record<string, unknown>;
    expect(ce['active']).toBe(true);
    expect(ce['enabled']).toBe(true);
    expect(ce['role']).toBe('admin');
  });

  it('satisfiable: string built-in inside multi-expr helper', async () => {
    const policy = `
package authz
is_api_admin if {
  startswith(input.path, "/api/")
  input.role == "admin"
}
allow if { is_api_admin }
`;
    const result = await verify(policy, 'allow', 'satisfiable');
    expect(result?.verdict).toBe('proven');
    const ce = result?.counterexample as Record<string, unknown>;
    expect(typeof ce['path']).toBe('string');
    expect((ce['path'] as string).startsWith('/api/')).toBe(true);
    expect(ce['role']).toBe('admin');
  });

  it('satisfiable: int range in multi-expr helper returns valid witness', async () => {
    const policy = `
package authz
is_valid_age if {
  input.user.age >= 21
  input.user.age <= 99
}
allow if { is_valid_age }
`;
    const result = await verify(policy, 'allow', 'satisfiable');
    expect(result?.verdict).toBe('proven');
    const ce = result?.counterexample as Record<string, unknown>;
    const user = ce['user'] as Record<string, unknown>;
    const age = user?.['age'] as number;
    expect(typeof age).toBe('number');
    expect(age).toBeGreaterThanOrEqual(21);
    expect(age).toBeLessThanOrEqual(99);
  });

  it('inconclusive: NAF inside multi-expr helper makes clause unsupported', async () => {
    const policy = `
package authz
is_unblocked_admin if {
  not input.blocked
  input.role == "admin"
}
allow if { is_unblocked_admin }
`;
    const result = await verify(policy, 'allow', 'satisfiable');
    expect(result?.verdict).toBe('inconclusive');
  });
});

describe('rego_verify - multi-clause OR correctness', () => {
  it('proves always_true for a rule that covers all inputs via two clauses', async () => {
    // allow is true when role==admin OR when NOT role==admin (covers everything)
    // This can't be written easily in Rego without NAF, but we can test the OR encoder
    // directly with a policy that encodes both branches
    const exhaustivePolicy = `
package authz
allow if {
  input.flag == true
}
allow if {
  input.flag == false
}
`;
    // NOT proven, and this is correct. The two clauses cover both values of
    // input.flag, but neither covers input.flag being ABSENT, and a body that
    // reads a missing field is undefined rather than true. Verified against
    // OPA 1.19.0: this rule is undefined for input {}. Proving always_true here
    // would require the rule to hold for every input, including the empty one.
    const result = await verify(exhaustivePolicy, 'allow', 'always_true');
    expect(result?.verdict).toBe('counterexample');
  });
});

describe('rego_verify - cross-call Z3 sort isolation', () => {
  it('same input path inferred as string in call 1 and int in call 2 - both succeed', async () => {
    // input.value == "hello" → inferred as string
    const stringPolicy = `
package authz
allow if { input.value == "hello" }
`;
    // input.value >= 10 → inferred as int
    const intPolicy = `
package authz
allow if { input.value >= 10 }
`;
    // Run both sequentially - without namespacing, the second call would crash with a Z3 sort conflict
    const r1 = await verify(stringPolicy, 'allow', 'satisfiable');
    const r2 = await verify(intPolicy, 'allow', 'satisfiable');
    expect(r1?.verdict).toBe('proven');
    expect(r2?.verdict).toBe('proven');
    // Witness from call 1 should be a string
    const ce1 = r1?.counterexample as Record<string, unknown>;
    expect(typeof ce1['value']).toBe('string');
    // Witness from call 2 should be a number >= 10
    const ce2 = r2?.counterexample as Record<string, unknown>;
    expect(typeof ce2['value']).toBe('number');
    expect(ce2['value'] as number).toBeGreaterThanOrEqual(10);
  });

  it('same input path inferred as bool in call 1 and string in call 2 - both succeed', async () => {
    const boolPolicy = `
package authz
allow if { input.flag == true }
`;
    const strPolicy = `
package authz
allow if { input.flag == "yes" }
`;
    const r1 = await verify(boolPolicy, 'allow', 'satisfiable');
    const r2 = await verify(strPolicy, 'allow', 'satisfiable');
    expect(r1?.verdict).toBe('proven');
    expect(r2?.verdict).toBe('proven');
  });

  it('three sequential calls with conflicting sorts on input.x all return correct results', async () => {
    const p1 = `package authz\nallow if { input.x == "str" }`;
    const p2 = `package authz\nallow if { input.x >= 0 }`;
    const p3 = `package authz\nallow if { input.x == true }`;

    const [r1, r2, r3] = await Promise.all([
      verify(p1, 'allow', 'satisfiable'),
      verify(p2, 'allow', 'satisfiable'),
      verify(p3, 'allow', 'satisfiable'),
    ]);

    expect(r1?.verdict).toBe('proven');
    expect(r2?.verdict).toBe('proven');
    expect(r3?.verdict).toBe('proven');
  });
});

describe('rego_verify - intra-clause sort conflict (no crash, no leak)', () => {
  // input.a is constrained to a number (>= 5) and also equated to input.b,
  // which is a string ("x"). Encoding Eq(int, string) is a hard Z3 error
  // ("Sorts Int and String are incompatible"). The engine must report a sound
  // inconclusive verdict rather than throw -- a valid policy must never crash
  // the tool, and the previous behaviour leaked an absolute-path stack trace.
  const conflictPolicy = `
package authz
allow if {
  input.a == input.b
  input.a >= 5
  input.b == "x"
}
`;

  it('returns inconclusive with a type_conflict construct instead of crashing', async () => {
    const result = await verify(conflictPolicy, 'allow', 'satisfiable');
    expect(result?.verdict).toBe('inconclusive');
    expect(result?.unsupportedConstructs.some((u) => u.constructType === 'type_conflict')).toBe(
      true,
    );
  });

  it('does not leak a stack trace or filesystem path in the response', async () => {
    // The old behaviour returned UNKNOWN_ERROR with details.stack exposing paths
    // like ...\\.mcp-servers\\...\\node_modules. The inconclusive result must
    // contain neither stack frames nor such paths.
    const result = await verify(conflictPolicy, 'allow', 'satisfiable');
    const serialized = JSON.stringify(result);
    expect(serialized).not.toMatch(/node_modules|\.mcp-servers/);
    expect(serialized).not.toMatch(/\n\s+at \w/);
  });
});

// ─── Values of other types, RE2 newlines, exact numbers ──────────────────────

describe('rego_verify models what OPA does with any JSON value', () => {
  // Each was proved never true; OPA makes it true on the input named.
  const falseProofs: Array<[string, string, Record<string, unknown>]> = [
    [
      'a truthy field that is not true',
      'package t\n\nallow if {\n\tinput.flag\n\tinput.flag != true\n}\n',
      { flag: 1 },
    ],
    [
      'a field that is neither boolean',
      'package t\n\nallow if {\n\tinput.flag != true\n\tinput.flag != false\n}\n',
      { flag: 'yes' },
    ],
    [
      'a newline past an anchored .* under a default-true helper',
      'package t\n\ndefault safe_name := true\n\nsafe_name := false if regex.match("^admin-.*$", input.name)\n\nallow if {\n\tsafe_name\n\tstartswith(input.name, "admin-")\n}\n',
      { name: 'admin-\nx' },
    ],
  ];

  for (const [label, source, witness] of falseProofs) {
    it(`does not prove never_true for ${label}, ${JSON.stringify(witness)} being true in OPA`, async () => {
      const result = await verify(source, 'allow', 'never_true');
      expect(result?.verdict, JSON.stringify(result)).not.toBe('proven');
      // A counterexample, when given, has been run on OPA.
      if (result?.verdict === 'counterexample') expect(result.counterexample).toBeDefined();
    }, 60_000);
  }

  it('still proves a range no value of any type can be in', async () => {
    const result = await verify(
      'package t\n\nallow if {\n\tinput.n > 10\n\tinput.n < 5\n}\n',
      'allow',
      'never_true',
    );
    expect(result?.verdict).toBe('proven');
  }, 60_000);

  it('answers inconclusive for a number literal a double cannot hold exactly', async () => {
    const result = await verify(
      'package t\n\nallow if {\n\tinput.x == 9007199254740993\n\tinput.x != 9007199254740992\n}\n',
      'allow',
      'never_true',
    );
    expect(result?.verdict).toBe('inconclusive');
    expect(result?.unsupportedConstructs[0]?.constructType).toBe('imprecise_number');
  }, 60_000);

  it('keeps an exact decimal such as 0.5 or 1.0 verifiable', async () => {
    const result = await verify(
      'package t\n\nallow if {\n\tinput.x == 0.5\n\tinput.x != 1.0\n}\n',
      'allow',
      'satisfiable',
    );
    expect(result?.verdict).toBe('proven');
    expect(result?.counterexample).toEqual({ x: 0.5 });
  }, 60_000);
});
