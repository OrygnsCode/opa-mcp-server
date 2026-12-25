/**
 * Live OPA server integration tests.
 *
 * Spawns a real `opa run --server` instance and exercises every
 * server-management tool against it. Closes the gap that
 * `tests/unit/tools/server-management.test.ts` leaves open (it mocks
 * fetch; this drives real HTTP traffic to a real OPA process).
 *
 * The servers listen on free ports the system picks. Each test isolates its
 * state by using unique policy IDs and data paths.
 *
 * Skipped automatically if `opa` is not on PATH or `OPA_BINARY` is
 * unset - CI installs OPA before running this suite.
 */
import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer, request, type RequestListener, type Server } from 'node:http';
import { type AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import type { Config } from '../../src/config.js';
import type { ToolEnvelope } from '../../src/types.js';
import { Client } from '@modelcontextprotocol/client';
import { McpServer, InMemoryTransport } from '@modelcontextprotocol/server';
import { registerServerManagementTools } from '../../src/tools/server-management/index.js';

const OPA_BINARY = process.env['OPA_BINARY'] ?? 'opa';

/** The version of the opa under test, such as "1.23.3". */
function opaVersion(): string {
  const out = spawnSync(OPA_BINARY, ['version'], { encoding: 'utf8' }).stdout ?? '';
  return /^Version: (\S+)/m.exec(out)?.[1] ?? '0.0.0';
}

/** Whether the opa under test is at least this version. */
function opaAtLeast(major: number, minor: number): boolean {
  const [a = 0, b = 0] = opaVersion().split('.').map(Number);
  return a > major || (a === major && b >= minor);
}

interface RunningOpa {
  process: ChildProcess;
  url: string;
}

let main: RunningOpa | undefined;
let workDir: string;

async function freePort(): Promise<number> {
  const probe = createServer();
  const { port } = await listen(probe);
  await new Promise((resolve) => probe.close(resolve));
  return port;
}

async function listen(server: Server): Promise<AddressInfo> {
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return server.address() as AddressInfo;
}

// A freshly downloaded binary on a cold Windows runner can take well over ten
// seconds to start serving, so the wait is generous; it returns as soon as
// the health check answers.
async function waitForReady(url: string, timeoutMs = 30_000): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      // An answer of any kind: a server with authorization refuses this one.
      await fetch(`${url}/health`);
      return;
    } catch {
      /* not ready yet */
    }
    await sleep(100);
  }
  throw new Error(`OPA never became ready on ${url} within ${timeoutMs}ms`);
}

async function startOpa(): Promise<void> {
  workDir = await mkdtemp(join(tmpdir(), 'orygn-opa-it-'));

  // Pre-seed one policy so list/get tests have something to find.
  await writeFile(
    join(workDir, 'seed.rego'),
    'package seed\nimport rego.v1\nallow := true\n',
    'utf8',
  );

  // The seed is named relative to a working directory set to its own folder.
  // OPA reads an absolute path as an optional `prefix:path` pair split on the
  // first colon, so a Windows path is opened by the part after the drive
  // letter, resolved against whatever drive the process is on. A runner that
  // keeps its temp directory on one drive and its workspace on another never
  // found the seed, and the server exited before it could answer.
  main = await launchOpa(['seed.rego'], workDir);
}

/** Start `opa run --server` on a free port and wait until it answers. */
async function launchOpa(args: string[], cwd: string): Promise<RunningOpa> {
  const port = await freePort();
  const child = spawn(
    OPA_BINARY,
    ['run', '--server', '--addr', `127.0.0.1:${port}`, '--log-level', 'error', ...args],
    { cwd, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true },
  );

  // Capture both streams so a failure to start says why. A spawn error is
  // its own event: without a listener it is swallowed, and a binary that
  // could not be launched looks identical to one that is merely slow.
  let output = '';
  child.stdout.on('data', (chunk: Buffer) => {
    output += chunk.toString('utf8');
  });
  child.stderr.on('data', (chunk: Buffer) => {
    output += chunk.toString('utf8');
  });
  child.on('error', (e: Error) => {
    output += `spawn error: ${e.message}\n`;
  });
  child.on('exit', (code) => {
    if (code !== 0 && code !== null) {
      console.error(`OPA test server exited with code ${code}: ${output}`);
    }
  });

  const url = `http://127.0.0.1:${port}`;
  await waitForReady(url).catch((e: unknown) => {
    const state =
      child.exitCode !== null
        ? `exited with ${child.exitCode}`
        : child.pid
          ? `still running as pid ${child.pid}`
          : 'never started';
    console.error(`OPA never came up (${OPA_BINARY}, ${state}). output:`, output || '(none)');
    child.kill('SIGKILL');
    throw e;
  });
  return { process: child, url };
}

async function stopOpa({ process: child }: RunningOpa): Promise<void> {
  if (child.exitCode !== null) return;
  child.kill('SIGTERM');
  await new Promise<void>((resolve) => {
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      resolve();
    }, 3000);
    child.on('exit', () => {
      clearTimeout(timer);
      resolve();
    });
  });
}

beforeAll(async () => {
  await startOpa();
}, 30_000);

afterAll(async () => {
  if (main) await stopOpa(main);
  if (workDir) await rm(workDir, { recursive: true, force: true });
});

const buildConfig = (overrides: Partial<Config> = {}): Config => ({
  opaUrl: main!.url,
  opaBinary: OPA_BINARY,
  regalBinary: 'regal',
  conftestBinary: 'conftest',
  subprocessTimeoutMs: 30_000,
  httpTimeoutMs: 5_000,
  allowedPaths: [],
  logFile: join(workDir, 'server.log'),
  logLevel: 'error',
  maxResponseBytes: 100_000,
  maxSubprocessBytes: 32 * 1024 * 1024,
  ...overrides,
});

interface RegisteredTools {
  _registeredTools: Record<
    string,
    {
      handler: (
        args: Record<string, unknown>,
        ctx: { mcpReq: { id: number; signal: AbortSignal } },
      ) => Promise<{ content: Array<{ text: string }>; isError?: boolean }>;
    }
  >;
}

async function setup(overrides?: Partial<Config>): Promise<{
  client: Client;
  call: <T = unknown>(name: string, args: Record<string, unknown>) => Promise<ToolEnvelope<T>>;
}> {
  const config = buildConfig(overrides);
  const server = new McpServer({ name: 'opa-it-server', version: '0.0.0' });
  registerServerManagementTools(server, config);
  const client = new Client({ name: 'opa-it-client', version: '0.0.0' });
  const [s, c] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(s), client.connect(c)]);

  // Also expose direct handler invocation for finer assertions.
  const registry = (server as unknown as RegisteredTools)._registeredTools;
  const call = async <T>(name: string, args: Record<string, unknown>): Promise<ToolEnvelope<T>> => {
    const entry = registry[name];
    if (!entry) throw new Error(`Tool ${name} not registered`);
    const result = await entry.handler(args, {
      mcpReq: { id: 0, signal: new AbortController().signal },
    });
    return JSON.parse(result.content[0]!.text) as ToolEnvelope<T>;
  };
  return { client, call };
}

// ─── Health & status ──────────────────────────────────────────────────────

describe('opa_health', () => {
  it('reports healthy against a real OPA server', async () => {
    const { call } = await setup();
    const env = await call<{ healthy: boolean }>('opa_health', {});
    expect(env.ok).toBe(true);
    expect(env.data?.healthy).toBe(true);
  });

  it('reports OPA_UNREACHABLE when the URL is wrong', async () => {
    const { call } = await setup({ opaUrl: 'http://127.0.0.1:39999' });
    const env = await call('opa_health', {});
    expect(env.error?.code).toBe('OPA_UNREACHABLE');
  });
});

describe('opa_status and opa_config', () => {
  it('opa_status returns a config object', async () => {
    const { call } = await setup();
    const env = await call<{ status: { default_decision?: string } }>('opa_status', {});
    expect(env.ok).toBe(true);
    expect(env.data?.status).toBeDefined();
  });

  it('opa_config returns the running config', async () => {
    const { call } = await setup();
    const env = await call<{ config: unknown }>('opa_config', {});
    expect(env.ok).toBe(true);
    expect(env.data?.config).toBeDefined();
  });
});

// ─── Policy lifecycle ─────────────────────────────────────────────────────

describe('policy lifecycle (list / get / put / delete)', () => {
  it('surfaces raw source when asked, and only then', async () => {
    const { call } = await setup();
    const bare = await call<{ policies: Array<{ id: string; raw?: string }> }>(
      'opa_list_policies',
      {},
    );
    expect(bare.data?.policies.every((p) => p.raw === undefined)).toBe(true);

    const env = await call<{ policies: Array<{ id: string; raw?: string }> }>('opa_list_policies', {
      includeSource: true,
    });
    expect(env.ok).toBe(true);
    expect(env.data?.policies.length).toBeGreaterThan(0);
    // The seeded policy lives at <workDir>/seed.rego - OPA stores it under
    // its full path. Match by content rather than ID for portability.
    const seeded = env.data?.policies.find((p) => p.raw?.includes('package seed'));
    expect(seeded).toBeDefined();
  });

  it('uploads a new policy via PUT and reads it back via GET', async () => {
    const { call } = await setup();
    const id = `it_${Date.now()}.rego`;
    const source = 'package it\nimport rego.v1\nallow := input.x == 1\n';

    const putEnv = await call<{ id: string; replaced: boolean }>('opa_put_policy', {
      id,
      source,
    });
    expect(putEnv.ok).toBe(true);
    // A new id replaces nothing; uploading it again does.
    expect(putEnv.data?.replaced).toBe(false);
    const again = await call<{ replaced: boolean }>('opa_put_policy', { id, source });
    expect(again.data?.replaced).toBe(true);

    const getEnv = await call<{ policy: { id: string; raw: string } }>('opa_get_policy', {
      id,
    });
    expect(getEnv.ok).toBe(true);
    expect(getEnv.data?.policy.raw).toContain('package it');

    const delEnv = await call<{ deleted: boolean }>('opa_delete_policy', { id });
    expect(delEnv.ok).toBe(true);
  });

  // An OPA before 1.0 reads the policy below without complaint.
  it.runIf(opaAtLeast(1, 0))(
    'refuses a policy the server cannot compile as INVALID_REGO, storing nothing',
    async () => {
      const { call } = await setup();
      const id = `it_v0_${Date.now()}.rego`;
      const env = await call('opa_put_policy', {
        id,
        source: 'package itv0\n\nallow {\n\tinput.x == 1\n}\n',
      });
      expect(env.error?.code).toBe('INVALID_REGO');
      expect(env.error?.hint).toMatch(/rego_migrate_v1/);
      expect((await call('opa_get_policy', { id })).ok).toBe(false);
    },
  );

  it('keeps a policy in package system off the server', async () => {
    const { call } = await setup();
    const id = `it-authz-${Date.now()}`;
    const source = 'package system.authz\n\ndefault allow := false\n';
    const refused = await call('opa_put_policy', { id, source });
    expect(refused.error?.code).toBe('INVALID_INPUT');
    expect(refused.error?.hint).toMatch(/allowSystemPackage: true/);

    const forced = await call('opa_put_policy', { id, source, allowSystemPackage: true });
    const [major = 0, minor = 0, patch = 0] = opaVersion().split('.').map(Number);
    if (major > 1 || (major === 1 && (minor > 23 || (minor === 23 && patch >= 3)))) {
      // OPA 1.23.3 and later refuse it themselves (GHSA-vr2q-gvqr-8546).
      expect(forced.error?.code).toBe('INVALID_INPUT');
      expect(forced.error?.message).toMatch(/in a protected package/);
    } else {
      // An older OPA stores it; this server runs without --authorization, so
      // it decides nothing. Once stored, it is neither replaced by an upload
      // under its id nor deleted, unless asked.
      expect(forced.ok).toBe(true);
      const over = await call('opa_put_policy', { id, source: 'package app\n\nx := 1\n' });
      expect(over.error?.code).toBe('INVALID_INPUT');
      expect(over.error?.message).toMatch(/stored under id/);
      const del = await call('opa_delete_policy', { id });
      expect(del.error?.code).toBe('INVALID_INPUT');
      expect((await call('opa_delete_policy', { id, allowSystemPackage: true })).ok).toBe(true);
    }
    expect((await call('opa_health', {})).ok).toBe(true);
  });

  it('keeps data under system off the server, however the patch spells it', async () => {
    const { call } = await setup();
    for (const path of ['system/itdata', '//system/itdata', '/%73ystem/itdata', 'system', '/']) {
      const env = await call('opa_patch_data', { operations: [{ op: 'add', path, value: 1 }] });
      expect(env.error?.code, path).toBe('INVALID_INPUT');
    }
    expect(
      (await call<{ result?: unknown }>('opa_get_data', { path: 'system/itdata' })).data?.result,
    ).toBeUndefined();
    // Asked for, the write lands where OPA reads the pointer, and comes out again.
    const put = await call('opa_patch_data', {
      operations: [{ op: 'add', path: 'system/itdata', value: 1 }],
      allowSystemData: true,
    });
    expect(put.ok).toBe(true);
    expect(
      (await call<{ result: unknown }>('opa_get_data', { path: 'system/itdata' })).data?.result,
    ).toBe(1);
    const removed = await call('opa_delete_data', { path: 'system/itdata', allowSystemData: true });
    expect(removed.ok).toBe(true);
  });

  it('opa_query_decision says when a path is undefined', async () => {
    const { call } = await setup();
    const env = await call<{ defined: boolean; result?: unknown }>('opa_query_decision', {
      path: 'no_such_package/allow',
      input: {},
    });
    expect(env.ok).toBe(true);
    expect(env.data?.defined).toBe(false);
  });

  it('returns POLICY_NOT_FOUND on get of a missing policy', async () => {
    const { call } = await setup();
    const env = await call('opa_get_policy', { id: 'definitely_does_not_exist.rego' });
    expect(env.error?.code).toBe('POLICY_NOT_FOUND');
  });
});

// ─── Data lifecycle ───────────────────────────────────────────────────────

describe('data lifecycle (put / get / patch)', () => {
  it('puts a JSON value and reads it back', async () => {
    const { call } = await setup();
    const path = `it_data_${Date.now()}`;
    const value = { roles: ['admin'], created: '2026-05-06' };

    const putEnv = await call<{ written: boolean }>('opa_put_data', { path, value });
    expect(putEnv.ok).toBe(true);

    const getEnv = await call<{ result: typeof value }>('opa_get_data', { path });
    expect(getEnv.ok).toBe(true);
    expect(getEnv.data?.result).toEqual(value);
  });

  it('accepts dotted-path form interchangeably with slash form', async () => {
    const { call } = await setup();
    const base = `it_dotted_${Date.now()}`;
    await call('opa_put_data', { path: `${base}.nested.key`, value: 'x' });
    // Read back with slash form.
    const env = await call<{ result: unknown }>('opa_get_data', {
      path: `${base}/nested/key`,
    });
    expect(env.data?.result).toBe('x');
  });

  it('applies a JSON Patch to an existing object', async () => {
    const { call } = await setup();
    const path = `it_patch_${Date.now()}`;
    await call('opa_put_data', { path, value: { roles: ['viewer'] } });

    const patchEnv = await call('opa_patch_data', {
      path,
      operations: [{ op: 'add', path: '/roles/-', value: 'editor' }],
    });
    expect(patchEnv.ok).toBe(true);

    const getEnv = await call<{ result: { roles: string[] } }>('opa_get_data', { path });
    expect(getEnv.data?.result.roles).toEqual(['viewer', 'editor']);
  });
});

// ─── Decision queries ─────────────────────────────────────────────────────

describe('decision queries', () => {
  it('opa_query_decision evaluates a seeded rule and returns the result', async () => {
    const { call } = await setup();
    const env = await call<{ result: unknown }>('opa_query_decision', {
      path: 'seed.allow',
    });
    expect(env.ok).toBe(true);
    expect(env.data?.result).toBe(true);
  });

  it('opa_query_decision returns explanation when explain=full', async () => {
    const { call } = await setup();
    const env = await call<{ result: unknown; explanation?: unknown[] }>('opa_query_decision', {
      path: 'seed.allow',
      explain: 'full',
    });
    expect(env.ok).toBe(true);
    expect(Array.isArray(env.data?.explanation)).toBe(true);
  });

  it('opa_compile_query partially evaluates a query', async () => {
    const { call } = await setup();
    const env = await call<{ result: unknown }>('opa_compile_query', {
      query: 'data.seed.allow == true',
    });
    expect(env.ok).toBe(true);
    expect(env.data?.result).toBeDefined();
  });

  it.runIf(opaAtLeast(1, 9))(
    'opa_compile_query translates a filter rule, and names what a target cannot translate',
    async () => {
      const { call } = await setup();
      const id = `it_filters_${Date.now()}`;
      const source = [
        '# METADATA',
        '# scope: package',
        '# compile:',
        '#   unknowns: [input.fruits]',
        'package it_filters',
        '',
        'include if input.fruits.colour == input.colour',
        '',
        'nested if count(input.fruits.tags) > 2',
        '',
      ].join('\n');
      expect((await call('opa_put_policy', { id, source })).ok).toBe(true);
      try {
        const sql = await call<{ result: { query: string } }>('opa_compile_query', {
          target: 'sql.postgresql',
          path: 'it_filters/include',
          input: { colour: 'green' },
        });
        expect(sql.ok, JSON.stringify(sql.error)).toBe(true);
        expect(sql.data?.result.query).toBe("WHERE fruits.colour = E'green'");

        const ucast = await call<{ result: { query: { field: string } } }>('opa_compile_query', {
          target: 'ucast.all',
          path: 'it_filters.include',
          input: { colour: 'green' },
        });
        expect(ucast.data?.result.query.field).toBe('fruits.colour');

        const nothing = await call('opa_compile_query', {
          target: 'sql.sqlite',
          path: 'it_filters/missing',
        });
        expect(nothing.data).toEqual({ target: 'sql.sqlite', matchesNothing: true });

        const nested = await call('opa_compile_query', {
          target: 'sql.mysql',
          path: 'it_filters/nested',
        });
        expect(nested.error?.code).toBe('EVAL_ERROR');
        expect(JSON.stringify(nested.error?.details)).toContain('pe_fragment_error');

        // Lucene is new in OPA 1.23; an earlier server says it has no such target.
        const lucene = await call<{ result: { query: string } }>('opa_compile_query', {
          target: 'lucene.solr',
          path: 'it_filters/include',
          input: { colour: 'green' },
        });
        if (lucene.ok) expect(lucene.data?.result.query).toBe('colour:"green"');
        else expect(lucene.error?.code).toBe('OPA_VERSION_UNSUPPORTED');
      } finally {
        await call('opa_delete_policy', { id });
      }
    },
  );
});

// ─── End-to-end policy upload + decision ──────────────────────────────────

describe('end-to-end: upload a policy and query against it', () => {
  it('uploads a policy, queries it for a decision, then deletes it', async () => {
    const { call } = await setup();
    const id = `it_e2e_${Date.now()}.rego`;
    const source = `package e2e
import rego.v1

default allow := false

allow if input.user.role == "admin"
`;

    expect((await call<{ replaced: boolean }>('opa_put_policy', { id, source })).ok).toBe(true);

    const adminEnv = await call<{ result: unknown }>('opa_query_decision', {
      path: 'e2e.allow',
      input: { user: { role: 'admin' } },
    });
    expect(adminEnv.data?.result).toBe(true);

    const viewerEnv = await call<{ result: unknown }>('opa_query_decision', {
      path: 'e2e.allow',
      input: { user: { role: 'viewer' } },
    });
    expect(viewerEnv.data?.result).toBe(false);

    expect((await call<{ deleted: boolean }>('opa_delete_policy', { id })).ok).toBe(true);
  });
});

// ─── Data path separators and encoding ────────────────────────────────────

describe('data paths with awkward keys', () => {
  it('addresses a key containing a dot instead of splitting it', async () => {
    const { call } = await setup();
    // Both documents exist. Splitting on dots as well as slashes read
    // `hosts/example/com` when `hosts/example.com` was asked for, and returned
    // the wrong document with no indication anything had gone wrong.
    await call('opa_put_data', { path: 'hosts', value: {} });
    await call('opa_put_data', {
      segments: ['hosts', 'example.com'],
      value: { tier: 'dotted-key' },
    });
    await call('opa_put_data', {
      path: 'hosts/example/com',
      value: { tier: 'nested' },
    });

    const dottedKey = await call<{ result: { tier: string } }>('opa_get_data', {
      path: 'hosts/example.com',
    });
    expect(dottedKey.ok, JSON.stringify(dottedKey.error)).toBe(true);
    expect(dottedKey.data?.result.tier).toBe('dotted-key');

    // The dotted spelling still means three segments.
    const nested = await call<{ result: { tier: string } }>('opa_get_data', {
      path: 'hosts.example.com',
    });
    expect(nested.data?.result.tier).toBe('nested');
  });

  it('round-trips keys holding characters that would end a URL path', async () => {
    const { call } = await setup();
    const keys = ['app.kubernetes.io/name', 'a?b', 'a#b', '100%', 'a b', 'caf\u00e9'];

    for (const key of keys) {
      const written = await call<{ segments: string[] }>('opa_put_data', {
        segments: ['awkward', key],
        value: { key },
      });
      expect(written.ok, `write ${key}: ${JSON.stringify(written.error)}`).toBe(true);
      expect(written.data?.segments).toEqual(['awkward', key]);

      const read = await call<{ result: { key: string } }>('opa_get_data', {
        segments: ['awkward', key],
      });
      expect(read.ok, `read ${key}: ${JSON.stringify(read.error)}`).toBe(true);
      expect(read.data?.result.key).toBe(key);
    }

    // The whole document confirms the keys were stored literally, not split.
    const all = await call<{ result: Record<string, unknown> }>('opa_get_data', {
      path: 'awkward',
    });
    expect(Object.keys(all.data?.result ?? {}).sort()).toEqual([...keys].sort());
  });

  it('deletes the key named, not a neighbour', async () => {
    const { call } = await setup();
    await call('opa_put_data', { segments: ['del', 'a.b'], value: 1 });
    await call('opa_put_data', { segments: ['del', 'a'], value: { b: 2 } });

    expect((await call('opa_delete_data', { path: 'del/a.b' })).ok).toBe(true);

    const survivor = await call<{ result: unknown }>('opa_get_data', { path: 'del/a' });
    expect(survivor.data?.result).toEqual({ b: 2 });
  });

  it('evaluates a decision under a package whose path is given either way', async () => {
    const { call } = await setup();
    const id = 'sep-decision';
    await call('opa_put_policy', {
      id,
      source: 'package sep.check\nimport rego.v1\n\nallow := true\n',
    });
    for (const path of ['sep.check.allow', 'sep/check/allow']) {
      const env = await call<{ result: unknown }>('opa_query_decision', { path });
      expect(env.ok, `${path}: ${JSON.stringify(env.error)}`).toBe(true);
      expect(env.data?.result).toBe(true);
    }
    const viaSegments = await call<{ result: unknown }>('opa_query_decision', {
      segments: ['sep', 'check', 'allow'],
    });
    expect(viaSegments.data?.result).toBe(true);
    await call('opa_delete_policy', { id });
  });

  it('patches the root of the data hierarchy when no path is given', async () => {
    const { call } = await setup();
    // The tool documented a root patch but rejected the empty path that was
    // supposed to select it, and would have addressed `/v1/data/`, which OPA
    // answers with a redirect rather than a patch.
    const env = await call<{ segments: string[] }>('opa_patch_data', {
      operations: [{ op: 'add', path: '/rootpatch', value: { added: true } }],
    });
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    expect(env.data?.segments).toEqual([]);

    const read = await call<{ result: unknown }>('opa_get_data', { path: 'rootpatch' });
    expect(read.data?.result).toEqual({ added: true });
  });

  it('refuses a traversal out of the data prefix', async () => {
    const { call } = await setup();
    for (const path of ['../v1/config', '%2e%2e/v1/config', 'a/../../v1/config']) {
      const env = await call('opa_get_data', { path });
      expect(env.ok, path).toBe(false);
      expect(env.error?.code, path).toBe('INVALID_INPUT');
    }
    expect((await call('opa_get_data', { segments: ['..', 'v1', 'config'] })).ok).toBe(false);
  });

  it('rejects a call that supplies both path and segments, or neither', async () => {
    const { call } = await setup();
    const both = await call('opa_get_data', { path: 'users', segments: ['users'] });
    expect(both.error?.code).toBe('INVALID_INPUT');
    const neither = await call('opa_get_data', {});
    expect(neither.error?.code).toBe('INVALID_INPUT');
  });
});

// ─── Policy listing stays within the response cap ─────────────────────────

describe('policy listing size', () => {
  it('lists many policies without tripping the response cap', async () => {
    // The cap replaces the whole payload with a notice telling the caller to
    // narrow the scope, and opa_list_policies had no argument to narrow. A
    // server holding a few dozen ordinary policies made the tool useless.
    const { call } = await setup({ maxResponseBytes: 100_000 });
    const ids: string[] = [];
    for (let i = 0; i < 30; i++) {
      const id = `cap${i}`;
      ids.push(id);
      const put = await call('opa_put_policy', {
        id,
        source: `package cap${i}
import rego.v1

default allow := false

allow if {
\tsome role in input.user.roles
\trole in data.rbac.admin_roles
}

deny contains msg if {
\tnot allow
\tmsg := sprintf("denied %v", [input.user.id])
}
`,
      });
      expect(put.ok, `put ${id}: ${JSON.stringify(put.error)}`).toBe(true);
    }

    const env = await call<{ policies: Array<{ id: string }>; count: number }>(
      'opa_list_policies',
      {},
    );
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    expect(env.truncated).toBeUndefined();
    expect(env.data?.count).toBeGreaterThanOrEqual(30);
    for (const id of ids) {
      expect(
        env.data?.policies.some((p) => p.id === id),
        id,
      ).toBe(true);
    }
    // Nothing but ids, so the payload scales with the number of policies
    // rather than with the size of their ASTs.
    expect(Object.keys(env.data?.policies[0] ?? {})).toEqual(['id']);

    for (const id of ids) await call('opa_delete_policy', { id });
  }, 60_000);

  it('returns a policy far smaller than its AST', async () => {
    const { call } = await setup();
    const id = 'sizecheck';
    const source = `package sizecheck
import rego.v1

default allow := false

allow if {
\tsome role in input.user.roles
\trole in data.rbac.admin_roles
}

allow if {
\tinput.action == "read"
\tinput.resource.owner == input.user.id
}
`;
    await call('opa_put_policy', { id, source });

    const plain = await call<{ policy: { raw: string; ast?: unknown } }>('opa_get_policy', { id });
    expect(plain.data?.policy.raw).toContain('package sizecheck');
    expect(plain.data?.policy.ast).toBeUndefined();

    const withAst = await call<{ policy: { ast?: unknown } }>('opa_get_policy', {
      id,
      includeAst: true,
    });
    expect(withAst.data?.policy.ast).toBeDefined();

    // The AST is what made the default response expensive.
    const plainBytes = JSON.stringify(plain.data).length;
    const astBytes = JSON.stringify(withAst.data).length;
    expect(astBytes).toBeGreaterThan(plainBytes * 4);

    await call('opa_delete_policy', { id });
  });
});

// ─── Health and config truthfulness ───────────────────────────────────

describe('opa_health against a reachable server', () => {
  it('reports healthy for the running server', async () => {
    const { call } = await setup();
    const env = await call<{ healthy: boolean }>('opa_health', {});
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    expect(env.data?.healthy).toBe(true);
  });

  it('reports OPA_UNREACHABLE only when the server really is unreachable', async () => {
    const { call } = await setup({ opaUrl: 'http://127.0.0.1:1' });
    const env = await call('opa_health', {});
    expect(env.error?.code).toBe('OPA_UNREACHABLE');
  });
});

describe('opa_config redaction', () => {
  it('keeps the rest of the document intact', async () => {
    // The seeded server configures no services, so this checks the redaction
    // leaves an ordinary config alone. The header case is covered by unit
    // tests, which can supply a config without restarting OPA.
    const { call } = await setup();
    const env = await call<{ config: { labels?: { version?: string } } }>('opa_config', {});
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    expect(env.data?.config.labels?.version).toBeTruthy();
  });
});

// ─── Paths, undefined answers and array elements ──────────────────────────

describe('what is at a path', () => {
  it('reads one document under every spelling people use for it', async () => {
    const { call } = await setup();
    await call('opa_put_data', { path: 'spell', value: { 'a.b': [10, { x: 1 }] } });
    for (const path of ['spell["a.b"][1].x', 'data.spell["a.b"][1].x', '/v1/data/spell/a.b/1/x']) {
      const env = await call<{ result: unknown }>('opa_get_data', { path });
      expect(env.data?.result, path).toBe(1);
    }
    const lost = await call('opa_put_data', { path: 'spell["a.b"', value: 1 });
    expect(lost.error?.code).toBe('INVALID_INPUT');
  });

  it('replaces an array element however often it is written', async () => {
    const { call } = await setup();
    await call('opa_put_data', { path: 'elements', value: [1, 2, 3] });
    for (let i = 0; i < 2; i++) {
      expect((await call('opa_put_data', { path: 'elements[1]', value: 99 })).ok).toBe(true);
    }
    const env = await call<{ result: unknown }>('opa_get_data', { path: 'elements' });
    expect(env.data?.result).toEqual([1, 99, 3]);

    const past = await call('opa_put_data', { path: 'elements/7', value: 1 });
    expect(past.error?.code).toBe('INVALID_INPUT');
    expect(past.error?.hint).toContain('"/-"');
    // An object may have such keys as well.
    await call('opa_put_data', { path: 'numbered/42', value: 'a' });
    await call('opa_put_data', { path: 'numbered/42', value: 'b' });
    expect(
      (await call<{ result: unknown }>('opa_get_data', { path: 'numbered' })).data?.result,
    ).toEqual({ '42': 'b' });
  });

  it('says how far a missing path goes', async () => {
    const { call } = await setup();
    await call('opa_put_data', { path: 'reach', value: { list: [1], flag: false, name: null } });
    const cases: Array<[string, RegExp]> = [
      ['reach/zed', /^data\.reach exists but has no "zed"\./],
      ['reach/list/3', /^data\.reach\.list is an array and has no element 3\./],
      ['reach/flag/x/y', /^data\.reach\.flag is a boolean/],
      ['reach/name/x', /^data\.reach\.name is null, so/],
      ['nowhere/x', /^Nothing is at data\.nowhere\./],
    ];
    for (const [path, reason] of cases) {
      const env = await call<{ defined: boolean; reason: string }>('opa_get_data', { path });
      expect(env.data?.defined, path).toBe(false);
      expect(env.data?.reason, path).toMatch(reason);
    }
  });

  it('lists the names at the root', async () => {
    const { call } = await setup();
    await call('opa_put_data', { path: 'rootname', value: false });
    const env = await call<{ keys: string[] }>('opa_get_data', { path: 'data' });
    expect(env.data?.keys).toEqual(expect.arrayContaining(['rootname', 'seed']));
  });

  it('tells a mistyped decision from a rule that did not match', async () => {
    const { call } = await setup();
    const id = 'reasons';
    const source =
      'package reasons.api\nimport rego.v1\n\nallow if input.role == "admin"\n\nusers[name].ok if some name in input.names\n';
    expect((await call('opa_put_policy', { id, source })).ok).toBe(true);
    const reasonOf = async (path: string) =>
      (await call<{ reason?: string }>('opa_query_decision', { path, input: {} })).data?.reason;
    expect(await reasonOf('reasonz/api/allow')).toMatch(/^No policy .* data\.reasonz\. .*reasons/);
    expect(await reasonOf('reasons.api.alow')).toBe(
      'No policy the server lists defines data.reasons.api.alow. data.reasons.api has: allow, users.',
    );
    expect(await reasonOf('reasons.api.allow')).toMatch(
      /is a rule on the server, but it has no value/,
    );
    expect(await reasonOf('reasons.api.users.bob')).toMatch(
      /no value at data\.reasons\.api\.users\.bob/,
    );
    await call('opa_delete_policy', { id });
  });
});

describe('decision options', () => {
  const id = 'options';
  const source = `package options
import rego.v1

# METADATA
# labels:
#   control: AC-6
allow if input.role == "admin"

dated if time.parse_rfc3339_ns(input.when) > 0

evens contains n * 2 if some n in numbers.range(1, 200)
`;

  it('names a failed built-in, and labels where the server has them', async () => {
    const { call } = await setup();
    expect((await call('opa_put_policy', { id, source })).ok).toBe(true);
    const args = { path: 'options/dated', input: { when: 'soon' } };
    expect((await call<{ defined: boolean }>('opa_query_decision', args)).data?.defined).toBe(
      false,
    );
    const strict = await call('opa_query_decision', { ...args, strictBuiltinErrors: true });
    expect(strict.error?.code).toBe('EVAL_ERROR');
    expect(strict.error?.message).toContain('time.parse_rfc3339_ns');

    const labelled = await call<{ ruleLabels?: unknown }>('opa_query_decision', {
      path: 'options/allow',
      input: { role: 'admin' },
      ruleLabels: true,
    });
    if (opaAtLeast(1, 21)) expect(labelled.data?.ruleLabels).toEqual([{ control: 'AC-6' }]);
    else expect(labelled.warnings?.[0]).toMatch(/older than OPA 1\.21/);
  });

  it('returns a readable trace, cut before the result', async () => {
    const { call } = await setup({ maxResponseBytes: 20_000 });
    const env = await call<{ result: number[]; explanation: string[] }>('opa_query_decision', {
      path: 'options/evens',
      input: {},
      explain: 'full',
    });
    expect(env.truncated).toBe(true);
    expect(env.data?.result).toHaveLength(200);
    expect(env.data?.explanation[0]).toMatch(/Enter data\.options\.evens/);
    expect(env.data).toHaveProperty('explanationTruncated');
    await call('opa_delete_policy', { id });
  });
});

describe.runIf(opaAtLeast(1, 9))('data filters that say more than the rule', () => {
  const id = 'fail_closed';
  const source = `package fail_closed
import rego.v1

include if input.fruits.owner == input.user
include if input.role == "admin"

verdict := {"allow": false}

masks.fruits.supplier.replace.value := "***"
`;
  const args = { target: 'sql.postgresql', unknowns: ['input.fruits'], input: { user: 'u' } };

  it('returns every row only for a rule that is true', async () => {
    const { call } = await setup();
    expect((await call('opa_put_policy', { id, source })).ok).toBe(true);
    const admin = await call<{ result: unknown }>('opa_compile_query', {
      ...args,
      path: 'fail_closed/include',
      input: { role: 'admin' },
    });
    expect(admin.data?.result).toEqual({ query: '' });
    const verdict = await call('opa_compile_query', { ...args, path: 'fail_closed/verdict' });
    expect(verdict.error?.code).toBe('EVAL_ERROR');
    expect(verdict.error?.message).toContain('{"allow":false}');
  });

  it('finds the mask rule under each spelling, and says when there is none', async () => {
    const { call } = await setup();
    const path = 'fail_closed/include';
    for (const maskRule of [
      'data.fail_closed.masks',
      'fail_closed.masks',
      'data["fail_closed"]["masks"]',
      'masks',
    ]) {
      const env = await call<{ result: { masks?: unknown } }>('opa_compile_query', {
        ...args,
        path,
        maskRule,
      });
      expect(env.data?.result.masks, maskRule).toEqual({
        fruits: { supplier: { replace: { value: '***' } } },
      });
      expect(env.warnings, maskRule).toBeUndefined();
    }
    const typo = await call('opa_compile_query', {
      ...args,
      path,
      maskRule: 'data.fail_closed.mask',
    });
    expect(typo.warnings?.[0]).toMatch(/no column is masked: .* is in no policy the server lists/);
  });

  it('says why nothing matches', async () => {
    const { call } = await setup();
    const typo = await call('opa_compile_query', { ...args, path: 'fail_closed/incude' });
    expect(typo.warnings?.[0]).toMatch(/defines data\.fail_closed\.incude/);
    const bare = await call('opa_compile_query', {
      target: 'sql.postgresql',
      path: 'fail_closed/include',
      input: { user: 'u' },
    });
    expect(bare.warnings?.[0]).toMatch(/No `unknowns` were given and the policy declares none/);
    await call('opa_delete_policy', { id });
  });
});

describe('stored policies', () => {
  it('reads one by the line, and one whose id climbs folders', async () => {
    const { call } = await setup();
    const id = '../policies/climb.rego';
    const source = 'package climb\n\na := 1\n\nb := 2\n';
    expect((await call('opa_put_policy', { id, source })).ok).toBe(true);
    const env = await call('opa_get_policy', { id, startLine: 3, endLine: 5 });
    expect(env.data).toEqual({
      policy: { id, raw: 'a := 1\n\nb := 2' },
      lines: { from: 3, to: 5, total: 5 },
    });
    expect((await call('opa_delete_policy', { id })).ok).toBe(true);
  });
});

// ─── In front of OPA ──────────────────────────────────────────────────────

describe('something in front of OPA', () => {
  const inFront = async <T>(handler: RequestListener, body: (url: string) => Promise<T>) => {
    const server = createServer(handler);
    const { port } = await listen(server);
    try {
      return await body(`http://127.0.0.1:${port}`);
    } finally {
      server.closeAllConnections();
      server.close();
    }
  };

  it('does not follow a redirect that would drop the input of a decision', async () => {
    const direct = await setup();
    const id = 'suspended';
    // Without an input this one is true.
    const source =
      'package suspended\nimport rego.v1\n\ndefault allow := false\n\nallow if not input.suspended\n';
    await direct.call('opa_put_policy', { id, source });
    const args = { path: 'suspended/allow', input: { suspended: true } };
    expect((await direct.call<{ result: unknown }>('opa_query_decision', args)).data?.result).toBe(
      false,
    );
    await inFront(
      (req, res) => {
        req.resume();
        res.writeHead(301, { Location: `${main!.url}${req.url}` }).end();
      },
      async (opaUrl) => {
        const { call } = await setup({ opaUrl });
        const env = await call('opa_query_decision', args);
        expect(env.error?.code).toBe('OPA_URL_INVALID');
        expect(env.error?.hint).toContain(`Set OPA_URL to ${main!.url}`);
      },
    );
    await direct.call('opa_delete_policy', { id });
  });

  it('works behind a path prefix, with a gateway that drops the content type', async () => {
    await inFront(
      (req, res) => {
        if (!req.url?.startsWith('/opa/')) {
          req.resume();
          res.writeHead(404, { 'Content-Type': 'text/html' }).end('<h1>404</h1>');
          return;
        }
        const on = request(
          `${main!.url}${req.url.slice('/opa'.length)}`,
          { method: req.method, headers: req.headers },
          (answer) => {
            const { 'content-type': _type, ...headers } = answer.headers;
            res.writeHead(answer.statusCode!, headers);
            answer.pipe(res);
          },
        );
        req.pipe(on);
      },
      async (url) => {
        const { call } = await setup({ opaUrl: `${url}/opa/` });
        expect((await call('opa_health', {})).data).toEqual({ healthy: true });
        expect((await call('opa_put_data', { path: 'proxied', value: 1 })).ok).toBe(true);
        expect((await call('opa_get_data', { path: 'proxied' })).data).toEqual({
          defined: true,
          result: 1,
        });
        expect((await call('opa_delete_data', { path: 'proxied' })).ok).toBe(true);
        expect((await call('opa_get_policy', { id: 'nope' })).error?.code).toBe('POLICY_NOT_FOUND');

        const outside = await setup({ opaUrl: url });
        const env = await outside.call('opa_get_policy', { id: 'nope' });
        expect(env.error?.code).toBe('OPA_URL_INVALID');
      },
    );
  });

  it('sees the API path in OPA_URL', async () => {
    const { call } = await setup({ opaUrl: `${main!.url}/v1` });
    const env = await call('opa_list_policies', {});
    expect(env.error?.code).toBe('OPA_URL_INVALID');
    expect(env.error?.hint).toContain(`set it to ${main!.url}.`);
  });
});

// ─── A server with authorization and bundles ──────────────────────────────

describe('a server with authorization, bundles and decision logs', () => {
  let operated: RunningOpa | undefined;
  let dir: string;

  beforeAll(async () => {
    dir = await mkdtemp(join(tmpdir(), 'orygn-opa-it-ops-'));
    await mkdir(join(dir, 'src', 'app'), { recursive: true });
    await writeFile(join(dir, 'src', '.manifest'), '{"roots": ["app"], "revision": "rev-42"}');
    await writeFile(
      join(dir, 'src', 'app', 'app.rego'),
      'package app\nimport rego.v1\n\nallow if input.x == 1\n',
    );
    await writeFile(
      join(dir, 'authz.rego'),
      `package system.authz
import rego.v1

default allow := {"allowed": false, "reason": "token not known"}

allow := {"allowed": true} if input.identity == "writer-token"

allow := {"allowed": true} if {
	input.identity == "reader-token"
	input.method in ["GET", "POST"]
	input.path != ["v1", "config"]
}

allow := {"allowed": false, "reason": "reader may not do that; ask the platform team"} if {
	input.identity == "reader-token"
	not readable
}

readable if {
	input.method in ["GET", "POST"]
	input.path != ["v1", "config"]
}
`,
    );
    const built = spawnSync(OPA_BINARY, ['build', '-b', 'src', '-o', 'good.tar.gz'], {
      cwd: dir,
      encoding: 'utf8',
    });
    if (built.status !== 0) throw new Error(`opa build failed: ${built.stderr}`);
    const good = await readFile(join(dir, 'good.tar.gz'));
    await writeFile(join(dir, 'bad.tar.gz'), good.subarray(0, good.length - 60));
    const resource = (name: string) => `file://${join(dir, name).replaceAll('\\', '/')}`;
    operated = await launchOpa(
      [
        '--authentication=token',
        '--authorization=basic',
        '--set=status.console=true',
        '--set=decision_logs.console=true',
        `--set=bundles.good.resource=${resource('good.tar.gz')}`,
        `--set=bundles.bad.resource=${resource('bad.tar.gz')}`,
        'authz.rego',
      ],
      dir,
    );
    const { call } = await as('writer-token');
    for (let i = 0; i < 100; i++) {
      const env = await call<{ bundles?: { good?: { activeRevision?: string } } }>(
        'opa_status',
        {},
      );
      if (env.data?.bundles?.good?.activeRevision) return;
      await sleep(100);
    }
    throw new Error('the good bundle never became active');
  }, 60_000);

  afterAll(async () => {
    if (operated) await stopOpa(operated);
    if (dir) await rm(dir, { recursive: true, force: true });
  });

  const as = (opaToken?: string) => setup({ opaUrl: operated!.url, opaToken });

  it('shows which bundle is active and why the other is not', async () => {
    for (const token of ['writer-token', 'reader-token']) {
      const { call } = await as(token);
      const env = await call('opa_status', {});
      expect(env.data).toMatchObject({
        plugins: { bundle: 'NOT_READY' },
        bundles: {
          good: { activeRevision: 'rev-42' },
          bad: {
            lastActivation: 'never',
            error: expect.stringMatching(/^bundle_error: /) as string,
          },
        },
      });
    }
  });

  it('says which revision decided, under which decision id', async () => {
    const { call } = await as('reader-token');
    const env = await call<{ decisionId: string }>('opa_query_decision', {
      path: 'app/allow',
      input: { x: 1 },
      provenance: true,
    });
    expect(env.data).toMatchObject({ result: true, provenance: { bundles: { good: 'rev-42' } } });
    expect(env.data?.decisionId).toMatch(/^[0-9a-f-]{36}$/);
  });

  it('says that a bundle owns what a write would change', async () => {
    const { call } = await as('writer-token');
    const data = await call('opa_put_data', { path: 'app/extra', value: 1 });
    expect(data.error?.code).toBe('INVALID_INPUT');
    expect(data.error?.message).toContain('owned by bundle "good"');
    const policy = await call('opa_put_policy', { id: 'p', source: 'package app.sub\n\nx := 1\n' });
    expect(policy.error?.message).toContain('owned by bundle "good"');
  });

  it("passes on the server's reason for refusing a token", async () => {
    const reader = await as('reader-token');
    const env = await reader.call('opa_put_policy', { id: 'p', source: 'package p\n' });
    expect(env.error?.code).toBe('OPA_AUTH_FAILED');
    expect(env.error?.message).toContain('reader may not do that; ask the platform team');
    const nobody = await as();
    const none = await nobody.call('opa_health', {});
    expect(none.error?.message).toContain('token not known');
    expect(none.error?.hint).toMatch(/Set OPA_TOKEN/);
  });
});
