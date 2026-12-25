/**
 * OPA_MCP_ISOLATE_POLICIES against the real binaries: whatever a policy tries,
 * nothing reaches a listening server and no file outside is quoted.
 */
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { Client, InMemoryTransport } from '@modelcontextprotocol/client';

import type { Config } from '../../src/config.js';
import { buildServer } from '../../src/server.js';
import type { ToolEnvelope } from '../../src/types.js';

const work = mkdtempSync(join(tmpdir(), 'orygn-isolation-'));
const allowed = join(work, 'allowed');
const secret = join(work, 'secret.json');
const conftestBinary = process.env['CONFTEST_BINARY'] ?? 'conftest';
const hasConftest = spawnSync(conftestBinary, ['--version']).status === 0;

let listener: Server;
let address: string;
let hits = 0;

const config = (isolatePolicies: boolean): Config =>
  ({
    opaUrl: 'http://localhost:8181',
    opaBinary: process.env['OPA_BINARY'] ?? 'opa',
    regalBinary: process.env['REGAL_BINARY'] ?? 'regal',
    conftestBinary,
    subprocessTimeoutMs: 30_000,
    httpTimeoutMs: 15_000,
    allowedPaths: [allowed],
    noNotices: true,
    ...(isolatePolicies ? { isolatePolicies } : {}),
    logFile: join(work, 'test.log'),
    logLevel: 'error',
    maxResponseBytes: 100_000,
    maxSubprocessBytes: 32 * 1024 * 1024,
  }) satisfies Config;

async function connect(isolate = true) {
  const server = buildServer(config(isolate));
  const client = new Client({ name: 'isolation-test', version: '1' });
  const [a, b] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(a), client.connect(b)]);
  return {
    client,
    call: async (name: string, args: Record<string, unknown>): Promise<ToolEnvelope> => {
      const result = await client.callTool({ name, arguments: args });
      return JSON.parse((result.content as Array<{ text: string }>)[0]!.text) as ToolEnvelope;
    },
  };
}

beforeAll(async () => {
  mkdirSync(join(allowed, 'project', '.regal', 'rules'), { recursive: true });
  writeFileSync(
    secret,
    '{"type": "object", "required": ["TOP_SECRET"], "properties": {"TOP_SECRET": {}}, "additionalProperties": false}',
  );
  writeFileSync(join(allowed, 'project', '.regal', 'rules', 'own.rego'), 'package custom\n');
  writeFileSync(join(allowed, 'project', 'p.rego'), 'package p\n\nallow := true\n');
  writeFileSync(join(allowed, 'plain.rego'), 'package plain\n\nallow := true\n');
  writeFileSync(join(allowed, 'input.json'), '{}');
  listener = createServer((_request, response) => {
    hits++;
    response.end('{"reached": true}');
  });
  await new Promise<void>((resolve) => listener.listen(0, '127.0.0.1', resolve));
  address = `http://127.0.0.1:${(listener.address() as AddressInfo).port}/`;
});

beforeEach(() => {
  hits = 0;
});

afterAll(async () => {
  await new Promise((resolve) => listener.close(resolve));
  rmSync(work, { recursive: true, force: true });
});

const request = (): string =>
  `http.send({"method": "get", "url": "${address}", "raise_error": false})`;
const readSecret = (): string => `json.match_schema({}, {"$ref": "${pathToFileURL(secret).href}"})`;

const annotated = (ref: string): string =>
  [
    'package leak',
    '# METADATA',
    '# schemas:',
    `#   - input: {"$ref": "${ref}"}`,
    'allow if input.nothing_like_this',
  ].join('\n');

describe('tools that try a policy on inputs they make up', () => {
  const reaching = (): string => `package reach

default allow := false

f(_) := {"status_code": 1}

allow if {
	input.go == true
	not input.stop
	response := f({"method": "get", "url": "${address}"}) with f as http.send
	response.status_code == 200
}
`;
  const calls = (source: string): Array<[string, Record<string, unknown>]> => {
    const query = `data.${/^package (\w+)/.exec(source)![1]}.allow`;
    return [
      ['rego_generate_test_skeleton', { source }],
      ['rego_migrate_v2', { source, queries: [query] }],
      ['rego_policy_diff', { query, sourceA: source, sourceB: `${source}\n# changed\n` }],
      ['rego_verify', { source, rule: 'allow', kind: 'never_true' }],
    ];
  };

  it('make no request, though the policy would and nothing isolates it', async () => {
    const { call } = await connect(false);
    await call('rego_eval', {
      query: 'data.reach.allow',
      source: reaching(),
      input: { go: true },
    });
    expect(hits).toBe(1);
    for (const [name, args] of calls(reaching())) {
      hits = 0;
      const env = await call(name, args);
      expect(env.error?.code, `${name}: ${env.error?.message}`).not.toBe('INVALID_REGO');
      expect(hits, name).toBe(0);
    }
  });

  it('open no file, whatever name the built-in that would goes by', async () => {
    const { call } = await connect(false);
    const reading = `package reach

default allow := false

g(_, _) := [true, []]

allow if {
	input.go == true
	[ok, _] := g({}, {"$ref": "${pathToFileURL(secret).href}"}) with g as json.match_schema
	ok
}
`;
    for (const [name, args] of calls(reading)) {
      const env = await call(name, args);
      // rego_verify finds the rule beyond it, and evaluates nothing.
      if (name !== 'rego_verify') {
        expect(env.error?.message, name).toContain('which can open files');
      }
      expect(JSON.stringify(env), name).not.toContain('TOP_SECRET');
    }
  });

  it('fetch no schema, and open none outside the allowed folders', async () => {
    const { call } = await connect(false);
    for (const [name, args] of calls(annotated(`${address}schema`))) {
      const env = await call(name, args);
      expect(env.error?.message, name).toMatch(/and this tool makes no requests/);
    }
    expect(hits).toBe(0);
    for (const [name, args] of calls(annotated(pathToFileURL(secret).href))) {
      const env = await call(name, args);
      expect(env.ok, name).toBe(false);
      expect(JSON.stringify(env), name).not.toContain('TOP_SECRET');
    }
  });
});

describe('OPA_MCP_ISOLATE_POLICIES', () => {
  it('is what keeps these policies in: without it they get out', async () => {
    const { call } = await connect(false);
    await call('rego_eval', { query: request() });
    expect(hits).toBe(1);
    expect(JSON.stringify(await call('rego_eval', { query: readSecret() }))).toContain(
      'TOP_SECRET',
    );
  });

  it('keeps an evaluated policy from the network, and says so', async () => {
    const { call } = await connect();
    const env = await call('rego_eval', { query: request() });
    expect(JSON.stringify(env)).toContain('disallowed host');
    const lookup = await call('rego_eval', {
      query: 'net.lookup_ip_addr("localhost")',
      strictBuiltinErrors: true,
    });
    expect(JSON.stringify(lookup)).toContain('disallowed host');
    expect(hits).toBe(0);
  });

  it('keeps it from files', async () => {
    const { call } = await connect();
    const text = JSON.stringify(await call('rego_eval', { query: readSecret() }));
    expect(text).toContain('undefined function json.match_schema');
    expect(text).not.toContain('TOP_SECRET');
  });

  it('keeps it from files a schema annotation names, in every tool that evaluates', async () => {
    const source = annotated(pathToFileURL(secret).href);
    const folder = join(allowed, 'leak');
    mkdirSync(folder);
    writeFileSync(join(folder, 'p.rego'), source);
    writeFileSync(join(folder, 'p_test.rego'), 'package leak_test\n\ntest_x if true\n');
    const query = 'data.leak.allow';
    const { call } = await connect();
    const answers = [
      await call('rego_eval', { query, source }),
      await call('rego_eval', { query, inputs: [{}, { a: 1 }], paths: [folder] }),
      await call('rego_test', { paths: [folder] }),
      await call('rego_explain_undefined', { query, source, input: {} }),
      await call('rego_explain_decision', { query, source, input: {} }),
      await call('rego_policy_diff', { query, sourceA: source, sourceB: source, input: {} }),
      await call('rego_coverage_gaps', { paths: [folder] }),
      await call('rego_compile_query', { query, source }),
    ];
    for (const [i, env] of answers.entries()) {
      expect(env.ok, `call ${i}`).toBe(false);
      expect(JSON.stringify(env), `call ${i}`).not.toContain('TOP_SECRET');
    }
    const remote = await call('rego_eval', { query, source: annotated(`${address}schema`) });
    expect(remote.error?.message).toMatch(/^Not run: OPA_MCP_ISOLATE_POLICIES is set/);
    expect(hits).toBe(0);
  });

  it('keeps it from files an annotation in a bundle archive names', async () => {
    const folder = join(allowed, 'archives');
    const src = join(work, 'archive-src');
    mkdirSync(join(folder, 'vendor', 'deep'), { recursive: true });
    mkdirSync(src);
    writeFileSync(join(src, 'p.rego'), annotated(pathToFileURL(secret).href));
    const nested = join(folder, 'vendor', 'deep', 'lib.tar.gz');
    const odd = join(allowed, 'lib.bin');
    const opa = config(true).opaBinary;
    expect(spawnSync(opa, ['build', '-b', src, '-o', nested]).status).toBe(0);
    copyFileSync(nested, odd);
    const query = 'data.leak.allow';
    const refused = async (isolate: boolean, calls: Array<[string, Record<string, unknown>]>) => {
      const { call } = await connect(isolate);
      for (const [name, args] of calls) {
        const env = await call(name, args);
        expect(env.ok, name).toBe(false);
        expect(JSON.stringify(env), name).toContain('outside the allowed');
        expect(JSON.stringify(env), name).not.toContain('TOP_SECRET');
      }
    };
    await refused(true, [
      ['rego_eval', { query, paths: [folder] }],
      ['rego_eval', { query, paths: [odd], bundle: true }],
      ['rego_test', { paths: [folder] }],
      ['rego_explain_undefined', { query, paths: [folder], input: {} }],
      ['rego_compile_query', { query, paths: [folder] }],
      ['rego_check', { paths: [odd], bundle: true }],
    ]);
    await refused(false, [['rego_check', { paths: [odd], bundle: true }]]);
    // To opa, `[x]` is a pattern for x, and does not leave out a file called that.
    const odder = join(allowed, 'odder');
    mkdirSync(odder);
    copyFileSync(nested, join(odder, '[x].tar.gz'));
    await refused(true, [
      ['rego_eval', { query, paths: [odder], ignore: ['[x].tar.gz'] }],
      ['rego_test', { paths: [odder], ignorePatterns: ['[x].tar.gz'] }],
    ]);
    // One that is left out is not read, and does not stop the call.
    const { call } = await connect();
    const env = await call('rego_eval', {
      query: '1 == 1',
      paths: [folder],
      ignore: ['lib.tar.gz'],
    });
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    writeFileSync(join(odder, 'broken.tar.gz'), 'not an archive');
    const all = await call('rego_eval', { query: '1 == 1', paths: [odder], ignore: ['*.tar.gz'] });
    expect(all.ok, JSON.stringify(all.error)).toBe(true);
  });

  it('holds for tests, which can still replace http.send', async () => {
    const { call } = await connect();
    const env = await call('rego_test', {
      source: `package a\n\nok if ${request()}.body.reached`,
      tests: [
        'package a_test',
        'import data.a',
        'test_real if not a.ok',
        'test_replaced if a.ok with http.send as {"body": {"reached": true}}',
      ].join('\n'),
    });
    expect(env.data).toMatchObject({ allPassed: true, passed: 2 });
    expect(hits).toBe(0);
  });

  it.runIf(hasConftest)('holds for conftest', async () => {
    const { call } = await connect();
    const deny = (expression: string): Record<string, unknown> => ({
      inlineConfig: 'a: 1',
      inlinePolicy: `package main\n\ndeny contains msg if msg := sprintf("%v", [${expression}])`,
    });
    const sent = JSON.stringify(await call('conftest_test', deny(request())));
    expect(sent).toContain('disallowed host');
    const read = JSON.stringify(await call('conftest_test', deny(readSecret())));
    expect(read).toContain('json.match_schema');
    expect(read).not.toContain('TOP_SECRET');
    expect(hits).toBe(0);
  });

  it('refuses what cannot be kept in', async () => {
    const { call } = await connect();
    const refused = [
      await call('opa_exec', {
        inputPaths: [join(allowed, 'input.json')],
        dataPaths: [join(allowed, 'plain.rego')],
        decision: 'plain/allow',
      }),
      await call('rego_bench', { query: '1 == 1' }),
      await call('rego_lint', { paths: [join(allowed, 'project')] }),
      await call('rego_fix', { paths: [join(allowed, 'project')], dryRun: true }),
    ];
    for (const env of refused) {
      expect(env.error?.message).toMatch(/^Not run: OPA_MCP_ISOLATE_POLICIES is set/);
    }
    expect((await call('rego_lint', { paths: [join(allowed, 'plain.rego')] })).ok).toBe(true);
    // Regal gets the capabilities a project names before it reads a policy.
    const fetching = join(allowed, 'fetching');
    mkdirSync(join(fetching, '.regal'), { recursive: true });
    writeFileSync(join(fetching, 'p.rego'), 'package p\n\nx := 1\n');
    const configured = (from: string) =>
      writeFileSync(
        join(fetching, '.regal', 'config.yaml'),
        `capabilities:\n  "fr\\u006fm":\n    ${from}\n`,
      );
    configured(`url: "${address}caps.json"`);
    for (const name of ['rego_lint', 'rego_fix', 'rego_security_audit']) {
      const env = await call(name, { paths: [fetching] });
      expect(env.error?.message, name).toContain('fetches its capabilities');
    }
    expect(hits).toBe(0);
    // Isolated or not, one from a file is for a file in the allowed folders.
    const { call: open } = await connect(false);
    configured('file: ../../secret.json');
    expect((await open('rego_lint', { paths: [fetching] })).error?.code).toBe('PATH_NOT_ALLOWED');
    // Regal reads UTF-16 as well, and goes by the first target's configuration.
    const config16 = (from: string) =>
      Buffer.from(`\ufeffcapabilities:\n  from:\n    ${from}\n`, 'utf16le');
    writeFileSync(join(fetching, '.regal', 'config.yaml'), config16('file: ../../secret.json'));
    expect((await open('rego_lint', { paths: [fetching] })).error?.code).toBe('PATH_NOT_ALLOWED');
    writeFileSync(join(fetching, '.regal', 'config.yaml'), config16(`url: ${address}caps.json`));
    for (const paths of [[fetching], [join(fetching, 'p.rego'), join(allowed, 'plain.rego')]]) {
      const env = await call('rego_lint', { paths });
      expect(env.error?.message).toContain('fetches its capabilities');
    }
    // An empty .regal ends the search for rego_lint, and not for rego_fix.
    const above = join(allowed, 'above');
    mkdirSync(join(above, 'sub', '.regal'), { recursive: true });
    writeFileSync(join(above, 'sub', 'p.rego'), 'package  p\n');
    writeFileSync(
      join(above, '.regal.yaml'),
      `capabilities:\n  from:\n    url: ${address}caps.json\n`,
    );
    const above16 = await call('rego_fix', { paths: [join(above, 'sub')], dryRun: true });
    expect(above16.error?.message).toContain('fetches its capabilities');
    expect(hits).toBe(0);
    configured('engine: opa\n    version: v1.0.0');
    expect((await open('rego_lint', { paths: [fetching] })).ok).toBe(true);
  });

  it('marks the tools that evaluate Rego read-only, which clients act on', async () => {
    const hints = async (isolate: boolean, name: string) => {
      const { client } = await connect(isolate);
      return (await client.listTools()).tools.find((t) => t.name === name)?.annotations;
    };
    expect(await hints(false, 'rego_eval')).toMatchObject({ readOnlyHint: false });
    expect(await hints(true, 'rego_eval')).toMatchObject({
      readOnlyHint: true,
      openWorldHint: false,
    });
    // Writes files, whatever a policy may do.
    expect(await hints(true, 'rego_fix')).toMatchObject({ readOnlyHint: false });
  });
});
