/**
 * What rego_playground_share says can be done with the raw URL of a Gist,
 * tried on a local server that answers like one: conftest fetches a policy
 * from a URL, and opa does not.
 */
import { spawn } from 'node:child_process';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, expect, it } from 'vitest';

const POLICY = 'package main\n\nimport rego.v1\n\ndeny contains "bad" if input.bad\n';

let server: Server;
let url: string;
let workDir: string;

beforeAll(async () => {
  workDir = await mkdtemp(join(tmpdir(), 'orygn-share-url-'));
  server = createServer((_req, res) => {
    res.setHeader('content-type', 'text/plain; charset=utf-8');
    res.end(POLICY);
  });
  await new Promise<void>((done) => server.listen(0, '127.0.0.1', done));
  const { port } = server.address() as AddressInfo;
  url = `http://127.0.0.1:${port}/someone/abc123/raw/0123/policy.rego`;
});
afterAll(async () => {
  server.close();
  await rm(workDir, { recursive: true, force: true });
});

const run = (bin: string, args: string[]): Promise<{ code: number | null; output: string }> =>
  new Promise((done, fail) => {
    const child = spawn(bin, args, { cwd: workDir, windowsHide: true });
    let output = '';
    child.stdout.on('data', (chunk) => (output += String(chunk)));
    child.stderr.on('data', (chunk) => (output += String(chunk)));
    child.on('error', fail);
    child.on('close', (code) => done({ code, output }));
  });

it('conftest pull fetches the policy from its raw URL', async (ctx) => {
  const conftest = process.env['CONFTEST_BINARY'] ?? 'conftest';
  if (
    await run(conftest, ['--version'])
      .catch(() => undefined)
      .then((r) => r === undefined)
  ) {
    ctx.skip('conftest is not installed');
  }
  const pulled = await run(conftest, ['pull', url]);
  expect(pulled.code, pulled.output).toBe(0);
  expect(await readFile(join(workDir, 'policy', 'policy.rego'), 'utf8')).toBe(POLICY);
});

it('opa does not load a policy from a URL', async () => {
  const query = ['eval', '-d', url, 'data.main.deny'];
  const evaluated = await run(process.env['OPA_BINARY'] ?? 'opa', query);
  expect(evaluated.code).not.toBe(0);
  expect(evaluated.output).toMatch(/http:\/\/127\.0\.0\.1/);
});
