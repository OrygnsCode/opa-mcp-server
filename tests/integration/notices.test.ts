/**
 * Notices from the built server over stdio: what the startup check found
 * (Regal and Conftest missing) and what the usage report's receiver answered
 * (a release that fixes a security advisory) ride along with one result, and
 * the record of when lands in the home folder.
 *
 * The receiver is a local stand-in, and the home folder a temporary one, so
 * nothing is sent anywhere and nothing is written outside it.
 */
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';
import { Client } from '@modelcontextprotocol/client';

const REPO_ROOT = resolve(__dirname, '..', '..');
const DIST_SERVER = join(REPO_ROOT, 'dist', 'server.js');
const PKG_VERSION = (
  JSON.parse(readFileSync(join(REPO_ROOT, 'package.json'), 'utf8')) as { version: string }
).version;

// The variables that turn usage stats off in CI; the report must go out here.
const OFF_SWITCHES = [
  'DO_NOT_TRACK',
  'OPA_MCP_NO_TELEMETRY',
  'OPA_MCP_NO_NOTICES',
  'CI',
  'CONTINUOUS_INTEGRATION',
  'GITHUB_ACTIONS',
  'GITLAB_CI',
  'BUILDKITE',
  'CIRCLECI',
  'TF_BUILD',
  'JENKINS_URL',
  'TEAMCITY_VERSION',
  'BITBUCKET_BUILD_NUMBER',
  'CODEBUILD_BUILD_ID',
];

interface Envelope {
  ok: boolean;
  notices?: string[];
  data?: { notices?: string[]; latestVersion?: string };
}

let home: string;
let receiver: Server;
let reports: Array<{ s?: number; v?: string }>;
let client: Client;

async function call(name: string, args: Record<string, unknown> = {}): Promise<Envelope> {
  const result = await client.callTool({ name, arguments: args });
  return JSON.parse((result.content as Array<{ text: string }>)[0]!.text) as Envelope;
}

beforeAll(async () => {
  expect(existsSync(DIST_SERVER), 'run `npm run build` first').toBe(true);
  home = mkdtempSync(join(tmpdir(), 'opa-mcp-notices-int-'));
  reports = [];
  receiver = createServer((req, res) => {
    let body = '';
    req.on('data', (chunk: Buffer) => (body += chunk.toString()));
    req.on('end', () => {
      reports.push(JSON.parse(body) as { s?: number; v?: string });
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          latest: '99.0.0',
          security: [{ id: 'GHSA-xvjf-xh3r-g38r', fixed: '99.0.0' }],
        }),
      );
    });
  });
  await new Promise<void>((done) => receiver.listen(0, '127.0.0.1', done));
  const address = receiver.address() as { port: number };

  const env: Record<string, string> = {};
  for (const [k, v] of Object.entries(process.env)) if (v !== undefined) env[k] = v;
  for (const name of OFF_SWITCHES) delete env[name];
  Object.assign(env, {
    HOME: home,
    USERPROFILE: home,
    OPA_MCP_TELEMETRY: 'on',
    OPA_MCP_TELEMETRY_URL: `http://127.0.0.1:${address.port}`,
    OPA_MCP_ALLOWED_PATHS: home,
    OPA_MCP_LOG_FILE: join(home, 'server.log'),
    REGAL_BINARY: join(home, 'no-regal-here'),
    CONFTEST_BINARY: join(home, 'no-conftest-here'),
  });

  client = new Client({ name: 'notices-integration', version: '0.0.0' });
  await client.connect(
    new StdioClientTransport({ command: process.execPath, args: [DIST_SERVER], env }),
  );
}, 30_000);

afterAll(async () => {
  await client?.close();
  await new Promise<void>((done) => (receiver ? receiver.close(() => done()) : done()));
  if (home) rmSync(home, { recursive: true, force: true });
});

describe('notices over stdio', () => {
  it('lists what the startup check and the receiver said in mcp_server_info', async () => {
    // mcp_server_info is a tool call, so it also sends the day's report.
    await vi.waitFor(
      async () => {
        const info = await call('mcp_server_info');
        expect(info.data?.latestVersion).toBe('99.0.0');
        expect(info.data?.notices?.some((n) => n.startsWith('Regal was not found'))).toBe(true);
      },
      { timeout: 20_000, interval: 250 },
    );
    expect(reports).toHaveLength(1);
    expect(reports[0]).toMatchObject({ s: 1, v: PKG_VERSION });
  }, 30_000);

  it('hands them to the next result, most pressing first, and to no other today', async () => {
    const first = await call('rego_eval', { query: '1 + 1' });
    expect(first.ok).toBe(true);
    expect(first.notices).toHaveLength(3);
    expect(first.notices![0]).toContain(
      `opa-mcp ${PKG_VERSION} is affected by the security advisory GHSA-xvjf-xh3r-g38r (fixed in 99.0.0)`,
    );
    expect(first.notices![1]).toMatch(/^Regal was not found/);
    expect(first.notices![2]).toMatch(/^Conftest was not found/);

    const second = await call('rego_eval', { query: '1 + 1' });
    expect(second.ok).toBe(true);
    expect(second.notices).toBeUndefined();
  }, 30_000);

  it('records when, in the home folder it runs with', () => {
    const record = JSON.parse(
      readFileSync(join(home, '.orygn', 'opa-mcp', 'notices.json'), 'utf8'),
    ) as { shown: Record<string, string> };
    // Each under its name and what it said.
    expect(Object.keys(record.shown).sort()).toEqual([
      'conftest-missing|missing',
      'opa-mcp-security|GHSA-xvjf-xh3r-g38r@99.0.0',
      'regal-missing|missing',
    ]);
  });
});
