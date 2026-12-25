import { Client, InMemoryTransport } from '@modelcontextprotocol/client';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { loadConfig, type Config } from '../../src/config.js';
import { buildServer } from '../../src/server.js';
import { toolNames } from '../../src/tools/index.js';
import { parseToolsets, TOOLSETS, toolIsOn } from '../../src/toolsets.js';

const config = (toolsets?: Config['toolsets']): Config => ({
  opaUrl: 'http://localhost:8181',
  opaBinary: 'opa-not-here',
  regalBinary: 'regal-not-here',
  conftestBinary: 'conftest-not-here',
  subprocessTimeoutMs: 30_000,
  httpTimeoutMs: 15_000,
  allowedPaths: [],
  noNotices: true,
  toolsets,
  logFile: join(tmpdir(), 'orygn-opa-mcp-toolsets-test.log'),
  logLevel: 'error',
  maxResponseBytes: 100_000,
  maxSubprocessBytes: 32 * 1024 * 1024,
});

async function connect(toolsets?: Config['toolsets']) {
  const server = buildServer(config(toolsets));
  const client = new Client({ name: 'toolsets-test', version: '1' });
  const [a, b] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(a), client.connect(b)]);
  return { server, client };
}

afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe('OPA_MCP_TOOLSETS', () => {
  it('puts every tool in exactly one group, mcp_server_info aside', async () => {
    const { server } = await connect();
    const grouped = Object.values(TOOLSETS).flat() as string[];
    expect(new Set(grouped).size).toBe(grouped.length);
    expect([...grouped, 'mcp_server_info'].sort()).toEqual([...toolNames(server)].sort());
  });

  it('offers everything by default, and only the named groups otherwise', async () => {
    const all = await (await connect()).client.listTools();
    const some = await (await connect(['core', 'conftest'])).client.listTools();
    expect(all.tools.length).toBeGreaterThan(45);
    expect(some.tools.map((t) => t.name).sort()).toEqual(
      [...TOOLSETS.core, ...TOOLSETS.conftest, 'mcp_server_info'].sort(),
    );
  });

  it('introduces the server with the tools that are on, and no other', async () => {
    const every = [...Object.values(TOOLSETS).flat(), 'mcp_server_info'] as string[];
    const groups = Object.keys(TOOLSETS) as Array<keyof typeof TOOLSETS>;
    for (const on of [undefined, ...groups.map((name) => [name]), ['core', 'server'] as const]) {
      const { client } = await connect(on === undefined ? undefined : [...on]);
      const text = client.getInstructions() ?? '';
      const named = every.filter((tool) => new RegExp(`\\b${tool}\\b`).test(text));
      const listed = new Set((await client.listTools()).tools.map((t) => t.name));
      expect(named, String(on)).toContain('mcp_server_info');
      expect(
        named.filter((tool) => !listed.has(tool)),
        String(on),
      ).toEqual([]);
      expect(/OPA_URL/.test(text), String(on)).toBe(listed.has('opa_health'));
      expect(/Kubernetes/.test(text), String(on)).toBe(listed.has('conftest_test'));
    }
  });

  it('refuses a call to a tool that is off, and mcp_server_info says what is', async () => {
    const { client } = await connect(['core']);
    await expect(client.callTool({ name: 'opa_health', arguments: {} })).rejects.toThrow(
      /opa_health disabled/,
    );
    const info = await client.callTool({ name: 'mcp_server_info', arguments: {} });
    const text = (info.content as Array<{ text: string }>)[0]!.text;
    expect((JSON.parse(text) as { data: { toolsetsOff: string[] } }).data.toolsetsOff).toEqual([
      'conftest',
      'analysis',
      'bundle',
      'server',
    ]);
  });

  it('reads the list however it is separated', () => {
    expect(parseToolsets('core, Conftest;server')).toEqual(['core', 'conftest', 'server']);
    expect(parseToolsets(undefined)).toBeUndefined();
    expect(parseToolsets(' , ')).toBeUndefined();
    expect(parseToolsets('core,all')).toBeUndefined();
    expect(toolIsOn('conftest_test', undefined)).toBe(true);
  });

  it('stops at startup on a group that does not exist, naming the ones that do', () => {
    vi.stubEnv('OPA_MCP_TOOLSETS', 'core,conftests');
    const lines: string[] = [];
    vi.spyOn(console, 'error').mockImplementation((line: string) => void lines.push(line));
    vi.spyOn(process, 'exit').mockImplementation(() => {
      throw new Error('exit');
    });
    expect(() => loadConfig()).toThrow('exit');
    expect(lines.join('\n')).toContain(
      'OPA_MCP_TOOLSETS: "conftests" is not a tool group; use core, conftest, analysis, bundle, server or all',
    );
  });
});
