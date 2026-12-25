import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../../src/lib/subprocess.js', async (original) => ({
  ...(await original<object>()),
  runBinary: vi.fn(),
}));

import { Client, InMemoryTransport } from '@modelcontextprotocol/client';

import { runBinary } from '../../../src/lib/subprocess.js';
import { buildServer } from '../../../src/server.js';
import { RETIRED } from '../../../src/tools/retired.js';
import { baseConfig, spawnSuccess } from './_helpers.js';

const mockRun = vi.mocked(runBinary);

async function connect() {
  const server = buildServer({
    ...baseConfig,
    noNotices: true,
    logFile: join(tmpdir(), 'orygn-opa-mcp-retired-test.log'),
  });
  const client = new Client({ name: 'retired-test', version: '1' });
  const [a, b] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(a), client.connect(b)]);
  return client;
}

const text = (result: unknown): string =>
  (result as { content: Array<{ text: string }> }).content[0]!.text;

beforeEach(() => {
  mockRun.mockReset();
  mockRun.mockResolvedValue(
    spawnSuccess('{"result":[{"expressions":[{"value":9007199254740993}]}],"coverage":{}}'),
  );
});

describe('a tool another one replaced', () => {
  it('is not listed', async () => {
    const names = (await (await connect()).listTools()).tools.map((t) => t.name);
    expect(names).toContain('rego_eval');
    for (const name of RETIRED.keys()) expect(names).not.toContain(name);
  });

  it('still answers, and names what to call instead', async () => {
    const client = await connect();
    for (const [name, instead] of RETIRED) {
      const answer = text(await client.callTool({ name, arguments: { query: '1' } }));
      expect(answer, name).toContain('"value":9007199254740993');
      const { ok, warnings } = JSON.parse(answer) as { ok: boolean; warnings: string[] };
      expect(ok, name).toBe(true);
      expect(warnings, name).toEqual([`${name} is now ${instead}, and will be removed.`]);
    }
  });
});

describe('rego_eval takes over', () => {
  it('passes --profile and --coverage', async () => {
    const client = await connect();
    await client.callTool({ name: 'rego_eval', arguments: { query: '1', profile: true } });
    expect(mockRun.mock.calls.at(-1)![1].args).toContain('--profile');
    await client.callTool({ name: 'rego_eval', arguments: { query: '1', coverage: true } });
    expect(mockRun.mock.calls.at(-1)![1].args).toContain('--coverage');
    await client.callTool({ name: 'rego_eval', arguments: { query: '1', profile: false } });
    expect(mockRun.mock.calls.at(-1)![1].args).not.toContain('--profile');
  });

  it('for one input, not a batch', async () => {
    const client = await connect();
    const answer = text(
      await client.callTool({
        name: 'rego_eval',
        arguments: { query: '1', inputs: [{}], profile: true },
      }),
    );
    expect(answer).toContain('are for one input');
    expect(mockRun).not.toHaveBeenCalled();
  });
});
