/**
 * Numbers a double cannot hold, to and from a running OPA.
 */
import { describe, expect, it } from 'vitest';

import { registerServerManagementTools } from '../../../src/tools/server-management/index.js';
import { fakeOpa, reply } from './_fake-opa.js';
import { baseConfig, makeServer } from './_helpers.js';

const { routes } = fakeOpa();

/** The result as sent, before anything parses it. */
async function textOf(name: string, args: unknown): Promise<string> {
  const server = makeServer();
  registerServerManagementTools(server, baseConfig);
  const tools = (
    server as unknown as {
      _registeredTools: Record<string, { handler: (a: unknown, c: unknown) => Promise<unknown> }>;
    }
  )._registeredTools;
  const result = await tools[name]!.handler(args, {
    mcpReq: { signal: new AbortController().signal },
  });
  return (result as { content: Array<{ text: string }> }).content[0]!.text;
}

describe('a number a double cannot hold', () => {
  it('comes back from a decision and from data with every digit', async () => {
    routes['POST /v1/data/ids/next'] = reply(200, '{"result": 9007199254740993}');
    routes['GET /v1/data/ids'] = reply(200, '{"result": {"last": 1704067200123456789, "n": 2}}');
    expect(await textOf('opa_query_decision', { path: 'ids/next', input: {} })).toContain(
      '"result":9007199254740993',
    );
    expect(await textOf('opa_get_data', { path: 'ids' })).toContain('"last":1704067200123456789');
  });
});
