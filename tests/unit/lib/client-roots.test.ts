/**
 * MCP roots as the allow-list when OPA_MCP_ALLOWED_PATHS is unset.
 *
 * The end-to-end cases drive a real server through an in-memory transport
 * with a client that answers `roots/list`. They tell an allowed path from a
 * refused one by asking rego_check about a file that does not exist: inside
 * the roots that is PATH_NOT_FOUND, outside them PATH_NOT_ALLOWED, and no
 * binary is ever run.
 */
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { homedir, tmpdir, userInfo } from 'node:os';
import { dirname, join, parse, resolve, sep } from 'node:path';
import { pathToFileURL } from 'node:url';

import { afterAll, afterEach, describe, expect, it, vi } from 'vitest';
import { Client, InMemoryTransport, ProtocolError } from '@modelcontextprotocol/client';
import { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../../../src/config.js';
import {
  allowedRoots,
  attachClientRoots,
  checkLaunchDir,
  wslRefusal,
  ROOTS_REQUEST_TIMEOUT_MS,
  ROOTS_RETRY_AFTER_MS,
  ROOTS_WAIT_MS,
  rootsToPaths,
} from '../../../src/lib/client-roots.js';
import { fileToolsOff } from '../../../src/lib/tool-helpers.js';
import { buildServer } from '../../../src/server.js';
import type { ToolEnvelope } from '../../../src/types.js';

const WINDOWS = process.platform === 'win32';

/** What git itself needs to call a folder a repository: HEAD, objects and refs. */
function makeRepo(dir: string): void {
  mkdirSync(join(dir, '.git', 'objects'), { recursive: true });
  mkdirSync(join(dir, '.git', 'refs'), { recursive: true });
  writeFileSync(join(dir, '.git', 'HEAD'), 'ref: refs/heads/main\n');
}

/**
 * What checkLaunchDir returns for a folder it uses. A refusal carries `path`
 * too, so matching on `path` alone passed for refused folders.
 */
const accepted = (dir: string) => ({ path: realpathSync.native(dir), spelled: resolve(dir) });

const scratch = mkdtempSync(join(tmpdir(), 'opa-mcp-roots-'));
const dirA = mkdtempSync(join(scratch, 'a-'));
const dirB = mkdtempSync(join(scratch, 'b-'));
const dirC = mkdtempSync(join(scratch, 'c-'));
// A project: Codex's folder is used only inside a git repository.
makeRepo(dirA);
const missingBinary = join(scratch, 'no-such-binary');

afterAll(() => {
  rmSync(scratch, { recursive: true, force: true });
});

afterEach(() => {
  vi.useRealTimers();
});

const baseConfig: Config = {
  opaUrl: 'http://localhost:8181',
  // Absolute paths that do not exist: mcp_server_info probes the binaries,
  // and a test must neither find a real one nor wait on a PATH search.
  opaBinary: missingBinary,
  regalBinary: missingBinary,
  conftestBinary: missingBinary,
  subprocessTimeoutMs: 30_000,
  httpTimeoutMs: 15_000,
  allowedPaths: [],
  logFile: join(scratch, 'server.log'),
  logLevel: 'error',
  maxResponseBytes: 100_000,
  maxSubprocessBytes: 32 * 1024 * 1024,
};

const uri = (p: string) => pathToFileURL(p).href;

type RootsResult = { roots: Array<{ uri: string; name?: string }> };
type RootsAnswer = () => RootsResult | Promise<RootsResult>;

/**
 * Connect a client to a fresh server. `answer` undefined means a client without
 * roots. `name` is the client name sent in `initialize`.
 */
async function connect(config: Config, answer?: RootsAnswer, name = 'roots-test') {
  const server = buildServer(config);
  const [serverTransport, clientTransport] = InMemoryTransport.createLinkedPair();
  const client = new Client(
    { name, version: '0.0.0' },
    answer === undefined ? {} : { capabilities: { roots: { listChanged: true } } },
  );
  const handler = vi.fn(answer ?? (() => ({ roots: [] })));
  if (answer !== undefined) client.setRequestHandler('roots/list', handler);
  await server.connect(serverTransport);
  await client.connect(clientTransport);
  return { client, handler, server, clientTransport, close: () => client.close() };
}

async function call<T = unknown>(
  client: Client,
  name: string,
  args: Record<string, unknown>,
): Promise<ToolEnvelope<T>> {
  const result = await client.callTool({ name, arguments: args });
  const content = result.content as Array<{ type: string; text: string }>;
  return JSON.parse(content[0]!.text) as ToolEnvelope<T>;
}

/** rego_check on a file that does not exist: the error code says whether the path was allowed. */
async function access(client: Client, dir: string): Promise<string | undefined> {
  const env = await call(client, 'rego_check', { paths: [join(dir, 'missing.rego')] });
  return env.error?.code;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

interface ServerInfo {
  allowedPaths: string[];
  allowedPathsSource: string;
}

describe('rootsToPaths', () => {
  it('keeps absolute file: URIs and decodes them', () => {
    const spaced = join(dirA, 'My Policies');
    const { paths, skipped } = rootsToPaths([{ uri: uri(dirA) }, { uri: uri(spaced) }]);
    expect(paths).toEqual([dirA, spaced]);
    expect(skipped).toEqual([]);
  });

  it('skips anything that is not a file: URI naming an absolute path', () => {
    const { paths, skipped } = rootsToPaths([
      { uri: 'https://example.com/policies' },
      { uri: 'not a uri' },
      { uri: '' },
      // An encoded separator cannot be placed exactly, so it is refused.
      { uri: WINDOWS ? 'file:///c%3A/src%2Fx' : 'file:///src%2Fx' },
    ]);
    expect(paths).toEqual([]);
    expect(skipped.map((s) => s.uri)).toEqual([
      'https://example.com/policies',
      'not a uri',
      '',
      WINDOWS ? 'file:///c%3A/src%2Fx' : 'file:///src%2Fx',
    ]);
  });

  it('drops duplicates, including a trailing slash and dot segments', () => {
    const { paths } = rootsToPaths([
      { uri: uri(dirA) },
      { uri: uri(dirA) + '/sub/..' },
      { uri: uri(dirA) + '/' },
    ]);
    expect(paths).toEqual([dirA]);
  });

  it.runIf(WINDOWS)('decodes a percent-encoded drive colon, as VS Code sends it', () => {
    const { paths } = rootsToPaths([{ uri: 'file:///c%3A/src/posts-api' }]);
    expect(paths).toEqual(['c:\\src\\posts-api']);
  });

  it.runIf(WINDOWS)('treats drive letters of either case as the same root', () => {
    const { paths } = rootsToPaths([
      { uri: 'file:///C:/src/posts-api' },
      { uri: 'file:///c%3A/src/posts-api' },
    ]);
    expect(paths).toEqual(['C:\\src\\posts-api']);
  });

  it.runIf(WINDOWS)('keeps a UNC share as the share the client named', () => {
    expect(rootsToPaths([{ uri: 'file://server/share/policies' }]).paths).toEqual([
      '\\\\server\\share\\policies',
    ]);
  });

  it.runIf(!WINDOWS)('skips a file: URI with a host off Windows', () => {
    const { paths, skipped } = rootsToPaths([{ uri: 'file://server/share/policies' }]);
    expect(paths).toEqual([]);
    expect(skipped).toHaveLength(1);
  });

  it.runIf(WINDOWS)('refuses a POSIX path on Windows', () => {
    expect(rootsToPaths([{ uri: 'file:///home/me/policies' }]).paths).toEqual([]);
  });

  it.runIf(!WINDOWS)('takes a drive-like path literally off Windows', () => {
    // On POSIX `/C:/x` is a legal absolute path; nothing is guessed.
    expect(rootsToPaths([{ uri: 'file:///C:/x' }]).paths).toEqual(['/C:/x']);
  });
});

describe('client roots with OPA_MCP_ALLOWED_PATHS unset', () => {
  it('allows exactly the folders the client lists', async () => {
    const { client, handler, close } = await connect(baseConfig, () => ({
      roots: [{ uri: uri(dirA), name: 'a' }],
    }));
    expect(await access(client, dirA)).toBe('PATH_NOT_FOUND');
    const refused = await call(client, 'rego_check', { paths: [join(dirB, 'missing.rego')] });
    expect(refused.error?.code).toBe('PATH_NOT_ALLOWED');
    expect(refused.error?.hint).toContain('MCP roots');
    expect(handler).toHaveBeenCalledTimes(1);

    const info = await call<ServerInfo>(client, 'mcp_server_info', {});
    expect(info.data?.allowedPaths).toEqual([dirA]);
    expect(info.data?.allowedPathsSource).toBe('client-roots');
    await close();
  });

  it.runIf(WINDOWS)(
    'accepts either drive-letter case against a root sent as VS Code sends it',
    async () => {
      // The VS Code extension sends `file:///c%3A/...`; a model often writes `C:\...`.
      const rest = encodeURI(dirA.slice(2).replace(/\\/g, '/'));
      const vscodeUri = `file:///${dirA[0]!.toLowerCase()}%3A${rest}`;
      const { client, close } = await connect(baseConfig, () => ({ roots: [{ uri: vscodeUri }] }));
      const upper = dirA[0]!.toUpperCase() + dirA.slice(1);
      const lower = dirA[0]!.toLowerCase() + dirA.slice(1);
      expect(await access(client, upper)).toBe('PATH_NOT_FOUND');
      expect(await access(client, lower)).toBe('PATH_NOT_FOUND');
      expect(await access(client, dirB)).toBe('PATH_NOT_ALLOWED');
      await close();
    },
  );

  it('says the roots are not known yet while an answer is awaited, so file tools are not off', async () => {
    const config = { ...baseConfig };
    const server = new McpServer({ name: 'roots-pending', version: '0' });
    attachClientRoots(server, config);
    let roots = [{ uri: uri(dirA) }];
    const client = new Client(
      { name: 'roots-test', version: '0' },
      { capabilities: { roots: { listChanged: true } } },
    );
    client.setRequestHandler('roots/list', async () => {
      const answer = { roots };
      await sleep(200);
      return answer;
    });
    const [serverSide, clientSide] = InMemoryTransport.createLinkedPair();
    await server.connect(serverSide);
    await client.connect(clientSide);
    await sleep(20);
    // The first answer is on its way.
    expect(allowedRoots(config)).toMatchObject({ paths: [], pending: true });
    expect(fileToolsOff(config)).toBeUndefined();
    await sleep(300);
    expect(allowedRoots(config).pending).toBeUndefined();
    expect(allowedRoots(config).paths).toHaveLength(1);

    // A change the client has not answered for yet.
    roots = [];
    await client.sendRootsListChanged();
    await sleep(20);
    expect(allowedRoots(config).pending).toBe(true);
    expect(fileToolsOff(config)).toBeUndefined();
    await sleep(300);
    // Answered with no folders: now file tools are off, and say why.
    expect(allowedRoots(config).pending).toBeUndefined();
    expect(fileToolsOff(config)?.message).toMatch(/^File-based tools are disabled/);
    await client.close();
  });

  it('waits for a slow first answer instead of refusing the first tool call', async () => {
    const { client, close } = await connect(baseConfig, async () => {
      await new Promise((r) => setTimeout(r, 300));
      return { roots: [{ uri: uri(dirA) }] };
    });
    expect(await access(client, dirA)).toBe('PATH_NOT_FOUND');
    await close();
  });

  it('asks again when the client reports a change, and uses only the new list', async () => {
    let roots = [{ uri: uri(dirA) }];
    const { client, handler, close } = await connect(baseConfig, () => ({ roots }));
    expect(await access(client, dirA)).toBe('PATH_NOT_FOUND');

    roots = [{ uri: uri(dirB) }];
    await client.sendRootsListChanged();
    expect(await access(client, dirB)).toBe('PATH_NOT_FOUND');
    expect(await access(client, dirA)).toBe('PATH_NOT_ALLOWED');
    expect(handler).toHaveBeenCalledTimes(2);
    await close();
  });

  it('does not let a slow old answer overwrite a newer one', async () => {
    let calls = 0;
    const { client, close } = await connect(baseConfig, async () => {
      calls++;
      if (calls === 1) {
        await new Promise((r) => setTimeout(r, 300));
        return { roots: [{ uri: uri(dirA) }] };
      }
      return { roots: [{ uri: uri(dirB) }] };
    });
    // The change arrives while the first request is still unanswered.
    await client.sendRootsListChanged();
    expect(await access(client, dirB)).toBe('PATH_NOT_FOUND');
    await new Promise((r) => setTimeout(r, 400));
    expect(calls).toBe(2);
    expect(await access(client, dirB)).toBe('PATH_NOT_FOUND');
    expect(await access(client, dirA)).toBe('PATH_NOT_ALLOWED');
    await close();
  });

  it('refuses a removed root while a second change is still being answered', async () => {
    // Roots go A -> B -> C. A call on A made between the two changes must not
    // be checked against the list from before both of them.
    let roots = [{ uri: uri(dirA) }];
    let delay = 0;
    const { client, handler, close } = await connect(baseConfig, async () => {
      const answer = { roots };
      await sleep(delay);
      return answer;
    });
    expect(await access(client, dirA)).toBe('PATH_NOT_FOUND');

    roots = [{ uri: uri(dirB) }];
    delay = 200;
    await client.sendRootsListChanged();
    const onA = access(client, dirA);
    await sleep(50);
    roots = [{ uri: uri(dirC) }];
    delay = 400;
    await client.sendRootsListChanged();

    expect(await onA).toBe('PATH_NOT_ALLOWED');
    expect(await access(client, dirC)).toBe('PATH_NOT_FOUND');
    expect(await access(client, dirB)).toBe('PATH_NOT_ALLOWED');
    // One request at a time: the initial one, the one the first change
    // started, and one more for the change that arrived while it was out.
    expect(handler).toHaveBeenCalledTimes(3);
    await close();
  });

  it('keeps one request outstanding when changes arrive faster than answers', async () => {
    let roots = [{ uri: uri(dirA) }];
    let delay = 0;
    const { client, handler, close } = await connect(baseConfig, async () => {
      const answer = { roots };
      await sleep(delay);
      return answer;
    });
    expect(await access(client, dirA)).toBe('PATH_NOT_FOUND');
    roots = [{ uri: uri(dirB) }];
    delay = 100;
    for (let i = 0; i < 10; i++) await client.sendRootsListChanged();
    expect(await access(client, dirB)).toBe('PATH_NOT_FOUND');
    expect(await access(client, dirA)).toBe('PATH_NOT_ALLOWED');
    expect(handler.mock.calls.length).toBeLessThanOrEqual(3);
    await close();
  });

  it('asks again on a later call once a failure is old enough', async () => {
    let fail = true;
    const { client, handler, close } = await connect(baseConfig, () => {
      if (fail) throw new ProtocolError(-32603, 'not ready');
      return { roots: [{ uri: uri(dirA) }] };
    });
    expect(await access(client, dirA)).toBe('PATH_NOT_ALLOWED');
    fail = false;
    // Too soon: no new request, still refused.
    expect(await access(client, dirA)).toBe('PATH_NOT_ALLOWED');
    expect(handler).toHaveBeenCalledTimes(1);

    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(Date.now() + ROOTS_RETRY_AFTER_MS + 1_000);
    expect(await access(client, dirA)).toBe('PATH_NOT_FOUND');
    expect(handler).toHaveBeenCalledTimes(2);
    await close();
  });

  it('refuses everything when the wait runs out with a change still unanswered', async () => {
    let answer = true;
    const { client, close } = await connect(baseConfig, () =>
      answer ? { roots: [{ uri: uri(dirA) }] } : new Promise<RootsResult>(() => {}),
    );
    expect(await access(client, dirA)).toBe('PATH_NOT_FOUND');

    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    answer = false;
    await client.sendRootsListChanged();
    const pending = call(client, 'rego_check', { paths: [join(dirA, 'missing.rego')] });
    // A second change before the first request times out keeps a request
    // outstanding past the call's wait.
    await vi.advanceTimersByTimeAsync(ROOTS_REQUEST_TIMEOUT_MS - 1_000);
    await client.sendRootsListChanged();
    await vi.advanceTimersByTimeAsync(ROOTS_WAIT_MS);
    const refused = await pending;
    expect(refused.error?.code).toBe('PATH_NOT_ALLOWED');
    expect(refused.error?.message).toContain('not yet answered');
    await close();
  });

  it('ignores a change notice from a client that never declared roots', async () => {
    const { client, server, clientTransport, close } = await connect(baseConfig);
    const listRoots = vi.spyOn(server.server, 'listRoots');
    // The SDK client will not send this without the capability, so it goes
    // straight onto the transport.
    await clientTransport.send({ jsonrpc: '2.0', method: 'notifications/roots/list_changed' });
    expect(await access(client, dirA)).toBe('PATH_NOT_ALLOWED');
    expect(listRoots).not.toHaveBeenCalled();
    await close();
  });

  it('disables file tools when a refresh fails, rather than keeping the old list', async () => {
    let fail = false;
    const { client, close } = await connect(baseConfig, () => {
      if (fail) throw new ProtocolError(-32603, 'workspace unavailable');
      return { roots: [{ uri: uri(dirA) }] };
    });
    expect(await access(client, dirA)).toBe('PATH_NOT_FOUND');

    fail = true;
    await client.sendRootsListChanged();
    const refused = await call(client, 'rego_check', { paths: [join(dirA, 'missing.rego')] });
    expect(refused.error?.code).toBe('PATH_NOT_ALLOWED');
    expect(refused.error?.message).toContain('could not be read');
    expect(refused.error?.message).toContain('workspace unavailable');
    await close();
  });

  it('says so when the client shares no folders', async () => {
    const { client, close } = await connect(baseConfig, () => ({ roots: [] }));
    const refused = await call(client, 'rego_check', { paths: [join(dirA, 'missing.rego')] });
    expect(refused.error?.code).toBe('PATH_NOT_ALLOWED');
    expect(refused.error?.message).toContain('shares no folders');
    const info = await call<ServerInfo>(client, 'mcp_server_info', {});
    expect(info.data?.allowedPathsSource).toBe('none');
    expect(info.data?.allowedPaths).toEqual([]);
    await close();
  });

  it('refuses everything when the answer is malformed', async () => {
    const { client, close } = await connect(baseConfig, () => ({
      roots: [{ uri: uri(dirA) }, { uri: 'https://example.com/x' }],
    }));
    // The SDK rejects the whole answer: roots must be file:// URIs.
    const refused = await call(client, 'rego_check', { paths: [join(dirA, 'missing.rego')] });
    expect(refused.error?.code).toBe('PATH_NOT_ALLOWED');
    expect(refused.error?.message).toContain('could not be read');
    await close();
  });

  it('uses the good roots and skips one it cannot place', async () => {
    const bad = WINDOWS ? 'file:///c%3A/src%2Fx' : 'file:///src%2Fx';
    const { client, close } = await connect(baseConfig, () => ({
      roots: [{ uri: bad }, { uri: uri(dirA) }],
    }));
    expect(await access(client, dirA)).toBe('PATH_NOT_FOUND');
    const info = await call<ServerInfo>(client, 'mcp_server_info', {});
    expect(info.data?.allowedPaths).toEqual([dirA]);
    await close();
  });

  it('gives up on a client that never answers, and fails closed', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    const { client, close } = await connect(baseConfig, () => new Promise(() => {}));
    const pending = call(client, 'rego_check', { paths: [join(dirA, 'missing.rego')] });
    await vi.advanceTimersByTimeAsync(ROOTS_REQUEST_TIMEOUT_MS + 100);
    const refused = await pending;
    expect(refused.error?.code).toBe('PATH_NOT_ALLOWED');
    expect(refused.error?.message).toContain('could not be read');
    await close();
  });

  it('keeps file tools disabled for a client without roots', async () => {
    const { client, close } = await connect(baseConfig);
    const refused = await call(client, 'rego_check', { paths: [join(dirA, 'missing.rego')] });
    expect(refused.error?.code).toBe('PATH_NOT_ALLOWED');
    expect(refused.error?.message).toBe(
      'File-based tools are disabled: OPA_MCP_ALLOWED_PATHS is not set, and the client does not share its folders (MCP roots).',
    );
    expect(refused.error?.hint).toContain('OPA_MCP_ALLOWED_PATHS');
    const info = await call<ServerInfo>(client, 'mcp_server_info', {});
    expect(info.data?.allowedPathsSource).toBe('none');
    await close();
  });

  it('keeps the roots of two servers built from one config apart', async () => {
    const one = await connect(baseConfig, () => ({ roots: [{ uri: uri(dirA) }] }));
    const two = await connect(baseConfig, () => ({ roots: [{ uri: uri(dirB) }] }));
    expect(await access(one.client, dirA)).toBe('PATH_NOT_FOUND');
    expect(await access(one.client, dirB)).toBe('PATH_NOT_ALLOWED');
    expect(await access(two.client, dirB)).toBe('PATH_NOT_FOUND');
    expect(await access(two.client, dirA)).toBe('PATH_NOT_ALLOWED');
    await one.close();
    await two.close();
  });
});

describe('Codex, which shares no roots and starts the server in its workspace', () => {
  const CODEX = 'codex-mcp-client';

  /** Connect as `name`, with the server started in `launchDir`. */
  async function connectFrom(
    launchDir: string,
    config = baseConfig,
    answer?: RootsAnswer,
    name = CODEX,
  ) {
    const cwd = vi.spyOn(process, 'cwd').mockReturnValue(launchDir);
    try {
      return await connect(config, answer, name);
    } finally {
      cwd.mockRestore();
    }
  }

  it('allows the folder Codex started the server in, and nothing else', async () => {
    const { client, close } = await connectFrom(dirA);
    expect(await access(client, dirA)).toBe('PATH_NOT_FOUND');
    expect(await access(client, join(dirA, 'nested', 'deeper'))).toBe('PATH_NOT_FOUND');
    const refused = await call(client, 'rego_check', { paths: [join(dirB, 'missing.rego')] });
    expect(refused.error?.code).toBe('PATH_NOT_ALLOWED');
    expect(refused.error?.hint).toContain('the folder it started the server in');
    const info = await call<ServerInfo>(client, 'mcp_server_info', {});
    // The real location first; the started spelling too when it differs, as
    // under a CI runner's 8.3 temp folder.
    expect(info.data?.allowedPaths[0]).toBe(realpathSync.native(dirA));
    expect(info.data?.allowedPaths.map((p) => realpathSync.native(p))).toEqual(
      info.data?.allowedPaths.map(() => realpathSync.native(dirA)),
    );
    expect(info.data?.allowedPathsSource).toBe('client-cwd');
    await close();
  });

  it('stops using the folder when it is replaced by a link to another', async () => {
    const proj = mkdtempSync(join(scratch, 'proj-'));
    makeRepo(proj);
    const { client, close } = await connectFrom(proj);
    expect(await access(client, proj)).toBe('PATH_NOT_FOUND');
    renameSync(proj, `${proj}-moved`);
    symlinkSync(dirB, proj, WINDOWS ? 'junction' : 'dir');
    const refused = await call(client, 'rego_check', { paths: [join(proj, 'missing.rego')] });
    expect(refused.error?.code).toBe('PATH_NOT_ALLOWED');
    expect(refused.error?.message).toContain('no longer resolves to the folder that was checked');
    await close();
  });

  it('stops using the folder when it is deleted', async () => {
    const proj = mkdtempSync(join(scratch, 'proj-'));
    makeRepo(proj);
    const { client, close } = await connectFrom(proj);
    expect(await access(client, proj)).toBe('PATH_NOT_FOUND');
    rmSync(proj, { recursive: true, force: true });
    const refused = await call(client, 'rego_check', { paths: [join(proj, 'missing.rego')] });
    expect(refused.error?.code).toBe('PATH_NOT_ALLOWED');
    expect(refused.error?.message).toContain('no longer resolves to the folder that was checked');
    await close();
  });

  it('allows the folder under the spelling it was started with, as through a link', async () => {
    const link = join(scratch, 'link-to-a');
    symlinkSync(dirA, link, WINDOWS ? 'junction' : 'dir');
    const { client, close } = await connectFrom(link);
    expect(await access(client, link)).toBe('PATH_NOT_FOUND');
    expect(await access(client, dirA)).toBe('PATH_NOT_FOUND');
    const info = await call<ServerInfo>(client, 'mcp_server_info', {});
    expect(info.data?.allowedPaths).toEqual([realpathSync.native(dirA), resolve(link)]);
    await close();
  });

  it('keeps the folder it started in, whatever the working directory becomes', async () => {
    const { client, close } = await connectFrom(dirA);
    const cwd = vi.spyOn(process, 'cwd').mockReturnValue(dirB);
    try {
      expect(await access(client, dirA)).toBe('PATH_NOT_FOUND');
      expect(await access(client, dirB)).toBe('PATH_NOT_ALLOWED');
    } finally {
      cwd.mockRestore();
    }
    await close();
  });

  it('uses the roots of a Codex that declares them, not its folder', async () => {
    const { client, handler, close } = await connectFrom(dirA, baseConfig, () => ({
      roots: [{ uri: uri(dirB) }],
    }));
    expect(await access(client, dirB)).toBe('PATH_NOT_FOUND');
    expect(await access(client, dirA)).toBe('PATH_NOT_ALLOWED');
    expect(handler).toHaveBeenCalled();
    const info = await call<ServerInfo>(client, 'mcp_server_info', {});
    expect(info.data?.allowedPathsSource).toBe('client-roots');
    await close();
  });

  it('does not allow a whole drive when started at its top', async () => {
    const top = WINDOWS ? 'C:\\' : '/';
    const { client, close } = await connectFrom(top);
    expect(await access(client, dirA)).toBe('PATH_NOT_ALLOWED');
    const info = await call<ServerInfo>(client, 'mcp_server_info', {});
    expect(info.data?.allowedPathsSource).toBe('none');
    await close();
  });

  it('says why it does not use a home folder, and what to do', async () => {
    const { client, close } = await connectFrom(homedir());
    const refused = await call(client, 'rego_check', { paths: [join(dirA, 'missing.rego')] });
    expect(refused.error?.code).toBe('PATH_NOT_ALLOWED');
    expect(refused.error?.message).toContain('is a home folder or a folder above one');
    expect(refused.error?.hint).toMatch(/Start the client in your project folder/);
    await close();
  });

  it.each(['codex', 'Codex', 'codex-mcp-client-fork', 'roots-test'])(
    'leaves file tools off for another client without roots (%s)',
    async (name) => {
      const { client, close } = await connectFrom(dirA, baseConfig, undefined, name);
      expect(await access(client, dirA)).toBe('PATH_NOT_ALLOWED');
      await close();
    },
  );

  it('uses OPA_MCP_ALLOWED_PATHS when it is set', async () => {
    const { client, close } = await connectFrom(dirA, { ...baseConfig, allowedPaths: [dirB] });
    expect(await access(client, dirB)).toBe('PATH_NOT_FOUND');
    expect(await access(client, dirA)).toBe('PATH_NOT_ALLOWED');
    const info = await call<ServerInfo>(client, 'mcp_server_info', {});
    expect(info.data?.allowedPathsSource).toBe('env');
    await close();
  });

  it('keeps file tools off with OPA_MCP_NO_CLIENT_ROOTS=1', async () => {
    const { client, close } = await connectFrom(dirA, { ...baseConfig, ignoreClientRoots: true });
    expect(await access(client, dirA)).toBe('PATH_NOT_ALLOWED');
    const info = await call<ServerInfo>(client, 'mcp_server_info', {});
    expect(info.data?.allowedPathsSource).toBe('none');
    await close();
  });
});

describe('checkLaunchDir', () => {
  const REPO_ROOT = resolve(__dirname, '..', '..', '..');
  // No container markers, the real system folders.
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    OPA_MCP_PACKAGING: undefined,
    KUBERNETES_SERVICE_HOST: undefined,
  };

  it('uses a project folder, at its real location and as spelled', () => {
    expect(checkLaunchDir(dirA, env)).toEqual({
      path: realpathSync.native(dirA),
      spelled: resolve(dirA),
    });
    // A folder below the repository's top counts too.
    const nested = join(dirA, 'policies', 'k8s');
    mkdirSync(nested, { recursive: true });
    expect(checkLaunchDir(nested, env)).toEqual(accepted(nested));
  });

  it('refuses a folder outside a git repository', () => {
    expect(checkLaunchDir(dirB, env)).toMatchObject({ refused: 'not-a-repository' });
  });

  it.each([
    ['HEAD', 'objects'],
    ['HEAD', 'refs'],
    ['objects', 'refs'],
  ])('does not count a .git folder holding only %s and %s', (a, b) => {
    const partial = mkdtempSync(join(scratch, 'partial-'));
    for (const part of [a, b]) {
      if (part === 'HEAD') {
        mkdirSync(join(partial, '.git'), { recursive: true });
        writeFileSync(join(partial, '.git', 'HEAD'), 'ref: refs/heads/main\n');
      } else {
        mkdirSync(join(partial, '.git', part), { recursive: true });
      }
    }
    expect(checkLaunchDir(partial, env)).toMatchObject({ refused: 'not-a-repository' });
  });

  it('does not count an empty .git folder, or one without objects and refs', () => {
    const empty = mkdtempSync(join(scratch, 'empty-git-'));
    mkdirSync(join(empty, '.git'));
    expect(checkLaunchDir(empty, env)).toMatchObject({ refused: 'not-a-repository' });
    const headOnly = mkdtempSync(join(scratch, 'head-only-'));
    mkdirSync(join(headOnly, '.git'));
    writeFileSync(join(headOnly, '.git', 'HEAD'), 'ref: refs/heads/main\n');
    expect(checkLaunchDir(headOnly, env)).toMatchObject({ refused: 'not-a-repository' });
  });

  it('counts a worktree or submodule whose .git file names a git folder', () => {
    const store = mkdtempSync(join(scratch, 'store-'));
    makeRepo(store);
    // A worktree's git folder holds HEAD and commondir, not objects and refs.
    const gitdir = join(store, '.git', 'worktrees', 'wt');
    mkdirSync(gitdir, { recursive: true });
    writeFileSync(join(gitdir, 'HEAD'), 'ref: refs/heads/wt\n');
    writeFileSync(join(gitdir, 'commondir'), '../..\n');
    const wt = mkdtempSync(join(scratch, 'wt-'));
    // As git for Windows writes it, with a carriage return.
    writeFileSync(join(wt, '.git'), `gitdir: ${gitdir}\r\n`);
    expect(checkLaunchDir(wt, env)).toEqual(accepted(wt));
    // Relative, as for a submodule.
    const sub = join(store, 'modules-sub');
    mkdirSync(sub);
    // A submodule's git folder is a full one.
    const modules = join(store, '.git', 'modules', 'sub');
    mkdirSync(join(modules, 'objects'), { recursive: true });
    mkdirSync(join(modules, 'refs'), { recursive: true });
    writeFileSync(join(modules, 'HEAD'), 'ref: refs/heads/main\n');
    writeFileSync(join(sub, '.git'), 'gitdir: ../.git/modules/sub\n');
    expect(checkLaunchDir(sub, env)).toEqual(accepted(sub));
  });

  it('does not count a .git file that names nothing, or a .git link', () => {
    const dangling = mkdtempSync(join(scratch, 'dangling-'));
    writeFileSync(join(dangling, '.git'), 'gitdir: ./nowhere\n');
    expect(checkLaunchDir(dangling, env)).toMatchObject({ refused: 'not-a-repository' });
    const notGitdir = mkdtempSync(join(scratch, 'not-gitdir-'));
    writeFileSync(join(notGitdir, '.git'), 'anything\n');
    expect(checkLaunchDir(notGitdir, env)).toMatchObject({ refused: 'not-a-repository' });
    const linked = mkdtempSync(join(scratch, 'linked-'));
    symlinkSync(join(dirA, '.git'), join(linked, '.git'), WINDOWS ? 'junction' : 'dir');
    expect(checkLaunchDir(linked, env)).toMatchObject({ refused: 'not-a-repository' });
  });

  it('does not count a repository at or above a home folder', () => {
    // A dotfiles repository in the home folder would make every folder in
    // the profile a project.
    const home = mkdtempSync(join(scratch, 'home-'));
    makeRepo(home);
    const downloads = join(home, 'Downloads', 'stuff');
    mkdirSync(downloads, { recursive: true });
    const withHome = WINDOWS ? { ...env, USERPROFILE: home } : { ...env, HOME: home };
    expect(checkLaunchDir(downloads, withHome)).toMatchObject({ refused: 'not-a-repository' });
    // A project of its own inside the home folder still counts.
    const proj = join(home, 'code', 'proj');
    mkdirSync(proj, { recursive: true });
    makeRepo(proj);
    expect(checkLaunchDir(join(proj), withHome)).toEqual(accepted(proj));
  });

  it.each([
    ['.git', 'hooks'],
    ['.git'],
    ['.husky'],
    ['.claude'],
    ['.codex', 'prompts'],
    ['sub', '.vscode'],
  ])('refuses a folder inside the repository at %s', (...parts) => {
    const repo = mkdtempSync(join(scratch, 'repo-'));
    makeRepo(repo);
    const inside = join(repo, ...parts);
    mkdirSync(inside, { recursive: true });
    expect(checkLaunchDir(inside, env)).toMatchObject({ refused: 'protected' });
  });

  it('uses a worktree an agent keeps inside its settings folder, as its own repository', () => {
    const repo = mkdtempSync(join(scratch, 'repo-'));
    makeRepo(repo);
    const wt = join(repo, '.claude', 'worktrees', 'feature');
    mkdirSync(wt, { recursive: true });
    const gitdir = join(repo, '.git', 'worktrees', 'feature');
    mkdirSync(gitdir, { recursive: true });
    writeFileSync(join(gitdir, 'HEAD'), 'ref: refs/heads/feature\n');
    writeFileSync(join(gitdir, 'commondir'), '../..\n');
    writeFileSync(join(wt, '.git'), `gitdir: ${gitdir}\n`);
    expect(checkLaunchDir(wt, env)).toEqual(accepted(wt));
  });

  it('does not count a .git file whose gitdir is not on its first line, or names the folder itself', () => {
    const store = mkdtempSync(join(scratch, 'store-'));
    makeRepo(store);
    const late = mkdtempSync(join(scratch, 'late-'));
    writeFileSync(join(late, '.git'), `# note\ngitdir: ${join(store, '.git')}\n`);
    expect(checkLaunchDir(late, env)).toMatchObject({ refused: 'not-a-repository' });
    const self = mkdtempSync(join(scratch, 'self-'));
    mkdirSync(join(self, 'objects'));
    mkdirSync(join(self, 'refs'));
    writeFileSync(join(self, 'HEAD'), 'ref: refs/heads/main\n');
    writeFileSync(join(self, '.git'), 'gitdir: .\n');
    expect(checkLaunchDir(self, env)).toMatchObject({ refused: 'not-a-repository' });
    const share = mkdtempSync(join(scratch, 'share-'));
    writeFileSync(join(share, '.git'), 'gitdir: //203.0.113.9/share/repo.git\n');
    expect(checkLaunchDir(share, env)).toMatchObject({ refused: 'not-a-repository' });
  });

  it('counts a repository whose objects and refs are links, as git-new-workdir makes', (ctx) => {
    const store = mkdtempSync(join(scratch, 'store-'));
    makeRepo(store);
    const workdir = mkdtempSync(join(scratch, 'workdir-'));
    mkdirSync(join(workdir, '.git'));
    writeFileSync(join(workdir, '.git', 'HEAD'), 'ref: refs/heads/main\n');
    try {
      for (const d of ['objects', 'refs']) {
        symlinkSync(join(store, '.git', d), join(workdir, '.git', d), WINDOWS ? 'junction' : 'dir');
      }
    } catch {
      ctx.skip('cannot create directory links here');
    }
    expect(checkLaunchDir(workdir, env)).toEqual(accepted(workdir));
  });

  it('refuses a repository kept inside an agent settings folder, unless it is a worktree', () => {
    const marketplace = join(mkdtempSync(join(scratch, 'agent-')), '.claude', 'plugins', 'mk');
    mkdirSync(marketplace, { recursive: true });
    makeRepo(marketplace);
    expect(checkLaunchDir(marketplace, env)).toMatchObject({ refused: 'protected' });
    const nested = join(mkdtempSync(join(scratch, 'outer-')), '.git', 'hooks', 'inner');
    mkdirSync(nested, { recursive: true });
    makeRepo(nested);
    expect(checkLaunchDir(nested, env)).toMatchObject({ refused: 'protected' });
  });

  it('uses a worktree the Codex app keeps in its own folder, and nothing else there', () => {
    const codexHome = mkdtempSync(join(scratch, 'codex-home-'));
    const wt = join(codexHome, 'worktrees', 'a1b2', 'proj');
    mkdirSync(wt, { recursive: true });
    makeRepo(wt);
    expect(checkLaunchDir(wt, { ...env, CODEX_HOME: codexHome })).toEqual(accepted(wt));
    const other = join(codexHome, 'sessions', 'proj');
    mkdirSync(other, { recursive: true });
    makeRepo(other);
    expect(checkLaunchDir(other, { ...env, CODEX_HOME: codexHome })).toMatchObject({
      refused: 'codex-home',
    });
  });

  it('refuses a home or system folder reached through the loopback admin share', (ctx) => {
    if (!WINDOWS) ctx.skip('Windows admin shares');
    // \\localhost\C$\rest, built from parts so the backslashes stay countable.
    const unc = (p: string) => ['', '', 'localhost', `${p[0]}$${p.slice(2)}`].join(sep);
    const home = mkdtempSync(join(scratch, 'home-'));
    makeRepo(home);
    const through = unc(realpathSync.native(home));
    if (!existsSync(through)) ctx.skip('no admin share here');
    expect(checkLaunchDir(through, { ...env, USERPROFILE: home })).toMatchObject({
      refused: 'home',
    });
    const system32 = unc(join(env['SystemRoot'] ?? join('C:', sep, 'Windows'), 'System32'));
    expect(checkLaunchDir(system32, env)).toMatchObject({ refused: 'system' });
  });

  it("refuses a plugin's own folder", () => {
    const plugin = mkdtempSync(join(scratch, 'plugin-'));
    makeRepo(plugin);
    mkdirSync(join(plugin, '.claude-plugin'));
    writeFileSync(join(plugin, '.claude-plugin', 'plugin.json'), '{}');
    expect(checkLaunchDir(plugin, env)).toMatchObject({ refused: 'plugin' });
  });

  it('refuses the home folder whatever HOME or USERPROFILE say', () => {
    // Outside the real home: a stand-in below it would make the real home a
    // folder above a home, refused for that reason instead.
    const fake = WINDOWS ? 'C:\\opa-mcp-no-such-home' : '/opa-mcp-no-such-home';
    const saved = { HOME: process.env['HOME'], USERPROFILE: process.env['USERPROFILE'] };
    const realHome = userInfo().homedir;
    process.env['HOME'] = fake;
    process.env['USERPROFILE'] = fake;
    try {
      expect(
        checkLaunchDir(realHome, {
          ...env,
          HOME: fake,
          USERPROFILE: fake,
          HOMEDRIVE: undefined,
          HOMEPATH: undefined,
        }),
      ).toMatchObject({
        refused: 'home',
      });
    } finally {
      for (const [k, v] of Object.entries(saved)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
    }
  });

  it('does not take a sibling whose name starts with two dots for a child', () => {
    const codexHome = mkdtempSync(join(scratch, 'codex-home-'));
    const sibling = `${codexHome}..x`;
    mkdirSync(sibling, { recursive: true });
    makeRepo(sibling);
    expect(checkLaunchDir(sibling, { ...env, CODEX_HOME: codexHome })).toEqual(accepted(sibling));
    const inside = join(codexHome, '..x');
    mkdirSync(inside, { recursive: true });
    makeRepo(inside);
    expect(checkLaunchDir(inside, { ...env, CODEX_HOME: codexHome })).toMatchObject({
      refused: 'codex-home',
    });
  });

  it('refuses a folder it cannot read', () => {
    expect(checkLaunchDir(undefined, env)).toEqual({ refused: 'unreadable' });
    expect(checkLaunchDir(join(scratch, 'gone'), env)).toMatchObject({ refused: 'unreadable' });
  });

  it('refuses inside a container', () => {
    expect(checkLaunchDir(dirA, { ...env, OPA_MCP_PACKAGING: 'docker' })).toMatchObject({
      refused: 'container',
    });
  });

  it('refuses the top of a drive, also through a link to it', () => {
    const top = parse(dirA).root;
    expect(checkLaunchDir(top, env)).toMatchObject({ refused: 'drive-top' });
    const link = join(scratch, 'to-top');
    symlinkSync(top, link, WINDOWS ? 'junction' : 'dir');
    expect(checkLaunchDir(link, env)).toMatchObject({ refused: 'drive-top' });
  });

  it('refuses the home folder and the folders above it, not a project inside it', () => {
    expect(checkLaunchDir(homedir(), env)).toMatchObject({ refused: 'home' });
    expect(checkLaunchDir(dirname(homedir()), env)).toMatchObject({ refused: 'home' });
  });

  it('refuses a system folder', () => {
    const system = WINDOWS ? join(env['SystemRoot'] ?? 'C:\\Windows', 'System32') : '/usr/bin';
    expect(checkLaunchDir(system, env)).toMatchObject({ refused: 'system' });
  });

  it("refuses Codex's own folder", () => {
    const codexHome = mkdtempSync(join(scratch, 'codex-home-'));
    const plugin = join(codexHome, 'plugins', 'opa');
    mkdirSync(plugin, { recursive: true });
    expect(checkLaunchDir(plugin, { ...env, CODEX_HOME: codexHome })).toMatchObject({
      refused: 'codex-home',
    });
  });

  it("refuses this server's install and npm's caches", () => {
    expect(checkLaunchDir(join(REPO_ROOT, 'src'), env)).toMatchObject({
      refused: 'server-install',
    });
    const cache = join(scratch, '_npx', 'abc123');
    mkdirSync(cache, { recursive: true });
    expect(checkLaunchDir(cache, env)).toMatchObject({ refused: 'server-install' });
  });
});

describe('client roots with OPA_MCP_NO_CLIENT_ROOTS=1', () => {
  it('never asks the client and keeps file tools off', async () => {
    const config = { ...baseConfig, ignoreClientRoots: true };
    const { client, handler, close } = await connect(config, () => ({
      roots: [{ uri: uri(dirA) }],
    }));
    const refused = await call(client, 'rego_check', { paths: [join(dirA, 'missing.rego')] });
    expect(refused.error?.code).toBe('PATH_NOT_ALLOWED');
    expect(refused.error?.message).toBe(
      'File-based tools are disabled: OPA_MCP_ALLOWED_PATHS is not set, and OPA_MCP_NO_CLIENT_ROOTS keeps the server from using the folders the client shares, or the folder it started the server in.',
    );
    await client.sendRootsListChanged();
    expect(await access(client, dirA)).toBe('PATH_NOT_ALLOWED');
    expect(handler).not.toHaveBeenCalled();
    const info = await call<ServerInfo>(client, 'mcp_server_info', {});
    expect(info.data?.allowedPathsSource).toBe('none');
    await close();
  });
});

describe('client roots with OPA_MCP_ALLOWED_PATHS set', () => {
  it('uses the environment list and never asks the client', async () => {
    const config = { ...baseConfig, allowedPaths: [dirB] };
    const { client, handler, close } = await connect(config, () => ({
      roots: [{ uri: uri(dirA) }],
    }));
    expect(await access(client, dirB)).toBe('PATH_NOT_FOUND');
    const refused = await call(client, 'rego_check', { paths: [join(dirA, 'missing.rego')] });
    expect(refused.error?.code).toBe('PATH_NOT_ALLOWED');
    expect(refused.error?.hint).toContain('OPA_MCP_ALLOWED_PATHS');
    expect(refused.error?.hint).not.toContain('MCP roots');

    await client.sendRootsListChanged();
    expect(await access(client, dirA)).toBe('PATH_NOT_ALLOWED');
    expect(handler).not.toHaveBeenCalled();

    const info = await call<ServerInfo>(client, 'mcp_server_info', {});
    expect(info.data?.allowedPaths).toEqual([dirB]);
    expect(info.data?.allowedPathsSource).toBe('env');
    await close();
  });
});

describe('wslRefusal with the distribution own files', () => {
  const files: Record<string, string> = {
    '/etc/passwd':
      'root:x:0:0:root:/root:/bin/bash\njdoe:x:1000:1000::/home/CORP/jdoe:/bin/bash\nsvc:x:998:998::/var/lib/svc:/usr/sbin/nologin\n',
    '/etc/wsl.conf': '[automount]\nroot = /\n',
  };
  const read = (_share: string, path: string) => files[path] ?? '';
  it.each([
    ['\\\\wsl.localhost\\U\\home\\CORP\\jdoe', 'home'],
    ['\\\\wsl.localhost\\U\\home\\CORP', 'home'],
    ['\\\\wsl.localhost\\U\\home\\CORP\\jdoe\\proj', undefined],
    ['\\\\wsl.localhost\\U\\c\\Users\\me', 'wsl-drive'],
    ['\\\\wsl.localhost\\U\\mnt\\c\\Users', undefined],
    ['\\\\wsl.localhost\\U\\var\\lib\\svc', undefined],
  ] as const)('%s', (dir, want) => {
    expect(wslRefusal(dir, read)).toBe(WINDOWS ? want : undefined);
  });

  it('takes /mnt as the drive root by default, and leaves /mnt/wsl alone', () => {
    const none = () => '';
    expect(wslRefusal('\\\\wsl.localhost\\U\\mnt\\d\\x', none)).toBe(
      WINDOWS ? 'wsl-drive' : undefined,
    );
    expect(wslRefusal('\\\\wsl.localhost\\U\\mnt\\wsl\\disk', none)).toBeUndefined();
  });
});

describe('wslRefusal', () => {
  it.each([
    ['\\\\wsl.localhost\\Ubuntu', 'home'],
    ['\\\\wsl.localhost\\Ubuntu\\home', 'home'],
    ['\\\\wsl.localhost\\Ubuntu\\home\\me', 'home'],
    ['\\\\WSL$\\Debian\\root', 'home'],
    ['\\\\wsl.localhost\\Ubuntu\\etc', 'system'],
    ['\\\\wsl.localhost\\Ubuntu\\usr\\lib', 'system'],
    ['\\\\wsl.localhost\\Ubuntu\\mnt\\c\\Users\\me\\proj', 'wsl-drive'],
    ['\\\\wsl.localhost\\Ubuntu\\home\\me\\proj', undefined],
    ['\\\\wsl.localhost\\Ubuntu\\root\\proj', undefined],
    ['\\\\wsl.localhost\\Ubuntu\\etcetera', undefined],
    ['\\\\server\\share\\home', undefined],
    ['C:\\Users\\me', undefined],
  ])('%s', (dir, want) => {
    expect(wslRefusal(dir)).toBe(WINDOWS ? want : undefined);
  });
});
