import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Client, InMemoryTransport } from '@modelcontextprotocol/client';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { z } from 'zod';

import {
  __testing as noticesTesting,
  buildNotices,
  currentNotices,
  isDue,
  takeNotices,
  type Notice,
  type NoticeFacts,
} from '../../../src/lib/notices.js';
import { __testing as usage, noteBinaryVersions } from '../../../src/lib/usage-report.js';
import { CRASH_SITE } from '../../../src/lib/usage-stats.js';
import { buildServer } from '../../../src/server.js';
import { withNotices } from '../../../src/tools/index.js';
import { baseConfig } from '../tools/_helpers.js';

const facts = (extra: Partial<NoticeFacts> = {}): NoticeFacts => ({
  version: '0.14.0',
  install: 'npx',
  ...extra,
});
const ids = (notices: Notice[]): string[] => notices.map((n) => n.id);
const only = (notices: Notice[], id: string): Notice => {
  const found = notices.find((n) => n.id === id);
  if (!found) throw new Error(`no ${id} notice in ${JSON.stringify(ids(notices))}`);
  return found;
};

describe('buildNotices()', () => {
  it('has nothing to say about an up-to-date install that has everything', () => {
    expect(
      buildNotices(
        facts({
          release: { latest: '0.14.0', security: [] },
          opa: { version: '1.23.3', source: 'bundled' },
          regal: '0.45.0',
          conftest: { version: '0.71.1', opa: '1.21.1' },
        }),
      ),
    ).toEqual([]);
  });

  it('names the security advisories this version is affected by, every day', () => {
    const n = only(
      buildNotices(
        facts({
          version: '0.11.0',
          release: {
            latest: '0.14.0',
            security: [
              { id: 'GHSA-xvjf-xh3r-g38r', fixed: '0.12.0' },
              { id: 'GHSA-2222-3333-4444', fixed: '0.10.0' },
            ],
          },
        }),
      ),
      'opa-mcp-security',
    );
    expect(n.every).toBe('day');
    expect(n.text).toContain('opa-mcp 0.11.0 is affected by the security advisory GHSA-xvjf');
    expect(n.text).toContain('GHSA-xvjf-xh3r-g38r (fixed in 0.12.0)');
    expect(n.text).not.toContain('GHSA-2222'); // fixed before this version
    expect(n.text).toContain('the latest release is 0.14.0');
    expect(n.text).toContain('@orygn/opa-mcp@0.14.0');
    expect(n.text).toContain('/security/advisories');
    expect(
      ids(buildNotices(facts({ version: '0.11.0', release: { latest: '0.14.0', security: [] } }))),
    ).toEqual(['opa-mcp-update']);
  });

  it('joins several advisories into one notice', () => {
    const n = only(
      buildNotices(
        facts({
          version: '0.9.0',
          release: {
            latest: '0.14.0',
            security: [
              { id: 'GHSA-xvjf-xh3r-g38r', fixed: '0.12.0' },
              { id: 'GHSA-2222-3333-4444', fixed: '0.10.0' },
            ],
          },
        }),
      ),
      'opa-mcp-security',
    );
    expect(n.text).toContain(
      'advisories GHSA-xvjf-xh3r-g38r (fixed in 0.12.0) and GHSA-2222-3333-4444 (fixed in 0.10.0)',
    );
    expect(n.key).toBe('GHSA-xvjf-xh3r-g38r,GHSA-2222-3333-4444@0.14.0');
  });

  it('says a newer release is out, once a week, and again for the next one', () => {
    const n = only(
      buildNotices(facts({ release: { latest: '0.15.0', security: [] } })),
      'opa-mcp-update',
    );
    expect(n).toMatchObject({ every: 'week', key: '0.15.0' });
    expect(n.text).toMatch(/^opa-mcp 0\.15\.0 is out; this server is 0\.14\.0\./);
    expect(n.text).toContain('CHANGELOG.md');
    for (const latest of ['0.14.0', '0.13.0', 'nonsense']) {
      expect(buildNotices(facts({ release: { latest, security: [] } })), latest).toEqual([]);
    }
  });

  it('tells each kind of install how to update', () => {
    const how = (install: string): string =>
      only(
        buildNotices(
          facts({ install, release: { latest: '0.15.0', plugin: '0.15.0', security: [] } }),
        ),
        'opa-mcp-update',
      ).text;
    // npx looks the newest release up at each start for a bare package name.
    expect(how('npx')).toContain('To update, restart the client');
    expect(how('npx')).toContain('needs `@orygn/opa-mcp@0.15.0` instead');
    expect(how('dlx')).toContain('`@orygn/opa-mcp@0.15.0`');
    expect(how('plugin')).toContain('claude plugin update opa-mcp@orygn');
    expect(how('docker')).toContain('pull the newer image (orygn/opa-mcp:0.15.0, or :latest)');
    expect(how('mcpb')).toContain('opa-mcp.mcpb');
    expect(how('global')).toContain('npm install -g @orygn/opa-mcp@0.15.0');
    expect(how('local')).toContain('install @orygn/opa-mcp@0.15.0 where it is installed');
    expect(how('source')).not.toContain('To update');
  });

  it('measures a plugin install against the release the plugin pins', () => {
    const plugin = (release: NonNullable<NoticeFacts['release']>) =>
      buildNotices(facts({ install: 'plugin', release }));
    // npm has 0.15.0, the plugin still pins 0.14.0: an update would change nothing.
    expect(plugin({ latest: '0.15.0', plugin: '0.14.0', security: [] })).toEqual([]);
    expect(plugin({ latest: '0.15.0', security: [] })).toEqual([]);
    expect(
      only(plugin({ latest: '0.15.0', plugin: '0.15.0', security: [] }), 'opa-mcp-update').key,
    ).toBe('0.15.0');

    // An advisory the plugin's pin does not fix yet is still named, with what to expect.
    const waiting = only(
      plugin({
        latest: '0.15.0',
        plugin: '0.14.0',
        security: [{ id: 'GHSA-xvjf-xh3r-g38r', fixed: '0.15.0' }],
      }),
      'opa-mcp-security',
    );
    expect(waiting.text).toContain('The plugin moves to 0.15.0 or later shortly after its release');
    const ready = only(
      plugin({
        latest: '0.15.0',
        plugin: '0.15.0',
        security: [{ id: 'GHSA-xvjf-xh3r-g38r', fixed: '0.15.0' }],
      }),
      'opa-mcp-security',
    );
    expect(ready.text).toContain('To update, run `claude plugin update opa-mcp@orygn`');
    // Once the pin carries the fix, the notice says so the same day.
    expect(ready.key).not.toBe(waiting.key);
  });

  it('does not send anyone to a release that does not fix it yet', () => {
    const n = only(
      buildNotices(
        facts({
          version: '0.14.0',
          release: {
            latest: '0.14.1',
            security: [{ id: 'GHSA-xvjf-xh3r-g38r', fixed: '0.15.0' }],
          },
        }),
      ),
      'opa-mcp-security',
    );
    expect(n.text).toContain('The fix is in 0.15.0, which is not out yet.');
    expect(n.text).not.toContain('To update');
  });

  it('holds an advisory to the first version it affects', () => {
    const release = {
      latest: '0.16.0',
      security: [{ id: 'GHSA-xvjf-xh3r-g38r', fixed: '0.16.0', from: '0.15.0' }],
    };
    expect(ids(buildNotices(facts({ release })))).toEqual(['opa-mcp-update']);
    expect(ids(buildNotices(facts({ version: '0.15.2', release })))).toEqual(['opa-mcp-security']);
  });

  it('flags an opa from before 1.0 found on PATH, and points at the bundled copy', () => {
    const n = only(
      buildNotices(
        facts({
          opa: { version: '0.69.0', source: 'path' },
          bundled: { path: '/pkg/opa', version: '1.23.3' },
        }),
      ),
      'opa-version',
    );
    expect(n).toMatchObject({ every: 'day', key: '0.69.0' });
    expect(n.text).toContain('The opa in use is 0.69.0, found on PATH. It predates OPA 1.0');
    expect(n.text).toContain('predates OPA 1.0');
    expect(n.text).toContain('without `import rego.v1` does not parse with it');
    expect(n.text).toMatch(
      /does not parse with it\. It is affected by \d+ published OPA security advisories/,
    );
    expect(n.text).toContain('the most severe GHSA-3286-9922-cjp3 (critical:');
    expect(n.text).toContain('opa-mcp bundles OPA 1.23.3');
    expect(n.text).toContain('remove the old opa from PATH.');
    // npx keeps the bundled copy in a cache folder named for the version,
    // so pointing OPA_BINARY at it would hold the next update back.
    expect(n.text).not.toContain('OPA_BINARY');
    const global = only(
      buildNotices(
        facts({
          install: 'global',
          opa: { version: '0.69.0', source: 'path' },
          bundled: { path: '/pkg/opa', version: '1.23.3' },
        }),
      ),
      'opa-version',
    );
    expect(global.text).toContain('remove the old opa from PATH or set OPA_BINARY to /pkg/opa.');
  });

  it('flags an opa 1.x with advisories, with the way out that fits where it came from', () => {
    const text = (source: string, bundled?: NoticeFacts['bundled']): string =>
      only(
        buildNotices(
          facts({ opa: { version: '1.21.1', source }, ...(bundled ? { bundled } : {}) }),
        ),
        'opa-version',
      ).text;
    expect(text('custom')).toContain('named by OPA_BINARY');
    expect(text('custom')).not.toContain('predates');
    expect(text('custom')).toContain('Point OPA_BINARY at OPA 1.23.3 or later.');
    expect(text('bundled')).toContain('A newer opa-mcp bundles a newer OPA.');
    // A bundled copy no newer than the one in use is no way out.
    expect(text('path', { path: '/pkg/opa', version: '1.21.1' })).toContain(
      'Install OPA 1.23.3 or later',
    );
    expect(text('path')).toContain('Install OPA 1.23.3 or later');
  });

  it('says nothing about an opa without published advisories', () => {
    expect(buildNotices(facts({ opa: { version: '1.23.3', source: 'path' } }))).toEqual([]);
    expect(buildNotices(facts({ opa: { version: 'edge', source: 'path' } }))).toEqual([]);
  });

  it('names what a missing Regal or Conftest leaves out, in the words of the packaging', () => {
    const notices = buildNotices(facts({ regal: null, conftest: null, packaged: 'mcpb' }));
    expect(ids(notices)).toEqual(['regal-missing', 'conftest-missing']);
    expect(notices[0]!.text).toContain('rego_lint, rego_security_audit and rego_fix cannot run');
    expect(notices[0]!.text).toContain('Regal Binary Path');
    expect(notices[1]!.text).toContain(
      'conftest_test, conftest_verify, conftest_pull and conftest_push cannot run',
    );
    expect(notices.every((n) => n.every === 'week')).toBe(true);
    expect(only(buildNotices(facts({ regal: null })), 'regal-missing').text).toContain(
      'REGAL_BINARY',
    );
  });

  it('says nothing about binaries the startup check has not reported yet', () => {
    expect(buildNotices(facts())).toEqual([]);
  });

  it('flags a conftest whose own OPA predates 1.0', () => {
    const n = only(
      buildNotices(facts({ conftest: { version: '0.45.0', opa: '0.59.0' } })),
      'conftest-opa',
    );
    expect(n.text).toContain('conftest 0.45.0 evaluates policies with the OPA it carries, 0.59.0');
    expect(n.text).toContain('does not parse in conftest_test or conftest_verify');
    expect(buildNotices(facts({ conftest: { version: '0.71.1', opa: '1.21.1' } }))).toEqual([]);
    expect(buildNotices(facts({ conftest: { version: '0.71.1' } }))).toEqual([]);
  });

  it('says file tools are off in the words a refused path gets', () => {
    const n = only(
      buildNotices(
        facts({ filesOff: { message: 'File-based tools are disabled: why.', hint: 'Do this.' } }),
      ),
      'files-off',
    );
    expect(n).toMatchObject({
      every: 'week',
      text: 'File-based tools are disabled: why. Do this.',
    });
    // Keyed by what it says, without keeping the words, which can name a folder.
    expect(n.key).toMatch(/^[0-9a-f]{16}$/);
    const other = only(
      buildNotices(
        facts({ filesOff: { message: 'File-based tools are disabled: other.', hint: 'Do this.' } }),
      ),
      'files-off',
    );
    expect(other.key).not.toBe(n.key);
  });

  it('puts the pressing ones first', () => {
    expect(
      ids(
        buildNotices(
          facts({
            version: '0.11.0',
            release: {
              latest: '0.14.0',
              security: [{ id: 'GHSA-xvjf-xh3r-g38r', fixed: '0.12.0' }],
            },
            opa: { version: '0.69.0', source: 'path' },
            regal: null,
            conftest: null,
            filesOff: { message: 'm', hint: 'h' },
          }),
        ),
      ),
    ).toEqual([
      'opa-mcp-security',
      'opa-version',
      'regal-missing',
      'conftest-missing',
      'files-off',
    ]);
  });
});

describe('isDue()', () => {
  const daily: Notice = { id: 'a', key: 'k', every: 'day', text: '' };
  const weekly: Notice = { id: 'b', key: 'k', every: 'week', text: '' };

  it('is due when never shown, or shown saying something else', () => {
    expect(isDue(daily, {}, '2026-12-20')).toBe(true);
    expect(isDue(daily, { 'a|old': '2026-12-20' }, '2026-12-20')).toBe(true);
  });

  it('waits a day, or a week', () => {
    expect(isDue(daily, { 'a|k': '2026-12-20' }, '2026-12-20')).toBe(false);
    expect(isDue(daily, { 'a|k': '2026-12-19' }, '2026-12-20')).toBe(true);
    expect(isDue(weekly, { 'b|k': '2026-12-14' }, '2026-12-20')).toBe(false);
    expect(isDue(weekly, { 'b|k': '2026-12-13' }, '2026-12-20')).toBe(true);
  });
});

describe('takeNotices()', () => {
  let dir: string;
  let file: string;
  const config = { ...baseConfig, allowedPaths: ['/policies'] };
  const regalText = (): string => currentNotices(config).find((t) => t.startsWith('Regal'))!;
  const yes = (): boolean => true;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'opa-mcp-notices-'));
    file = join(dir, 'notices.json');
    noticesTesting.reset(file, true);
    usage.reset();
    noteBinaryVersions({ opa: '1.23.3', regal: null, conftest: '0.71.1', conftestOpa: '1.21.1' });
  });

  afterEach(() => {
    noticesTesting.reset(undefined, false);
    usage.reset();
    rmSync(dir, { recursive: true, force: true });
  });

  it('hands each one out once a day or week, for every copy of the server', () => {
    const day1 = new Date('2026-12-20T10:00:00Z');
    expect(takeNotices(config, yes, day1)).toEqual([regalText()]);
    expect(takeNotices(config, yes, day1)).toEqual([]);
    expect(JSON.parse(readFileSync(file, 'utf8'))).toEqual({
      shown: { 'regal-missing|missing': '2026-12-20' },
    });

    // Another copy of the server: nothing in memory, the same record on disk.
    noticesTesting.reset(file, true);
    expect(takeNotices(config, yes, day1)).toEqual([]);
    expect(takeNotices(config, yes, new Date('2026-12-26T23:00:00Z'))).toEqual([]);
    expect(takeNotices(config, yes, new Date('2026-12-27T00:30:00Z'))).toEqual([regalText()]);
  });

  it('shows one again the same day when what it says changes', () => {
    const day1 = new Date('2026-12-20T10:00:00Z');
    noteBinaryVersions({ opa: '0.69.0', regal: '0.45.0', conftest: '0.71.1' });
    const [first] = takeNotices(config, yes, day1);
    expect(first).toContain('The opa in use is 0.69.0');
    expect(takeNotices(config, yes, day1)).toEqual([]);
    noteBinaryVersions({ opa: '1.21.1', regal: '0.45.0', conftest: '0.71.1' });
    expect(takeNotices(config, yes, day1)[0]).toContain('The opa in use is 1.21.1');
  });

  it('holds them back when the result would not fit, for a later one', () => {
    expect(takeNotices(config, () => false)).toEqual([]);
    expect(takeNotices(config, yes)).toEqual([regalText()]);
  });

  it('keeps the record in memory when it cannot be written, leaving no temporary file', () => {
    writeFileSync(join(dir, 'blocker'), 'a file where a folder would go');
    noticesTesting.reset(join(dir, 'blocker', 'notices.json'), true);
    expect(takeNotices(config, yes)).toEqual([regalText()]);
    expect(takeNotices(config, yes)).toEqual([]);

    // A folder where the record goes: the temporary file is written, the
    // rename fails, and the temporary file is removed.
    mkdirSync(join(dir, 'taken.json'));
    noticesTesting.reset(join(dir, 'taken.json'), true);
    expect(takeNotices(config, yes)).toEqual([regalText()]);
    expect(readdirSync(dir).filter((n) => n.endsWith('.tmp'))).toEqual([]);
  });

  it('keeps each copy of the server its own record when they see different facts', () => {
    const day1 = new Date('2026-12-20T10:00:00Z');
    noteBinaryVersions({ opa: '0.69.0', regal: '0.45.0', conftest: '0.71.1' });
    expect(takeNotices(config, yes, day1)[0]).toContain('0.69.0');
    // Another copy, started with another opa the same day.
    noticesTesting.reset(file, true);
    noteBinaryVersions({ opa: '1.21.1', regal: '0.45.0', conftest: '0.71.1' });
    expect(takeNotices(config, yes, day1)[0]).toContain('1.21.1');
    // Back to the first: its record is still there, untouched by the second.
    noticesTesting.reset(file, true);
    noteBinaryVersions({ opa: '0.69.0', regal: '0.45.0', conftest: '0.71.1' });
    expect(takeNotices(config, yes, day1)).toEqual([]);
  });

  it('forgets a record once it is older than any wait', () => {
    writeFileSync(
      file,
      JSON.stringify({ shown: { 'gone|x': '2026-11-01', 'kept|x': '2026-12-15' } }),
    );
    takeNotices(config, yes, new Date('2026-12-20T10:00:00Z'));
    const shown = (JSON.parse(readFileSync(file, 'utf8')) as { shown: Record<string, string> })
      .shown;
    expect(Object.keys(shown).sort()).toEqual(['kept|x', 'regal-missing|missing']);
  });

  it('is off with OPA_MCP_NO_NOTICES, also in what mcp_server_info lists', () => {
    const off = { ...config, noNotices: true };
    expect(takeNotices(off, yes)).toEqual([]);
    expect(currentNotices(off)).toEqual([]);
    expect(currentNotices(config)).toEqual([regalText()]);
  });

  it('lists the current ones whether or not they were shown lately', () => {
    takeNotices(config, yes);
    expect(currentNotices(config)).toEqual([regalText()]);
  });

  it('says file tools are off when no folder is allowed, unless that was asked for', () => {
    const none = { ...config, allowedPaths: [] };
    expect(currentNotices(none).find((t) => t.startsWith('File-based tools are disabled'))).toMatch(
      /OPA_MCP_ALLOWED_PATHS is not set, and the client does not share its folders/,
    );
    // OPA_MCP_NO_CLIENT_ROOTS=1 with no OPA_MCP_ALLOWED_PATHS turns them off on purpose.
    expect(
      currentNotices({ ...none, ignoreClientRoots: true }).some((t) =>
        t.startsWith('File-based tools are disabled'),
      ),
    ).toBe(false);
  });
});

describe('notices on tool results', () => {
  let dir: string;
  // Names no machine has: mcp_server_info looks for the binaries again.
  const config = {
    ...baseConfig,
    allowedPaths: ['/policies'],
    opaBinary: 'opa-not-here',
    regalBinary: 'regal-not-here',
    conftestBinary: 'conftest-not-here',
  };
  const result = (text: string): { content: Array<{ type: 'text'; text: string }> } => ({
    content: [{ type: 'text', text }],
  });

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'opa-mcp-notices-'));
    noticesTesting.reset(join(dir, 'notices.json'), true);
    usage.reset();
    noteBinaryVersions({ opa: '1.23.3', regal: null, conftest: null });
  });

  afterEach(() => {
    noticesTesting.reset(undefined, false);
    usage.reset();
    rmSync(dir, { recursive: true, force: true });
  });

  it('ride along with the first result, not the next, and mcp_server_info lists them', async () => {
    const server = buildServer(config);
    const [serverSide, clientSide] = InMemoryTransport.createLinkedPair();
    await server.connect(serverSide);
    const client = new Client({ name: 'test', version: '0' });
    await client.connect(clientSide);
    const call = async (name: string, args: Record<string, unknown>) =>
      JSON.parse(
        ((await client.callTool({ name, arguments: args })).content as Array<{ text: string }>)[0]!
          .text,
      ) as { ok: boolean; notices?: string[]; data?: { notices?: string[] } };
    const args = { diagnostics: [{ code: 'rego_unsafe_var_error', message: 'var x is unsafe' }] };

    // mcp_server_info lists them in its data, and does not use them up.
    const info = await call('mcp_server_info', {});
    expect(info.notices).toBeUndefined();
    expect(info.data?.notices).toHaveLength(2);

    const first = await call('rego_suggest_fix', args);
    expect(first.ok).toBe(true);
    expect(first.notices).toEqual(info.data?.notices);
    expect(first.notices![0]).toMatch(/^Regal was not found/);
    expect(first.notices![1]).toMatch(/^Conftest was not found/);
    expect((await call('rego_suggest_fix', args)).notices).toBeUndefined();
    await client.close();
  });

  it('wait for a call the client did not cancel', async () => {
    const server = buildServer(config);
    server.registerTool(
      'rego_slow_probe',
      { description: 'waits to be cancelled', inputSchema: z.object({}) },
      (_args, ctx) =>
        new Promise((resolve) =>
          ctx.mcpReq.signal.addEventListener('abort', () =>
            resolve({ content: [{ type: 'text', text: JSON.stringify({ ok: false }) }] }),
          ),
        ),
    );
    const [serverSide, clientSide] = InMemoryTransport.createLinkedPair();
    await server.connect(serverSide);
    const client = new Client({ name: 'test', version: '0' });
    await client.connect(clientSide);

    const controller = new AbortController();
    const slow = client.callTool(
      { name: 'rego_slow_probe', arguments: {} },
      { signal: controller.signal },
    );
    await new Promise((r) => setTimeout(r, 20));
    controller.abort();
    await expect(slow).rejects.toThrow();
    // Give the server the turn in which the cancelled handler finishes.
    await new Promise((r) => setTimeout(r, 20));

    const next = await client.callTool({
      name: 'rego_suggest_fix',
      arguments: { diagnostics: [{ code: 'rego_unsafe_var_error', message: 'var x is unsafe' }] },
    });
    const envelope = JSON.parse((next.content as Array<{ text: string }>)[0]!.text) as {
      notices?: string[];
    };
    expect(envelope.notices).toHaveLength(2);
    await client.close();
  });

  it('wait for a result with room for them under the response cap', () => {
    const text = JSON.stringify({ ok: true, data: 'x' });
    const tight = result(text);
    withNotices(tight, { ...config, maxResponseBytes: text.length + 20 });
    expect(tight.content[0]!.text).toBe(text);
    const roomy = result(text);
    withNotices(roomy, config);
    expect((JSON.parse(roomy.content[0]!.text) as { notices: string[] }).notices).toHaveLength(2);
  });

  it('leave the rest of the result exactly as it was written', () => {
    // Numbers a double cannot hold, as OPA writes them.
    const text = '{"ok":true,"data":{"id":9007199254740993,"big":1e400,"s":"}"}}';
    const exact = result(text);
    withNotices(exact, config);
    expect(exact.content[0]!.text.startsWith(text.slice(0, -1) + ',"notices":[')).toBe(true);
    expect((JSON.parse(exact.content[0]!.text) as { notices: string[] }).notices).toHaveLength(2);
  });

  it('leave a result that is not an envelope as it is, and keep the crash marker', () => {
    const plain = result('Input validation error: something');
    withNotices(plain, config);
    expect(plain.content[0]!.text).toBe('Input validation error: something');

    const crashed = result(JSON.stringify({ ok: false, error: { code: 'UNKNOWN_ERROR' } }));
    (crashed as unknown as Record<symbol, unknown>)[CRASH_SITE] = 'TypeError@lib/x.js:1';
    const out = withNotices(crashed, config) as Record<symbol, unknown>;
    expect(out).toBe(crashed);
    expect(out[CRASH_SITE]).toBe('TypeError@lib/x.js:1');
    expect(JSON.parse(crashed.content[0]!.text)).toHaveProperty('notices');
  });
});
