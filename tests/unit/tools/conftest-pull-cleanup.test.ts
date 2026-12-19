/**
 * conftest_pull when the staging folder cannot be removed: the rest of the
 * download was never checked, so the tool must say where it is rather than
 * report a clean pull.
 */
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { baseConfig, callTool, makeServer, spawnFailure, spawnSuccess } from './_helpers.js';

vi.mock('../../../src/lib/subprocess.js', () => ({ runBinary: vi.fn() }));
vi.mock('../../../src/tools/conftest/_pull-stage.js', async (importOriginal) => {
  const actual = await importOriginal<typeof PullStage>();
  return {
    ...actual,
    removeStaging: vi.fn(() =>
      Promise.reject(Object.assign(new Error('EACCES'), { code: 'EACCES' })),
    ),
  };
});

import type * as PullStage from '../../../src/tools/conftest/_pull-stage.js';
import { runBinary } from '../../../src/lib/subprocess.js';
import { registerConftestTools } from '../../../src/tools/conftest/index.js';

const mockRun = vi.mocked(runBinary);

let work: string;
beforeEach(async () => {
  mockRun.mockReset();
  work = await mkdtemp(join(tmpdir(), 'orygn-pull-cleanup-'));
});
afterEach(async () => {
  await rm(work, { recursive: true, force: true });
});

async function pull() {
  const server = makeServer();
  registerConftestTools(server, { ...baseConfig, allowedPaths: [work] });
  return callTool(server, 'conftest_pull', {
    url: 'oci://ghcr.io/org/p:1',
    policy: join(work, 'policy'),
  });
}

describe('conftest_pull with a staging folder it cannot remove', () => {
  it('reports the leftover folder instead of a clean pull', async () => {
    mockRun.mockImplementationOnce(async (_bin, opts) => {
      const dir = join(opts.cwd!, opts.args[opts.args.indexOf('--policy') + 1]!);
      await mkdir(dir, { recursive: true });
      await writeFile(join(dir, 'deny.rego'), 'package main\n');
      return spawnSuccess('');
    });
    const env = await pull();
    expect(env.ok).toBe(false);
    expect(env.error?.message).toMatch(/pulled into .*could not be removed \(EACCES\)/);
    expect(env.error?.message).toMatch(/opa-mcp-pull-/);
  });

  it('adds the leftover folder to an error that was thrown', async () => {
    mockRun.mockRejectedValueOnce(new Error('spawn exploded'));
    const env = await pull();
    expect(env.error?.code).toBe('UNKNOWN_ERROR');
    expect(env.error?.message).toMatch(/spawn exploded.*could not be removed/s);
  });

  it('adds the leftover folder to an error it already returns', async () => {
    mockRun.mockResolvedValueOnce(spawnFailure(1, 'unauthorized'));
    const env = await pull();
    expect(env.error?.code).toBe('UNKNOWN_ERROR');
    expect(env.error?.message).toMatch(/unauthorized.*could not be removed/s);
  });
});
