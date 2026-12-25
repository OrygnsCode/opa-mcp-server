import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { chmod, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  baseConfig,
  callTool,
  fixturePath,
  makeServer,
  spawnFailure,
  spawnSuccess,
  spawnUnreachable,
} from './_helpers.js';

vi.mock('../../../src/lib/subprocess.js', () => ({
  runBinary: vi.fn(),
}));

import { runBinary } from '../../../src/lib/subprocess.js';
import {
  parseFmtListOutput,
  registerRegoFormatWrite,
  type RegoFormatWriteOutput,
} from '../../../src/tools/helpers/format-write.js';

const mockRun = vi.mocked(runBinary);
const okSpawn = {
  exitCode: 0,
  stdout: '',
  stderr: '',
  timedOut: false,
  aborted: false,
  durationMs: 1,
};

beforeEach(() => {
  mockRun.mockReset();
  mockRun.mockResolvedValue({ ...okSpawn });
});

afterEach(() => {
  vi.restoreAllMocks();
});

// ─── parseFmtListOutput unit tests ───────────────────────────────────────────

describe('parseFmtListOutput()', () => {
  it('returns empty array for empty stdout', () => {
    expect(parseFmtListOutput('')).toHaveLength(0);
    expect(parseFmtListOutput('  \n  ')).toHaveLength(0);
  });

  it('parses a single path', () => {
    const result = parseFmtListOutput('/abs/policies/rbac.rego\n');
    expect(result).toEqual(['/abs/policies/rbac.rego']);
  });

  it('parses multiple paths', () => {
    const result = parseFmtListOutput('/abs/a.rego\n/abs/b.rego\n/abs/c.rego');
    expect(result).toHaveLength(3);
    expect(result[0]).toBe('/abs/a.rego');
    expect(result[2]).toBe('/abs/c.rego');
  });

  it('strips surrounding whitespace from each line', () => {
    const result = parseFmtListOutput('  /abs/policy.rego  \n');
    expect(result[0]).toBe('/abs/policy.rego');
  });

  it('ignores blank lines between entries', () => {
    const result = parseFmtListOutput('/abs/a.rego\n\n/abs/b.rego\n');
    expect(result).toHaveLength(2);
  });
});

// ─── rego_format_write tool tests ────────────────────────────────────────────

describe('rego_format_write tool', () => {
  it('rejects v0Compatible together with v1Compatible before running opa', async () => {
    const server = makeServer();
    registerRegoFormatWrite(server, baseConfig);
    const env = await callTool(server, 'rego_format_write', {
      paths: [fixturePath('policies', 'valid')],
      v0Compatible: true,
      v1Compatible: true,
    });
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(mockRun).not.toHaveBeenCalled();
  });

  it('returns empty formattedFiles and formattedCount 0 when no files need formatting', async () => {
    // fmtList returns empty stdout (all files already canonical)
    mockRun.mockResolvedValueOnce({ ...okSpawn, stdout: '' });
    const server = makeServer();
    registerRegoFormatWrite(server, baseConfig);
    const env = await callTool<RegoFormatWriteOutput>(server, 'rego_format_write', {
      paths: [fixturePath('policies', 'valid')],
    });
    expect(env.ok).toBe(true);
    expect(env.data?.formattedCount).toBe(0);
    expect(env.data?.formattedFiles).toHaveLength(0);
    expect(env.data?.dryRun).toBe(false);
    // Only fmtList called -- fmtWrite skipped when nothing to do
    expect(mockRun).toHaveBeenCalledTimes(1);
  });

  /** Two unformatted files in a folder of their own, and an `opa` that formats them so. */
  async function project(format: (source: string) => string): Promise<{ root: string; a: string }> {
    const root = await mkdtemp(join(tmpdir(), 'orygn-fmt-'));
    const [a, b] = [join(root, 'a.rego'), join(root, 'b.rego')];
    await writeFile(a, 'package  a\n');
    await writeFile(b, 'package  b\n');
    mockRun.mockImplementation(async (_binary, { args }) => {
      if (args.includes('--list')) return spawnSuccess(`${a}\n${b}\n`);
      const text = await readFile(args.at(-1)!, 'utf8').catch(() => '');
      if (args[0] === 'fmt') return spawnSuccess(format(text));
      const name = /package\s+(\w+)/.exec(text)?.[1];
      return spawnSuccess(JSON.stringify({ package: { path: [{ value: name }] } }));
    });
    return { root, a };
  }
  const write = (root: string) => {
    const server = makeServer();
    registerRegoFormatWrite(server, { ...baseConfig, allowedPaths: [root] });
    return callTool<RegoFormatWriteOutput>(server, 'rego_format_write', { paths: [root] });
  };

  it('writes each file as opa formats it', async () => {
    const { root, a } = await project((source) => source.replace('  ', ' '));
    try {
      const env = await write(root);
      expect(env.data).toMatchObject({ formattedCount: 2, dryRun: false });
      expect(env.data?.formattedFiles).toContain(a);
      expect(await readFile(a, 'utf8')).toBe('package a\n');
      expect(await readFile(join(root, 'b.rego'), 'utf8')).toBe('package b\n');
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it.each([
    ['another policy', 'package c\n'],
    ['nothing', ''],
  ])('writes no file when opa gives %s for one', async (_, given) => {
    const { root, a } = await project((source) =>
      source.includes('b') ? given : source.replace('  ', ' '),
    );
    try {
      const env = await write(root);
      expect(env.error?.message).toContain(`would change what ${join(root, 'b.rego')} says`);
      expect(await readFile(a, 'utf8')).toBe('package  a\n');
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('echoes dryRun: true and does NOT call fmtWrite', async () => {
    const changedPath = fixturePath('policies', 'valid', 'rbac.rego');
    mockRun.mockResolvedValueOnce({ ...okSpawn, stdout: changedPath + '\n' });
    const server = makeServer();
    registerRegoFormatWrite(server, baseConfig);
    const env = await callTool<RegoFormatWriteOutput>(server, 'rego_format_write', {
      paths: [fixturePath('policies', 'valid')],
      dryRun: true,
    });
    expect(env.ok).toBe(true);
    expect(env.data?.dryRun).toBe(true);
    expect(env.data?.formattedCount).toBe(1);
    // Only one call (fmtList) -- fmtWrite must not be called in dryRun
    expect(mockRun).toHaveBeenCalledTimes(1);
  });

  it('returns INVALID_REGO when fmtList exits non-zero (parse error)', async () => {
    mockRun.mockResolvedValueOnce({
      ...okSpawn,
      exitCode: 2,
      stderr: 'failed to format: 1 error occurred: bad.rego:1: rego_parse_error: ...',
    });
    const server = makeServer();
    registerRegoFormatWrite(server, baseConfig);
    const env = await callTool(server, 'rego_format_write', {
      paths: [fixturePath('policies', 'valid')],
    });
    expect(env.ok).toBe(false);
    expect((env as { error: { code: string } }).error.code).toBe('INVALID_REGO');
    // fmtWrite must NOT be called after a list failure
    expect(mockRun).toHaveBeenCalledTimes(1);
  });

  it('writes no file when one cannot be written, and says which', async () => {
    const { root, a } = await project((source) => source.replace('  ', ' '));
    try {
      await chmod(join(root, 'b.rego'), 0o444);
      const env = await write(root);
      // An administrator may write it all the same.
      if (env.ok) return;
      expect(env.error?.code).toBe('PATH_NOT_WRITABLE');
      expect(env.error?.message).toContain('b.rego');
      expect(await readFile(a, 'utf8')).toBe('package  a\n');
    } finally {
      await chmod(join(root, 'b.rego'), 0o644);
      await rm(root, { recursive: true, force: true });
    }
  });

  it('returns OPA_NOT_FOUND when the binary is unreachable', async () => {
    mockRun.mockResolvedValueOnce(spawnUnreachable());
    const server = makeServer();
    registerRegoFormatWrite(server, baseConfig);
    const env = await callTool(server, 'rego_format_write', {
      paths: [fixturePath('policies', 'valid')],
    });
    expect(env.ok).toBe(false);
    expect((env as { error: { code: string } }).error.code).toBe('OPA_BINARY_NOT_FOUND');
  });

  it('returns PATH_NOT_ALLOWED for paths outside allowed roots', async () => {
    const server = makeServer();
    registerRegoFormatWrite(server, baseConfig);
    const env = await callTool(server, 'rego_format_write', {
      paths: ['/etc/passwd'],
    });
    expect(env.ok).toBe(false);
    expect((env as { error: { code: string } }).error.code).toBe('PATH_NOT_ALLOWED');
    // No subprocess call should happen for disallowed paths
    expect(mockRun).not.toHaveBeenCalled();
  });

  it('previews a dry run inside a .git folder, since it writes nothing', async () => {
    const root = await mkdtemp(join(tmpdir(), 'orygn-fmt-dry-'));
    try {
      await mkdir(join(root, '.git'));
      await writeFile(join(root, '.git', 'x.rego'), 'package x\n');
      mockRun.mockResolvedValueOnce(spawnSuccess(''));
      const server = makeServer();
      registerRegoFormatWrite(server, { ...baseConfig, allowedPaths: [root] });
      const dryRun = await callTool(server, 'rego_format_write', {
        paths: [join(root, '.git', 'x.rego')],
        dryRun: true,
      });
      expect(dryRun.error?.message ?? '').not.toMatch(/does not write inside/);
      expect(mockRun).toHaveBeenCalled();
      const write = await callTool(server, 'rego_format_write', {
        paths: [join(root, '.git', 'x.rego')],
      });
      expect(write.error?.message).toMatch(/does not write inside \.git/);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('does not write inside a .git folder', async () => {
    const server = makeServer();
    registerRegoFormatWrite(server, baseConfig);
    const env = await callTool(server, 'rego_format_write', {
      paths: [fixturePath('.git', 'hooks', 'x.rego')],
    });
    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
    expect(env.error?.message).toMatch(/does not write inside \.git/);
    expect(mockRun).not.toHaveBeenCalled();
  });

  // What opa 1.23 prints for each, abridged.
  const READ_AS_V0 =
    'failed to format Rego source file: p.rego:3: rego_parse_error: var cannot be used for rule name (hint: `import future.keywords.if` for `p if { ... }` rules)';
  const READ_AS_V1 =
    'failed to format Rego source file: p.rego:3: rego_parse_error: `if` keyword is required before rule body';

  it.each([
    [{ regoV1: true }, READ_AS_V0, /`v1Compatible: true` with it/],
    [{ v0Compatible: true }, READ_AS_V0, /Leave out `v0Compatible`/],
    [{}, READ_AS_V1, /v0Compatible: true/],
    [{ regoV1: true, v1Compatible: true }, READ_AS_V1, /v0Compatible: true/],
    [{ regoV1: true }, 'p.rego:3: rego_parse_error: unexpected eof token', undefined],
    [{}, 'p.rego:3: rego_parse_error: unexpected eof token', undefined],
  ])('says which flag to change when %j does not parse', async (flags, stderr, hint) => {
    mockRun.mockResolvedValueOnce(spawnFailure(2, stderr));
    const server = makeServer();
    registerRegoFormatWrite(server, baseConfig);
    const env = await callTool(server, 'rego_format_write', {
      paths: [fixturePath('policies', 'valid')],
      ...flags,
    });
    expect(env.error?.code).toBe('INVALID_REGO');
    if (hint) expect(env.error?.hint).toMatch(hint);
    else expect(env.error?.hint).toBeUndefined();
  });

  it('stops before a file it may not write, in a folder it may', async () => {
    const root = await mkdtemp(join(tmpdir(), 'orygn-fmt-held-'));
    try {
      const held = join(root, '.claude', 'skills', 's.rego');
      await mkdir(join(root, '.claude', 'skills'), { recursive: true });
      await writeFile(held, 'package  s\n');
      await writeFile(join(root, 'p.rego'), 'package  p\n');
      const server = makeServer();
      registerRegoFormatWrite(server, { ...baseConfig, allowedPaths: [root] });
      mockRun.mockResolvedValue(spawnSuccess(`${join(root, 'p.rego')}\n${held}\n`));
      const env = await callTool(server, 'rego_format_write', { paths: [root] });
      expect(env.error?.message).toContain('.claude');
      expect(mockRun).toHaveBeenCalledTimes(1);
      // One that is formatted already does not stand in the way.
      mockRun.mockReset();
      mockRun.mockImplementation((_binary, { args }) =>
        Promise.resolve(
          spawnSuccess(args.includes('--list') ? `${join(root, 'p.rego')}\n` : 'package p\n'),
        ),
      );
      expect((await callTool(server, 'rego_format_write', { paths: [root] })).ok).toBe(true);
      expect(await readFile(join(root, 'p.rego'), 'utf8')).toBe('package p\n');
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('says so when there was nothing to format', async () => {
    const root = await mkdtemp(join(tmpdir(), 'orygn-fmt-none-'));
    try {
      await writeFile(join(root, 'policy.txt'), 'package x\n');
      mockRun.mockResolvedValue(spawnSuccess(''));
      const server = makeServer();
      registerRegoFormatWrite(server, { ...baseConfig, allowedPaths: [root] });
      const env = await callTool(server, 'rego_format_write', { paths: [root], dryRun: true });
      expect(env.warnings?.[0]).toMatch(/no \.rego file/);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});
