import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import type { Config } from '../../../src/config.js';
import { RegalCli } from '../../../src/lib/regal-cli.js';

vi.mock('../../../src/lib/subprocess.js', () => ({
  runBinary: vi.fn(),
}));

import { runBinary } from '../../../src/lib/subprocess.js';

const mockRun = vi.mocked(runBinary);

const baseConfig: Config = {
  opaUrl: 'http://localhost:8181',
  opaBinary: 'opa',
  regalBinary: 'regal',
  conftestBinary: 'conftest',
  subprocessTimeoutMs: 30_000,
  httpTimeoutMs: 15_000,
  allowedPaths: [],
  logFile: '/tmp/test.log',
  logLevel: 'error',
  maxResponseBytes: 100_000,
  maxSubprocessBytes: 32 * 1024 * 1024,
};

const okSpawn = {
  exitCode: 0,
  stdout: '',
  stderr: '',
  timedOut: false,
  aborted: false,
  durationMs: 1,
};

describe('RegalCli', () => {
  let regal: RegalCli;

  beforeEach(() => {
    mockRun.mockReset();
    mockRun.mockResolvedValue(okSpawn);
    regal = new RegalCli(baseConfig);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  describe('version()', () => {
    it('parses a "Version:" line', async () => {
      mockRun.mockResolvedValueOnce({ ...okSpawn, stdout: 'Version: 0.30.0\nGo: ...' });
      expect(await regal.version()).toBe('0.30.0');
    });

    it('falls back to a bare semver match', async () => {
      mockRun.mockResolvedValueOnce({ ...okSpawn, stdout: 'regal v0.30.0' });
      expect(await regal.version()).toBe('0.30.0');
    });

    it('returns null when the binary is unreachable', async () => {
      mockRun.mockResolvedValueOnce({ ...okSpawn, exitCode: 1 });
      expect(await regal.version()).toBeNull();
    });
  });

  describe('lint()', () => {
    it('passes paths through directly', async () => {
      await regal.lint({ paths: ['/abs/policies'] });
      const args = mockRun.mock.calls[0]![1].args;
      expect(args.slice(0, 3)).toEqual(['lint', '--format=json', '--no-color']);
      expect(args[args.length - 1]).toBe('/abs/policies');
    });

    it('writes inline source to a temp file and lints it', async () => {
      await regal.lint({ source: 'package x' });
      const args = mockRun.mock.calls[0]![1].args;
      expect(args[args.length - 1]).toMatch(/orygn-regal-mcp-[^/\\]+[/\\]input\.rego$/);
    });

    it('throws when neither source nor paths are provided', async () => {
      await expect(regal.lint({})).rejects.toThrow(/either source or at least one path/);
    });

    it('emits per-rule and per-category enable/disable flags', async () => {
      await regal.lint({
        paths: ['/abs/p'],
        disable: ['print-or-trace-call'],
        disableCategory: ['style'],
        enable: ['no-defined-rule-not-used'],
        enableCategory: ['idiomatic'],
      });
      const args = mockRun.mock.calls[0]![1].args;
      expect(args).toContain('--disable');
      expect(args).toContain('print-or-trace-call');
      expect(args).toContain('--disable-category');
      expect(args).toContain('style');
      expect(args).toContain('--enable');
      expect(args).toContain('no-defined-rule-not-used');
      expect(args).toContain('--enable-category');
      expect(args).toContain('idiomatic');
    });

    it('emits --disable-all and --enable-all when set', async () => {
      await regal.lint({ paths: ['/abs/p'], disableAll: true, enableAll: true });
      const args = mockRun.mock.calls[0]![1].args;
      expect(args).toContain('--disable-all');
      expect(args).toContain('--enable-all');
    });

    it('auto-disables directory-package-mismatch when source is inline', async () => {
      await regal.lint({ source: 'package x' });
      const args = mockRun.mock.calls[0]![1].args;
      const disabledRules = args
        .map((a, i) => (a === '--disable' ? args[i + 1] : null))
        .filter((r): r is string => r !== null);
      expect(disabledRules).toContain('directory-package-mismatch');
    });

    it('does NOT auto-disable directory-package-mismatch when paths are used', async () => {
      await regal.lint({ paths: ['/abs/p'] });
      const args = mockRun.mock.calls[0]![1].args;
      const disabledRules = args
        .map((a, i) => (a === '--disable' ? args[i + 1] : null))
        .filter((r): r is string => r !== null);
      expect(disabledRules).not.toContain('directory-package-mismatch');
    });

    it('respects an explicit enable for directory-package-mismatch on inline source', async () => {
      await regal.lint({ source: 'package x', enable: ['directory-package-mismatch'] });
      const args = mockRun.mock.calls[0]![1].args;
      const disabledRules = args
        .map((a, i) => (a === '--disable' ? args[i + 1] : null))
        .filter((r): r is string => r !== null);
      const enabledRules = args
        .map((a, i) => (a === '--enable' ? args[i + 1] : null))
        .filter((r): r is string => r !== null);
      expect(disabledRules).not.toContain('directory-package-mismatch');
      expect(enabledRules).toContain('directory-package-mismatch');
    });

    it('does not double-emit --disable when caller already disabled the rule', async () => {
      await regal.lint({ source: 'package x', disable: ['directory-package-mismatch'] });
      const args = mockRun.mock.calls[0]![1].args;
      const occurrences = args.filter((a) => a === 'directory-package-mismatch').length;
      expect(occurrences).toBe(1);
    });

    it('emits --config-file, --fail-level, and --ignore-files when set', async () => {
      await regal.lint({
        paths: ['/abs/p'],
        configFile: '/abs/.regal.yaml',
        failLevel: 'warning',
        ignoreFiles: ['vendor/**', '*.test.rego'],
      });
      const args = mockRun.mock.calls[0]![1].args;
      expect(args).toContain('--config-file');
      expect(args).toContain('/abs/.regal.yaml');
      expect(args).toContain('--fail-level');
      expect(args).toContain('warning');
      const ignoreCount = args.filter((a) => a === '--ignore-files').length;
      expect(ignoreCount).toBe(2);
    });
  });

  describe('previewFix()', () => {
    it('only ever previews', async () => {
      await regal.previewFix({ paths: ['/abs/policy.rego'] });
      const args = mockRun.mock.calls[0]![1].args;
      expect(args.slice(0, 4)).toEqual(['fix', '--no-color', '--dry-run', '--verbose']);
      expect(args.at(-1)).toBe('/abs/policy.rego');
    });

    it('passes the rule, category, conflict and configuration choices on', async () => {
      await regal.previewFix({
        paths: ['/abs/p'],
        disable: ['directory-package-mismatch'],
        enable: ['opa-fmt'],
        disableCategory: ['style'],
        enableCategory: ['imports'],
        onConflict: 'rename',
        configFile: '/abs/.regal.yaml',
      });
      expect(mockRun.mock.calls[0]![1].args.slice(4, -1)).toEqual([
        ...['--on-conflict', 'rename', '--config-file', '/abs/.regal.yaml'],
        ...['--disable', 'directory-package-mismatch', '--enable', 'opa-fmt'],
        ...['--disable-category', 'style', '--enable-category', 'imports'],
      ]);
    });

    it('throws when paths is empty', async () => {
      await expect(regal.previewFix({ paths: [] })).rejects.toThrow(/at least one path/);
    });

    describe('Regal 0.45.0 panicking without a configuration', () => {
      const panicked = {
        ...okSpawn,
        exitCode: 2,
        stderr:
          'panic: runtime error: invalid memory address or nil pointer dereference\n' +
          '[signal 0xc0000005 code=0x0 addr=0x48 pc=0x7ff68360b34e]\n\n' +
          'goroutine 1 [running]:\n' +
          'github.com/open-policy-agent/regal/cmd.fix({0x2b9d478921c0, 0x1, 0x4}, 0x2b9d47ba46c0)\n',
      };

      it('runs once more with an empty configuration, removed afterwards', async () => {
        let configPath = '';
        let configText = '';
        mockRun.mockResolvedValueOnce(panicked).mockImplementationOnce((_bin, opts) => {
          configPath = opts.args[opts.args.indexOf('--config-file') + 1]!;
          configText = readFileSync(configPath, 'utf8');
          return Promise.resolve({ ...okSpawn, stdout: 'No fixes to apply.\n' });
        });
        const result = await regal.previewFix({
          paths: ['/abs/policy.rego'],
          disable: ['opa-fmt'],
        });
        expect(result.stdout).toBe('No fixes to apply.\n');
        const [first, second] = [mockRun.mock.calls[0]![1], mockRun.mock.calls[1]![1]];
        expect(second.args.filter((a) => a !== '--config-file' && a !== configPath)).toEqual(
          first.args,
        );
        expect(second.cwd).toBe(first.cwd);
        // Alone in its own directory, which Regal searches for manifests.
        expect(basename(dirname(configPath))).toMatch(/^orygn-regal-config-/);
        expect(configText).toBe('rules: {}\n');
        expect(existsSync(dirname(configPath))).toBe(false);
      });

      it.each([
        ['the caller named a configuration', panicked, '/abs/config.yaml'],
        ['another exit code', { ...panicked, exitCode: 1 }, undefined],
        ['an ordinary failure', { ...okSpawn, exitCode: 2, stderr: 'some error\n' }, undefined],
        ['a cancelled call', { ...panicked, aborted: true }, undefined],
      ])('does not run again on %s', async (_name, failure, configFile) => {
        mockRun.mockResolvedValueOnce(failure);
        const result = await regal.previewFix({ paths: ['/abs/policy.rego'], configFile });
        expect(result.stderr).toBe(failure.stderr);
        expect(mockRun).toHaveBeenCalledTimes(1);
      });
    });
  });

  describe('a target inside a Regal project', () => {
    let root: string;
    beforeEach(() => {
      root = mkdtempSync(join(tmpdir(), 'orygn-regal-proj-'));
      mkdirSync(join(root, 'policy'));
      writeFileSync(join(root, 'policy', 'p.rego'), 'package p\n');
      writeFileSync(join(root, '.regal.yaml'), 'ignore:\n  files:\n    - vendor/\n');
    });
    afterEach(() => rmSync(root, { recursive: true, force: true }));

    it('is linted from the project root by its relative path', async () => {
      const result = await regal.lint({ paths: [join(root, 'policy')] });
      const { args, cwd } = mockRun.mock.calls[0]![1];
      expect(cwd).toBe(root);
      expect(args.at(-1)).toBe('policy');
      expect(result.base).toBe(root);
    });

    it('keeps the project ignore list next to ignoreFiles', async () => {
      const value = { readable: true, project: ['vendor/'], ignored: [] };
      mockRun.mockResolvedValueOnce({
        ...okSpawn,
        stdout: JSON.stringify({ result: [{ expressions: [{ value }] }] }),
      });
      await regal.lint({ paths: [join(root, 'policy')], ignoreFiles: ['*_gen.rego'] });
      const [opa, lint] = mockRun.mock.calls;
      expect(opa![0]).toBe('opa');
      expect(lint![1].args.join(' ')).toContain(
        '--ignore-files vendor/ --ignore-files *_gen.rego policy',
      );
    });

    it('says when that list could not be read', async () => {
      mockRun.mockResolvedValueOnce({ ...okSpawn, exitCode: null, stderr: 'spawn opa ENOENT' });
      const result = await regal.lint({ paths: [root], ignoreFiles: ['x.rego'] });
      expect(result.projectIgnoreUnread).toBe(true);
      expect(mockRun.mock.calls[1]![1].args.join(' ')).toContain('--ignore-files x.rego .');
    });
  });

  describe('run()', () => {
    it('uses the configured regal binary', async () => {
      const customRegal = new RegalCli({ ...baseConfig, regalBinary: '/custom/regal' });
      await customRegal.run(['version']);
      expect(mockRun).toHaveBeenCalledWith(
        '/custom/regal',
        expect.objectContaining({ args: ['version'] }),
      );
    });
  });
});
