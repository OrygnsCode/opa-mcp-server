import { existsSync, readFileSync } from 'node:fs';
import { basename, dirname } from 'node:path';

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

  describe('fix()', () => {
    it('passes paths as positional args with --no-color', async () => {
      await regal.fix({ paths: ['/abs/policy.rego'] });
      const args = mockRun.mock.calls[0]![1].args;
      expect(args[0]).toBe('fix');
      expect(args).toContain('--no-color');
      expect(args[args.length - 1]).toBe('/abs/policy.rego');
    });

    it('adds --dry-run when dryRun is true', async () => {
      await regal.fix({ paths: ['/abs/policy.rego'], dryRun: true });
      expect(mockRun.mock.calls[0]![1].args).toContain('--dry-run');
    });

    it('adds --force when force is true and regal still has its git check', async () => {
      mockRun.mockResolvedValueOnce({ ...okSpawn, stdout: 'Version: 0.40.0\n' });
      await regal.fix({ paths: ['/abs/policy.rego'], force: true });
      expect(mockRun.mock.calls[0]![1].args).toEqual(['version']);
      expect(mockRun.mock.calls[1]![1].args).toContain('--force');
    });

    it('drops --force on regal 0.41 and later, which removed the git check', async () => {
      mockRun.mockResolvedValueOnce({ ...okSpawn, stdout: 'Version:       0.41.0\n' });
      await regal.fix({ paths: ['/abs/policy.rego'], force: true });
      expect(mockRun.mock.calls[1]![1].args).not.toContain('--force');
    });

    it('sends --force when the regal version cannot be read', async () => {
      mockRun.mockResolvedValueOnce({ ...okSpawn, exitCode: 1, stdout: '' });
      await regal.fix({ paths: ['/abs/policy.rego'], force: true });
      expect(mockRun.mock.calls[1]![1].args).toContain('--force');
    });

    it('sends --force when the regal version is not a number', async () => {
      // A build without version information prints a placeholder there.
      mockRun.mockResolvedValueOnce({ ...okSpawn, stdout: 'Version: unknown\n' });
      await regal.fix({ paths: ['/abs/policy.rego'], force: true });
      expect(mockRun.mock.calls[1]![1].args).toContain('--force');
    });

    it('omits --dry-run and --force when not set', async () => {
      await regal.fix({ paths: ['/abs/policy.rego'] });
      const args = mockRun.mock.calls[0]![1].args;
      expect(args).not.toContain('--dry-run');
      expect(args).not.toContain('--force');
    });

    it('emits per-rule disable and enable flags', async () => {
      await regal.fix({
        paths: ['/abs/p'],
        disable: ['directory-package-mismatch'],
        enable: ['opa-fmt'],
      });
      const args = mockRun.mock.calls[0]![1].args;
      expect(args).toContain('--disable');
      expect(args).toContain('directory-package-mismatch');
      expect(args).toContain('--enable');
      expect(args).toContain('opa-fmt');
    });

    it('emits --config-file and --ignore-files when set', async () => {
      await regal.fix({
        paths: ['/abs/p'],
        configFile: '/abs/.regal.yaml',
        ignoreFiles: ['vendor/**'],
      });
      const args = mockRun.mock.calls[0]![1].args;
      expect(args).toContain('--config-file');
      expect(args).toContain('/abs/.regal.yaml');
      expect(args).toContain('--ignore-files');
      expect(args).toContain('vendor/**');
    });

    it('throws when paths is empty', async () => {
      await expect(regal.fix({ paths: [] })).rejects.toThrow(/at least one path/);
    });

    describe('Regal 0.45.0 panicking without a configuration', () => {
      // What regal 0.45.0 prints, abridged, when no Regal configuration is found.
      const panicked = {
        ...okSpawn,
        exitCode: 2,
        stderr:
          'panic: runtime error: invalid memory address or nil pointer dereference\n' +
          '[signal 0xc0000005 code=0x0 addr=0x48 pc=0x7ff68360b34e]\n\n' +
          'goroutine 1 [running]:\n' +
          'github.com/open-policy-agent/regal/cmd.fix({0x2b9d478921c0, 0x1, 0x4}, 0x2b9d47ba46c0)\n' +
          '\t/home/runner/work/regal/regal/cmd/fix.go:176 +0x128e\n',
      };

      it('runs again with an empty configuration and returns that run', async () => {
        let configPath = '';
        let configText = '';
        const fixed = { ...okSpawn, stdout: '1 fix to apply:\n' };
        mockRun.mockResolvedValueOnce(panicked).mockImplementationOnce((_bin, opts) => {
          const i = opts.args.indexOf('--config-file');
          configPath = opts.args[i + 1]!;
          configText = readFileSync(configPath, 'utf8');
          return Promise.resolve(fixed);
        });

        const result = await regal.fix({
          paths: ['/abs/policy.rego'],
          dryRun: true,
          disable: ['opa-fmt'],
        });

        expect(result).toBe(fixed);
        expect(mockRun).toHaveBeenCalledTimes(2);
        const [first, second] = [mockRun.mock.calls[0]![1], mockRun.mock.calls[1]![1]];
        expect(first.args).not.toContain('--config-file');
        // The same run otherwise, in the same directory.
        expect(second.args.filter((a) => a !== '--config-file' && a !== configPath)).toEqual(
          first.args,
        );
        expect(second.cwd).toBe(first.cwd);
        expect(second.args[second.args.length - 1]).toBe('/abs/policy.rego');
        // Alone in its own directory, which Regal searches for manifests.
        expect(basename(configPath)).toBe('config.yaml');
        expect(basename(dirname(configPath))).toMatch(/^orygn-regal-config-/);
        expect(configText).toBe('rules: {}\n');
        // Removed once the run is over.
        expect(existsSync(dirname(configPath))).toBe(false);
      });

      it('removes the empty configuration when the second run throws', async () => {
        let configPath = '';
        mockRun.mockResolvedValueOnce(panicked).mockImplementationOnce((_bin, opts) => {
          configPath = opts.args[opts.args.indexOf('--config-file') + 1]!;
          return Promise.reject(new Error('spawn failed'));
        });
        await expect(regal.fix({ paths: ['/abs/policy.rego'] })).rejects.toThrow(/spawn failed/);
        expect(configPath).not.toBe('');
        expect(existsSync(dirname(configPath))).toBe(false);
      });

      it('keeps --force on both runs when it is sent', async () => {
        mockRun
          .mockResolvedValueOnce({ ...okSpawn, stdout: 'Version: 0.40.0\n' })
          .mockResolvedValueOnce(panicked)
          .mockResolvedValueOnce(okSpawn);
        await regal.fix({ paths: ['/abs/policy.rego'], force: true });
        // The version is read once.
        expect(mockRun).toHaveBeenCalledTimes(3);
        expect(mockRun.mock.calls[1]![1].args).toContain('--force');
        expect(mockRun.mock.calls[2]![1].args).toContain('--force');
      });

      it('does not run again when the caller named a configuration', async () => {
        mockRun.mockResolvedValueOnce(panicked);
        const result = await regal.fix({
          paths: ['/abs/policy.rego'],
          configFile: '/abs/.regal/config.yaml',
        });
        expect(result).toBe(panicked);
        expect(mockRun).toHaveBeenCalledTimes(1);
      });

      it.each([
        ['another exit code', { ...panicked, exitCode: 1 }],
        [
          'a panic elsewhere in regal',
          { ...panicked, stderr: panicked.stderr.replace('cmd.fix(', 'cmd.lint(') },
        ],
        [
          'a different panic',
          { ...panicked, stderr: panicked.stderr.replace('nil pointer', 'index out of range') },
        ],
        ['a time-out', { ...panicked, timedOut: true }],
        ['a cancelled call', { ...panicked, aborted: true }],
        ['an ordinary failure', { ...okSpawn, exitCode: 2, stderr: 'some error\n' }],
      ])('does not run again on %s', async (_name, failure) => {
        mockRun.mockResolvedValueOnce(failure);
        const result = await regal.fix({ paths: ['/abs/policy.rego'] });
        expect(result).toBe(failure);
        expect(mockRun).toHaveBeenCalledTimes(1);
      });

      it('runs again when Regal printed something before the panic', async () => {
        const warned = { ...panicked, stderr: `some warning${'\n'}${panicked.stderr}` };
        mockRun.mockResolvedValueOnce(warned).mockResolvedValueOnce(okSpawn);
        await regal.fix({ paths: ['/abs/policy.rego'] });
        expect(mockRun).toHaveBeenCalledTimes(2);
      });

      it.each([
        [
          'a panic inside a fixer, with the fix command further down',
          'panic: runtime error: invalid memory address or nil pointer dereference\n' +
            'goroutine 1 [running]:\n' +
            'github.com/open-policy-agent/regal/pkg/fixer.(*Fixer).Fix(0x1)\n' +
            '\t/home/runner/work/regal/regal/pkg/fixer/fixer.go:120 +0x10\n' +
            'github.com/open-policy-agent/regal/cmd.fix({0x1})\n' +
            '\t/home/runner/work/regal/regal/cmd/fix.go:217 +0x20\n',
        ],
        [
          'a panic in the fix command after files were written',
          'panic: runtime error: invalid memory address or nil pointer dereference\n' +
            'goroutine 1 [running]:\n' +
            'github.com/open-policy-agent/regal/cmd.fix({0x1})\n' +
            '\t/home/runner/work/regal/regal/cmd/fix.go:288 +0x20\n',
        ],
        [
          'a nil pointer panic in another goroutine first',
          'panic: runtime error: invalid memory address or nil pointer dereference\n' +
            'goroutine 7 [running]:\n' +
            'github.com/open-policy-agent/regal/pkg/linter.lint(0x1)\n' +
            '\t/home/runner/work/regal/regal/pkg/linter/linter.go:50 +0x10\n',
        ],
      ])('does not run again on %s', async (_name, stderr) => {
        const other = { ...panicked, stderr };
        mockRun.mockResolvedValueOnce(other);
        const result = await regal.fix({ paths: ['/abs/policy.rego'] });
        expect(result).toBe(other);
        expect(mockRun).toHaveBeenCalledTimes(1);
      });

      it('runs again only once', async () => {
        mockRun.mockResolvedValueOnce(panicked).mockResolvedValueOnce(panicked);
        const result = await regal.fix({ paths: ['/abs/policy.rego'] });
        expect(result).toBe(panicked);
        expect(mockRun).toHaveBeenCalledTimes(2);
      });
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
