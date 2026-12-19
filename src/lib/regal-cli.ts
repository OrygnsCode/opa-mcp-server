/**
 * Wrapper around the optional `regal` binary (Rego linter, an Open Policy Agent project).
 *
 * Regal is OPTIONAL -- only the `rego_lint` tool requires it. Other
 * tools work without Regal installed. If absent, `rego_lint` returns a
 * structured `REGAL_NOT_FOUND` error with an install hint.
 */
import { statSync } from 'node:fs';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';

import type { Config } from '../config.js';
import { usableCwd } from './opa-paths.js';
import { runBinary, type SpawnResult } from './subprocess.js';

/**
 * Rules whose verdict depends on the on-disk path of the file being
 * linted. When a caller passes inline `source`, the file lives at a
 * randomized temp path that can never match the source's declared
 * package, so these rules always fire as false positives. Auto-disabled
 * for inline source unless the caller explicitly re-enables them.
 */
export const INLINE_SOURCE_FALSE_POSITIVE_RULES = ['directory-package-mismatch'] as const;

/** Input for `regal fix`. */
export interface FixInput {
  /** Policy files or directories to fix. */
  paths: string[];
  /** Preview changes without writing them. Use with the tool to check before committing. */
  dryRun?: boolean;
  /**
   * Regal before 0.41 refuses to modify a file with uncommitted git changes
   * unless this is set. Regal 0.41 removed that check, and the flag is not
   * sent to it.
   */
  force?: boolean;
  /** Path to a Regal config file. */
  configFile?: string;
  /** Disable specific named rules. */
  disable?: string[];
  /** Enable specific named rules. */
  enable?: string[];
  /** Disable entire rule categories. */
  disableCategory?: string[];
  /** Enable entire rule categories. */
  enableCategory?: string[];
  /** Glob patterns to skip. */
  ignoreFiles?: string[];
}

function fixArgs(input: FixInput, force: boolean, configFile: string | undefined): string[] {
  const args = ['fix', '--no-color'];
  if (input.dryRun) args.push('--dry-run');
  if (force) args.push('--force');
  if (configFile) args.push('--config-file', configFile);
  for (const rule of input.disable ?? []) args.push('--disable', rule);
  for (const rule of input.enable ?? []) args.push('--enable', rule);
  for (const cat of input.disableCategory ?? []) args.push('--disable-category', cat);
  for (const cat of input.enableCategory ?? []) args.push('--enable-category', cat);
  for (const pattern of input.ignoreFiles ?? []) args.push('--ignore-files', pattern);
  args.push(...input.paths);
  return args;
}

/**
 * The panic Regal 0.45.0 ends `regal fix` with when it finds no user
 * configuration: Go's nil pointer message, raised by the fix command itself
 * at cmd/fix.go:176, where it reads the configuration's ignore list, exit
 * code 2. Only that frame counts: a panic anywhere else, such as in a fixer
 * or in the report after files were written, is a different failure and must
 * not be run again with another configuration.
 */
function crashedWithoutConfig(result: SpawnResult): boolean {
  if (result.exitCode !== 2 || result.timedOut || result.aborted) return false;
  const lines = result.stderr.split(/\r?\n/);
  const panic = lines.findIndex((l) =>
    l.startsWith('panic: runtime error: invalid memory address or nil pointer dereference'),
  );
  if (panic === -1) return false;
  const goroutine = lines.findIndex((l, i) => i > panic && /^goroutine \d+ \[running\]:$/.test(l));
  if (goroutine === -1) return false;
  const frame = lines[goroutine + 1] ?? '';
  const where = lines[goroutine + 2] ?? '';
  return (
    frame.startsWith('github.com/open-policy-agent/regal/cmd.fix(') &&
    /[\\/]cmd[\\/]fix\.go:176(?: |$)/.test(where.trim())
  );
}

/** Input for `regal lint`. */
export interface LintInput {
  /** Inline Rego source. Mutually exclusive with `paths`. */
  source?: string;
  /** Paths to Rego files or directories to lint. */
  paths?: string[];
  /** Path to a Regal config file. */
  configFile?: string;
  /** Disable specific named rules (e.g. `print-or-trace-call`). */
  disable?: string[];
  /** Disable entire rule categories (e.g. `style`, `idiomatic`). */
  disableCategory?: string[];
  /** Enable specific named rules. */
  enable?: string[];
  /** Enable entire rule categories. */
  enableCategory?: string[];
  /** Disable every rule before applying enable* flags. */
  disableAll?: boolean;
  /** Enable every rule (overrides config defaults). */
  enableAll?: boolean;
  /** Glob patterns to skip. */
  ignoreFiles?: string[];
  /**
   * Severity at which Regal returns a non-zero exit code (`error` or
   * `warning`). Defaults to `error` to match Regal's own default.
   */
  failLevel?: 'error' | 'warning';
}

/**
 * Wrapper around the local `regal` binary.
 *
 * Like `OpaCli`, methods do not throw on Regal-side errors -- the exit
 * code on the returned `SpawnResult` is the signal. Inline source is
 * always written to a temp file because `regal lint` does not read
 * from stdin.
 */
export class RegalCli {
  constructor(private readonly config: Config) {}

  /**
   * The directory regal should run in for a given set of targets.
   *
   * Regal finds `.regal/config.yaml` by walking up from its own working
   * directory, never from the files it is asked to lint. Spawned without one
   * it inherited this server's, which for a stdio server is wherever the
   * client happened to launch it: a project's own configuration was ignored,
   * and any configuration above the server's directory was applied to every
   * call, including inline source. Running in the target's directory is what
   * a person typing `regal lint` in their project gets.
   *
   * Undefined when the targets do not share a directory, in which case regal
   * keeps the inherited one and behaves as it did before.
   */
  private configDiscoveryDir(targets: readonly string[]): string | undefined {
    const dirs = new Set<string>();
    for (const target of targets) {
      try {
        dirs.add(statSync(target).isDirectory() ? target : dirname(target));
      } catch {
        return undefined;
      }
    }
    // Config discovery walks up from here, so an ancestor Windows can run a
    // child in still finds a project config above the targets.
    return dirs.size === 1 ? usableCwd([...dirs][0]!) : undefined;
  }

  /**
   * Verify the binary is present and report its version. Returns null
   * if the binary is unreachable or output is malformed.
   */
  async version(signal?: AbortSignal): Promise<string | null> {
    const result = await this.run(['version'], signal);
    if (result.exitCode !== 0) return null;
    const match =
      /Version:\s*(\S+)/i.exec(result.stdout) ?? /v?(\d+\.\d+\.\d+\S*)/i.exec(result.stdout);
    return match?.[1] ?? null;
  }

  /**
   * Lint Rego source. Stdout is JSON when `--format=json` is set
   * (always, here). Either `source` or one or more `paths` must be
   * provided.
   *
   * Regal's exit codes:
   * - 0 -- no findings at or above `failLevel`
   * - 3 -- findings present
   * - non-zero other -- Regal-internal failure (config error, etc.)
   *
   * When called with inline `source`, location-bound rules whose
   * verdict depends on the on-disk path (currently
   * `directory-package-mismatch`) are auto-disabled because the
   * randomized temp-file path makes those rules false positives.
   * Callers that want them anyway can re-enable via `enable`.
   */
  async lint(input: LintInput, signal?: AbortSignal): Promise<SpawnResult> {
    if (!input.source && !input.paths?.length) {
      throw new Error('regal lint requires either source or at least one path');
    }
    const args = ['lint', '--format=json', '--no-color'];
    if (input.configFile) args.push('--config-file', input.configFile);
    if (input.failLevel) args.push('--fail-level', input.failLevel);
    if (input.disableAll) args.push('--disable-all');
    if (input.enableAll) args.push('--enable-all');

    const userEnable = new Set(input.enable ?? []);
    const userDisable = new Set(input.disable ?? []);
    const effectiveDisable = new Set(userDisable);
    if (input.source !== undefined) {
      for (const rule of INLINE_SOURCE_FALSE_POSITIVE_RULES) {
        if (!userEnable.has(rule)) effectiveDisable.add(rule);
      }
    }

    for (const rule of effectiveDisable) args.push('--disable', rule);
    for (const rule of userEnable) args.push('--enable', rule);
    for (const cat of input.disableCategory ?? []) args.push('--disable-category', cat);
    for (const cat of input.enableCategory ?? []) args.push('--enable-category', cat);
    for (const pattern of input.ignoreFiles ?? []) args.push('--ignore-files', pattern);

    if (input.source !== undefined) {
      // Inline source has no project, so regal runs in its private temp
      // directory: config discovery walks up from there and finds no project
      // config, rather than picking up whatever sits above the server's
      // directory. Regal 0.31 and later then fall back to the user-level
      // config under ~/.config/regal, as they would for anyone running regal
      // there.
      return this.withTempSource(input.source, (path) =>
        this.run([...args, path], signal, dirname(path)),
      );
    }
    const paths = input.paths ?? [];
    args.push(...paths);
    return this.run(args, signal, this.configDiscoveryDir(paths));
  }

  /**
   * Auto-fix Rego violations for rules that support mechanical fixes.
   * As of regal 0.42.0 the fixable rules are: opa-fmt, use-rego-v1,
   * use-assignment-operator, no-whitespace-comment,
   * directory-package-mismatch, non-raw-regex-pattern,
   * prefer-equals-comparison, redundant-existence-check and
   * constant-condition; older releases fix a subset. Modifies files in
   * place unless `dryRun` is set. Always passes `--no-color` to keep output
   * parseable.
   */
  /**
   * Regal 0.41 removed the check that refused files with uncommitted git
   * changes, and deprecated `--force` with it; sending the flag to a current
   * regal only earns a deprecation notice on stderr. It is sent to the
   * releases that still have the check. A regal whose version cannot be
   * read, or is not a number, is treated as one of those.
   */
  private async hasGitCheck(signal?: AbortSignal): Promise<boolean> {
    const version = await this.version(signal);
    if (version === null) return true;
    const [major = 0, minor = 0] = version.split('.').map((n) => parseInt(n, 10));
    if (!Number.isFinite(major) || !Number.isFinite(minor)) return true;
    return major === 0 && minor < 41;
  }

  async fix(input: FixInput, signal?: AbortSignal): Promise<SpawnResult> {
    if (input.paths.length === 0) {
      throw new Error('regal fix requires at least one path');
    }
    const force = input.force === true && (await this.hasGitCheck(signal));
    const cwd = this.configDiscoveryDir(input.paths);
    const result = await this.run(fixArgs(input, force, input.configFile), signal, cwd);
    if (input.configFile || !crashedWithoutConfig(result)) return result;
    // Regal 0.45.0 reads the ignore list of the user configuration before
    // checking that one was found, so `regal fix` panics in any project that
    // has no Regal configuration. The panic comes before any file is read or
    // written, and an empty configuration means the defaults, the same as
    // none, so the fix runs again with one.
    return this.withEmptyConfig((configFile) =>
      this.run(fixArgs(input, force, configFile), signal, cwd),
    );
  }

  /**
   * Run `fn` with the path of an empty Regal configuration, alone in a fresh
   * directory: Regal looks through the directory that holds the
   * configuration for bundle manifests.
   */
  private async withEmptyConfig<T>(fn: (path: string) => Promise<T>): Promise<T> {
    const dir = await mkdtemp(join(tmpdir(), 'orygn-regal-config-'));
    const path = join(dir, 'config.yaml');
    try {
      await writeFile(path, 'rules: {}\n', 'utf8');
      return await fn(path);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  }

  /**
   * Run `regal` with the given argv. Tools should prefer the typed
   * methods above; this is the escape hatch.
   */
  async run(args: string[], signal?: AbortSignal, cwd?: string): Promise<SpawnResult> {
    const opts: Parameters<typeof runBinary>[1] = {
      args,
      timeoutMs: this.config.subprocessTimeoutMs,
      maxOutputBytes: this.config.maxSubprocessBytes,
    };
    if (signal !== undefined) opts.signal = signal;
    // Regal discovers its configuration by walking up from here.
    if (cwd !== undefined) opts.cwd = cwd;
    return runBinary(this.config.regalBinary, opts);
  }

  // ─── Internal: temp file management ──────────────────────────────────

  // mkdtemp creates the directory atomically (O_CREAT|O_EXCL) with mode
  // 0700 -- no other process can read or predict the temp file path.
  private async withTempSource<T>(source: string, fn: (path: string) => Promise<T>): Promise<T> {
    const tmpDir = await mkdtemp(join(tmpdir(), 'orygn-regal-mcp-'));
    const filePath = join(tmpDir, 'input.rego');
    await writeFile(filePath, source, 'utf8');
    try {
      return await fn(filePath);
    } finally {
      await rm(tmpDir, { recursive: true, force: true });
    }
  }
}
