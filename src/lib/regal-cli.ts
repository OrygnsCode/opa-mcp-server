/**
 * Wrapper around the optional `regal` binary (Rego linter, an Open Policy Agent project).
 *
 * Regal is OPTIONAL -- only the `rego_lint` tool requires it. Other
 * tools work without Regal installed. If absent, `rego_lint` returns a
 * structured `REGAL_NOT_FOUND` error with an install hint.
 */
import { statSync } from 'node:fs';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { isAbsolute, dirname, join, relative, resolve, sep } from 'node:path';

import type { Config } from '../config.js';
import { Refusal } from './errors.js';
import { OpaCli } from './opa-cli.js';
import { usableCwd } from './opa-paths.js';
import { notIsolated } from './isolation.js';
import {
  configFilesFor,
  effectiveConfig,
  findRegalProject,
  isWithin,
  projectRules,
  regalCapabilitiesSource,
  regalIgnores,
} from './regal-project.js';
import { runBinary, type SpawnResult } from './subprocess.js';
import { validatePaths } from './tool-helpers.js';

/**
 * Rules whose verdict depends on the on-disk path of the file being
 * linted. When a caller passes inline `source`, the file lives at a
 * randomized temp path that can never match the source's declared
 * package, so these rules always fire as false positives. Auto-disabled
 * for inline source unless the caller explicitly re-enables them.
 */
export const INLINE_SOURCE_FALSE_POSITIVE_RULES = ['directory-package-mismatch'] as const;

/** Input for the preview of `regal fix`. */
export interface FixInput {
  /** Policy files or directories to fix. */
  paths: string[];
  /** What to do when a moved file would land on another: refuse (Regal's default) or rename. */
  onConflict?: 'error' | 'rename';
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
  /** Glob patterns to skip, besides those of the project's configuration. */
  ignoreFiles?: string[];
}

/** A Regal run, with what is needed to read the file names it printed. */
export interface RegalRun extends SpawnResult {
  /** The folder relative file names in the output start from. */
  base?: string;
  /** Set when the project's own ignore list could not be read, so `ignoreFiles` replaced it. */
  projectIgnoreUnread?: boolean;
}

/** Where Regal runs and how its targets are spelled there. */
interface Placement {
  cwd?: string;
  base?: string;
  targets: string[];
}

/**
 * Regal 0.45.0 ends `regal fix` with a nil pointer panic, exit code 2, when it
 * finds no user configuration, because it reads that configuration's ignore
 * list. Only a preview is ever run, so running again is always harmless.
 */
function crashedWithoutConfig(result: SpawnResult): boolean {
  return (
    result.exitCode === 2 &&
    !result.timedOut &&
    !result.aborted &&
    /^panic: runtime error: invalid memory address or nil pointer dereference/m.test(result.stderr)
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
  /** Glob patterns to skip, besides those of the project's configuration. */
  ignoreFiles?: string[];
  /**
   * Severity at which Regal returns a non-zero exit code (`error` or
   * `warning`). Defaults to `error` to match Regal's own default.
   */
  failLevel?: 'error' | 'warning';
  /** Custom rules to load with inline `source`, which Regal finds only through a project folder. */
  rulesDir?: string;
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
  private readonly opa: OpaCli;

  constructor(private readonly config: Config) {
    this.opa = new OpaCli(config);
  }

  /**
   * Run in the project root on relative paths when the targets belong to a
   * project (see lib/regal-project.ts), and otherwise as given.
   */
  private placement(targets: readonly string[]): Placement {
    const project = targets[0] === undefined ? undefined : findRegalProject(targets[0]);
    if (project !== undefined && targets.every((t) => isWithin(project.root, t))) {
      const cwd = usableCwd(project.root);
      const spelled = targets.map((t) => {
        const rel = relative(cwd, t);
        // Regal would read a leading dash as a flag.
        return rel === '' ? '.' : rel.startsWith('-') ? `.${sep}${rel}` : rel;
      });
      return { cwd, base: cwd, targets: spelled };
    }
    return { cwd: this.configDiscoveryDir(targets), targets: [...targets] };
  }

  /**
   * `--ignore-files` replaces the project's own ignore list, which brought
   * vendored and generated modules back into a run that only meant to leave
   * out one more. Returns both lists together.
   */
  private async mergedIgnores(
    input: { paths?: string[]; configFile?: string; ignoreFiles?: string[] },
    signal?: AbortSignal,
  ): Promise<{ patterns: string[]; unread: boolean }> {
    const asked = input.ignoreFiles ?? [];
    const first = input.paths?.[0];
    if (asked.length === 0 || first === undefined) return { patterns: asked, unread: false };
    const config = effectiveConfig(findRegalProject(first), input.configFile);
    if (config === undefined) return { patterns: asked, unread: false };
    const own = await regalIgnores(this.opa, config, {}, signal);
    if (own === undefined) return { patterns: asked, unread: true };
    return { patterns: [...new Set([...own.project, ...asked])], unread: false };
  }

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
  async lint(input: LintInput, signal?: AbortSignal): Promise<RegalRun> {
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

    if (input.source !== undefined) {
      for (const pattern of input.ignoreFiles ?? []) args.push('--ignore-files', pattern);
      if (input.rulesDir) args.push('--rules', input.rulesDir);
      // Inline source has no project, so regal runs in its private temp
      // directory rather than wherever this server was started.
      return this.withTempSource(input.source, (path) =>
        this.run([...args, path], signal, dirname(path)),
      );
    }
    const ignore = await this.mergedIgnores(input, signal);
    for (const pattern of ignore.patterns) args.push('--ignore-files', pattern);
    const place = this.placement(input.paths ?? []);
    const result = await this.run([...args, ...place.targets], signal, place.cwd);
    return {
      ...result,
      ...(place.base !== undefined ? { base: place.base } : {}),
      ...(ignore.unread ? { projectIgnoreUnread: true } : {}),
    };
  }

  /**
   * What `regal fix` would do, with the full text of every file it would
   * write. Regal is never asked to write: it deletes the old files first, so
   * a run that is killed, or that cannot remove the folder it runs in, loses
   * them, and it overwrites a file at a new location that was not among its
   * targets. See lib/regal-fix.ts for reading and applying the preview.
   */
  async previewFix(input: FixInput, signal?: AbortSignal): Promise<RegalRun> {
    if (input.paths.length === 0) {
      throw new Error('regal fix requires at least one path');
    }
    const ignore = await this.mergedIgnores(input, signal);
    const place = this.placement(input.paths);
    const args = (configFile: string | undefined): string[] => [
      ...['fix', '--no-color', '--dry-run', '--verbose'],
      ...(input.onConflict === 'rename' ? ['--on-conflict', 'rename'] : []),
      ...(configFile ? ['--config-file', configFile] : []),
      ...(input.disable ?? []).flatMap((r) => ['--disable', r]),
      ...(input.enable ?? []).flatMap((r) => ['--enable', r]),
      ...(input.disableCategory ?? []).flatMap((c) => ['--disable-category', c]),
      ...(input.enableCategory ?? []).flatMap((c) => ['--enable-category', c]),
      ...ignore.patterns.flatMap((p) => ['--ignore-files', p]),
      ...place.targets,
    ];
    let result = await this.run(args(input.configFile), signal, place.cwd);
    if (!input.configFile && crashedWithoutConfig(result)) {
      // An empty configuration means the defaults, the same as none.
      result = await this.withEmptyConfig((configFile) =>
        this.run(args(configFile), signal, place.cwd),
      );
    }
    return {
      ...result,
      ...(place.base !== undefined ? { base: place.base } : {}),
      ...(ignore.unread ? { projectIgnoreUnread: true } : {}),
    };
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
    if (this.config.isolatePolicies && (args[0] === 'lint' || args[0] === 'fix')) {
      const rules = args.includes('--rules')
        ? 'the ones of the configuration'
        : [cwd, ...args.slice(1).filter(isAbsolute)]
            .flatMap((p) => (p === undefined ? [] : (projectRules(p) ?? [])))
            .at(0);
      if (rules !== undefined) {
        throw notIsolated(
          `the project has Regal rules of its own (${rules}), which Regal runs with network access`,
        );
      }
    }
    if (args[0] === 'lint' || args[0] === 'fix') await this.checkCapabilities(args, cwd, signal);
    const opts: Parameters<typeof runBinary>[1] = {
      args,
      timeoutMs: this.config.subprocessTimeoutMs,
      maxOutputBytes: this.config.maxSubprocessBytes,
    };
    if (signal !== undefined) opts.signal = signal;
    // Regal discovers its configuration by walking up from here.
    if (cwd !== undefined) {
      opts.cwd = cwd;
      // Where a link leads here, Regal names files by the link's target unless
      // PWD says how the folder was reached.
      if (process.platform !== 'win32') opts.env = { PWD: cwd };
    }
    return runBinary(this.config.regalBinary, opts);
  }

  /**
   * Refuse a project whose configuration has Regal open a file outside the
   * allowed folders for its capabilities, or fetch them when isolated.
   */
  private async checkCapabilities(
    args: readonly string[],
    cwd: string | undefined,
    signal: AbortSignal | undefined,
  ): Promise<void> {
    const named = args.indexOf('--config-file');
    const dir = cwd ?? process.cwd();
    const [command, ...rest] = args;
    // Regal looks from its working folder, or from the first target.
    const places = [dir, ...rest.filter((a) => !a.startsWith('--')).map((a) => resolve(dir, a))];
    const files =
      named === -1
        ? places.flatMap((p) => configFilesFor(p, command === 'fix' ? 'fix' : 'lint'))
        : [args[named + 1]!];
    for (const file of new Set(files)) {
      const from = await regalCapabilitiesSource(this.opa, file, signal);
      if (this.config.isolatePolicies && (from === null || from?.url)) {
        throw notIsolated(
          from === null
            ? `the Regal configuration could not be read: ${file}`
            : `the Regal configuration fetches its capabilities from the network: ${file}`,
        );
      }
      if (typeof from?.file === 'string' && from.file !== '') {
        const inside = validatePaths([resolve(dir, from.file)], this.config);
        if (!inside.ok) throw new Refusal(inside.error);
      }
    }
  }

  /**
   * Run `fn` with the path of a file that holds `source`, in a project of its
   * own. mkdtemp creates the folder atomically with mode 0700, so no other
   * process can read or predict it. The empty `.regal` ends Regal's search for
   * a project there: without it the configuration and the custom rules of a
   * `.regal` above the temp folder applied, and `/tmp` is a folder other users
   * can write to. The user's own `~/.config/regal` still does.
   */
  async withTempSource<T>(source: string, fn: (path: string) => Promise<T>): Promise<T> {
    const tmpDir = await mkdtemp(join(tmpdir(), 'orygn-regal-mcp-'));
    const filePath = join(tmpDir, 'input.rego');
    try {
      await mkdir(join(tmpDir, '.regal'));
      await writeFile(filePath, source, 'utf8');
      return await fn(filePath);
    } finally {
      await rm(tmpDir, { recursive: true, force: true });
    }
  }
}
