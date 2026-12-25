/**
 * Wrapper around the optional `conftest` binary (policy testing for
 * configuration files using Rego).
 *
 * Conftest is OPTIONAL -- only the `conftest_*` tools require it. All
 * other tools work without Conftest installed. If absent, conftest tools
 * return a structured `CONFTEST_NOT_FOUND` error with an install hint.
 *
 * Conftest exit codes, measured with 0.69.0:
 *   0  -- all tests pass (or no failures, only warnings)
 *   1  -- failures, or warnings under --fail-on-warn, or a command error (bad
 *         args, policy not found, parse error); the two are told apart by
 *         whether stdout holds results
 *   2  -- failures together with warnings under --fail-on-warn
 *
 * All structured output is obtained via `--output=json`; raw text output
 * is never parsed.
 */
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, relative } from 'node:path';

import type { Config } from '../config.js';
import { buildChildEnv } from './child-env.js';
import { rewriteLoadPaths, usableCwd } from './opa-paths.js';
import { isDirectory } from './security.js';
import { runBinary, type SpawnResult } from './subprocess.js';

// ─── Shared output types ──────────────────────────────────────────────────────

/**
 * A single denial or warning message returned by conftest. The `metadata`
 * field carries any structured data attached via the `{"msg": ..., ...}`
 * violation object form -- it is absent when the rule returned a plain string.
 */
export interface ConftestMessage {
  msg: string;
  metadata?: Record<string, unknown>;
}

/**
 * Per-file test result. One entry is emitted for each (filename, namespace)
 * pair that conftest evaluates.
 */
export interface ConftestFileResult {
  filename: string;
  namespace: string;
  successes: number;
  failures: ConftestMessage[];
  warnings: ConftestMessage[];
  skipped: ConftestMessage[];
  exceptions: ConftestMessage[];
}

/**
 * Conftest reports the rules that passed as a count. Its v1 plan
 * (open-policy-agent/conftest discussion #1319) makes that a list of results,
 * which read as zero would report every passing run as one that evaluated no
 * rule.
 */
function successCount(value: unknown): number {
  if (typeof value === 'number' && Number.isFinite(value) && value >= 0) return value;
  if (Array.isArray(value)) return value.length;
  return 0;
}

/**
 * Parse `--output=json` from `conftest test` or `conftest verify` into
 * results whose array fields are always present.
 *
 * conftest marks every array `omitempty`, so a file that passes cleanly
 * arrives as `{filename, namespace, successes}` with no `failures` key at
 * all, and `verify` with no test rules prints the literal `null`. Reading
 * `.failures.length` off that threw on every clean run. Returns null when
 * stdout is not a JSON array (or `null`), which is what a command-level
 * failure looks like.
 */
export function parseConftestResults(stdout: string): ConftestFileResult[] | null {
  const text = stdout.trim();
  if (text === '') return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return null;
  }
  if (parsed === null) return [];
  if (!Array.isArray(parsed)) return null;
  const messages = (v: unknown): ConftestMessage[] =>
    Array.isArray(v)
      ? v.map((m) =>
          m !== null && typeof m === 'object' ? (m as ConftestMessage) : { msg: String(m) },
        )
      : [];
  return parsed.map((item) => {
    const r = (item !== null && typeof item === 'object' ? item : {}) as Record<string, unknown>;
    return {
      ...r,
      filename: typeof r['filename'] === 'string' ? r['filename'] : '',
      namespace: typeof r['namespace'] === 'string' ? r['namespace'] : '',
      successes: successCount(r['successes']),
      failures: messages(r['failures']),
      warnings: messages(r['warnings']),
      skipped: messages(r['skipped']),
      exceptions: messages(r['exceptions']),
    };
  });
}

// ─── Input types ──────────────────────────────────────────────────────────────

/** How `conftest test` and `conftest verify` compile and run the policies. */
export interface ConftestPolicyOptions {
  /** Read the policies as Rego v0 (`--rego-version v0`). */
  regoV0?: boolean;
  /** Capabilities document (JSON text) to compile with. */
  capabilities?: string;
  /** Fail the run on a built-in error (`--show-builtin-errors`). */
  showBuiltinErrors?: boolean;
}

/** Input for `conftest test`. */
export interface ConftestTestInput extends ConftestPolicyOptions {
  /** Absolute paths to configuration files to evaluate. */
  files?: string[];
  /** Inline configuration content. Mutually exclusive with `files`. */
  inlineConfig?: string;
  /**
   * Parser used for inline config content. Determines the temp file
   * name (yaml -> config.yaml, dockerfile -> Dockerfile, and so on).
   * Defaults to `yaml` when not specified.
   */
  inlineConfigParser?: ConftestParser;
  /**
   * Absolute paths to directories or files containing Rego policies.
   * Mutually exclusive with `inlinePolicy`.
   */
  policy?: string | string[];
  /**
   * Inline Rego policy source. Written to a temp directory and passed as
   * `--policy`. Mutually exclusive with `policy`.
   */
  inlinePolicy?: string;
  /** Namespaces to test. Defaults to `main`. */
  namespace?: string | string[];
  /** Test policies in all discovered namespaces. */
  allNamespaces?: boolean;
  /** Absolute paths to data directories for Rego policies. */
  data?: string[];
  /** Combine all config files into a single document before testing. */
  combine?: boolean;
  /** Return exit 1 when only warnings are present (no hard failures). */
  failOnWarn?: boolean;
  /**
   * Force a specific parser for all inputs via conftest's global `--parser`
   * flag, overriding extension-based detection. Use it to parse files whose
   * extension does not match their format (e.g. a `.tfstate` file as `json`).
   */
  parser?: ConftestParser;
  /** Regular expression (Go's syntax) for paths to leave out. */
  ignore?: string;
  /**
   * Directory to run in. Omitted, it is one on the drive of the load paths,
   * or an empty directory: an import or include in a config is looked up in
   * the working directory first.
   */
  cwd?: string;
}

/** Input for `conftest verify`. */
export interface ConftestVerifyInput extends ConftestPolicyOptions {
  /** Absolute paths to the policy directories to verify. */
  policy?: string | string[];
  /** Namespaces to verify. Defaults to all of them. */
  namespace?: string | string[];
  /** Absolute paths to data directories. */
  data?: string[];
}

/**
 * Git settings for `conftest pull`, which clones Git sources with the git
 * command. Only network transports are allowed: a repository's submodules,
 * and a server's X-Terraform-Get answer, can name a repository on this
 * machine (`file://`, a plain path), which git would clone into the policy
 * folder. With no terminal, a host that asks for a password fails at once
 * instead of waiting for the timeout.
 */
export const PULL_GIT_ENV: Readonly<Record<string, string>> = {
  GIT_ALLOW_PROTOCOL: 'https:http:ssh:git',
  GIT_TERMINAL_PROMPT: '0',
};

/** Input for `conftest pull`. */
export interface ConftestPullInput {
  /** Policy URL to pull from (OCI: `oci://registry/repo:tag`). */
  url: string;
  /** Local directory to store pulled policies. Defaults to `./policy`. */
  policy?: string;
}

/** Input for `conftest push`. */
export interface ConftestPushInput {
  /** OCI repository URL to push policies to. */
  repository: string;
  /** Read the policies as Rego v0 (`--rego-version v0`); push loads them first. */
  regoV0?: boolean;
  /** Local directory containing policies to push. Defaults to `./policy`. */
  policy?: string;
}

// ─── Parser names ─────────────────────────────────────────────────────────────

/**
 * The parsers conftest 0.71 accepts for `--parser`, and the only values a
 * caller may pass. `codeowners` is new in 0.71; an older conftest refuses it. The name also chooses the temp file name for inline
 * config, so it must never be free text: a value carrying path separators
 * used to be joined straight into the temp path, and `../` sequences in it
 * walked out of the temp directory to wherever the caller pointed.
 */
export const CONFTEST_PARSERS = [
  'codeowners',
  'cue',
  'cyclonedx',
  'dockerfile',
  'dotenv',
  'edn',
  'groovy',
  'hcl1',
  'hcl2',
  'hocon',
  'ignore',
  'ini',
  'json',
  'jsonc',
  'jsonnet',
  'nginx',
  'properties',
  'spdx',
  'textproto',
  'toml',
  'vcl',
  'xml',
  'yaml',
] as const;

export type ConftestParser = (typeof CONFTEST_PARSERS)[number];

export function isConftestParser(value: string): value is ConftestParser {
  return (CONFTEST_PARSERS as readonly string[]).includes(value);
}

/**
 * Temp file names for inline config. The parser is passed to conftest
 * explicitly, so the name only has to be plausible for a reader of the
 * output; conftest also recognises a Dockerfile by name.
 */
const INLINE_CONFIG_FILENAME: Record<ConftestParser, string> = {
  codeowners: 'CODEOWNERS',
  cue: 'config.cue',
  cyclonedx: 'bom.json',
  dockerfile: 'Dockerfile',
  dotenv: 'config.env',
  edn: 'config.edn',
  groovy: 'Jenkinsfile',
  hcl1: 'config.hcl',
  hcl2: 'config.hcl',
  hocon: 'config.conf',
  ignore: '.gitignore',
  ini: 'config.ini',
  json: 'config.json',
  jsonc: 'config.jsonc',
  jsonnet: 'config.jsonnet',
  nginx: 'nginx.conf',
  properties: 'config.properties',
  spdx: 'config.spdx',
  textproto: 'config.textproto',
  toml: 'config.toml',
  vcl: 'config.vcl',
  xml: 'config.xml',
  yaml: 'config.yaml',
};

/**
 * Temp file name for inline config. Throws on anything outside the closed
 * set; the tool layer rejects such input first, so this is the backstop for
 * any other caller.
 */
function inlineConfigFilename(parser: string | undefined): string {
  const name = parser ?? 'yaml';
  if (!isConftestParser(name)) {
    throw new Error(`unsupported conftest parser: ${name}`);
  }
  return INLINE_CONFIG_FILENAME[name];
}

// ─── ConftestCli ──────────────────────────────────────────────────────────────

/**
 * Wrapper around the local `conftest` binary.
 *
 * Methods do not throw on conftest-side errors -- the exit code on the
 * returned `SpawnResult` is the signal. Inline source is written to temp
 * files/directories because conftest does not read from stdin.
 */
/**
 * Split a policy directory into the directory to run from and the name to pass.
 *
 * `conftest pull` and `conftest push` resolve `--policy` against the working
 * directory rather than treating an absolute path as absolute. On Windows pull
 * fails outright, reporting a path of the form `.\\C:\\...`, and push drops the
 * volume and reads from the same path on whichever drive it was started on. The
 * tools resolve the caller's path against the allow-list before handing it over,
 * so it is always absolute and neither command ever addressed the directory
 * asked for. Running from the parent and passing the final component is
 * unambiguous on every platform.
 */
function relativeToParent(
  policy: string | undefined,
): { parent: string; name: string } | undefined {
  if (!policy) return undefined;
  // The nearest ancestor Windows can run a child in, when the parent's path
  // is too long for a working directory.
  const parent = usableCwd(dirname(policy));
  const name = relative(parent, policy);
  // A root such as `C:\\` or `/` has nothing to descend into.
  if (name.length === 0 || parent === policy) return undefined;
  return { parent, name };
}

const refusedRun = (stderr: string): SpawnResult => ({
  exitCode: 1,
  stdout: '',
  stderr,
  timedOut: false,
  aborted: false,
  durationMs: 0,
});

/** OPA's loader takes `prefix:path`, so `/allowed/x:/etc` names /etc. */
function colonProblem(paths: readonly string[]): SpawnResult | undefined {
  const path = paths.find((p) => p.replace(/^[A-Za-z]:(?=[\\/])/, '').includes(':'));
  return path === undefined
    ? undefined
    : refusedRun(
        `conftest reads a policy or data path up to a colon as a prefix, so it would load another path than ${path}. Rename the folder without a colon.`,
      );
}

/**
 * A working directory on the drive the given paths live on, or none when any
 * will do. A conflict when no run could load them all from where they are.
 *
 * Conftest loads its policy and data directories through OPA's loader, which
 * before OPA 1.20 split an absolute path on its first colon and resolved the
 * remainder against the drive the process is on, so `--policy C:...` failed
 * from a working directory on another drive. The configs under test are read
 * by conftest itself and open fine from anywhere, so they are not anchors: an
 * inline config in the temp directory can be tested against a policy on
 * another drive, and an inline policy against a config on another drive.
 *
 * The first path's own folder is used rather than a common ancestor, which
 * can lie outside the allowed folders: a jsonnet import is looked up in the
 * working directory before the folder of the file that holds it.
 */
export function drivePath(paths: Array<string | undefined>): {
  cwd?: string;
  conflict?: SpawnResult;
} {
  const present = paths.filter((p): p is string => typeof p === 'string' && p.length > 0);
  const out = rewriteLoadPaths([], present, { respell: false });
  if (out.conflict) {
    return {
      conflict: refusedRun(
        `paths span more than one drive (${out.conflict.drives.join(', ')}). ` +
          'conftest resolves an absolute path against the drive it runs on, so the policy ' +
          'and data directories must be on a single drive.',
      ),
    };
  }
  const colon = colonProblem(present);
  if (colon !== undefined) return { conflict: colon };
  if (out.cwd === undefined) return {};
  const first = present[0]!;
  return { cwd: usableCwd(isDirectory(first) ? first : dirname(first)) };
}

const listOf = (value: string | string[] | undefined): string[] =>
  value === undefined ? [] : typeof value === 'string' ? [value] : value;

/**
 * One value for a flag that conftest reads as a comma-separated list
 * (`--policy`, `--data`, `--namespace`): a path holding a comma or a quote
 * is quoted as CSV, or it would name two paths, neither of them checked.
 */
function listValue(value: string): string {
  return /[",\r\n]/.test(value) ? `"${value.replaceAll('"', '""')}"` : value;
}

/**
 * conftest takes any setting from a CONFTEST_* variable as well. The child
 * gets one only when OPA_MCP_PASSTHROUGH_ENV names it, and it would change
 * the verdict unseen; an empty value counts as unset. CONFTEST_TLS says how
 * to reach a registry, not what to check, so an operator may still pass it.
 */
function blankConftestEnv(): Record<string, string> {
  const blank: Record<string, string> = {};
  for (const name of Object.keys(buildChildEnv())) {
    if (/^CONFTEST_/i.test(name) && !/^CONFTEST_TLS$/i.test(name)) blank[name] = '';
  }
  return blank;
}

const RUN_PREFIX = 'orygn-conftest-';
/**
 * Where a run with no working directory of its own takes place, below the
 * temp directory: the random part of the name is left out.
 */
export const EMPTY_RUN_DIR = join(RUN_PREFIX, 'cwd');

/** The files a run needs, in a private temp directory removed afterwards. */
interface RunFiles {
  /** An empty settings file, so that no `conftest.toml` on disk applies. */
  settings: string;
  /** An empty directory to run in when nothing else decides. */
  emptyDir: string;
  capabilities?: string;
  configPath?: string;
  policyDir?: string;
}

export class ConftestCli {
  constructor(private readonly config: Config) {}

  /**
   * Verify the binary is present and return its version string. Returns
   * null if the binary is unreachable or the version output is malformed.
   */
  async version(signal?: AbortSignal): Promise<string | null> {
    return (await this.versionInfo(signal))?.version ?? null;
  }

  /**
   * The conftest version and, when it says, the version of the OPA it runs
   * policies with: conftest carries its own OPA rather than using `opa`.
   */
  async versionInfo(signal?: AbortSignal): Promise<{ version: string; opa?: string } | null> {
    const result = await this.run(['--version'], signal);
    if (result.exitCode !== 0) return null;
    // Older conftest prints "conftest (version: 0.68.2)"; newer prints
    // "Conftest: 0.71.1" with "OPA: 1.21.1" on the next line.
    const match =
      /conftest\s*\(version:\s*([^)]+)\)/i.exec(result.stdout) ??
      /v?(\d+\.\d+\.\d+\S*)/i.exec(result.stdout);
    const version = match?.[1]?.trim();
    if (!version) return null;
    const opa = /^\s*OPA:\s*v?(\d+\.\d+\.\d+\S*)/im.exec(result.stdout)?.[1];
    return opa === undefined ? { version } : { version, opa };
  }

  /**
   * Run `conftest test` against one or more configuration files. Always
   * uses `--output=json` so output is machine-readable.
   *
   * When `inlineConfig` or `inlinePolicy` are provided, temp files are
   * created and cleaned up automatically. Temp file paths in the JSON
   * output are replaced with `<inline>` before the result is returned so
   * callers never see implementation-internal paths.
   */
  async test(input: ConftestTestInput, signal?: AbortSignal): Promise<SpawnResult> {
    return this.withRunFiles(input, async (files) => {
      const { configPath, policyDir } = files;
      const policies = policyDir !== undefined ? [policyDir] : listOf(input.policy);
      const drive = drivePath([...policies, ...(input.data ?? [])]);
      if (drive.conflict) return drive.conflict;
      const cwd = input.cwd ?? drive.cwd ?? files.emptyDir;
      const args = ['test', '--output=json', '--no-color'];
      args.push(...this.policyArgs(files, policies, input, cwd));
      if (input.allNamespaces) args.push('--all-namespaces');
      else for (const n of listOf(input.namespace)) args.push('--namespace', listValue(n));
      if (input.combine) args.push('--combine');
      if (input.failOnWarn) args.push('--fail-on-warn');
      if (input.ignore) args.push('--ignore', input.ignore);
      // conftest's --parser overrides extension detection, so inline
      // config names its parser explicitly rather than trusting the temp
      // file's extension. A global `parser` wins when both are given.
      const parser =
        input.parser ?? (configPath ? (input.inlineConfigParser ?? 'yaml') : undefined);
      if (parser) args.push('--parser', parser);

      // Config files (positional args, must come last)
      args.push(...(configPath ? [configPath] : (input.files ?? [])));

      return this.sanitizeOutput(
        await this.run(args, signal, cwd, blankConftestEnv()),
        configPath,
        policyDir,
      );
    });
  }

  /**
   * Run `conftest verify` -- executes the `_test.rego` tests inside the
   * policy directory to verify the policies themselves.
   */
  async verify(input: ConftestVerifyInput, signal?: AbortSignal): Promise<SpawnResult> {
    return this.withRunFiles(input, async (files) => {
      const policies = listOf(input.policy);
      const drive = drivePath([...policies, ...(input.data ?? [])]);
      if (drive.conflict) return drive.conflict;
      const cwd = drive.cwd ?? files.emptyDir;
      const args = ['verify', '--output=json', '--no-color'];
      args.push(...this.policyArgs(files, policies, input, cwd));
      for (const n of listOf(input.namespace)) args.push('--namespace', listValue(n));
      return this.run(args, signal, cwd, blankConftestEnv());
    });
  }

  /**
   * The flags `test` and `verify` share. A data path that starts with a drive
   * letter is spelled from the working directory: an OPA before 1.20 mounts
   * the documents of `C:\data` under `data.C`. A policy keeps its spelling,
   * which conftest prints in its errors, and goes by its package anyway.
   */
  private policyArgs(
    files: RunFiles,
    policies: string[],
    input: ConftestPolicyOptions & { data?: string[] },
    cwd: string,
  ): string[] {
    const args = ['--config-file', files.settings];
    for (const p of policies) args.push('--policy', listValue(p));
    for (const d of input.data ?? []) {
      args.push('--data', listValue(/^[A-Za-z]:/.test(d) ? relative(cwd, d) || '.' : d));
    }
    if (files.capabilities !== undefined) args.push('--capabilities', files.capabilities);
    if (input.showBuiltinErrors) args.push('--show-builtin-errors');
    if (input.regoV0) args.push('--rego-version', 'v0');
    return args;
  }

  /**
   * Pull policies from a remote OCI or Git location into a local
   * directory. Stdout is minimal; errors go to stderr.
   */
  async pull(input: ConftestPullInput, signal?: AbortSignal): Promise<SpawnResult> {
    return this.withRunFiles({}, async ({ settings }) => {
      const args = ['pull', '--config-file', settings];
      const target = relativeToParent(input.policy);
      if (target) args.push('--policy', target.name);
      args.push('--', input.url);
      return this.run(args, signal, target?.parent, { ...blankConftestEnv(), ...PULL_GIT_ENV });
    });
  }

  /**
   * Push the local policy bundle to a remote OCI registry. Uses
   * credentials from the host environment (docker login, ORAS, etc.).
   * A `data` setting in a conftest.toml beside the policies would add any
   * folder it names to what is published, so push takes no settings file.
   */
  async push(input: ConftestPushInput, signal?: AbortSignal): Promise<SpawnResult> {
    return this.withRunFiles({}, async ({ settings }) => {
      const colon = colonProblem(listOf(input.policy));
      if (colon !== undefined) return colon;
      const args = ['push', '--config-file', settings];
      const target = relativeToParent(input.policy);
      if (target) args.push('--policy', target.name);
      if (input.regoV0) args.push('--rego-version', 'v0');
      args.push('--', input.repository);
      return this.run(args, signal, target?.parent, blankConftestEnv());
    });
  }

  /**
   * Run `conftest` with the given argv. Tools should prefer the typed
   * methods above; this is the escape hatch for unusual invocations.
   */
  async run(
    args: string[],
    signal?: AbortSignal,
    cwd?: string,
    env?: Record<string, string>,
  ): Promise<SpawnResult> {
    const opts: Parameters<typeof runBinary>[1] = {
      args,
      timeoutMs: this.config.subprocessTimeoutMs,
      maxOutputBytes: this.config.maxSubprocessBytes,
    };
    if (signal !== undefined) opts.signal = signal;
    if (cwd !== undefined) opts.cwd = cwd;
    if (env !== undefined) opts.env = env;
    return runBinary(this.config.conftestBinary, opts);
  }

  // ─── Internal: temp file / directory management ──────────────────────────

  /**
   * Write what the run needs into a private temp directory, run `fn`, then
   * clean up. mkdtemp creates the directory atomically, so no other process
   * can predict or race for it.
   */
  private async withRunFiles(
    input: Pick<
      ConftestTestInput,
      'inlineConfig' | 'inlineConfigParser' | 'inlinePolicy' | 'capabilities'
    >,
    fn: (files: RunFiles) => Promise<SpawnResult>,
  ): Promise<SpawnResult> {
    const root = await mkdtemp(join(tmpdir(), RUN_PREFIX));
    const folder = async (name: string): Promise<string> => {
      const dir = join(root, name);
      await mkdir(dir);
      return dir;
    };
    try {
      const files: RunFiles = {
        settings: join(root, 'conftest.toml'),
        emptyDir: await folder('cwd'),
      };
      await writeFile(files.settings, '');
      if (input.capabilities !== undefined) {
        files.capabilities = join(root, 'capabilities.json');
        await writeFile(files.capabilities, input.capabilities, 'utf8');
      }
      if (input.inlineConfig !== undefined) {
        const name = inlineConfigFilename(input.inlineConfigParser);
        files.configPath = join(await folder('config'), name);
        await writeFile(files.configPath, input.inlineConfig, 'utf8');
      }
      if (input.inlinePolicy !== undefined) {
        files.policyDir = await folder('policy');
        await writeFile(join(files.policyDir, 'policy.rego'), input.inlinePolicy, 'utf8');
      }
      return await fn(files);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  }

  /**
   * Replace the temp inline-config path and temp inline-policy directory
   * path in the stdout JSON with `<inline>` so callers never see
   * implementation-internal temp paths.
   *
   * conftest emits paths inside a JSON array, so each backslash in the
   * path is JSON-encoded as `\\`. We match the JSON-encoded form of the
   * path to handle Windows paths correctly (forward slashes need no
   * special treatment).
   */
  private sanitizeOutput(
    result: SpawnResult,
    configPath: string | undefined,
    policyDir: string | undefined,
  ): SpawnResult {
    if (!configPath && !policyDir) return result;

    // stdout holds a JSON document, where a backslash in the path is encoded
    // as two; stderr holds the raw path. Both spellings are replaced in both
    // streams, since an error message can quote either.
    // OPA's loader inside conftest prints a Windows path without its drive
    // letter, and may use either separator; each spelling is replaced in its
    // raw and JSON-encoded form, longest first so a prefix does not win.
    const forms = (path: string): string[] => {
      const slashes = path.replace(/\\/g, '/');
      const spellings = [
        path,
        path.replace(/^[A-Za-z]:/, ''),
        slashes,
        slashes.replace(/^[A-Za-z]:/, ''),
      ];
      const all = spellings.flatMap((f) => [f, JSON.stringify(f).slice(1, -1)]);
      return [...new Set(all)].filter((f) => f.length > 1).sort((a, b) => b.length - a.length);
    };
    const escapeRe = (s: string): string => s.replace(/[\\^$*+?.()|[\]{}]/g, '\\$&');
    const replaceAll = (text: string, path: string, marker: string): string => {
      let out = text;
      for (const form of forms(path)) out = out.replace(new RegExp(escapeRe(form), 'g'), marker);
      return out;
    };

    let stdout = result.stdout;
    let stderr = result.stderr;
    if (configPath) {
      stdout = replaceAll(stdout, configPath, '<inline>');
      stderr = replaceAll(stderr, configPath, '<inline>');
    }
    if (policyDir) {
      // The policy dir appears as a prefix of file paths; the file name is
      // kept.
      stdout = replaceAll(stdout, policyDir, '<inline-policy>');
      stderr = replaceAll(stderr, policyDir, '<inline-policy>');
    }

    return { ...result, stdout, stderr };
  }
}
