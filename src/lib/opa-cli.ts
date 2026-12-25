/**
 * Wrapper around the local `opa` binary.
 *
 * Tool implementations call into this module rather than spawning
 * subprocesses directly. Every method here builds argv with the flags
 * `opa` actually expects so each tool above can ignore CLI minutiae and
 * just describe its inputs.
 *
 * Inline Rego source is always written to a temp file before invocation.
 * The `-` (read-from-stdin) convention some opa subcommands document is
 * unreliable on Windows, where `-` is treated as a literal filename.
 *
 * The methods do not parse stdout into typed result objects -- different
 * tools need different shapes of the same output and a one-size parser
 * would force conversions both ways. Stdout is JSON whenever
 * `--format=json` is set, and tools call `JSON.parse` on it themselves.
 */
import { existsSync } from 'node:fs';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, sep } from 'node:path';

import type { Config } from '../config.js';
import { loadedBundleType } from './bundle-archive.js';
import { err, Refusal } from './errors.js';
import { isolatedCapabilitiesFile, notIsolated } from './isolation.js';
import { jsonArgText } from './json-coerce.js';
import {
  DRIVE_PATHS_SINCE,
  rewriteLoadPaths,
  spellRelativeToCommonDirectory,
} from './opa-paths.js';
import { checkSchemaRefs } from './schema-refs.js';
import { runBinary, type SpawnResult } from './subprocess.js';
import { mapSubprocessFailure } from './tool-helpers.js';
import { compareVersions } from './versions.js';

/** Input for the formatter. */
export interface FmtInput {
  /** Rego source code to format. */
  source: string;
  /** Format for compatibility with both Rego v1 and the current OPA version (`opa fmt --rego-v1`). */
  regoV1?: boolean;
  /** Read and write the source as Rego v0 (`--v0-compatible`). */
  v0Compatible?: boolean;
  /** With `regoV1`: the source is v1, to be made loadable as v0 too. */
  v1Compatible?: boolean;
  /**
   * Set false to print the formatted text even when it does not parse
   * (`--check-result=false`), to see the lines a failed check names.
   */
  checkResult?: boolean;
}

/** Input for `opa fmt --list` / `opa fmt --write` (file-based formatting). */
export interface FmtWriteInput {
  /** Policy files or directories to format. */
  paths: string[];
  /** Format module(s) to be compatible with both Rego v1 and the current OPA version. */
  regoV1?: boolean;
  /** Opt-in to OPA behaviors prior to the v1.0 release. */
  v0Compatible?: boolean;
  /** Opt-in to OPA v1.0-compatible behaviors. */
  v1Compatible?: boolean;
}

/** Input for `opa check`. */
export interface CheckInput {
  /** Inline Rego source. Mutually exclusive with `paths`. */
  source?: string;
  /** File or directory paths to check. */
  paths?: string[];
  /** Path to a capabilities JSON file (restrict allowed builtins). */
  capabilities?: string;
  /** Run in strict mode (fail on unused vars, deprecated builtins, etc.). */
  strict?: boolean;
  /** Schema directory for input/data validation. */
  schemaDir?: string;
  /** Opt-in to OPA v1.0-compatible behaviors (`opa check --v1-compatible`). */
  v1Compatible?: boolean;
  /** Opt-in to OPA behaviors prior to the v1.0 release (`opa check --v0-compatible`). */
  v0Compatible?: boolean;
  /** Max compilation errors before failing early (`--max-errors`, OPA default 10). */
  maxErrors?: number;
  /** Load `paths` as bundle files or root directories (`--bundle`). Ignored for inline source. */
  bundle?: boolean;
}

/** Input for `opa parse`. */
export interface ParseInput {
  /** Rego source to parse. */
  source: string;
  /**
   * Include source location data in the AST. When true, every AST node
   * gains a `location.text` field (base64-encoded source text) plus
   * `location.row` and `location.col`. Required by rego_explain_undefined
   * to identify which body expression is blocking each rule.
   */
  includeLocations?: boolean;
  /** Read the policy as Rego v0 (`--v0-compatible`). */
  v0Compatible?: boolean;
}

/** Input for `opa inspect`. */
export interface InspectInput {
  /** Path to a bundle archive, directory, or single Rego file. */
  target: string;
  /** Read the policy as Rego v0 (`--v0-compatible`). */
  v0Compatible?: boolean;
}

/** Input for `opa capabilities`. */
export interface CapabilitiesInput {
  /** Print the capabilities of the running OPA instead of a named version. */
  current?: boolean;
  /** A specific capabilities version (e.g. "v0.50.0"). */
  version?: string;
}

/** Input for `opa deps`. */
export interface DepsInput {
  /** Policy/data paths to load before computing dependencies. */
  paths?: string[];
  /** Inline Rego source, loaded together with `paths`. */
  source?: string;
  /** Reference to compute dependencies for, e.g. "data.example.allow". */
  ref: string;
  /** Read the policy as Rego v0. */
  v0Compatible?: boolean;
  /** Load `paths` as bundles (`--bundle`) instead of `--data`. */
  bundle?: boolean;
  /** File and folder names to leave out of `paths` (`--ignore`). */
  ignore?: string[];
}

/** Input for `opa eval`. */
export interface EvalInput {
  /** The query string, e.g. "data.example.allow" or "x := 1; x > 0". */
  query: string;
  /** Inline Rego source. Written to a temp file and added to `--data`. */
  source?: string;
  /** Policy / data file or directory paths. */
  paths?: string[];
  /** Load `paths` as bundles (`--bundle`) instead of `--data`. */
  bundle?: boolean;
  /** File and folder names to leave out of `paths` (`--ignore`). */
  ignore?: string[];
  /** Inline input document, piped via `--stdin-input`; see `jsonArgText`. */
  input?: unknown;
  /** Path to an input JSON file. Mutually exclusive with `input`. */
  inputPath?: string;
  /** Print a partial evaluation as Rego (`source`), or a trace as text (`pretty`), instead of JSON. */
  format?: 'json' | 'source' | 'pretty';
  /** Add a trace at the requested level. */
  explain?: 'full' | 'notes' | 'fails' | 'debug';
  /** Show variable values in a pretty trace (`--var-values`, OPA 0.66 and later). */
  varValues?: boolean;
  /** Evaluate every rule definition: no rule index, no stopping at the first value. */
  exhaustive?: boolean;
  /** Collect built-in errors in `errors` (`--show-builtin-errors`). */
  showBuiltinErrors?: boolean;
  /** Give up after this long, as a Go duration (`--timeout`). */
  timeout?: string;
  /** Add per-rule timing data. */
  profile?: boolean;
  /** Add per-line coverage data. */
  coverage?: boolean;
  /** Add evaluation metrics. */
  metrics?: boolean;
  /** Add detailed instrumentation. */
  instrument?: boolean;
  /** Run partial evaluation. */
  partial?: boolean;
  /** Refs treated as unknown during partial evaluation, e.g. ["input.user"]. */
  unknowns?: string[];
  /**
   * Package the query is evaluated in, passed as `--package`, so a bare
   * reference to a rule of that package resolves without qualification.
   */
  package?: string;
  /**
   * Import statements for the query, each passed as `--import`, in the form
   * they appear in a module: "data.lib", "input.tier as t".
   */
  imports?: string[];
  /** Treat builtin errors as fatal instead of returning undefined. */
  strictBuiltinErrors?: boolean;
  /** Path to a capabilities JSON file. */
  capabilities?: string;
  /** Schema directory for input/data validation. */
  schemaDir?: string;
  /** Read the policy as Rego v0 (`--v0-compatible`). */
  v0Compatible?: boolean;
  /**
   * Evaluate as if every module had `import rego.v2` (`--compatible=v2`).
   * A binary without the flag exits with "unknown flag".
   */
  compatible?: 'v2';
}

/** Input for `opa test`. */
export interface TestInput {
  /** Directories or files to load: the policy as well as its tests. */
  paths: string[];
  /** Inline policy, reported as `source.rego`. */
  source?: string;
  /** Inline test module, reported as `tests.rego`. */
  tests?: string;
  /** Verbose output (per-test pass/fail details). */
  verbose?: boolean;
  /** Emit per-line coverage as a JSON object on stdout (overrides the test-record JSON array format). */
  coverage?: boolean;
  /** Run only tests whose full name (`data.pkg.test_x`) matches this regex. */
  runPattern?: string;
  /** Bench-style timing alongside test results. */
  bench?: boolean;
  /**
   * Minimum coverage percentage gate (0–100). OPA exits non-zero when actual
   * coverage is below this value. Implicitly enables coverage-mode output
   * (same stdout format as `coverage: true`).
   */
  threshold?: number;
  /**
   * Emit local variable values in trace output (`--var-values`). When set,
   * each failing test record includes a `trace` array with per-step variable
   * bindings. Useful for debugging table-driven tests: shows which case in an
   * `every tc in cases { ... }` loop caused the failure.
   */
  varValues?: boolean;
  /**
   * Glob patterns for files to exclude from the test run (`--ignore <pattern>`).
   * Pass one pattern per array element; OPA evaluates each independently.
   * Useful for excluding generated files or fixture directories with no tests.
   */
  ignorePatterns?: string[];
  /**
   * Treat paths as bundle roots (`--bundle`). Required when testing policies
   * structured as OPA bundles (a `.manifest` at the root).
   * Mutually exclusive with plain directory mode.
   */
  bundle?: boolean;
  /**
   * Number of times to repeat each test (`--count N`). Default is 1. Increase
   * to measure test repeatability or spot flaky tests.
   */
  count?: number;
  /**
   * Per-test timeout as a Go duration string, e.g. `"30s"`, `"1m"`.
   * OPA's built-in default is 5s; increase for tests that load large policy
   * sets or call slow built-ins (`--timeout <duration>`).
   */
  timeout?: string;
  /**
   * Enable query explanations on test records (`--explain <mode>`): `fails`
   * traces only failing tests, `full` traces everything, `notes` surfaces
   * `trace()` notes, `debug` is the most verbose. Populates each record's
   * `trace` field.
   */
  explain?: 'fails' | 'full' | 'notes' | 'debug';
  /** Opt in to OPA v1.0-compatible behaviors (`--v1-compatible`). */
  v1Compatible?: boolean;
  /** Read the policy as Rego v0 (`--v0-compatible`). */
  v0Compatible?: boolean;
  /**
   * Report a test as errored at its first built-in error
   * (`--strict-builtin-errors`, OPA 1.23 and later).
   */
  strictBuiltinErrors?: boolean;
}

/** Input for `opa bench`. */
export interface BenchInput {
  /** The query to benchmark. */
  query: string;
  /** Policy / data paths to load. */
  paths?: string[];
  /** Load `paths` as bundles (`--bundle`) instead of `--data`. */
  bundle?: boolean;
  /** File and folder names to leave out of `paths` (`--ignore`). */
  ignore?: string[];
  /** Inline input document, piped via `--stdin-input`; see `jsonArgText`. */
  input?: unknown;
  /** Path to an input JSON file. */
  inputPath?: string;
  /** Number of benchmark iterations. */
  count?: number;
  /** Read the policy as Rego v0 (`--v0-compatible`). */
  v0Compatible?: boolean;
}

/** Input for `opa build`. */
export interface BuildInput {
  /** Policy / data paths to bundle. */
  paths: string[];
  /** Output bundle path (typically `*.tar.gz`). */
  output: string;
  /** Optimization level (0 = none, 2 = aggressive). */
  optimize?: 0 | 1 | 2;
  /** Bundle revision string written to the manifest. */
  revision?: string;
  /** Build target (`rego` for source, `wasm` for compiled WASM). */
  target?: 'rego' | 'wasm';
  /** Entrypoint refs (required when `target=wasm` or `optimize > 0`). */
  entrypoints?: string[];
  /** Path to a signing key for inline signing. */
  signingKey?: string;
  /** Signing algorithm (e.g. `RS256`). */
  signingAlg?: string;
  /** Path to a claims file for inline signing. */
  claimsFile?: string;
  /** Path to a capabilities JSON file. */
  capabilities?: string;
  /** Load `paths` as bundle files or root directories (`--bundle`). Needed to rebuild an existing bundle. */
  bundle?: boolean;
  /** Exclude dependents of entrypoints not reachable from them (`--prune-unused`). */
  pruneUnused?: boolean;
  /** File/directory name patterns to ignore during loading (`--ignore`, e.g. `.*`). */
  ignore?: string[];
  /** Opt in to OPA v1.0-compatible behaviors (`--v1-compatible`). */
  v1Compatible?: boolean;
  /** Read the policy as Rego v0 (`--v0-compatible`). */
  v0Compatible?: boolean;
  /** PEM public key / HMAC secret path to re-verify a signed bundle during build (`--verification-key`). */
  verificationKey?: string;
  /** Key ID for verification (`--verification-key-id`, OPA default `default`). */
  verificationKeyId?: string;
  /** Scope the signature being verified must carry (`--scope`). */
  scope?: string;
}

/** Input for `opa sign`. */
export interface SignInput {
  /** Path to a bundle directory or archive. */
  bundle: string;
  /**
   * Path to the PEM private key (RSA or ECDSA). For HMAC algorithms OPA
   * accepts either the raw secret or a path to a file holding it; the tool
   * layer only ever passes a validated path.
   */
  signingKey: string;
  /** Signing algorithm (e.g. `RS256`). Defaults to `RS256` in OPA. */
  signingAlg?: string;
  /** Path to a claims file. `keyid` and `scope` are set this way; `opa sign` has no flags for them. */
  claimsFile?: string;
  /**
   * Directory that receives `.signatures.json` (`--output-file-path`).
   * OPA defaults this to the process working directory, which for a
   * long-running server is never where the caller wants the file.
   */
  outputDir: string;
  /**
   * Working directory for opa. OPA records each signed file under the bundle
   * path exactly as given, so for a directory the tool passes the parent here
   * and the directory name as `bundle`; the signature then names files as
   * `<name>/<file>` and stays valid wherever the directory sits under that name.
   */
  cwd?: string;
}

/** Input for `opa exec` -- batch evaluation against multiple input files. */
export interface ExecInput {
  /** One or more input file paths (JSON/YAML) or directories to evaluate. */
  inputPaths: string[];
  /** The policy decision (entrypoint) to evaluate for each input, e.g. `data.authz.allow`. */
  decision: string;
  /**
   * Bundles to load the policy from, each a `.tar.gz` archive or a bundle
   * directory passed as its own `--bundle`. `opa exec` has no `--data` flag,
   * so plain policy files reach it built into a bundle first.
   */
  bundles: string[];
  /** Exit non-zero when any decision is undefined or errors (`--fail`). */
  fail?: boolean;
  /** Exit non-zero when any decision is defined or errors (`--fail-defined`). */
  failDefined?: boolean;
  /** Exit non-zero when any decision result is non-empty or errors (`--fail-non-empty`). */
  failNonEmpty?: boolean;
  /** Per-exec evaluation timeout as a Go duration (e.g. `30s`, `5m`). Bounded by the subprocess kill timeout. */
  timeout?: string;
  /** Opt in to OPA v1.0-compatible behaviors (`--v1-compatible`). */
  v1Compatible?: boolean;
  /** Read the policy as Rego v0 (`--v0-compatible`). */
  v0Compatible?: boolean;
}

/** Input for bundle signature verification via `opa build --verification-key`. */
export interface BundleVerifyInput {
  /** Path to the signed bundle directory or `.tar.gz` archive. */
  bundle: string;
  /**
   * Path to the PEM file containing the public key (RSA/ECDSA), or for
   * HMAC algorithms a file holding the secret.
   */
  verificationKey: string;
  /**
   * Name the key is registered under (`--verification-key-id`, default
   * `default`). With a single key OPA does not check it against the
   * signature's `keyid` claim; only `scope` is enforced.
   */
  verificationKeyId?: string;
  /** Signing algorithm used when the bundle was signed (e.g. `RS256`, `HS256`). */
  signingAlg?: string;
  /**
   * Expected `scope` value in the bundle signature. Required when the
   * bundle was signed with a claims file that sets `scope`.
   */
  scope?: string;
  /** Load the bundle as Rego v0 (`--v0-compatible`). */
  v0Compatible?: boolean;
  /** Working directory for opa; see `SignInput.cwd`. */
  cwd?: string;
}

export interface BundleVerifyResult extends SpawnResult {
  /**
   * Set when opa exits 0: what the archive it wrote holds. A `delta` bundle
   * was loaded without any signature check by OPA before 1.21.3, so only
   * `snapshot` means the signature was verified. See `bundle-archive.ts`.
   */
  loaded?: 'snapshot' | 'delta' | 'unreadable';
}

/**
 * Wrapper around the local `opa` binary.
 *
 * Methods do not throw on `opa` errors -- non-zero exit codes are
 * surfaced on the returned `SpawnResult` so tools can map them to
 * structured error envelopes at their layer. They DO throw on
 * caller-side bugs (e.g. an empty `paths` array passed where one is
 * required), since those represent contract violations.
 */
/** The result for load paths that no single working directory can serve. */
function driveConflict(drives: string[]): SpawnResult {
  return {
    exitCode: 1,
    stdout: '',
    stderr:
      `load paths span more than one drive (${drives.join(', ')}). ` +
      'opa reads an absolute path as prefix:path, so on Windows it can load documents ' +
      'from only one drive at a time. Use paths on a single drive.',
    timedOut: false,
    aborted: false,
    durationMs: 0,
  };
}

/** What each `opa` binary last answered to `opa version`. */
const versions = new Map<string, Promise<string | null>>();

interface Loaded {
  paths?: string[];
  bundle?: boolean;
  ignore?: string[];
}

/**
 * What a command loads: `paths` as `--data` or `--bundle` with the names left
 * out of them, and the temp file of an inline source, which is never a bundle.
 */
function loadArgs(input: Loaded, sourcePath: string | undefined): string[] {
  const flag = input.bundle ? '--bundle' : '--data';
  return [
    ...(input.paths ?? []).flatMap((path) => [flag, path]),
    ...(sourcePath === undefined ? [] : ['--data', sourcePath]),
    ...ignoreArgs(input.ignore),
  ];
}

/**
 * One `--ignore` per pattern. The flag reads its value as a line of CSV, so a
 * name holding a comma has to be quoted to stay one name.
 */
function ignoreArgs(patterns: readonly string[] | undefined): string[] {
  return (patterns ?? []).flatMap((p) => [
    '--ignore',
    /[",\r\n]/.test(p) ? `"${p.replace(/"/g, '""')}"` : p,
  ]);
}

export class OpaCli {
  /** `offline`: a policy this evaluates or tests reaches no host and no file, whatever the configuration. */
  constructor(
    private readonly config: Config,
    private readonly options: { offline?: boolean } = {},
  ) {}

  /** Does what this evaluates have to be kept in? */
  private get confined(): boolean {
    return this.config.isolatePolicies === true || this.options.offline === true;
  }

  /**
   * Verify the binary is present and report its version.
   * Returns null if the binary is unreachable or output is malformed.
   */
  async version(signal?: AbortSignal): Promise<string | null> {
    const asked = this.run(['version'], undefined, signal).then((result) => {
      if (result.exitCode !== 0) return null;
      const match = /Version:\s*(\S+)/i.exec(result.stdout);
      return match?.[1] ?? null;
    });
    // A later run that fails, or is cancelled, does not unlearn the answer.
    const known = versions.get(this.config.opaBinary);
    versions.set(
      this.config.opaBinary,
      asked.then(
        (version) => version ?? known ?? null,
        () => known ?? null,
      ),
    );
    return asked;
  }

  /**
   * Whether this binary takes an absolute Windows load path as it is. Answered
   * from the version the server asked for at startup, waiting for one still on
   * its way and never asking again: unknown is no, since the rewritten
   * spelling loads the same documents on every version.
   */
  private async takesDrivePaths(): Promise<boolean> {
    const version = await versions.get(this.config.opaBinary);
    return typeof version === 'string' && (compareVersions(version, DRIVE_PATHS_SINCE) ?? -1) >= 0;
  }

  // ─── Authoring ───────────────────────────────────────────────────────

  /**
   * Format Rego source. Stdout contains the formatted output. Reports
   * `exitCode: 0` even when no changes are needed -- callers compare
   * input vs output to detect a no-op.
   */
  async fmt(input: FmtInput, signal?: AbortSignal): Promise<SpawnResult> {
    const args = ['fmt'];
    if (input.regoV1) args.push('--rego-v1');
    if (input.v0Compatible) args.push('--v0-compatible');
    if (input.v1Compatible) args.push('--v1-compatible');
    if (input.checkResult === false) args.push('--check-result=false');
    return this.withTempSource(input.source, (path) =>
      this.run([...args, path], undefined, signal),
    );
  }

  /**
   * List files that would be reformatted. Stdout is one absolute path per
   * line for each file that is not already canonical. Exit 0 on success,
   * non-zero (exit 2) if any file cannot be parsed.
   *
   * NOTE: --list and --write are mutually exclusive in OPA: passing both
   * suppresses the write. Always use separate fmtList + fmtWrite calls.
   */
  async fmtList(input: FmtWriteInput, signal?: AbortSignal): Promise<SpawnResult> {
    if (input.paths.length === 0) {
      throw new Error('opa fmt requires at least one path');
    }
    const args = ['fmt', '--list'];
    if (input.regoV1) args.push('--rego-v1');
    if (input.v0Compatible) args.push('--v0-compatible');
    if (input.v1Compatible) args.push('--v1-compatible');
    args.push(...input.paths);
    return this.run(args, undefined, signal);
  }

  /**
   * Overwrite each file with its canonically formatted version. Exit 0 on
   * success, non-zero (exit 2) if any file cannot be parsed.
   */
  async fmtWrite(input: FmtWriteInput, signal?: AbortSignal): Promise<SpawnResult> {
    if (input.paths.length === 0) {
      throw new Error('opa fmt requires at least one path');
    }
    const args = ['fmt', '--write'];
    if (input.regoV1) args.push('--rego-v1');
    if (input.v0Compatible) args.push('--v0-compatible');
    if (input.v1Compatible) args.push('--v1-compatible');
    args.push(...input.paths);
    return this.run(args, undefined, signal);
  }

  /**
   * Type-check Rego. Returns `exitCode: 0` and empty `stdout` when the
   * policy is valid. On failure, `exitCode` is non-zero and the JSON
   * error report is written to **stderr** (this is OPA's actual
   * behavior -- tools must read `stderr`, not `stdout`, for `check`
   * diagnostics). Either inline `source` or one or more `paths` must be
   * provided.
   */
  async check(input: CheckInput, signal?: AbortSignal): Promise<SpawnResult> {
    if (!input.source && !input.paths?.length) {
      throw new Error('opa check requires either source or at least one path');
    }
    const args = ['check', '--format=json'];
    if (input.strict) args.push('--strict');
    if (input.v1Compatible) args.push('--v1-compatible');
    if (input.v0Compatible) args.push('--v0-compatible');
    if (input.capabilities) args.push('--capabilities', input.capabilities);
    if (input.schemaDir) args.push('--schema', input.schemaDir);
    if (input.maxErrors !== undefined) args.push('--max-errors', String(input.maxErrors));
    if (input.source !== undefined) {
      // --bundle is meaningless for a single temp source file, so it is only
      // applied in the paths branch below.
      return this.withTempSource(input.source, (path) =>
        // A module opened by the loader is found only when the child runs on
        // its drive; see lib/opa-paths.ts. Declared, not respelled.
        this.run([...args, path], undefined, signal, [path]),
      );
    }
    if (input.bundle) args.push('--bundle');
    args.push(...(input.paths ?? []));
    return this.run(args, undefined, signal, input.paths ?? []);
  }

  /**
   * Parse Rego source to a JSON AST. Stdout is the AST as JSON.
   * Set `includeLocations: true` to add base64-encoded source text and
   * row/col data to every AST node (`--json-include locations,-comments`).
   */
  async parse(input: ParseInput, signal?: AbortSignal): Promise<SpawnResult> {
    return this.withTempSource(input.source, (path) => {
      const args = ['parse', '--format=json'];
      if (input.includeLocations) args.push('--json-include', 'locations,-comments');
      if (input.v0Compatible) args.push('--v0-compatible');
      args.push(path);
      return this.run(args, undefined, signal);
    });
  }

  /**
   * Inspect a bundle, directory, or single Rego file. Returns its
   * packages, namespaces, manifest, and annotations as JSON on stdout.
   */
  async inspect(input: InspectInput, signal?: AbortSignal): Promise<SpawnResult> {
    const args = ['inspect', '--format=json', '--annotations'];
    if (input.v0Compatible) args.push('--v0-compatible');
    args.push(input.target);
    return this.run(args, undefined, signal, [input.target]);
  }

  /**
   * Print available capabilities. With `current=true`, prints the
   * capabilities of the running OPA. With a `version`, prints those of
   * a specific named version. Without either, lists available named
   * versions.
   */
  async capabilities(input: CapabilitiesInput = {}, signal?: AbortSignal): Promise<SpawnResult> {
    const args = ['capabilities'];
    if (input.current) args.push('--current');
    if (input.version) args.push('--version', input.version);
    return this.run(args, undefined, signal);
  }

  /**
   * Static dependency analysis for a Rego ref. Stdout is JSON with the
   * `base` and `virtual` document references the ref depends on.
   */
  async deps(input: DepsInput, signal?: AbortSignal): Promise<SpawnResult> {
    const { source } = input;
    if (source !== undefined) {
      return this.withTempSource(source, (path) => this.depsOf(input, path, signal));
    }
    return this.depsOf(input, undefined, signal);
  }

  private async depsOf(
    input: DepsInput,
    sourcePath: string | undefined,
    signal: AbortSignal | undefined,
  ): Promise<SpawnResult> {
    const loadPaths = [...(input.paths ?? []), ...(sourcePath === undefined ? [] : [sourcePath])];
    if (loadPaths.length === 0) {
      throw new Error('opa deps requires at least one path');
    }
    const args = ['deps', '--format=json'];
    if (input.v0Compatible) args.push('--v0-compatible');
    args.push(...loadArgs(input, sourcePath), input.ref);
    return this.run(args, undefined, signal, loadPaths);
  }

  // ─── Evaluation ──────────────────────────────────────────────────────

  /**
   * Evaluate a query against a policy + input. Stdout is JSON with the
   * standard `{result: [...]}` shape (plus optional explain, profile,
   * coverage, and metrics sections).
   */
  async eval(input: EvalInput, signal?: AbortSignal): Promise<SpawnResult> {
    // Inline source becomes a temp file added to --data.
    const { source } = input;
    await this.refuseSchemaRefs(input, [source], signal);
    if (source !== undefined) {
      return this.withTempSource(source, (path) => this.evalLoaded(input, path, signal));
    }
    return this.evalLoaded(input, undefined, signal);
  }

  private async evalLoaded(
    input: EvalInput,
    sourcePath: string | undefined,
    signal: AbortSignal | undefined,
  ): Promise<SpawnResult> {
    const args = ['eval', `--format=${input.format ?? 'json'}`, ...loadArgs(input, sourcePath)];
    if (input.inputPath) args.push('--input', input.inputPath);
    if (input.explain) args.push('--explain', input.explain);
    if (input.varValues) args.push('--var-values');
    if (input.exhaustive) args.push('--disable-indexing', '--disable-early-exit');
    if (input.showBuiltinErrors) args.push('--show-builtin-errors');
    if (input.timeout) args.push('--timeout', input.timeout);
    // opa prints ten rows unless told otherwise, and not that there were more.
    if (input.profile) args.push('--profile', '--profile-limit', '0');
    if (input.coverage) args.push('--coverage');
    if (input.metrics) args.push('--metrics');
    if (input.instrument) args.push('--instrument');
    if (input.partial) args.push('--partial');
    for (const ref of input.unknowns ?? []) args.push('--unknowns', ref);
    if (input.strictBuiltinErrors) args.push('--strict-builtin-errors');
    if (input.package) args.push('--package', input.package);
    for (const imp of input.imports ?? []) args.push('--import', imp);
    if (input.capabilities) args.push('--capabilities', input.capabilities);
    if (input.schemaDir) args.push('--schema', input.schemaDir);
    // --v0-compatible reads the query as v0 as well, where `in` and `every`
    // are keywords only once imported.
    if (input.v0Compatible) args.push('--v0-compatible', '--import', 'future.keywords');
    if (input.compatible) args.push(`--compatible=${input.compatible}`);

    let stdin: string | undefined;
    if (input.input !== undefined) {
      args.push('--stdin-input');
      stdin = jsonArgText(input.input);
    }

    // After `--`, since a query such as `-1 < 0` would be read as a flag.
    args.push('--', input.query);
    const loadPaths = [...(input.paths ?? []), ...(sourcePath === undefined ? [] : [sourcePath])];
    return this.run(args, stdin, signal, loadPaths);
  }

  /**
   * Run Rego unit tests. Stdout is JSON with per-test pass/fail.
   */
  async test(input: TestInput, signal?: AbortSignal): Promise<SpawnResult> {
    const { source, tests } = input;
    await this.refuseSchemaRefs(
      { ...input, ignore: input.ignorePatterns },
      [source, tests],
      signal,
    );
    const inline = [
      { name: 'source.rego', text: source },
      { name: 'tests.rego', text: tests },
    ].filter((module) => module.text?.trim());
    if (inline.length === 0) return this.testLoaded(input, signal);

    const dir = await mkdtemp(join(tmpdir(), 'orygn-opa-mcp-'));
    try {
      const files: string[] = [];
      for (const { name, text } of inline) {
        await writeFile(join(dir, name), text!, 'utf8');
        files.push(join(dir, name));
      }
      const result = await this.testLoaded({ ...input, paths: [...input.paths, ...files] }, signal);
      // The modules are named by argument, not by where they were written. An
      // opa before 1.20 leaves the drive out of a path it prints.
      const folder = dir + sep;
      const spellings = [folder, folder.replace(/^[A-Za-z]:/, '')].flatMap((path) => [
        JSON.stringify(path).slice(1, -1),
        path,
      ]);
      const named = (text: string): string =>
        spellings.reduce((out, path) => out.replaceAll(path, ''), text);
      return { ...result, stdout: named(result.stdout), stderr: named(result.stderr) };
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  }

  private async testLoaded(input: TestInput, signal?: AbortSignal): Promise<SpawnResult> {
    if (input.paths.length === 0) {
      throw new Error('opa test requires at least one path');
    }
    const args = ['test', '--format=json'];
    if (input.verbose) args.push('--verbose');
    if (input.coverage) args.push('--coverage');
    if (input.bench) args.push('--bench');
    if (input.bundle) args.push('--bundle');
    if (input.runPattern) args.push('--run', input.runPattern);
    if (input.varValues) args.push('--var-values');
    if (input.threshold !== undefined) args.push('--threshold', String(input.threshold));
    args.push(...ignoreArgs(input.ignorePatterns));
    if (input.count !== undefined) args.push('--count', String(input.count));
    if (input.timeout) args.push('--timeout', input.timeout);
    if (input.explain) args.push('--explain', input.explain);
    if (input.v1Compatible) args.push('--v1-compatible');
    if (input.v0Compatible) args.push('--v0-compatible');
    if (input.strictBuiltinErrors) args.push('--strict-builtin-errors');
    args.push(...input.paths);
    return this.run(args, undefined, signal, input.paths);
  }

  /**
   * Benchmark a query. Stdout is JSON with iteration timing statistics.
   */
  async bench(input: BenchInput, signal?: AbortSignal): Promise<SpawnResult> {
    const args = ['bench', '--format=json', ...loadArgs(input, undefined)];
    if (input.inputPath) args.push('--input', input.inputPath);
    if (input.count !== undefined) args.push('--count', String(input.count));
    if (input.v0Compatible) args.push('--v0-compatible', '--import', 'future.keywords');

    let stdin: string | undefined;
    if (input.input !== undefined) {
      args.push('--stdin-input');
      stdin = jsonArgText(input.input);
    }

    args.push('--', input.query);
    return this.run(args, stdin, signal, input.paths ?? []);
  }

  // ─── Bundles ─────────────────────────────────────────────────────────

  /** Build a deployable bundle from policy + data paths. */
  async build(input: BuildInput, signal?: AbortSignal): Promise<SpawnResult> {
    if (input.paths.length === 0) {
      throw new Error('opa build requires at least one input path');
    }
    const args = ['build', '-o', input.output];
    if (input.optimize !== undefined) args.push('--optimize', String(input.optimize));
    if (input.revision) args.push('--revision', input.revision);
    if (input.target) args.push('--target', input.target);
    for (const ep of input.entrypoints ?? []) args.push('--entrypoint', ep);
    if (input.signingKey) args.push('--signing-key', input.signingKey);
    if (input.signingAlg) args.push('--signing-alg', input.signingAlg);
    if (input.claimsFile) args.push('--claims-file', input.claimsFile);
    if (input.capabilities) args.push('--capabilities', input.capabilities);
    if (input.bundle) args.push('--bundle');
    if (input.pruneUnused) args.push('--prune-unused');
    if (input.v1Compatible) args.push('--v1-compatible');
    if (input.v0Compatible) args.push('--v0-compatible');
    args.push(...ignoreArgs(input.ignore));
    if (input.verificationKey) args.push('--verification-key', input.verificationKey);
    if (input.verificationKeyId) args.push('--verification-key-id', input.verificationKeyId);
    if (input.scope) args.push('--scope', input.scope);
    // opa build names each module in the archive by the path it was loaded
    // through, so the paths go relative to their common directory; absolute,
    // they put the builder's home directory into the bundle. See
    // lib/opa-paths.ts. After `--`, a path that starts with a dash is still
    // a path.
    const spelled = spellRelativeToCommonDirectory(input.paths);
    if (spelled.conflict) return driveConflict(spelled.conflict.drives);
    args.push('--', ...spelled.paths);
    return this.run(args, undefined, signal, [], spelled.cwd);
  }

  /**
   * Sign a bundle with `opa sign`, writing `.signatures.json` into
   * `input.outputDir`.
   *
   * `--bundle` is a boolean flag on `opa sign`; the bundle path is positional
   * and goes after `--` so it can never be parsed as a flag.
   */
  async sign(input: SignInput, signal?: AbortSignal): Promise<SpawnResult> {
    const args = ['sign', '--bundle', '--signing-key', input.signingKey];
    if (input.signingAlg) args.push('--signing-alg', input.signingAlg);
    if (input.claimsFile) args.push('--claims-file', input.claimsFile);
    args.push('--output-file-path', input.outputDir, '--', input.bundle);
    return this.run(args, undefined, signal, [], input.cwd);
  }

  /**
   * Verify a signed bundle.
   *
   * OPA has no standalone verify command, and `opa eval` accepts no
   * `--verification-key` at all. The flag lives on `opa build` and `opa run`.
   * Build reads the key, checks the JWT against it, compares the scope claim,
   * then checks every file, then parses, and exits non-zero at the first
   * failure with the reason on stdout. The rebuilt archive goes to a private
   * temp directory and is discarded once read for `loaded`: it is a side
   * effect of the only verification path OPA offers, not a result.
   */
  async bundleVerify(input: BundleVerifyInput, signal?: AbortSignal): Promise<BundleVerifyResult> {
    const tmpDir = await mkdtemp(join(tmpdir(), 'orygn-opa-mcp-verify-'));
    try {
      const output = join(tmpDir, 'verified.tar.gz');
      const args = ['build', '--bundle', '--verification-key', input.verificationKey];
      if (input.verificationKeyId) args.push('--verification-key-id', input.verificationKeyId);
      if (input.signingAlg) args.push('--signing-alg', input.signingAlg);
      if (input.scope) args.push('--scope', input.scope);
      if (input.v0Compatible) args.push('--v0-compatible');
      args.push('-o', output, '--', input.bundle);
      const result = await this.run(args, undefined, signal, [], input.cwd);
      if (result.exitCode !== 0) return result;
      return { ...result, loaded: await loadedBundleType(output) };
    } finally {
      await rm(tmpDir, { recursive: true, force: true });
    }
  }

  /**
   * Batch-evaluate a policy decision against one or more input files using
   * `opa exec`. Each input file is evaluated independently; results are
   * returned as a JSON array with one entry per file.
   */
  async exec(input: ExecInput, signal?: AbortSignal): Promise<SpawnResult> {
    if (input.inputPaths.length === 0) {
      throw new Error('opa exec requires at least one input path');
    }
    const args = ['exec', '--format=json', '--decision', input.decision];
    for (const b of input.bundles) args.push('--bundle', b);
    if (input.fail) args.push('--fail');
    if (input.failDefined) args.push('--fail-defined');
    if (input.failNonEmpty) args.push('--fail-non-empty');
    if (input.timeout) args.push('--timeout', input.timeout);
    if (input.v1Compatible) args.push('--v1-compatible');
    if (input.v0Compatible) args.push('--v0-compatible');
    // The --bundle roots are mounted. The positional input files are read as
    // the input document for each evaluation, not mounted, so they are left
    // exactly as given. `opa exec` drops the drive from a bundle path on every
    // version, so the rewrite is not left to `run`, which skips it for a
    // recent opa.
    args.push(...input.inputPaths);
    const rewritten = rewriteLoadPaths(args, input.bundles);
    if (rewritten.conflict) return driveConflict(rewritten.conflict.drives);
    return this.run(rewritten.args, undefined, signal, [], rewritten.cwd);
  }

  /**
   * When confined, refuse a policy whose `schemas:` annotation refers to a host
   * or out of the allowed folders: opa opens what it names while it compiles,
   * and the errors quote it. Capabilities do not cover a `file:` ref.
   */
  private async refuseSchemaRefs(
    input: { paths?: string[]; v0Compatible?: boolean; bundle?: boolean; ignore?: string[] },
    modules: ReadonlyArray<string | undefined>,
    signal: AbortSignal | undefined,
  ): Promise<void> {
    if (!this.confined) return;
    const refs = await checkSchemaRefs(
      this,
      this.config,
      {
        paths: input.paths ?? [],
        modules: modules.flatMap((source) =>
          source === undefined ? [] : [{ source, name: 'the policy' }],
        ),
        bundle: input.bundle === true,
        archives: true,
        ignore: input.ignore,
        ...(input.v0Compatible ? { v0Compatible: true } : {}),
      },
      signal,
    );
    if ('ok' in refs) throw new Refusal(refs);
    if (refs.remote.length > 0) {
      const why = `a \`schemas:\` annotation refers to ${refs.remote[0]}`;
      if (this.config.isolatePolicies) throw notIsolated(why);
      throw new Refusal(
        err('INVALID_INPUT', `Not run: ${why}, and this tool makes no requests.`, {
          hint: 'Copy the schema under `definitions` and refer to it as `#/definitions/...`.',
        }),
      );
    }
  }

  /**
   * The same command unable to reach the network or files, or a refusal. Only
   * the commands that evaluate a policy are concerned.
   */
  private async isolate(args: string[], signal?: AbortSignal): Promise<string[]> {
    const [command, ...rest] = args;
    if (this.config.isolatePolicies && (command === 'bench' || command === 'exec')) {
      throw notIsolated(
        `\`opa ${command}\` has no way to restrict a policy`,
        command === 'exec' ? 'Use rego_eval with `inputs`.' : undefined,
      );
    }
    if (command !== 'eval' && command !== 'test') return args;
    const file = await isolatedCapabilitiesFile(this.config.opaBinary, async () => {
      const printed = await this.capabilities({ current: true }, signal);
      const failure = mapSubprocessFailure(printed, 'opa');
      if (failure) throw new Refusal(failure);
      return printed.stdout;
    });
    return [command, '--capabilities', file, ...rest];
  }

  // ─── Low-level escape hatch ──────────────────────────────────────────

  /**
   * Run `opa` with the given argv and optional stdin. Tools should
   * prefer the typed methods above, but this exists for the rare cases
   * the typed surface does not yet cover.
   *
   * `cwd` is for commands whose output location defaults to the working
   * directory; the server's own cwd is never a place a tool should write.
   */
  async run(
    args: string[],
    stdin?: string,
    signal?: AbortSignal,
    /**
     * The arguments OPA will mount as documents. On Windows, OPA before 1.20
     * mounts an absolute one under its drive letter, so for it these are
     * rewritten relative to a working directory the child then runs in. Files
     * OPA merely opens (`--input`, `--signing-key`, `--capabilities`, `-o`)
     * must NOT be listed: they work absolute, and rewriting them risks a
     * spurious drive conflict.
     * See lib/opa-paths.ts.
     */
    loadPaths: readonly string[] = [],
    /**
     * Run the child here. Used where OPA binds behaviour to the path it is
     * given rather than to the file it opens, as `opa sign` does for a
     * directory bundle. A rewritten load path derives its own working
     * directory, and the two are never needed by the same command.
     */
    cwd?: string,
  ): Promise<SpawnResult> {
    if (this.confined) args = await this.isolate(args, signal);
    const rewritten =
      loadPaths.length === 0 || process.platform !== 'win32' || (await this.takesDrivePaths())
        ? { args }
        : rewriteLoadPaths(args, loadPaths);
    if (rewritten.conflict) return driveConflict(rewritten.conflict.drives);

    const opts: Parameters<typeof runBinary>[1] = {
      args: rewritten.args,
      timeoutMs: this.config.subprocessTimeoutMs,
      maxOutputBytes: this.config.maxSubprocessBytes,
    };
    if (stdin !== undefined) opts.stdin = stdin;
    if (signal !== undefined) opts.signal = signal;
    const runCwd = cwd ?? rewritten.cwd;
    if (runCwd !== undefined) {
      // A working directory that vanished after validation makes spawn fail
      // with the same ENOENT a missing binary produces, which would be
      // reported as OPA_BINARY_NOT_FOUND. Name the real cause instead.
      if (!existsSync(runCwd)) {
        return {
          exitCode: 1,
          stdout: '',
          stderr: `working directory does not exist: ${runCwd}`,
          timedOut: false,
          aborted: false,
          durationMs: 0,
        };
      }
      opts.cwd = runCwd;
    }
    const result = await runBinary(this.config.opaBinary, opts);
    // Without these two the policy does not compile, which is not its fault.
    // As the replacement in a `with`, opa takes the name for a variable.
    if (
      this.options.offline &&
      !this.config.isolatePolicies &&
      result.exitCode !== 0 &&
      /undefined function json\.(?:match|verify)_schema|var json is unsafe/.test(
        result.stdout + result.stderr,
      )
    ) {
      throw new Refusal(
        err(
          'INVALID_INPUT',
          'Not run: the policy uses json.match_schema or json.verify_schema, which can open files, and this tool keeps a policy from them.',
          { hint: 'Use rego_eval with `inputs` of your own.' },
        ),
      );
    }
    return result;
  }

  // ─── Internal: temp file management ──────────────────────────────────

  /**
   * Write `source` to a private temp directory (mode 0700) created with
   * mkdtemp. The directory and its contents are removed on completion.
   * mkdtemp is safe: the directory is created atomically (O_CREAT|O_EXCL)
   * so no other process can predict or race for the path.
   */
  private async withTempSource<T>(source: string, fn: (path: string) => Promise<T>): Promise<T> {
    const tmpDir = await mkdtemp(join(tmpdir(), 'orygn-opa-mcp-'));
    const filePath = join(tmpDir, 'input.rego');
    await writeFile(filePath, source, 'utf8');
    try {
      return await fn(filePath);
    } finally {
      await rm(tmpDir, { recursive: true, force: true });
    }
  }
}
