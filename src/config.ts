/**
 * Centralized configuration loaded from environment variables.
 *
 * Environment variables are the only configuration surface -- there is no
 * config file, no flags. This matches how MCP clients (Claude Desktop,
 * Cursor, VS Code) pass config via the `env` object in their JSON.
 */
import { tmpdir } from 'node:os';
import { isAbsolute, join, posix, win32 } from 'node:path';

import { z } from 'zod';

import { resolveBinary } from './lib/resolve-binary.js';
import { parseToolsets, TOOLSET_NAMES } from './toolsets.js';
import { ON_OFF, settingValue } from './lib/setting-value.js';

import { DEFAULT_MAX_OUTPUT_BYTES } from './lib/subprocess.js';

/**
 * Whether a `*_BINARY` value is acceptable on `platform`: a bare command
 * name, looked up on PATH by the spawn, or an absolute path. A relative path
 * would resolve against wherever the client happened to launch the server.
 * On Windows a path with a leading separator and no drive counts as absolute
 * to `isAbsolute`, yet it resolves against the current drive, the same hazard
 * as the drive-relative `C:regal.exe`; a UNC path starts with two separators
 * and is fine.
 */
export function isBinarySpec(value: string, platform: NodeJS.Platform = process.platform): boolean {
  if (value === '.' || value === '..') return false;
  if (!/[\\/]/.test(value) && !/^[A-Za-z]:/.test(value)) return true;
  if (platform === 'win32' && /^[\\/](?![\\/])/.test(value)) return false;
  return (platform === 'win32' ? win32 : posix).isAbsolute(value);
}

const binarySchema = (name: string) =>
  z
    .string()
    .refine((v) => isBinarySpec(v), {
      message: 'must be a bare command name found on PATH, or an absolute path',
    })
    .default(name);

/**
 * Node clamps a timer of 2^31 ms or more to 1 ms, with only a process warning.
 * A large value reads as "effectively no timeout" and produced the opposite:
 * every subprocess and every HTTP call timed out immediately.
 */
const MAX_TIMER_MS = 2_147_483_647;
const TIMER_TOO_LARGE =
  'Timeout must be below 2147483647 ms (about 24 days). Node clamps anything larger to 1 ms, which times out every call immediately.';

/**
 * A setting that is on or off. A value that says neither stops the server:
 * someone who wrote `OPA_MCP_ISOLATE_POLICIES=enabled` takes it to be on.
 */
const onOff = z
  .string()
  .refine((value) => Object.hasOwn(ON_OFF, value.toLowerCase()), {
    error: ({ input }) => `${JSON.stringify(input)} is neither on nor off; use 1 or 0`,
  })
  .transform((value): boolean | undefined => ON_OFF[value.toLowerCase()] || undefined);

const ConfigSchema = z.object({
  /** Base URL of a running OPA server (used by `opa_*` runtime tools). */
  opaUrl: z
    .string()
    .url()
    .refine((u) => u.startsWith('http://') || u.startsWith('https://'), {
      message: 'OPA_URL must use the http or https scheme.',
    })
    .default('http://localhost:8181'),

  /** Optional bearer token for OPA running with `--authentication=token`. */
  opaToken: z.string().optional(),

  /** Path to the `opa` binary. Defaults to `opa` on PATH, else the bundled one. */
  opaBinary: binarySchema('opa'),

  /** Path to the `regal` binary. Defaults to `regal` on PATH, else the bundled one. */
  regalBinary: binarySchema('regal'),

  /** Path to the `conftest` binary. Defaults to `conftest` on PATH. */
  conftestBinary: binarySchema('conftest'),

  /** Hard timeout in ms for any spawned subprocess (opa, regal). */
  subprocessTimeoutMs: z.coerce
    .number()
    .int()
    .positive()
    .max(MAX_TIMER_MS, TIMER_TOO_LARGE)
    .default(30_000),

  /** HTTP request timeout for OPA REST API calls. */
  httpTimeoutMs: z.coerce
    .number()
    .int()
    .positive()
    .max(MAX_TIMER_MS, TIMER_TOO_LARGE)
    .default(15_000),

  /**
   * Allow-listed root directories for file path inputs. Tools that accept
   * filesystem paths reject anything outside these roots. Empty by
   * default -- file-based tools refuse to read from disk until the
   * operator explicitly opts in via `OPA_MCP_ALLOWED_PATHS`.
   */
  allowedPaths: z
    .array(
      // A relative root is resolved against the server's working directory,
      // which for a stdio server is wherever the client happened to launch it.
      // The same configuration would then permit different directories on
      // different machines, so it is refused rather than guessed at, which is
      // what the documentation has always said happens.
      // The entry is named, so a list of several says which one is wrong.
      z.string().refine(isAbsolute, {
        error: ({ input }) => {
          const entry = String(input);
          return /^["']|["']$/.test(entry)
            ? `${JSON.stringify(entry)} must be an absolute path, and its quotes do not pair up`
            : `${JSON.stringify(entry)} must be an absolute path`;
        },
      }),
    )
    .default([]),

  /**
   * Do not ask the client for its roots when `allowedPaths` is empty, so file
   * tools stay off until OPA_MCP_ALLOWED_PATHS is set, as before roots were
   * used. Set by OPA_MCP_NO_CLIENT_ROOTS=1.
   */
  ignoreClientRoots: onOff.optional(),

  /**
   * Leave the notices about this installation (an update, an outdated opa, a
   * missing Regal) out of tool results and mcp_server_info. Set by
   * OPA_MCP_NO_NOTICES=1.
   */
  noNotices: onOff.optional(),

  /**
   * Evaluate Rego without network or file access (see lib/isolation.ts). Set
   * by OPA_MCP_ISOLATE_POLICIES=1.
   */
  isolatePolicies: onOff.optional(),

  /** The tool groups to offer, from OPA_MCP_TOOLSETS; all when unset. */
  toolsets: z
    .array(
      z.enum(TOOLSET_NAMES, {
        error: ({ input }) =>
          `${JSON.stringify(input)} is not a tool group; use ${TOOLSET_NAMES.join(', ')} or all`,
      }),
    )
    .optional(),

  /** Path to the log file. Defaults to OS tmpdir + orygn-opa-mcp.log. */
  logFile: z.string().default(join(tmpdir(), 'orygn-opa-mcp.log')),

  /** Log level for the file logger. */
  logLevel: z.enum(['debug', 'info', 'warn', 'error']).default('info'),

  /**
   * Maximum size in bytes of a serialized tool response. A larger one is
   * marked `truncated: true`: a tool that can cut its least useful part does
   * (an explain tool cuts its trace), and otherwise the data is replaced by a
   * marker giving the size and how to narrow the call.
   */
  maxResponseBytes: z.coerce
    .number()
    // Any whole number, however large: a value set to mean "no cap" (1e18)
    // is held at the largest exact integer rather than refused.
    .refine(Number.isInteger, { message: 'must be a whole number' })
    // The smallest complete envelope is under 300 bytes; a cap that cannot
    // hold one is refused rather than exceeded.
    .min(512, { message: 'must be at least 512' })
    .transform((n) => Math.min(n, Number.MAX_SAFE_INTEGER))
    .default(100_000),

  /**
   * Maximum bytes captured from a subprocess's stdout and stderr, each counted
   * separately. On overflow the stream is clamped and the child is killed.
   *
   * This is a memory bound, distinct from `maxResponseBytes`, which trims the
   * response after the output has already been read into the heap. A capture
   * past V8's max string length cannot be decoded at all, and the throw would
   * land in an async callback where no tool can catch it.
   */
  maxSubprocessBytes: z.coerce
    .number()
    .int()
    .positive()
    .max(
      DEFAULT_MAX_OUTPUT_BYTES * 8,
      'OPA_MCP_MAX_SUBPROCESS_BYTES is too large to decode safely; keep it well under 512 MiB.',
    )
    .default(DEFAULT_MAX_OUTPUT_BYTES),
});

export type Config = z.infer<typeof ConfigSchema>;

function parseAllowedPaths(raw: string | undefined): string[] | undefined {
  // An app's placeholder for an empty setting, not a folder called
  // "${user_config.allowed_paths}".
  if (!raw || settingValue(raw) === undefined) return undefined;
  // A path quoted the way a shell or a Windows dialog copies it ("C:\My
  // Policies") reached the check with its quotes and matched no folder. A
  // separator inside quotes ("C:\Smith, John") belongs to the path.
  const parts: string[] = [];
  let current = '';
  let quote: string | undefined;
  for (const ch of raw) {
    if (quote !== undefined) {
      if (ch === quote) quote = undefined;
      current += ch;
    } else if (ch === '"' || ch === "'") {
      // Only a quote that opens an entry starts a quoted part: an apostrophe
      // inside a name (O'Brien) is a letter.
      if (current.trim() === '') quote = ch;
      current += ch;
    } else if (ch === ',' || ch === ';') {
      parts.push(current);
      current = '';
    } else {
      current += ch;
    }
  }
  parts.push(current);
  // Quotes inside quotes ("'C:\a'") come from a value quoted twice over, as
  // a shell and a JSON file each add a pair.
  const unquote = (s: string): string => {
    const t = s.trim();
    return /^(["'])(.*)\1$/s.test(t) ? unquote(t.slice(1, -1)) : t;
  };
  const entries = parts.map(unquote).filter((s) => s.length > 0);
  return entries.length > 0 ? entries : undefined;
}

const ENV_VAR_NAMES: Record<string, string> = {
  opaUrl: 'OPA_URL',
  opaToken: 'OPA_TOKEN',
  opaBinary: 'OPA_BINARY',
  regalBinary: 'REGAL_BINARY',
  conftestBinary: 'CONFTEST_BINARY',
  subprocessTimeoutMs: 'OPA_MCP_TIMEOUT_MS',
  httpTimeoutMs: 'OPA_MCP_HTTP_TIMEOUT_MS',
  allowedPaths: 'OPA_MCP_ALLOWED_PATHS',
  ignoreClientRoots: 'OPA_MCP_NO_CLIENT_ROOTS',
  noNotices: 'OPA_MCP_NO_NOTICES',
  isolatePolicies: 'OPA_MCP_ISOLATE_POLICIES',
  toolsets: 'OPA_MCP_TOOLSETS',
  logFile: 'OPA_MCP_LOG_FILE',
  logLevel: 'OPA_MCP_LOG_LEVEL',
  maxResponseBytes: 'OPA_MCP_MAX_RESPONSE_BYTES',
  maxSubprocessBytes: 'OPA_MCP_MAX_SUBPROCESS_BYTES',
};

/**
 * Read an environment variable, treating an empty or blank value as unset.
 *
 * A shell that expands an unset variable leaves an empty string behind, and
 * `OPA_BINARY=""` was taken as a real path: it is not the literal default
 * `opa`, so binary resolution skipped the bundled build and every tool call
 * tried to spawn nothing. Blank means "not configured" for every variable here,
 * and so does an app's placeholder for a setting it had no value for.
 */
function env(name: string): string | undefined {
  return settingValue(process.env[name]);
}

export function loadConfig(): Config {
  const allowedPaths = parseAllowedPaths(process.env['OPA_MCP_ALLOWED_PATHS']);

  const parsed = ConfigSchema.safeParse({
    opaUrl: env('OPA_URL'),
    opaToken: env('OPA_TOKEN'),
    opaBinary: env('OPA_BINARY'),
    regalBinary: env('REGAL_BINARY'),
    conftestBinary: env('CONFTEST_BINARY'),
    subprocessTimeoutMs: env('OPA_MCP_TIMEOUT_MS'),
    httpTimeoutMs: env('OPA_MCP_HTTP_TIMEOUT_MS'),
    allowedPaths,
    ignoreClientRoots: env('OPA_MCP_NO_CLIENT_ROOTS'),
    noNotices: env('OPA_MCP_NO_NOTICES'),
    isolatePolicies: env('OPA_MCP_ISOLATE_POLICIES'),
    toolsets: parseToolsets(env('OPA_MCP_TOOLSETS')),
    logFile: env('OPA_MCP_LOG_FILE'),
    logLevel: env('OPA_MCP_LOG_LEVEL'),
    maxResponseBytes: env('OPA_MCP_MAX_RESPONSE_BYTES'),
    maxSubprocessBytes: env('OPA_MCP_MAX_SUBPROCESS_BYTES'),
  });

  if (!parsed.success) {
    console.error('opa-mcp: invalid configuration');
    for (const issue of parsed.error.issues) {
      const field = issue.path[0];
      const envVar =
        typeof field === 'string' && field in ENV_VAR_NAMES
          ? ENV_VAR_NAMES[field]
          : String(field ?? 'unknown');
      console.error(`  ${envVar}: ${issue.message}`);
    }
    console.error("Run 'opa-mcp --help' for configuration options.");
    process.exit(2);
  }

  const config = parsed.data;
  // Turn the configured names into concrete paths: an explicit OPA_BINARY or
  // REGAL_BINARY is kept as-is, otherwise we prefer the one on PATH and fall
  // back to the bundled platform binary. See lib/resolve-binary.ts.
  config.opaBinary = resolveBinary('opa', config.opaBinary);
  config.regalBinary = resolveBinary('regal', config.regalBinary);
  return config;
}
