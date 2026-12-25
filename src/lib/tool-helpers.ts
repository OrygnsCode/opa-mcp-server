/**
 * Helpers shared across tool implementations.
 *
 * Each tool follows the same shape -- validate input, call into a CLI
 * wrapper or HTTP client, map errors to a structured envelope, return
 * the formatted MCP result. The pieces here factor out the parts every
 * tool repeats so each tool file can stay focused on its own logic.
 */

import { AsyncLocalStorage } from 'node:async_hooks';
import { statSync } from 'node:fs';

import type { Config } from '../config.js';
import { allowedRoots, awaitClientRoots, LAUNCH_DIR_REFUSALS } from './client-roots.js';
import { err, Refusal } from './errors.js';
import { logger } from './logger.js';
import { formatEnvelope, type McpToolResult, type Shrink } from './output.js';
import { validatePath, type PathValidationOptions } from './security.js';
import type { SpawnResult } from './subprocess.js';
import { CRASH_SITE, crashSite, packagedAs } from './usage-stats.js';
import type { ToolEnvelope, ToolErrorCode } from '../types.js';

export {
  INLINE_TEMP_PATH_PATTERN,
  sanitizeInlinePath,
  sanitizeInlinePathsDeep,
  sanitizeInlineText,
} from './inline-paths.js';

/**
 * Convert a subprocess outcome into a structured tool error envelope
 * for the cases that are universal across all CLI-backed tools: cancelled
 * by the client, timed out, output over the capture cap, killed by a
 * signal from outside the server, binary missing. Returns `undefined` when the
 * subprocess exited normally (exitCode is a number) so the caller can
 * inspect the result.
 */
export function mapSubprocessFailure(
  result: SpawnResult,
  binary: 'opa' | 'regal' | 'conftest',
): ToolEnvelope<never> | undefined {
  if (result.aborted) {
    return err('CANCELLED', 'Tool execution was cancelled by the client.', {
      details: { durationMs: result.durationMs },
    });
  }
  // A timed-out process is killed, so it also reports a null exit code. Check
  // the timeout first, otherwise a slow command (e.g. `opa bench` on a large
  // policy) is misreported as a missing binary and sends the user hunting for
  // an install problem that does not exist.
  if (result.timedOut) {
    return err(
      'TIMEOUT',
      `${binary} subprocess exceeded the configured timeout (OPA_MCP_TIMEOUT_MS).`,
      {
        details: { durationMs: result.durationMs },
      },
    );
  }
  // Like the timeout above, an over-size process is killed and so also reports a
  // null exit code. Check it before the null-code branch, or a policy that
  // simply produced too much output is reported as a missing binary and sends
  // the user hunting for an install problem that does not exist.
  if (result.outputTruncated) {
    return err(
      'OUTPUT_TOO_LARGE',
      `${binary} produced more output than the capture limit (OPA_MCP_MAX_SUBPROCESS_BYTES) allows, and was stopped.`,
      {
        hint:
          binary !== 'opa'
            ? 'Name fewer files or folders, or raise OPA_MCP_MAX_SUBPROCESS_BYTES.'
            : 'Narrow the query, input or data. A trace (the explain tools, rego_test with explain) grows with the square of the data iterated, so a comprehension over a large collection produces hundreds of megabytes from a small policy; evaluate without a trace to get the result, or raise OPA_MCP_MAX_SUBPROCESS_BYTES if a run is meant to be that large.',
        details: { durationMs: result.durationMs },
      },
    );
  }
  // The server's own kills are handled above. A signal that reaches here came
  // from outside it, most often the kernel's out-of-memory killer, and the
  // binary is installed and was running; sending the user to reinstall it
  // would be wrong.
  if (result.exitCode === null && result.signal) {
    return err(
      'SUBPROCESS_KILLED',
      `${binary} was terminated by ${result.signal} before it finished.`,
      {
        hint: 'The process was killed from outside the server, for example by the out-of-memory killer or a container limit. Check the host memory limits and system logs.',
        details: { signal: result.signal, durationMs: result.durationMs },
      },
    );
  }
  if (result.exitCode === null) {
    const code: ToolErrorCode =
      binary === 'opa'
        ? 'OPA_BINARY_NOT_FOUND'
        : binary === 'regal'
          ? 'REGAL_NOT_FOUND'
          : 'CONFTEST_NOT_FOUND';
    return err(code, `${binary} binary unreachable: ${result.stderr || 'spawn failed'}`, {
      hint: missingBinaryHint(binary),
    });
  }
  return undefined;
}

const INSTALL_PAGES = {
  opa: ['OPA', 'https://www.openpolicyagent.org/docs/latest/'],
  regal: ['Regal', 'https://www.openpolicyagent.org/projects/regal'],
  conftest: ['Conftest', 'https://www.conftest.dev/'],
} as const;

/**
 * What to do about a binary that cannot be run, in the terms of where this
 * copy runs: the Claude Desktop extension has settings of its own instead of
 * environment variables and carries no OPA, while the Claude plugin installs
 * the npm package, which brings OPA for the common platforms.
 */
export function missingBinaryHint(
  binary: 'opa' | 'regal' | 'conftest',
  packaged: ReturnType<typeof packagedAs> = packagedAs(),
): string {
  const [name, page] = INSTALL_PAGES[binary];
  const setting = `${name} Binary Path`;
  if (packaged === 'mcpb') {
    const why = binary === 'opa' ? 'This Claude Desktop extension does not include OPA. ' : '';
    return `${why}Install ${name} (${page}) and put it on PATH, or set ${setting} in the extension's settings to the full path of the binary.`;
  }
  if (packaged === 'plugin' && binary === 'opa') {
    return `The plugin brings OPA for Windows x64, macOS and Linux (x64 and arm64). On any other platform, install OPA (${page}) or set OPA_BINARY to the absolute path of the binary.`;
  }
  if (packaged === 'plugin' && binary === 'regal') {
    return `The plugin brings Regal for Windows x64, Apple silicon and Linux (x64 and arm64). On any other platform, install Regal (${page}) or set REGAL_BINARY to the absolute path of the binary.`;
  }
  return `Install ${name} (${page}) or set ${binary.toUpperCase()}_BINARY to the absolute path of the binary.`;
}

const NOT_WRITABLE_RE = /read-only file system|\bEROFS\b|permission denied|\bEACCES\b/i;

/**
 * A command that writes files (opa fmt --write, regal fix, opa build -o, opa
 * sign, conftest pull) and failed because the target cannot be written. Left
 * to the command's own error branch it was reported as a problem with the
 * policy, which sent the client off rewriting a policy that was fine. Docker's
 * MCP gateway mounts host folders read-only unless the user allows writing.
 * Returns undefined for any other failure.
 */
export function notWritableFailure(
  output: string,
  packaged: ReturnType<typeof packagedAs> = packagedAs(),
): ToolEnvelope<never> | undefined {
  const line = output.split('\n').find((l) => NOT_WRITABLE_RE.test(l));
  if (line === undefined) return undefined;
  return err('PATH_NOT_WRITABLE', 'The server could not write the file: the folder is read-only.', {
    hint:
      packaged === 'docker'
        ? "The folder is mounted read-only. Docker's MCP gateway mounts folders read-only unless you allow writing with MCP_GATEWAY_DOCKER_BIND_ALLOW_WRITABLE_PATHS set to the folder on your machine; with docker run, leave :ro off the -v mount."
        : 'Check that the folder and file can be written by the user the server runs as.',
    details: { error: line.trim() },
  });
}

/**
 * Parse the last top-level JSON object in `text`, for a command that prints
 * one document per run (`opa test --coverage --count N`). Strings are
 * honoured, so a brace inside a file name does not end a document. Returns
 * `undefined` when there is none. `accept` narrows it to the last object of
 * the shape wanted, so trace text that happens to hold braces is skipped.
 */
export function lastJsonObject<T = unknown>(
  text: string,
  accept: (parsed: unknown) => boolean = () => true,
): T | undefined {
  let depth = 0;
  let inString = false;
  let escaped = false;
  let start = -1;
  let last: string | undefined;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    if (inString) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') inString = true;
    else if (ch === '{') {
      if (depth === 0) start = i;
      depth++;
    } else if (ch === '}') {
      // A stray closing brace must not put every later object out of reach.
      if (depth > 0) depth--;
      if (depth === 0 && start !== -1) {
        const candidate = tryParseJson(text.slice(start, i + 1));
        if (candidate !== undefined && accept(candidate)) last = text.slice(start, i + 1);
        start = -1;
      }
    }
  }
  if (last === undefined) return undefined;
  try {
    return JSON.parse(last) as T;
  } catch {
    return undefined;
  }
}

/**
 * Try to parse `text` as JSON. Returns `undefined` on failure so the
 * caller can fall back to a textual error envelope rather than throwing.
 */
export function tryParseJson<T = unknown>(text: string): T | undefined {
  if (text.trim().length === 0) return undefined;
  try {
    return JSON.parse(text) as T;
  } catch {
    return undefined;
  }
}

const SET_ALLOWED_PATHS =
  'Set OPA_MCP_ALLOWED_PATHS to a comma-separated list of directories the server may read or write.';

/**
 * The messages a refused path gets, by where the allowed roots came from, so
 * the error says why file tools are off instead of always blaming the
 * environment variable.
 */
const DEFAULT_LAUNCH_DIR_HINT =
  'Start the client in your project folder, or set OPA_MCP_ALLOWED_PATHS to a comma-separated list of directories the server may read or write.';

const LAUNCH_DIR_HINTS: Partial<Record<keyof typeof LAUNCH_DIR_REFUSALS, string>> = {
  'not-a-repository':
    'Open your project, a git repository, in the client, or set OPA_MCP_ALLOWED_PATHS to a comma-separated list of directories the server may read or write.',
  protected:
    "Start the client in the repository's own folder, not inside .git or a settings folder, or set OPA_MCP_ALLOWED_PATHS.",
  'wsl-drive':
    'Open the folder by its Windows path (C:\\...) rather than through /mnt in WSL, or set OPA_MCP_ALLOWED_PATHS.',
  changed:
    'The folder was replaced or moved after the server started. Restart the client in your project folder, or set OPA_MCP_ALLOWED_PATHS.',
  container: 'In a container, set OPA_MCP_ALLOWED_PATHS to the folder your project is mounted at.',
};

/**
 * The hint for a refused launch folder. Windows starts a program in its own
 * folder when the client's folder is a network or WSL path, which a command
 * prompt cannot start in; only then is that the likely story.
 */
function launchDirHint(
  refused: keyof typeof LAUNCH_DIR_REFUSALS,
  path: string | undefined,
): string {
  if (refused === 'system' && process.platform === 'win32' && path !== undefined) {
    const windows = (process.env['SystemRoot'] ?? 'C:\\Windows').toLowerCase();
    const p = path.toLowerCase();
    if (p === windows || p.startsWith(windows + '\\')) {
      return 'If you opened a network or WSL folder, Windows started the server in the Windows folder instead. Set OPA_MCP_ALLOWED_PATHS to the folders the server may read or write.';
    }
  }
  return LAUNCH_DIR_HINTS[refused] ?? DEFAULT_LAUNCH_DIR_HINT;
}

function messagesFor(
  roots: ReturnType<typeof allowedRoots>,
  config: Config,
): Pick<PathValidationOptions, 'noRoots' | 'outsideHint'> {
  if (roots.source === 'env') return {};
  if (roots.source === 'client-cwd') {
    return {
      outsideHint:
        'OPA_MCP_ALLOWED_PATHS is not set and the client shares no folders (MCP roots), so the allowed root is the folder it started the server in. Use a path inside it, start the client in the folder you want, or set OPA_MCP_ALLOWED_PATHS.',
    };
  }
  if (roots.launchDirRefused !== undefined) {
    const { refused, path } = roots.launchDirRefused;
    const where = path === undefined ? '' : ` (${path})`;
    return {
      noRoots: {
        message: `File-based tools are disabled: OPA_MCP_ALLOWED_PATHS is not set, the client shares no folders (MCP roots), and the folder it started the server in${where} ${LAUNCH_DIR_REFUSALS[refused]}, so it is not used.`,
        hint: launchDirHint(refused, path),
      },
    };
  }
  if (roots.source === 'client-roots') {
    return {
      outsideHint:
        "OPA_MCP_ALLOWED_PATHS is not set, so the allowed roots are the folders the client shares (MCP roots). Use a path inside one of them, add the folder to the client's workspace, or set OPA_MCP_ALLOWED_PATHS.",
    };
  }
  if (!roots.clientRoots) {
    if (config.ignoreClientRoots) {
      return {
        noRoots: {
          message:
            'File-based tools are disabled: OPA_MCP_ALLOWED_PATHS is not set, and OPA_MCP_NO_CLIENT_ROOTS keeps the server from using the folders the client shares, or the folder it started the server in.',
          hint: SET_ALLOWED_PATHS,
        },
      };
    }
    return {
      noRoots: {
        message:
          'File-based tools are disabled: OPA_MCP_ALLOWED_PATHS is not set, and the client does not share its folders (MCP roots).',
        hint: `${SET_ALLOWED_PATHS} Tools that take the policy as text (\`source\`) work without it.`,
      },
    };
  }
  if (roots.rootsError !== undefined) {
    return {
      noRoots: {
        message: `File-based tools are disabled: OPA_MCP_ALLOWED_PATHS is not set and the client's roots could not be read (${roots.rootsError}).`,
        hint: SET_ALLOWED_PATHS,
      },
    };
  }
  return {
    noRoots: {
      message:
        'File-based tools are disabled: OPA_MCP_ALLOWED_PATHS is not set and the client shares no folders (MCP roots) the server can use.',
      hint: 'Open a folder in the client, or set OPA_MCP_ALLOWED_PATHS to a comma-separated list of directories the server may read or write.',
    },
  };
}

/**
 * Validate an `inputPath`: allowed, present, and a file. OPA reads a folder
 * given as the input document and fails with the operating system's text
 * ("read pol: Incorrect function." on Windows, "is a directory" elsewhere),
 * which reached the caller as an evaluation error.
 */
export function validateInputFile(
  path: string,
  config: Config,
): { ok: true; resolved: string } | { ok: false; error: ToolEnvelope<never> } {
  const validation = validatePaths([path], config, { mustExist: true });
  if (!validation.ok) return validation;
  const resolved = validation.resolved[0]!;
  let folder = false;
  try {
    folder = statSync(resolved).isDirectory();
  } catch {
    // Gone since it was checked: let OPA report it.
  }
  if (folder) {
    return {
      ok: false,
      error: err('INVALID_INPUT', `\`inputPath\` is a folder: ${resolved}`, {
        hint: 'Give the path of one JSON or YAML file holding the input document.',
      }),
    };
  }
  return { ok: true, resolved };
}

/**
 * OPA's report of an input document it could not parse, as an
 * `INVALID_INPUT` envelope, or undefined when `text` holds none. OPA reads
 * input as YAML, of which JSON is a part, so the message names YAML.
 */
export function inputParseFailure(...texts: unknown[]): ToolEnvelope<never> | undefined {
  for (const text of texts) {
    const s = typeof text === 'string' ? text : JSON.stringify(text ?? '');
    const m = /unable to parse input:\s*([^"\n]*)/.exec(s);
    if (m) {
      return err('INVALID_INPUT', `The input document is not valid JSON or YAML: ${m[1]!.trim()}`, {
        hint: 'Fix the input file, or pass the document inline as `input`.',
      });
    }
  }
  return undefined;
}

/**
 * Why file tools are off, when they are, in the words a path given to one of
 * them is refused with; undefined while any folder is allowed, and while the
 * client's answer about its folders is still awaited.
 */
export function fileToolsOff(config: Config): { message: string; hint: string } | undefined {
  const roots = allowedRoots(config);
  if (roots.paths.length > 0 || roots.pending === true) return undefined;
  return messagesFor(roots, config).noRoots;
}

/** Where the relative paths of the call in progress led, for its result. */
const placements = new AsyncLocalStorage<Record<string, string>>();

/**
 * Validate a list of input paths against the allowed roots: the
 * OPA_MCP_ALLOWED_PATHS list, or the client's roots when that is not set.
 * Returns either an array of resolved absolute paths or a structured
 * error envelope on the first violation.
 */
export function validatePaths(
  paths: string[],
  config: Config,
  options: Pick<PathValidationOptions, 'mustExist' | 'write' | 'follows' | 'ignore'> = {},
): { ok: true; resolved: string[] } | { ok: false; error: ToolEnvelope<never> } {
  const roots = allowedRoots(config);
  const pathOptions: PathValidationOptions = { ...options, ...messagesFor(roots, config) };
  const resolved: string[] = [];
  for (const path of paths) {
    const result = validatePath(path, roots.paths, pathOptions);
    if (!result.ok) {
      return { ok: false, error: result.error! };
    }
    if (result.resolved === undefined) continue;
    resolved.push(result.resolved);
    const placed = placements.getStore();
    if (result.placed && placed) placed[path] = result.resolved;
  }
  return { ok: true, resolved };
}

/**
 * Run a tool body, automatically wrapping any thrown exception in a
 * `UNKNOWN_ERROR` envelope and serializing the result. Use this in
 * place of try/catch around every tool handler.
 */
export async function withToolEnvelope<T>(
  config: Config,
  body: () => Promise<ToolEnvelope<T>>,
  options: { shrink?: Shrink<T> } = {},
): Promise<McpToolResult> {
  try {
    // Paths are checked against the client's roots when OPA_MCP_ALLOWED_PATHS
    // is unset; a call made right after the handshake waits for them.
    await awaitClientRoots(config);
    const placed: Record<string, string> = {};
    const envelope = await placements.run(placed, body);
    return formatEnvelope(
      Object.keys(placed).length > 0 ? { ...envelope, resolvedPaths: placed } : envelope,
      config.maxResponseBytes,
      options.shrink,
    );
  } catch (e) {
    if (e instanceof Refusal) return formatEnvelope(e.envelope, config.maxResponseBytes);
    if (e instanceof RangeError && /call stack/i.test(e.message)) {
      return formatEnvelope(
        err('INVALID_INPUT', 'The policy or a document is nested too deeply to work on.'),
        config.maxResponseBytes,
      );
    }
    const message = e instanceof Error ? e.message : 'An unknown error occurred';
    // Log the full error (with stack) server-side, but never return a raw stack
    // trace to the client: it leaks absolute filesystem paths and is not
    // actionable. Non-Error throws keep their thrown value in details.
    logger.error('Unhandled tool error', {
      message,
      stack: e instanceof Error ? e.stack : undefined,
    });
    const details = e instanceof Error ? undefined : { value: e };
    const result = formatEnvelope(
      err('UNKNOWN_ERROR', message, { details }),
      config.maxResponseBytes,
    );
    // Where it was thrown, for usage stats (never sent to the client).
    (result as unknown as Record<symbol, unknown>)[CRASH_SITE] = crashSite(e);
    return result;
  }
}
