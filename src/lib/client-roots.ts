/**
 * MCP roots as the file allow-list when OPA_MCP_ALLOWED_PATHS is not set.
 *
 * A client that supports roots (Claude Code, VS Code and others) tells the
 * server which folders the user is working in. With no allow-list in the
 * environment, the server asks for those folders once the client reports it
 * is initialized, and again whenever the client says they changed, and lets
 * file tools use exactly those folders. OPA_MCP_ALLOWED_PATHS, when set,
 * always wins and roots are never requested; OPA_MCP_NO_CLIENT_ROOTS=1 keeps
 * file tools off instead. A client without roots support leaves file tools
 * disabled, except Codex, which shares no roots but starts the server in the
 * folder the user is working in: that folder is used (see CWD_CLIENTS).
 *
 * The list is a security boundary, so it fails closed: while the client's
 * answer to a change is outstanding, and after a request fails, no folder is
 * allowed. A root the client removed must never stay usable because the new
 * list was late or unreadable.
 *
 * State is kept per server, keyed by the config object `buildServer` hands to
 * every tool, so `validatePaths` and `withToolEnvelope` can reach it without
 * each tool knowing about roots.
 */
import { existsSync, readdirSync, readFileSync, realpathSync, statSync } from 'node:fs';
import { homedir, userInfo } from 'node:os';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { RootsListChangedNotificationSchema } from '@modelcontextprotocol/sdk/types.js';

import type { Config } from '../config.js';
import { logger } from './logger.js';
import { PACKAGE_ROOT, runContext } from './usage-stats.js';

/** Where the allowed roots came from. */
export type AllowedPathsSource = 'env' | 'client-roots' | 'client-cwd' | 'none';

/**
 * Clients that never declare the roots capability but start a stdio server
 * in the folder the user is working in, by the name they give in
 * `initialize`. For them the folder the server started in is used as the one
 * allowed folder, when it passes `checkLaunchDir`.
 *
 * Codex (`codex-mcp-client`, the name since at least 0.140): its MCP client
 * declares elicitation only, and it starts a stdio server in the session's
 * working directory unless the server's configuration sets `cwd`
 * (codex-rs/codex-mcp/src/rmcp_client.rs and stdio_server_launcher.rs, read
 * at 0.179). That is usually the project the user opened, but not always: a
 * plugin's configuration can set it to the plugin's own folder, Windows
 * switches a command started through cmd.exe from a network folder to
 * C:\\Windows, a container always starts in its image's folder, and an app
 * started with no folder open runs wherever it was started. Other clients
 * that share no roots are left out: Claude Desktop, for one, starts servers
 * wherever it happens to be.
 */
const CWD_CLIENTS: ReadonlySet<string> = new Set(['codex-mcp-client']);

/** Why the folder a CWD_CLIENTS client started the server in is not used. */
export type LaunchDirRefusal =
  | 'unreadable'
  | 'container'
  | 'drive-top'
  | 'mount-top'
  | 'home'
  | 'system'
  | 'codex-home'
  | 'plugin'
  | 'server-install'
  | 'not-a-repository'
  | 'changed';

/** The reasons, as the end of "the folder it started the server in ...". */
export const LAUNCH_DIR_REFUSALS: Readonly<Record<LaunchDirRefusal, string>> = {
  unreadable: 'could not be read',
  container: "is in a container, where it cannot be told from the image's own folder",
  'drive-top': 'is the top of a drive or network share',
  'mount-top': 'is the top of a mounted volume',
  home: 'is a home folder or a folder above one',
  system: 'is a system or program folder',
  'codex-home': "is inside Codex's own folder",
  plugin: "is a plugin's own folder",
  'server-install': "is inside this server's install or npm's package cache",
  'not-a-repository': 'is not inside a git repository',
  changed: 'no longer resolves to the folder that was checked',
};

const WINDOWS_PATHS = process.platform === 'win32';

/** Is `child` the folder `parent` or inside it? Both absolute and resolved. */
function within(child: string, parent: string): boolean {
  const rel = relative(
    WINDOWS_PATHS ? parent.toLowerCase() : parent,
    WINDOWS_PATHS ? child.toLowerCase() : child,
  );
  return rel === '' || (rel !== '..' && !rel.startsWith('..' + sep) && !isAbsolute(rel));
}

/** The real location of `p`, or `p` resolved when it cannot be read. */
function real(p: string): string {
  try {
    return realpathSync.native(p);
  } catch {
    return resolve(p);
  }
}

/** Windows Subsystem for Linux, where /mnt/<drive> holds the Windows drives. */
function isWsl(): boolean {
  try {
    return /microsoft/i.test(readFileSync('/proc/sys/kernel/osrelease', 'utf8'));
  } catch {
    return false;
  }
}

/** The Windows drives WSL mounts, such as /mnt/c. */
function wslDrives(): string[] {
  try {
    return readdirSync('/mnt')
      .filter((d) => /^[a-z]$/i.test(d))
      .map((d) => join('/mnt', d));
  } catch {
    return [];
  }
}

/**
 * Every home folder the process can name: the environment's (HOME or
 * USERPROFILE, which a caller can change), the account's own, Windows'
 * HOMEDRIVE and HOMEPATH (a mapped network drive in many companies), and
 * under WSL the Windows profiles folder.
 */
function homeFolders(env: NodeJS.ProcessEnv): string[] {
  const homes = [homedir()];
  try {
    homes.push(userInfo().homedir);
  } catch {
    // No account entry.
  }
  if (WINDOWS_PATHS) {
    if (env['USERPROFILE']) homes.push(env['USERPROFILE']);
    if (env['HOMEDRIVE'] && env['HOMEPATH']) homes.push(env['HOMEDRIVE'] + env['HOMEPATH']);
  } else if (env['HOME']) {
    homes.push(env['HOME']);
  }
  return homes.filter((h) => h.length > 0).map(real);
}

/** Folders whose files are the system's or installed programs', never a project. */
function systemFolders(env: NodeJS.ProcessEnv): string[] {
  if (WINDOWS_PATHS) {
    const local = env['LOCALAPPDATA'];
    return [
      'C:\\Windows',
      env['SystemRoot'],
      env['windir'],
      env['ProgramFiles'],
      env['ProgramFiles(x86)'],
      env['ProgramW6432'],
      env['ProgramData'],
      env['APPDATA'],
      local ? join(local, 'Programs') : undefined,
      local ? join(local, 'Microsoft', 'WindowsApps') : undefined,
    ].filter((p): p is string => typeof p === 'string' && p.length > 0);
  }
  const unix = [
    '/bin',
    '/boot',
    '/dev',
    '/etc',
    '/lib',
    '/lib32',
    '/lib64',
    '/libx32',
    '/opt',
    '/proc',
    '/run',
    '/sbin',
    '/snap',
    '/sys',
    '/usr',
  ];
  if (process.platform === 'darwin') {
    unix.push('/Applications', '/Library', '/System', '/private/etc', join(homedir(), 'Library'));
  }
  if (isWsl()) {
    for (const drive of wslDrives()) {
      unix.push(
        join(drive, 'Windows'),
        join(drive, 'Program Files'),
        join(drive, 'Program Files (x86)'),
        join(drive, 'ProgramData'),
      );
    }
  }
  return unix;
}

/** Under WSL, a Windows profile folder or the folder of profiles above it. */
function wslWindowsHome(dir: string): boolean {
  if (!isWsl()) return false;
  return wslDrives().some((drive) => {
    const users = join(drive, 'Users');
    if (!within(dir, users)) return false;
    const rel = relative(users, dir);
    return rel === '' || !rel.includes(sep);
  });
}

/** A folder holding a plugin's manifest is the plugin's, not a project. */
function isPluginFolder(dir: string): boolean {
  return ['.claude-plugin', '.codex-plugin'].some((d) => existsSync(join(dir, d, 'plugin.json')));
}

/** Is `dir` inside a git work tree: does it or a folder above it hold `.git`? */
function inGitRepository(dir: string): boolean {
  for (let d = dir; ; d = dirname(d)) {
    if (existsSync(join(d, '.git'))) return true;
    if (dirname(d) === d) return false;
  }
}

/**
 * The folder the server started in, as the allowed root for a CWD_CLIENTS
 * client, or why it is not used. Fails closed. The folder has to be inside a
 * git repository, as Codex expects of a project by default: that one sign
 * rules out the system, profile and program folders an app falls back to. On
 * top of it, folders that would allow a whole drive, a home folder with its
 * keys and tokens, a system folder, a plugin or this server's own install are
 * refused by name, in case one of them holds a repository.
 *
 * Returns the folder's real location and the spelling it was started with,
 * which differ for an 8.3 short name or a link: paths the client sends use
 * the spelling.
 */
export function checkLaunchDir(
  launchCwd: string | undefined,
  env: NodeJS.ProcessEnv = process.env,
): { path: string; spelled: string } | { refused: LaunchDirRefusal; path?: string } {
  if (launchCwd === undefined) return { refused: 'unreadable' };
  if (runContext(env) === 'container') return { refused: 'container', path: launchCwd };
  let dir: string;
  try {
    dir = realpathSync.native(launchCwd);
  } catch {
    return { refused: 'unreadable', path: launchCwd };
  }
  const parent = dirname(dir);
  if (parent === dir) return { refused: 'drive-top', path: dir };
  try {
    if (statSync(dir).dev !== statSync(parent).dev) return { refused: 'mount-top', path: dir };
  } catch {
    return { refused: 'unreadable', path: dir };
  }
  if (homeFolders(env).some((home) => within(home, dir)) || wslWindowsHome(dir)) {
    return { refused: 'home', path: dir };
  }
  if (systemFolders(env).some((f) => within(dir, real(f)))) return { refused: 'system', path: dir };
  const codexHome = env['CODEX_HOME'] ? real(env['CODEX_HOME']) : join(real(homedir()), '.codex');
  if (within(dir, codexHome)) return { refused: 'codex-home', path: dir };
  if (isPluginFolder(dir)) return { refused: 'plugin', path: dir };
  if (within(dir, real(PACKAGE_ROOT)) || /[\\/](?:_npx|npm-cache|\.npm)(?:[\\/]|$)/i.test(dir)) {
    return { refused: 'server-install', path: dir };
  }
  if (!inGitRepository(dir)) return { refused: 'not-a-repository', path: dir };
  return { path: dir, spelled: resolve(launchCwd) };
}

/**
 * How long one `roots/list` request may take. Clients that support roots
 * answer from memory, so this only matters for one that advertises roots and
 * then does not reply.
 */
export const ROOTS_REQUEST_TIMEOUT_MS = 5_000;

/**
 * The longest a tool call waits for roots, across back-to-back requests when
 * the client reports changes faster than it answers. After it the call goes
 * ahead with no folders allowed.
 */
export const ROOTS_WAIT_MS = ROOTS_REQUEST_TIMEOUT_MS + 1_000;

/** After a failed request, the next tool call asks again once this much time has passed. */
export const ROOTS_RETRY_AFTER_MS = 30_000;

interface RootsState {
  server: Server;
  /** Allowed directories from the latest answer applied. */
  paths: string[];
  /** An answer, or a failure to get one, has been applied at least once. */
  settled: boolean;
  /** Why the latest request failed, when it did. */
  error?: string;
  /** When the latest failure was applied. */
  failedAt?: number;
  /** The refresh loop, while it runs. Never rejects. */
  inflight?: Promise<void>;
  /** A change was reported that no request has asked about yet. */
  dirty: boolean;
  /** Why the next request is being made, for the log. */
  reason: string;
  /** The server's working directory when it started; undefined when it could not be read. */
  launchCwd: string | undefined;
  /** `checkLaunchDir` of it, worked out the first time a CWD_CLIENTS client needs it. */
  launchDir?: ReturnType<typeof checkLaunchDir>;
}

const states = new WeakMap<Config, RootsState>();

const WINDOWS = process.platform === 'win32';

/** Is this a `file:` URI? The scheme is case-insensitive. */
function isFileUri(uri: string): boolean {
  return /^file:/i.test(uri);
}

/**
 * Turn the roots a client listed into absolute directory paths.
 *
 * Only `file:` URIs that name an absolute local path are kept. Windows clients
 * often percent-encode the drive colon (`file:///c%3A/src`), which
 * `fileURLToPath` decodes. Anything else is skipped and reported, never
 * guessed at: a root the server cannot place exactly must not widen access.
 */
export function rootsToPaths(roots: ReadonlyArray<{ uri: string }>): {
  paths: string[];
  skipped: Array<{ uri: string; reason: string }>;
} {
  const paths: string[] = [];
  const skipped: Array<{ uri: string; reason: string }> = [];
  const seen = new Set<string>();
  for (const root of roots) {
    const uri = typeof root?.uri === 'string' ? root.uri : '';
    if (!isFileUri(uri)) {
      skipped.push({ uri, reason: 'not a file: URI' });
      continue;
    }
    let path: string;
    try {
      path = fileURLToPath(uri);
    } catch (e) {
      skipped.push({ uri, reason: e instanceof Error ? e.message : String(e) });
      continue;
    }
    if (!isAbsolute(path)) {
      skipped.push({ uri, reason: 'not an absolute path' });
      continue;
    }
    const resolved = resolve(path);
    const key = WINDOWS ? resolved.toLowerCase() : resolved;
    if (seen.has(key)) continue;
    seen.add(key);
    paths.push(resolved);
  }
  return { paths, skipped };
}

function describeError(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

/**
 * One `roots/list` request. An answer that arrives after the client reported
 * another change may already be out of date, so it is dropped and the loop
 * asks again.
 */
async function fetchOnce(state: RootsState): Promise<void> {
  const reason = state.reason;
  try {
    const result = await state.server.listRoots(undefined, {
      timeout: ROOTS_REQUEST_TIMEOUT_MS,
    });
    if (state.dirty) return;
    const { paths, skipped } = rootsToPaths(result.roots);
    state.paths = paths;
    state.error = undefined;
    state.failedAt = undefined;
    logger.info('using client roots as allowed paths', { reason, paths, skipped });
  } catch (e) {
    if (state.dirty) return;
    state.paths = [];
    state.error = describeError(e);
    state.failedAt = Date.now();
    logger.warn('could not read client roots; file tools are disabled', {
      reason,
      error: state.error,
    });
  }
}

/** Ask until an answer is applied with no change reported in the meantime. */
async function refreshLoop(state: RootsState): Promise<void> {
  try {
    while (state.dirty) {
      state.dirty = false;
      await fetchOnce(state);
    }
  } finally {
    // Runs in the same turn as the last check of `dirty`, so a change
    // reported from here on starts a new loop rather than being missed.
    state.inflight = undefined;
    state.settled = true;
  }
}

/**
 * Note a change and make sure a request will ask about it. One request at a
 * time: a client that reports changes faster than it answers gets one
 * outstanding request, not one per report.
 */
function refresh(state: RootsState, reason: string): Promise<void> {
  state.dirty = true;
  state.reason = reason;
  // `refreshLoop` always awaits before reaching `finally`, so `inflight` is
  // assigned before the loop can clear it.
  state.inflight ??= refreshLoop(state);
  return state.inflight;
}

/** Does the connected client say it supports roots? */
function clientSupportsRoots(state: RootsState): boolean {
  return state.server.getClientCapabilities()?.roots !== undefined;
}

/**
 * For a CWD_CLIENTS client that shares no roots, the folder it started the
 * server in, or why that folder is not used. Undefined for every other client.
 */
function launchDirFor(state: RootsState): ReturnType<typeof checkLaunchDir> | undefined {
  if (clientSupportsRoots(state)) return undefined;
  const name = state.server.getClientVersion()?.name;
  if (name === undefined || !CWD_CLIENTS.has(name)) return undefined;
  state.launchDir ??= checkLaunchDir(state.launchCwd);
  return state.launchDir;
}

/** The working directory, or undefined when it no longer exists. */
function currentDir(): string | undefined {
  try {
    return process.cwd();
  } catch {
    return undefined;
  }
}

/**
 * Wire roots support into a server. Does nothing when OPA_MCP_ALLOWED_PATHS
 * is set: that list is used as is and the client is never asked.
 */
export function attachClientRoots(server: McpServer, config: Config): void {
  if (config.allowedPaths.length > 0) return;
  if (config.ignoreClientRoots === true) {
    logger.info('OPA_MCP_NO_CLIENT_ROOTS is set; file tools are disabled');
    return;
  }

  const state: RootsState = {
    server: server.server,
    paths: [],
    settled: false,
    dirty: false,
    reason: '',
    launchCwd: currentDir(),
  };
  states.set(config, state);

  const previous = server.server.oninitialized;
  server.server.oninitialized = () => {
    previous?.();
    logger.info('client initialized', {
      client: server.server.getClientVersion(),
      roots: server.server.getClientCapabilities()?.roots ?? null,
    });
    if (clientSupportsRoots(state)) {
      void refresh(state, 'initialized');
    } else if (launchDirFor(state) !== undefined) {
      const launch = launchDirFor(state)!;
      if ('refused' in launch) {
        logger.info(
          'client shares no roots; the folder it started the server in is not used, so file tools are disabled',
          { path: launch.path ?? null, reason: launch.refused },
        );
      } else {
        logger.info(
          'client shares no roots; using the folder it started the server in as the allowed path',
          { path: launch.path },
        );
      }
    } else {
      logger.info(
        'client does not support roots and OPA_MCP_ALLOWED_PATHS is not set; file tools are disabled',
      );
    }
  };

  server.server.setNotificationHandler(RootsListChangedNotificationSchema, () => {
    // A client that never declared roots cannot be asked for them.
    if (clientSupportsRoots(state)) void refresh(state, 'roots changed');
  });
}

/**
 * Wait for the client's roots when a request for them is outstanding, or has
 * not been made, or failed long enough ago to try again. Never throws, and
 * returns within ROOTS_WAIT_MS. A tool called straight after the handshake
 * would otherwise be refused before the first answer arrived.
 */
export async function awaitClientRoots(config: Config): Promise<void> {
  const state = states.get(config);
  if (state === undefined || !clientSupportsRoots(state)) return;
  if (state.inflight === undefined) {
    if (!state.settled) {
      // The client called a tool without sending `initialized` first.
      void refresh(state, 'first tool call');
    } else if (
      state.error !== undefined &&
      Date.now() - (state.failedAt ?? 0) >= ROOTS_RETRY_AFTER_MS
    ) {
      void refresh(state, 'retry after failure');
    }
  }
  const pending = state.inflight;
  if (pending === undefined) return;
  let timer: NodeJS.Timeout | undefined;
  const deadline = new Promise<void>((done) => {
    timer = setTimeout(done, ROOTS_WAIT_MS);
  });
  try {
    await Promise.race([pending, deadline]);
  } finally {
    clearTimeout(timer);
  }
}

/** The directories file tools may use right now, and where they came from. */
export function allowedRoots(config: Config): {
  paths: string[];
  source: AllowedPathsSource;
  /** Set when the client supports roots but the latest request for them failed. */
  rootsError?: string;
  /** The client said it supports roots. Not looked up when the env list is in use. */
  clientRoots: boolean;
  /** For a client that shares no roots but starts the server in its folder: why that folder is not used. */
  launchDirRefused?: { refused: LaunchDirRefusal; path?: string };
} {
  if (config.allowedPaths.length > 0) {
    return { paths: config.allowedPaths, source: 'env', clientRoots: false };
  }
  const state = states.get(config);
  if (state === undefined) return { paths: [], source: 'none', clientRoots: false };
  const clientRoots = clientSupportsRoots(state);
  const launch = launchDirFor(state);
  if (launch !== undefined) {
    if ('refused' in launch) {
      return { paths: [], source: 'none', clientRoots, launchDirRefused: launch };
    }
    // Checked once, so checked again here: a folder renamed and replaced by
    // a link since then must not carry the old verdict to the new target.
    if (real(launch.path) !== launch.path || real(launch.spelled) !== launch.path) {
      return {
        paths: [],
        source: 'none',
        clientRoots,
        launchDirRefused: { refused: 'changed', path: launch.spelled },
      };
    }
    const paths = launch.spelled === launch.path ? [launch.path] : [launch.path, launch.spelled];
    return { paths, source: 'client-cwd', clientRoots };
  }
  if (state.inflight !== undefined) {
    // The list held now predates a change the client reported. Nothing is
    // allowed until the new one arrives.
    return {
      paths: [],
      source: 'none',
      clientRoots,
      rootsError: 'the client has not yet answered with its current roots',
    };
  }
  if (state.paths.length > 0) {
    return { paths: state.paths, source: 'client-roots', clientRoots };
  }
  return {
    paths: [],
    source: 'none',
    clientRoots,
    ...(state.error !== undefined ? { rootsError: state.error } : {}),
  };
}
