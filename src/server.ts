#!/usr/bin/env node
/**
 * @orygn/opa-mcp -- entry point.
 *
 * Initializes the MCP server, registers tools/prompts/resources,
 * and connects the stdio transport.
 *
 * IMPORTANT: never write to stdout from anywhere in this process --
 * stdout is the MCP protocol channel. Use `logger` (file) or stderr.
 */
import { realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { McpServer, type Transport } from '@modelcontextprotocol/server';
import { StdioServerTransport } from '@modelcontextprotocol/server/stdio';

import { formatHelp, formatStartupBanner, formatVersion, parseCliArgs } from './cli.js';

import { loadConfig, type Config } from './config.js';
import { SERVER_NAME, SERVER_VERSION } from './constants.js';
import { serverInstructions } from './instructions.js';
import { attachClientRoots } from './lib/client-roots.js';
import { initLogger, logger } from './lib/logger.js';
import { ConftestCli } from './lib/conftest-cli.js';
import { OpaCli } from './lib/opa-cli.js';
import { RegalCli } from './lib/regal-cli.js';
import { isZ3Busy, isZ3Failure, markZ3Unusable, z3RecoveriesLeft } from './lib/rego-z3.js';
import { redactUrlCredentials } from './lib/opa-client.js';
import { terminateChildren } from './lib/subprocess.js';
import { observeToolCalls } from './lib/usage-observer.js';
import { noteBinaryVersions, removeOldInstallId, startUsageReport } from './lib/usage-report.js';
import { registerPrompts } from './prompts/index.js';
import { registerResources } from './resources/index.js';
import { registerTools, toolNames } from './tools/index.js';

export { SERVER_NAME, SERVER_VERSION };

// The config each server was built with: its own copy (see buildServer).
const serverConfigs = new WeakMap<McpServer, Config>();

/**
 * Construct an `McpServer`, register every tool / prompt / resource
 * onto it, and return it. Exported for tests so they can drive a
 * fully-loaded server without standing up a stdio transport.
 */
export function buildServer(config: Config): McpServer {
  // Each server gets its own copy: the client's roots are tracked per config
  // object (see lib/client-roots.ts), and two servers built from one config
  // must not share them.
  config = { ...config };
  initLogger(config.logFile, config.logLevel);

  logger.info('starting orygn-opa-mcp', {
    version: SERVER_VERSION,
    opaUrl: redactUrlCredentials(config.opaUrl),
    opaBinary: config.opaBinary,
    regalBinary: config.regalBinary,
  });

  const server = new McpServer(
    { name: SERVER_NAME, version: SERVER_VERSION },
    {
      instructions: serverInstructions(config.toolsets),
    },
  );

  attachClientRoots(server, config);
  registerTools(server, config);
  registerPrompts(server, config);
  registerResources(server, config);
  serverConfigs.set(server, config);

  return server;
}

/**
 * Probe the configured `opa`, `regal` and `conftest` binaries at startup
 * and log a warning for each that is unreachable. Runs in the background so it
 * doesn't delay the MCP `initialize` handshake. Most users only see
 * the failure when they call a tool; surfacing it early in the log
 * file gives operators a place to look when diagnosing
 * `OPA_BINARY_NOT_FOUND` (most often caused by Claude Desktop's
 * reduced PATH on macOS and Windows).
 *
 * Exported for tests; production callers don't await it.
 */
export async function runStartupSelfCheck(config: Config): Promise<void> {
  const opa = new OpaCli(config);
  const regal = new RegalCli(config);
  const conftest = new ConftestCli(config);
  const [opaVersion, regalVersion, conftestInfo] = await Promise.all([
    opa.version().catch(() => null),
    regal.version().catch(() => null),
    conftest.versionInfo().catch(() => null),
  ]);
  const conftestVersion = conftestInfo?.version ?? null;
  noteBinaryVersions({
    opa: opaVersion,
    regal: regalVersion,
    conftest: conftestVersion,
    ...(conftestInfo?.opa === undefined ? {} : { conftestOpa: conftestInfo.opa }),
  });

  if (opaVersion === null) {
    logger.warn('startup self-check: opa binary not reachable; rego_* tools will fail', {
      opaBinary: config.opaBinary,
      hint: 'set OPA_BINARY to an absolute path, or ensure opa is on PATH for the launching process. Most often hit under Claude Desktop, which spawns servers with a reduced PATH on macOS and Windows.',
    });
  } else {
    logger.info('startup self-check: opa OK', { version: opaVersion });
  }

  if (regalVersion === null) {
    logger.warn(
      'startup self-check: regal binary not reachable; rego_lint, rego_security_audit and rego_fix will return REGAL_NOT_FOUND',
      {
        regalBinary: config.regalBinary,
        hint: 'set REGAL_BINARY to an absolute path, or ensure regal is on PATH. Regal is optional; only rego_lint, rego_security_audit and rego_fix require it.',
      },
    );
  } else {
    logger.info('startup self-check: regal OK', { version: regalVersion });
  }

  if (conftestVersion === null) {
    logger.warn(
      'startup self-check: conftest binary not reachable; conftest_* tools will return CONFTEST_NOT_FOUND',
      {
        conftestBinary: config.conftestBinary,
        hint: 'set CONFTEST_BINARY to an absolute path, or ensure conftest is on PATH. Conftest is optional; only conftest_* tools require it.',
      },
    );
  } else {
    logger.info('startup self-check: conftest OK', { version: conftestVersion });
  }
}

/**
 * Entry-point flow: load config from env, build the server, connect
 * to the supplied transport (defaults to stdio for production).
 *
 * Tests pass an in-memory transport so the connection succeeds
 * without touching real stdio. Production callers omit the argument
 * and get the standard stdio transport.
 */
export async function main(transport?: Transport): Promise<McpServer> {
  const config = loadConfig();
  const server = buildServer(config);

  // Print the startup banner to stderr when running from a real terminal,
  // not when a test passes in its own transport.
  if (!transport) {
    process.stderr.write(formatStartupBanner(config, process.stderr.isTTY === true) + '\n');
  }

  // A child sits in its own process group (see lib/subprocess.ts), so a
  // signal that stops the server does not reach it by itself. Not when a
  // test drives the server through its own transport: the runner owns the
  // signals then.
  if (!transport) {
    for (const sig of ['SIGINT', 'SIGTERM'] as const) {
      process.once(sig, () => {
        terminateChildren('SIGTERM');
        process.exit(sig === 'SIGINT' ? 130 : 143);
      });
    }

    // Z3 lives in a WASM heap that, exhausted, aborts outside every
    // try/catch. Verification is the only thing on that heap, so give it up
    // and keep the server rather than the reverse. Anything else uncaught is
    // a bug the process must not paper over.
    process.on('uncaughtException', (e: unknown) => {
      const detail = e instanceof Error ? e.message : String(e);
      // Only a WASM fault while a solve is running is Z3's; anything else
      // that happens to land in that window is a bug of its own.
      if (isZ3Busy() && isZ3Failure(e)) {
        markZ3Unusable(detail);
        logger.error(
          z3RecoveriesLeft() > 0
            ? 'Z3 faulted outside a try/catch; the solve in flight is retried on a fresh Z3'
            : 'Z3 faulted outside a try/catch and no recoveries remain; rego_verify is disabled until restart',
          { error: detail, recoveriesLeft: z3RecoveriesLeft() },
        );
        return;
      }
      logger.error('uncaught exception', {
        error: e instanceof Error ? (e.stack ?? detail) : detail,
      });
      process.exit(1);
    });
  }

  // Usage stats watch the connection only when they are on (or written to
  // the log); otherwise the transport is used as it is.
  // The server's own copy of the config, which is where the client's roots
  // are tracked.
  const usage = startUsageReport(serverConfigs.get(server) ?? config);
  const base = transport ?? new StdioServerTransport();
  const names = toolNames(server);
  const connectTo = usage.mode === 'off' ? base : observeToolCalls(base, (name) => names.has(name));
  await server.connect(connectTo);

  logger.info('connected to transport, ready for requests');

  // Fire-and-forget; do not block initialize on subprocess probes.
  void runStartupSelfCheck(config).catch((cause: unknown) => {
    logger.error('startup self-check threw unexpectedly', { error: cause });
  });

  // Earlier versions kept an install ID in the home folder; nothing uses it
  // now. Not when a test drives the server: the home folder is not its own.
  if (!transport) removeOldInstallId();

  return server;
}

/**
 * Auto-run when this module is invoked as the entry point (`node
 * dist/server.js` or via the `opa-mcp` bin shim). Tests that import
 * `server.ts` directly do not trip this branch.
 */
function isEntryPoint(): boolean {
  const argv1 = process.argv[1];
  if (!argv1) return false;
  try {
    // Compare real paths. Node resolves symlinks for the module's own URL but
    // leaves process.argv[1] as it was invoked, so a server reached through a
    // link saw two different strings and started nothing: no --version, no
    // --help, and no transport, which a client sees as a process that exits
    // immediately. npm's bin entry is a symlink on macOS and Linux, and
    // installing globally or running through npx goes through it.
    return realpathSync(fileURLToPath(import.meta.url)) === realpathSync(argv1);
  } catch {
    // A path that cannot be resolved is not this module.
    return false;
  }
}

if (isEntryPoint()) {
  const { help, version, unknown } = parseCliArgs(process.argv.slice(2));
  const col = process.stdout.isTTY === true;

  if (unknown.length > 0) {
    process.stderr.write(
      `opa-mcp: unknown flag: ${unknown[0]!}\nRun 'opa-mcp --help' for usage.\n`,
    );
    process.exit(1);
  }

  if (help) {
    process.stdout.write(formatHelp(col) + '\n');
    process.exit(0);
  }

  if (version) {
    process.stdout.write(formatVersion() + '\n');
    process.exit(0);
  }

  main().catch((cause: unknown) => {
    logger.error('fatal error in server entry', { error: cause });
    console.error('orygn-opa-mcp fatal error:', cause);
    process.exit(1);
  });
}
