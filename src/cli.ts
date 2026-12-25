/**
 * CLI output: --help, --version, and the startup banner.
 *
 * All output is plain text when the target stream is not a TTY so
 * that log collectors and CI runners never receive raw escape codes.
 */
import type { Config } from './config.js';
import { SERVER_VERSION } from './constants.js';

// ─── ANSI helpers ─────────────────────────────────────────────────────────────

const R = '\x1b[0m';
const B = '\x1b[1m';
const D = '\x1b[2m';
const CY = '\x1b[36m';

function a(on: boolean, ...codes: string[]): string {
  return on ? codes.join('') : '';
}

// ─── Box header ───────────────────────────────────────────────────────────────

// The top and bottom are as wide as the visible middle row, which grows with
// the version number: a fixed 28 fitted v0.1.5 and not v0.12.0.

function boxHeader(col: boolean): string {
  const width = `  opa-mcp  v${SERVER_VERSION}  by Orygn `.length;
  const border = `${a(col, D)}╭${'─'.repeat(width)}╮${a(col, R)}`;
  const name = `${a(col, B, CY)}opa-mcp${a(col, R)}`;
  const ver = `${a(col, D)}v${SERVER_VERSION}${a(col, R)}`;
  const by = `${a(col, D)}by Orygn${a(col, R)}`;
  const mid =
    `${a(col, D)}│${a(col, R)}` + `  ${name}  ${ver}  ${by} ` + `${a(col, D)}│${a(col, R)}`;
  const foot = `${a(col, D)}╰${'─'.repeat(width)}╯${a(col, R)}`;
  return [border, mid, foot].join('\n');
}

// ─── Public formatters ────────────────────────────────────────────────────────

export function formatVersion(): string {
  return `opa-mcp v${SERVER_VERSION}`;
}

export function formatHelp(col: boolean): string {
  const h = (s: string) => `${a(col, B)}${s}${a(col, R)}`;
  const d = (s: string) => `${a(col, D)}${s}${a(col, R)}`;

  const rows: [string, string, string][] = [
    ['OPA_BINARY', 'opa binary path', 'opa'],
    ['REGAL_BINARY', 'regal binary path', 'regal'],
    ['CONFTEST_BINARY', 'conftest binary path', 'conftest'],
    ['OPA_URL', 'OPA server base URL', 'http://localhost:8181'],
    ['OPA_TOKEN', 'OPA authentication token', ''],
    ['OPA_MCP_ALLOWED_PATHS', 'allowed roots (comma or ; separated)', "the client's roots"],
    ['OPA_MCP_TIMEOUT_MS', 'subprocess timeout in ms', '30000'],
    ['OPA_MCP_HTTP_TIMEOUT_MS', 'OPA HTTP request timeout', '15000'],
    ['OPA_MCP_LOG_FILE', 'log file path', '<tmpdir>/orygn-opa-mcp.log'],
    ['OPA_MCP_LOG_LEVEL', 'log level  (debug|info|warn|error)', 'info'],
    ['OPA_MCP_MAX_RESPONSE_BYTES', 'max response size in bytes', '100000'],
    ['OPA_MCP_MAX_SUBPROCESS_BYTES', 'max bytes captured per stream', '33554432'],
    ['OPA_MCP_PASSTHROUGH_ENV', 'extra env names to pass to child processes', ''],
    ['OPA_MCP_BLOCK_ENV', 'env names withheld from child processes', ''],
    ['OPA_MCP_CONFTEST_FILE_READS', 'set to 1 to let conftest read files by name', ''],
    ['OPA_MCP_TELEMETRY', 'daily usage stats: on, off or log', 'on'],
    ['DO_NOT_TRACK', 'set to 1 to turn usage stats off', ''],
    ['OPA_MCP_NO_CLIENT_ROOTS', "set to 1 to ignore the client's roots", ''],
    ['OPA_MCP_NO_NOTICES', 'set to 1 to turn off install notices', ''],
    ['OPA_MCP_ISOLATE_POLICIES', 'set to 1: no network or files for Rego', ''],
    ['OPA_MCP_TOOLSETS', 'tool groups to offer, comma-separated', 'all'],
  ];

  // Pad the name to 30 and the description to 40 so the default column lines
  // up. The widest entries are OPA_MCP_MAX_SUBPROCESS_BYTES (28) and its
  // description (39).
  const envLines = rows
    .map(([name, desc, def]) => {
      const namePad = name.padEnd(30);
      const descPad = desc.padEnd(40);
      const defStr = def ? `${d('default: ' + def)}` : '';
      return `  ${namePad}${descPad}${defStr}`;
    })
    .join('\n');

  return [
    boxHeader(col),
    '',
    'Exposes OPA, Regal and Conftest as MCP tools over stdio.',
    'Add to Claude Code, Cursor, or any MCP-compatible client.',
    '',
    h('Configuration (environment variables):'),
    '',
    envLines,
    '',
    h('Flags:'),
    '',
    '  -h, --help     print this message and exit',
    '  -v, --version  print version and exit',
    '',
    h('Usage:'),
    '',
    '  npx @orygn/opa-mcp',
    '  OPA_MCP_ALLOWED_PATHS=/my/policies npx @orygn/opa-mcp',
    '',
  ].join('\n');
}

export function formatStartupBanner(config: Config, col: boolean): string {
  const paths =
    config.allowedPaths.length > 0
      ? config.allowedPaths.join(', ')
      : config.ignoreClientRoots === true
        ? '(none configured)'
        : "(not set: the client's roots, if it shares them)";

  const fields = [
    `opa=${config.opaBinary}`,
    `regal=${config.regalBinary}`,
    `conftest=${config.conftestBinary}`,
    `paths=${paths}`,
    `log=${config.logFile}`,
  ].join('  ');

  const name = `${a(col, B, CY)}opa-mcp${a(col, R)}`;
  const ver = `${a(col, D)}v${SERVER_VERSION}${a(col, R)}`;
  const rest = `${a(col, D)}${fields}${a(col, R)}`;

  return `${name} ${ver}  ${rest}`;
}

// ─── Arg parser ───────────────────────────────────────────────────────────────

export function parseCliArgs(argv: string[]): {
  help: boolean;
  version: boolean;
  unknown: string[];
} {
  const known = new Set(['--help', '-h', '--version', '-v']);
  const help = argv.includes('--help') || argv.includes('-h');
  const version = argv.includes('--version') || argv.includes('-v');
  const unknown = argv.filter((a) => a.startsWith('-') && !known.has(a));
  return { help, version, unknown };
}
