/**
 * Vitest global setup. Runs once per worker before any test file.
 *
 * Keeps tests deterministic by silencing the file logger to a per-worker
 * temp file no test reads.
 */
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { initLogger } from '../src/lib/logger.js';
import { __testing as notices } from '../src/lib/notices.js';

const logFile = join(tmpdir(), `orygn-opa-mcp-test-${process.pid}.log`);
initLogger(logFile, 'error');

// A test run is not use. Servers the tests start inherit this, including the
// installed copy the distribution test runs, which would otherwise count as
// a real install. Tests of the switch itself pass their own environment.
process.env['OPA_MCP_TELEMETRY'] = 'off';

// Notices about the installation would ride along with results the tests
// compare whole, and record what was shown in the real home folder. They are
// off here and in the servers the tests start; their own tests turn them on
// with a record of their own.
notices.reset(undefined, false);
process.env['OPA_MCP_NO_NOTICES'] = '1';
