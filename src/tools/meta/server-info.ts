/**
 * `mcp_server_info` -- return version and runtime info for this MCP
 * server instance so a connected LLM can answer "what version am I on"
 * without inspecting the initialize handshake directly.
 */
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';

import type { Config } from '../../config.js';
import { SERVER_NAME, SERVER_VERSION } from '../../constants.js';
import { allowedRoots, type AllowedPathsSource } from '../../lib/client-roots.js';
import { ok } from '../../lib/errors.js';
import { ConftestCli } from '../../lib/conftest-cli.js';
import { OpaCli } from '../../lib/opa-cli.js';
import { RegalCli } from '../../lib/regal-cli.js';
import { withToolEnvelope } from '../../lib/tool-helpers.js';
import { usageLine, usageSwitch } from '../../lib/usage-stats.js';

export interface McpServerInfoOutput {
  name: string;
  version: string;
  opaVersion: string | null;
  regalVersion: string | null;
  conftestVersion: string | null;
  transport: 'stdio';
  node: string;
  /** Directories file tools may read and write. Empty when file tools are disabled. */
  allowedPaths: string[];
  /**
   * `env` for OPA_MCP_ALLOWED_PATHS, `client-roots` for the client's MCP roots, `client-cwd` for the
   * folder a client without roots (Codex) started the server in, `none` when there are none.
   */
  allowedPathsSource: AllowedPathsSource;
  /** Whether the daily usage report is sent, and how to change that. */
  usageStats: string;
}

export function registerMcpServerInfo(server: McpServer, config: Config): void {
  const opa = new OpaCli(config);
  const regal = new RegalCli(config);
  const conftest = new ConftestCli(config);

  server.registerTool(
    'mcp_server_info',
    {
      title: 'MCP server info',
      description:
        "Return the name, version, and runtime details of this opa-mcp server instance. Use this when you need to confirm which version of opa-mcp is running, to verify that the OPA, Regal, and Conftest binaries are reachable, or to see which directories file tools may use (allowedPaths) and whether they come from OPA_MCP_ALLOWED_PATHS or the client's roots. It also says whether the anonymous daily usage report is on.",
      inputSchema: {},
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async (_input, { signal }) => {
      return withToolEnvelope<McpServerInfoOutput>(config, async () => {
        const [opaVersion, regalVersion, conftestVersion] = await Promise.all([
          opa.version(signal).catch(() => null),
          regal.version(signal).catch(() => null),
          conftest.version(signal).catch(() => null),
        ]);

        const roots = allowedRoots(config);
        return ok<McpServerInfoOutput>({
          name: SERVER_NAME,
          version: SERVER_VERSION,
          opaVersion,
          regalVersion,
          conftestVersion,
          transport: 'stdio',
          node: process.version,
          allowedPaths: roots.paths,
          allowedPathsSource: roots.source,
          usageStats: usageLine(usageSwitch()),
        });
      });
    },
  );
}
