/**
 * `mcp_server_info` -- return version and runtime info for this MCP
 * server instance so a connected LLM can answer "what version am I on"
 * without inspecting the initialize handshake directly.
 */
import { z } from 'zod';

import type { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../../config.js';
import { SERVER_NAME, SERVER_VERSION } from '../../constants.js';
import {
  allowedRoots,
  LAUNCH_DIR_REFUSALS,
  type AllowedPathsSource,
} from '../../lib/client-roots.js';
import { ok } from '../../lib/errors.js';
import { ConftestCli } from '../../lib/conftest-cli.js';
import { OpaCli } from '../../lib/opa-cli.js';
import { RegalCli } from '../../lib/regal-cli.js';
import { currentNotices } from '../../lib/notices.js';
import { withToolEnvelope } from '../../lib/tool-helpers.js';
import { releaseNews } from '../../lib/usage-report.js';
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
  /** Why the folder a client without roots (Codex) started the server in is not used, when it is not. */
  allowedPathsNote?: string;
  /** Whether the daily usage report is sent, and how to change that. */
  usageStats: string;
  /** The newest opa-mcp release, as the usage report's receiver last said; absent with usage stats off. */
  latestVersion?: string;
  /** Facts about this installation: an update, an outdated opa, a missing binary, file tools off. */
  notices: string[];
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
        "Return the name, version, and runtime details of this opa-mcp server instance. Use this when you need to confirm which version of opa-mcp is running, to verify that the OPA, Regal, and Conftest binaries are reachable, or to see which directories file tools may use (allowedPaths) and whether they come from OPA_MCP_ALLOWED_PATHS, the client's roots, or, for Codex, which shares no roots, the folder it started the server in (allowedPathsNote says why that folder is not used when it is not). It also says whether the anonymous daily usage report is on, the newest release when known, and `notices`: facts about this installation such as an available update, an opa with published security advisories, a missing Regal or Conftest, or file tools that are off.",
      inputSchema: z.strictObject({}),
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async (_input, { mcpReq: { signal } }) => {
      return withToolEnvelope<McpServerInfoOutput>(config, async () => {
        const [opaVersion, regalVersion, conftestVersion] = await Promise.all([
          opa.version(signal).catch(() => null),
          regal.version(signal).catch(() => null),
          conftest.version(signal).catch(() => null),
        ]);

        const roots = allowedRoots(config);
        const latest = releaseNews()?.latest;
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
          ...(roots.launchDirRefused !== undefined
            ? {
                allowedPathsNote: `The folder the client started the server in${roots.launchDirRefused.path === undefined ? '' : ` (${roots.launchDirRefused.path})`} ${LAUNCH_DIR_REFUSALS[roots.launchDirRefused.refused]}, so it is not used.`,
              }
            : {}),
          usageStats: usageLine(usageSwitch()),
          ...(latest === undefined ? {} : { latestVersion: latest }),
          notices: currentNotices(config),
        });
      });
    },
  );
}
