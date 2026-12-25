/**
 * `mcp_server_info` -- return version and runtime info for this MCP
 * server instance so a connected LLM can answer "what version am I on"
 * without inspecting the initialize handshake directly.
 */
import { existsSync } from 'node:fs';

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
import { noteBinaryVersions, releaseNews } from '../../lib/usage-report.js';
import { usageLine, usageSwitch } from '../../lib/usage-stats.js';
import { toolsetsOff } from '../../toolsets.js';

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
  /** An allowed folder that does not exist, or why the folder Codex started the server in is not used. */
  allowedPathsNote?: string;
  /** Set when OPA_MCP_ISOLATE_POLICIES keeps evaluated Rego from the network and files. */
  policiesIsolated?: true;
  /** Tool groups OPA_MCP_TOOLSETS leaves out, when it does. */
  toolsetsOff?: string[];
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
        'Which opa-mcp, OPA, Regal and Conftest versions are in use, which folders file tools may use (`allowedPaths`) and where that list comes from, whether the anonymous usage report is on, and `notices` about this installation: an update, an opa with security advisories, a missing binary, file tools that are off.',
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
        const [opaVersion, regalVersion, conftestInfo] = await Promise.all([
          opa.version(signal).catch(() => null),
          regal.version(signal).catch(() => null),
          conftest.versionInfo(signal).catch(() => null),
        ]);
        const conftestVersion = conftestInfo?.version ?? null;
        // The notices below go by what was just found, not by the startup
        // check, which may still be running or predate an install.
        if (!signal.aborted) {
          noteBinaryVersions({
            opa: opaVersion,
            regal: regalVersion,
            conftest: conftestVersion,
            ...(conftestInfo?.opa === undefined ? {} : { conftestOpa: conftestInfo.opa }),
          });
        }

        const off = toolsetsOff(config.toolsets);
        const roots = allowedRoots(config);
        const missing = roots.paths.filter((p) => !existsSync(p));
        const refused = roots.launchDirRefused;
        const note =
          refused !== undefined
            ? `The folder the client started the server in${refused.path === undefined ? '' : ` (${refused.path})`} ${LAUNCH_DIR_REFUSALS[refused.refused]}, so it is not used.`
            : missing.length > 0
              ? `Not found: ${missing.join(', ')}. ${roots.source === 'env' ? 'Set OPA_MCP_ALLOWED_PATHS to folders that exist, or remove it to use the folders the client shares.' : 'File tools cannot use it.'}`
              : undefined;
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
          ...(note === undefined ? {} : { allowedPathsNote: note }),
          ...(config.isolatePolicies ? { policiesIsolated: true } : {}),
          ...(off.length === 0 ? {} : { toolsetsOff: off }),
          usageStats: usageLine(usageSwitch()),
          ...(latest === undefined ? {} : { latestVersion: latest }),
          notices: currentNotices(config),
        });
      });
    },
  );
}
