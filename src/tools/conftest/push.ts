/**
 * `conftest_push` -- publish a local Rego policy bundle to an OCI registry.
 *
 * Teams that centralize policies in a registry use `conftest push` to
 * distribute them. The tool packages the local `policy/` directory as an
 * OCI artifact and pushes it to the specified repository. Registry
 * credentials are consumed from the host environment (docker login,
 * ORAS keychain, REGISTRY_AUTH_FILE, etc.) -- they are never passed
 * through the tool interface.
 *
 * Exit code mapping:
 *   null  -- binary not found → CONFTEST_NOT_FOUND
 *   0     -- push succeeded
 *   non-0 -- push error (auth failure, network error, etc.)
 */
import { z } from 'zod';

import type { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../../config.js';
import { ConftestCli } from '../../lib/conftest-cli.js';
import { err, ok } from '../../lib/errors.js';
import { mapSubprocessFailure, validatePaths, withToolEnvelope } from '../../lib/tool-helpers.js';
import { v0CompatibleField } from '../_rego-version.js';
import { conftestFailure } from './_failure.js';
import { defaultPolicyPath } from './_default-policy.js';

const ConftestPushInput = {
  repository: z
    .string()
    .min(1)
    .describe(
      'OCI repository URL to push policies to (e.g. `ghcr.io/my-org/policies:latest`). ' +
        'Registry credentials must already be configured in the host environment ' +
        '(via `docker login`, ORAS keychain, or REGISTRY_AUTH_FILE). ' +
        'This tool does not accept or store registry credentials.',
    ),
  policy: z
    .string()
    .optional()
    .describe(
      'Path to the local directory containing Rego policies to push. ' +
        'Must be inside an allowed root (OPA_MCP_ALLOWED_PATHS) and must exist. ' +
        'Omitted, it falls back to `policy` in the working directory of the server process, the conftest convention, which must itself sit inside an allowed root.',
    ),
  v0Compatible: v0CompatibleField,
};

export interface ConftestPushOutput {
  /** The OCI repository the policies were pushed to. */
  repository: string;
  /** The local policy directory that was packaged and pushed. */
  policyDir: string;
}

export function registerConftestPush(server: McpServer, config: Config): void {
  const conftest = new ConftestCli(config);

  server.registerTool(
    'conftest_push',
    {
      title: 'Conftest push',
      description:
        'Package the local Rego policy directory as an OCI artifact and push it to a registry ' +
        'using `conftest push`. Registry credentials must be pre-configured in the host ' +
        'environment (docker login, ORAS keychain, etc.) -- this tool never handles credentials. ' +
        'The `policy` directory must be inside OPA_MCP_ALLOWED_PATHS, or a folder the client shares when that is unset. ' +
        'Requires `conftest` on PATH or `CONFTEST_BINARY` set.',
      inputSchema: z.strictObject(ConftestPushInput),
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (input, { mcpReq: { signal } }) => {
      return withToolEnvelope<ConftestPushOutput>(config, async () => {
        // ── Path validation ──────────────────────────────────────────────
        // An omitted path means the conftest default, resolved against the
        // working directory. This publishes whatever it finds there, so the
        // default is checked against the allow-list like an explicit one.
        const DEFAULT_POLICY_DIR = input.policy ?? defaultPolicyPath();
        if (DEFAULT_POLICY_DIR === undefined) {
          return err(
            'PATH_NOT_FOUND',
            "No policy was given, and the server's working directory no longer exists.",
            { hint: 'Pass `policy` with the policy directory to push.' },
          );
        }
        const v = validatePaths([DEFAULT_POLICY_DIR], config, { mustExist: true });
        if (!v.ok) {
          if (input.policy !== undefined) return v.error;
          return err(
            'PATH_NOT_ALLOWED',
            'The conftest default policy directory is outside the allowed roots.',
            {
              hint: 'Pass `policy` with a directory inside OPA_MCP_ALLOWED_PATHS, or a folder the client shares when that is unset.',
              details: { defaultPolicyDir: DEFAULT_POLICY_DIR },
            },
          );
        }
        const policyDir = v.resolved[0]!;

        // ── Run conftest push ────────────────────────────────────────────
        const result = await conftest.push(
          {
            repository: input.repository,
            policy: policyDir,
            ...(input.v0Compatible ? { regoV0: true } : {}),
          },
          signal,
        );

        const subprocessFailure = mapSubprocessFailure(result, 'conftest');
        if (subprocessFailure) return subprocessFailure;

        if (result.exitCode === 0) {
          return ok<ConftestPushOutput>({
            repository: input.repository,
            policyDir,
          });
        }

        // conftest loads the policies before pushing, so a policy that does
        // not compile fails here as it does for test and verify.
        return conftestFailure(
          'push',
          result.exitCode,
          result.stdout,
          result.stderr,
          input.v0Compatible,
        );
      });
    },
  );
}
