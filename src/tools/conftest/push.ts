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
import { defaultPolicyDir } from './_default-policy.js';

const ConftestPushInput = {
  repository: z
    .string()
    .min(1)
    .describe('Where to publish, e.g. `ghcr.io/my-org/policies:latest`.'),
  policy: z
    .string()
    .optional()
    .describe(
      'Folder to publish, inside an allowed root. Default: `policy` in the folder the server was started in, when that is allowed.',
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
        'Publish a policy folder to an OCI registry with `conftest push`. The registry login has to exist already (`docker login`); this tool takes no credentials.',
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
        if (input.repository.startsWith('-')) {
          return err('INVALID_INPUT', `Not a repository: ${input.repository}`, {
            hint: 'Give the OCI repository, for example ghcr.io/my-org/policies:latest.',
          });
        }

        // ── Path validation ──────────────────────────────────────────────
        // This publishes whatever it finds, so the default is looked up and
        // checked like an explicit path rather than left to conftest.
        let policyDir: string;
        if (input.policy !== undefined) {
          const v = validatePaths([input.policy], config, { mustExist: true });
          if (!v.ok) return v.error;
          policyDir = v.resolved[0]!;
        } else {
          const d = defaultPolicyDir(config, { mustExist: true, exact: true });
          if (!d.ok) return d.error;
          policyDir = d.path;
        }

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
        return conftestFailure('push', result, { v0Compatible: input.v0Compatible });
      });
    },
  );
}
