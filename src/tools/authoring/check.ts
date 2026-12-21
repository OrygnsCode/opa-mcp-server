/**
 * `rego_check` -- type-check Rego using `opa check`.
 *
 * Returns `{ valid: true }` when the policy passes. On failure,
 * returns the structured error report `opa check --format=json` writes
 * to its stderr stream.
 */
import { z } from 'zod';

import type { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../../config.js';
import { OpaCli } from '../../lib/opa-cli.js';
import { err, ok } from '../../lib/errors.js';
import {
  mapSubprocessFailure,
  sanitizeInlinePath,
  tryParseJson,
  validatePaths,
  withToolEnvelope,
} from '../../lib/tool-helpers.js';
import { mentionsPreV1, PRE_V1_HINT, v0CompatibleField } from '../_rego-version.js';

const RegoCheckInput = {
  source: z.string().optional().describe('Inline Rego source. Mutually exclusive with `paths`.'),
  paths: z
    .array(z.string())
    .optional()
    .describe(
      'Filesystem paths to check. Each path must be inside an allowed root (OPA_MCP_ALLOWED_PATHS).',
    ),
  strict: z
    .boolean()
    .optional()
    .describe('Enable strict mode -- fail on unused vars, deprecated builtins, etc.'),
  capabilities: z
    .string()
    .optional()
    .describe('Path to a capabilities JSON file restricting allowed builtins.'),
  schemaDir: z.string().optional().describe('Schema directory for input/data validation.'),
  maxErrors: z
    .number()
    .int()
    .min(1)
    .optional()
    .describe(
      'Maximum number of errors to collect before `opa check` aborts compilation (`--max-errors`, OPA default 10). Raise it to surface more diagnostics from a badly broken policy in a single pass.',
    ),
  bundle: z
    .boolean()
    .optional()
    .describe(
      'Load `paths` as bundle files or root directories (`--bundle`). Only valid with `paths`, not inline `source`.',
    ),
  v0Compatible: v0CompatibleField,
};

interface CheckErrorRecord {
  message?: string;
  code?: string;
  location?: { file?: string; row?: number; col?: number };
}

export interface RegoCheckOutput {
  valid: boolean;
  errors: CheckErrorRecord[];
  /** Set when the errors say the policy is pre-1.0 Rego. */
  hint?: string;
}

export function registerRegoCheck(server: McpServer, config: Config): void {
  const opa = new OpaCli(config);

  server.registerTool(
    'rego_check',
    {
      title: 'Check Rego',
      description:
        'Type-check Rego with `opa check`. Returns `{ valid: true, errors: [] }` on success, or a list of structured diagnostics with file/line locations on failure. Provide either `source` for inline checking or `paths` for file/directory checking.',
      inputSchema: z.strictObject(RegoCheckInput),
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async (
      { source, paths, strict, capabilities, schemaDir, maxErrors, bundle, v0Compatible },
      { mcpReq: { signal } },
    ) => {
      return withToolEnvelope<RegoCheckOutput>(config, async () => {
        if (!source && !paths?.length) {
          return err(
            'INVALID_INPUT',
            'rego_check requires either `source` or at least one entry in `paths`.',
          );
        }
        if (source && paths?.length) {
          return err(
            'INVALID_INPUT',
            'rego_check does not accept both `source` and `paths` -- pass one or the other.',
          );
        }
        if (bundle && source) {
          return err('INVALID_INPUT', '`bundle` applies to `paths`, not inline `source`.');
        }

        let resolvedPaths: string[] | undefined;
        if (paths?.length) {
          const validation = validatePaths(paths, config, { mustExist: true });
          if (!validation.ok) return validation.error;
          resolvedPaths = validation.resolved;
        }

        let resolvedCapabilities: string | undefined;
        if (capabilities) {
          const v = validatePaths([capabilities], config, { mustExist: true });
          if (!v.ok) return v.error;
          resolvedCapabilities = v.resolved[0];
        }

        let resolvedSchemaDir: string | undefined;
        if (schemaDir) {
          const v = validatePaths([schemaDir], config, { mustExist: true });
          if (!v.ok) return v.error;
          resolvedSchemaDir = v.resolved[0];
        }

        const result = await opa.check(
          {
            source,
            paths: resolvedPaths,
            strict,
            capabilities: resolvedCapabilities,
            schemaDir: resolvedSchemaDir,
            maxErrors,
            bundle,
            v0Compatible,
          },
          signal,
        );

        const subprocessFailure = mapSubprocessFailure(result, 'opa');
        if (subprocessFailure) return subprocessFailure;

        if (result.exitCode === 0) {
          return ok<RegoCheckOutput>({ valid: true, errors: [] });
        }

        // `opa check --format=json` writes diagnostics to stderr.
        const parsed = tryParseJson<{ errors?: CheckErrorRecord[] }>(result.stderr);
        if (!parsed) {
          return err(
            'INVALID_REGO',
            'opa check exited non-zero but produced no parseable diagnostics.',
            { details: { stderr: result.stderr.trim(), stdout: result.stdout.trim() } },
          );
        }
        const rawErrors = parsed.errors ?? [];
        const errors =
          source !== undefined
            ? rawErrors.map((e) =>
                e.location?.file
                  ? { ...e, location: { ...e.location, file: sanitizeInlinePath(e.location.file) } }
                  : e,
              )
            : rawErrors;
        const preV1 = !v0Compatible && mentionsPreV1(...rawErrors.map((e) => e.message));
        return ok<RegoCheckOutput>({
          valid: false,
          errors,
          ...(preV1 ? { hint: PRE_V1_HINT } : {}),
        });
      });
    },
  );
}
