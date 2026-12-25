/**
 * `rego_inspect` -- inspect a bundle, directory, or single Rego file
 * via `opa inspect`. Returns the manifest (if present), namespaces,
 * and rule annotations as JSON.
 */
import { z } from 'zod';

import type { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../../config.js';
import { OpaCli } from '../../lib/opa-cli.js';
import { err, ok } from '../../lib/errors.js';
import { opaErrorLine } from '../../lib/opa-message.js';
import {
  mapSubprocessFailure,
  tryParseJson,
  validatePaths,
  withToolEnvelope,
} from '../../lib/tool-helpers.js';
import { preV1Hint, v0CompatibleField } from '../_rego-version.js';

const RegoInspectInput = {
  target: z
    .string()
    .min(1)
    .describe('Bundle archive (`.tar.gz`), folder, or Rego file. Inside an allowed root.'),
  v0Compatible: v0CompatibleField,
};

export interface RegoInspectOutput {
  manifest?: unknown;
  namespaces?: Record<string, unknown>;
  annotations?: unknown;
  signatures?: unknown;
}

export function registerRegoInspect(server: McpServer, config: Config): void {
  const opa = new OpaCli(config);

  server.registerTool(
    'rego_inspect',
    {
      title: 'Inspect bundle or policy',
      description:
        'Show what a bundle, policy folder or Rego file holds (`opa inspect`): packages and their files, the manifest, annotations, and the signature of a signed bundle.',
      inputSchema: z.strictObject(RegoInspectInput),
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async ({ target, v0Compatible }, { mcpReq: { signal } }) => {
      return withToolEnvelope<RegoInspectOutput>(config, async () => {
        const validation = validatePaths([target], config, { mustExist: true });
        if (!validation.ok) return validation.error;
        const [resolved] = validation.resolved;

        const result = await opa.inspect({ target: resolved!, v0Compatible }, signal);

        const subprocessFailure = mapSubprocessFailure(result, 'opa');
        if (subprocessFailure) return subprocessFailure;

        if (result.exitCode !== 0) {
          const why = opaErrorLine(result.stderr, result.stdout);
          return err(
            /rego_\w+_error/.test(result.stderr) ? 'INVALID_REGO' : 'INVALID_BUNDLE',
            `opa inspect could not load ${target}${why ? `: ${why}` : ''}.`,
            {
              ...preV1Hint(v0Compatible, result.stderr),
              details: { stderr: result.stderr.trim(), stdout: result.stdout.trim() },
            },
          );
        }

        const parsed = tryParseJson<RegoInspectOutput>(result.stdout);
        if (parsed === undefined) {
          return err('UNKNOWN_ERROR', 'opa inspect produced no parseable JSON output.', {
            details: { stdout: result.stdout.trim() },
          });
        }
        return ok<RegoInspectOutput>(parsed);
      });
    },
  );
}
