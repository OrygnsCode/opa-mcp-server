/**
 * `rego_deps` -- static dependency analysis for a Rego ref.
 *
 * Wraps `opa deps`. Given a target like `data.example.allow`, returns
 * the base (input/data) and virtual (rule) document references the
 * target depends on. Helpful for impact analysis when a data shape
 * changes.
 */
import { z } from 'zod';

import type { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../../config.js';
import { OpaCli } from '../../lib/opa-cli.js';
import { err, ok } from '../../lib/errors.js';
import { missingDataPrefix, noSuchRule } from '../../lib/loaded-rules.js';
import { opaErrorLine } from '../../lib/opa-message.js';
import { keySegment } from '../../lib/rego-names.js';
import {
  mapSubprocessFailure,
  tryParseJson,
  validatePaths,
  withToolEnvelope,
} from '../../lib/tool-helpers.js';
import { preV1Hint, v0CompatibleField } from '../_rego-version.js';

const RegoDepsInput = {
  paths: z
    .array(z.string())
    .min(1)
    .describe('Policy and data files or folders. Inside an allowed root.'),
  ref: z.string().min(1).describe('The rule or package, e.g. "data.example.allow".'),
  v0Compatible: v0CompatibleField,
};

export interface RegoDepsOutput {
  /** Documents read, such as `input.role` and `data.networks`. */
  base: string[];
  /** Rules used, such as `data.example.allow`. */
  virtual: string[];
}

type DepsRef = Array<{ value?: unknown }>;

/** `[input, my-id, 0]` as `input["my-id"][0]`. */
const refText = ([root, ...rest]: DepsRef): string =>
  String(root?.value) +
  rest
    .map(({ value }) => (typeof value === 'string' ? keySegment(value) : `[${String(value)}]`))
    .join('');

export function registerRegoDeps(server: McpServer, config: Config): void {
  const opa = new OpaCli(config);

  server.registerTool(
    'rego_deps',
    {
      title: 'Rego dependency analysis',
      description:
        'List what a rule depends on, transitively (`opa deps`): in `base` the `input` and `data` documents it reads, in `virtual` the rules. For finding what a change in the shape of the data affects.',
      inputSchema: z.strictObject(RegoDepsInput),
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async ({ paths, ref, v0Compatible }, { mcpReq: { signal } }) => {
      return withToolEnvelope<RegoDepsOutput>(config, async () => {
        const validation = validatePaths(paths, config, { mustExist: true });
        if (!validation.ok) return validation.error;
        const policy = { paths: validation.resolved, v0Compatible };

        const result = await opa.deps({ ...policy, ref }, signal);
        const subprocessFailure = mapSubprocessFailure(result, 'opa');
        if (subprocessFailure) return subprocessFailure;

        if (result.exitCode !== 0) {
          const stderr = result.stderr.trim();
          const why = opaErrorLine(result.stderr, result.stdout);
          return err('INVALID_REGO', `opa deps failed${why ? `: ${why}` : ''}.`, {
            ...preV1Hint(v0Compatible, stderr),
            details: { stderr, ref },
          });
        }

        const parsed = tryParseJson<{ base?: DepsRef[]; virtual?: DepsRef[] }>(result.stdout);
        if (parsed === undefined) {
          return err('UNKNOWN_ERROR', 'opa deps produced no parseable JSON output.', {
            details: { stdout: result.stdout.trim() },
          });
        }
        // For a name nothing has, opa lists the name itself as a document it
        // reads, or nothing at all.
        if (!parsed.virtual?.length) {
          const unknown =
            (await noSuchRule(opa, ref, policy, signal)) ??
            (await missingDataPrefix(opa, ref, policy, signal));
          if (unknown !== undefined) {
            // Loaded data may have the name, but only a rule depends on anything.
            const message = unknown.replace(/^Nothing is defined/, 'No rule is defined');
            return err('INVALID_INPUT', message, { details: { ref } });
          }
        }
        return ok<RegoDepsOutput>({
          base: (parsed.base ?? []).map(refText),
          virtual: (parsed.virtual ?? []).map(refText),
        });
      });
    },
  );
}
