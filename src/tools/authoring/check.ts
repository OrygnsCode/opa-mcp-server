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
import {
  capabilitiesVersion,
  diagnosticsOf,
  isUnknownVersion,
  loadCapabilities,
  missingInVersion,
  readsV0,
  unknownVersion,
  withCapabilitiesFile,
  type OpaDiagnostic,
} from '../../lib/capabilities.js';
import { OpaCli } from '../../lib/opa-cli.js';
import { err, ok } from '../../lib/errors.js';
import { fitPrefix } from '../../lib/output.js';
import { checkSchemaRefs, schemaRefHint, withoutRemoteRefs } from '../../lib/schema-refs.js';
import {
  mapSubprocessFailure,
  sanitizeInlinePathsDeep,
  validatePaths,
  withToolEnvelope,
} from '../../lib/tool-helpers.js';
import { preV1Hint, v0CompatibleField } from '../_rego-version.js';

/** Errors collected when asked about a version, so `missing` is the whole list. */
const VERSION_MAX_ERRORS = 1000;

const READ_AS_V0_HINT =
  'OPA before 1.0 reads Rego as v0. A module in v1 syntax loads there only with `import rego.v1`, from OPA 0.59.';

const RegoCheckInput = {
  source: z.string().optional().describe('Policy text. Not with `paths`.'),
  paths: z
    .array(z.string())
    .optional()
    .describe('Policy files or folders. Inside an allowed root. Not with `source`.'),
  strict: z
    .boolean()
    .optional()
    .describe('Also fail on unused variables, deprecated built-ins and other strict-mode errors.'),
  capabilities: z
    .string()
    .optional()
    .describe(
      'An OPA version such as "v1.4.0", to ask whether the policy runs there (syntax and built-ins, not behaviour), or a capabilities JSON file.',
    ),
  schemaDir: z
    .string()
    .optional()
    .describe('JSON Schema file for `input`, or a folder of schemas that annotations name.'),
  maxErrors: z
    .number()
    .int()
    .min(1)
    .optional()
    .describe('Stop after this many errors. OPA stops at 10.'),
  bundle: z.boolean().optional().describe('Load `paths` as bundle files or folders (`--bundle`).'),
  v0Compatible: v0CompatibleField,
};

export interface RegoCheckOutput {
  valid: boolean;
  /** The OPA version checked against, when `capabilities` names one. */
  version?: string;
  /** Built-ins and syntax the policy uses that `version` lacks. */
  missing?: string[];
  errors: OpaDiagnostic[];
  /** Errors left out to fit the response cap. */
  errorsOmitted?: number;
  /** What to do next, when the errors say so. */
  hint?: string;
}

export function registerRegoCheck(server: McpServer, config: Config): void {
  const opa = new OpaCli(config);

  server.registerTool(
    'rego_check',
    {
      title: 'Check Rego',
      description:
        'Validate that Rego policies compile: parse and type-check them with `opa check`. Returns `valid`, and `errors` with file and line. With `capabilities` set to an OPA version it answers whether the policy runs on that version, and `missing` lists what the version lacks. Style and likely bugs: rego_lint.',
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
      return withToolEnvelope<RegoCheckOutput>(
        config,
        async () => {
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

          const version = capabilities ? capabilitiesVersion(capabilities) : undefined;
          let resolvedCapabilities = version;
          if (capabilities && version === undefined) {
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

          // An OPA before 1.0 reads every module as v0, so that is the question
          // to ask about one: a v1 module passes there if it imports rego.v1.
          const asV0 = v0Compatible === true || (version !== undefined && readsV0(version));
          const policy = { source, paths: resolvedPaths, bundle, v0Compatible: asV0 };
          const refs = await checkSchemaRefs(
            opa,
            config,
            { ...policy, schemaPath: resolvedSchemaDir },
            signal,
          );
          if ('ok' in refs) return refs;
          if (resolvedPaths !== undefined && refs.modules === 0 && !bundle) {
            return err('INVALID_INPUT', 'Nothing was checked: `paths` holds no .rego file.', {
              ...(resolvedPaths.some((p) => p.endsWith('.tar.gz'))
                ? { hint: 'Set `bundle: true` to check a bundle archive.' }
                : {}),
            });
          }

          const run = (caps?: string) =>
            opa.check(
              {
                ...policy,
                strict,
                capabilities: caps,
                schemaDir: resolvedSchemaDir,
                maxErrors: maxErrors ?? (version !== undefined ? VERSION_MAX_ERRORS : undefined),
              },
              signal,
            );
          const result =
            refs.remote.length > 0
              ? await withoutRemoteRefs(opa, resolvedCapabilities, signal, run)
              : await run(resolvedCapabilities);
          if ('ok' in result) return result;

          const subprocessFailure = mapSubprocessFailure(result, 'opa');
          if (subprocessFailure) return subprocessFailure;

          const asked = version !== undefined ? { version } : {};
          if (result.exitCode === 0) {
            // An archive is not counted; opa loaded what is in it.
            const noRego =
              bundle && refs.modules === 0 && !resolvedPaths?.some((p) => p.endsWith('.tar.gz'));
            return ok<RegoCheckOutput>(
              { valid: true, ...asked, errors: [] },
              noRego ? ['`paths` holds no .rego file, so only data was loaded.'] : undefined,
            );
          }
          if (version !== undefined && isUnknownVersion(result)) {
            return unknownVersion(opa, version, signal);
          }

          // `opa check --format=json` writes diagnostics to stderr.
          const errors = diagnosticsOf(result);
          if (!errors) {
            return err(
              'INVALID_REGO',
              'opa check exited non-zero but produced no parseable diagnostics.',
              { details: { stderr: result.stderr.trim(), stdout: result.stdout.trim() } },
            );
          }

          let missing: string[] = [];
          if (version !== undefined) {
            const target = await loadCapabilities(opa, version, signal);
            if ('ok' in target) return target;
            const installed = await loadCapabilities(opa, undefined, signal);
            if ('ok' in installed) return installed;
            missing = await missingInVersion(
              errors,
              target.capabilities,
              installed.capabilities,
              async (caps) =>
                diagnosticsOf(await withCapabilitiesFile({ ...caps, allow_net: [] }, run)) ?? [],
            );
          }
          return ok<RegoCheckOutput>({
            valid: false,
            ...asked,
            ...(missing.length > 0 ? { missing } : {}),
            // A message can name the temp file inline source is written to, as
            // well as the location.
            errors: sanitizeInlinePathsDeep(errors) as OpaDiagnostic[],
            ...schemaRefHint(errors),
            ...(asV0 &&
            v0Compatible !== true &&
            missing.length === 0 &&
            errors.some((e) => e.code === 'rego_parse_error')
              ? { hint: READ_AS_V0_HINT }
              : preV1Hint(asV0, errors)),
          });
        },
        { shrink: keepVerdict },
      );
    },
  );
}

/** Over the response cap, fewer errors rather than no verdict. */
const keepVerdict = (
  data: RegoCheckOutput,
  fits: (candidate: RegoCheckOutput) => boolean,
): RegoCheckOutput | undefined =>
  fitPrefix(
    data.errors,
    (errors) => ({ ...data, errors, errorsOmitted: data.errors.length - errors.length }),
    fits,
  );
