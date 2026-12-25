/**
 * `rego_capabilities` -- list OPA's built-in functions and feature flags.
 *
 * Useful as a reference when authoring policies, especially for
 * answering "is `crypto.x509.parse_certificates` available?" without
 * grepping the OPA repo.
 */
import { z } from 'zod';

import type { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../../config.js';
import { capabilitiesVersion, unknownVersion } from '../../lib/capabilities.js';
import { OpaCli } from '../../lib/opa-cli.js';
import { err, ok } from '../../lib/errors.js';
import { mapSubprocessFailure, tryParseJson, withToolEnvelope } from '../../lib/tool-helpers.js';

const RegoCapabilitiesInput = {
  current: z.boolean().optional().describe('The installed OPA. Not with `version`.'),
  version: z.string().optional().describe('An OPA version, e.g. "v1.4.0".'),
  names_only: z
    .boolean()
    .optional()
    .describe(
      'Default true. `false` returns every full record, more than the default response cap (OPA_MCP_MAX_RESPONSE_BYTES) allows.',
    ),
  builtins: z
    .array(z.string().min(1))
    .min(1)
    .max(100)
    .optional()
    .describe(
      'Return the full record (type signature, documentation) of these built-ins, by exact name. Names not found come back in `missing`.',
    ),
};

export interface RegoCapabilitiesOutput {
  builtins?: unknown[];
  /** How many of the names in a `builtins` filter were found. */
  matched?: number;
  builtin_names?: string[];
  builtin_count?: number;
  future_keywords?: unknown[];
  features?: unknown[];
  wasm_abi_versions?: unknown[];
  versions?: string[];
  /** Names asked for through `builtins` that the capabilities do not hold. */
  missing?: string[];
}

export function registerRegoCapabilities(server: McpServer, config: Config): void {
  const opa = new OpaCli(config);

  server.registerTool(
    'rego_capabilities',
    {
      title: 'OPA capabilities',
      description:
        'List what an OPA version supports: built-in functions, future keywords, features and WASM ABI versions. Without `current`, `version` or `builtins` it lists the versions known. Whether a policy runs on a version: rego_check with `capabilities`.',
      inputSchema: z.strictObject(RegoCapabilitiesInput),
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async ({ current, version, names_only, builtins }, { mcpReq: { signal } }) => {
      return withToolEnvelope<RegoCapabilitiesOutput>(config, async () => {
        if (current && version) {
          return err(
            'INVALID_INPUT',
            'rego_capabilities accepts at most one of `current` or `version`.',
          );
        }
        if (names_only === true && builtins !== undefined) {
          return err(
            'INVALID_INPUT',
            'rego_capabilities: `names_only: true` asks for names alone and `builtins` asks for full records; pass one or the other.',
          );
        }
        // The schema bounds the filter; the handler does too, before opa is
        // run, since a unit harness may call it directly.
        if (builtins !== undefined && (builtins.length === 0 || builtins.length > 100)) {
          return err('INVALID_INPUT', '`builtins` takes between 1 and 100 names.');
        }

        // Asking for records (`builtins`, or `names_only: false`) means one
        // set of capabilities; with no version named, the installed OPA's.
        // It used to list the version names and drop the request.
        const named =
          version === undefined || version.trim() === ''
            ? undefined
            : (capabilitiesVersion(version) ?? version);
        const wantsRecords = builtins !== undefined || names_only === false;
        const useCurrent = current === true || (named === undefined && wantsRecords);
        const result = await opa.capabilities(
          { current: useCurrent, ...(named !== undefined && { version: named }) },
          signal,
        );
        const subprocessFailure = mapSubprocessFailure(result, 'opa');
        if (subprocessFailure) return subprocessFailure;

        if (result.exitCode !== 0) {
          // opa exits 1 here only for a version it has no record of, since
          // 1.23 without a word.
          if (named !== undefined) return unknownVersion(opa, named, signal);
          return err('INVALID_INPUT', 'opa capabilities failed.', {
            details: { stderr: result.stderr.trim() },
          });
        }

        // When listing versions (no flags), output is a newline-separated
        // list of names. Otherwise, output is JSON.
        const trimmed = result.stdout.trim();
        if (!useCurrent && !named) {
          const versions = trimmed.length === 0 ? [] : trimmed.split(/\r?\n/).filter(Boolean);
          return ok<RegoCapabilitiesOutput>({ versions });
        }

        const parsed = tryParseJson<RegoCapabilitiesOutput>(trimmed);
        if (parsed === undefined) {
          return err('UNKNOWN_ERROR', 'opa capabilities produced no parseable JSON output.', {
            details: { stdout: trimmed },
          });
        }

        // A handful of full records fits the cap where the whole payload does
        // not; this is the way to read a builtin's signature and docs.
        if (builtins !== undefined && builtins.length > 0) {
          const wanted = new Set(builtins);
          const records = (parsed.builtins ?? []).filter((b) =>
            wanted.has((b as { name?: string }).name ?? ''),
          );
          const found = new Set(records.map((b) => (b as { name?: string }).name));
          const missing = builtins.filter((n) => !found.has(n));
          const data: RegoCapabilitiesOutput = {
            builtins: records,
            matched: records.length,
            ...(missing.length > 0 ? { missing } : {}),
          };
          // A count cannot promise a size: the largest records run past 2 KB
          // each, so a hundred of those exceed the default cap. Measure the
          // envelope as it will be sent and refuse rather than truncate.
          const bytes = Buffer.byteLength(JSON.stringify(ok(data)), 'utf8');
          if (bytes > config.maxResponseBytes) {
            return err(
              'OUTPUT_TOO_LARGE',
              `The full records for these ${records.length} builtins serialise to ${bytes} bytes, above the ${config.maxResponseBytes}-byte response cap.`,
              {
                hint: 'Ask for fewer names, or raise OPA_MCP_MAX_RESPONSE_BYTES.',
                details: { matched: records.length, bytes, cap: config.maxResponseBytes },
              },
            );
          }
          return ok<RegoCapabilitiesOutput>(data);
        }

        // names_only defaults to true; treat undefined as true so the default
        // applies even when the MCP SDK's schema validation is bypassed.
        if (names_only !== false) {
          const builtins = parsed.builtins ?? [];
          const builtin_names = builtins
            .map((b) => (b as { name?: string }).name)
            .filter((n): n is string => typeof n === 'string');
          return ok<RegoCapabilitiesOutput>({
            builtin_names,
            builtin_count: builtin_names.length,
            future_keywords: parsed.future_keywords,
            features: parsed.features,
            wasm_abi_versions: parsed.wasm_abi_versions,
          });
        }

        return ok<RegoCapabilitiesOutput>(parsed);
      });
    },
  );
}
