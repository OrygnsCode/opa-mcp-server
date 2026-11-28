/**
 * `opa_bundle_build` -- build a deployable bundle from policy + data
 * paths via `opa build`.
 */
import { rm, stat } from 'node:fs/promises';
import { z } from 'zod';

import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';

import type { Config } from '../../config.js';
import { loadedBundleType } from '../../lib/bundle-archive.js';
import { classifyVerificationFailure, DELTA_BUNDLE_FAILURE } from '../../lib/bundle-signatures.js';
import { OpaCli } from '../../lib/opa-cli.js';
import { err, ok } from '../../lib/errors.js';
import {
  mapSubprocessFailure,
  notWritableFailure,
  validatePaths,
  withToolEnvelope,
} from '../../lib/tool-helpers.js';
import { v0CompatibleField } from '../_rego-version.js';

const OpaBundleBuildInput = {
  paths: z
    .array(z.string())
    .min(1)
    .describe('Policy / data paths to include. Each must be in an allowed root.'),
  output: z
    .string()
    .min(1)
    .describe('Output bundle path (typically `*.tar.gz`). Must be in an allowed root.'),
  optimize: z
    .union([z.literal(0), z.literal(1), z.literal(2)])
    .optional()
    .describe('Optimization level (0 = none, 2 = aggressive).'),
  revision: z.string().optional().describe('Bundle revision string written to the manifest.'),
  target: z
    .enum(['rego', 'wasm'])
    .optional()
    .describe('Build target (default `rego`; `wasm` compiles to WebAssembly).'),
  entrypoints: z
    .array(z.string())
    .optional()
    .describe('Entrypoint refs (required when `target=wasm` or `optimize > 0`).'),
  signingKey: z
    .string()
    .optional()
    .describe(
      'Path to a PEM private key for signing the built bundle (`--signing-key`). Implies `bundle: true`, which OPA requires for signing.',
    ),
  signingAlg: z.string().optional().describe('Signing algorithm (e.g. RS256).'),
  claimsFile: z.string().optional().describe('Path to a claims file for inline signing.'),
  capabilities: z.string().optional().describe('Path to a capabilities JSON file.'),
  bundle: z
    .boolean()
    .optional()
    .describe(
      'Load `paths` as bundle files or root directories (`--bundle`). Implied by `signingKey` and `verificationKey`; set it explicitly to rebuild an existing bundle without signing.',
    ),
  pruneUnused: z
    .boolean()
    .optional()
    .describe(
      'Exclude dependents of entrypoints that are not reachable from them (`--prune-unused`). Most useful alongside `entrypoints`.',
    ),
  ignore: z
    .array(z.string())
    .optional()
    .describe(
      'File/directory name patterns to ignore during loading (`--ignore`), e.g. `[".*"]` to skip hidden files. These are name patterns, not filesystem paths.',
    ),
  v1Compatible: z
    .boolean()
    .optional()
    .describe(
      "Opt in to OPA v1.0-compatible behaviors (`--v1-compatible`). Affects the built bundle's runtime semantics.",
    ),
  v0Compatible: v0CompatibleField,
  verificationKey: z
    .string()
    .optional()
    .describe(
      'Path to a PEM public key (or HMAC secret file) used to re-verify an existing signed bundle during the build (`--verification-key`). Implies `bundle: true`, which OPA requires for verification. A delta bundle (one with a `patch.json`) cannot be signed, so it fails as `INVALID_BUNDLE` with `details.reason` delta_bundle and leaves no output.',
    ),
  verificationKeyId: z
    .string()
    .optional()
    .describe('Key ID for verification (`--verification-key-id`, OPA default `default`).'),
};

export interface OpaBundleBuildOutput {
  output: string;
  bytes: number;
}

export function registerOpaBundleBuild(server: McpServer, config: Config): void {
  const opa = new OpaCli(config);

  server.registerTool(
    'opa_bundle_build',
    {
      title: 'Build OPA bundle',
      description:
        'Build a deployable bundle from policy / data paths using `opa build`. Output is a `.tar.gz` archive with optional inline signing. Supports optimization, custom revision strings, and the WASM target.',
      inputSchema: OpaBundleBuildInput,
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async (input, { signal }) => {
      return withToolEnvelope<OpaBundleBuildOutput>(config, async () => {
        if (input.v0Compatible && input.v1Compatible) {
          return err(
            'INVALID_INPUT',
            '`v0Compatible` and `v1Compatible` ask for opposite Rego versions; set one.',
          );
        }
        const inputPaths = [...input.paths, input.output];
        const validation = validatePaths(inputPaths, config);
        if (!validation.ok) return validation.error;

        const sourcePaths = validation.resolved.slice(0, input.paths.length);
        const outputPath = validation.resolved[input.paths.length]!;

        // Validate auxiliary files and capture their resolved (realpath) forms.
        let resolvedSigningKey: string | undefined;
        if (input.signingKey) {
          const v = validatePaths([input.signingKey], config, { mustExist: true });
          if (!v.ok) return v.error;
          resolvedSigningKey = v.resolved[0];
        }

        let resolvedClaimsFile: string | undefined;
        if (input.claimsFile) {
          const v = validatePaths([input.claimsFile], config, { mustExist: true });
          if (!v.ok) return v.error;
          resolvedClaimsFile = v.resolved[0];
        }

        let resolvedCapabilities: string | undefined;
        if (input.capabilities) {
          const v = validatePaths([input.capabilities], config, { mustExist: true });
          if (!v.ok) return v.error;
          resolvedCapabilities = v.resolved[0];
        }

        let resolvedVerificationKey: string | undefined;
        if (input.verificationKey) {
          const v = validatePaths([input.verificationKey], config, { mustExist: true });
          if (!v.ok) return v.error;
          resolvedVerificationKey = v.resolved[0];
        }

        const result = await opa.build(
          {
            paths: sourcePaths,
            output: outputPath,
            optimize: input.optimize,
            revision: input.revision,
            target: input.target,
            entrypoints: input.entrypoints,
            signingKey: resolvedSigningKey,
            signingAlg: input.signingAlg,
            claimsFile: resolvedClaimsFile,
            capabilities: resolvedCapabilities,
            // opa build refuses --signing-key and --verification-key outside
            // bundle mode ("enable bundle mode (ie. --bundle) to verify or sign
            // bundle files or directories"), so either option implies it.
            bundle:
              input.bundle === true ||
              input.signingKey !== undefined ||
              input.verificationKey !== undefined,
            pruneUnused: input.pruneUnused,
            ignore: input.ignore,
            v1Compatible: input.v1Compatible,
            v0Compatible: input.v0Compatible,
            verificationKey: resolvedVerificationKey,
            verificationKeyId: input.verificationKeyId,
          },
          signal,
        );

        const subprocessFailure = mapSubprocessFailure(result, 'opa');
        if (subprocessFailure) return subprocessFailure;

        const details = { stderr: result.stderr.trim(), stdout: result.stdout.trim() };
        const deltaBundle = (removed: boolean) =>
          err(
            'INVALID_BUNDLE',
            `Bundle signature verification failed: ${DELTA_BUNDLE_FAILURE.summary}.${removed ? ' The archive opa wrote was removed.' : ''}`,
            {
              hint: DELTA_BUNDLE_FAILURE.hint,
              details: { reason: DELTA_BUNDLE_FAILURE.reason, ...details },
            },
          );

        if (result.exitCode !== 0) {
          const notWritable = notWritableFailure(`${result.stdout}\n${result.stderr}`);
          if (notWritable) return notWritable;
          // OPA 1.21.3 and later refuse a delta bundle when asked to verify.
          if (
            resolvedVerificationKey &&
            classifyVerificationFailure(`${result.stdout}\n${result.stderr}`).reason ===
              'delta_bundle'
          ) {
            return deltaBundle(false);
          }
          return err('INVALID_REGO', 'opa build failed.', { details });
        }

        // Earlier versions load a delta bundle without checking anything and
        // exit 0, so with verificationKey a zero exit alone is not a
        // verification. An archive that was not verified is not left behind
        // looking like one that was.
        if (resolvedVerificationKey) {
          const loaded = await loadedBundleType(outputPath);
          if (loaded !== 'snapshot') {
            await rm(outputPath, { force: true }).catch(() => undefined);
            if (loaded === 'delta') return deltaBundle(true);
            return err(
              'UNKNOWN_ERROR',
              'opa build exited 0, but the bundle it wrote could not be read to confirm it is not an unsigned delta bundle, so the archive was removed rather than reported as verified.',
              { details },
            );
          }
        }

        const fileStat = await stat(outputPath);
        return ok<OpaBundleBuildOutput>({
          output: outputPath,
          bytes: fileStat.size,
        });
      });
    },
  );
}
