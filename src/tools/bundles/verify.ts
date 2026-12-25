/**
 * `opa_bundle_verify` -- verify the signature of a signed OPA bundle.
 *
 * OPA has no standalone verify command. The check runs as
 * `opa build --verification-key` into a temp file that is discarded; see
 * `OpaCli.bundleVerify`. A directory is verified by name from its parent, the
 * same way `opa_bundle_sign` signs it. OPA reports the first failure it hits,
 * and the reason is classified into `details.reason` so a caller can tell a
 * wrong key from a tampered file.
 */
import { realpath, stat } from 'node:fs/promises';
import { dirname, relative } from 'node:path';
import { z } from 'zod';

import type { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../../config.js';
import { classifyVerificationFailure, DELTA_BUNDLE_FAILURE } from '../../lib/bundle-signatures.js';
import { err, ok } from '../../lib/errors.js';
import { OpaCli, type BundleVerifyInput } from '../../lib/opa-cli.js';
import { usableCwd } from '../../lib/opa-paths.js';
import { mapSubprocessFailure, validatePaths, withToolEnvelope } from '../../lib/tool-helpers.js';
import { opaWarnings, rerootedAt } from './_warnings.js';

const OpaBundleVerifyInput = {
  bundle: z.string().min(1).describe('Signed bundle folder or archive. Inside an allowed root.'),
  verificationKey: z
    .string()
    .min(1)
    .describe(
      'PEM public key (RSA or ECDSA), or a file holding the HMAC secret. Inside an allowed root.',
    ),
  verificationKeyId: z
    .string()
    .optional()
    .describe(
      "Name to register the key under. Rarely needed: with one key OPA does not compare it with the signature's keyid.",
    ),
  signingAlg: z
    .string()
    .optional()
    .describe('Algorithm the bundle was signed with, e.g. ES256. Default RS256.'),
  scope: z
    .string()
    .optional()
    .describe('The `scope` claim it was signed with, exactly; leave out if it had none.'),
  v0Compatible: z
    .boolean()
    .optional()
    .describe(
      'Load the bundle as Rego v0; pre-1.0 policies otherwise fail after the signature was checked.',
    ),
};

export interface OpaBundleVerifyOutput {
  bundle: string;
  verified: true;
}

export function registerOpaBundleVerify(server: McpServer, config: Config): void {
  const opa = new OpaCli(config);

  server.registerTool(
    'opa_bundle_verify',
    {
      title: 'Verify OPA bundle signature',
      description:
        'Check the signature of a signed bundle folder or `.tar.gz` with the public key. `verified: true` only when OPA loaded the bundle with its signature intact. A failure is INVALID_BUNDLE with `details.reason`: signature_invalid, scope_mismatch, file_modified, file_added, file_missing, file_unparseable, unsigned, signatures_malformed, delta_bundle (cannot be signed, so never verified), not_a_bundle, bundle_load_error or unknown. A key or algorithm OPA cannot use is INVALID_INPUT.',
      inputSchema: z.strictObject(OpaBundleVerifyInput),
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async (input, { mcpReq: { signal } }) => {
      return withToolEnvelope<OpaBundleVerifyOutput>(config, async () => {
        const validation = validatePaths([input.bundle, input.verificationKey], config, {
          mustExist: true,
        });
        if (!validation.ok) return validation.error;
        const [resolvedBundle, resolvedKey] = validation.resolved;

        // Same resolution as the sign tool: OPA does not descend a symlink or
        // junction root, and a directory's signature names files under the
        // directory name, so a directory is loaded by name from its parent.
        const realBundle = await realpath(resolvedBundle!);
        const isDirectory = (await stat(realBundle)).isDirectory();

        const cwd = usableCwd(dirname(realBundle));
        const verifyInput: BundleVerifyInput = {
          bundle: isDirectory ? relative(cwd, realBundle) : realBundle,
          verificationKey: resolvedKey!,
        };
        if (isDirectory) verifyInput.cwd = cwd;
        if (input.verificationKeyId !== undefined) {
          verifyInput.verificationKeyId = input.verificationKeyId;
        }
        if (input.signingAlg !== undefined) verifyInput.signingAlg = input.signingAlg;
        if (input.scope !== undefined) verifyInput.scope = input.scope;
        if (input.v0Compatible) verifyInput.v0Compatible = true;

        const result = await opa.bundleVerify(verifyInput, signal);

        const subprocessFailure = mapSubprocessFailure(result, 'opa');
        if (subprocessFailure) return subprocessFailure;

        if (result.exitCode !== 0) {
          // opa build prints the reason on stdout, not stderr.
          const output = `${result.stdout}\n${result.stderr}`;
          // Only a file reported added or missing needs the version: how OPA
          // names a directory's files changed in 1.23.
          const failure = classifyVerificationFailure(
            output,
            /not included in bundle signature|specified in bundle signatures but not found/i.test(
              output,
            )
              ? await opa.version(signal)
              : undefined,
          );
          const details = {
            reason: failure.reason,
            stdout: result.stdout.trim(),
            stderr: result.stderr.trim(),
          };
          if (failure.reason === 'key_invalid') {
            return err(
              'INVALID_INPUT',
              `The verification key or algorithm could not be used: ${failure.summary}.`,
              { hint: failure.hint, details },
            );
          }
          return err(
            'INVALID_BUNDLE',
            `Bundle signature verification failed: ${failure.summary}.`,
            { hint: failure.hint, details },
          );
        }

        // OPA before 1.21.3 loads a delta bundle without checking anything
        // and exits 0, so a zero exit alone is not a verification.
        if (result.loaded !== 'snapshot') {
          const details = { stdout: result.stdout.trim(), stderr: result.stderr.trim() };
          if (result.loaded === 'delta') {
            return err(
              'INVALID_BUNDLE',
              `Bundle signature verification failed: ${DELTA_BUNDLE_FAILURE.summary}.`,
              {
                hint: DELTA_BUNDLE_FAILURE.hint,
                details: { reason: DELTA_BUNDLE_FAILURE.reason, ...details },
              },
            );
          }
          return err(
            'UNKNOWN_ERROR',
            'opa exited 0, but the bundle it wrote back could not be read to confirm it is not an unsigned delta bundle, so it is not reported as verified.',
            { details },
          );
        }

        // OPA 1.23 and later root a folder at the .manifest under it, verify
        // only what is there, and warn about the files above it. Those sit
        // in the folder covered by no signature, and a build of the folder
        // from its parent takes them in, so the folder is not verified.
        const warnings = opaWarnings(result.stdout, result.stderr);
        const rootedAt = rerootedAt(warnings);
        if (rootedAt !== undefined) {
          return err(
            'INVALID_BUNDLE',
            `Bundle signature verification failed: the folder holds files outside the signed bundle at ${rootedAt}.`,
            {
              hint: 'OPA 1.23 and later root a bundle at the folder holding its .manifest and verify only what is under it. Verify that folder itself, or remove the files above it.',
              details: { reason: 'file_added', rootedAt, warnings },
            },
          );
        }

        return ok<OpaBundleVerifyOutput>({ bundle: input.bundle, verified: true });
      });
    },
  );
}
