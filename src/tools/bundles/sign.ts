/**
 * `opa_bundle_sign` -- sign a bundle directory via `opa sign`.
 *
 * `opa sign` writes `.signatures.json` to `--output-file-path`, which defaults
 * to the process working directory, so the location is always passed. A
 * directory bundle is signed in place, by name from its parent directory:
 * OPA records each file as `<name>/<file>` exactly as the path was given, and
 * only ever reads the signature from inside the bundle, so this is the one
 * form that verifies wherever the directory is placed under that name.
 * Success is reported only after the file is observed on disk.
 */
import type { Stats } from 'node:fs';
import { lstat, readFile, readlink, realpath, rm, stat, writeFile } from 'node:fs/promises';
import { dirname, join, relative } from 'node:path';
import { z } from 'zod';

import type { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../../config.js';
import {
  DELTA_BUNDLE_FAILURE,
  isKeyOrAlgorithmError,
  readSignaturesSummary,
} from '../../lib/bundle-signatures.js';
import { err, ok } from '../../lib/errors.js';
import { OpaCli, type SignInput } from '../../lib/opa-cli.js';
import { usableCwd } from '../../lib/opa-paths.js';
import {
  mapSubprocessFailure,
  notWritableFailure,
  validatePaths,
  withToolEnvelope,
} from '../../lib/tool-helpers.js';
import { opaWarnings, rerootedAt } from './_warnings.js';

const SIGNATURES_FILE = '.signatures.json';

/**
 * How far before the call a pre-existing `.signatures.json` may have been
 * modified and still count as written by this call. Filesystems with coarse
 * timestamps (FAT: 2s, HFS+: 1s) can report an unchanged mtime for a rewrite
 * inside the same tick, and a clock only ever compares against itself here.
 */
const MTIME_SLACK_MS = 2000;

const OpaBundleSignInput = {
  bundle: z
    .string()
    .min(1)
    .describe(
      'Path to a bundle directory. Must be inside an allowed root. An archive is refused, since OPA reads the signature from inside it; build a signed archive with `opa_bundle_build` and `signingKey`.',
    ),
  signingKey: z
    .string()
    .min(1)
    .describe(
      'Path to the PEM private key (RSA or ECDSA), or for HMAC algorithms a file holding the secret. Must be inside an allowed root.',
    ),
  signingAlg: z
    .string()
    .optional()
    .describe(
      'Signing algorithm: RS256 (default), RS384, RS512, PS256, PS384, PS512, ES256, ES384, ES512, HS256, HS384, HS512.',
    ),
  claimsFile: z
    .string()
    .optional()
    .describe(
      'Path to a JSON file of extra claims to sign, such as {"keyid": "...", "scope": "..."}. Must be inside an allowed root.',
    ),
};

export interface OpaBundleSignOutput {
  signed: true;
  /** Absolute path of the `.signatures.json` that was written. */
  signaturesPath: string;
  /** JWT algorithm recorded in the signature header. */
  algorithm: string;
  /** Number of files the signature covers. */
  filesSigned: number;
  keyId?: string;
  scope?: string;
}

/** lstat, so a symlink is reported as itself rather than as its target. */
async function lstatOrUndefined(path: string): Promise<Stats | undefined> {
  try {
    return await lstat(path);
  } catch {
    return undefined;
  }
}

/** Does the folder hold a patch.json with operations at its root? */
async function isDeltaBundle(dir: string): Promise<boolean> {
  try {
    const patch = JSON.parse(await readFile(join(dir, 'patch.json'), 'utf8')) as { data?: unknown };
    return Array.isArray(patch.data) && patch.data.length > 0;
  } catch {
    return false;
  }
}

export function registerOpaBundleSign(server: McpServer, config: Config): void {
  const opa = new OpaCli(config);

  server.registerTool(
    'opa_bundle_sign',
    {
      title: 'Sign OPA bundle',
      description:
        'Sign a bundle directory with `opa sign`. ' +
        'A directory is signed in place: `.signatures.json` is written into it. OPA 1.23 and later name the files relative to the bundle root, the folder holding `.manifest`, so the directory can be moved or renamed; earlier versions name them `<directory name>/<file>`, so it must keep its name. Either way it verifies with `opa_bundle_verify`, or with `opa build` or `opa run --bundle <name>` from its parent, under an OPA on the same side of 1.23 as the one that signed it. ' +
        'A directory whose `.manifest` sits in a subfolder is refused under OPA 1.23 and later, which roots the bundle there. ' +
        'An archive is refused: OPA reads the signature from inside it, so a signed archive comes from `opa_bundle_build` with `signingKey`. ' +
        'The key is a PEM private key (RSA or ECDSA); for HMAC algorithms pass a file holding the secret. Extra claims such as `keyid` and `scope` come from `claimsFile`. ' +
        'Returns the path written, the algorithm, and the number of files covered.',
      inputSchema: z.strictObject(OpaBundleSignInput),
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async (input, { mcpReq: { signal } }) => {
      return withToolEnvelope<OpaBundleSignOutput>(config, async () => {
        // The bundle is written to: its .signatures.json is replaced.
        const bundle = validatePaths([input.bundle], config, { mustExist: true, write: true });
        if (!bundle.ok) return bundle.error;
        const validation = validatePaths(
          [input.signingKey, ...(input.claimsFile ? [input.claimsFile] : [])],
          config,
          { mustExist: true },
        );
        if (!validation.ok) return validation.error;
        const resolvedBundle = bundle.resolved[0];
        const [resolvedKey, resolvedClaims] = validation.resolved;

        // validatePath returns the path as given once its real target is
        // inside an allowed root. OPA's directory walk does not descend a
        // symlink or junction root, so a linked bundle would sign as an empty
        // file list; the real path is what gets signed.
        const realBundle = await realpath(resolvedBundle!);
        if (!(await stat(realBundle)).isDirectory()) {
          // OPA reads the signature from inside an archive. A file written
          // beside it is never consulted, so signing an archive after the
          // fact only ever produced a `signed: true` over nothing.
          return err(
            'INVALID_INPUT',
            'opa_bundle_sign signs bundle directories. An archive cannot be signed after it is built: OPA reads .signatures.json from inside the archive, and a file written beside it is not consulted.',
            {
              hint: 'Build a signed archive with opa_bundle_build and signingKey, or sign the directory and build the archive from it.',
              details: { bundle: input.bundle },
            },
          );
        }
        // A delta bundle carries data patches and cannot be signed: opa signed
        // one and reported success, and verifying it then failed. OPA counts a
        // bundle as delta only when its patch.json holds operations; an empty
        // one, or one opa cannot read, is left to opa.
        if (await isDeltaBundle(realBundle)) {
          return err(
            'INVALID_BUNDLE',
            'The folder is a delta bundle (it holds a patch.json), which cannot be signed.',
            {
              hint: DELTA_BUNDLE_FAILURE.hint,
              details: { bundle: input.bundle, reason: DELTA_BUNDLE_FAILURE.reason },
            },
          );
        }
        const outputDir = realBundle;

        const signaturesPath = join(outputDir, SIGNATURES_FILE);

        // The directory is inside an allowed root, but the file inside it need
        // not be: a pre-existing `.signatures.json` that is a symlink would
        // have opa write through it to wherever it points.
        const before = await lstatOrUndefined(signaturesPath);
        if (before?.isSymbolicLink()) {
          return err(
            'PATH_NOT_ALLOWED',
            `${SIGNATURES_FILE} at the output location is a symbolic link; refusing to write through it.`,
            { details: { signaturesPath } },
          );
        }
        // Kept so a sign this tool refuses after opa ran can be undone.
        const previous = before ? await readFile(signaturesPath) : undefined;
        const startedAt = Date.now();

        // By name from its parent, or from the nearest ancestor Windows can
        // run a child in when the parent's path is too long.
        const cwd = usableCwd(dirname(realBundle));
        const signInput: SignInput = {
          bundle: relative(cwd, realBundle),
          signingKey: resolvedKey!,
          outputDir,
          cwd,
        };
        if (input.signingAlg !== undefined) signInput.signingAlg = input.signingAlg;
        if (resolvedClaims !== undefined) signInput.claimsFile = resolvedClaims;
        const result = await opa.sign(signInput, signal);

        const subprocessFailure = mapSubprocessFailure(result, 'opa');
        if (subprocessFailure) return subprocessFailure;

        // opa prints its own errors on stdout, so both streams are kept.
        const streams = { stderr: result.stderr.trim(), stdout: result.stdout.trim() };
        if (result.exitCode !== 0) {
          const notWritable = notWritableFailure(`${result.stdout}\n${result.stderr}`);
          if (notWritable) return notWritable;
          if (isKeyOrAlgorithmError(`${result.stdout}\n${result.stderr}`)) {
            return err('INVALID_INPUT', 'The signing key or algorithm could not be used.', {
              hint: 'signingKey must be a PEM private key, or for HS256, HS384 and HS512 a file holding the secret, and signingAlg one OPA supports.',
              details: streams,
            });
          }
          return err('INVALID_BUNDLE', 'opa sign failed.', { details: streams });
        }

        // Exit 0 is not the claim; the file is. A signature that was not
        // written, or a stale one from an earlier run, must not be reported
        // as this call's work.
        const after = await lstatOrUndefined(signaturesPath);
        if (after?.isSymbolicLink()) {
          // A link planted between the check above and opa's write has
          // already been followed. Say so, and do not report success.
          const target = await readlink(signaturesPath).catch(() => undefined);
          return err(
            'PATH_NOT_ALLOWED',
            `${SIGNATURES_FILE} at the output location became a symbolic link while opa ran; the signature may have been written to its target. Not reporting success.`,
            { details: { signaturesPath, target } },
          );
        }
        const written =
          after !== undefined &&
          (before === undefined || after.mtimeMs >= startedAt - MTIME_SLACK_MS);
        if (!written) {
          return err('UNKNOWN_ERROR', `opa sign exited 0 but did not write ${SIGNATURES_FILE}.`, {
            details: { signaturesPath, ...streams },
          });
        }

        // OPA 1.23 and later sign the directory holding the bundle's
        // .manifest, which may be below the one given, and still write the
        // signature where they were told. OPA reads it only at the bundle
        // root, so that signature never verifies.
        const rootedAt = rerootedAt(opaWarnings(result.stdout, result.stderr));
        if (rootedAt !== undefined) {
          if (previous === undefined) await rm(signaturesPath, { force: true });
          else await writeFile(signaturesPath, previous);
          const root = join(dirname(realBundle), rootedAt);
          return err(
            'INVALID_BUNDLE',
            `opa roots this bundle at ${root}, the folder holding its .manifest, so the signature would cover only the files there and sit where opa does not read it. ${SIGNATURES_FILE} was left as it was.`,
            {
              hint: 'Sign the folder that holds .manifest, or move that .manifest out if it does not belong to this bundle, such as a test fixture.',
              details: { root, ...streams },
            },
          );
        }

        let summary;
        try {
          summary = await readSignaturesSummary(signaturesPath);
        } catch (e) {
          return err(
            'UNKNOWN_ERROR',
            `opa sign wrote a ${SIGNATURES_FILE} this tool could not read.`,
            { details: { signaturesPath, error: e instanceof Error ? e.message : String(e) } },
          );
        }

        // A signature over nothing is what an empty directory produces. It
        // is not worth reporting as success, and it must not stay behind
        // either: it verifies any other empty folder it is copied into.
        if (summary.filesSigned === 0) {
          if (previous === undefined) await rm(signaturesPath, { force: true });
          else await writeFile(signaturesPath, previous);
          return err(
            'INVALID_BUNDLE',
            `opa sign covered no files: the bundle is empty. ${SIGNATURES_FILE} was left as it was.`,
            { details: { signaturesPath } },
          );
        }

        const output: OpaBundleSignOutput = {
          signed: true,
          signaturesPath,
          algorithm: summary.algorithm,
          filesSigned: summary.filesSigned,
        };
        if (summary.keyId !== undefined) output.keyId = summary.keyId;
        if (summary.scope !== undefined) output.scope = summary.scope;
        return ok<OpaBundleSignOutput>(output);
      });
    },
  );
}
