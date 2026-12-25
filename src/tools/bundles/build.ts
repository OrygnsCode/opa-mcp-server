/**
 * `opa_bundle_build` -- build a deployable bundle from policy + data
 * paths via `opa build`.
 */
import { existsSync } from 'node:fs';
import { mkdir, realpath, rm, rmdir, stat } from 'node:fs/promises';
import { dirname } from 'node:path';
import { z } from 'zod';

import type { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../../config.js';
import { bundleContents, loadedBundleType, tarGzFileNames } from '../../lib/bundle-archive.js';
import {
  classifyVerificationFailure,
  DELTA_BUNDLE_FAILURE,
  signingKeyHint,
} from '../../lib/bundle-signatures.js';
import { capabilitiesVersion, isUnknownVersion, unknownVersion } from '../../lib/capabilities.js';
import { closeNames, dataQuerySegments, loadedRules } from '../../lib/loaded-rules.js';
import { OpaCli } from '../../lib/opa-cli.js';
import { opaErrorLine } from '../../lib/opa-message.js';
import { err, ok } from '../../lib/errors.js';
import { isDirectory } from '../../lib/security.js';
import {
  mapSubprocessFailure,
  notWritableFailure,
  validatePaths,
  withToolEnvelope,
} from '../../lib/tool-helpers.js';
import { preV1Hint, v0CompatibleField } from '../_rego-version.js';
import { opaWarnings } from './_warnings.js';

/** Most file names a result lists. */
const MAX_FILES_LISTED = 20;

const OpaBundleBuildInput = {
  paths: z.array(z.string()).min(1).describe('Policy and data to include. Inside an allowed root.'),
  output: z
    .string()
    .min(1)
    .describe('Archive to write, e.g. "dist/bundle.tar.gz". Inside an allowed root.'),
  optimize: z
    .literal([0, 1, 2])
    .optional()
    .describe('0 none, 1, 2 aggressive. Above 0 needs `entrypoints`.'),
  revision: z.string().optional().describe('Revision string for the manifest.'),
  target: z
    .enum(['rego', 'wasm'])
    .optional()
    .describe('`rego` (default) or `wasm`, which needs `entrypoints`.'),
  entrypoints: z
    .array(z.string())
    .optional()
    .describe('Rules to keep callable, e.g. ["authz/allow"].'),
  signingKey: z
    .string()
    .optional()
    .describe('PEM private key file to sign with. Implies `bundle`.'),
  signingAlg: z.string().optional().describe('Signing algorithm. Default RS256.'),
  claimsFile: z
    .string()
    .optional()
    .describe('JSON file of extra claims to sign, such as {"scope": "..."}.'),
  capabilities: z
    .string()
    .optional()
    .describe('An OPA version such as "v1.4.0" the bundle must run on, or a capabilities file.'),
  bundle: z
    .boolean()
    .optional()
    .describe(
      'Load `paths` as bundles (`--bundle`): a data file is placed by its folder, and `.manifest` is read. Implied by `signingKey` and `verificationKey`.',
    ),
  pruneUnused: z.boolean().optional().describe('Leave out rules no entrypoint reaches.'),
  ignore: z
    .array(z.string())
    .optional()
    .describe('File and folder name patterns to skip, e.g. [".*", "*_test.rego"].'),
  v1Compatible: z
    .boolean()
    .optional()
    .describe('`--v1-compatible`: v1 behaviour on an OPA older than 1.0.'),
  v0Compatible: v0CompatibleField,
  verificationKey: z
    .string()
    .optional()
    .describe(
      'Public key (or HMAC secret) file to check a signed input bundle with. Implies `bundle`. A delta bundle cannot be signed: INVALID_BUNDLE, `details.reason` delta_bundle.',
    ),
  verificationKeyId: z
    .string()
    .optional()
    .describe('Key ID for `verificationKey`. Default `default`.'),
  scope: z
    .string()
    .optional()
    .describe('With `verificationKey`: the `scope` the input bundle was signed with.'),
};

export interface OpaBundleBuildOutput {
  output: string;
  bytes: number;
  /** Policy, data and WASM files in the bundle, the first 20. */
  files?: string[];
  fileCount?: number;
  /** The part of `data` the bundle owns; `""` is all of it. */
  roots?: string[];
  revision?: string;
  /** The entrypoints the bundle was compiled for. */
  entrypoints?: string[];
  signed?: boolean;
  /**
   * What opa warned about while building, such as files left out of a bundle
   * rooted at a nested `.manifest`, and what is probably not meant to be in the
   * bundle. Absent when there is nothing to say.
   */
  warnings?: string[];
}

/**
 * An entrypoint as opa takes it, `package/rule`. It accepts the other
 * spellings a rule goes by and compiles for a rule of that odd name, or for
 * none, without a word unless it optimizes.
 */
function entrypointPath(name: string): string {
  const dotted = /^data[.[]/.test(name)
    ? name
    : /^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+$/.test(name)
      ? `data.${name}`
      : undefined;
  const segments = dotted === undefined ? undefined : dataQuerySegments(dotted);
  return segments === undefined || segments.some((s) => s.includes('/'))
    ? name
    : segments.join('/');
}

/** What a bundle holds, by name: `opa build` writes nothing else. */
const IN_A_BUNDLE =
  /(?:^|\/)(?:.+\.(?:rego|wasm)|(?:data|plan|patch|\.signatures)\.json|data\.ya?ml|\.manifest)$/;

/**
 * Is there a file at `path` that no build wrote? Named as `output` by mistake,
 * a policy, the signing key or somebody's archive of photos was replaced.
 */
async function holdsSomethingElse(path: string): Promise<boolean> {
  const info = await stat(path).catch(() => undefined);
  if (info === undefined || info.size === 0) return false;
  const names = await tarGzFileNames(path).catch(() => undefined);
  return names === undefined || !names.every((name) => IN_A_BUNDLE.test(name));
}

/** The first few of a list, with a count of the rest. */
const some = (names: string[]): string =>
  names.slice(0, 3).join(', ') + (names.length > 3 ? ` and ${names.length - 3} more` : '');

/** What the archive holds that a deployed bundle seldom should, or lacks. */
function contentWarnings(files: string[]): string[] {
  if (files.every((f) => f === 'data.json')) {
    return ['No policy file went into the bundle.'];
  }
  const isHidden = (f: string) => f.split('/').some((part) => part.startsWith('.'));
  const isTest = (f: string) => /_test\.rego$/.test(f);
  const hidden = files.filter(isHidden);
  const tests = files.filter((f) => isTest(f) && !isHidden(f));
  return [
    ...(tests.length > 0
      ? [`Test files are in the bundle: ${some(tests)}. ignore: ["*_test.rego"] leaves them out.`]
      : []),
    ...(hidden.length > 0
      ? [`Hidden files are in the bundle: ${some(hidden)}. ignore: [".*"] leaves them out.`]
      : []),
  ];
}

/** The folders above `file` that do not exist yet, the deepest first. */
function missingFolders(file: string): string[] {
  const missing: string[] = [];
  for (let dir = dirname(file); !existsSync(dir) && dirname(dir) !== dir; dir = dirname(dir)) {
    missing.push(dir);
  }
  return missing;
}

/** Take back the folders made for an archive that was not written. */
async function removeFolders(made: readonly string[]): Promise<void> {
  for (const dir of made) await rmdir(dir).catch(() => undefined);
}

export function registerOpaBundleBuild(server: McpServer, config: Config): void {
  const opa = new OpaCli(config);

  server.registerTool(
    'opa_bundle_build',
    {
      title: 'Build OPA bundle',
      description:
        'Build a bundle (`.tar.gz`) from policy and data paths with `opa build`, optionally optimized, signed or compiled to WASM. Returns what went in: `files`, `roots`, `revision`, `entrypoints`, `signed`. Files are named by their place under the folder that holds all the paths. OPA 1.23+ roots a bundle folder at the folder holding its `.manifest`, even a nested one, and leaves out files above it; `warnings` says so.',
      inputSchema: z.strictObject(OpaBundleBuildInput),
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async (input, { mcpReq: { signal } }) => {
      return withToolEnvelope<OpaBundleBuildOutput>(config, async () => {
        if (input.v0Compatible && input.v1Compatible) {
          return err(
            'INVALID_INPUT',
            '`v0Compatible` and `v1Compatible` ask for opposite Rego versions; set one.',
          );
        }
        if (input.scope !== undefined && input.verificationKey === undefined) {
          return err('INVALID_INPUT', '`scope` is checked with `verificationKey`; pass that too.', {
            hint: 'To sign with a scope, put it in `claimsFile`: {"scope": "..."}.',
          });
        }
        // A missing source reached opa, whose load error came back as
        // INVALID_REGO. The output need not exist yet.
        const sources = validatePaths(input.paths, config, {
          mustExist: true,
          ignore: input.ignore,
        });
        if (!sources.ok) return sources.error;
        const target = validatePaths([input.output], config, { write: true });
        if (!target.ok) return target.error;

        // opa does not descend a linked root, so a junction or symlink to a
        // folder built an empty bundle that still reported success. The real
        // path is loaded instead, as opa_bundle_sign and opa_bundle_verify do.
        const sourcePaths = await Promise.all(
          sources.resolved.map((p) => realpath(p).catch(() => p)),
        );
        const outputPath = target.resolved[0]!;
        if (isDirectory(outputPath)) {
          return err('INVALID_INPUT', `\`output\` is a folder: ${outputPath}`, {
            hint: 'Name the archive to write, such as bundle.tar.gz in that folder.',
          });
        }

        if (await holdsSomethingElse(outputPath)) {
          return err(
            'INVALID_INPUT',
            `\`output\` is a file that is not a bundle, and building would replace it: ${outputPath}`,
            { hint: 'Give another name, such as bundle.tar.gz.' },
          );
        }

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

        const version = input.capabilities ? capabilitiesVersion(input.capabilities) : undefined;
        let resolvedCapabilities = version;
        if (input.capabilities && version === undefined) {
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

        const entrypoints = input.entrypoints?.map(entrypointPath);
        const made = missingFolders(outputPath);
        await mkdir(dirname(outputPath), { recursive: true });

        const result = await opa.build(
          {
            paths: sourcePaths,
            output: outputPath,
            optimize: input.optimize,
            revision: input.revision,
            target: input.target,
            entrypoints,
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
            scope: input.scope,
          },
          signal,
        );

        if (result.exitCode !== 0) await removeFolders(made);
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
          const output = `${result.stdout}\n${result.stderr}`;
          const notWritable = notWritableFailure(output);
          if (notWritable) return notWritable;
          if (resolvedVerificationKey) {
            const failure = classifyVerificationFailure(
              output,
              /not included in bundle signature|specified in bundle signatures but not found/i.test(
                output,
              )
                ? await opa.version(signal)
                : undefined,
            );
            // OPA 1.21.3 and later refuse a delta bundle when asked to verify.
            if (failure.reason === 'delta_bundle') return deltaBundle(false);
            if (failure.reason === 'key_invalid') {
              return err(
                'INVALID_INPUT',
                `The verification key or algorithm could not be used: ${failure.summary}.`,
                { hint: failure.hint, details: { reason: failure.reason, ...details } },
              );
            }
            // A Rego error comes after the signature and every digest passed,
            // so it is the policy's, as it would be without verification.
            if (failure.reason !== 'bundle_load_error' && failure.reason !== 'unknown') {
              return err(
                'INVALID_BUNDLE',
                `Bundle signature verification failed: ${failure.summary}.`,
                { hint: failure.hint, details: { reason: failure.reason, ...details } },
              );
            }
          }
          // How the files are laid out, not what the policy says.
          if (/must be at the bundle root|manifest roots .*do not permit/i.test(output)) {
            return err('INVALID_BUNDLE', 'opa build could not load the bundle as laid out.', {
              hint: 'A bundle reads .manifest, .signatures.json and patch.json only at its root, and its data must sit under the roots its .manifest lists. OPA names the file at fault.',
              details,
            });
          }
          if (version !== undefined && isUnknownVersion(result)) {
            return unknownVersion(opa, version, signal);
          }

          const why = opaErrorLine(result.stdout, result.stderr);
          const said = why ? `: ${why}` : '';
          const keyHint = signingKeyHint(output);
          if (keyHint !== undefined && resolvedSigningKey !== undefined) {
            return err('INVALID_INPUT', `The signing key or algorithm could not be used${said}.`, {
              hint: keyHint,
              details,
            });
          }
          if (/verification key not provided/.test(output)) {
            return err('INVALID_INPUT', `The input bundle is signed${said}.`, {
              hint: 'Pass `verificationKey`, the public key it was signed for, and `scope` if it was signed with one. Or build from the folder the bundle was made from.',
              details,
            });
          }
          const undefinedEntrypoint = /undefined entrypoint (data\S+)/.exec(output)?.[1];
          if (undefinedEntrypoint !== undefined) {
            const asked = entrypointPath(undefinedEntrypoint);
            const rules = await loadedRules(
              opa,
              { paths: sourcePaths, v0Compatible: input.v0Compatible },
              signal,
            );
            const names = (rules ?? []).map((rule) => rule.join('/'));
            const close = closeNames(asked, names);
            return err('INVALID_INPUT', `No rule is defined at the entrypoint ${asked}.`, {
              hint:
                close.length > 0
                  ? `Did you mean ${close.join(' or ')}?`
                  : `An entrypoint is written package/rule, such as authz/allow.${names.length > 0 ? ` Defined: ${some(names)}.` : ''}`,
              details,
            });
          }
          if (/at least one entrypoint|invalid entrypoint/.test(output)) {
            return err('INVALID_INPUT', `opa build failed${said}.`, {
              hint: 'Name the rules to call in `entrypoints`, as package/rule: ["authz/allow"].',
              details,
            });
          }
          if (/merge error/.test(output)) {
            return err('INVALID_BUNDLE', `Two data files set the same key${said}.`, {
              hint:
                input.bundle || resolvedSigningKey || resolvedVerificationKey
                  ? 'Rename the key in one of them, or leave one out with `ignore`.'
                  : 'Outside bundle mode every data file is loaded at the top of `data`. With `bundle: true` each is placed by its folder, so a/data.json is data.a.',
              details,
            });
          }
          if (/rego_\w+_error/.test(output)) {
            return err('INVALID_REGO', `opa build failed${said}.`, {
              ...(/rego_v1 feature required/.test(output)
                ? {
                    hint: 'OPA before 1.0 reads Rego as v0: set `v0Compatible: true` to build for it.',
                  }
                : preV1Hint(input.v0Compatible, output)),
              details,
            });
          }
          return err('INVALID_BUNDLE', `opa build failed${said}.`, { details });
        }

        // Earlier versions load a delta bundle without checking anything and
        // exit 0, so with verificationKey a zero exit alone is not a
        // verification. An archive that was not verified is not left behind
        // looking like one that was.
        if (resolvedVerificationKey) {
          const loaded = await loadedBundleType(outputPath);
          if (loaded !== 'snapshot') {
            await rm(outputPath, { force: true }).catch(() => undefined);
            await removeFolders(made);
            if (loaded === 'delta') return deltaBundle(true);
            return err(
              'UNKNOWN_ERROR',
              'opa build exited 0, but the bundle it wrote could not be read to confirm it is not an unsigned delta bundle, so the archive was removed rather than reported as verified.',
              { details },
            );
          }
        }

        const contents = await bundleContents(outputPath);
        const warnings = opaWarnings(result.stdout, result.stderr);
        if (contents === undefined) {
          warnings.push('The archive was written, but its contents could not be read back.');
        } else {
          warnings.push(...contentWarnings(contents.files));
        }
        const compiled = input.target === 'wasm' || (input.optimize ?? 0) > 0;
        if (entrypoints?.length && !compiled && !input.pruneUnused) {
          warnings.push(
            '`entrypoints` had no effect and were not checked: opa uses them with `optimize`, `pruneUnused` or target wasm.',
          );
        }
        const kept = compiled
          ? [...new Set([...(entrypoints ?? []), ...(contents?.wasmEntrypoints ?? [])])]
          : [];
        const output: OpaBundleBuildOutput = {
          output: outputPath,
          bytes: (await stat(outputPath)).size,
          ...(contents && {
            files: contents.files.slice(0, MAX_FILES_LISTED),
            fileCount: contents.files.length,
            roots: contents.roots,
            revision: contents.revision,
          }),
          ...(kept.length > 0 && { entrypoints: kept }),
          ...(contents && { signed: contents.signed }),
          ...(warnings.length > 0 && { warnings }),
        };
        return ok<OpaBundleBuildOutput>(output);
      });
    },
  );
}
