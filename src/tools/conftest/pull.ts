/**
 * `conftest_pull` -- download Rego policies from an OCI registry or
 * other remote source into a local directory.
 *
 * Teams that publish policy bundles to a registry (e.g. ghcr.io or
 * Docker Hub) use `conftest pull` to hydrate the local `policy/`
 * directory before running `conftest test`. This tool exposes that
 * workflow so an LLM can fetch the latest policies and immediately
 * evaluate config files against them.
 *
 * The URL format follows conftest's conventions:
 *   oci://ghcr.io/org/policies:tag
 *   github.com/open-policy-agent/conftest//examples/playkube/policy
 *
 * Exit code mapping:
 *   null  -- binary not found → CONFTEST_NOT_FOUND
 *   0     -- pull succeeded
 *   non-0 -- network / auth error
 */
import { randomBytes } from 'node:crypto';
import { mkdir, rm } from 'node:fs/promises';
import { basename, dirname, join } from 'node:path';

import { z } from 'zod';

import type { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../../config.js';
import { allowedRoots } from '../../lib/client-roots.js';
import { ConftestCli } from '../../lib/conftest-cli.js';
import { err, ok } from '../../lib/errors.js';
import {
  mapSubprocessFailure,
  notWritableFailure,
  validatePaths,
  withToolEnvelope,
} from '../../lib/tool-helpers.js';
import type { ToolEnvelope } from '../../types.js';
import { defaultPolicyDir } from './_default-policy.js';
import { readPullSource } from './_pull-source.js';
import {
  errCode,
  makeWritable,
  pickSubdir,
  removeStaging,
  replaceFolder,
  ReplaceError,
  scanTree,
  siblingName,
  targetProblem,
} from './_pull-stage.js';

const ConftestPullInput = {
  url: z
    .string()
    .min(1)
    .describe(
      'Policy URL to pull. Supported schemes: ' +
        '`oci://registry/repo:tag` (OCI registry), ' +
        '`github.com/org/repo//path` (GitHub subdirectory), ' +
        '`git::https://example.com/repo//path` (generic Git), ' +
        '`https://example.com/policies.tar.gz//dir` (an archive). ' +
        'The part after // names the folder to keep, and may use * and [...]: a ? would start the query. ' +
        'Sources on this machine (a path, file://, git:: to a local repository) are refused, ' +
        'and so is an http(s) URL ending in /. ' +
        'See https://www.conftest.dev/sharing/ for the full URL syntax.',
    ),
  policy: z
    .string()
    .optional()
    .describe(
      'Local directory where the pulled policies will be written. ' +
        'Must be inside an allowed root (OPA_MCP_ALLOWED_PATHS). ' +
        'Omitted, it falls back to `policy` in the working directory of the server process, the conftest convention, which must itself sit inside an allowed root. ' +
        'Its contents are replaced by the pulled policies, so do not point it at a folder holding anything ' +
        'you want to keep. It may not be an allowed root or hold one, hold the server working folder, ' +
        'a repository, a folder git or an agent runs (.git, .claude, .vscode and similar), a link, ' +
        'or anything but files and folders.',
    ),
};

export interface ConftestPullOutput {
  /** The URL that was pulled. */
  url: string;
  /** The local directory where policies were written. */
  policyDir: string;
  /**
   * Version-control folders and agent or editor settings that came with the
   * source and were left out, relative to `policyDir`.
   */
  leftOut?: string[];
}

export function registerConftestPull(server: McpServer, config: Config): void {
  const conftest = new ConftestCli(config);

  server.registerTool(
    'conftest_pull',
    {
      title: 'Conftest pull',
      description:
        'Download Rego policies from an OCI registry or Git repository into a local directory ' +
        'using `conftest pull`. Use this to hydrate a local `policy/` directory before running ' +
        '`conftest_test`. Requires `conftest` on PATH or `CONFTEST_BINARY` set. ' +
        'The `policy` directory must be inside OPA_MCP_ALLOWED_PATHS, or a folder the client shares when that is unset. ' +
        'SECURITY: pulled policies are arbitrary Rego source that will be executed by ' +
        '`conftest_test`. Only pull from registries or repositories you own or explicitly ' +
        'trust -- malicious policy code can use OPA built-ins (http.send, opa.runtime) to ' +
        'exfiltrate data or make outbound network requests when the tests run.',
      inputSchema: z.strictObject(ConftestPullInput),
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async (input, { mcpReq: { signal } }) => {
      return withToolEnvelope<ConftestPullOutput>(config, async () => {
        // ── Source ───────────────────────────────────────────────────────
        // Refused before anything is touched: a source that reads this
        // machine's files, and the forms that let a server pick one.
        const source = readPullSource(input.url);
        if (!source.ok) return err('INVALID_INPUT', source.message, { hint: source.hint });

        // ── Target ───────────────────────────────────────────────────────
        // The directory does not have to exist yet. An omitted path means
        // conftest's own default, which it resolves against the working
        // directory. This tool writes files, so that default is checked
        // against the allow-list too rather than escaping it by being
        // implicit.
        let policyDir: string;
        if (input.policy !== undefined) {
          const v = validatePaths([input.policy], config, { write: true });
          if (!v.ok) return v.error;
          policyDir = v.resolved[0]!;
        } else {
          const d = defaultPolicyDir(config, { write: true });
          if (!d.ok) return d.error;
          policyDir = d.path;
        }
        let cwd: string | undefined;
        try {
          cwd = process.cwd();
        } catch {
          cwd = undefined;
        }
        const problem = await targetProblem(policyDir, allowedRoots(config).paths, cwd);
        if (problem !== undefined) {
          return err('PATH_NOT_ALLOWED', `The policy folder cannot be replaced: ${problem}`, {
            hint: 'Give `policy` a folder of its own for the pulled policies, inside an allowed folder, such as policy/ under your project.',
            details: { policyDir },
          });
        }

        // conftest runs from the parent, so the parent has to exist.
        await mkdir(dirname(policyDir), { recursive: true });

        // ── Run conftest pull into a staging folder beside the target ────
        const id = randomBytes(6).toString('hex');
        const staging = siblingName(policyDir, 'pull', id);
        const pullStaged = async (): Promise<ToolEnvelope<ConftestPullOutput>> => {
          const result = await conftest.pull({ url: source.source.url, policy: staging }, signal);

          const subprocessFailure = mapSubprocessFailure(result, 'conftest');
          if (subprocessFailure) return subprocessFailure;

          if (result.exitCode !== 0) {
            // conftest names the folder it wrote to, which is the staging one.
            const named = (text: string) => text.replaceAll(basename(staging), basename(policyDir));
            const stdout = named(result.stdout);
            const stderr = named(result.stderr);
            const notWritable = notWritableFailure(`${stdout}\n${stderr}`);
            if (notWritable) return notWritable;

            const detail = stderr.trim() || stdout.trim();
            return err(
              'UNKNOWN_ERROR',
              `conftest pull failed with exit code ${result.exitCode}: ${detail}`,
              {
                // conftest fetches Git URLs, github.com ones included, by
                // running the git command, so a host without it fails every
                // one of them.
                ...(/git must be available/i.test(detail) && {
                  hint: 'conftest pulls Git URLs with the git command, and the server cannot find git on its PATH. Install git, or pull from an OCI registry (oci://...) instead.',
                }),
                ...(/transport '(?:file|ext|fd)' not allowed/i.test(detail) && {
                  hint: 'The repository, or one of its submodules, points at a repository on this machine, which conftest_pull does not fetch. Pull from a source whose submodules are remote.',
                }),
                details: { exitCode: result.exitCode, stderr: stderr.trim() },
              },
            );
          }

          // ── Keep the subfolder asked for, and check what arrived ───────
          // A tar archive sets its folders' modes; read-only ones would keep
          // what is left out from being deleted.
          await makeWritable(staging);
          const picked = await pickSubdir(staging, source.source.subdir);
          if (!picked.ok) {
            return err('INVALID_INPUT', picked.message, {
              hint: 'The part of the URL after // names a folder inside the repository or archive; check it against the source.',
              details: { url: input.url },
            });
          }
          const scan = await scanTree(picked.path);
          if (scan.tooMany) {
            return err('INVALID_INPUT', 'The pulled source holds too many files to check.', {
              hint: 'Name the folder holding the policies with // in the URL, for example github.com/org/repo//policy.',
            });
          }
          if (scan.links.length > 0 || scan.special.length > 0) {
            const odd = [...scan.links, ...scan.special];
            return err(
              'PATH_NOT_ALLOWED',
              `The pulled policies hold links or special files, which conftest_pull does not keep: ${odd.slice(0, 5).join(', ')}`,
              {
                hint: 'A link in a pulled source can lead to any file on this machine. Pull from a source without links, or name a subfolder without them.',
                details: { url: input.url, links: odd },
              },
            );
          }
          // Version-control folders (a Git checkout's own .git included) and
          // agent or editor settings are left out: git, agents and editors run
          // what they find in them.
          // Nothing to keep would replace the folder's policies with none.
          if (scan.files === 0) {
            return err(
              'INVALID_INPUT',
              scan.protectedParts.length > 0
                ? `The pulled source holds no files besides the ones left out (${scan.protectedParts.slice(0, 5).join(', ')}), so the policy folder is unchanged.`
                : 'The pulled source holds no files, so the policy folder is unchanged.',
              {
                hint: 'Check the URL, and the part after // that names the folder to keep.',
                details: { url: input.url },
              },
            );
          }
          for (const part of scan.protectedParts) {
            await rm(join(picked.path, ...part.split('/')), {
              recursive: true,
              force: true,
              maxRetries: 5,
            });
          }

          let oldLeft: string | undefined;
          try {
            oldLeft = await replaceFolder(
              picked.path,
              policyDir,
              siblingName(policyDir, 'old', id),
            );
          } catch (e) {
            if (!(e instanceof ReplaceError)) throw e;
            return err('UNKNOWN_ERROR', e.message, { details: { policyDir } });
          }
          return ok<ConftestPullOutput>(
            {
              url: input.url,
              policyDir,
              ...(scan.protectedParts.length > 0 && { leftOut: scan.protectedParts }),
            },
            oldLeft === undefined ? undefined : [oldLeft],
          );
        };

        // One cleanup for every way out: the rest of the download was never
        // checked, so a staging folder that cannot be removed is reported,
        // not left quietly in place.
        let outcome: ToolEnvelope<ConftestPullOutput> | undefined;
        let thrown: { error: unknown } | undefined;
        try {
          outcome = await pullStaged();
        } catch (e) {
          thrown = { error: e };
        }
        const left = await removeStaging(staging).then(
          () => undefined,
          (e: unknown) => errCode(e),
        );
        const note = `The download folder ${staging} could not be removed (${left}); delete it, since it holds files from the source that were not checked.`;
        if (thrown !== undefined) {
          if (left === undefined) throw thrown.error;
          const message =
            thrown.error instanceof Error ? thrown.error.message : String(thrown.error);
          throw new Error(`${message} ${note}`, { cause: thrown.error });
        }
        if (outcome === undefined) throw new Error('conftest_pull produced no result.');
        if (left === undefined) return outcome;
        if (outcome.ok) {
          return err('UNKNOWN_ERROR', `The policies were pulled into ${policyDir}. ${note}`, {
            details: { policyDir, staging },
          });
        }
        return {
          ...outcome,
          error: { ...outcome.error!, message: `${outcome.error!.message} ${note}` },
        };
      });
    },
  );
}
