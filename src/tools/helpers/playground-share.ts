/**
 * `rego_playground_share` -- publish a Rego policy as a GitHub Gist, secret
 * unless asked otherwise, and return a shareable URL.
 *
 * Why Gist and not the OPA playground? Every endpoint on
 * play.openpolicyagent.org requires a GitHub OAuth session cookie -- there is
 * no public API key path. Gists are a natural substitute: they render Rego
 * with syntax highlighting, are forkable, and `conftest pull` fetches the raw
 * URL. OPA loads no policy from a URL (`unsupported URL scheme`).
 *
 * Requires a GitHub personal access token with the `gist` scope, supplied via
 * the GITHUB_TOKEN environment variable.
 */
import type { McpServer } from '@modelcontextprotocol/server';
import { z } from 'zod';

import type { Config } from '../../config.js';
import { err, ok } from '../../lib/errors.js';
import { settingValue } from '../../lib/setting-value.js';
import { withToolEnvelope } from '../../lib/tool-helpers.js';

// ─── Input schema ─────────────────────────────────────────────────────────────

const RegoPlaygroundShareInput = {
  policy: z.string().min(1).describe('Rego source to share.'),
  query: z
    .string()
    .optional()
    .describe('Query to evaluate against the policy, e.g. "data.authz.allow".'),
  input: z.string().optional().describe('Input document as a JSON string.'),
  data: z.string().optional().describe('Data document as a JSON string.'),
  description: z.string().optional().describe('Title of the Gist.'),
  public: z
    .boolean()
    .optional()
    .describe('List the Gist on the account and let it be found by search. Off by default.'),
};

// ─── Output types ─────────────────────────────────────────────────────────────

export interface RegoPlaygroundShareOutput {
  /** URL to the Gist page on github.com -- the primary shareable link. */
  gistUrl: string;
  /** Direct raw URL to the policy.rego file inside the Gist. */
  rawPolicyUrl: string;
  /** GitHub Gist ID. */
  id: string;
  /** True when the Gist was created public (listed), false when secret. */
  public: boolean;
}

// ─── GitHub Gist API types ────────────────────────────────────────────────────

interface GistFile {
  content: string;
}

interface GistCreateBody {
  description: string;
  public: boolean;
  files: Record<string, GistFile>;
}

interface GistCreateResponse {
  id: string;
  html_url: string;
  files: Record<string, { raw_url?: string }>;
}

// ─── Tool registration ────────────────────────────────────────────────────────

export function registerRegoPlaygroundShare(server: McpServer, _config: Config): void {
  server.registerTool(
    'rego_playground_share',
    {
      title: 'Share Rego policy as a GitHub Gist',
      description:
        'Publish a Rego policy as a GitHub Gist to share it or to report a problem that can be ' +
        'reproduced: secret, so readable by anyone who has the link, or listed with ' +
        '`public: true`. Returns `gistUrl` (the page) and `rawPolicyUrl` (the file, for ' +
        '`conftest pull <rawPolicyUrl>`; opa does not load a URL, so download it first). ' +
        '`query`, `input` and `data` go along in metadata.json. Every call creates a new Gist. ' +
        'Needs GITHUB_TOKEN with the "gist" scope in the environment of the server.',
      inputSchema: z.strictObject(RegoPlaygroundShareInput),
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async ({ policy, query, input, data, description, public: listed }, { mcpReq: { signal } }) => {
      return withToolEnvelope(_config, async () => {
        // ── Token check ────────────────────────────────────────────────────
        // Blank, or an app's placeholder for a token nobody saved, is no token.
        const token = settingValue(process.env['GITHUB_TOKEN']);
        if (!token) {
          return err(
            'GITHUB_TOKEN_MISSING',
            'GITHUB_TOKEN environment variable is not set. ' +
              'A GitHub personal access token with the "gist" scope is required to create Gists.',
            {
              hint:
                'Create a token at https://github.com/settings/tokens (select "gist" scope), ' +
                'then set GITHUB_TOKEN in your shell or in the "env" block of your MCP client config.',
            },
          );
        }

        // ── Build Gist files ───────────────────────────────────────────────
        const files: Record<string, GistFile> = {
          'policy.rego': { content: policy },
        };

        // Attach supplementary context as a second file only when at least
        // one optional field was provided -- keeps single-file Gists clean.
        const metadata: Record<string, unknown> = {};
        if (query !== undefined) metadata['query'] = query;
        if (input !== undefined) metadata['input'] = input;
        if (data !== undefined) metadata['data'] = data;
        if (Object.keys(metadata).length > 0) {
          files['metadata.json'] = { content: JSON.stringify(metadata, null, 2) };
        }

        // Secret unless asked: a secret Gist is reachable by its link but not
        // listed or searchable. The README always said so; the code did not.
        const body: GistCreateBody = {
          description: description ?? 'OPA Rego policy',
          public: listed === true,
          files,
        };

        // ── POST to GitHub Gist API ────────────────────────────────────────
        let response: Response;
        try {
          response = await fetch('https://api.github.com/gists', {
            method: 'POST',
            headers: {
              Authorization: `Bearer ${token}`,
              Accept: 'application/vnd.github+json',
              'Content-Type': 'application/json',
              'X-GitHub-Api-Version': '2022-11-28',
            },
            body: JSON.stringify(body),
            signal,
          });
        } catch (e) {
          const message = e instanceof Error ? e.message : String(e);
          return err('UNKNOWN_ERROR', `GitHub Gist API request failed: ${message}`);
        }

        if (!response.ok) {
          const text = await response.text().catch(() => '');
          return err(
            'GIST_CREATE_FAILED',
            `GitHub Gist creation failed with HTTP ${response.status.toString()}.`,
            { details: { status: response.status, body: text } },
          );
        }

        // ── Parse response ─────────────────────────────────────────────────
        let gist: GistCreateResponse;
        try {
          gist = (await response.json()) as GistCreateResponse;
        } catch {
          return err('GIST_CREATE_FAILED', 'GitHub returned an unparseable response body.');
        }

        const rawPolicyUrl = gist.files['policy.rego']?.raw_url ?? '';

        return ok<RegoPlaygroundShareOutput>({
          gistUrl: gist.html_url,
          rawPolicyUrl,
          id: gist.id,
          public: listed === true,
        });
      });
    },
  );
}
