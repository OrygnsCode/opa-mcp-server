/**
 * `rego_parse_ast` -- parse Rego source to a JSON AST.
 *
 * Wraps `opa parse --format=json`. Useful for tools that want to walk
 * the structure of a policy programmatically (rule discovery, ref
 * extraction, etc.) without re-implementing the parser.
 */
import { z } from 'zod';

import type { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../../config.js';
import { OpaCli } from '../../lib/opa-cli.js';
import { err, ok } from '../../lib/errors.js';
import {
  mapSubprocessFailure,
  sanitizeInlinePathsDeep,
  tryParseJson,
  withToolEnvelope,
} from '../../lib/tool-helpers.js';
import { v0CompatibleField } from '../_rego-version.js';

const RegoParseAstInput = {
  source: z.string().min(1).describe('Rego source code to parse.'),
  v0Compatible: v0CompatibleField,
};

export interface RegoParseAstOutput {
  ast: unknown;
}

export function registerRegoParseAst(server: McpServer, config: Config): void {
  const opa = new OpaCli(config);

  server.registerTool(
    'rego_parse_ast',
    {
      title: 'Parse Rego to AST',
      description:
        'Parse Rego source to a JSON AST using `opa parse`. Returns the AST as a tree of nodes (package, imports, rules, expressions, terms). Use this when you need to introspect policy structure programmatically.',
      inputSchema: z.strictObject(RegoParseAstInput),
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async ({ source, v0Compatible }, { mcpReq: { signal } }) => {
      return withToolEnvelope<RegoParseAstOutput>(config, async () => {
        const result = await opa.parse({ source, v0Compatible }, signal);

        const subprocessFailure = mapSubprocessFailure(result, 'opa');
        if (subprocessFailure) return subprocessFailure;

        if (result.exitCode !== 0) {
          const parsed = tryParseJson<{ errors?: unknown[] }>(result.stdout);
          return err('INVALID_REGO', 'opa parse rejected the source.', {
            details: sanitizeInlinePathsDeep(parsed ?? { stderr: result.stderr.trim() }),
          });
        }

        const ast = tryParseJson(result.stdout);
        if (ast === undefined) {
          return err('UNKNOWN_ERROR', 'opa parse produced no parseable JSON on stdout.', {
            details: sanitizeInlinePathsDeep({ stdout: result.stdout.trim() }),
          });
        }
        return ok<RegoParseAstOutput>({ ast });
      });
    },
  );
}
