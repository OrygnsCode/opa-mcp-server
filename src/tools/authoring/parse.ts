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
import { diagnosticsOf } from '../../lib/capabilities.js';
import { OpaCli } from '../../lib/opa-cli.js';
import { err, ok } from '../../lib/errors.js';
import {
  mapSubprocessFailure,
  sanitizeInlinePathsDeep,
  tryParseJson,
  withToolEnvelope,
} from '../../lib/tool-helpers.js';
import { preV1Hint, v0CompatibleField } from '../_rego-version.js';

const RegoParseAstInput = {
  source: z.string().min(1).describe('Rego source.'),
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
        'Parse Rego text to its JSON AST with `opa parse`: package, imports, rules, expressions, terms. For reading the structure of a policy with a program; rego_describe_policy summarizes it.',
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
          const errors = diagnosticsOf(result);
          const first = errors?.[0];
          return err(
            'INVALID_REGO',
            `opa could not parse the source${first?.location?.row ? ` at line ${first.location.row}` : ''}${first?.message ? `: ${first.message}` : ''}.`,
            {
              ...preV1Hint(v0Compatible, result.stderr),
              details: errors ? { errors } : { stderr: result.stderr.trim() },
            },
          );
        }

        const ast = tryParseJson(result.stdout);
        if (ast === undefined) {
          return err('UNKNOWN_ERROR', 'opa parse produced no parseable JSON on stdout.', {
            details: { stdout: result.stdout.trim() },
          });
        }
        // Comments carry the name of the file they are in, here a temp file.
        return ok<RegoParseAstOutput>({ ast: sanitizeInlinePathsDeep(ast) });
      });
    },
  );
}
