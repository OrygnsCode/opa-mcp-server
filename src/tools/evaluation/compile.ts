/**
 * `rego_compile_query` -- partially evaluate a query.
 *
 * Wraps `opa eval --partial` with a defaulted `unknowns` set. The
 * result is a residual query -- what remains after substituting in
 * everything that's known. Useful for offline policy slicing.
 */
import { z } from 'zod';

import type { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../../config.js';
import { OpaCli } from '../../lib/opa-cli.js';
import { withToolEnvelope } from '../../lib/tool-helpers.js';
import { runEval, SharedEvalInput, type RegoEvalOutput } from './_shared.js';

const RegoCompileQueryInput = SharedEvalInput;

export function registerRegoCompileQuery(server: McpServer, config: Config): void {
  const opa = new OpaCli(config);

  server.registerTool(
    'rego_compile_query',
    {
      title: 'Partially evaluate a Rego query',
      description:
        'Run partial evaluation on a query -- substitute known values and return the residual policy. Defaults `unknowns` to `["input"]` (treat input as unknown), so the residual encodes "given input X, this is what would have to be true." OPA does not use an input value at or under an unknown, so an `input` with the default `unknowns` is refused; to substitute known fields, name only the unknown ones, e.g. `["input.region"]`. Use this for offline policy slicing or pre-computing decision sets. To turn a filter rule into a SQL WHERE clause, a UCAST tree or a Lucene query, load the policy into an OPA server and use opa_compile_query with `target`; the opa CLI has no such output.',
      inputSchema: z.strictObject(RegoCompileQueryInput),
      annotations: {
        readOnlyHint: false,
        // Partial evaluation saves http.send into the residual rather than calling it, but a
        // residual is one step from an evaluation; open-world to be safe.
        openWorldHint: true,
      },
    },
    async (args, { mcpReq: { signal } }) => {
      return withToolEnvelope<RegoEvalOutput>(config, () =>
        runEval(
          opa,
          config,
          {
            ...args,
            partial: true,
            unknowns: args.unknowns?.length ? args.unknowns : ['input'],
          },
          {},
          signal,
        ),
      );
    },
  );
}
