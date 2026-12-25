/**
 * `rego_eval`, and the three tools its options replaced. Those are no longer
 * listed but still answer; see tools/retired.ts.
 */
import { z } from 'zod';

import type { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../../config.js';
import { err } from '../../lib/errors.js';
import { OpaCli } from '../../lib/opa-cli.js';
import { withToolEnvelope } from '../../lib/tool-helpers.js';
import {
  MAX_BATCH_INPUTS,
  runEval,
  runEvalBatch,
  SharedEvalInput,
  shrinkBatch,
  shrinkEval,
  type RegoEvalBatchOutput,
  type RegoEvalOutput,
} from './_shared.js';

/** Rows `opa eval --profile` prints when not told how many. */
const DEFAULT_PROFILE_ROWS = 10;

const RegoEvalInput = {
  ...SharedEvalInput,
  inputs: z
    .array(z.unknown())
    .min(1)
    .max(MAX_BATCH_INPUTS)
    .optional()
    .describe(
      `Up to ${MAX_BATCH_INPUTS} inputs to evaluate the same query on, in place of \`input\`. \`batch\` has one entry per input, in order: its \`result\` (empty when undefined) or its \`error\`. After an input times out the rest are \`NOT_EVALUATED\`.`,
    ),
  profile: z
    .boolean()
    .optional()
    .describe(
      `Find what makes the policy slow: the ${DEFAULT_PROFILE_ROWS} expressions that took longest, with counts and location. \`profileTotal\` is how many were timed.`,
    ),
  coverage: z
    .boolean()
    .optional()
    .describe('Which lines this evaluation reached. For a test suite: rego_coverage_gaps.'),
};

const RegoProfileInput = {
  ...SharedEvalInput,
  limit: z
    .number()
    .int()
    .min(1)
    .max(1000)
    .optional()
    .describe(`How many expressions to return, slowest first. Default ${DEFAULT_PROFILE_ROWS}.`),
};

export function registerRegoEval(server: McpServer, config: Config): void {
  const opa = new OpaCli(config);

  server.registerTool(
    'rego_eval',
    {
      title: 'Evaluate Rego query',
      description:
        "Evaluate a Rego query against a policy and input with `opa eval`: run a decision, try an expression or a built-in (no policy needed), or look for ways past a policy (fail-open, bypass) by passing `inputs` with each field absent, null or of the wrong type. `defined: false` means the query had no value, which is not `false`; `hint` says so when no such rule exists. `printed` holds the policy's print() output. Why a rule has no value: rego_explain_undefined.",
      inputSchema: z.strictObject(RegoEvalInput),
      annotations: {
        readOnlyHint: false,
        // Runs Rego supplied by the caller; a policy can reach the network through http.send.
        openWorldHint: true,
      },
    },
    async ({ inputs, profile, coverage, ...args }, { mcpReq: { signal } }) => {
      if (inputs !== undefined) {
        if (profile || coverage) {
          return withToolEnvelope(config, () =>
            Promise.resolve(
              err('INVALID_INPUT', '`profile` and `coverage` are for one input, not `inputs`.'),
            ),
          );
        }
        return withToolEnvelope<RegoEvalBatchOutput>(
          config,
          () => runEvalBatch(opa, config, args, inputs, signal),
          { shrink: shrinkBatch },
        );
      }
      return withToolEnvelope<RegoEvalOutput>(
        config,
        () =>
          runEval(
            opa,
            config,
            args,
            {
              ...(profile ? { profile: DEFAULT_PROFILE_ROWS } : {}),
              ...(coverage ? { coverage: true } : {}),
            },
            signal,
          ),
        { shrink: shrinkEval },
      );
    },
  );

  server.registerTool(
    'rego_eval_with_explain',
    {
      title: 'Evaluate Rego with execution trace',
      description:
        "Evaluate and return OPA's raw trace events (`--explain=full`, with their AST nodes) beside the result, for a program to read. For a readable trace use rego_explain_decision. Over the response cap variable values go first, then trailing events (`explanationTruncated`); the result stays.",
      inputSchema: z.strictObject(SharedEvalInput),
      annotations: {
        readOnlyHint: false,
        // Runs Rego supplied by the caller; a policy can reach the network through http.send.
        openWorldHint: true,
      },
    },
    async (args, { mcpReq: { signal } }) => {
      return withToolEnvelope<RegoEvalOutput>(
        config,
        () => runEval(opa, config, args, { explain: 'full' }, signal),
        { shrink: shrinkEval },
      );
    },
  );

  server.registerTool(
    'rego_eval_with_profile',
    {
      title: 'Evaluate Rego with profiling',
      description:
        'Find what makes a policy slow (`--profile`): the expressions that took longest, with time, evaluation counts and location; `profileTotal` is how many were timed. To time a whole query: rego_bench.',
      inputSchema: z.strictObject(RegoProfileInput),
      annotations: {
        readOnlyHint: false,
        // Runs Rego supplied by the caller; a policy can reach the network through http.send.
        openWorldHint: true,
      },
    },
    async ({ limit, ...args }, { mcpReq: { signal } }) => {
      return withToolEnvelope<RegoEvalOutput>(
        config,
        () =>
          runEval(
            opa,
            config,
            args,
            { profile: limit ?? DEFAULT_PROFILE_ROWS, metrics: true },
            signal,
          ),
        { shrink: shrinkEval },
      );
    },
  );

  server.registerTool(
    'rego_eval_with_coverage',
    {
      title: 'Evaluate Rego with coverage',
      description:
        'Show which lines of the policy one evaluation reached (`--coverage`). Coverage of a test suite: rego_coverage_gaps.',
      inputSchema: z.strictObject(SharedEvalInput),
      annotations: {
        readOnlyHint: false,
        // Runs Rego supplied by the caller; a policy can reach the network through http.send.
        openWorldHint: true,
      },
    },
    async (args, { mcpReq: { signal } }) => {
      return withToolEnvelope<RegoEvalOutput>(
        config,
        () => runEval(opa, config, args, { coverage: true }, signal),
        { shrink: shrinkEval },
      );
    },
  );
}
