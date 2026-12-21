/**
 * Decision-query tools that talk to a running OPA over REST:
 * opa_query_decision, opa_compile_query.
 */
import { z } from 'zod';

import type { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../../config.js';
import { OpaClient, OpaHttpError } from '../../lib/opa-client.js';
import { err, ok } from '../../lib/errors.js';
import { coerceJsonArg } from '../../lib/json-coerce.js';
import {
  checkPartialInput,
  overlapWarnings,
  WHOLE_INPUT_IGNORED,
  WHOLE_INPUT_IGNORED_HINT,
} from '../../lib/partial-input.js';
import { withToolEnvelope } from '../../lib/tool-helpers.js';
import { mapOpaClientError, parseOpaDataPath } from './_shared.js';

export function registerDecisionTools(server: McpServer, config: Config): void {
  const opa = new OpaClient(config);

  server.registerTool(
    'opa_query_decision',
    {
      title: 'Query OPA decision',
      description:
        'Evaluate a decision against the running OPA server. POSTs to the data path with `{input}` and returns whatever the rule produces, plus `defined`: false when the path produced no value, which OPA reports by leaving `result` out. Undefined is not `false`; a caller that treats it as false or as allow decides on something the policy never said. Use this to ask the server "given this input, what does data.X.allow say?"',
      inputSchema: z.strictObject({
        path: z
          .string()
          .min(1)
          .optional()
          .describe('Decision path under `data.`, e.g. "rbac/allow" or "rbac.allow".'),
        segments: z
          .array(z.string().min(1))
          .min(1)
          .optional()
          .describe(
            'Path as literal key segments, e.g. ["labels", "app.kubernetes.io/name"]. Use instead of `path` when a key contains a dot or a slash.',
          ),
        input: z.unknown().optional().describe('Input document to evaluate against.'),
        explain: z
          .enum(['notes', 'fails', 'full', 'debug'])
          .optional()
          .describe('Include a trace at the requested level.'),
        metrics: z.boolean().optional().describe('Include metrics in the response.'),
      }),
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async ({ path, segments, input, explain, metrics }, { mcpReq: { signal } }) => {
      return withToolEnvelope<{
        defined: boolean;
        result?: unknown;
        explanation?: unknown;
        metrics?: unknown;
      }>(config, async () => {
        const target = segments ?? path;
        if (target === undefined) {
          return err('INVALID_INPUT', 'Supply either `path` or `segments`.');
        }
        if (path !== undefined && segments !== undefined) {
          return err('INVALID_INPUT', 'Supply `path` or `segments`, not both.');
        }
        const parsed = parseOpaDataPath(target);
        if (!parsed.ok) return parsed.error;
        try {
          const query: Record<string, string | boolean> = {};
          if (explain) query['explain'] = explain;
          if (metrics) query['metrics'] = true;
          const data = await opa.request<{
            result?: unknown;
            explanation?: unknown;
            metrics?: unknown;
          }>({
            method: 'POST',
            path: parsed.apiPath,
            body: input !== undefined ? { input: coerceJsonArg(input) } : {},
            query,
            signal,
          });
          return ok({
            defined: data.result !== undefined,
            result: data.result,
            explanation: data.explanation,
            metrics: data.metrics,
          });
        } catch (e) {
          return mapOpaClientError(e);
        }
      });
    },
  );

  server.registerTool(
    'opa_compile_query',
    {
      title: 'Compile (partially evaluate) a query on OPA',
      description:
        "Send a query to the OPA server's `/v1/compile` endpoint for partial evaluation. Returns the residual query -- what remains after substituting in everything that's known. " +
        'With `target`, it instead translates the rule at `path` into a data filter: a SQL WHERE clause (postgresql, mysql, sqlserver, sqlite), a UCAST tree (for Prisma, LINQ or your own code), or a Lucene query for Solr, through `/v1/compile/{path}`. ' +
        'The rule must be loaded on the server, and its unknowns, usually the rows searched, come from `unknowns` or a `compile` METADATA annotation. ' +
        'A SQL query of "", a UCAST query of {} or a Lucene query of *:* means every row matches; `matchesNothing` means none does, or no rule exists at `path`, which OPA answers the same way. ' +
        'A policy the target cannot express returns EVAL_ERROR with each expression at fault in `details.errors`; a target the server is too old for returns OPA_VERSION_UNSUPPORTED (Lucene needs OPA 1.23).',
      inputSchema: z.strictObject({
        query: z
          .string()
          .min(1)
          .optional()
          .describe(
            'Rego query to compile, e.g. "data.rbac.allow == true". Required without `target`; not used with it.',
          ),
        input: z
          .unknown()
          .optional()
          .describe(
            'The known part of the input. OPA does not use a value at or under an unknown, so with the default `unknowns` of ["input"] an input is refused: name the unknown parts instead, e.g. ["input.region"].',
          ),
        unknowns: z
          .array(z.string())
          .optional()
          .describe(
            'Refs to treat as unknown. Default ["input"] for a query; with `target`, none beyond what the policy declares, e.g. ["input.fruits"] for the table searched.',
          ),
        target: z
          .enum(FILTER_TARGETS)
          .optional()
          .describe(
            'Translate the rule at `path` into a data filter of this kind. `multitarget` returns several at once, one per entry in `dialects`.',
          ),
        path: z
          .union([z.string().min(1), z.array(z.string().min(1)).min(1)])
          .optional()
          .describe(
            'With `target`: the filter rule under `data.`, e.g. "filters/include" or "filters.include", or its segments as an array.',
          ),
        dialects: z
          .array(z.enum(MULTITARGET_DIALECTS))
          .min(1)
          .optional()
          .describe('With `target: "multitarget"`: the filters to return. Lucene is not one.'),
        tableMappings: z
          .record(z.string(), z.unknown())
          .optional()
          .describe(
            'With a SQL target: table and column names to write instead of the ones in the policy, per dialect, e.g. {"postgresql": {"fruits": {"$self": "f", "colour": "col"}}}.',
          ),
        maskRule: z
          .string()
          .min(1)
          .optional()
          .describe(
            'With `target`: the rule that produces column masks, e.g. "data.filters.masks". Overrides a `mask_rule` annotation.',
          ),
      }),
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async (args, { mcpReq: { signal } }) => {
      const { query, input, unknowns, target } = args;
      if (target !== undefined) {
        return withToolEnvelope<CompileFilterOutput>(config, () =>
          compileFilter(opa, { ...args, target }, signal),
        );
      }
      return withToolEnvelope<{ result: unknown }>(config, async () => {
        const stray = (['path', 'dialects', 'tableMappings', 'maskRule'] as const).filter(
          (k) => args[k] !== undefined,
        );
        if (stray.length > 0) {
          return err('INVALID_INPUT', `${stray.join(', ')} apply only with \`target\`.`, {
            hint: 'Set `target` to translate a rule into a data filter, or drop these to partially evaluate `query`.',
          });
        }
        if (query === undefined) {
          return err('INVALID_INPUT', 'Pass `query`, or `target` with `path`.');
        }
        const given = input === undefined ? undefined : coerceJsonArg(input);
        const used = unknowns?.length ? unknowns : ['input'];
        const check = checkPartialInput(given, used);
        if (check.wholeInputIgnored) {
          return err('INVALID_INPUT', WHOLE_INPUT_IGNORED, { hint: WHOLE_INPUT_IGNORED_HINT });
        }
        try {
          const body: Record<string, unknown> = { query };
          if (given !== undefined) body['input'] = given;
          body['unknowns'] = used;
          const data = await opa.request<{ result: unknown }>({
            method: 'POST',
            path: '/v1/compile',
            body,
            signal,
          });
          return ok({ result: data.result }, overlapWarnings(check.overlaps));
        } catch (e) {
          return mapOpaClientError(e);
        }
      });
    },
  );
}

/**
 * The data filter targets of OPA's Compile API, each chosen by an Accept
 * header of the form `application/vnd.opa.<target>+json`. Checked against
 * OPA 1.23.0; `lucene.solr` is new in 1.23, the others are in 1.22.
 */
const FILTER_TARGETS = [
  'sql.postgresql',
  'sql.mysql',
  'sql.sqlserver',
  'sql.sqlite',
  'ucast.all',
  'ucast.minimal',
  'ucast.prisma',
  'ucast.linq',
  'lucene.solr',
  'multitarget',
] as const;

/** What `options.targetDialects` takes for a multitarget request. */
const MULTITARGET_DIALECTS = [
  'sql+postgresql',
  'sql+mysql',
  'sql+sqlserver',
  'sql+sqlite',
  'ucast+all',
  'ucast+minimal',
  'ucast+prisma',
  'ucast+linq',
] as const;

export interface CompileFilterOutput {
  target: (typeof FILTER_TARGETS)[number];
  /**
   * OPA's result: `query` (the filter) and `masks` when a mask rule applies,
   * or one of those per dialect for `multitarget`. Absent with `matchesNothing`.
   */
  result?: unknown;
  /** OPA returned no filter: no row matches this input, or there is no rule at `path`. */
  matchesNothing?: true;
}

interface CompileFilterArgs {
  target: (typeof FILTER_TARGETS)[number];
  path?: string | string[] | undefined;
  query?: string | undefined;
  input?: unknown;
  unknowns?: string[] | undefined;
  dialects?: Array<(typeof MULTITARGET_DIALECTS)[number]> | undefined;
  tableMappings?: Record<string, unknown> | undefined;
  maskRule?: string | undefined;
}

async function compileFilter(
  opa: OpaClient,
  args: CompileFilterArgs,
  signal: AbortSignal | undefined,
) {
  const { target } = args;
  if (args.query !== undefined) {
    return err('INVALID_INPUT', '`query` is not used with `target`; name the rule in `path`.');
  }
  if (args.path === undefined) {
    return err('INVALID_INPUT', '`target` needs `path`, the rule to translate.', {
      hint: 'For example "filters/include" for the rule include in package filters.',
    });
  }
  if (target === 'multitarget' && !args.dialects?.length) {
    // OPA answers a multitarget request without dialects with an empty
    // result, which reads as a filter that matches nothing.
    return err('INVALID_INPUT', '`target: "multitarget"` needs `dialects`.');
  }
  if (target !== 'multitarget' && args.dialects !== undefined) {
    return err('INVALID_INPUT', '`dialects` applies only to `target: "multitarget"`.');
  }
  const parsed = parseOpaDataPath(args.path);
  if (!parsed.ok) return parsed.error;

  const options: Record<string, unknown> = {};
  if (args.dialects) options['targetDialects'] = args.dialects;
  if (args.tableMappings) options['targetSQLTableMappings'] = coerceJsonArg(args.tableMappings);
  if (args.maskRule) options['maskRule'] = args.maskRule;
  const given = args.input === undefined ? undefined : coerceJsonArg(args.input);
  // Without `unknowns` they come from the rule's annotation, which is not
  // read here, so only unknowns named in the call are checked.
  const check = checkPartialInput(given, args.unknowns ?? []);
  if (check.wholeInputIgnored) {
    return err('INVALID_INPUT', WHOLE_INPUT_IGNORED, { hint: WHOLE_INPUT_IGNORED_HINT });
  }
  const warnings = overlapWarnings(check.overlaps);
  const body: Record<string, unknown> = {};
  if (given !== undefined) body['input'] = given;
  if (args.unknowns?.length) body['unknowns'] = args.unknowns;
  if (Object.keys(options).length > 0) body['options'] = options;

  try {
    const data = await opa.request<{ result?: unknown }>({
      method: 'POST',
      path: parsed.apiPath.replace(/^\/v1\/data\//, '/v1/compile/'),
      body,
      headers: { Accept: `application/vnd.opa.${target}+json` },
      signal,
    });
    // A multitarget answer for a filter that matches nothing is an empty
    // result, not a missing one; read as a per-dialect query of undefined, it
    // could pass for the empty SQL query, which matches every row.
    const empty =
      data.result === undefined ||
      (target === 'multitarget' &&
        typeof data.result === 'object' &&
        data.result !== null &&
        Object.keys(data.result).length === 0);
    if (empty) return ok<CompileFilterOutput>({ target, matchesNothing: true }, warnings);
    return ok<CompileFilterOutput>({ target, result: data.result }, warnings);
  } catch (e) {
    if (e instanceof OpaHttpError && e.status === 400) {
      const body = (e.body ?? {}) as { code?: string; message?: string; errors?: unknown[] };
      if (Array.isArray(body.errors) && body.errors.length > 0) {
        return err(
          'EVAL_ERROR',
          `The policy cannot be translated to ${target}: ${body.errors
            .map((x) => (x as { message?: string }).message)
            .filter(Boolean)
            .join('; ')}`,
          {
            hint: 'Each error names the expression at fault. A data filter takes only part of Rego, and each target translates a different set of built-ins: https://www.openpolicyagent.org/docs/filtering/fragment',
            details: { errors: body.errors },
          },
        );
      }
      if (/unsupported header/i.test(body.message ?? '')) {
        return err('OPA_VERSION_UNSUPPORTED', `This OPA server has no ${target} target.`, {
          hint:
            target === 'lucene.solr'
              ? 'The Lucene target needs OPA 1.23 or later.'
              : 'Data filter targets need a recent OPA; opa_status names the version the server runs.',
          details: { body: e.body },
        });
      }
    }
    return mapOpaClientError(e);
  }
}
