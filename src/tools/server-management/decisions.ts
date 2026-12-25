/**
 * Decision-query tools that talk to a running OPA over REST:
 * opa_query_decision, opa_compile_query.
 */
import { z } from 'zod';

import type { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../../config.js';
import { isRecord, OpaClient, OpaHttpError } from '../../lib/opa-client.js';
import { err, ok } from '../../lib/errors.js';
import { brokenInput, coerceJsonArg } from '../../lib/json-coerce.js';
import { fitPrefix, type Shrink } from '../../lib/output.js';
import {
  checkPartialInput,
  overlapWarnings,
  WHOLE_INPUT_IGNORED,
  WHOLE_INPUT_IGNORED_HINT,
} from '../../lib/partial-input.js';
import { withToolEnvelope } from '../../lib/tool-helpers.js';
import type { ToolEnvelope } from '../../types.js';
import {
  isDataAnswer,
  readPolicies,
  ruleAt,
  startsWith,
  whereItStops,
  whyUndefined,
} from './_lookup.js';
import { dataRef, oneTarget, parseOpaDataPath, parseRef, segmentsField } from './_paths.js';
import { mapOpaClientError, withoutApiPath } from './_shared.js';

export interface QueryDecisionOutput {
  defined: boolean;
  result?: unknown;
  /** Why there is no value, when the server's policies tell. */
  reason?: string;
  decisionId?: string;
  provenance?: { version?: string; revision?: string; bundles?: Record<string, string> };
  ruleLabels?: unknown;
  metrics?: unknown;
  explanation?: unknown;
  explanationTruncated?: { shown: number; total: number };
}

/** Cut the trace from its end, so the decision always arrives. */
const shrinkTrace: Shrink<QueryDecisionOutput> = (data, fits) => {
  const { explanation } = data;
  if (!Array.isArray(explanation)) return undefined;
  return fitPrefix(
    explanation as unknown[],
    (lines) => ({
      ...data,
      explanation: lines,
      explanationTruncated: { shown: lines.length, total: explanation.length },
    }),
    fits,
  );
};

/** OPA's `provenance` without its build details: the version, and the revision of each bundle. */
function compactProvenance(value: unknown): QueryDecisionOutput['provenance'] {
  if (!isRecord(value)) return undefined;
  const { version, revision, bundles } = value;
  return {
    ...(typeof version === 'string' ? { version } : {}),
    ...(typeof revision === 'string' && revision !== '' ? { revision } : {}),
    ...(isRecord(bundles)
      ? {
          bundles: Object.fromEntries(
            Object.entries(bundles).map(([name, b]) => [
              name,
              isRecord(b) && typeof b['revision'] === 'string' ? b['revision'] : '',
            ]),
          ),
        }
      : {}),
  };
}

export function registerDecisionTools(server: McpServer, config: Config): void {
  const opa = new OpaClient(config);

  server.registerTool(
    'opa_query_decision',
    {
      title: 'Query OPA decision',
      description:
        'Ask the running OPA server for a decision: the value of a rule for an input. `defined: false` means the rule had no value, which is neither false nor allow; `reason` says where the path stops existing, if the server lists its policies. For a policy that is not on a server, use rego_eval.',
      inputSchema: z.strictObject({
        path: z
          .string()
          .min(1)
          .optional()
          .describe('Rule to evaluate, e.g. "rbac.allow", "rbac/allow" or "data.rbac.allow".'),
        segments: segmentsField,
        input: z.unknown().optional().describe('Input document (JSON value).'),
        explain: z
          .enum(['notes', 'fails', 'full', 'debug'])
          .optional()
          .describe(
            'Add the trace as readable lines. For an undefined decision OPA sends one only with `full`.',
          ),
        metrics: z.boolean().optional().describe('Add OPA timers and counters.'),
        strictBuiltinErrors: z
          .boolean()
          .optional()
          .describe('Fail on a built-in error, which otherwise leaves its rule without a value.'),
        provenance: z
          .boolean()
          .optional()
          .describe('Add the OPA version and the revision of each bundle that decided.'),
        ruleLabels: z
          .boolean()
          .optional()
          .describe('Add the `labels` annotations of the rules that fired (OPA 1.21+).'),
      }),
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async (args, { mcpReq: { signal } }) => {
      return withToolEnvelope<QueryDecisionOutput>(config, () => queryDecision(opa, args, signal), {
        shrink: shrinkTrace,
      });
    },
  );

  server.registerTool(
    'opa_compile_query',
    {
      title: 'Compile (partially evaluate) a query on OPA',
      description:
        'Partially evaluate on a running OPA server, or turn a filter rule into a query for a database. With `target` and `path`: a SQL WHERE clause, a UCAST tree (Prisma, LINQ, your own code) or a Lucene query. "" (SQL), {} (UCAST) or *:* (Lucene) means every row matches; `matchesNothing` means none does. What the target cannot express is EVAL_ERROR with `details.errors`; a server too old for it is OPA_VERSION_UNSUPPORTED (1.9, Lucene 1.23). With `query`: what remains of it, where {} means never true and an empty query always. The policy must be on the server; without one use rego_compile_query (no SQL).',
      inputSchema: z.strictObject({
        query: z
          .string()
          .min(1)
          .optional()
          .describe(
            'Query to partially evaluate, e.g. "data.rbac.allow == true". Not with `target`.',
          ),
        input: z
          .unknown()
          .optional()
          .describe(
            'The known part of the input. A value at or under an unknown is not used, so with the default `unknowns` of a query an input is refused.',
          ),
        unknowns: z
          .array(z.string())
          .optional()
          .describe(
            'References left unknown, e.g. ["input.region"]. Default ["input"] for a query; with `target` only what the policy declares, e.g. ["input.fruits"] for the table searched.',
          ),
        target: z
          .enum(FILTER_TARGETS)
          .optional()
          .describe(
            'Kind of data filter to return. `multitarget` returns one per entry of `dialects`.',
          ),
        path: z
          .union([z.string().min(1), z.array(z.string().min(1)).min(1)])
          .optional()
          .describe('With `target`: the filter rule, e.g. "filters.include", or its segments.'),
        dialects: z
          .array(z.enum(MULTITARGET_DIALECTS))
          .min(1)
          .optional()
          .describe('With `multitarget`: the filters to return.'),
        tableMappings: z
          .record(z.string(), z.unknown())
          .optional()
          .describe(
            'With SQL: table and column names per dialect, e.g. {"postgresql": {"fruits": {"$self": "f", "colour": "col"}}}.',
          ),
        maskRule: z
          .string()
          .min(1)
          .optional()
          .describe(
            'With `target`: the rule giving column masks, e.g. "data.filters.masks". Overrides the `mask_rule` annotation.',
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
      const { target } = args;
      return target !== undefined
        ? withToolEnvelope<CompileFilterOutput>(config, () =>
            compileFilter(opa, { ...args, target }, signal),
          )
        : withToolEnvelope<{ result: unknown }>(config, () => compileQuery(opa, args, signal));
    },
  );
}

interface QueryDecisionArgs {
  path?: string | undefined;
  segments?: string[] | undefined;
  input?: unknown;
  explain?: string | undefined;
  metrics?: boolean | undefined;
  strictBuiltinErrors?: boolean | undefined;
  provenance?: boolean | undefined;
  ruleLabels?: boolean | undefined;
}

async function queryDecision(
  opa: OpaClient,
  args: QueryDecisionArgs,
  signal: AbortSignal | undefined,
): Promise<ToolEnvelope<QueryDecisionOutput>> {
  const { input, explain } = args;
  const given = oneTarget(args.path, args.segments);
  if ('error' in given) return given.error;
  const parsed = parseOpaDataPath(given.target);
  if (!parsed.ok) return parsed.error;
  const broken = brokenInput(input, 'input');
  if (broken) return broken;
  try {
    const data = await opa.request<{
      result?: unknown;
      warning?: unknown;
      decision_id?: unknown;
      provenance?: unknown;
      rule_labels?: unknown;
      explanation?: unknown;
      metrics?: unknown;
    }>({
      method: 'POST',
      path: parsed.apiPath,
      body: input !== undefined ? { input: coerceJsonArg(input) } : {},
      query: {
        ...(explain ? { explain, pretty: true } : {}),
        ...(args.metrics ? { metrics: true } : {}),
        ...(args.strictBuiltinErrors ? { 'strict-builtin-errors': true } : {}),
        ...(args.provenance ? { provenance: true } : {}),
        ...(args.ruleLabels ? { rule_labels: true } : {}),
      },
      signal,
      accepts: isDataAnswer,
    });
    const defined = data.result !== undefined;

    const warnings: string[] = [];
    if (isRecord(data.warning) && typeof data.warning['message'] === 'string') {
      warnings.push(`OPA: ${data.warning['message']}`);
    }
    if (args.ruleLabels && data.rule_labels === undefined) {
      warnings.push(
        'No rule labels came back: no rule that fired has any, or the server is older than OPA 1.21.',
      );
    }
    if (explain && explain !== 'full' && !defined) {
      warnings.push('For an undefined decision OPA sends a trace only with `explain: "full"`.');
    }

    const why = defined
      ? undefined
      : await whyUndefined(opa, parsed.segments, input !== undefined, signal);
    const reason =
      why?.isRule && explain !== 'full'
        ? `${why.text} \`explain: "full"\` shows where it stops, and \`strictBuiltinErrors\` whether a built-in failed.`
        : why?.text;

    const provenance = compactProvenance(data.provenance);
    // With nothing to show, pretty printing leaves one empty line.
    const trace = Array.isArray(data.explanation)
      ? data.explanation.filter((line) => line !== '')
      : data.explanation;
    return ok(
      {
        defined,
        result: data.result,
        ...(reason === undefined ? {} : { reason }),
        ...(typeof data.decision_id === 'string' ? { decisionId: data.decision_id } : {}),
        ...(provenance === undefined ? {} : { provenance }),
        ...(data.rule_labels === undefined ? {} : { ruleLabels: data.rule_labels }),
        ...(data.metrics === undefined ? {} : { metrics: data.metrics }),
        ...(trace === undefined ? {} : { explanation: trace }),
      },
      warnings,
    );
  } catch (e) {
    return mapOpaClientError(e);
  }
}

/**
 * An unknown OPA would take without a word and never match: it has to be a
 * reference into `input` or `data`, so `user.roles` names nothing.
 */
function badUnknown(unknowns: readonly string[] | undefined): ToolEnvelope<never> | undefined {
  const bad = unknowns?.find((u) => !/^\s*(?:input|data)\s*(?:$|[.[])/.test(u));
  if (bad === undefined) return undefined;
  return err('INVALID_INPUT', `The unknown "${bad}" does not start with input or data.`, {
    hint: `Unknowns are references such as "input.${/^[\w.]+$/.test(bad) ? bad : 'user'}".`,
  });
}

/** The first names of the references a query reads under `data`, up to a few. */
function dataRefsIn(query: string): string[][] {
  const refs: string[][] = [];
  const pattern = /(?<![\w.\]"])data((?:\.[A-Za-z_]\w*|\["(?:[^"\\]|\\.)*"\])+)/g;
  for (const [, tail] of query.matchAll(pattern)) {
    const keys = parseRef(tail!.replace(/^\./, ''));
    if (keys) refs.push(keys);
  }
  return refs.slice(0, 5);
}

async function compileQuery(
  opa: OpaClient,
  args: CompileArgs,
  signal: AbortSignal | undefined,
): Promise<ToolEnvelope<{ result: unknown }>> {
  const { query, unknowns } = args;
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
  const refused = badUnknown(unknowns);
  if (refused) return refused;
  const broken = brokenInput(args.input, 'input');
  if (broken) return broken;
  const given = args.input === undefined ? undefined : coerceJsonArg(args.input);
  const used = unknowns?.length ? unknowns : ['input'];
  const check = checkPartialInput(given, used);
  if (check.wholeInputIgnored) {
    return err('INVALID_INPUT', WHOLE_INPUT_IGNORED, { hint: WHOLE_INPUT_IGNORED_HINT });
  }
  try {
    const body: Record<string, unknown> = { query };
    if (given !== undefined) body['input'] = given;
    body['unknowns'] = used;
    const { result } = await opa.request<{ result: Record<string, unknown> }>({
      method: 'POST',
      path: '/v1/compile',
      body,
      signal,
      accepts: (answer) => isRecord(answer['result']),
    });
    const warnings = overlapWarnings(check.overlaps);
    // An empty result says the query can never hold, which a mistyped rule
    // name gives as well.
    if (Object.keys(result).length === 0) {
      const refs = dataRefsIn(query);
      const policies = refs.length > 0 ? await readPolicies(opa, signal) : undefined;
      for (const ref of refs) {
        const stops = policies && whereItStops(policies, ref);
        if (stops !== undefined) {
          warnings.push(`${stops} Unless data is stored there, that alone makes the query false.`);
        }
      }
    }
    return ok({ result }, [...new Set(warnings)]);
  } catch (e) {
    const failure = mapOpaClientError(e);
    // `authz.allow` reads as a variable called authz.
    const unsafe = /var ([A-Za-z_]\w*) is unsafe/.exec(failure.error?.message ?? '')?.[1];
    if (failure.error?.code === 'INVALID_REGO' && unsafe !== undefined) {
      const name = /^\s*([A-Za-z_][\w.]*)/.exec(query)?.[1];
      if (name !== undefined && (unsafe === '_' || name.split('.')[0] === unsafe)) {
        failure.error.hint = `A rule is addressed as data.<package>.<rule>: try data.${name.includes('.') ? name : `<package>.${name}`}.`;
      }
    }
    return failure;
  }
}

/**
 * The data filter targets of OPA's Compile API, each chosen by an Accept
 * header of the form `application/vnd.opa.<target>+json`. OPA has them from
 * 1.9 on, `lucene.solr` from 1.23.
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
  /** OPA returned no filter: no row matches this input. */
  matchesNothing?: true;
}

interface CompileArgs {
  path?: string | string[] | undefined;
  query?: string | undefined;
  input?: unknown;
  unknowns?: string[] | undefined;
  dialects?: Array<(typeof MULTITARGET_DIALECTS)[number]> | undefined;
  tableMappings?: Record<string, unknown> | undefined;
  maskRule?: string | undefined;
}

interface CompileFilterArgs extends CompileArgs {
  target: (typeof FILTER_TARGETS)[number];
}

/** The answer's filters: the result itself, or one per dialect for `multitarget`. */
function filtersOf(target: string, result: unknown): Array<Record<string, unknown>> {
  const each = target === 'multitarget' && isRecord(result) ? Object.values(result) : [result];
  return each.filter(isRecord);
}

/** Whether a filter lets every row through: "" (SQL), {} (UCAST) or *:* (Lucene). */
function matchesEveryRow(filter: Record<string, unknown>): boolean {
  const { query } = filter;
  return query === '' || query === '*:*' || (isRecord(query) && Object.keys(query).length === 0);
}

const shortJson = (value: unknown): string => {
  const text = JSON.stringify(value);
  return text.length > 120 ? `${text.slice(0, 120)}...` : text;
};

/**
 * OPA filters by any value other than false, so a rule that gives
 * `{"allow": false}` or "denied" comes back as a filter that lets every row
 * through. What the rule says without the rows settles it: a rule that holds
 * whatever the unknowns are is true with none of them given.
 */
async function everyRowProblem(
  opa: OpaClient,
  apiPath: string,
  rule: string,
  input: unknown,
  signal: AbortSignal | undefined,
): Promise<{ error: ToolEnvelope<never> } | { warning?: string }> {
  let value: unknown;
  try {
    const answer = await opa.request<{ result?: unknown }>({
      method: 'POST',
      path: apiPath,
      body: { input: input ?? {} },
      signal,
      accepts: isDataAnswer,
    });
    value = answer.result;
  } catch (e) {
    const failure = mapOpaClientError(e);
    if (failure.error?.code === 'EVAL_ERROR' || failure.error?.code === 'CANCELLED') {
      return { error: failure };
    }
    return {
      warning: `This filter lets every row through, and whether ${rule} is really true could not be checked: ${failure.error?.message}`,
    };
  }
  if (value === true) return {};
  return {
    error: err(
      'EVAL_ERROR',
      `OPA returned a filter that lets every row through, but ${rule} is ${value === undefined ? 'undefined' : shortJson(value)} for this input, not true.`,
      {
        hint: 'OPA filters by every value except false. Point `path` at a rule that is true for the rows to keep and has no other value.',
      },
    ),
  };
}

/**
 * The spellings of a mask rule to try. OPA takes a full reference in one
 * spelling (`data.filters.masks`; a key in brackets where a dot would do finds
 * nothing) and a name relative to the package of the filter rule. A path
 * without `data.` can be either, so it is sent as given first.
 */
function maskRuleSpellings(given: string): string[] | undefined {
  const parsed = parseOpaDataPath(given);
  if (!parsed.ok) return undefined;
  const full = dataRef(parsed.segments);
  const relative = full.slice('data.'.length);
  return /^\s*\/*(?:v1\/)?data(?![\w-])/.test(given) || !full.startsWith('data.')
    ? [full]
    : parsed.segments.length === 1
      ? [relative]
      : [relative, full];
}

async function compileFilter(
  opa: OpaClient,
  args: CompileFilterArgs,
  signal: AbortSignal | undefined,
): Promise<ToolEnvelope<CompileFilterOutput>> {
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
  const refused = badUnknown(args.unknowns);
  if (refused) return refused;
  const masks = args.maskRule === undefined ? [undefined] : maskRuleSpellings(args.maskRule);
  if (masks === undefined) {
    return err('INVALID_INPUT', `\`maskRule\` is not a reference to a rule: ${args.maskRule}`, {
      hint: 'Write it as data.<package>.<rule>.',
    });
  }

  const broken = brokenInput(args.input, 'input');
  if (broken) return broken;
  const given = args.input === undefined ? undefined : coerceJsonArg(args.input);
  // Without `unknowns` they come from the rule's annotation, which is not
  // read here, so only unknowns named in the call are checked.
  const check = checkPartialInput(given, args.unknowns ?? []);
  if (check.wholeInputIgnored) {
    return err('INVALID_INPUT', WHOLE_INPUT_IGNORED, { hint: WHOLE_INPUT_IGNORED_HINT });
  }
  const warnings = overlapWarnings(check.overlaps);
  const translate = async (maskRule: string | undefined): Promise<unknown> => {
    const options: Record<string, unknown> = {};
    if (args.dialects) options['targetDialects'] = args.dialects;
    if (args.tableMappings) options['targetSQLTableMappings'] = coerceJsonArg(args.tableMappings);
    if (maskRule !== undefined) options['maskRule'] = maskRule;
    const body: Record<string, unknown> = {};
    if (given !== undefined) body['input'] = given;
    if (args.unknowns?.length) body['unknowns'] = args.unknowns;
    if (Object.keys(options).length > 0) body['options'] = options;
    const answer = await opa.request<{ result?: unknown }>({
      method: 'POST',
      path: parsed.apiPath.replace(/^\/v1\/data\//, '/v1/compile/'),
      body,
      headers: { Accept: `application/vnd.opa.${target}+json` },
      signal,
      accepts: isDataAnswer,
    });
    return answer.result;
  };
  const rule = dataRef(parsed.segments);

  try {
    let result: unknown;
    let masked = false;
    for (const maskRule of masks) {
      result = await translate(maskRule);
      masked = filtersOf(target, result).some((f) => f['masks'] !== undefined);
      if (masked || result === undefined) break;
    }

    // A multitarget answer for a filter that matches nothing is an empty
    // result, not a missing one; read as a per-dialect query of undefined, it
    // could pass for the empty SQL query, which matches every row.
    const empty =
      result === undefined ||
      (target === 'multitarget' && isRecord(result) && Object.keys(result).length === 0);
    if (empty) {
      const policies = await readPolicies(opa, signal);
      const stops = policies && whereItStops(policies, parsed.segments);
      if (stops !== undefined) {
        warnings.push(`${stops} A rule that does not exist matches nothing.`);
      } else if (
        !args.unknowns?.length &&
        !policies?.declaringUnknowns.some((pkg) => startsWith(parsed.segments, pkg))
      ) {
        warnings.push(
          'No `unknowns` were given' +
            (policies ? ' and the policy declares none' : ', unless the policy declares them') +
            ', so conditions on the rows searched counted as false. Name the table, e.g. ["input.fruits"].',
        );
      }
      return ok({ target, matchesNothing: true }, warnings);
    }

    if (filtersOf(target, result).some(matchesEveryRow)) {
      const problem = await everyRowProblem(opa, parsed.apiPath, rule, given, signal);
      if ('error' in problem) return problem.error;
      if (problem.warning !== undefined) warnings.push(problem.warning);
    }
    if (args.maskRule !== undefined && !masked) {
      const tried = masks.at(-1)!;
      const policies = /^data[.[]/.test(tried) ? await readPolicies(opa, signal) : undefined;
      const keys = parseOpaDataPath(tried);
      const exists =
        policies && keys.ok ? ruleAt(policies, keys.segments) !== undefined : undefined;
      warnings.push(
        `No masks came back, so no column is masked: ${tried} ${
          exists === undefined
            ? 'has no value for this input, or there is no such rule'
            : exists
              ? 'has no value for this input'
              : 'is in no policy the server lists'
        }.`,
      );
    }
    return ok({ target, result }, warnings);
  } catch (e) {
    return filterFailure(e, target);
  }
}

function filterFailure(
  e: unknown,
  target: (typeof FILTER_TARGETS)[number],
): ToolEnvelope<CompileFilterOutput> {
  if (e instanceof OpaHttpError && e.status === 400) {
    const body = (e.body ?? {}) as { code?: string; message?: string; errors?: unknown[] };
    const errors = Array.isArray(body.errors) ? body.errors : [];
    if (errors.some((x) => (x as { code?: string }).code === 'pe_fragment_error')) {
      return err(
        'EVAL_ERROR',
        `The policy cannot be translated to ${target}: ${errors
          .map((x) => (x as { message?: string }).message)
          .filter(Boolean)
          .join('; ')}`,
        {
          hint: 'Each error names the expression at fault. A data filter takes only part of Rego, and each target translates a different set of built-ins: https://www.openpolicyagent.org/docs/filtering/fragment',
          details: { errors },
        },
      );
    }
    if (/unsupported header/i.test(body.message ?? '')) {
      return err('OPA_VERSION_UNSUPPORTED', `This OPA server has no ${target} target.`, {
        hint:
          target === 'lucene.solr'
            ? 'The Lucene target needs OPA 1.23 or later.'
            : 'Data filter targets need a recent OPA; opa_config names the version the server runs.',
        details: { body: e.body },
      });
    }
  }
  // An OPA without the endpoint answers as Go's router does for any path it
  // does not know.
  if (
    e instanceof OpaHttpError &&
    e.status === 404 &&
    typeof e.body === 'string' &&
    withoutApiPath(e.url ?? '') === undefined
  ) {
    return err('OPA_VERSION_UNSUPPORTED', 'This OPA server has no data filter API.', {
      hint: 'It needs OPA 1.9 or later; opa_config names the version the server runs. If opa_health fails too, OPA_URL is wrong.',
    });
  }
  return mapOpaClientError(e);
}
