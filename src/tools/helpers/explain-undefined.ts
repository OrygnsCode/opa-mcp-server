/**
 * `rego_explain_undefined` -- why a rule has no value, falls back to its
 * default, or (for a multi-value rule such as `deny contains msg if ...`)
 * comes back empty; and for a rule that has one, which definition gave it and
 * what stopped the others. The work is in `lib/explain-query.ts`.
 */
import type { McpServer } from '@modelcontextprotocol/server';
import { z } from 'zod';

import type { Config } from '../../config.js';
import { err, ok } from '../../lib/errors.js';
import {
  explainQuery,
  FIRST_RUN,
  valuesOf,
  type QueryResult,
  type RuleAnalysis,
} from '../../lib/explain/index.js';
import { noSuchRule } from '../../lib/loaded-rules.js';
import { OpaCli } from '../../lib/opa-cli.js';
import { fitPrefix, type Shrink } from '../../lib/output.js';
import { sanitizeInlineText, withToolEnvelope } from '../../lib/tool-helpers.js';
import type { ToolEnvelope } from '../../types.js';
import {
  executeEval,
  prepareEval,
  roundedInputWarning,
  SharedEvalInput,
  unreadDocumentsHint,
  withDataPrefixHint,
} from '../evaluation/_shared.js';

const HINTS: Record<string, string> = {
  EVAL_ERROR: 'The policy failed while it ran; the error names the rule and line.',
  INVALID_REGO: 'Check for syntax errors or undefined references in the query or policy.',
};

const { query, source, paths, ignore, bundle, input, inputPath, v0Compatible } = SharedEvalInput;
const RegoExplainUndefinedInput = {
  query,
  source,
  paths,
  ignore,
  bundle,
  input,
  inputPath,
  v0Compatible,
};

export interface RegoExplainUndefinedOutput {
  /**
   * The explanation: the answer in the first line, then each definition of
   * the rule with the condition that stopped it and what that comes from.
   */
  summary: string;
  /**
   * Whether the query produced a value.
   *
   * `default` means it produced one only because a `default` rule supplied it:
   * no other definition of the rule matched. `empty` means a multi-value rule
   * (`deny contains msg if ...`) holds no element: none of its definitions
   * matched.
   */
  queryResult: QueryResult;
  /** Present when queryResult is "defined", "default" or "empty". */
  value?: unknown;
  /** Value from the default rule, if one was found. */
  defaultValue?: unknown;
  /** Errors in built-in functions. Each left the condition it is in undefined. */
  builtinErrors?: Array<{ location: string; message: string }>;
  /** Number of non-default rule definitions matched. */
  rulesFound: number;
  /** Per-rule breakdown. */
  rules: RuleAnalysis[];
  /** What was left out of the explanation, and why. */
  note?: string;
  /** Lines the policy wrote with `print()`. */
  printed?: string[];
}

/** Over the response cap, give up the breakdown and then the value, never the summary. */
const shrink: Shrink<RegoExplainUndefinedOutput> = (data, fits) => {
  const note = (text: string): string => [data.note, text].filter(Boolean).join(' ');
  const { value, ...rest } = data;
  void value;
  const withoutConditions = data.rules.map((r) => ({ ...r, conditions: [] }));
  for (const base of [data, { ...rest, note: note('`value` is left out for its size.') }]) {
    const fitted = fitPrefix(
      withoutConditions,
      (rules) => ({
        ...base,
        rules,
        note: [
          base.note,
          `\`rules\` is cut for its size: ${rules.length} of ${data.rules.length}, without conditions.`,
        ]
          .filter(Boolean)
          .join(' '),
      }),
      fits,
    );
    if (fitted !== undefined) return fitted;
  }
  return undefined;
};

export function registerRegoExplainUndefined(server: McpServer, config: Config): void {
  const opa = new OpaCli(config);

  server.registerTool(
    'rego_explain_undefined',
    {
      title: 'Explain why a Rego rule did not match',
      description:
        'Answer "why is this allow false / deny empty / rule undefined?" in one call. Evaluates the ' +
        'query (e.g. "data.authz.allow") and reports, for each definition of the rule (`else` ' +
        'branches included), whether it matched or which condition stopped it, with the values ' +
        'compared, followed through helper rules and functions in any package to the condition at ' +
        'fault. Names missing, null and wrong-type fields and built-in errors. `queryResult` is ' +
        '`default` when only the `default` rule gave the value and `empty` for a set such as `deny` ' +
        'with no element. Read `summary` first.',
      inputSchema: z.strictObject(RegoExplainUndefinedInput),
      annotations: {
        readOnlyHint: false,
        // Runs Rego supplied by the caller; a policy can reach the network through http.send.
        openWorldHint: true,
      },
    },
    async (args, { mcpReq: { signal } }) => {
      return withToolEnvelope<RegoExplainUndefinedOutput>(
        config,
        async () => {
          const prepared = prepareEval(config, args, {}, 'rego_explain_undefined');
          if (!prepared.ok) return prepared.error;
          const { evalInput } = prepared;

          const plain = await executeEval(opa, { ...evalInput, ...FIRST_RUN }, signal);
          if (!plain.ok) {
            const { error } = await withDataPrefixHint(
              opa,
              plain as ToolEnvelope<never>,
              evalInput,
              signal,
            );
            const { code, message, hint, details } = error!;
            return err(code, message, { hint: hint ?? HINTS[code], details });
          }
          const { errors = [], hint, printed } = plain.data!;
          const explained = await explainQuery(config, evalInput, plain.data!, signal);
          if (!explained.ok) return explained.error;
          const { queryResult, text, targets, defaultValue, rules, notes, source, analyzer } =
            explained.value;

          const values = valuesOf(plain.data!);
          let summary = text;
          if (targets.length === 0) {
            const state = queryResult === 'undefined' ? 'is undefined' : 'has a value';
            // Without a trace nobody knows which rules the query reads.
            summary = `${args.query} ${state}${analyzer ? ', and no rule is involved in it' : ''}.`;
            if (queryResult === 'undefined') {
              summary = (await noSuchRule(opa, args.query, evalInput, signal)) ?? summary;
            }
          }
          for (const more of [hint, await unreadDocumentsHint(evalInput.inputPath)]) {
            if (more !== undefined) notes.push(more);
          }
          const rounded = roundedInputWarning(args.input, 'input');
          const builtinErrors = errors.slice(0, 20).map((e) => {
            const { message = '', location } = e as {
              message?: string;
              location?: { file?: string; row?: number };
            };
            return {
              location: source.at(location?.file ?? '', location?.row ?? 0),
              message: sanitizeInlineText(message),
            };
          });
          // One that did not stop a definition, inside a `not` for one, is still news.
          for (const { location, message } of builtinErrors) {
            if (!summary.includes(message))
              summary += `\nBuilt-in error at ${location}: ${message}`;
          }
          const output: RegoExplainUndefinedOutput = {
            summary,
            queryResult,
            ...(queryResult === 'undefined'
              ? {}
              : { value: values.length > 1 ? values : values[0] }),
            ...(defaultValue === undefined ? {} : { defaultValue }),
            ...(builtinErrors.length > 0 ? { builtinErrors } : {}),
            rulesFound: rules.filter((r) => !r.isDefault).length,
            rules,
            ...(notes.length > 0 ? { note: notes.join(' ') } : {}),
            ...(printed === undefined ? {} : { printed }),
          };
          return ok(output, rounded === undefined ? [] : [rounded]);
        },
        { shrink },
      );
    },
  );
}
