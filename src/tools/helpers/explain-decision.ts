/**
 * `rego_explain_decision` -- evaluate a query and return the result, the
 * definitions that gave a value, and the way OPA went as readable lines, one
 * per place in the policy. It answers with the same explanation as
 * `rego_explain_undefined` and adds the walk through the rules that held.
 */
import { z } from 'zod';

import type { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../../config.js';
import { ok } from '../../lib/errors.js';
import { explainQuery, FIRST_RUN, sourcesOf, traceRun } from '../../lib/explain/index.js';
import { firedRules, foldedLines, walk } from '../../lib/explain/walk.js';
import { noSuchRule } from '../../lib/loaded-rules.js';
import { OpaCli } from '../../lib/opa-cli.js';
import { fitPrefix } from '../../lib/output.js';
import { sanitizeInlinePathsDeep, withToolEnvelope } from '../../lib/tool-helpers.js';
import type { ToolEnvelope } from '../../types.js';
import {
  executeEval,
  prepareEval,
  roundedInputWarning,
  runEval,
  SharedEvalInput,
  unreadDocumentsHint,
  withDataPrefixHint,
  withHint,
} from '../evaluation/_shared.js';

export interface RegoExplainDecisionOutput {
  /** The answer in the first line, then each definition of the queried rule. */
  explanation?: string;
  result: unknown;
  errors?: unknown[];
  /** See `RegoEvalOutput.hint`: that there is no such rule, or that nothing was loaded. */
  hint?: string;
  /** Definitions that gave a value, as `data.app.allow (app.rego:7)`, the queried rule's first. */
  rulesFired: string[];
  /** Rules whose value came from their default. */
  defaults?: string[];
  /** Every rule entered, by path. */
  rulesEvaluated: string[];
  /** The evaluation as lines, one per place in the policy however often it ran. */
  trace: string[];
  summary: {
    totalEvents: number;
    enterEvents: number;
    exitEvents: number;
    failEvents: number;
    redoOmitted: number;
  };
  /** Set when the trace was cut from the end to fit the response cap. */
  traceTruncated?: { shown: number; total: number };
  /** What was left out, and why. */
  note?: string;
}

const NO_EVENTS = { totalEvents: 0, enterEvents: 0, exitEvents: 0, failEvents: 0, redoOmitted: 0 };

export function registerRegoExplainDecision(server: McpServer, config: Config): void {
  const opa = new OpaCli(config);

  server.registerTool(
    'rego_explain_decision',
    {
      title: 'Explain Rego decision',
      description:
        'Evaluate a Rego query and show how OPA got to the result: `explanation` (as rego_explain_undefined gives it), the definitions that gave a value (`rulesFired`, with file and line; `defaults` apart), and the evaluation as readable lines, one per place in the policy with counts: `Fail` never held, `Eval` did, `Enter`/`Exit` are the rules. For "why was this denied?" alone, rego_explain_undefined is shorter.',
      inputSchema: z.strictObject(SharedEvalInput),
      annotations: {
        readOnlyHint: false,
        // Runs Rego supplied by the caller; a policy can reach the network through http.send.
        openWorldHint: true,
      },
    },
    async (args, { mcpReq: { signal } }) => {
      return withToolEnvelope<RegoExplainDecisionOutput>(
        config,
        async () => {
          const prepared = prepareEval(config, args, {}, 'rego_explain_decision');
          if (!prepared.ok) return prepared.error;
          const { evalInput } = prepared;
          // OPA takes one of the two ways to treat built-in errors, not both.
          const first = { ...FIRST_RUN, showBuiltinErrors: !evalInput.strictBuiltinErrors };
          const plain = evalInput.partial
            ? await runEval(opa, config, args, {}, signal)
            : await executeEval(opa, { ...evalInput, ...first }, signal);
          if (!plain.ok) {
            const failure = plain as ToolEnvelope<never>;
            return withDataPrefixHint(opa, failure, evalInput, signal);
          }
          const data = plain.data!;

          const explained = evalInput.partial
            ? undefined
            : await explainQuery(config, evalInput, data, signal);
          if (explained?.ok === false) return explained.error;
          let analyzer = explained?.value.analyzer;
          let targets = explained?.value.targets ?? [];
          if (evalInput.partial) {
            // Nothing is decided yet, so there is no decision to explain.
            const run = await traceRun(config, evalInput, data, await sourcesOf(evalInput), signal);
            if (!run.ok) return run.error;
            analyzer = run.value?.analyzer;
            targets = run.value?.targets ?? [];
          }

          const { text, notes = [] } = explained?.value ?? {};
          const count = (op: string): number =>
            analyzer?.trace.lines.filter((l) => l.op === op).length ?? 0;
          const rules = analyzer && firedRules(analyzer, targets);
          const output: RegoExplainDecisionOutput = {
            ...(text ? { explanation: text } : {}),
            result: (
              data.result as Array<{ expressions?: Array<{ value?: unknown }> }> | undefined
            )?.[0]?.expressions?.[0]?.value,
            ...(data.errors === undefined
              ? {}
              : { errors: sanitizeInlinePathsDeep(data.errors.map(withoutStack)) as unknown[] }),
            ...(data.hint !== undefined ? { hint: data.hint } : {}),
            rulesFired: rules?.fired ?? [],
            ...(rules && rules.defaults.length > 0 ? { defaults: rules.defaults } : {}),
            rulesEvaluated: rules?.evaluated ?? [],
            trace: !analyzer ? [] : evalInput.partial ? foldedLines(analyzer) : walk(analyzer),
            summary:
              analyzer === undefined
                ? NO_EVENTS
                : {
                    totalEvents: analyzer.trace.events,
                    enterEvents: count('Enter'),
                    exitEvents: count('Exit'),
                    failEvents: count('Fail'),
                    redoOmitted: analyzer.trace.redos,
                  },
            ...(notes.length > 0 ? { note: notes.join(' ') } : {}),
          };
          // runEval has said these for a partial evaluation.
          if (evalInput.partial) return ok(output, plain.warnings);
          const rounded = roundedInputWarning(args.input, 'input');
          return ok(
            withHint(
              output,
              targets.length === 0 && !data.defined
                ? await noSuchRule(opa, evalInput.query, evalInput, signal)
                : undefined,
              await unreadDocumentsHint(evalInput.inputPath),
            ),
            rounded === undefined ? [] : [rounded],
          );
        },
        {
          // Keep the answer; cut trace lines from the end, then leave out the result.
          shrink: (data, fits) => {
            const cutTo = (base: RegoExplainDecisionOutput) =>
              fitPrefix(
                data.trace,
                (lines) => ({
                  ...base,
                  trace: lines,
                  traceTruncated: { shown: lines.length, total: data.trace.length },
                }),
                fits,
              );
            const note = [data.note, '`result` is left out for its size.']
              .filter(Boolean)
              .join(' ');
            return cutTo(data) ?? cutTo({ ...data, result: undefined, note });
          },
        },
      );
    },
  );
}

/** A built-in error without the stack OPA 1.23 adds, which is as long as the trace. */
function withoutStack(error: unknown): unknown {
  if (typeof error !== 'object' || error === null) return error;
  const { stack_trace, ...rest } = error as { stack_trace?: unknown };
  void stack_trace;
  return rest;
}
