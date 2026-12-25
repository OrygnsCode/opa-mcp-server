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
import { ok } from '../../lib/errors.js';
import { parseExactJson } from '../../lib/json-numbers.js';
import { noSuchRule } from '../../lib/loaded-rules.js';
import { OpaCli } from '../../lib/opa-cli.js';
import type { Shrink } from '../../lib/output.js';
import { mapSubprocessFailure, withToolEnvelope } from '../../lib/tool-helpers.js';
import type { ToolEnvelope } from '../../types.js';
import {
  checkPartial,
  evalFailure,
  nothingLoadedHint,
  partialOutcome,
  prepareEval,
  roundedInputWarning,
  SharedEvalInput,
  unreadDocumentsHint,
  withDataPrefixHint,
  withHint,
  type EvalArgs,
  type PartialOutcome,
} from './_shared.js';
import { jsonBytes, shrinkInSteps } from './_shrink.js';

const { partial: _always, ...CompileFields } = SharedEvalInput;

const RegoCompileQueryInput = {
  ...CompileFields,
  // Accepted for callers that pass it, as this tool always did.
  partial: z.boolean().optional().describe('Always on here.'),
  unknowns: z
    .array(z.string())
    .optional()
    .describe('References left unknown, e.g. ["input.region"]. Default ["input"].'),
  ast: z.boolean().optional().describe('Also return the residual as AST, in `partial`.'),
};

export interface RegoCompileQueryOutput {
  /** Whether any input can satisfy the query; see `partialOutcome`. */
  outcome: PartialOutcome;
  /** See `RegoEvalOutput.hint`. */
  hint?: string;
  /**
   * What is left to decide, as Rego: the queries, any of which satisfies the
   * original, and the modules they refer to. Only when `conditional`.
   */
  residual?: string;
  /** Lines of `residual` left out to fit the response cap. */
  residualLinesOmitted?: number;
  /** The residual as AST, on request. */
  partial?: unknown;
  /** Bytes of `partial`, when it was left out to fit the response cap. */
  partialOmitted?: number;
}

/**
 * The queries in what `opa eval --partial --format=source` prints: each under
 * a `# Query N` line, and the modules they refer to under `# Module N` ones.
 * opa prints no comment of the policy's own.
 */
export function residualQueries(source: string): string[] {
  const sections = source.split(/^(?=# (?:Query|Module) \d+$)/m);
  return sections
    .filter((section) => section.startsWith('# Query '))
    .map((section) => section.replace(/^.*(?:\n|$)/, '').trim());
}

const shrinkCompile: Shrink<RegoCompileQueryOutput> = shrinkInSteps<RegoCompileQueryOutput>([
  (data) => ({
    count: data.partial === undefined ? 0 : 1,
    keep: () => {
      const { partial, ...rest } = data;
      return { ...rest, partialOmitted: jsonBytes(partial) };
    },
  }),
  (data) => {
    const lines = data.residual?.split('\n') ?? [];
    return {
      count: lines.length,
      keep: (kept) => ({
        ...data,
        residual: lines.slice(0, kept).join('\n'),
        residualLinesOmitted: lines.length - kept,
      }),
    };
  },
]);

async function compileQuery(
  opa: OpaCli,
  config: Config,
  { ast, ...given }: EvalArgs & { ast?: boolean },
  signal?: AbortSignal,
): Promise<ToolEnvelope<RegoCompileQueryOutput>> {
  const args: EvalArgs = {
    ...given,
    partial: true,
    unknowns: given.unknowns?.length ? given.unknowns : ['input'],
  };
  const prepared = prepareEval(config, args, {}, 'rego_compile_query');
  if (!prepared.ok) return prepared.error;
  const { evalInput } = prepared;
  const partial = checkPartial(args, evalInput);
  if (!partial.ok) return partial.error;

  // The source form alone tells everything but the AST and, when opa refuses
  // the policy, the error codes: those come from a second run in JSON.
  const source = await opa.eval({ ...evalInput, format: 'source' }, signal);
  const sourceFailure = mapSubprocessFailure(source, 'opa');
  if (sourceFailure) return sourceFailure;

  let tree: unknown;
  if (source.exitCode !== 0 || ast === true) {
    const json = await opa.eval(evalInput, signal);
    const jsonFailure = mapSubprocessFailure(json, 'opa');
    if (jsonFailure) return jsonFailure;
    if (source.exitCode !== 0 || json.exitCode !== 0) {
      const failed = json.exitCode !== 0 ? json : source;
      return withDataPrefixHint(opa, evalFailure('opa eval', failed, evalInput), evalInput, signal);
    }
    tree = parseExactJson<{ partial?: unknown }>(json.stdout)?.partial;
  }

  const outcome = partialOutcome(residualQueries(source.stdout.replace(/\r\n/g, '\n')));
  const rounded = roundedInputWarning(args.input, 'input');
  return ok(
    withHint<RegoCompileQueryOutput>(
      {
        outcome,
        ...(outcome === 'conditional' ? { residual: source.stdout.trim() } : {}),
        ...(tree !== undefined ? { partial: tree } : {}),
      },
      outcome === 'never'
        ? (nothingLoadedHint(evalInput) ??
            (await noSuchRule(opa, evalInput.query, evalInput, signal)))
        : undefined,
      await unreadDocumentsHint(evalInput.inputPath),
    ),
    [...partial.warnings, ...(rounded !== undefined ? [rounded] : [])],
  );
}

export function registerRegoCompileQuery(server: McpServer, config: Config): void {
  const opa = new OpaCli(config);

  server.registerTool(
    'rego_compile_query',
    {
      title: 'Partially evaluate a Rego query',
      description:
        'Partially evaluate a query without a server (`opa eval --partial`): substitute what is known and return the rest. `outcome` is `never` (no input satisfies the query), `always`, or `conditional`, and then `residual` is what the unknowns must satisfy, as Rego. By default the whole `input` is unknown, and OPA does not use a value at or under an unknown, so an `input` is refused then; to substitute known fields, name only the unknown ones. SQL, UCAST or Lucene filters: opa_compile_query, which needs an OPA server.',
      inputSchema: z.strictObject(RegoCompileQueryInput),
      annotations: {
        readOnlyHint: false,
        // Partial evaluation saves http.send into the residual rather than calling it, but a
        // residual is one step from an evaluation; open-world to be safe.
        openWorldHint: true,
      },
    },
    async (args, { mcpReq: { signal } }) => {
      return withToolEnvelope<RegoCompileQueryOutput>(
        config,
        () => compileQuery(opa, config, args, signal),
        { shrink: shrinkCompile },
      );
    },
  );
}
