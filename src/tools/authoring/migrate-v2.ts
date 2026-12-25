/**
 * `rego_migrate_v2` -- what changes when a policy adds `import rego.v2`.
 *
 * Adding the import is one line. What it does to a decision is the question,
 * since a rule with a `not` in it can start to match (see lib/rego-v2.ts). So
 * the policy is compared with itself, read as v1 and as v2, on inputs built
 * from what it reads (lib/explore-inputs.ts), with those v2 lets through first.
 */
import { readFile } from 'node:fs/promises';

import { z } from 'zod';

import type { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../../config.js';
import type { Outcome } from '../../lib/eval-inputs.js';
import { exploreInputs, type Effect, type InputDifference } from '../../lib/explore-inputs.js';
import { err, ok } from '../../lib/errors.js';
import { isTestRule, policyShape, verdictOf, type RuleShape } from '../../lib/input-shape.js';
import { brokenInput, coerceJsonArg } from '../../lib/json-coerce.js';
import { dataRef } from '../../lib/loaded-rules.js';
import { mapLimit } from '../../lib/map-limit.js';
import { OpaCli } from '../../lib/opa-cli.js';
import { fitPrefix, type Shrink } from '../../lib/output.js';
import { loadModules } from '../../lib/policy-modules.js';
import { expandRegoPaths } from '../../lib/rego-files.js';
import {
  changingNegations,
  reliesOn,
  withV2Import,
  type FoundNegation,
  type Negation,
} from '../../lib/rego-v2.js';
import { unsettled } from '../../lib/v2-reached.js';
import { replaceFiles } from '../../lib/replace-files.js';
import {
  mapSubprocessFailure,
  sanitizeInlinePathsDeep,
  tryParseJson,
  validatePaths,
  withToolEnvelope,
} from '../../lib/tool-helpers.js';
import type { SpawnResult } from '../../lib/subprocess.js';
import type { ToolEnvelope } from '../../types.js';
import { mentionsPreV1 } from '../_rego-version.js';

/** Rules compared when the call names none. */
const MAX_DECISIONS = 8;
/** The same when no `not` reads differently, only to check that. */
const MAX_CHECKED = 3;
/** Differences shown for each. */
const SHOWN = 3;

const RegoMigrateV2Input = {
  source: z.string().optional().describe('Policy text. Not with `paths`.'),
  paths: z
    .array(z.string())
    .optional()
    .describe('Policy and data files or folders, inside an allowed root. Not with `source`.'),
  queries: z
    .array(z.string())
    .max(20)
    .optional()
    .describe(
      'Rules to compare, such as data.app.allow. Default: those a changed `not` can reach and no other rule uses.',
    ),
  inputs: z
    .array(z.unknown())
    .max(50)
    .optional()
    .describe('Real inputs to start from. Without any, inputs are built from the rules.'),
  write: z
    .boolean()
    .optional()
    .describe(
      'With `paths`: add the import to every file, if everything could be compared and no decision differs.',
    ),
};

export interface V2Difference {
  /** The one change to an input that brings it out: `without input.url: undefined -> true`. */
  change?: string;
  /** `loosened`: v2 lets this input through and v1 does not. */
  effect: Effect;
  input: unknown;
  v1?: unknown;
  v2?: unknown;
  /** Inputs tried that differ through a change to the same field. */
  count: number;
}

export interface V2Decision {
  query: string;
  tried: number;
  differing: number;
  loosened: number;
  /** Where the `not` expressions are that it depends on, from `negations`. */
  through?: string[];
  differences?: V2Difference[];
  /** With no difference in the rule itself: one it uses that does differ, which the rest may hide. */
  behind?: V2Difference & { query: string };
  /** It agrees, and the inputs tried never got to a changed `not` it depends on; see `note`. */
  inconclusive?: true;
  /** Why it was not compared, or what limits the comparison. */
  note?: string;
}

export interface RegoMigrateV2Output {
  summary: string;
  /** Whether the policy compiles with the import. */
  compiles: boolean;
  errors?: unknown[];
  decisions: V2Decision[];
  /** Rules a changed `not` can reach that were left out, over the limit; name them in `queries`. */
  notCompared?: string[];
  /** Every `not` that holds in v2, and does not in v1, when a value inside it is missing. */
  negations: Negation[];
  /** What the import takes: files where it is new, where it replaces rego.v1, and that have it. */
  files: { added: number; replaced: number; present: number };
  /** The changed policy, for `source`. */
  migrated?: string;
  written?: boolean;
}

export function registerRegoMigrateV2(server: McpServer, config: Config): void {
  const opa = new OpaCli(config, { offline: true });

  server.registerTool(
    'rego_migrate_v2',
    {
      title: 'Check a policy against Rego v2',
      description:
        'Say what changes when a policy adds `import rego.v2` (OPA 1.22), which OPA 2.0 makes the default. `not` then also holds when a value inside it is missing, so a rule can start to match: an `allow` to let an empty request through, a `deny` to catch it. The policy is compared with itself on inputs built from what it reads; each difference comes with the smallest input and the field that brings it out, those v2 lets through first. `negations` lists every `not` this concerns. Finding no difference is not a proof. Needs OPA 1.23. For pre-1.0 Rego use rego_migrate_v1 first.',
      inputSchema: z.strictObject(RegoMigrateV2Input),
      annotations: {
        readOnlyHint: false,
        // Runs Rego supplied by the caller, though not what calls http.send.
        openWorldHint: true,
      },
    },
    async ({ source, paths, queries, inputs, write }, { mcpReq: { signal } }) => {
      return withToolEnvelope<RegoMigrateV2Output>(
        config,
        async () => {
          if ((source === undefined) === !paths?.length) {
            return err('INVALID_INPUT', 'Give either `source` or `paths`.');
          }
          if (write && source !== undefined) {
            return err('INVALID_INPUT', '`write` is for `paths`; `migrated` holds the new source.');
          }
          for (const [i, input] of (inputs ?? []).entries()) {
            const refused = brokenInput(input, `inputs[${i}]`);
            if (refused) return refused;
          }
          let resolved: string[] = [];
          if (paths?.length) {
            const v = validatePaths(paths, config, { mustExist: true, write: write === true });
            if (!v.ok) return v.error;
            resolved = v.resolved;
          }
          const policy = source === undefined ? { paths: resolved } : { source };
          const files = await expandRegoPaths(resolved);
          if (source === undefined && files.length === 0) {
            return err('INVALID_INPUT', 'Nothing to migrate: `paths` holds no .rego file.');
          }

          // The policy as it is has to compile before v2 can be blamed for anything.
          const [asV1, asV2] = await Promise.all([
            opa.eval({ ...policy, query: 'true' }, signal),
            opa.eval({ ...policy, query: 'true', compatible: 'v2' }, signal),
          ]);
          const failure = mapSubprocessFailure(asV1, 'opa') ?? mapSubprocessFailure(asV2, 'opa');
          if (failure) return failure;
          if (asV1.exitCode !== 0) return notCompiling(asV1);
          if (/unknown flag|invalid argument "v2"/.test(asV2.stderr)) {
            return err('OPA_VERSION_UNSUPPORTED', 'This opa cannot read a policy as Rego v2.', {
              hint: 'Comparing takes OPA 1.23 or later; mcp_server_info shows the one in use.',
            });
          }

          const loaded = await loadModules(
            opa,
            { ...(source === undefined ? { paths: files } : { source }), locations: true },
            signal,
          );
          if (!loaded.ok) return loaded.error;
          const { modules } = loaded.loaded;
          const shape = policyShape(modules);
          const holders = changingNegations(modules, shape);
          const found = [...holders.values()].flat();
          const negations = found.map(({ at, text }): Negation => ({ at, text }));

          const texts = await Promise.all(
            (source === undefined ? files : [undefined]).map(async (path) => {
              const text = path === undefined ? source! : await readFile(path, 'utf8');
              return { path, text, ...renamed(withV2Import(text)) };
            }),
          );
          const textOf = ({ path }: FoundNegation): string =>
            texts.find((t) => t.path === path)?.text ?? '';
          const edits = { added: 0, replaced: 0, present: 0 };
          for (const { edit } of texts) edits[edit]++;
          const migrated = source === undefined ? {} : { migrated: texts[0]!.to };

          if (asV2.exitCode !== 0) {
            const errors = errorsOf(asV2);
            return ok<RegoMigrateV2Output>({
              summary: `The policy does not compile as Rego v2: ${firstMessage(errors)}`,
              compiles: false,
              errors: sanitizeInlinePathsDeep(errors) as unknown[],
              decisions: [],
              negations,
              files: edits,
              ...migrated,
            });
          }

          const { rules } = shape;
          const entries = entryRules(rules);
          /** Where the changed `not` expressions are that a rule depends on. */
          const through = (rule: RuleShape | undefined): FoundNegation[] =>
            rule === undefined
              ? []
              : [...reliesOn(rule, rules)].flatMap((r) => holders.get(r) ?? []);
          const reached = entries.filter((r) => through(r).length > 0);
          const chosen = reached.length > 0 ? reached : entries.slice(0, MAX_CHECKED);
          const all = queries ?? chosen.map((r) => dataRef(r.path));
          const compared = queries || write ? all : all.slice(0, MAX_DECISIONS);
          const decisions = await mapLimit(compared, (query) => decide(query));
          for (const d of decisions) if ('ok' in d) return d;
          const done = decisions as V2Decision[];
          const differs = done.some((d) => d.differing > 0 || d.behind !== undefined);

          const output: RegoMigrateV2Output = {
            summary: summarize(done, negations, entries.length - reached.length),
            compiles: true,
            decisions: done,
            ...(all.length > compared.length ? { notCompared: all.slice(compared.length) } : {}),
            negations,
            files: edits,
            ...migrated,
          };
          if (!write) return ok(output);
          const changed = texts.flatMap(({ path, text, to, edit }) =>
            path === undefined || edit === 'present' ? [] : [{ path, from: text, to }],
          );
          // A folder may be writable where a file in it is not, such as one in a
          // protected folder below it.
          const each = validatePaths(
            changed.map((c) => c.path),
            config,
            { mustExist: true, write: true },
          );
          if (!each.ok) return each.error;
          const uncompared = done
            .filter((d) => d.tried === 0 || d.inconclusive)
            .map((d) => d.query);
          // A `not` no compared rule depends on: in a function of a library, or
          // in a rule left out of `queries`.
          const seen = new Set(
            compared.flatMap((query) => through(rules.find((r) => dataRef(r.path) === query))),
          );
          const unseen = found.filter((n) => !seen.has(n)).map((n) => n.at);
          const why = differs
            ? 'decisions change. Decide on each difference first, then add the import'
            : uncompared.length > 0
              ? `${uncompared.join(', ')} could not be compared; pass \`inputs\` the rule applies to, or see its \`note\``
              : unseen.length > 0
                ? `no compared rule depends on the \`not\` at ${listed(unseen)}. Load the policies that use it together with this one`
                : undefined;
          if (why !== undefined) {
            return ok({ ...output, written: false }, [`Nothing was written, since ${why}.`]);
          }
          if (signal.aborted) {
            return err('CANCELLED', 'Tool execution was cancelled by the client.');
          }
          return (await replaceFiles(changed)) ?? ok({ ...output, written: true });

          async function decide(query: string): Promise<V2Decision | ToolEnvelope<never>> {
            const explored = await exploreInputs(
              opa,
              {
                a: policy,
                b: { ...policy, compatible: 'v2' },
                shape,
                query,
                inputs: (inputs ?? []).map(coerceJsonArg),
                rank: 'loosened',
                maxDifferences: SHOWN,
              },
              signal,
            );
            const none = { query, tried: 0, differing: 0, loosened: 0 };
            switch (explored.kind) {
              case 'error':
                return explored.error;
              case 'failed':
                return (
                  mapSubprocessFailure(explored.result, 'opa') ?? notCompiling(explored.result)
                );
              case 'unsupported query':
              case 'no such rule':
                return err('INVALID_INPUT', `No rule at ${query}.`, {
                  hint: `Name a rule in full. The policy has: ${entryRules(rules)
                    .slice(0, 12)
                    .map((r) => dataRef(r.path))
                    .join(', ')}.`,
                });
              case 'network':
                return {
                  ...none,
                  note: `Not compared: it calls ${explored.builtin}. Compare it on a few inputs with rego_policy_diff.`,
                };
              case 'explored': {
                const { tried, differing, loosened, differences, behind } = explored.data;
                const { limited, missingData } = explored.data;
                const shown = differences.map(difference);
                const own = through(rules.find((r) => dataRef(r.path) === query));
                const places = own.map((n) => n.at);
                const open =
                  own.length === 0 || differing > 0 || behind !== undefined
                    ? []
                    : await unsettled(
                        opa,
                        policy,
                        { query, negations: own, inputs: explored.data.inputs, textOf },
                        signal,
                      );
                const inconclusive = open.length > 0;
                const at = (isReached: boolean): string[] =>
                  open.filter((u) => u.isReached === isReached).map((u) => u.negation.at);
                const notes = [
                  ...(at(false).length > 0
                    ? [
                        `No input tried made a rule hold with the \`not\` at ${listed(at(false))} in it, so that the answers agree says nothing about it. Pass \`inputs\` that do.`,
                      ]
                    : []),
                  ...(at(true).length > 0
                    ? [
                        `The \`not\` at ${listed(at(true))} reads a decoded value, which was there in every input tried. Pass one without it, such as a token that lacks the claim.`,
                      ]
                    : []),
                  ...(missingData.length > 0
                    ? [`Not loaded: ${missingData.slice(0, 6).join(', ')}.`]
                    : []),
                  ...(limited ? ['The search stopped at its limit of inputs, size or time.'] : []),
                ];
                return {
                  query,
                  tried,
                  differing,
                  loosened,
                  ...(shown.length > 0 || behind !== undefined ? { through: places } : {}),
                  ...(shown.length > 0 ? { differences: shown } : {}),
                  ...(behind === undefined
                    ? {}
                    : { behind: { query: behind.ref, ...difference(behind.difference) } }),
                  ...(inconclusive ? { inconclusive } : {}),
                  ...(notes.length > 0 ? { note: notes.join(' ') } : {}),
                };
              }
            }
          }
        },
        { shrink: keepSummary },
      );
    },
  );
}

const renamed = ({
  text,
  edit,
}: ReturnType<typeof withV2Import>): { to: string; edit: typeof edit } => ({
  to: text,
  edit,
});

/** Rules nobody else uses, which are the ones asked from outside; decisions by name first. */
function entryRules(rules: readonly RuleShape[]): RuleShape[] {
  const used = new Set(
    rules.filter((r) => !isTestRule(r)).flatMap((r) => r.uses.map((u) => JSON.stringify(u))),
  );
  const decides = (r: RuleShape): number => (verdictOf(r.name) === undefined ? 1 : 0);
  // What a test file sets up is nobody's decision.
  const inTests = (r: RuleShape): boolean =>
    r.package.at(-1)?.endsWith('_test') === true ||
    r.clauses.every(({ file }) => file.endsWith('_test.rego'));
  return rules
    .filter(
      (r) =>
        r.kind !== 'function' && !isTestRule(r) && !inTests(r) && !used.has(JSON.stringify(r.path)),
    )
    .sort((a, b) => decides(a) - decides(b));
}

const outcomeText = (o: Outcome): string =>
  o.kind === 'value'
    ? JSON.stringify(o.value)
    : o.kind === 'error'
      ? `error: ${o.message}`
      : o.kind;

function difference(d: InputDifference): V2Difference {
  const [before, after] = [outcomeText(d.a), outcomeText(d.b)];
  const short = before.length + after.length < 120;
  const words = `${before} -> ${after}`;
  return {
    ...(d.change !== undefined ? { change: short ? `${d.change}: ${words}` : d.change } : {}),
    effect: d.effect,
    input: d.input,
    ...(d.change !== undefined && short
      ? {}
      : {
          v1: d.a.kind === 'value' ? d.a.value : before,
          v2: d.b.kind === 'value' ? d.b.value : after,
        }),
    count: d.count,
  };
}

const errorsOf = (result: SpawnResult): unknown[] =>
  tryParseJson<{ errors?: unknown[] }>(result.stdout)?.errors ?? [result.stderr.trim()];

const firstMessage = (errors: readonly unknown[]): string => {
  const first = errors[0];
  if (typeof first === 'string') return first;
  const message = (first as { message?: unknown } | undefined)?.message;
  return typeof message === 'string' ? message : 'see `errors`';
};

function notCompiling(result: SpawnResult): ToolEnvelope<never> {
  const errors = errorsOf(result);
  return err('INVALID_REGO', `The policy does not compile as it is: ${firstMessage(errors)}`, {
    hint: mentionsPreV1(errors)
      ? 'This looks like pre-1.0 Rego. Convert it with rego_migrate_v1 first.'
      : 'Everything in `paths` is compiled together. In a repository with several separate policies, give the folders of one, with the libraries it imports.',
    details: { errors: errors.slice(0, 5), ...(errors.length > 5 ? { total: errors.length } : {}) },
  });
}

const plural = (n: number, one: string, many = `${one}s`): string => `${n} ${n === 1 ? one : many}`;

function summarize(
  decisions: readonly V2Decision[],
  negations: readonly Negation[],
  untouched: number,
): string {
  const changed = decisions.filter((d) => d.differing > 0);
  const compared = decisions.filter((d) => d.tried > 0 && !d.inconclusive);
  const tried = compared.reduce((n, d) => n + d.tried, 0);
  const agreed =
    compared.length === 0
      ? decisions.length === 0
        ? 'The policy has no rule to compare, only functions.'
        : 'Nothing could be compared; see `decisions`.'
      : `${plural(compared.length, 'rule')} compared on ${plural(tried, 'input')} gave the same answers.`;
  if (negations.length === 0) {
    return changed.length === 0
      ? `Adding \`import rego.v2\` should change no decision: no \`not\` in the policy has a value inside it that can be missing. ${agreed}`
      : describe(changed, compared.length);
  }
  const concerned = `${plural(negations.length, '`not` holds', '`not` hold')} in v2, and not in v1, when a value inside is missing; see \`negations\`.${
    untouched > 0 ? ` ${plural(untouched, 'rule does', 'rules do')} not depend on any.` : ''
  }`;
  const hidden = decisions
    .filter((d) => d.behind !== undefined)
    .map((d) => `${d.query} agrees, but ${d.behind!.query}, which it uses, does not.`);
  if (changed.length === 0) {
    const open = decisions.filter((d) => d.inconclusive).map((d) => d.query);
    const unsettled =
      compared.length > 0 && open.length > 0
        ? [`For ${listed(open)} that says nothing yet; see \`decisions\`.`]
        : [];
    const found = compared.length > 0 ? 'No difference found, which is not a proof: ' : '';
    return [`${found}${agreed}`, ...unsettled, ...hidden, concerned].join(' ');
  }
  return [
    describe(changed, compared.length),
    ...hidden,
    `${concerned} To keep today's decision, require the value first, or negate a rule that reads it instead of the expression.`,
  ].join('\n');
}

const listed = (places: readonly string[]): string =>
  places.length > 3 ? `${places.slice(0, 3).join(', ')} and others` : places.join(', ');

function describe(changed: readonly V2Decision[], compared: number): string {
  const lines = changed.map((d) => {
    const opens = d.loosened > 0 ? ' (lets more through)' : '';
    const change = d.differences?.[0]?.change;
    const via = d.through?.length ? `, through the \`not\` at ${listed(d.through)}` : '';
    return `- ${d.query}${opens}${change !== undefined ? `: ${change}` : ''}${via}`;
  });
  return [
    `With \`import rego.v2\`, ${changed.length} of ${plural(compared, 'rule')} compared ${changed.length === 1 ? 'decides' : 'decide'} differently:`,
    ...lines,
  ].join('\n');
}

/** Over the response cap: the verdict first, then fewer negations, then no inputs. */
const keepSummary: Shrink<RegoMigrateV2Output> = (data, fits) => {
  const { migrated: _migrated, ...rest } = data;
  if (fits(rest)) return rest;
  const bare = {
    ...rest,
    decisions: rest.decisions.map((d) => ({
      ...d,
      differences: d.differences?.map(({ change, effect, count }) => ({
        ...(change !== undefined ? { change } : {}),
        effect,
        count,
        input: '(left out for its size)',
      })),
    })),
  };
  return fitPrefix(rest.negations, (negations) => ({ ...bare, negations }), fits);
};
