/**
 * `rego_policy_diff` -- evaluate the same query against two policies and
 * compare the results: on one input, on a list of them, or on inputs it
 * makes up to find one that tells the policies apart (`explore`).
 *
 * Each side accepts either inline source (sourceA / sourceB) or a file /
 * directory path (pathA / pathB). File paths must be within allowed roots.
 */
import { z } from 'zod';

import type { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../../config.js';
import type { ToolEnvelope } from '../../types.js';
import type { SpawnResult } from '../../lib/subprocess.js';
import { evalInputs, type EvalSide, type Outcome } from '../../lib/eval-inputs.js';
import {
  exploreInputs,
  type Effect,
  type Exploration,
  type InputDifference,
} from '../../lib/explore-inputs.js';
import { OpaCli } from '../../lib/opa-cli.js';
import { err, ok } from '../../lib/errors.js';
import { coerceJsonArg } from '../../lib/json-coerce.js';
import { isExactNumber, parseExactJson, parseForComparison } from '../../lib/json-numbers.js';
import { sanitizeInlinePathsDeep } from '../../lib/inline-paths.js';
import { dataQuerySegments, loadedRules, noSuchRule, ruleAt } from '../../lib/loaded-rules.js';
import { fitPrefix, type Shrink } from '../../lib/output.js';
import { PRE_V1_ERRORS } from '../_rego-version.js';
import { pathAsInput, pathAsSource, roundedInputWarning } from '../evaluation/_shared.js';
import {
  inputParseFailure,
  mapSubprocessFailure,
  tryParseJson,
  validateInputFile,
  validatePaths,
  withToolEnvelope,
} from '../../lib/tool-helpers.js';

/** Most inputs one `rego_policy_diff` call compares on. */
const MAX_DIFF_INPUTS = 50;

/** How many inputs are compared at once; each takes two `opa eval` processes. */
const DIFF_CONCURRENCY = 3;

const RegoPolicyDiffInput = {
  sourceA: z.string().optional().describe('Policy A as Rego source. Not with `pathA`.'),
  pathA: z.string().optional().describe('Policy A as a file or folder. Not with `sourceA`.'),
  sourceB: z.string().optional().describe('Policy B as Rego source. Not with `pathB`.'),
  pathB: z.string().optional().describe('Policy B as a file or folder. Not with `sourceB`.'),
  query: z
    .string()
    .min(1)
    .describe('What to evaluate on both, e.g. "data.example.allow" (the same rule in A and B).'),
  input: z.unknown().optional().describe('Input document (JSON).'),
  inputPath: z.string().optional().describe('Input document as a file. Not with `input`.'),
  inputs: z
    .array(z.unknown())
    .min(1)
    .max(MAX_DIFF_INPUTS)
    .optional()
    .describe(
      `Up to ${MAX_DIFF_INPUTS} input documents, in place of \`input\`; the result has one \`batch\` entry each.`,
    ),
  explore: z
    .boolean()
    .optional()
    .describe(
      'Look for an input that tells the policies apart: the inputs given, if any, and ones built from what the policies read, each changed one field at a time. The default when no input is given; `false` compares once, without an input.',
    ),
  dataPaths: z
    .array(z.string())
    .optional()
    .describe('Data or policy files or folders loaded for both sides.'),
  v0CompatibleA: z
    .boolean()
    .optional()
    .describe('Read policy A as pre-1.0 Rego, for instance to compare it with its migrated copy.'),
  v0CompatibleB: z.boolean().optional().describe('Read policy B as pre-1.0 Rego.'),
};

/** Raw value extracted from one side of an OPA eval result. */
type ResultValue = unknown;

/** What differs between two results. */
export interface ResultChanges {
  /**
   * Dot/bracket paths that differ. Empty when the results are equal, "." for
   * the result as a whole.
   */
  changedPaths: string[];
  /** For a result that is a set, such as `deny`: members only B has, and only A has. */
  added?: unknown[];
  removed?: unknown[];
  /** The same for sets inside the result. */
  sets?: Array<{ path: string; added: unknown[]; removed: unknown[] }>;
}

interface SideResults {
  /** Whether each side produced a value; an undefined result is left out of the JSON. */
  definedA: boolean;
  definedB: boolean;
  resultA?: ResultValue;
  resultB?: ResultValue;
  /** The results were left out to keep the response within its size limit. */
  resultsOmitted?: true;
}

export interface RegoPolicyDiffOutput extends SideResults, ResultChanges {
  query: string;
  /** Null when neither side gave a value, so that nothing was compared. */
  equal: boolean | null;
  note?: string;
}

/** One input of a batch: the same result on both sides, two results, or an error. */
export type RegoPolicyDiffBatchEntry =
  | {
      index: number;
      equal: true;
      result?: ResultValue;
      /** Set, to false, when neither side produced a value. */
      definedA?: false;
      definedB?: false;
    }
  | ({ index: number; equal: false } & SideResults & ResultChanges)
  | {
      index: number;
      error: { policy: 'A' | 'B'; code: string; message: string; details?: unknown };
    };

export interface RegoPolicyDiffBatchOutput {
  query: string;
  /**
   * True when every input gave the same result on both sides and none failed;
   * null when neither side gave a value for any of them.
   */
  equal: boolean | null;
  /** Inputs on which the two policies gave different results. */
  differing: number;
  /** Inputs on which a policy failed at runtime. */
  errorCount: number;
  note?: string;
  batch: RegoPolicyDiffBatchEntry[];
}

/** One way the two policies differ, on the smallest input found for it. */
export interface RegoPolicyDiffFinding extends SideResults, Partial<ResultChanges> {
  /** The one change to an input both policies agree on: `without input.x: true -> undefined`. */
  change?: string;
  /** Whether B lets through more than A, less, or answers otherwise, judged by the rule's name. */
  effect: Effect;
  input?: unknown;
  /** Position in the inputs given, when it comes from one of them. */
  from?: number;
  /** The error OPA stopped at in place of a result, such as two values for one rule. */
  errorA?: string;
  errorB?: string;
  /** Inputs tried that show the same difference. */
  count: number;
}

export interface RegoPolicyDiffExploreOutput {
  query: string;
  equal: boolean | null;
  /** Inputs tried on which the policies differ, and on how many of them B lets more through. */
  differing: number;
  loosened: number;
  note: string;
  differences: RegoPolicyDiffFinding[];
  /** A rule behind the query that differs although the query does not. */
  behind?: { query: string; differing: number; difference: RegoPolicyDiffFinding };
  /** Inputs tried, and how many of each kind. */
  tried: number;
  kinds: Record<string, number>;
}

/**
 * Extract the meaningful value from `opa eval --format=json` stdout.
 *
 * - Single result, single expression: returns expressions[0].value
 * - Single result with bindings: the value and the bindings. A query such as
 *   `data.t.r[user] == "admin"` answers true on both sides whoever `user` is;
 *   dropping the binding called two policies granting admin to different
 *   users equal.
 * - Multiple result rows (iteration binding): returns the full result array
 * - Empty result (`{}` or `{"result":[]}`) or parse failure: returns undefined
 *
 * With `forComparison`, numbers are read by their exact value (see
 * json-numbers.ts), for deciding equality, not for display.
 */
export function extractResultValue(stdout: string, forComparison = false): ResultValue {
  const text = stdout.trim();
  if (!text || text === '{}') return undefined;

  const parsed = (forComparison ? parseForComparison(text) : parseExactJson(text)) as
    | {
        result?: Array<{
          expressions?: Array<{ value?: unknown }>;
          bindings?: Record<string, unknown>;
        }>;
      }
    | undefined;
  if (!parsed?.result || parsed.result.length === 0) return undefined;

  if (parsed.result.length === 1) {
    const row = parsed.result[0];
    const exprs = row?.expressions ?? [];
    const value = exprs.length === 1 ? exprs[0]?.value : exprs.map((e) => e?.value);
    const bindings = row?.bindings;
    if (bindings !== undefined && Object.keys(bindings).length > 0) return { value, bindings };
    return value;
  }

  // Multiple result rows from iteration -- return the full result array so
  // the caller can compare the complete set of solutions.
  return parsed.result;
}

/** Where the sets of a result are, as `JSON.stringify` of their keys from the top. */
type SetPlaces = Pick<ReadonlySet<string>, 'has'>;

const NO_SETS: SetPlaces = new Set();
/** Lists compared by their members too, where that says enough. */
const ALL_LISTS: SetPlaces = { has: () => true };

const sameJson = (a: unknown, b: unknown): boolean => JSON.stringify(a) === JSON.stringify(b);

/**
 * Return the set of dot/bracket paths where `a` and `b` differ.
 *
 * Rules:
 * - Identical values (JSON.stringify equal): []
 * - Different types, nulls, or undefined on either side: [path || '.']
 * - Two sets, two arrays with different lengths: [path || '.']
 * - Both arrays, same length: recurse per index using `[i]` notation
 * - Both plain objects: recurse per key using dot notation
 */
export function diffValues(
  a: unknown,
  b: unknown,
  path = '',
  sets: SetPlaces = NO_SETS,
  keys: Array<string | number> = [],
): string[] {
  if (sameJson(a, b)) return [];

  const label = path || '.';
  const isContainer = (v: unknown): v is object =>
    typeof v === 'object' && v !== null && !isExactNumber(v);
  if (!isContainer(a) || !isContainer(b) || Array.isArray(a) !== Array.isArray(b)) return [label];

  if (Array.isArray(a) && Array.isArray(b)) {
    if (a.length !== b.length || sets.has(JSON.stringify(keys))) return [label];
    return a.flatMap((item, i) => diffValues(item, b[i], `${path}[${i}]`, sets, [...keys, i]));
  }

  const objA = a as Record<string, unknown>;
  const objB = b as Record<string, unknown>;
  const names = new Set([...Object.keys(objA), ...Object.keys(objB)]);
  return [...names].flatMap((key) =>
    diffValues(objA[key], objB[key], path ? `${path}.${key}` : key, sets, [...keys, key]),
  );
}

/** One result, as shown and as compared (see `extractResultValue`). */
interface Compared {
  shown: unknown;
  exact: unknown;
}

/**
 * What differs between two results. OPA prints a set as a sorted array, where
 * one new member moves the rest, so a set is told by its members.
 */
export function resultChanges(a: Compared, b: Compared, sets: SetPlaces): ResultChanges {
  const changes: ResultChanges = { changedPaths: diffValues(a.exact, b.exact, '', sets) };
  const visit = (x: Compared, y: Compared, path: string, keys: Array<string | number>): void => {
    if (sameJson(x.exact, y.exact)) return;
    if (Array.isArray(x.exact) && Array.isArray(y.exact)) {
      if (!sets.has(JSON.stringify(keys))) return;
      const only = (own: Compared, other: Compared): unknown[] => {
        const known = new Set((other.exact as unknown[]).map((m) => JSON.stringify(m)));
        return (own.shown as unknown[]).filter(
          (_, i) => !known.has(JSON.stringify((own.exact as unknown[])[i])),
        );
      };
      const difference = { added: only(y, x), removed: only(x, y) };
      if (keys.length === 0) Object.assign(changes, difference);
      else (changes.sets ??= []).push({ path, ...difference });
      return;
    }
    if (typeof x.exact !== 'object' || typeof y.exact !== 'object') return;
    if (x.exact === null || y.exact === null) return;
    const at = (v: Compared, key: string): Compared => ({
      shown: (v.shown as Record<string, unknown>)[key],
      exact: (v.exact as Record<string, unknown>)[key],
    });
    for (const key of Object.keys(x.exact)) {
      visit(at(x, key), at(y, key), path ? `${path}.${key}` : key, [...keys, key]);
    }
  };
  visit(a, b, '', []);
  return changes;
}

/** Whether the query is one reference to a rule or package with no variable in it. */
const namesRule = (query: string): boolean =>
  // Past a variable no further name is read, so the probe is lost.
  dataQuerySegments(`${query.trim()}.q`)?.at(-1) === 'q';

const holdsArray = (v: unknown): boolean =>
  Array.isArray(v) || (typeof v === 'object' && v !== null && Object.values(v).some(holdsArray));

/**
 * Which arrays in the results of `query` are sets, on either side. Only OPA
 * can say, and only for a query that is a reference; where it does not, a set
 * is compared as the array it is printed as.
 */
async function setPlaces(
  opa: OpaCli,
  sides: readonly EvalSide[],
  query: string,
  inputs: readonly unknown[],
  signal: AbortSignal | undefined,
): Promise<SetPlaces> {
  if (!namesRule(query) || inputs.length === 0) return NO_SETS;
  const term = `[p | walk(${query}, [p, member]); is_set(member)]`;
  const found = await Promise.all(
    sides.map((side) => evalInputs(opa, side, { term, inputs }, signal)),
  );
  const places = new Set<string>();
  for (const side of found) {
    for (const outcome of side.ok ? side.data.outcomes : []) {
      if (outcome.kind !== 'value') continue;
      for (const place of outcome.value as unknown[]) places.add(JSON.stringify(place));
    }
  }
  return places;
}

/**
 * One side's eval failed. `opa eval --format=json` reports why on stdout as
 * `{"errors": [...]}`, so that is what the caller needs to see; stderr is
 * usually empty. Runtime errors (`eval_*` codes) are EVAL_ERROR, anything
 * else is the policy or query not compiling.
 */
function sideFailure(
  side: 'A' | 'B',
  result: SpawnResult,
  v0Compatible: boolean | undefined,
): ToolEnvelope<never> {
  // An input file OPA cannot parse fails both sides alike, with no `errors`,
  // which read as policy A not compiling.
  const unparsed = inputParseFailure(result.stderr, result.stdout);
  if (unparsed) return unparsed;
  const parsed = tryParseJson<{ errors?: Array<{ code?: unknown; message?: unknown }> }>(
    result.stdout,
  );
  const errors = Array.isArray(parsed?.errors) ? parsed.errors : [];
  const runtime =
    errors.length > 0 &&
    errors.every((e) => typeof e.code === 'string' && e.code.startsWith('eval_'));
  const preV1 =
    !v0Compatible &&
    errors.some((e) => typeof e.message === 'string' && PRE_V1_ERRORS.test(e.message));
  return err(runtime ? 'EVAL_ERROR' : 'INVALID_REGO', `Policy ${side} failed to evaluate.`, {
    ...(preV1
      ? {
          hint: `Policy ${side} looks like pre-1.0 Rego; set \`v0Compatible${side}\` to read it as v0.`,
        }
      : {}),
    details: sanitizeInlinePathsDeep({
      policy: side,
      exitCode: result.exitCode,
      ...(errors.length > 0 ? { errors } : { stdout: result.stdout.trim() }),
      stderr: result.stderr.trim(),
    }),
  });
}

/** A side's result, both as shown and as compared. */
const compared = (result: SpawnResult): Compared => ({
  shown: extractResultValue(result.stdout),
  exact: extractResultValue(result.stdout, true),
});

const WITHOUT_INPUT =
  'Compared once, without an input. Pass `inputs` to compare the policies on what they decide about.';

const NOTHING_COMPARED =
  'Neither policy gives a value, so nothing was compared. Give an input the rule applies to, or set `explore`.';

/** Keep the verdict and what differs, and give up the results behind it. */
const shrink: Shrink<
  RegoPolicyDiffOutput | RegoPolicyDiffBatchOutput | RegoPolicyDiffExploreOutput
> = (data, fits) => {
  if ('differences' in data) {
    const listed = (differences: RegoPolicyDiffFinding[]): RegoPolicyDiffExploreOutput => ({
      ...data,
      behind: undefined,
      differences,
    });
    const whole = fitPrefix(data.differences, listed, fits);
    if (whole !== undefined && whole.differences.length > 0) return whole;
    const bare = data.differences.map(({ resultA: _a, resultB: _b, ...d }) => ({
      ...d,
      resultsOmitted: true as const,
    }));
    return fitPrefix(bare, listed, fits);
  }
  if (!('batch' in data)) {
    const { resultA: _a, resultB: _b, ...bare } = data;
    const cut = { ...bare, resultsOmitted: true as const };
    if (fits(cut)) return cut;
    return fitPrefix(
      data.changedPaths,
      (changedPaths) => ({
        ...cut,
        changedPaths,
        added: undefined,
        removed: undefined,
        sets: undefined,
      }),
      fits,
    );
  }
  // What agrees goes first: `equal`, `differing` and the entries that differ
  // are the answer.
  const withoutEqual = data.batch.map((e) =>
    'equal' in e && e.equal ? { index: e.index, equal: true as const } : e,
  );
  if (fits({ ...data, batch: withoutEqual })) return { ...data, batch: withoutEqual };
  const differing = withoutEqual.filter((e) => !('equal' in e && e.equal));
  const note = 'Only the inputs that differ or failed are listed, to fit the response limit.';
  const listed = (batch: RegoPolicyDiffBatchEntry[]): RegoPolicyDiffBatchOutput => ({
    ...data,
    note: batch.length < differing.length ? `${note} Of those, the first ${batch.length}.` : note,
    batch,
  });
  if (fits(listed(differing))) return listed(differing);
  const bare = differing.map((e) => {
    if (!('equal' in e)) return e;
    const { resultA: _a, resultB: _b, ...rest } = e as RegoPolicyDiffBatchEntry & SideResults;
    return { ...rest, resultsOmitted: true as const } as RegoPolicyDiffBatchEntry;
  });
  return fitPrefix(bare, listed, fits);
};

/** A difference as the tool reports it. */
function finding(d: InputDifference): RegoPolicyDiffFinding {
  const side = (o: Outcome): { shown: unknown; exact: unknown } =>
    o.kind === 'value'
      ? { shown: o.value, exact: JSON.parse(o.key) as unknown }
      : { shown: undefined, exact: undefined };
  const text = (o: Outcome): string => {
    if (o.kind !== 'value') return o.kind;
    const json = JSON.stringify(o.value);
    return json.length > 60 ? '...' : json;
  };
  const [a, b] = [side(d.a), side(d.b)];
  const isBig = typeof a.exact === 'object' && typeof b.exact === 'object';
  // For a yes or no the change says it all; for a set or a package, what is in it.
  const changes = isBig ? resultChanges(a, b, ALL_LISTS) : {};
  return {
    ...(d.change !== undefined
      ? { change: isBig ? d.change : `${d.change}: ${text(d.a)} -> ${text(d.b)}` }
      : {}),
    effect: d.effect,
    input: d.input,
    ...(d.from !== undefined ? { from: d.from } : {}),
    definedA: d.a.kind === 'value',
    definedB: d.b.kind === 'value',
    ...(d.a.kind === 'error' ? { errorA: d.a.message } : {}),
    ...(d.b.kind === 'error' ? { errorB: d.b.message } : {}),
    resultA: a.shown,
    resultB: b.shown,
    ...changes,
    count: d.count,
  };
}

/** What a search found and what it did not look at, in a few sentences. */
function exploreNote(found: Exploration): string {
  const notes: string[] = [];
  if (!found.definedA && !found.definedB) {
    notes.push(
      `Neither policy gives a value for any of the ${found.tried} inputs tried, so nothing was compared. Pass an input the rule applies to.`,
    );
  } else if (found.differing === 0) {
    notes.push(
      `No difference on ${found.tried} inputs. That is not a proof: they are ${
        found.kinds['given'] === undefined ? '' : 'yours and '
      }ones built from the fields and constants the policies use, one change at a time.`,
    );
  } else {
    notes.push(
      `The policies differ on ${found.differing} of ${found.tried} inputs tried; \`differences\` has the smallest per cause.`,
    );
  }
  if (found.behind !== undefined) {
    notes.push(
      `But ${found.behind.ref}, which the query relies on, does differ (\`behind\`): something else in the inputs may hide it.`,
    );
  }
  for (const [has, side] of [
    [found.ruleInA, 'A'],
    [found.ruleInB, 'B'],
  ] as const) {
    if (!has) notes.push(`Policy ${side} defines no rule at ${found.ref}.`);
  }
  if (found.missingData.length > 0) {
    notes.push(
      `Not loaded: ${found.missingData.slice(0, 6).join(', ')}. Rules that need it cannot hold; pass \`dataPaths\`.`,
    );
  }
  if (found.limited) notes.push('More inputs were possible than the limit allows.');
  if (found.notEvaluated > 0) {
    notes.push(
      `${found.notEvaluated} inputs were not evaluated: the policies raise too many errors.`,
    );
  }
  if (found.chance.length > 0) {
    notes.push(`The policies call ${found.chance.join(', ')}, so a difference may be chance.`);
  }
  return notes.join(' ');
}

interface Side {
  name: 'A' | 'B';
  eval: EvalSide;
}

export function registerRegoPolicyDiff(server: McpServer, config: Config): void {
  const opa = new OpaCli(config);
  const offline = new OpaCli(config, { offline: true });

  server.registerTool(
    'rego_policy_diff',
    {
      title: 'Diff two Rego policies',
      description:
        'Compare two versions of a policy, for instance before and after a refactor or migration: evaluate one query on both and get `equal`, both results and what differs (`changedPaths`; for a set such as deny, `added` and `removed`). Give an `input`, many `inputs`, or `explore: true`, which looks for inputs that tell the two apart and returns the smallest with the one change that matters, such as `without input.suspended: true -> undefined`, and whether B lets more through (`effect`). Without any input it does that by itself. Finding no difference is not a proof.',
      inputSchema: z.strictObject(RegoPolicyDiffInput),
      annotations: {
        readOnlyHint: false,
        // Runs Rego supplied by the caller; a policy can reach the network through http.send.
        openWorldHint: true,
      },
    },
    async (args, { mcpReq: { signal } }) => {
      const { query, input, inputPath, inputs, explore, v0CompatibleA, v0CompatibleB } = args;

      /**
       * Why neither side, or one of them, has a value: no such rule. An error
       * when that is so on both sides, which is a slip in the query; a note
       * when one policy has the rule and the other does not.
       */
      const absentRule = async (
        a: Side,
        b: Side,
        definedA: boolean,
        definedB: boolean,
      ): Promise<{ error?: ToolEnvelope<never>; note?: string }> => {
        const segments = dataQuerySegments(query);
        if ((definedA && definedB) || !segments?.length) return {};
        const absent = async (side: Side, defined: boolean): Promise<boolean> => {
          if (defined) return false;
          const rules = await loadedRules(opa, side.eval, signal);
          return rules !== undefined && !ruleAt(segments, rules);
        };
        const [notInA, notInB] = await Promise.all([absent(a, definedA), absent(b, definedB)]);
        if (notInA && notInB) return { error: await noRuleError(a) };
        if (!notInA && !notInB) return {};
        const side = notInA ? a : b;
        const why = await noSuchRule(opa, query, side.eval, signal);
        return { note: `Policy ${side.name} does not define the rule. ${why ?? ''}`.trim() };
      };
      const noRuleError = async (a: Side): Promise<ToolEnvelope<never>> => {
        const why = await noSuchRule(opa, query, a.eval, signal);
        return err('INVALID_INPUT', `Neither policy defines ${query}, so nothing was compared.`, {
          ...(why !== undefined ? { hint: `In policy A: ${why}` } : {}),
        });
      };

      /** Both sides on every input; a compile error or a lost binary ends the call. */
      const diffBatch = async (
        docs: unknown[],
        a: Side,
        b: Side,
      ): Promise<ToolEnvelope<RegoPolicyDiffBatchOutput>> => {
        const batch = new Array<RegoPolicyDiffBatchEntry>(docs.length);
        const differing = new Map<number, { a: Compared; b: Compared }>();
        const defined = { a: false, b: false };
        let fatal: ToolEnvelope<never> | undefined;
        let next = 0;
        const worker = async (): Promise<void> => {
          while (fatal === undefined && next < docs.length) {
            const index = next++;
            const results = await Promise.all(
              [a, b].map((side) => opa.eval({ ...side.eval, query, input: docs[index] }, signal)),
            );
            for (const [i, side] of [a, b].entries()) {
              const result = results[i]!;
              const lost = mapSubprocessFailure(result, 'opa');
              if (lost) {
                fatal ??= lost;
                return;
              }
              if (result.exitCode !== 0) {
                const { error } = sideFailure(side.name, result, side.eval.v0Compatible);
                // A policy that does not compile fails alike for every input.
                if (error!.code !== 'EVAL_ERROR') {
                  fatal ??= { ok: false, error };
                  return;
                }
                const { code, message, details } = error!;
                batch[index] ??= { index, error: { policy: side.name, code, message, details } };
              }
            }
            if (batch[index] !== undefined) continue;
            const [onA, onB] = results.map(compared) as [Compared, Compared];
            const definedA = onA.shown !== undefined;
            const definedB = onB.shown !== undefined;
            defined.a ||= definedA;
            defined.b ||= definedB;
            if (sameJson(onA.exact, onB.exact)) {
              batch[index] = definedA
                ? { index, equal: true, result: onA.shown }
                : { index, equal: true, definedA: false, definedB: false };
            } else differing.set(index, { a: onA, b: onB });
          }
        };
        await Promise.all(
          Array.from({ length: Math.min(DIFF_CONCURRENCY, docs.length) }, () => worker()),
        );
        if (fatal !== undefined) return fatal;

        const withLists = [...differing].filter(([, r]) => holdsArray(r.a.exact));
        const sets = await setPlaces(
          opa,
          [a.eval, b.eval],
          query,
          withLists.map(([index]) => coerceJsonArg(docs[index])),
          signal,
        );
        for (const [index, r] of differing) {
          batch[index] = {
            index,
            equal: false,
            definedA: r.a.shown !== undefined,
            definedB: r.b.shown !== undefined,
            resultA: r.a.shown,
            resultB: r.b.shown,
            ...resultChanges(r.a, r.b, sets),
          };
        }
        const errorCount = batch.filter((e) => 'error' in e).length;
        const nothing = !defined.a && !defined.b && errorCount === 0;
        const { error, note } =
          errorCount === 0 ? await absentRule(a, b, defined.a, defined.b) : {};
        if (error) return error;
        const said = note ?? (nothing ? NOTHING_COMPARED : undefined);
        return ok<RegoPolicyDiffBatchOutput>({
          query,
          equal: nothing ? null : differing.size === 0 && errorCount === 0,
          differing: differing.size,
          errorCount,
          ...(said !== undefined ? { note: said } : {}),
          batch,
        });
      };

      const diffOnce = async (
        a: Side,
        b: Side,
        given: { input?: unknown; inputPath?: string },
        remark?: string,
      ): Promise<ToolEnvelope<RegoPolicyDiffOutput>> => {
        const results = await Promise.all(
          [a, b].map((side) => opa.eval({ ...side.eval, ...given, query }, signal)),
        );
        for (const [i, side] of [a, b].entries()) {
          const result = results[i]!;
          const lost = mapSubprocessFailure(result, 'opa');
          if (lost) return lost;
          if (result.exitCode !== 0) return sideFailure(side.name, result, side.eval.v0Compatible);
        }
        const [onA, onB] = results.map(compared) as [Compared, Compared];
        const definedA = onA.shown !== undefined;
        const definedB = onB.shown !== undefined;
        const { error, note } = await absentRule(a, b, definedA, definedB);
        if (error) return error;

        const equal = sameJson(onA.exact, onB.exact);
        let sets = NO_SETS;
        if (!equal && holdsArray(onA.exact) && holdsArray(onB.exact)) {
          const read =
            given.inputPath === undefined
              ? { document: coerceJsonArg(given.input) }
              : await readInput(given.inputPath);
          if ('document' in read) {
            sets = await setPlaces(opa, [a.eval, b.eval], query, [read.document], signal);
          }
        }
        const nothing = !definedA && !definedB;
        const said = note ?? (nothing ? NOTHING_COMPARED : remark);
        return ok<RegoPolicyDiffOutput>({
          query,
          equal: nothing ? null : equal,
          definedA,
          definedB,
          resultA: onA.shown,
          resultB: onB.shown,
          ...resultChanges(onA, onB, sets),
          ...(said !== undefined ? { note: said } : {}),
        });
      };

      /** An input file as OPA reads it, YAML included. */
      const readInput = async (path: string): Promise<{ document: unknown } | SpawnResult> => {
        const result = await opa.eval({ query: 'input', inputPath: path }, signal);
        return result.exitCode === 0 ? { document: extractResultValue(result.stdout) } : result;
      };

      const diffExplored = async (
        a: Side,
        b: Side,
        docs: unknown[],
        once?: (remark?: string) => Promise<ToolEnvelope<RegoPolicyDiffOutput>>,
      ): Promise<ToolEnvelope<RegoPolicyDiffExploreOutput | RegoPolicyDiffOutput>> => {
        const explored = await exploreInputs(
          offline,
          { a: a.eval, b: b.eval, query, inputs: docs.map(coerceJsonArg) },
          signal,
        );
        if (once !== undefined) {
          if (explored.kind === 'unsupported query' || explored.kind === 'network') {
            return once(WITHOUT_INPUT);
          }
          // The rules read no input, so one evaluation says it all.
          if (explored.kind === 'explored' && explored.data.tried === 1) {
            if (explored.data.missingData.length === 0) return once();
          }
        }
        switch (explored.kind) {
          case 'error':
            return explored.error;
          case 'failed': {
            const side = explored.side === 'A' ? a : b;
            return (
              mapSubprocessFailure(explored.result, 'opa') ??
              sideFailure(side.name, explored.result, side.eval.v0Compatible)
            );
          }
          case 'unsupported query':
            return err('INVALID_INPUT', '`explore` compares one rule or package at a time.', {
              hint: 'Give the query as a full name, such as data.app.allow, or compare on `inputs`.',
            });
          case 'network':
            return err(
              'INVALID_INPUT',
              `The rules behind the query call ${explored.builtin}, which \`explore\` would do once for each of up to 2000 inputs.`,
              { hint: 'Compare on a few `inputs` instead.' },
            );
          case 'no such rule':
            return noRuleError(a);
          case 'explored': {
            const { data } = explored;
            const { behind } = data;
            const nothing = !data.definedA && !data.definedB;
            return ok<RegoPolicyDiffExploreOutput>({
              query,
              equal: nothing ? null : data.differing === 0,
              differing: data.differing,
              loosened: data.loosened,
              note: exploreNote(data),
              differences: data.differences.map(finding),
              ...(behind !== undefined
                ? {
                    behind: {
                      query: behind.ref,
                      differing: behind.differing,
                      difference: finding(behind.difference),
                    },
                  }
                : {}),
              tried: data.tried,
              kinds: data.kinds,
            });
          }
        }
      };

      return withToolEnvelope<
        RegoPolicyDiffOutput | RegoPolicyDiffBatchOutput | RegoPolicyDiffExploreOutput
      >(
        config,
        async () => {
          // ── Input validation ──────────────────────────────────────────────
          if (input !== undefined && inputPath !== undefined) {
            return err('INVALID_INPUT', 'Provide either input or inputPath, not both.');
          }
          if (inputs !== undefined && (input !== undefined || inputPath !== undefined)) {
            return err('INVALID_INPUT', 'Provide `inputs` or `input`/`inputPath`, not both.');
          }
          let dataPaths: string[] = [];
          if (args.dataPaths !== undefined && args.dataPaths.length > 0) {
            const v = validatePaths(args.dataPaths, config, { mustExist: true });
            if (!v.ok) return v.error;
            dataPaths = v.resolved;
          }

          const side = (
            name: 'A' | 'B',
            source: string | undefined,
            path: string | undefined,
            v0Compatible: boolean | undefined,
          ): Side | ToolEnvelope<never> => {
            if (source === undefined && path === undefined) {
              return err('INVALID_INPUT', `One of source${name} or path${name} is required.`);
            }
            if (source !== undefined && path !== undefined) {
              return err('INVALID_INPUT', `Provide either source${name} or path${name}, not both.`);
            }
            const named = pathAsSource(source, `source${name}`)?.error;
            if (named) {
              return err(named.code, named.message, { hint: `Pass the file as \`path${name}\`.` });
            }
            const v0 = v0Compatible === true ? { v0Compatible } : {};
            if (source !== undefined) return { name, eval: { source, paths: dataPaths, ...v0 } };
            const v = validatePaths([path!], config, { mustExist: true });
            if (!v.ok) return v.error;
            return { name, eval: { paths: [...dataPaths, ...v.resolved], ...v0 } };
          };
          const a = side('A', args.sourceA, args.pathA, v0CompatibleA);
          if ('ok' in a) return a;
          const b = side('B', args.sourceB, args.pathB, v0CompatibleB);
          if ('ok' in b) return b;

          let file: string | undefined;
          if (inputPath !== undefined) {
            const v = validateInputFile(inputPath, config);
            if (!v.ok) return v.error;
            file = v.resolved;
          }

          const given: Array<[name: string, document: unknown]> = [
            ...(input !== undefined ? [['input', input] as [string, unknown]] : []),
            ...(inputs ?? []).map((doc, i): [string, unknown] => [`inputs[${i}]`, doc]),
          ];
          for (const [name, document] of given) {
            const refused = pathAsInput(document, name, query, config);
            if (refused) return refused;
          }
          const [rounded] = given.flatMap(([name, doc]) => roundedInputWarning(doc, name) ?? []);
          const warned = <T>(envelope: ToolEnvelope<T>): ToolEnvelope<T> =>
            envelope.ok && rounded !== undefined
              ? { ...envelope, warnings: [...(envelope.warnings ?? []), rounded] }
              : envelope;

          if (explore === true) {
            let docs = inputs ?? (input === undefined ? [] : [input]);
            if (file !== undefined) {
              const read = await readInput(file);
              if (!('document' in read)) {
                return (
                  mapSubprocessFailure(read, 'opa') ??
                  inputParseFailure(read.stderr, read.stdout) ??
                  err('INVALID_INPUT', 'opa could not read the input file.', {
                    details: { stderr: read.stderr.trim() },
                  })
                );
              }
              docs = [read.document];
            }
            return warned(await diffExplored(a, b, docs));
          }
          if (inputs !== undefined) return warned(await diffBatch(inputs, a, b));
          if (input === undefined && file === undefined) {
            const once = (remark?: string) => diffOnce(a, b, {}, remark);
            return explore === false ? once(WITHOUT_INPUT) : diffExplored(a, b, [], once);
          }
          const one = {
            ...(input !== undefined ? { input } : {}),
            ...(file !== undefined ? { inputPath: file } : {}),
          };
          return warned(await diffOnce(a, b, one));
        },
        { shrink },
      );
    },
  );
}
