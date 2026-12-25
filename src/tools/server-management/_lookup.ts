/**
 * What a running OPA holds at a path, asked to explain an answer that has no
 * value: a mistyped package and a rule that did not match read the same.
 *
 * Every lookup here is one request with the caller's own token, made only
 * after OPA has answered, under a time limit of its own. When it fails, the
 * answer goes out without the explanation.
 */
import { isRecord, OpaAuthError, OpaHttpError, type OpaClient } from '../../lib/opa-client.js';
import { arrayIndex, dataRef, OPA_DATA_ROOT } from './_paths.js';

const LOOKUP_TIMEOUT_MS = 2_000;

/** Names listed in an explanation before it says how many more there are. */
const MAX_NAMES = 10;

/** Deepest path whose levels are asked for one by one. */
const MAX_LEVELS = 32;

/** The keys `/v1/data` and `/v1/query` answer with; an empty object is an answer too. */
const ANSWER_KEYS = [
  'result',
  'warning',
  'decision_id',
  'provenance',
  'metrics',
  'explanation',
  'rule_labels',
];

/** Whether a document is one the Data, Query or Compile API could have sent. */
export function isDataAnswer(body: Record<string, unknown>): boolean {
  const keys = Object.keys(body);
  return keys.length === 0 || keys.some((k) => ANSWER_KEYS.includes(k));
}

function limited(signal: AbortSignal | undefined): AbortSignal {
  const limit = AbortSignal.timeout(LOOKUP_TIMEOUT_MS);
  return signal ? AbortSignal.any([signal, limit]) : limit;
}

interface Definition {
  /** The keys below `data`, up to the first variable of the rule's name. */
  path: string[];
  isRule: boolean;
}

export interface ServerPolicies {
  definitions: Definition[];
  /** Packages with a `compile` annotation that declares unknowns. */
  declaringUnknowns: string[][];
}

interface AstTerm {
  type?: unknown;
  value?: unknown;
}

/** What is read of a policy as `GET /v1/policies` lists it. */
interface Module {
  ast: {
    package: { path: AstTerm[] };
    rules?: Array<{ head: { name?: string; ref?: AstTerm[] } }>;
    annotations?: Array<{ compile?: { unknowns?: unknown } }>;
  };
}

/** The leading constant keys of a reference, after its root. */
function constantKeys(terms: AstTerm[]): string[] {
  const keys: string[] = [];
  for (const { type, value } of terms) {
    if (type !== 'string' && type !== 'number') break;
    keys.push(String(value));
  }
  return keys;
}

/** The packages and rules of every policy the server lists, or undefined when it does not say. */
export async function readPolicies(
  opa: OpaClient,
  signal: AbortSignal | undefined,
): Promise<ServerPolicies | undefined> {
  try {
    const { result } = await opa.request<{ result: Module[] }>({
      method: 'GET',
      path: '/v1/policies',
      signal: limited(signal),
      accepts: (body) => Array.isArray(body['result']),
    });
    return definitionsIn(result);
  } catch {
    // Refused, slow, or a list this cannot read. Half of one would call a
    // rule missing that is there.
    return undefined;
  }
}

/** Throws when a module comes without its AST. */
function definitionsIn(modules: Module[]): ServerPolicies {
  const definitions: Definition[] = [];
  const declaringUnknowns: string[][] = [];
  for (const { ast } of modules) {
    const base = constantKeys(ast.package.path.slice(1));
    definitions.push({ path: base, isRule: false });
    for (const { head } of ast.rules ?? []) {
      // Before OPA 0.46 a rule had a name and no reference.
      const ref = head.ref ?? [{ value: head.name }];
      definitions.push({
        path: [...base, String(ref[0]?.value), ...constantKeys(ref.slice(1))],
        isRule: true,
      });
    }
    if (ast.annotations?.some((a) => a.compile?.unknowns !== undefined)) {
      declaringUnknowns.push(base);
    }
  }
  return { definitions, declaringUnknowns };
}

export function startsWith(keys: readonly string[], prefix: readonly string[]): boolean {
  return prefix.length <= keys.length && prefix.every((k, i) => k === keys[i]);
}

function sharedLength(a: readonly string[], b: readonly string[]): number {
  let n = 0;
  while (n < a.length && n < b.length && a[n] === b[n]) n++;
  return n;
}

/** The names a reader most likely meant first: those that begin and end alike. */
function nearest(names: string[], wanted: string): string {
  const likeness = (name: string): number =>
    sharedLength([...name], [...wanted]) + sharedLength([...name].reverse(), [...wanted].reverse());
  const sorted = [...new Set(names)].sort(
    (a, b) => likeness(b) - likeness(a) || (a < b ? -1 : a > b ? 1 : 0),
  );
  const more = sorted.length - MAX_NAMES;
  return sorted.slice(0, MAX_NAMES).join(', ') + (more > 0 ? ` and ${more} more` : '');
}

/** The rule at or above a path, when the policies define one. */
export function ruleAt(policies: ServerPolicies, keys: readonly string[]): Definition | undefined {
  return policies.definitions.find((d) => d.isRule && startsWith(keys, d.path));
}

/**
 * Where a path stops existing among the server's policies, naming what is
 * there instead. Undefined when a rule or a package is at the path.
 */
export function whereItStops(
  policies: ServerPolicies,
  keys: readonly string[],
): string | undefined {
  if (ruleAt(policies, keys)) return undefined;
  // From 1.23.3 on OPA leaves protected packages, `system` by default, out of
  // its list. That is also why the text speaks of the policies listed.
  if (keys[0] === 'system') return undefined;
  if (policies.definitions.length === 0) return 'The server lists no policies.';
  const depth = policies.definitions.reduce((n, d) => Math.max(n, sharedLength(d.path, keys)), 0);
  if (depth === keys.length) return undefined;
  const above = keys.slice(0, depth);
  const names = policies.definitions
    .filter((d) => d.path.length > depth && startsWith(d.path, above))
    .map((d) => d.path[depth]!)
    .filter((name) => !name.startsWith('test_'));
  const listed =
    names.length === 0
      ? ''
      : depth === 0
        ? ` Top-level packages: ${nearest(names, keys[0]!)}.`
        : ` ${dataRef(above)} has: ${nearest(names, keys[depth]!)}.`;
  return `No policy the server lists defines ${dataRef(keys.slice(0, depth + 1))}.${listed}`;
}

/** Why a decision came back without a value, and whether a rule is there at all. */
export async function whyUndefined(
  opa: OpaClient,
  keys: readonly string[],
  inputGiven: boolean,
  signal: AbortSignal | undefined,
): Promise<{ text: string; isRule: boolean } | undefined> {
  const policies = await readPolicies(opa, signal);
  if (policies === undefined) return undefined;
  const rule = ruleAt(policies, keys);
  if (rule === undefined) {
    const text = whereItStops(policies, keys);
    return text === undefined ? undefined : { text, isRule: false };
  }
  const at = rule.path.length === keys.length ? '' : ` at ${dataRef(keys)}`;
  const input = inputGiven ? 'for this input' : 'without an input';
  return {
    text: `${dataRef(rule.path)} is a rule on the server, but it has no value${at} ${input}.`,
    isRule: true,
  };
}

/** Why a read found nothing: how far the path goes, and what is there. */
export async function whyMissing(
  opa: OpaClient,
  keys: readonly string[],
  signal: AbortSignal | undefined,
): Promise<string | undefined> {
  const nothingAt = (path: readonly string[]): string => `Nothing is at ${dataRef(path)}.`;
  if (keys.length === 1) {
    return `${nothingAt(keys)} The path "data" lists the top-level names.`;
  }
  const above = keys.slice(0, Math.min(keys.length - 1, MAX_LEVELS));
  // One comprehension per level, so a level that is missing leaves its own
  // empty and the rest alone. A key that could be an array index is tried as
  // a string and as a number.
  const levels = above.map((_, i) => {
    const variables: string[] = [];
    const ref = above.slice(0, i + 1).map((key, j) => {
      const index = arrayIndex(key);
      if (index === undefined) return `[${JSON.stringify(key)}]`;
      variables.push(`k${j} := [${JSON.stringify(key)}, ${index}][_]; `);
      return `[k${j}]`;
    });
    return `[t | ${variables.join('')}t := type_name(data${ref.join('')})]`;
  });
  let types: string[][];
  try {
    const answer = await opa.request<{ result: Array<{ types: string[][] }> }>({
      method: 'POST',
      path: '/v1/query',
      body: { query: `types := [${levels.join(', ')}]` },
      signal: limited(signal),
      accepts: (body) => Array.isArray(body['result']),
    });
    types = answer.result[0]!.types;
  } catch (e) {
    // OPA knows the type of a rule, and refuses to look below a scalar.
    const errors = e instanceof OpaHttpError && isRecord(e.body) ? e.body['errors'] : undefined;
    const first: unknown = Array.isArray(errors) ? errors[0] : undefined;
    return isRecord(first) && first['code'] === 'rego_type_error'
      ? `Nothing can be there: ${String(first['message'])}.`
      : undefined;
  }
  const reached = types.map((t) => t.length > 0).lastIndexOf(true);
  if (reached === -1) return nothingAt(keys.slice(0, 1));
  const parent = dataRef(keys.slice(0, reached + 1));
  const next = keys[reached + 1]!;
  const type = types[reached]![0]!;
  if (type === 'array') return `${parent} is an array and has no element ${next}.`;
  if (type === 'object' || type === 'set') {
    return `${parent} exists but has no ${JSON.stringify(next)}. If that is a rule that reads input, ask opa_query_decision.`;
  }
  return `${parent} is ${type === 'null' ? type : `a ${type}`}, so there is nothing below it.`;
}

/**
 * The top-level names under `data`. The Query API returns the names alone,
 * where reading the root sends every document; a server or policy that
 * refuses ad hoc queries still answers the latter.
 */
export async function topLevelNames(
  opa: OpaClient,
  signal: AbortSignal | undefined,
): Promise<string[]> {
  let names: string[];
  try {
    const answer = await opa.request<{ result?: Array<{ k?: unknown }> }>({
      method: 'POST',
      path: '/v1/query',
      body: { query: 'data[k] = _' },
      signal,
      accepts: isDataAnswer,
    });
    names = (answer.result ?? []).map((row) => String(row.k));
  } catch (e) {
    const refused =
      e instanceof OpaAuthError || (e instanceof OpaHttpError && [403, 404].includes(e.status));
    if (!refused) throw e;
    const answer = await opa.request<{ result?: Record<string, unknown> }>({
      method: 'GET',
      path: OPA_DATA_ROOT,
      signal,
      accepts: isDataAnswer,
    });
    names = Object.keys(answer.result ?? {});
  }
  return [...new Set(names)].sort();
}
