/**
 * Telling "the rule has no value for this input" from "there is no such rule".
 *
 * OPA answers a query for a mistyped package or rule with the same empty
 * result as a rule that did not match, so a check for ways past a policy
 * that asks for the wrong name reads as a policy that lets nothing through.
 */
import type { OpaCli } from './opa-cli.js';
import { keySegment } from './rego-names.js';
import { tryParseJson } from './tool-helpers.js';

/** The policy a query ran against, as the CLI wrapper takes it. */
export interface LoadedPolicy {
  source?: string;
  paths?: string[];
  v0Compatible?: boolean;
  bundle?: boolean;
  ignore?: string[];
}

/**
 * Every rule and function the policy defines, as `['app', 'allow']` for
 * `data.app.allow`, or undefined when they cannot be listed. One process
 * whatever the size: `opa deps` on `data` names them all.
 */
export async function loadedRules(
  opa: OpaCli,
  policy: LoadedPolicy,
  signal?: AbortSignal,
): Promise<string[][] | undefined> {
  if (policy.source === undefined && !policy.paths?.length) return undefined;
  const result = await opa.deps({ ...policy, ref: 'data' }, signal);
  if (result.exitCode !== 0) return undefined;
  const parsed = tryParseJson<{ virtual?: Array<Array<{ value?: unknown }>> }>(result.stdout);
  if (parsed === undefined) return undefined;
  return (parsed.virtual ?? []).map((ref) => ref.slice(1).map((term) => String(term.value)));
}

/** `['app', 'my-pkg', 'allow']` as `data.app["my-pkg"].allow`. */
export function dataRef(segments: readonly string[]): string {
  return `data${segments.map(keySegment).join('')}`;
}

/**
 * The segments of a query that is one plain reference into `data`
 * (`data.a.b`, `data.a["b-c"].d`), up to the first part that is not a fixed
 * name (`data.a.b[_]`), or undefined for any other query.
 */
export function dataQuerySegments(query: string): string[] | undefined {
  let rest = query.trim();
  if (!/^data(?=[.[]|$)/.test(rest)) return undefined;
  rest = rest.slice(4);
  const segments: string[] = [];
  let ground = true;
  while (rest !== '') {
    const dotted = /^\.([A-Za-z_]\w*)/.exec(rest);
    const quoted = dotted ? null : /^\[\s*("(?:[^"\\]|\\.)*"|`[^`]*`)\s*\]/.exec(rest);
    const other = dotted || quoted ? null : /^\[\s*(?:[A-Za-z_]\w*|-?\d+)\s*\]/.exec(rest);
    const part = dotted ?? quoted ?? other;
    if (part === null) return undefined;
    rest = rest.slice(part[0].length);
    if (other) ground = false;
    if (!ground) continue;
    if (dotted) segments.push(dotted[1]!);
    else {
      const raw = quoted![1]!;
      if (raw.startsWith('`')) segments.push(raw.slice(1, -1));
      else {
        try {
          segments.push(JSON.parse(raw) as string);
        } catch {
          return undefined;
        }
      }
    }
  }
  return segments;
}

/** Edits (insert, delete, replace, swap of neighbours) between two names. */
function distance(a: string, b: string): number {
  let before: number[] = [];
  let above = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i++) {
    const row = [i];
    for (let j = 1; j <= b.length; j++) {
      let d = Math.min(
        above[j]! + 1,
        row[j - 1]! + 1,
        above[j - 1]! + (a[i - 1] === b[j - 1] ? 0 : 1),
      );
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        d = Math.min(d, before[j - 2]! + 1);
      }
      row.push(d);
    }
    before = above;
    above = row;
  }
  return above[b.length]!;
}

/** A longer name is no slip of the pen, and comparing it takes the square of its length. */
const MAX_NAME = 300;

/** The names in `among` that `wanted` is most likely a slip for, best first. */
export function closeNames(wanted: string, among: Iterable<string>, limit = 3): string[] {
  if (wanted.length > MAX_NAME) return [];
  const allowed = Math.max(1, Math.floor(wanted.length / 4));
  return [...new Set(among)]
    .filter((name) => Math.abs(name.length - wanted.length) <= allowed)
    .map((name) => ({ name, d: distance(wanted.toLowerCase(), name.toLowerCase()) }))
    .filter(({ d }) => d <= allowed)
    .sort((x, y) => x.d - y.d || (x.name < y.name ? -1 : 1))
    .slice(0, limit)
    .map(({ name }) => name);
}

/** How many rule names a message lists before it counts the rest. */
const LISTED = 12;

/** `data.a (x, y); data.b (z)`, the rules grouped by the path they share. */
export function describeRules(rules: readonly string[][]): string {
  const groups = new Map<string, string[]>();
  for (const rule of rules.slice(0, LISTED)) {
    const parent = dataRef(rule.slice(0, -1));
    groups.set(parent, [...(groups.get(parent) ?? []), rule.at(-1) ?? '']);
  }
  const text = [...groups].map(([parent, names]) => `${parent} (${names.join(', ')})`).join('; ');
  return rules.length > LISTED ? `${text}; and ${rules.length - LISTED} more` : text;
}

/** Is there a rule at, above or below this path? */
export function ruleAt(segments: readonly string[], rules: readonly string[][]): boolean {
  return rules.some((rule) => {
    const shared = Math.min(rule.length, segments.length);
    for (let i = 0; i < shared; i++) if (rule[i] !== segments[i]) return false;
    return true;
  });
}

/**
 * For a query that came back undefined: what to say when it names no rule
 * the policy defines, or undefined when it does, when the query is not a
 * plain reference, or when the rules cannot be listed. Data the policy
 * loaded can be addressed the same way, so the message says that nothing is
 * there rather than that the name is wrong.
 */
export async function noSuchRule(
  opa: OpaCli,
  query: string,
  policy: LoadedPolicy,
  signal?: AbortSignal,
): Promise<string | undefined> {
  const segments = dataQuerySegments(query);
  if (segments === undefined || segments.length === 0) return undefined;
  const rules = await loadedRules(opa, policy, signal);
  if (rules === undefined || ruleAt(segments, rules)) return undefined;
  const asked = dataRef(segments);
  if (rules.length === 0) return `Nothing is defined at ${asked}: the policy has no rules.`;
  // In the right package only the last name can be the slip; compared as whole
  // paths, every short rule name in a long package looks alike.
  const parent = dataRef(segments.slice(0, -1));
  const siblings = rules.filter((rule) => dataRef(rule.slice(0, -1)) === parent);
  const close =
    siblings.length > 0
      ? closeNames(
          segments.at(-1)!,
          siblings.map((rule) => rule.at(-1)!),
        ).map((name) => dataRef([...segments.slice(0, -1), name]))
      : closeNames(asked, rules.map(dataRef));
  return close.length > 0
    ? `Nothing is defined at ${asked}. Did you mean ${close.join(' or ')}?`
    : `Nothing is defined at ${asked}. Loaded: ${describeRules(rules)}.`;
}

/**
 * For a query OPA refused with an unsafe variable: the full name when the
 * query is a rule or package named without `data.` (`authz.allow`, `allow`),
 * or undefined for any other query.
 */
export async function missingDataPrefix(
  opa: OpaCli,
  query: string,
  policy: LoadedPolicy,
  signal?: AbortSignal,
): Promise<string | undefined> {
  const name = query.trim();
  if (!/^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*$/.test(name) || /^(?:data|input)(?:\.|$)/.test(name)) {
    return undefined;
  }
  const rules = (await loadedRules(opa, policy, signal)) ?? [];
  const wanted = name.split('.');
  const matches = rules.filter((rule) =>
    wanted.every((w, i) => rule[rule.length - wanted.length + i] === w),
  );
  const refs = matches.slice(0, 3).map(dataRef);
  return `A rule is addressed as data.<package>.<rule>${refs.length > 0 ? `: try ${refs.join(' or ')}` : ''}.`;
}
