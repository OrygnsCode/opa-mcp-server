/**
 * `opa fmt` with a check that the policy still says the same.
 *
 * A formatter has lost code before, around comments mostly, and without an
 * error (OPA issues 8765 and 9626, and lib/chained-bodies.ts). So the text is
 * parsed before and after: apart from how a rule assigns, the order of its
 * imports and a condition that is always true, `opa fmt` leaves the syntax tree
 * as it was, and a difference means the policy is no longer the one given.
 */
import { safeToFormat } from './chained-bodies.js';
import type { FmtInput, OpaCli } from './opa-cli.js';
import { allTokens, regoTokens } from './rego-tokens.js';
import type { SpawnResult } from './subprocess.js';
import { tryParseJson } from './tool-helpers.js';

type Node = Record<string, unknown>;

/** `:=` for `=` in a head, and a body or value opa fills in. */
const NOT_COMPARED: ReadonlySet<string> = new Set([
  ...['comments', 'location', 'annotations'],
  ...['assign', 'generated'],
]);

/** A v0 head as its reference alone: opa names `p["b"] = 1` in more than one way. */
const headless = (rule: Node | undefined, v0: boolean): unknown => {
  if (!v0 || rule === undefined) return rule;
  const { name: _name, key: _key, ...head } = (rule['head'] ?? {}) as Node;
  return { ...rule, head };
};

const written = (node: unknown): string =>
  JSON.stringify(node, (key, value: unknown) => (NOT_COMPARED.has(key) ? undefined : value));

/** The imports that name something, whatever their order; the rest choose the language. */
function importsOf(ast: Node): string[] {
  const imports = (ast['imports'] ?? []) as Array<{
    path?: { value?: Array<{ value?: unknown }> };
    alias?: string;
  }>;
  const named = imports.flatMap(({ path, alias }) => {
    const names = (path?.value ?? []).map((term) => term.value);
    return names[0] === 'rego' || names[0] === 'future' ? [] : [JSON.stringify([names, alias])];
  });
  return [...new Set(named)].sort();
}

/** The first part that is not the same, or undefined. */
export function firstChange(before: Node, after: Node, v0 = false): string | undefined {
  if (written(before['package']) !== written(after['package'])) return 'the package';
  if (importsOf(before).join() !== importsOf(after).join()) return 'the imports';
  const [a, b] = [before, after].map((ast) => (ast['rules'] ?? []) as Node[]) as [Node[], Node[]];
  const at = a.findIndex((r, i) => written(headless(r, v0)) !== written(headless(b[i], v0)));
  const changed = at === -1 ? (a.length < b.length ? b[a.length] : undefined) : a[at];
  if (changed === undefined) return undefined;
  const { name = '' } = (changed['head'] ?? {}) as { name?: string };
  return `the rule ${name}`.trim();
}

export const formatterChanged = (where: string, what: string): string =>
  `opa fmt would change what ${where} says, in ${what}, so nothing was formatted. That is a bug in this opa.`;

export const FORMATTER_HINT =
  'Comments inside an object, a list or a set are the usual cause: move them out, or use a newer OPA.';

export type Formatted =
  | { kind: 'formatted'; text: string }
  /** `opa fmt` could not run, or did not parse the text. */
  | { kind: 'failed'; result: SpawnResult }
  /** It gave another policy; `what` is the first part that differs. */
  | { kind: 'changed'; what: string };

export async function checkedFormat(
  opa: OpaCli,
  { source, ...flags }: FmtInput,
  signal?: AbortSignal,
): Promise<Formatted> {
  const readsV0 = (flags.v0Compatible ?? flags.regoV1) === true && flags.v1Compatible !== true;
  const result = await opa.fmt(
    { source: await safeToFormat(opa, source, readsV0, signal), ...flags },
    signal,
  );
  if (result.exitCode !== 0) return { kind: 'failed', result };
  const text = result.stdout;
  if (text.trim() === '' && source.trim() !== '') return { kind: 'changed', what: 'all of it' };
  // Converted to v1, a rule may well be written another way.
  if (text === source || flags.regoV1) return { kind: 'formatted', text };
  const parse = async (module: string, v0Compatible: boolean): Promise<Node | undefined> => {
    const run = await opa.parse(
      { source: module, ...(v0Compatible ? { v0Compatible } : {}) },
      signal,
    );
    return run.exitCode === 0 ? tryParseJson<Node>(run.stdout) : undefined;
  };
  const [before, after] = await Promise.all([parse(source, readsV0), parse(text, readsV0)]);
  // An OPA before 1.0 has no flag for v0; there is then nothing to compare.
  if (before === undefined || after === undefined) return { kind: 'formatted', text };
  const what = firstChange(before, after, readsV0);
  return what === undefined ? { kind: 'formatted', text } : { kind: 'changed', what };
}

/** Regal's fixes whose effect on the syntax tree is known; see `asFixed`. */
const KNOWN_FIXES: ReadonlySet<string> = new Set([
  ...['opa-fmt', 'use-rego-v1', 'use-assignment-operator', 'no-whitespace-comment'],
  ...['directory-package-mismatch', 'prefer-equals-comparison', 'non-raw-regex-pattern'],
]);

/** The tree with `==` for `=`, and a line break in a pattern the way a raw string has it. */
const asFixed = (ast: Node): Node =>
  JSON.parse(
    JSON.stringify(ast)
      .replaceAll('{"type":"var","value":"eq"}', '{"type":"var","value":"equal"}')
      .replace(/\\\\([ntr])/g, '\\$1'),
  ) as Node;

/** The names, strings and numbers of a module, however they are laid out. */
const wordsOf = (source: string): string | undefined => {
  const tokens = regoTokens(source);
  return (
    tokens &&
    [...allTokens(tokens)]
      .map((t) => t.text)
      .filter((text) => /[\p{L}\p{Nd}"`_]/u.test(text))
      .sort()
      .join(' ')
  );
};

/**
 * What Regal's fixes would change in a policy besides what they are for, or
 * undefined: they include `opa fmt`, with whatever it loses.
 */
export async function lostInFix(
  opa: OpaCli,
  { from, to, rules }: { from: string; to: string; rules: readonly string[] },
  signal?: AbortSignal,
): Promise<string | undefined> {
  if (!rules.includes('opa-fmt') || !rules.every((rule) => KNOWN_FIXES.has(rule))) return undefined;
  const words = wordsOf(from);
  if (words !== undefined && words === wordsOf(to)) return undefined;
  const [before, after] = await Promise.all(
    [from, to].map(async (source) => {
      const run = await opa.parse({ source }, signal);
      return run.exitCode === 0 ? tryParseJson<Node>(run.stdout) : undefined;
    }),
  );
  if (before === undefined || after === undefined) return undefined;
  return firstChange(asFixed(before), asFixed(after));
}
