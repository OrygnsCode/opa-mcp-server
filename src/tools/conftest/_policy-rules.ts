/**
 * What the policies declare, read from their text: the rules conftest runs
 * and those it silently does not, the data they expect, and how they read
 * `input`.
 *
 * conftest queries every rule named deny, violation or warn, alone or with
 * `_suffix` parts, and reads only sets and arrays of strings and objects. For
 * any other value it counts a success, so `deny := input.kind == "Service"`
 * passes whatever the config holds. Nothing is reported here unless the text
 * leaves no doubt: a value that takes evaluating to tell is let by.
 */
import { readFile } from 'node:fs/promises';
import { basename } from 'node:path';

import { regoFilesUnder } from '../../lib/conftest-file-reads.js';
import { allTokens, regoTokens, type RegoToken } from '../../lib/rego-tokens.js';
import { goPattern } from '../../lib/go-pattern.js';

type Kind = 'boolean' | 'number' | 'string' | 'null' | 'array' | 'object' | 'set';

interface PolicyRule {
  /** As written: `deny`, `deny.s3`. */
  name: string;
  line: number;
  tokens: RegoToken[];
  /** What the head builds. */
  head:
    | { form: 'function' }
    | { form: 'set'; element: RegoToken[] }
    | { form: 'value'; value: RegoToken[] }
    | { form: 'true' }
    | { form: 'object' };
  /** The rule has conditions of its own. */
  body: boolean;
}

export interface PolicyModule {
  file: string;
  /** Without the `data.` root, as conftest names a namespace. */
  package: string;
  rules: PolicyRule[];
  imports: RegoToken[][];
}

/** conftest's own test for a rule it runs. */
const EVALUATED = /^(?:deny|violation|warn)(?:_[a-zA-Z0-9]+)*$/;
const TEST_RULE = /^(?:todo_)?test_/;

/** Words and symbols after which a statement goes on to the next line. */
const CONTINUES = new Set(
  'if contains in else not default as with import package some every := = == != < <= > >= + - * / % & | . , ( [ { : ;'.split(
    ' ',
  ),
);
/** Words that carry on the statement before them. */
const CONTINUED = new Set(['if', 'contains', 'in', 'else', 'as', 'with']);

const isSymbol = (t: RegoToken | undefined, text: string): boolean =>
  t?.kind === 'symbol' && t.text === text;
const isName = (t: RegoToken | undefined, text: string): boolean =>
  t?.kind === 'name' && t.text === text;

/** The index of the bracket that closes the one at `open`. */
function closing(tokens: readonly RegoToken[], open: number): number {
  let depth = 0;
  for (let i = open; i < tokens.length; i++) {
    const t = tokens[i]!;
    if (t.kind !== 'symbol') continue;
    if ('([{'.includes(t.text)) depth++;
    else if (')]}'.includes(t.text) && --depth === 0) return i;
  }
  return tokens.length;
}

/** The module's top-level statements. */
function statements(tokens: readonly RegoToken[]): RegoToken[][] {
  const found: RegoToken[][] = [];
  let depth = 0;
  let previous: RegoToken | undefined;
  for (const t of tokens) {
    const starts =
      depth === 0 &&
      t.first &&
      t.kind === 'name' &&
      !CONTINUED.has(t.text) &&
      !(previous !== undefined && previous.kind !== 'string' && CONTINUES.has(previous.text));
    if (starts || found.length === 0) found.push([]);
    found.at(-1)!.push(t);
    if (t.kind === 'symbol') {
      if ('([{'.includes(t.text)) depth++;
      else if (')]}'.includes(t.text)) depth = Math.max(0, depth - 1);
    }
    previous = t;
  }
  return found;
}

/** The dotted path at `i` (`a.b["c"]`), and the index after it. */
function dottedPath(tokens: readonly RegoToken[], i: number): { path: string[]; next: number } {
  const path: string[] = [];
  if (tokens[i]?.kind !== 'name') return { path, next: i };
  path.push(tokens[i++]!.text);
  for (;;) {
    if (isSymbol(tokens[i], '.') && tokens[i + 1]?.kind === 'name') {
      path.push(tokens[i + 1]!.text);
      i += 2;
    } else if (
      isSymbol(tokens[i], '[') &&
      tokens[i + 1]?.kind === 'string' &&
      tokens[i + 1]!.inner === undefined &&
      isSymbol(tokens[i + 2], ']')
    ) {
      path.push(tokens[i + 1]!.text);
      i += 3;
    } else {
      return { path, next: i };
    }
  }
}

/** A rule read from its statement, or undefined for anything else. */
function ruleFrom(tokens: RegoToken[]): PolicyRule | undefined {
  let i = 0;
  if (isName(tokens[0], 'default')) i++;
  const root = tokens[i++];
  if (root?.kind !== 'name') return undefined;
  let name = root.text;
  let refs = 0;
  let key: RegoToken[] | undefined;
  for (;;) {
    if (isSymbol(tokens[i], '.') && tokens[i + 1]?.kind === 'name') {
      name += `.${tokens[i + 1]!.text}`;
      i += 2;
    } else if (isSymbol(tokens[i], '[')) {
      const end = closing(tokens, i);
      key = tokens.slice(i + 1, end);
      if (key.length === 1 && key[0]!.kind === 'string') name += `["${key[0]!.text}"]`;
      i = end + 1;
    } else {
      break;
    }
    refs++;
  }
  const rule = { name, line: root.line, tokens, body: tokens.some(startsBody) };
  const next = tokens[i];
  if (isSymbol(next, '(')) return { ...rule, head: { form: 'function' } };
  if (refs > 0) {
    // `deny[msg] { ... }`, a set in Rego v0. With `if`, conftest refuses it.
    const v0Set = refs === 1 && key !== undefined && (next === undefined || isSymbol(next, '{'));
    if (v0Set) return { ...rule, name: root.text, head: { form: 'set', element: key! } };
    return { ...rule, head: { form: 'object' } };
  }
  if (isName(next, 'contains')) {
    return { ...rule, head: { form: 'set', element: tokens.slice(i + 1) } };
  }
  if (isSymbol(next, ':=') || isSymbol(next, '=')) {
    return { ...rule, head: { form: 'value', value: tokens.slice(i + 1) } };
  }
  return { ...rule, head: { form: 'true' } };
}

const startsBody = (t: RegoToken, i: number, all: readonly RegoToken[]): boolean =>
  isName(t, 'if') ||
  (isSymbol(t, '{') &&
    i > 0 &&
    (all[i - 1]!.kind !== 'symbol' || ')]}'.includes(all[i - 1]!.text)));

/** The modules conftest will load. One it cannot read is left out. */
export async function readPolicyModules(policy: {
  inline?: string | undefined;
  paths?: readonly string[] | undefined;
}): Promise<PolicyModule[]> {
  const modules: PolicyModule[] = [];
  const add = (file: string, source: string): void => {
    const module = moduleFrom(file, source);
    if (module !== undefined) modules.push(module);
  };
  if (policy.inline !== undefined) add('<inline-policy>/policy.rego', policy.inline);
  for (const path of policy.paths ?? []) {
    for (const file of await regoFilesUnder(path)) {
      add(file, await readFile(file, 'utf8').catch(() => ''));
    }
  }
  return modules;
}

export function moduleFrom(file: string, source: string): PolicyModule | undefined {
  const tokens = regoTokens(source);
  if (tokens === undefined || !isName(tokens[0], 'package')) return undefined;
  const all = statements(tokens);
  const module: PolicyModule = {
    file,
    package: dottedPath(all[0]!, 1).path.join('.'),
    rules: [],
    imports: [],
  };
  for (const statement of all.slice(1)) {
    if (isName(statement[0], 'import')) {
      module.imports.push(statement.slice(1));
      continue;
    }
    const rule = ruleFrom(statement);
    if (rule !== undefined) module.rules.push(rule);
  }
  return module;
}

/** Does conftest run this rule? */
const isEvaluated = (rule: PolicyRule): boolean =>
  EVALUATED.test(rule.name) && rule.head.form !== 'function';

const COMPARISONS = new Set(['==', '!=', '<', '<=', '>', '>=']);

/** Does `t` end the term before it? `first` is a new line. */
const endsTerm = (t: RegoToken | undefined): boolean =>
  t === undefined ||
  t.first ||
  isName(t, 'if') ||
  isName(t, 'else') ||
  (t.kind === 'symbol' && '{;}'.includes(t.text));

/** What an expression certainly evaluates to, or undefined when unsure. */
function kindOf(tokens: readonly RegoToken[]): Kind | undefined {
  const t = tokens[0];
  if (t === undefined) return undefined;
  let kind: Kind | undefined;
  let next = 1;
  if (t.kind === 'string' || t.kind === 'number') kind = t.kind;
  else if (isName(t, 'true') || isName(t, 'false')) kind = 'boolean';
  else if (isName(t, 'null')) kind = 'null';
  else if (isSymbol(t, '[')) {
    kind = 'array';
    next = closing(tokens, 0) + 1;
  } else if (isSymbol(t, '{')) {
    const end = closing(tokens, 0);
    kind = braces(tokens.slice(1, end));
    next = end + 1;
  }
  if (kind !== undefined && endsTerm(tokens[next])) return kind;
  let depth = 0;
  for (const token of tokens) {
    if (depth === 0 && endsTerm(token) && token !== t) break;
    if (depth === 0 && (COMPARISONS.has(token.text) || isName(token, 'in'))) {
      if (token.kind !== 'string') return 'boolean';
    }
    if (token.kind !== 'symbol') continue;
    if ('([{'.includes(token.text)) depth++;
    else if (')]}'.includes(token.text)) depth--;
  }
  return undefined;
}

/** An object or a set, by what stands between the braces. */
function braces(inside: readonly RegoToken[]): 'object' | 'set' {
  let depth = 0;
  for (const t of inside) {
    if (t.kind !== 'symbol') continue;
    if ('([{'.includes(t.text)) depth++;
    else if (')]}'.includes(t.text)) depth--;
    else if (depth === 0 && t.text === ':') return 'object';
    else if (depth === 0 && (t.text === ',' || t.text === '|')) return 'set';
  }
  return inside.length === 0 ? 'object' : 'set';
}

/** What a set's element certainly is, looking a lone variable up in the body. */
function elementKind(rule: PolicyRule, element: readonly RegoToken[]): Kind | undefined {
  const [t, after] = element;
  if (t?.kind !== 'name' || !endsTerm(after)) return kindOf(element);
  if (['true', 'false', 'null'].includes(t.text)) return kindOf(element);
  let found: Kind | undefined;
  let count = 0;
  rule.tokens.forEach((token, i) => {
    if (token.kind !== 'name' || token.text !== t.text) return;
    if (!isSymbol(rule.tokens[i + 1], ':=')) return;
    count++;
    found = kindOf(rule.tokens.slice(i + 2));
  });
  return count === 1 ? found : undefined;
}

export interface IgnoredRule {
  /** `deny_x (policy.rego:4)`. */
  rule: string;
  /** `gives a boolean`. */
  why: string;
  /** The rule would fail a config rather than warn about it. */
  denies: boolean;
  /** conftest does not take the name for a check, so it may be a helper. */
  unsure: boolean;
}

/**
 * Rules in the tested packages that read as checks and that conftest never
 * reports anything from, and how many it does.
 */
export function ignoredRules(
  modules: readonly PolicyModule[],
  tested: readonly string[],
): { ignored: IgnoredRule[]; working: number } {
  const found = new Map<string, IgnoredRule>();
  let working = 0;
  const evaluated = new Map<string, string>();
  for (const module of modules) {
    if (!inNamespaces(module.package, tested)) continue;
    const inTests = basename(module.file).endsWith('_test.rego');
    for (const rule of module.rules) {
      const severity = /^(?:deny|violation|warn)/.exec(rule.name)?.[0];
      if (severity === undefined || rule.head.form === 'function') continue;
      const root = rule.name.split(/[.[]/, 1)[0]!;
      const bare = root === severity;
      const known = EVALUATED.test(root);
      const why = known ? whyIgnored(rule) : 'is not a name conftest runs';
      const id = `${module.package}/${rule.name}`;
      if (known && rule.head.form !== 'object') {
        // conftest compares names without regard to case, and runs the first.
        const folded = `${module.package}/${root.toLowerCase()}`;
        const other = evaluated.get(folded);
        if (other === undefined) evaluated.set(folded, root);
        else if (other !== root) {
          found.set(id, {
            rule: at(module, rule),
            why: `differs from ${other} only in case, and conftest runs one of the two`,
            denies: severity !== 'warn',
            unsure: false,
          });
        }
      }
      if (why === undefined) working++;
      if (why === undefined || found.has(id)) continue;
      if (!bare && (inTests || isConstant(rule) || usedElsewhere(modules, root))) continue;
      found.set(id, {
        rule: at(module, rule),
        why,
        denies: severity !== 'warn',
        unsure: !known,
      });
    }
  }
  return { ignored: [...found.values()], working };
}

/**
 * `deny_ports := [22]`, `deny_all := true`: a constant that shares the prefix
 * is a helper, as is a value another rule uses.
 */
function isConstant(rule: PolicyRule): boolean {
  if (rule.body || rule.head.form !== 'value') return false;
  const [t] = rule.head.value;
  return isName(t, 'true') || isName(t, 'false') || kindOf(rule.head.value) !== 'boolean';
}

const at = (module: PolicyModule, rule: PolicyRule): string =>
  `${rule.name} (${basename(module.file)}:${rule.line})`;

function whyIgnored(rule: PolicyRule): string | undefined {
  const { head } = rule;
  if (head.form === 'object') return 'builds an object';
  if (head.form === 'true') return 'gives a boolean';
  if (head.form === 'value') {
    const kind = kindOf(head.value);
    if (kind === undefined || kind === 'array' || kind === 'set') return undefined;
    return kind === 'null' ? 'gives null' : `gives ${kind === 'object' ? 'an' : 'a'} ${kind}`;
  }
  if (head.form === 'set') {
    const kind = elementKind(rule, head.element);
    if (kind === undefined || kind === 'string' || kind === 'object') return undefined;
    return kind === 'null' ? 'holds null' : `holds ${kind}s`;
  }
  return undefined;
}

/** Does a rule of another name, tests aside, mention `name`? */
function usedElsewhere(modules: readonly PolicyModule[], name: string): boolean {
  return modules.some((module) =>
    module.rules.some((rule) => {
      if (TEST_RULE.test(rule.name) || rule.name.split(/[.[]/, 1)[0] === name) return false;
      for (const t of allTokens(rule.tokens)) if (t.kind === 'name' && t.text === name) return true;
      return false;
    }),
  );
}

/** Every package, for a run over all of them. */
export function allPackages(modules: readonly PolicyModule[]): string[] {
  return packages(modules, () => true);
}

/** Packages that hold a rule conftest runs. */
export function namespacesWithChecks(modules: readonly PolicyModule[]): string[] {
  return packages(modules, isEvaluated);
}

/** Packages that hold a test. */
export function namespacesWithTests(modules: readonly PolicyModule[]): string[] {
  return packages(modules, (rule) => TEST_RULE.test(rule.name));
}

function packages(
  modules: readonly PolicyModule[],
  holds: (rule: PolicyRule) => boolean,
): string[] {
  return [
    ...new Set(modules.filter((m) => m.rules.some((r) => holds(r))).map((m) => m.package)),
  ].sort();
}

/**
 * Whether one of `patterns` names the package. conftest 0.71 takes `*`, `?`
 * and `[...]`, by Go's path.Match, where a dot is like any other character.
 */
export function inNamespaces(name: string, patterns: readonly string[]): boolean {
  return patterns.some((pattern) =>
    /[*?[]/.test(pattern) ? (goPattern(pattern)?.test(name) ?? false) : pattern === name,
  );
}

interface Reference {
  path: string[];
  /** It goes on under a variable or an index, or is the whole document. */
  open: boolean;
}

/** Every reference to `root` (`data` or `input`) in some tokens. */
function references(tokens: readonly RegoToken[], root: string): Reference[] {
  const found: Reference[] = [];
  tokens.forEach((t, i) => {
    if (t.inner) found.push(...references(t.inner, root));
    if (!isName(t, root) || isSymbol(tokens[i - 1], '.')) return;
    // `with input as x` replaces the document; it does not read it.
    if (isName(tokens[i - 1], 'with')) return;
    const { path, next } = dottedPath(tokens, i);
    found.push({ path: path.slice(1), open: path.length === 1 || isSymbol(tokens[next], '[') });
  });
  return found;
}

/** The modules in the tested packages, and those their rules lead to. */
function reachable(modules: readonly PolicyModule[], tested: readonly string[]): PolicyModule[] {
  const names = new Set(allPackages(modules).filter((name) => inNamespaces(name, tested)));
  const reached = new Set<PolicyModule>();
  for (let grown = true; grown;) {
    grown = false;
    for (const module of modules) {
      if (reached.has(module) || !names.has(module.package)) continue;
      reached.add(module);
      grown = true;
      for (const { path } of dataReferences(module)) {
        for (const other of modules) if (leadsTo(path, other.package)) names.add(other.package);
      }
    }
  }
  return [...reached];
}

const dataReferences = (module: PolicyModule): Reference[] => [
  ...module.imports.flatMap((i) => references(i, 'data')),
  ...module.rules
    .filter((r) => !TEST_RULE.test(r.name))
    .flatMap((r) => references(r.tokens, 'data')),
];

/** Is a `data` path at, under or above the package? */
function leadsTo(path: readonly string[], packageName: string): boolean {
  return packageName
    .split('.')
    .slice(0, path.length)
    .every((part, i) => path[i] === part);
}

/**
 * The `data` documents the tested rules read that no package provides. Only
 * meaningful when no data was loaded.
 */
export function missingData(modules: readonly PolicyModule[], tested: readonly string[]): string[] {
  const missing = new Set<string>();
  for (const module of reachable(modules, tested)) {
    for (const { path } of dataReferences(module)) {
      // conftest itself provides the name of the file under test.
      if (path.length === 0 || path[0] === 'conftest') continue;
      if (modules.some((m) => leadsTo(path, m.package))) continue;
      const shared = modules.some((m) => leadsTo(path.slice(0, 1), m.package));
      missing.add(`data.${path.slice(0, shared ? 3 : 1).join('.')}`);
    }
  }
  return [...missing].sort();
}

/**
 * A field the tested rules read straight from `input`, when that is the only
 * way they read it. With --combine `input` is an array, where a field is
 * always undefined.
 */
export function fieldReadOnly(
  modules: readonly PolicyModule[],
  tested: readonly string[],
): string | undefined {
  let field: string | undefined;
  for (const module of reachable(modules, tested)) {
    const read = [
      ...module.imports.flatMap((i) => references(i, 'input')),
      ...module.rules
        .filter((r) => !TEST_RULE.test(r.name))
        .flatMap((r) => references(r.tokens, 'input')),
    ];
    for (const { path } of read) {
      if (path.length === 0) return undefined;
      field ??= path[0];
    }
  }
  return field;
}
