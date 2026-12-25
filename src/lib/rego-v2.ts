/**
 * What `import rego.v2` means for a policy written as v1.
 *
 * The import (OPA 1.22) adds the keywords `and` and `or` and changes `not`.
 * In v1 the values inside a negated expression are looked up before it, so
 * `not startswith(input.url, "https:")` has no value when `input.url` is
 * missing, and the rule does not match. In v2 they are looked up inside, so
 * the `not` holds and the rule matches.
 */
import { isTestRule, type PolicyShape, type RuleShape } from './input-shape.js';
import type { AstExpr, PolicyModule } from './policy-modules.js';
import type { AstTerm } from './rego-names.js';

export type ImportEdit = 'added' | 'replaced' | 'present';

/** The text with `import rego.v2`, in place of `import rego.v1` where that is. */
export function withV2Import(text: string): { text: string; edit: ImportEdit } {
  if (/^[ \t]*import[ \t]+rego\.v2[ \t]*(?:#.*)?\r?$/m.test(text)) return { text, edit: 'present' };
  const v1 = /^([ \t]*import[ \t]+rego\.)v1(?=[ \t]*(?:#.*)?\r?$)/m;
  if (v1.test(text)) return { text: text.replace(v1, '$1v2'), edit: 'replaced' };
  // Only blank lines and comments can come before the package.
  const lines = text.split('\n');
  const at = lines.findIndex((line) => !/^[ \t\r]*(?:#|$)/.test(line));
  if (at === -1 || !/^[ \t]*package[ \t]/.test(lines[at]!)) return { text, edit: 'present' };
  const head = lines
    .slice(0, at + 1)
    .join('\n')
    .replace(/\r$/, '');
  const eol = text.includes('\r\n') ? '\r\n' : '\n';
  const rest = text.slice(head.length).replace(/^(?:[ \t]*\r?\n)+/, '');
  return {
    text: `${head}${eol}${eol}import rego.v2${eol}${rest === '' ? '' : eol + rest}`,
    edit: 'added',
  };
}

export interface Negation {
  /** `policy/app.rego:12`. */
  at: string;
  text: string;
}

interface Place {
  row: number;
  col: number;
}

/** A negation with where it is, for looking it up in OPA's coverage. */
export interface FoundNegation extends Negation {
  /** The module's path; undefined for inline source. */
  path: string | undefined;
  place: Place;
  /** The definition it is in. */
  definition: Place;
}

const isTerm = (v: unknown): v is AstTerm => typeof v === 'object' && v !== null && 'type' in v;

const isInput = (ref: readonly AstTerm[]): boolean => ref.length === 1 && ref[0]!.value === 'input';

const isObjectGet = (operator: AstTerm | undefined): boolean =>
  Array.isArray(operator?.value) &&
  (operator.value as AstTerm[]).map((t) => String(t.value)).join('.') === 'object.get';

/** Can this operand have no value: a reference into a document, a call, or a rule's name? */
function mayBeUndefined(term: unknown, rules: ReadonlySet<string>): boolean {
  if (!isTerm(term)) return false;
  const { type, value } = term as { type: string; value: unknown };
  if (type === 'call') {
    // `object.get(input, "x", false)` is how one asks for a field that may be missing.
    const [operator, ...operands] = value as AstTerm[];
    return !isObjectGet(operator) || operands.some((o) => mayBeUndefined(o, rules));
  }
  if (type === 'var') return rules.has(String(value));
  if (type === 'ref') return !isInput(value as AstTerm[]);
  if (type === 'array' || type === 'set') {
    return (value as unknown[]).some((item) => mayBeUndefined(item, rules));
  }
  if (type === 'object') {
    return (value as unknown[][]).flat().some((item) => mayBeUndefined(item, rules));
  }
  return false;
}

const isConstant = (term: unknown): boolean => {
  if (!isTerm(term)) return true;
  const { type, value } = term as { type: string; value: unknown };
  if (/^(?:var|ref|call|.*comprehension)$/.test(type)) return false;
  return Array.isArray(value) ? (value as unknown[]).flat().every(isConstant) : true;
};

/** A rule with a default, or a constant such as `limit := 100`. */
function alwaysHasValue({ kind, clauses }: RuleShape): boolean {
  if (kind !== 'complete') return kind !== 'function';
  return clauses.some(({ isDefault, head, body }) => {
    if (isDefault) return true;
    const terms = body.length === 1 ? (body[0]!.terms as { type?: string; value?: unknown }) : {};
    const unconditional = terms.type === 'boolean' && terms.value === true;
    return unconditional && isConstant(head.value);
  });
}

/** Is a value looked up on the way to this one, such as the key in `data.users[input.id]`? */
function looksUpInside(term: unknown, names: ReadonlySet<string>): boolean {
  const lookedUp = (t: unknown): boolean => mayBeUndefined(t, names);
  const { type, value } = (term ?? {}) as { type?: string; value?: unknown };
  if (type === 'ref') {
    const [root, ...keys] = value as AstTerm[];
    // `split(input.path, "/")[1]` calls first and then looks into the result.
    return (root?.type !== 'var' && mayBeUndefined(root, names)) || keys.some(lookedUp);
  }
  return type !== 'var' && mayBeUndefined(term, names);
}

/**
 * Does `not` before this expression mean something else in v2 when a value in
 * it is missing? Not for a field or rule by itself, nor for one compared with
 * `==`: OPA evaluates those in place, in both versions.
 */
function changesMeaning(expr: AstExpr, names: ReadonlySet<string>): boolean {
  if (expr.negated !== true) return false;
  if (!Array.isArray(expr.terms)) return looksUpInside(expr.terms, names);
  const [operator, ...operands] = expr.terms as AstTerm[];
  const called = (operator?.value as AstTerm[] | undefined)?.[0]?.value;
  const inPlace = called === 'equal' || called === 'eq';
  return operands.some((o) => (inPlace ? looksUpInside(o, names) : mayBeUndefined(o, names)));
}

const sourceText = (expr: AstExpr): string =>
  expr.location?.text === undefined
    ? 'not ...'
    : Buffer.from(expr.location.text, 'base64').toString('utf8').replace(/\s+/g, ' ').trim();

/**
 * Every such `not` in the policy's rules, those of tests left out, with the
 * rules it is in. Needs modules loaded with locations.
 */
export function changingNegations(
  modules: readonly PolicyModule[],
  shape: PolicyShape,
): Map<RuleShape, FoundNegation[]> {
  // Names that stand for something outside the rule: the package's rules, in
  // whatever file, and what a module imports.
  const inPackage = new Map<string, Set<string>>();
  for (const rule of shape.rules) {
    if (alwaysHasValue(rule)) continue;
    const key = JSON.stringify(rule.package);
    const names = inPackage.get(key) ?? new Set();
    names.add(rule.name.split(/[.[]/, 1)[0]!);
    inPackage.set(key, names);
  }
  const imported = new Map(
    modules.map(({ file, ast }) => [
      file,
      (ast.imports ?? []).flatMap(({ alias, path }) => {
        const last = path?.type === 'ref' ? (path.value as AstTerm[]).at(-1)?.value : undefined;
        return [alias ?? last].filter((n) => typeof n === 'string');
      }),
    ]),
  );
  const found = new Map<RuleShape, FoundNegation[]>();
  const paths = new Map(modules.map(({ file, path }) => [file, path]));
  const placeOf = (node: unknown): Place => {
    const { row = 0, col = 0 } = (node as { location?: Partial<Place> }).location ?? {};
    return { row, col };
  };
  for (const rule of shape.rules) {
    if (isTestRule(rule)) continue;
    for (const { file, head, body, rule: clause } of rule.clauses) {
      const names = new Set([
        ...(inPackage.get(JSON.stringify(rule.package)) ?? []),
        ...(imported.get(file) ?? []),
      ]);
      const visit = (node: unknown): void => {
        if (Array.isArray(node)) {
          for (const item of node) visit(item);
          return;
        }
        if (typeof node !== 'object' || node === null) return;
        const expr = node as AstExpr;
        if (changesMeaning(expr, names)) {
          const here: FoundNegation = {
            at: `${file}:${expr.location?.row ?? '?'}`,
            text: sourceText(expr),
            path: paths.get(file),
            place: placeOf(expr),
            definition: placeOf(clause),
          };
          found.set(rule, [...(found.get(rule) ?? []), here]);
        }
        for (const [key, value] of Object.entries(node)) if (key !== 'location') visit(value);
      };
      visit(head);
      visit(body);
    }
  }
  return found;
}

/** `start`, and every rule it uses, directly or through others. */
export function reliesOn(start: RuleShape, all: readonly RuleShape[]): Set<RuleShape> {
  const byPath = new Map(all.map((rule) => [JSON.stringify(rule.path), rule]));
  const found = new Set([start]);
  // A set grows while it is walked, so this visits what is added too.
  for (const rule of found) {
    for (const used of rule.uses) {
      const next = byPath.get(JSON.stringify(used));
      if (next !== undefined) found.add(next);
    }
  }
  return found;
}
