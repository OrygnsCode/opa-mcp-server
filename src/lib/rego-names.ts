/**
 * Rule names and Rego spellings read from `opa parse` output.
 *
 * OPA sets `head.name` to the first segment of a ref head only: `a.b := 2`
 * is named `a`, with key `b`, and `a.c := 3` is named `a` too, so a tool
 * that keyed rules by `head.name` merged two rules into one. A rule's name
 * is its ref up to the first variable: `users[name].role := "admin"` builds
 * the object `users`, not a rule `users.name.role`.
 */
import { decimalKey } from './json-numbers.js';

export interface AstTerm {
  type?: string;
  value?: unknown;
}

export interface AstRuleHead {
  name?: string;
  ref?: AstTerm[];
  key?: AstTerm;
  value?: AstTerm;
  args?: AstTerm[];
}

/** A number OPA printed that a double does not hold exactly, kept as written. */
interface ExactNumber {
  exactNumber: string;
}

/**
 * Parse `opa parse` output keeping every number literal's exact text, so a
 * literal such as 9007199254740993 is not read as ...992.
 */
export function parseAstExact<T>(text: string): T | undefined {
  if (text.trim().length === 0) return undefined;
  const reviver = (_key: string, value: unknown, context?: { source?: string }): unknown => {
    if (typeof value === 'number' && context?.source !== undefined) {
      if (decimalKey(context.source) !== decimalKey(String(value))) {
        return { exactNumber: context.source } satisfies ExactNumber;
      }
    }
    return value;
  };
  try {
    return JSON.parse(text, reviver) as T;
  } catch {
    return undefined;
  }
}

const REGO_KEYWORDS = new Set([
  'as',
  'contains',
  'default',
  'else',
  'every',
  'false',
  'if',
  'import',
  'in',
  'not',
  'null',
  'package',
  'some',
  'true',
  'with',
]);

/** A name Rego accepts after a dot. */
export function isRegoIdentifier(text: string): boolean {
  return /^[A-Za-z_][A-Za-z0-9_]*$/.test(text) && !REGO_KEYWORDS.has(text);
}

/** A ground scalar, array, object or set term as Rego source, else undefined. */
export function groundLiteral(term: AstTerm | undefined): string | undefined {
  if (term === undefined) return undefined;
  const { type, value } = term;
  switch (type) {
    case 'null':
      return 'null';
    case 'boolean':
      return typeof value === 'boolean' ? String(value) : undefined;
    case 'number':
      if (typeof value === 'number') return String(value);
      if (typeof value === 'object' && value !== null && 'exactNumber' in value) {
        return String((value as ExactNumber).exactNumber);
      }
      return undefined;
    case 'string':
      return typeof value === 'string' ? JSON.stringify(value) : undefined;
    case 'array':
    case 'set': {
      if (!Array.isArray(value)) return undefined;
      const items = (value as AstTerm[]).map(groundLiteral);
      if (items.some((i) => i === undefined)) return undefined;
      if (type === 'set') return items.length === 0 ? 'set()' : `{${items.join(', ')}}`;
      return `[${items.join(', ')}]`;
    }
    case 'object': {
      if (!Array.isArray(value)) return undefined;
      const entries: string[] = [];
      for (const pair of value as unknown[]) {
        if (!Array.isArray(pair) || pair.length !== 2) return undefined;
        const k = groundLiteral(pair[0] as AstTerm);
        const v = groundLiteral(pair[1] as AstTerm);
        if (k === undefined || v === undefined) return undefined;
        entries.push(`${k}: ${v}`);
      }
      return `{${entries.join(', ')}}`;
    }
    default:
      return undefined;
  }
}

/** `.name` for an identifier, `["my-name"]` otherwise. */
export function keySegment(name: string): string {
  return isRegoIdentifier(name) ? `.${name}` : `[${JSON.stringify(name)}]`;
}

/**
 * One ref segment after the first, as Rego spells it: `.name`, `["my-name"]`
 * or `[1]`. Undefined for a variable or any other term that is not constant.
 */
export function refSegment(term: AstTerm): string | undefined {
  if (term.type === 'string' && typeof term.value === 'string') return keySegment(term.value);
  const literal = groundLiteral(term);
  return literal === undefined ? undefined : `[${literal}]`;
}

/**
 * A rule's name below its package, spelled the way Rego parses it, and
 * whether its ref goes on past that under a variable (`obj[k]`,
 * `users[name].role`), which makes the rule build an object.
 */
export function ruleRefName(
  head: AstRuleHead | undefined,
): { name: string; keyed: boolean } | undefined {
  if (head === undefined) return undefined;
  const ref =
    Array.isArray(head.ref) && head.ref.length > 0
      ? head.ref
      : typeof head.name === 'string' && head.name !== ''
        ? [{ type: 'var', value: head.name }]
        : undefined;
  const root = ref?.[0]?.value;
  if (ref === undefined || typeof root !== 'string' || root === '') return undefined;
  let name = root;
  for (const term of ref.slice(1)) {
    const segment = refSegment(term);
    if (segment === undefined) return { name, keyed: true };
    name += segment;
  }
  return { name, keyed: false };
}

/** Rego's whitespace: exactly these four (OPA's scanner, ast/internal/scanner). */
const REGO_SPACE = new Set([' ', '\t', '\r', '\n']);

/** The index after any whitespace and `#` comments from `i`. */
function skipSpace(source: string, i: number): number {
  for (;;) {
    while (i < source.length && REGO_SPACE.has(source[i]!)) i++;
    if (source[i] !== '#') return i;
    const end = source.indexOf('\n', i);
    if (end === -1) return source.length;
    i = end + 1;
  }
}

/**
 * A Rego identifier as OPA 1.23 scans one: an ASCII letter or `_`, then ASCII
 * letters, `_` and digits, where a digit may be any Unicode decimal digit. Any
 * other letter outside ASCII is an error.
 */
const IDENTIFIER = /[A-Za-z_][A-Za-z_\p{Nd}]*/uy;
const IDENTIFIER_CHAR = /[A-Za-z_\p{Nd}]/uy;
const LETTER = /\p{L}/uy;

/**
 * The first name of the package a Rego module declares, without the `data`
 * root: `system` for `package system.authz` and for `package system["authz"]`.
 * Read the way OPA reads it: a byte order mark at the start, then whitespace
 * (space, tab, CR, LF) and comments may come before the name. Undefined when
 * the source does not start with a package statement, which OPA then rejects
 * itself. Scans without backtracking, so input of any size is fine.
 */
export function packageHead(source: string): string | undefined {
  let i = skipSpace(source, source.startsWith('\uFEFF') ? 1 : 0);
  if (!source.startsWith('package', i)) return undefined;
  i += 'package'.length;
  // `packages` is another word.
  IDENTIFIER_CHAR.lastIndex = i;
  if (IDENTIFIER_CHAR.test(source)) return undefined;
  IDENTIFIER.lastIndex = skipSpace(source, i);
  const name = IDENTIFIER.exec(source)?.[0];
  if (name === undefined) return undefined;
  // A letter outside ASCII right after the name is one OPA rejects.
  LETTER.lastIndex = IDENTIFIER.lastIndex;
  return LETTER.test(source) ? undefined : name;
}
