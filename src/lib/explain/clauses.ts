/**
 * The definitions of a module's rules, read from `opa parse` with locations:
 * one entry per clause, with the source text of each condition. An `else`
 * branch is a clause of its own, since each has a body that can hold or fail.
 */
import { dataRef } from '../loaded-rules.js';
import { groundLiteral, type AstTerm } from '../rego-names.js';
import { renderTerm } from '../trace-render.js';

interface Location {
  row?: number;
  col?: number;
  /** Source text, base64. */
  text?: string;
}

interface Located extends AstTerm {
  location?: Location;
}

interface AstExpr {
  terms?: unknown;
  negated?: boolean;
  location?: Location;
}

interface AstRule {
  default?: boolean;
  head?: {
    name?: string;
    ref?: Located[];
    args?: Located[];
    key?: Located;
    value?: Located;
    location?: Location;
  };
  body?: AstExpr[];
  else?: AstRule;
  location?: Location;
}

export interface RegoModule {
  package?: { path?: Array<{ value?: unknown }> };
  imports?: Array<{ path?: { location?: Location }; alias?: string }>;
  rules?: AstRule[];
}

/** One condition of a body, or of a body nested in it. */
export interface SourceExpr {
  text: string;
  row: number;
  col: number;
  /** Last source line it covers. */
  endRow: number;
  /** Conditions of the bodies nested in this one (`every`, a comprehension, `not {...}`). */
  nested: SourceExpr[];
}

export interface Clause {
  /** The module's file; undefined for inline source. */
  file?: string;
  /** Its package, as `data.app`. */
  pkg: string;
  /** The module's imports, as `--import` takes them. */
  imports: string[];
  /** `data.app.allow`: the package and the head up to its first variable. */
  path: string;
  row: number;
  col: number;
  isDefault: boolean;
  /** For an `else` branch, the row of the definition it belongs to. */
  elseOf?: number;
  /** The parameters as written, for a function. */
  args?: string[];
  /** `deny contains msg` or `level[user] := n`: one that adds to a collection. */
  isPartial: boolean;
  /** `msg` in `deny contains msg`. */
  key?: string;
  /** The head's value as JSON when it is a constant. */
  constant?: unknown;
  /** The key and value of the head that take evaluating: `{x | some x in input.a}`. */
  computed: SourceExpr[];
  body: SourceExpr[];
}

const decode = (location: Location | undefined): string =>
  location?.text === undefined ? '' : Buffer.from(location.text, 'base64').toString('utf8');

/** A constant term as the JSON value OPA would print, or undefined. */
export function constantValue(term: AstTerm | undefined): unknown {
  if (groundLiteral(term) === undefined) return undefined;
  const { type, value } = term!;
  if (type === 'array' || type === 'set') return (value as AstTerm[]).map(constantValue);
  if (type !== 'object') return value;
  return Object.fromEntries(
    (value as Array<[AstTerm, AstTerm]>).map(([k, v]) => [
      typeof k.value === 'string' ? k.value : (groundLiteral(k) ?? ''),
      constantValue(v),
    ]),
  );
}

/** The conditions nested anywhere inside a node, not looking into those found. */
function nestedExprs(node: unknown): SourceExpr[] {
  if (Array.isArray(node)) return node.flatMap(nestedExprs);
  if (typeof node !== 'object' || node === null) return [];
  if ('terms' in node && 'location' in node) return [sourceExpr(node as AstExpr)];
  return Object.values(node).flatMap(nestedExprs);
}

function sourceExpr(expr: AstExpr, text = decode(expr.location)): SourceExpr {
  const row = expr.location?.row ?? 0;
  return {
    text,
    row,
    col: expr.location?.col ?? 0,
    endRow: row + (text.match(/\n/g)?.length ?? 0),
    nested: nestedExprs(expr.terms),
  };
}

/** A rule without a body has the constant `true` for one. */
function isPlaceholder(body: AstExpr[]): boolean {
  const terms = body[0]?.terms as { type?: string; value?: unknown } | undefined;
  return body.length === 1 && terms?.type === 'boolean' && terms.value === true;
}

/**
 * The conditions of a clause. For `else := x if cond` without braces OPA
 * gives the condition the location of the whole branch, so its text is what
 * follows the head's `if`, up to the next branch.
 */
function bodyOf(rule: AstRule): SourceExpr[] {
  const body = rule.body ?? [];
  if (rule.default || isPlaceholder(body)) return [];
  return body.map((expr) => {
    const text = decode(expr.location);
    if (!/^else\b/.test(text)) return sourceExpr(expr, text);
    const next = decode(rule.else?.location);
    const own = next !== '' && text.endsWith(next) ? text.slice(0, -next.length) : text;
    const head = decode(rule.head?.location);
    const rest = own.startsWith(head) ? own.slice(head.length) : own.replace(/^else\b/, '');
    return sourceExpr(expr, rest.trim().replace(/^if\b\s*/, ''));
  });
}

function computedIn(head: AstRule['head']): SourceExpr[] {
  return [head?.key, head?.value].flatMap((term) => {
    const text = decode(term?.location);
    if (text === '' || term!.type === 'var' || groundLiteral(term) !== undefined) return [];
    const { row = 0, col = 0 } = term!.location!;
    const endRow = row + (text.match(/\n/g)?.length ?? 0);
    return [{ text, row, col, endRow, nested: nestedExprs(term!.value) }];
  });
}

export function packagePath(module: RegoModule): string[] {
  return (module.package?.path ?? []).slice(1).map((term) => String(term.value));
}

/** Every clause of the module, in source order, `else` branches after their rule. */
export function clausesOf(module: RegoModule, file: string | undefined): Clause[] {
  const pkg = packagePath(module);
  // Not those that only switch the language on: a query names its own.
  const imports = (module.imports ?? []).flatMap(({ path, alias }) => {
    const text = decode(path?.location);
    return /^(?:rego|future)\./.test(text) || text === ''
      ? []
      : [alias ? `${text} as ${alias}` : text];
  });
  const clauses: Clause[] = [];
  for (const rule of module.rules ?? []) {
    const head = rule.head;
    const segments = [...pkg];
    if (head?.ref?.length) {
      for (const [i, term] of head.ref.entries()) {
        if (typeof term.value !== 'string' || (i > 0 && term.type !== 'string')) break;
        segments.push(term.value);
      }
    } else if (head?.name !== undefined) segments.push(head.name);
    else continue;
    const path = dataRef(segments);
    for (let branch: AstRule | undefined = rule; branch; branch = branch.else) {
      const constant = constantValue(branch.head?.value);
      clauses.push({
        ...(file === undefined ? {} : { file }),
        pkg: dataRef(pkg),
        imports,
        path,
        row: branch.location?.row ?? 0,
        col: branch.location?.col ?? 0,
        isDefault: branch.default === true,
        ...(branch === rule ? {} : { elseOf: rule.location?.row ?? 0 }),
        ...(head?.args ? { args: head.args.map(renderTerm) } : {}),
        isPartial:
          head?.key !== undefined || segments.length < pkg.length + (head?.ref?.length ?? 1),
        ...(head?.key === undefined ? {} : { key: decode(head.key.location) }),
        ...(constant === undefined ? {} : { constant }),
        computed: branch.default === true ? [] : computedIn(branch.head),
        body: bodyOf(branch),
      });
    }
  }
  return clauses;
}
