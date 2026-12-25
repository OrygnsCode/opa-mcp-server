/**
 * A few authorization mistakes that can be told from the syntax tree alone,
 * for rego_security_audit. Each one is reported only where it lets something
 * through whatever the rest of the policy does with it, so a policy that is
 * right stays silent; anything less certain is left out.
 *
 * What counts as granting: a complete rule or function whose name is one of
 * DECISION, in a definition whose value is `true` (or an object that says so
 * under such a name). The conditions of that definition grant when they hold,
 * and so do the conditions of the helper rules and functions it calls. What
 * is negated, or sits in a comprehension, a comparison or a `with`, is not
 * followed, and a rule such as `deny` is never one: there a pattern that
 * matches too much refuses too much, which opens nothing.
 */
import type { OpaExpression, OpaModule, OpaRule, OpaTerm } from './rego-ast-types.js';

const DECISION =
  /^_?(?:is_)?(?:allow|allows|allowed|authori[sz]ed?|authz|permit|permits|permitted|grant|granted)$/i;

export interface AuditModule {
  file: string;
  ast: OpaModule;
}

export type AuditRule =
  | 'default-allow'
  | 'unverified-jwt'
  | 'tls-verification-off'
  | 'request-to-input-url'
  | 'unanchored-regex'
  | 'open-domain-match'
  | 'glob-crosses-separator'
  | 'empty-list-passes';

export interface AuditHit {
  rule: AuditRule;
  severity: 'high' | 'medium';
  file: string;
  row: number;
  col: number;
  description: string;
  /** An input that is allowed, or a value that passes the check, when it can be stated. */
  getsThrough?: string;
}

/** The fix for each, in one line. */
export const AUDIT_REMEDIATION: Record<AuditRule, string> = {
  'default-allow':
    'Use `default <rule> := false` and write rules for what is allowed, so an input nobody thought of is refused.',
  'unverified-jwt':
    'Read the claims from `io.jwt.decode_verify` and require its first result to be true, or verify the same token with `io.jwt.verify_*`. If it is verified before it reaches OPA, record that above the line: `# regal ignore:unverified-jwt`.',
  'tls-verification-off':
    'Remove `tls_insecure_skip_verify`; for a private certificate authority set `tls_ca_cert` or `tls_ca_cert_file`.',
  'request-to-input-url':
    'Build the URL from a fixed host, or look it up in `data` by a name from the input.',
  'unanchored-regex':
    'Anchor every alternative at both ends (`^(?:...)$`), and escape literal dots.',
  'open-domain-match':
    'Compare up to a separator: `endswith(host, ".corp.com")` or `endswith(email, "@corp.com")`, and a prefix that ends in "/".',
  'glob-crosses-separator':
    'Pass the separator, `glob.match(pattern, ["/"], path)`, and write `**` where any depth is meant.',
  'empty-list-passes':
    'If an empty list should be refused, also require `count(list) > 0`; `every` holds for an empty one.',
};

/** Modules without any of these have nothing for the checks to look at. */
export const AUDIT_TRIGGER =
  /\bdefault\b[^\n]*\btrue\b|\bio\.jwt\.decode\b|\bhttp\.send\b|\bre(?:gex\.|_)match\b|\bendswith\b|\bstartswith\b|\bglob\.match\b|\bevery\b/;

const VERIFIES = /^(?:io\.jwt\.(?:verify_\w+|decode_verify)|crypto\.(?:hmac|x509)\.\w+)$/;

/** Does the text of a module call a built-in that verifies a signature? */
export function verifiesSignatures(source: string): boolean {
  return source
    .split('\n')
    .some((line) => /^[^#]*\bio\.jwt\.(?:verify_\w|decode_verify\b)/.test(line));
}

// ─── Reading the tree ───────────────────────────────────────────────────

type Node = Record<string, unknown>;
const isNode = (v: unknown): v is Node => typeof v === 'object' && v !== null && !Array.isArray(v);
const isTerm = (v: unknown): v is OpaTerm => isNode(v) && typeof v['type'] === 'string';

/** Every object in the tree below `node`, itself included. An `else` branch is a definition of its own. */
function* nodes(node: unknown): Generator<Node> {
  if (Array.isArray(node)) {
    for (const n of node) yield* nodes(n);
  } else if (isNode(node)) {
    yield node;
    for (const [key, value] of Object.entries(node)) {
      if (key !== 'location' && key !== 'else') yield* nodes(value);
    }
  }
}

const elements = (t: OpaTerm | undefined): OpaTerm[] =>
  t !== undefined && Array.isArray(t.value) ? (t.value as OpaTerm[]) : [];

const text = (t: OpaTerm | undefined): string | undefined =>
  t?.type === 'string' ? (t.value as string) : undefined;

const varName = (t: OpaTerm | undefined): string | undefined =>
  t?.type === 'var' ? (t.value as string) : undefined;

/** `["io", "jwt", "decode"]` for the reference `io.jwt.decode`, up to a part that is not a name. */
function path(t: OpaTerm | undefined): string[] {
  const single = varName(t);
  if (single !== undefined) return [single];
  if (t?.type !== 'ref') return [];
  const [head, ...rest] = elements(t);
  const start = varName(head);
  if (start === undefined) return [];
  const names = [start];
  for (const part of rest) {
    const name = text(part);
    if (name === undefined) break;
    names.push(name);
  }
  return names;
}

interface Call {
  name: string;
  args: OpaTerm[];
}

/** The call an expression makes, when that is all it does. */
function expressionCall(terms: unknown): Call | undefined {
  const parts = Array.isArray(terms)
    ? (terms as OpaTerm[])
    : isTerm(terms) && terms.type === 'call'
      ? elements(terms)
      : undefined;
  if (parts === undefined) return undefined;
  return { name: path(parts[0]).join('.'), args: parts.slice(1) };
}

/** Every call below `node`, whether an expression or part of one, with where it is. */
function* calls(node: unknown): Generator<Call & { at: Node }> {
  for (const n of nodes(node)) {
    const terms = Array.isArray(n['terms']) ? n['terms'] : n['type'] === 'call' ? n : undefined;
    const call = terms === undefined ? undefined : expressionCall(terms);
    if (call !== undefined && call.name !== '') yield { ...call, at: n };
  }
}

const isFlag = (t: OpaTerm | undefined, value: boolean): boolean =>
  t?.type === 'boolean' && t.value === value;

/** Does this value say yes: `true`, or an object with `allowed: true` or the like? */
function grants(value: OpaTerm | undefined): boolean {
  if (value === undefined || isFlag(value, true)) return true;
  if (value.type !== 'object') return false;
  return (value.value as Array<[OpaTerm, OpaTerm]>).some(
    ([k, v]) => DECISION.test(text(k) ?? '') && isFlag(v, true),
  );
}

// ─── The rules of one package ───────────────────────────────────────────

/** One definition of a rule, `else` branches included as their own. */
interface Definition {
  name: string;
  file: string;
  rule: OpaRule;
  imports: Map<string, string[]>;
}

interface Package {
  path: string[];
  definitions: Definition[];
  byName: Map<string, Definition[]>;
}

function readPackages(modules: readonly AuditModule[]): Package[] {
  const packages = new Map<string, Package>();
  for (const { file, ast } of modules) {
    const segments = ast.package.path.map((t) => t.value as string);
    const key = JSON.stringify(segments);
    const pkg: Package = packages.get(key) ?? {
      path: segments,
      definitions: [],
      byName: new Map<string, Definition[]>(),
    };
    packages.set(key, pkg);
    const imports = new Map<string, string[]>();
    for (const item of (ast.imports ?? []) as Array<{ path?: OpaTerm; alias?: string }>) {
      const target = path(item.path);
      const alias = item.alias ?? target.at(-1);
      if (alias !== undefined) imports.set(alias, target);
    }
    for (const first of ast.rules ?? []) {
      const name = first.head.ref
        ? path({ type: 'ref', value: first.head.ref })
        : [first.head.name];
      // A rule under a longer name, `users.allow`, goes by the whole of it.
      const known = name.join('.');
      for (let rule: OpaRule | undefined = first; rule !== undefined; rule = rule.else) {
        const definition = { name: known, file, rule, imports };
        pkg.definitions.push(definition);
        pkg.byName.set(known, [...(pkg.byName.get(known) ?? []), definition]);
      }
    }
  }
  return [...packages.values()];
}

/** What a definition is made of, without its own name. */
const contents = ({ rule }: Definition): unknown[] => [
  rule.body,
  rule.head.args,
  rule.head.key,
  rule.head.value,
];

const isDecision = (d: Definition): boolean =>
  d.rule.head.key === undefined && DECISION.test(d.name.split('.').at(-1) ?? '');

/** The definitions a reference such as `helper` or `data.<package>.helper` names. */
function definitionsAt(pkg: Package, names: readonly string[]): Definition[] {
  const inPackage = pkg.path.every((segment, i) => names[i] === segment);
  const local = inPackage ? names.slice(pkg.path.length) : names;
  return pkg.byName.get(local.join('.')) ?? pkg.byName.get(local[0] ?? '') ?? [];
}

// ─── What comes from the input ──────────────────────────────────────────

/** A value taken from the input as it is. `path` is absent when it is an element of a list. */
interface Origin {
  field: string;
  path?: string[];
}

interface Scope {
  definition: Definition;
  fromInput: Map<string, Origin>;
  objects: Map<string, OpaTerm>;
}

/** Built-ins whose result a caller controls as much as their argument. */
const PASSES_ON = new Set(['lower', 'upper', 'trim_space']);

/** Conditions that say what a value may be, unlike `is_string(x)` or `x != ""`. */
const NARROWS = new Set([
  ...['equal', 'eq', 'startswith', 'endswith', 'contains', 'internal.member_2'],
  ...['regex.match', 're_match', 'glob.match'],
]);

const MAX_DEPTH = 6;

class PackageAudit {
  readonly hits: AuditHit[] = [];
  private readonly followed = new Map<Definition, Set<string>>();

  constructor(
    private readonly pkg: Package,
    /** Does a package at or above this path verify signatures? */
    private readonly verifiedElsewhere: (path: readonly string[]) => boolean,
    /** Is this package used by one that verifies signatures? */
    private readonly usedByVerifier: boolean,
  ) {}

  run(): AuditHit[] {
    for (const d of this.pkg.definitions) {
      this.defaultAllow(d);
      this.requests(this.scope(d));
    }
    this.tokens();
    for (const d of this.pkg.definitions) {
      if (d.rule.default || !isDecision(d) || !grants(d.rule.head.value)) continue;
      this.follow(this.scope(d), d.rule.body);
      this.emptyList(d);
    }
    return this.hits;
  }

  private report(
    rule: AuditRule,
    severity: 'high' | 'medium',
    d: Definition,
    at: unknown,
    description: string,
    getsThrough?: string,
  ): void {
    const place =
      (isNode(at) ? at['location'] : undefined) ?? (d.rule as unknown as Node)['location'];
    const { row = 1, col = 1 } = (place ?? {}) as { row?: number; col?: number };
    const { file } = d;
    if (
      this.hits.some((h) => h.rule === rule && h.file === file && h.row === row && h.col === col)
    ) {
      return;
    }
    const through = getsThrough === undefined ? {} : { getsThrough };
    this.hits.push({ rule, severity, file, row, col, description, ...through });
  }

  /** The names in a definition that hold a value from the input, or an object written out in it. */
  private scope(definition: Definition, args: ReadonlyMap<string, Origin> = new Map()): Scope {
    const scope: Scope = { definition, fromInput: new Map(args), objects: new Map() };
    for (const { name, args: given } of calls(definition.rule)) {
      let target: string | undefined;
      let source: OpaTerm | undefined;
      let element = false;
      if ((name === 'assign' || name === 'eq') && given.length === 2) {
        [target, source] = [varName(given[0]), given[1]];
      } else if (name === 'internal.member_2' || name === 'internal.member_3') {
        // `some x in xs` and `some i, x in xs`
        [target, source, element] = [varName(given.at(-2)), given.at(-1), true];
      }
      if (target === undefined || source === undefined) continue;
      if (source.type === 'object') scope.objects.set(target, source);
      const origin = this.origin(source, scope);
      if (origin) scope.fromInput.set(target, element ? { field: origin.field } : origin);
    }
    for (const n of nodes(definition.rule)) {
      const origin = isTerm(n['domain']) ? this.origin(n['domain'], scope) : undefined;
      const value = varName(n['value'] as OpaTerm | undefined);
      if (origin && value !== undefined) scope.fromInput.set(value, { field: origin.field });
    }
    return scope;
  }

  /** Where in the input a term comes from, or undefined when it does not, or not unchanged. */
  private origin(term: OpaTerm | undefined, scope: Scope, depth = 0): Origin | undefined {
    if (term === undefined || depth > MAX_DEPTH) return undefined;
    if (term.type === 'call') {
      const call = expressionCall(term)!;
      if (PASSES_ON.has(call.name)) return this.origin(call.args[0], scope, depth + 1);
      const key = call.name === 'object.get' ? text(call.args[1]) : undefined;
      const from = key === undefined ? undefined : this.origin(call.args[0], scope, depth + 1);
      return from && key !== undefined
        ? { field: key, ...(from.path ? { path: [...from.path, key] } : {}) }
        : undefined;
    }
    const names = path(term);
    const [start, ...rest] = names;
    if (start === undefined) return undefined;
    // `input.xs[_]` and `input.xs[i]` name an element: the path stops short.
    const whole = term.type === 'var' || names.length === elements(term).length;
    const lastName = elements(term).slice(1).map(text).filter(Boolean).at(-1);
    const under = (o: Origin): Origin => ({
      field: lastName ?? o.field,
      ...(whole && o.path ? { path: [...o.path, ...rest] } : {}),
    });
    const local = scope.fromInput.get(start);
    if (local) return under(local);
    if (start === 'input') return under({ field: 'input', path: [] });
    const imported = scope.definition.imports.get(start);
    if (imported?.[0] === 'input') {
      return under({ field: imported.at(-1)!, path: imported.slice(1) });
    }
    // A rule that only gives an input field a name: `host := input.host`.
    const [only, ...others] = this.pkg.byName.get(start) ?? [];
    if (only === undefined || others.length > 0 || only.rule.head.args) return undefined;
    if (only.rule.body.length !== 1 || !isFlag(only.rule.body[0]!.terms as OpaTerm, true)) {
      return undefined;
    }
    const named = this.origin(
      only.rule.head.value,
      { definition: only, fromInput: new Map(), objects: new Map() },
      depth + 1,
    );
    return named && under(named);
  }

  // ─── Checks that hold wherever they are ───────────────────────────────

  private defaultAllow(d: Definition): void {
    if (!d.rule.default || !isDecision(d) || d.rule.head.value === undefined) return;
    if (!grants(d.rule.head.value)) return;
    this.report(
      'default-allow',
      'high',
      d,
      d.rule,
      `\`${d.name}\` is true unless another definition says otherwise, so an input none of them decides, such as one with a field missing, is allowed.`,
    );
  }

  private requests(scope: Scope): void {
    for (const { name, args, at } of calls(scope.definition.rule)) {
      if (name !== 'http.send') continue;
      const request = scope.objects.get(varName(args[0]) ?? '') ?? args[0];
      if (request?.type !== 'object') continue;
      const field = (key: string) =>
        (request.value as Array<[OpaTerm, OpaTerm]>).find(([k]) => text(k) === key)?.[1];
      if (isFlag(field('tls_insecure_skip_verify'), true)) {
        this.report(
          'tls-verification-off',
          'high',
          scope.definition,
          at,
          'The request accepts any certificate, so whoever can answer in place of the server writes the response the policy decides on.',
        );
      }
      const from = this.urlOrigin(field('url'), scope);
      if (from) {
        this.report(
          'request-to-input-url',
          'high',
          scope.definition,
          at,
          `The host of the request comes from the input (\`${from}\`), so the caller chooses which server OPA contacts and what it answers.`,
        );
      }
    }
  }

  /** The input field that decides the host of a URL, or undefined. */
  private urlOrigin(url: OpaTerm | undefined, scope: Scope): string | undefined {
    let host = url;
    if (url?.type === 'call') {
      const { name, args } = expressionCall(url)!;
      if (name !== 'sprintf' || !/^(?:https?:\/\/)?%[sv]/.test(text(args[0]) ?? ''))
        return undefined;
      host = elements(args[1])[0];
    }
    const origin = this.origin(host, scope);
    return origin && (origin.path ? ['input', ...origin.path].join('.') : origin.field);
  }

  // ─── Tokens ───────────────────────────────────────────────────────────

  private tokens(): void {
    const decodes = this.pkg.definitions.flatMap((d) => {
      const at = this.claimsUsed(d);
      return at === undefined ? [] : [{ d, at }];
    });
    if (decodes.length === 0) return;
    const verifies = this.pkg.definitions.some((d) => this.verifiesIn(d));
    const imported = this.pkg.definitions.some((d) => this.refersToVerifier(d));
    const granting = this.pkg.definitions.filter(
      (d) => isDecision(d) && !d.rule.default && grants(d.rule.head.value),
    );
    for (const { d, at } of decodes) {
      const unverified =
        verifies || imported
          ? // Something here verifies a token: only a decision that reads these
            // claims and depends on no verification is certain.
            granting.some((g) => {
              const reached = this.dependencies(g);
              return (
                reached.has(d) &&
                ![...reached].some((r) => this.verifiesIn(r) || this.refersToVerifier(r))
              );
            })
          : !this.usedByVerifier;
      if (!unverified) continue;
      this.report(
        'unverified-jwt',
        'high',
        d,
        at,
        '`io.jwt.decode` does not check the signature, and nothing this decision depends on verifies the token. Anyone can write a token with these claims, unless something in front of OPA has already verified it.',
      );
    }
  }

  private verifiesIn(d: Definition): boolean {
    for (const { name } of calls(d.rule)) if (VERIFIES.test(name)) return true;
    return false;
  }

  private refersToVerifier(d: Definition): boolean {
    for (const n of nodes(contents(d))) {
      if (!isTerm(n) || (n.type !== 'ref' && n.type !== 'var')) continue;
      const names = path(n);
      const target = [...(d.imports.get(names[0] ?? '') ?? names.slice(0, 1)), ...names.slice(1)];
      if (target[0] === 'data' && this.verifiedElsewhere(target)) return true;
    }
    return false;
  }

  /** Where a definition decodes a token and reads its claims, or undefined. */
  private claimsUsed(d: Definition): Node | undefined {
    const isDecode = (t: OpaTerm | undefined) =>
      t?.type === 'call' && expressionCall(t)?.name === 'io.jwt.decode';
    const readsClaims = (within: unknown, start: (t: OpaTerm) => boolean) => {
      for (const n of nodes(within)) {
        if (!isTerm(n) || n.type !== 'ref') continue;
        const [first, index] = elements(n);
        if (first && start(first) && index?.type === 'number' && index.value === 1) return true;
      }
      return false;
    };
    if (readsClaims(d.rule, isDecode)) return this.decodeAt(d);
    for (const { name, args } of calls(d.rule)) {
      if ((name !== 'assign' && name !== 'eq') || !isDecode(args[1])) continue;
      const whole = varName(args[0]);
      const claims = elements(args[0])[1];
      const used =
        whole !== undefined
          ? varName(d.rule.head.value) === whole || readsClaims(d.rule, (t) => varName(t) === whole)
          : claims !== undefined && !(varName(claims) ?? '').startsWith('$');
      if (used) return this.decodeAt(d);
    }
    if (!isDecode(d.rule.head.value)) return undefined;
    const elsewhere = this.pkg.definitions.some((o) =>
      readsClaims(o.rule, (t) => varName(t) === d.name),
    );
    return elsewhere ? this.decodeAt(d) : undefined;
  }

  private decodeAt(d: Definition): Node {
    for (const { name, at } of calls(d.rule)) if (name === 'io.jwt.decode') return at;
    return d.rule as unknown as Node;
  }

  /** A definition and every definition in the package it depends on, however it uses them. */
  private dependencies(start: Definition): Set<Definition> {
    const reached = new Set([start]);
    // A set grows while it is walked, so this visits what is added too.
    for (const d of reached) {
      for (const n of nodes(contents(d))) {
        if (!isTerm(n) || (n.type !== 'ref' && n.type !== 'var')) continue;
        for (const next of definitionsAt(this.pkg, path(n))) reached.add(next);
      }
    }
    return reached;
  }

  // ─── Conditions that grant ────────────────────────────────────────────

  /** Look at each condition that has to hold for the decision, and into the helpers it calls. */
  private follow(scope: Scope, body: readonly OpaExpression[]): void {
    for (const expr of body) {
      const terms = expr.terms as unknown;
      if (expr.negated || expr.with !== undefined) continue;
      if (isNode(terms) && Array.isArray(terms['lhs']) && Array.isArray(terms['rhs'])) {
        // `a and b`, `a or b`
        this.follow(scope, terms['lhs'] as OpaExpression[]);
        this.follow(scope, terms['rhs'] as OpaExpression[]);
        continue;
      }
      if (isNode(terms) && terms['domain'] !== undefined) {
        this.follow(scope, terms['body'] as OpaExpression[]);
        continue;
      }
      const call = expressionCall(terms);
      if (call) this.match(call, scope, expr);
      const names = call ? call.name.split('.') : isTerm(terms) ? path(terms) : [];
      for (const helper of definitionsAt(this.pkg, names)) {
        if (helper.rule.default || !grants(helper.rule.head.value)) continue;
        const args = new Map<string, Origin>();
        (helper.rule.head.args ?? []).forEach((param, i) => {
          const origin = this.origin(call?.args[i], scope);
          const name = varName(param);
          if (origin && name !== undefined) args.set(name, origin);
        });
        // The same helper with the same arguments has nothing new to show.
        const way = JSON.stringify([...args]);
        const ways = this.followed.get(helper) ?? new Set<string>();
        if (ways.has(way)) continue;
        this.followed.set(helper, ways.add(way));
        this.follow(this.scope(helper, args), helper.rule.body);
      }
    }
  }

  /**
   * Does another condition beside this one also say what the value may be? What
   * gets past the one may then be stopped by the other, as in
   * `endswith(input.email, "corp.com")` next to
   * `split(input.email, "@")[1] == "corp.com"`.
   */
  private isNarrowed(origin: Origin, scope: Scope, at: OpaExpression): boolean {
    const isSame = (o: Origin | undefined): boolean =>
      o !== undefined && JSON.stringify(o) === JSON.stringify(origin);
    return scope.definition.rule.body.some((expr) => {
      const inside = [...nodes(expr)];
      if (expr.negated || inside.some((n) => (n as unknown) === at)) return false;
      const call = expressionCall(expr.terms);
      if (call === undefined) return false;
      const narrows =
        NARROWS.has(call.name) || definitionsAt(this.pkg, call.name.split('.')).length > 0;
      return narrows && inside.some((n) => isTerm(n) && isSame(this.origin(n, scope)));
    });
  }

  private match({ name, args }: Call, scope: Scope, at: OpaExpression): void {
    const d = scope.definition;
    const example = (origin: Origin, value: string | undefined) =>
      value === undefined
        ? undefined
        : `${origin.path ? ['input', ...origin.path].join('.') : origin.field}: ${JSON.stringify(value)}`;

    if (name === 'regex.match' || name === 're_match') {
      const pattern = text(args[0]);
      const origin = this.origin(args[1], scope);
      if (pattern === undefined || !origin || this.isNarrowed(origin, scope, at)) return;
      const open = openEnds(pattern, DOMAIN_FIELD.test(origin.field));
      if (!open) return;
      const where = open.start && open.end ? 'before or after' : open.start ? 'before' : 'after';
      const shown = pattern.length > 80 ? `${pattern.slice(0, 80)}...` : pattern;
      this.report(
        'unanchored-regex',
        open.example === undefined ? 'medium' : 'high',
        d,
        at,
        `The pattern \`${shown}\` is not anchored, so a value with anything ${where} the match is accepted.`,
        example(origin, open.example),
      );
      return;
    }

    if (name === 'endswith' || name === 'startswith') {
      const fixed = text(args[1]);
      const origin = this.origin(args[0], scope);
      const passes = fixed && origin ? passesDomain(name, fixed, origin.field) : undefined;
      if (passes === undefined || !origin || this.isNarrowed(origin, scope, at)) return;
      const end = name === 'endswith' ? 'before' : 'after';
      this.report(
        'open-domain-match',
        'high',
        d,
        at,
        `"${fixed}" has no separator ${end} it, so another domain that only ${name === 'endswith' ? 'ends' : 'starts'} the same is accepted.`,
        example(origin, passes),
      );
      return;
    }

    if (name === 'glob.match') {
      const pattern = text(args[0]) ?? '';
      const [, delimiters, value] = args;
      const none = delimiters?.type === 'null';
      const empty = delimiters?.type === 'array' && elements(delimiters).length === 0;
      const origin = this.origin(value, scope);
      if (!origin || !(none || empty) || !pattern.includes('/') || pattern.startsWith('arn:'))
        return;
      // A `*` that stands for a whole segment. In `/people*` any depth is
      // usually what was meant.
      const single = /(?<=^|\/)\*(?=\/|$)/;
      if (!single.test(pattern) || this.isNarrowed(origin, scope, at)) return;
      const plain = !/[?[{\\]/.test(pattern);
      const filled = none && pattern.endsWith('/*') ? '../admin' : 'a/b';
      this.report(
        'glob-crosses-separator',
        'medium',
        d,
        at,
        none
          ? `With \`null\` for the delimiters, \`*\` in "${pattern}" matches "/" as well, so it covers any depth.`
          : `Empty delimiters mean ["."], so \`*\` in "${pattern}" matches "/" as well and covers any depth.`,
        example(origin, plain ? pattern.replace(single, filled).replace(/\*+/g, 'x') : undefined),
      );
    }
  }

  /** A decision that rests on `every` over lists from the input and nothing else. */
  private emptyList(d: Definition): void {
    const lists: Array<Origin & { at: OpaExpression }> = [];
    const onlyEvery = (scope: Scope, seen: ReadonlySet<Definition>): boolean => {
      let found = false;
      for (const expr of scope.definition.rule.body) {
        const terms = expr.terms as unknown;
        const call = expressionCall(terms);
        if (expr.negated || expr.with !== undefined) return false;
        // Naming a part of the input is not a condition of its own here: the
        // list has to be there for `every` to hold.
        if (call?.name === 'assign' && this.origin(call.args[1], scope)) continue;
        if (isNode(terms) && isTerm(terms['domain'])) {
          const origin = this.origin(terms['domain'], scope);
          if (!origin) return false;
          lists.push({ ...origin, at: expr });
          found = true;
          continue;
        }
        const names = isTerm(terms) && !call ? path(terms) : [];
        const helper = definitionsAt(this.pkg, names).find(
          (h) =>
            !seen.has(h) &&
            !h.rule.default &&
            h.rule.head.args === undefined &&
            grants(h.rule.head.value) &&
            onlyEvery(this.scope(h), new Set([...seen, h])),
        );
        if (helper === undefined) return false;
        found = true;
      }
      return found;
    };
    if (!onlyEvery(this.scope(d), new Set([d])) || lists.length === 0) return;
    const input = {};
    for (const { path: at } of lists) {
      if (at === undefined || at.length === 0) continue;
      let node: Node = input;
      for (const key of at.slice(0, -1)) node = (node[key] ??= {}) as Node;
      node[at.at(-1)!] ??= [];
    }
    const known = lists.every((l) => l.path !== undefined && l.path.length > 0);
    this.report(
      'empty-list-passes',
      'medium',
      d,
      d.rule,
      `\`every\` is the only condition of \`${d.name}\`, and it holds for an empty list.`,
      known ? JSON.stringify(input) : undefined,
    );
  }
}

// ─── Domains ────────────────────────────────────────────────────────────

const DOMAIN = /^[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z][a-z-]+$/i;
const URL_HOST = /^https?:\/\/[^/@?#]+$/i;
const DOMAIN_FIELD =
  /(?:host|hostname|domain|email|mail|origin|server|registry|fqdn|issuer|upn|principal|username|user|sender|recipient)s?$/i;
const PREFIX_FIELD =
  /(?:image|registry|registries|repository|repo|host|hostname|domain|server|origin)s?$/i;

/** A value of `field` that passes the check and belongs to another domain, or undefined. */
function passesDomain(
  how: 'endswith' | 'startswith',
  fixed: string,
  field: string,
): string | undefined {
  if (how === 'endswith') {
    if (!DOMAIN.test(fixed) || !DOMAIN_FIELD.test(field)) return undefined;
    return /mail|user|upn|principal|sender|recipient/i.test(field)
      ? `me@evil${fixed}`
      : `evil${fixed}`;
  }
  if (URL_HOST.test(fixed)) {
    // After a port only the user-info form leads to another host.
    return /:\d+$/.test(fixed) ? `${fixed}@evil.example/` : `${fixed}.evil.example/`;
  }
  return DOMAIN.test(fixed) && PREFIX_FIELD.test(field) ? `${fixed}.evil.example/app` : undefined;
}

// ─── Regular expressions ────────────────────────────────────────────────

/** Split a pattern into its parts: escapes, classes, groups, single characters. */
function tokens(pattern: string): string[] | undefined {
  const out: string[] = [];
  for (let i = 0; i < pattern.length;) {
    let end = i + 1;
    if (pattern[i] === '\\') end = i + 2;
    else if (pattern[i] === '[') {
      end = pattern[i + 1] === '^' ? i + 3 : i + 2;
      while (end < pattern.length && pattern[end] !== ']') end += pattern[end] === '\\' ? 2 : 1;
      end++;
    } else if (pattern[i] === '(') {
      let depth = 0;
      let inClass = false;
      for (end = i; end < pattern.length; end++) {
        const c = pattern[end];
        if (c === '\\') end++;
        else if (inClass) inClass = c !== ']';
        else if (c === '[') inClass = true;
        else if (c === '(') depth++;
        else if (c === ')' && --depth === 0) break;
      }
      end++;
    }
    if (end > pattern.length) return undefined;
    out.push(pattern.slice(i, end));
    i = end;
  }
  return out;
}

const QUANTIFIER = /^(?:[*+?]|\{\d+(?:,\d*)?\})$/;

/** Attach each quantifier to what it repeats: `["a+", "b"]`. */
function units(parts: readonly string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < parts.length; i++) {
    let quantifier = parts[i]!;
    if (quantifier === '{') {
      const close = parts.indexOf('}', i);
      quantifier = close === -1 ? '{' : parts.slice(i, close + 1).join('');
      if (QUANTIFIER.test(quantifier)) i = close;
      else quantifier = '{';
    }
    if (QUANTIFIER.test(quantifier) && out.length > 0) out[out.length - 1] += quantifier;
    else out.push(quantifier);
  }
  return out;
}

function alternatives(parts: readonly string[]): string[][] {
  const out: string[][] = [[]];
  for (const p of parts) {
    if (p === '|') out.push([]);
    else out.at(-1)!.push(p);
  }
  return out;
}

/** Is a value free to go on past this part, though the author did not say so? */
function isOpen(unit: string | undefined, side: 'start' | 'end'): boolean {
  if (unit === undefined) return false;
  const group = /^\((?:\?(?:P?<\w+>|:))?([^?].*)\)$/s.exec(unit);
  if (group) {
    // An anchor anywhere inside means the end was thought about: `(^|\.)corp`.
    if (/\^|\\A|\$|\\z/.test(group[1]!)) return false;
    const inner = tokens(group[1]!);
    if (inner === undefined) return false;
    return alternatives(inner).some((alt) => {
      const list = units(alt);
      return isOpen(side === 'start' ? list[0] : list.at(-1), side);
    });
  }
  // Letters, digits, classes and the escapes for them. A separator (`/`, `@`,
  // `\.`), `\b` or `.*` at the edge is a boundary, or openness on purpose.
  // `[^/]+` at the end meant one segment, and the next one may follow it.
  if (/^\[\^/.test(unit)) return side === 'end';
  return /^(?:[A-Za-z0-9]|\\[wd]|\[)/.test(unit) && !/^\[\\?[^\w\\]\]/.test(unit);
}

/**
 * The ends at which a pattern accepts more than it says, with a value that
 * shows it when the pattern is plain text. Undefined when it is anchored,
 * open on purpose, or not understood.
 */
export function openEnds(
  pattern: string,
  hostField = false,
): { start: boolean; end: boolean; example?: string } | undefined {
  const flags = /^\(\?([a-zA-Z]+)\)/.exec(pattern);
  // With `m`, ^ and $ match at line breaks as well.
  if (flags?.[1]?.includes('m')) return undefined;
  const parts = tokens(flags ? pattern.slice(flags[0].length) : pattern);
  if (parts === undefined) return undefined;
  const wrapped = parts.length === 1 ? /^\((?:\?:)?([^?].*)\)$/s.exec(parts[0]!) : null;
  if (wrapped) return openEnds(wrapped[1]!, hostField);

  let found: { start: boolean; end: boolean; example?: string } | undefined;
  for (const alternative of alternatives(parts)) {
    const list = units(alternative);
    const start = isOpen(list[0], 'start');
    const end = isOpen(list.at(-1), 'end');
    if (!start && !end) continue;
    const example = passesPattern(list, start, hostField);
    found = {
      start: start || (found?.start ?? false),
      end: end || (found?.end ?? false),
      ...((found?.example ?? example) ? { example: found?.example ?? example } : {}),
    };
  }
  return found;
}

/** For an alternative that is plain text between its anchors, a longer value it accepts. */
function passesPattern(
  list: readonly string[],
  openStart: boolean,
  hostField: boolean,
): string | undefined {
  const bare = list.filter((u, i) => {
    const anchor = i === 0 ? /^(?:\^|\\A)$/ : /^(?:\$|\\z)$/;
    return !((i === 0 || i === list.length - 1) && anchor.test(u));
  });
  let plain = '';
  for (const [i, unit] of bare.entries()) {
    if (i === 0 && /^\.[*+]$/.test(unit)) {
      plain += 'me';
      continue;
    }
    // An unescaped dot accepts a dot too.
    const char =
      /^\\([^A-Za-z0-9])$/.exec(unit)?.[1] ?? (/^[^\\[({*+?^$|]$/.test(unit) ? unit : '');
    if (char === '') return undefined;
    plain += char;
  }
  if (plain === '') return undefined;
  if (openStart) return hostField && DOMAIN.test(plain) ? `evil${plain}` : `other-${plain}`;
  const host = URL_HOST.test(plain) || DOMAIN.test(plain.split('@').at(-1)!);
  return host ? `${plain}.evil.example` : `${plain}-other`;
}

/**
 * Check every package among `modules`. `sources` gives the text of the
 * modules that were not parsed, by package path such as `data.lib.jwt`, to
 * know which of them verify signatures and which packages use each other.
 */
export function auditModules(
  modules: readonly AuditModule[],
  sources: ReadonlyArray<{ pkg: string; source: string }>,
): AuditHit[] {
  const verifiers = sources.filter((s) => verifiesSignatures(s.source));
  const verifiedElsewhere = (at: readonly string[]) => {
    const ref = `${at.join('.')}.`;
    return verifiers.some(({ pkg }) => ref.startsWith(`${pkg}.`));
  };
  return readPackages(modules)
    .filter((p) => !p.path.at(-1)?.endsWith('_test'))
    .flatMap((p) => {
      const name = p.path.join('.');
      const used = new RegExp(`(?<![\\w.])${name.replace(/[\\^$.*+?()[\]{}|]/g, '\\$&')}(?![\\w])`);
      const usedByVerifier = verifiers.some((v) => v.pkg !== name && used.test(v.source));
      return new PackageAudit(p, verifiedElsewhere, usedByVerifier).run();
    });
}
