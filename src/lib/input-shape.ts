/**
 * What a set of Rego modules reads from `input` and `data`, and how it tests
 * what it reads, followed through the bindings a policy actually uses.
 *
 * Collecting only references that start with `input` misses most of a real
 * policy: `some c in input.request.object.spec.containers` followed by
 * `c.image`, a rule `pod_spec := input.request.object.spec` read as
 * `pod_spec.containers`, `import input as tfplan`, a set of containers built
 * in one file and searched in another, `trusted(c)`. So the modules are
 * evaluated abstractly: every term gives a `Value`, which holds the places in
 * `input` and `data` it may come from and the constants it may be, and a
 * reference through a variable, an import, a rule of any package or a
 * function parameter ends at the place underneath.
 *
 * The same evaluation serves two questions. Over all clauses of all rules it
 * gives the shape of the input. Restricted to one clause, and to one clause of
 * each rule that clause relies on, it gives the conditions an input has to
 * meet for the clause to hold, which is what a test input is built from.
 *
 * It is an approximation in both directions and is only used where OPA has
 * the last word, or where the reader is told.
 */
import { packagePath, type AstExpr, type AstModule, type AstRule } from './policy-modules.js';
import {
  groundLiteral,
  keySegment,
  refSegment,
  ruleRefName,
  type AstRuleHead,
  type AstTerm,
} from './rego-names.js';

/**
 * One step down a document: a string key, `null` for an element of an array
 * (`[_]`, `some x in`), a number for the element at that index, `ANY` for any
 * key of an object or element of an array (`some k, v in`, a key held in a
 * variable).
 */
export type Segment = string | number | null;
export const ANY = '*';
/** Not a step: the key itself, `k` in `some k, v in x`, as the last segment. */
export const KEY = '\u0000key';

/** A path below `input`. */
export type InputPath = Segment[];
/** A path whose first segment is the document, `input` or `data`. */
export type DocPath = Segment[];

export type ScalarType = 'string' | 'number' | 'boolean' | 'null' | 'array' | 'object';

export type TestOp =
  | 'equal'
  | 'neq'
  | 'lt'
  | 'lte'
  | 'gt'
  | 'gte'
  | 'startswith'
  | 'endswith'
  | 'contains'
  /** An address in a network: `net.cidr_contains("10.0.0.0/8", input.ip)`. */
  | 'inside'
  /** The same negated, for an address in none of them. */
  | 'outside'
  /** The value stands alone as a condition: anything but `false`. */
  | 'truthy'
  /** The value is used, so it has to be there. */
  | 'present';

/** One thing a clause asks of one value it reads. */
export interface PathTest {
  path: DocPath;
  op: TestOp;
  /** Constants it is compared with; any one of them will do. */
  values?: AstTerm[];
  /** Another value it is compared with. */
  other?: DocPath;
  /** The clause needs the test to fail (`not`). */
  negated?: boolean;
  /** The test is on `count(...)` of the value. */
  count?: boolean;
  /** The test is on the value after `lower`, `trim` or the like. */
  converted?: boolean;
}

export type RuleKind = 'complete' | 'set' | 'object' | 'function';

/** One definition of a rule, an `else` branch included. */
export interface RuleClause {
  file: string;
  row?: number;
  isDefault: boolean;
  /** 0 for the rule itself, 1 for its first `else`, and so on. */
  branch: number;
  head: AstRuleHead;
  body: AstExpr[];
  rule: AstRule;
}

export interface RuleShape {
  /** Below `data`: `['app', 'allow']`. */
  path: string[];
  package: string[];
  /** Below its package, as Rego spells it: `a.b["c-d"]`. */
  name: string;
  kind: RuleKind;
  clauses: RuleClause[];
  /** Places in `input` its own clauses read. */
  input: DocPath[];
  /** Places in `data` they read that no loaded rule defines. */
  data: DocPath[];
  /** Rules and functions they use, as paths below `data`. */
  uses: string[][];
  /** Built-ins they call whose answer does not only depend on their arguments. */
  volatile: string[];
}

export interface PolicyShape {
  /** Every place in `input` the policy reads, an index as `null`. */
  paths: InputPath[];
  /** Types the policy shows a path to have, by `pathKey(['input', ...path])`. */
  types: Map<string, Set<ScalarType>>;
  /** A string a built-in accepts for a path, where one is picky (dates, CIDRs). */
  samples: Map<string, string>;
  /** Every test on a value, across all rules, by `pathKey`. */
  tests: Map<string, PathTest[]>;
  rules: RuleShape[];
  /**
   * What has to be true for one clause of a rule to hold, as alternatives:
   * the first uses the first definition of every rule the clause relies on,
   * the others each change one of those choices.
   */
  conditions: (rule: RuleShape, clause: RuleClause, limit?: number) => PathTest[][];
}

/** One key per path; the elements of an array share theirs whatever their index. */
export const pathKey = (path: DocPath): string =>
  JSON.stringify(path.map((s) => (typeof s === 'number' ? null : s)));

/** `input.spec.containers[].image`: `[]` for an element of an array, `[*]` for any key. */
export function renderDocPath([root, ...path]: DocPath): string {
  let out = String(root);
  for (const seg of path) {
    out += seg === ANY ? '[*]' : typeof seg === 'string' ? keySegment(seg) : '[]';
  }
  return out;
}

const NO_WORD =
  /^(?:den(?:y|ied|ies|ials?)$|violat|warn|reject|block|forbid|refus|err|fail|disallow|unauth|unapprov|untrust|unsafe|unverified|insecur|invalid|illegal|missing|prohibit|vulnerab|noncomplian|suspend|revok|banned|(?:finding|issue|problem)s?$)/;
const YES_WORD =
  /^(?:allow|permit|authz$|authori[sz]|grant|accept|admit|approv|eligible|complian|valid|(?:trusted|safe|secure|ok|can|may|pass|passe[ds])$)/;
const NOT_WORD = /^(?:not?|non|never|without|cannot)$/;

/**
 * What a rule says when it holds, which only its name tells: no for `deny`,
 * `is_denied`, `not_allowed` and `insecure_images`, yes for `allow` and
 * `no_violations`. Undefined for `result`, and for a name with words of both
 * kinds, such as `authorization_failed`.
 */
export function verdictOf(name: string): 'yes' | 'no' | undefined {
  const words = name
    .replace(/([a-z])([A-Z])/g, '$1_$2')
    .toLowerCase()
    .split(/[^a-z]+/);
  const kinds = new Set(
    words.flatMap((word) => (NO_WORD.test(word) ? ['no'] : YES_WORD.test(word) ? ['yes'] : [])),
  );
  if (kinds.size !== 1) return undefined;
  const isNo = kinds.has('no') !== words.some((word) => NOT_WORD.test(word));
  return isNo ? 'no' : 'yes';
}

export const saysNo = (name: string): boolean => verdictOf(name) === 'no';

/** A rule named `test_...` or `todo_test_...`, which `opa test` runs. */
export const isTestRule = (rule: RuleShape): boolean => /^(?:todo_)?test_/.test(rule.name);

/** What a term may be: places in the documents, constants, or a collection of either. */
interface Value {
  paths: DocPath[];
  literals: AstTerm[];
  /** Entries under a constant key, for an object or an array written out. */
  fields?: Map<string, Value>;
  /** Any other entry, for a set, a comprehension or an object with computed keys. */
  items?: Value;
  /** The keys of those entries. */
  keys?: Value;
  /** A set, whose keys are its entries. */
  isSet?: boolean;
  /** A package or a rule, or `data` itself. */
  node?: RuleNode;
  /** The rule at `node` is not evaluated yet, so that the next key can be given to it. */
  pending?: boolean;
  /** `count(...)` of this. */
  countOf?: Value;
  /** `split(place, delimiter)`, or the first part of it. */
  splitOf?: { path: DocPath; delimiter: string; first?: boolean };
  /** Passed through a built-in such as `lower`, so its type is not the place's. */
  converted?: boolean;
  /** The result of a built-in that always gives this type. */
  type?: ScalarType;
}

const NOTHING: Value = { paths: [], literals: [] };

/** Bounds on what a hostile or generated policy can make the walk do. */
const MAX_PATHS = 200;
const MAX_DEPTH = 100;
/** Definitions evaluated for one of them, through all it uses, and in all. */
const MAX_RUNS_EACH = 5_000;
const MAX_RUNS = 200_000;
/** Conditions of one definition. */
const MAX_TESTS = 500;

function isTerm(x: unknown): x is AstTerm {
  return typeof x === 'object' && x !== null && !Array.isArray(x) && 'type' in x;
}

const isNumeric = (v: Value): boolean =>
  v.type === 'number' || v.literals.some((l) => l.type === 'number');

const isWildcard = (name: string): boolean => name === '_' || name.startsWith('$');

function join(values: readonly Value[]): Value {
  const live = values.filter((v) => v !== NOTHING);
  if (live.length <= 1) return live[0] ?? NOTHING;
  const out: Value = { paths: [], literals: [] };
  const seen = new Set<string>();
  const once = (key: string): boolean => !seen.has(key) && seen.add(key) !== undefined;
  const fields = new Map<string, Value[]>();
  for (const v of live) {
    for (const p of v.paths) {
      if (out.paths.length < MAX_PATHS && once(`p${JSON.stringify(p)}`)) out.paths.push(p);
    }
    for (const l of v.literals) {
      if (out.literals.length < MAX_PATHS && once(`l${JSON.stringify(l)}`)) out.literals.push(l);
    }
    for (const [k, f] of v.fields ?? []) fields.set(k, [...(fields.get(k) ?? []), f]);
    out.node ??= v.node;
    out.type ??= v.type;
    if (v.isSet) out.isSet = true;
    out.countOf ??= v.countOf;
    out.splitOf ??= v.splitOf;
    if (v.converted) out.converted = true;
  }
  if (fields.size > 0) out.fields = new Map([...fields].map(([k, vs]) => [k, join(vs)]));
  const items = live.flatMap((v) => v.items ?? []);
  if (items.length > 0) out.items = join(items);
  const keys = live.flatMap((v) => v.keys ?? []);
  if (keys.length > 0) out.keys = join(keys);
  return out;
}

const place = (paths: DocPath[]): Value => (paths.length > 0 ? { paths, literals: [] } : NOTHING);

/** The place one step further down, or the same one at the deepest looked at. */
const into = (path: DocPath, segment: DocPath[number]): DocPath =>
  path.length < MAX_DEPTH ? [...path, segment] : path;

/** A ref made of a var and plain string keys, dotted: `object.get`, `count`. */
function refName(t: AstTerm | undefined): string | undefined {
  if (!t || t.type !== 'ref' || !Array.isArray(t.value)) return undefined;
  const parts: string[] = [];
  for (const [i, seg] of (t.value as AstTerm[]).entries()) {
    if (i === 0 ? seg.type !== 'var' : seg.type !== 'string') return undefined;
    parts.push(String(seg.value));
  }
  return parts.join('.');
}

// Maps, since a policy may name a call anything, `constructor` included.

const TYPE_CHECKS = new Map<string, ScalarType>([
  ['is_string', 'string'],
  ['is_number', 'number'],
  ['is_boolean', 'boolean'],
  ['is_null', 'null'],
  ['is_array', 'array'],
  ['is_object', 'object'],
]);

/** The types built-ins ask of their arguments, where it is one type. */
const ARGUMENT_TYPES = new Map<string, ReadonlyArray<ScalarType | undefined>>(
  (
    [
      [
        ['string', 'string'],
        [
          ...['startswith', 'endswith', 'contains', 'split', 'indexof', 'indexof_n', 'replace'],
          ...['trim', 'trim_prefix', 'trim_suffix', 'trim_left', 'trim_right'],
          ...['regex.match', 'regex.find_n', 'regex.split', 'net.cidr_contains'],
          ...['semver.compare', 'time.parse_ns'],
        ],
      ],
      [
        ['string'],
        [
          ...['lower', 'upper', 'trim_space', 'substring', 'strings.reverse'],
          ...['urlquery.decode', 'urlquery.encode', 'base64.encode', 'base64.decode'],
          ...['base64url.decode', 'json.unmarshal', 'yaml.unmarshal'],
          ...['time.parse_rfc3339_ns', 'time.parse_duration_ns', 'units.parse'],
          ...['units.parse_bytes', 'io.jwt.decode', 'io.jwt.decode_verify'],
        ],
      ],
      [
        ['number', 'number'],
        ['mul', 'div', 'rem', 'plus', 'round', 'ceil', 'floor', 'abs'],
      ],
      [['object'], ['object.keys', 'object.remove', 'object.filter', 'json.filter', 'json.remove']],
      [['array'], ['sum', 'product', 'max', 'min', 'array.slice', 'array.reverse']],
      [['object', 'object'], ['object.union']],
      [['array', 'array'], ['array.concat']],
      [['string', 'array'], ['concat']],
      [[undefined, 'string'], ['strings.replace_n']],
      [['string', undefined, 'string'], ['glob.match']],
      [['string', 'string', 'string'], ['regex.replace']],
    ] as Array<[Array<ScalarType | undefined>, string[]]>
  ).flatMap(([types, names]) => names.map((name) => [name, types] as const)),
);

/** An argument the built-in accepts, where most strings make it fail. */
const SAMPLE_ARGUMENTS = new Map<string, readonly string[]>([
  ['time.parse_rfc3339_ns', ['2026-01-01T00:00:00Z']],
  ['time.parse_duration_ns', ['1h']],
  ['units.parse', ['100m']],
  ['units.parse_bytes', ['128Mi']],
  ['net.cidr_contains', ['10.0.0.0/8', '10.0.0.1']],
  ['semver.compare', ['1.2.3', '1.2.3']],
  ['json.unmarshal', ['{}']],
  ['base64.decode', ['eA==']],
  ['base64url.decode', ['eA']],
]);

const NUMERIC_RESULT = new Set([
  'plus',
  'mul',
  'div',
  'rem',
  'round',
  'ceil',
  'floor',
  'abs',
  'sum',
  'product',
  'to_number',
  'time.now_ns',
  'time.parse_rfc3339_ns',
  'time.parse_duration_ns',
  'time.parse_ns',
  'time.add_date',
  'units.parse',
  'units.parse_bytes',
]);

/** Built-ins that depend on the network, the clock, chance or the host. */
const VOLATILE = new Set([
  'http.send',
  'net.lookup_ip_addr',
  // Their schema can refer to a URL or a file.
  'json.match_schema',
  'json.verify_schema',
  'opa.runtime',
  'rand.intn',
  'time.now_ns',
  'uuid.rfc4122',
]);

/** Built-ins whose result still says something about their first argument. */
const PASS_THROUGH = new Set([
  'lower',
  'upper',
  'trim',
  'trim_space',
  'trim_left',
  'trim_right',
  'trim_prefix',
  'trim_suffix',
  'to_number',
]);

/** Built-ins that return a collection made of the entries of their arguments. */
const COMBINING = new Set([
  'or',
  'and',
  'minus',
  'array.concat',
  'array.slice',
  'array.reverse',
  'sort',
  'object.union',
  'object.filter',
  'object.remove',
  'json.filter',
  'json.remove',
]);

const FLIPPED: Partial<Record<TestOp, TestOp>> = { lt: 'gt', gt: 'lt', lte: 'gte', gte: 'lte' };

/** `x == y`, `x < y` and the string tests, by the name OPA parses them to. */
const COMPARISONS = new Map<string, TestOp>([
  ['equal', 'equal'],
  ['eq', 'equal'],
  ['neq', 'neq'],
  ['lt', 'lt'],
  ['lte', 'lte'],
  ['gt', 'gt'],
  ['gte', 'gte'],
  ['startswith', 'startswith'],
  ['endswith', 'endswith'],
  ['contains', 'contains'],
]);

// ─── The rules of all modules ─────────────────────────────────────────────────

/** `data` as the tree of packages and rules the modules define. */
interface RuleNode {
  path: string[];
  children: Map<string, RuleNode>;
  rule?: Definition;
}

interface ModuleScope {
  file: string;
  pkg: RuleNode;
  /** First names of the package's own rules, from whichever file. */
  names: Set<string>;
  imports: Map<string, AstTerm[]>;
}

interface Definition extends RuleShape {
  scopes: Map<RuleClause, ModuleScope>;
}

function child(node: RuleNode, name: string): RuleNode {
  let next = node.children.get(name);
  if (next === undefined) {
    next = { path: [...node.path, name], children: new Map() };
    node.children.set(name, next);
  }
  return next;
}

/**
 * The constant names a head starts with, and the terms after them. OPA's
 * `head.name` is a ref head's first segment only, so `a.k(x)` was not seen
 * as a function and `a.role := ...` was read as a rule `a`. A key OPA also
 * sets on a head it gives no ref for (`obj[k] := v` from an old binary) is
 * the one term after the name.
 */
function headNames(head: AstRuleHead): { names: string[]; rest: AstTerm[] } {
  const ref = head.ref ?? [];
  if (typeof ref[0]?.value !== 'string') {
    if (head.name === undefined || head.name === '') return { names: [], rest: [] };
    const rest = head.key !== undefined && head.value !== undefined ? [head.key] : [];
    return { names: [head.name], rest };
  }
  let n = 1;
  while (n < ref.length && refSegment(ref[n]!) !== undefined) n++;
  return { names: ref.slice(0, n).map((t) => String(t.value)), rest: ref.slice(n) };
}

/** `deny contains msg`, and v0's `deny[msg]`: a key and no value. */
const isSetHead = (head: AstRuleHead): boolean =>
  head.key !== undefined && head.value === undefined;

function kindOf(head: AstRuleHead, rest: AstTerm[]): RuleKind {
  if (Array.isArray(head.args)) return 'function';
  if (rest.length > 0) return 'object';
  return isSetHead(head) ? 'set' : 'complete';
}

interface Program {
  root: RuleNode;
  rules: Definition[];
}

function buildProgram(modules: ReadonlyArray<{ file: string; ast: AstModule }>): Program {
  const root: RuleNode = { path: [], children: new Map() };
  const rules: Definition[] = [];
  const namesOf = new Map<RuleNode, Set<string>>();

  for (const { file, ast } of modules) {
    const pkgPath = packagePath(ast);
    const pkg = pkgPath.reduce(child, root);
    let names = namesOf.get(pkg);
    if (names === undefined) namesOf.set(pkg, (names = new Set()));

    const imports = new Map<string, AstTerm[]>();
    for (const imp of ast.imports ?? []) {
      const terms = Array.isArray(imp.path?.value) ? (imp.path.value as AstTerm[]) : [];
      const first = terms[0]?.value;
      const name = imp.alias ?? terms.at(-1)?.value;
      // `import rego.v1` and `import future.keywords` name no document.
      if ((first === 'input' || first === 'data') && typeof name === 'string') {
        imports.set(name, terms);
      }
    }
    const scope: ModuleScope = { file, pkg, names, imports };

    for (const rule of ast.rules ?? []) {
      const head = rule.head ?? {};
      const { names: headPath, rest } = headNames(head);
      const named = ruleRefName(head);
      if (headPath.length === 0 || named === undefined) continue;
      names.add(headPath[0]!);
      const node = headPath.reduce(child, pkg);
      if (node.rule === undefined) {
        node.rule = {
          path: node.path,
          package: pkg.path,
          name: named.name,
          kind: kindOf(head, rest),
          clauses: [],
          input: [],
          data: [],
          uses: [],
          volatile: [],
          scopes: new Map(),
        };
        rules.push(node.rule);
      }
      const def = node.rule;
      // An `else` carries a value and a body; its name and arguments are the rule's.
      for (let r: AstRule | undefined = rule, branch = 0; r !== undefined; r = r.else, branch++) {
        const clause: RuleClause = {
          file,
          row: r.location?.row,
          isDefault: r.default === true,
          branch,
          head: branch === 0 ? head : { ...head, value: r.head?.value, key: r.head?.key },
          body: r.body ?? [],
          rule: r,
        };
        def.clauses.push(clause);
        def.scopes.set(clause, scope);
      }
    }
  }
  return { root, rules };
}

// ─── Evaluation ───────────────────────────────────────────────────────────────

/** What the evaluation reports as it goes. */
interface Observer {
  read: (path: DocPath, negated: boolean, by: Definition) => void;
  test: (test: PathTest) => void;
  type: (path: DocPath, type: ScalarType) => void;
  sample: (path: DocPath, sample: string) => void;
  uses: (rule: Definition, by: Definition) => void;
  calls: (builtin: string, by: Definition) => void;
  /** The definitions of a rule to follow where another relies on it. */
  choose: (rule: Definition) => RuleClause[];
  /** Follow both sides of an `or`, not only the first. */
  bothSides: boolean;
}

interface Env {
  scope: ModuleScope;
  vars: Map<string, Value>;
  /** Variables read before anything bound them: OPA reorders a body, this does not. */
  missed: Set<string>;
  /** Variables the body goes on to ask to be empty (`count(violations) == 0`). */
  empty: Set<string>;
  /** Variables whoever evaluates the body has given a value, which the body has to match. */
  given: Set<string>;
}

class Evaluation {
  private readonly values = new Map<string, Value>();
  private readonly active = new Set<Definition>();
  private runs = 0;
  private runsAllowed = 0;
  /** Under an odd number of `not`. */
  private negated = false;
  private by!: Definition;

  constructor(
    private readonly program: Program,
    private readonly observer: Observer,
  ) {}

  /** Evaluate one clause for its own sake. */
  clause(def: Definition, clause: RuleClause): void {
    this.runsAllowed = Math.min(this.runs + MAX_RUNS_EACH, MAX_RUNS);
    this.within(def, () => this.runClause(def, clause, []));
  }

  private within<T>(def: Definition, run: () => T): T {
    const outer = this.by;
    this.by = def;
    this.active.add(def);
    try {
      return run();
    } finally {
      this.active.delete(def);
      this.by = outer;
    }
  }

  private under<T>(negate: boolean, run: () => T): T {
    const outer = this.negated;
    this.negated = negate ? !outer : outer;
    try {
      return run();
    } finally {
      this.negated = outer;
    }
  }

  /** `key` is the first computed key of the head, when what refers to the rule names it. */
  private runClause(def: Definition, clause: RuleClause, args: Value[], key?: AstTerm): Value {
    if (++this.runs > this.runsAllowed) return NOTHING;
    const { head } = clause;
    const env: Env = {
      scope: def.scopes.get(clause)!,
      vars: new Map(),
      missed: new Set(),
      empty: new Set(),
      given: new Set(),
    };
    const variable = key === undefined ? undefined : headNames(head).rest[0];
    if (variable?.type === 'var' && !isWildcard(String(variable.value))) {
      env.vars.set(String(variable.value), this.constant(key!));
      env.given.add(String(variable.value));
    }
    (head.args ?? []).forEach((a, i) => this.bind(a, args[i] ?? NOTHING, env));
    this.body(clause.body, env);
    return this.headValue(head, env);
  }

  /** The document a clause contributes to, nested under the keys in its head. */
  private headValue(head: AstRuleHead, env: Env): Value {
    let value: Value;
    if (isSetHead(head)) value = { ...NOTHING, items: this.term(head.key, env), isSet: true };
    else if (head.value === undefined) value = this.constant({ type: 'boolean', value: true });
    else value = this.term(head.value, env);
    for (const key of headNames(head).rest.reverse()) {
      value =
        key.type === 'string'
          ? { ...NOTHING, fields: new Map([[String(key.value), value]]) }
          : { ...NOTHING, items: value, keys: this.term(key, env) };
    }
    return value;
  }

  private constant(term: AstTerm): Value {
    return { paths: [], literals: [term] };
  }

  /** The value of a rule, over the clauses the observer chose. */
  private ruleValue(def: Definition, head?: AstTerm): Value {
    this.observer.uses(def, this.by);
    // Without its arguments a function has no value; a rule that depends on
    // itself does not compile, but parses.
    if (def.kind === 'function' || this.active.has(def)) return NOTHING;
    const given = def.kind === 'object' ? head : undefined;
    const key = JSON.stringify([this.negated, def.path, given]);
    const known = this.values.get(key);
    if (known !== undefined) return known;
    const value = this.within(def, () =>
      join(this.observer.choose(def).map((clause) => this.runClause(def, clause, [], given))),
    );
    this.values.set(key, value);
    return value;
  }

  private callFunction(def: Definition, args: Value[]): Value {
    this.observer.uses(def, this.by);
    if (this.active.has(def)) return NOTHING;
    return this.within(def, () =>
      join(this.observer.choose(def).map((clause) => this.runClause(def, clause, args))),
    );
  }

  /** A value with its rule evaluated; `key` is the entry of it that is asked for. */
  private settled(value: Value, key?: AstTerm): Value {
    const { node, pending } = value;
    if (pending !== true || node === undefined) return value;
    const own = node.rule === undefined ? NOTHING : this.ruleValue(node.rule, key);
    return node.children.size === 0 ? own : { ...own, node };
  }

  // ── References ──

  /** What a name stands for, in the order OPA resolves it: a local, an import, a rule. */
  private variable(name: string, env: Env): Value {
    const local = env.vars.get(name);
    if (local !== undefined) return local;
    if (name === 'input') return place([['input']]);
    if (name === 'data') return { ...NOTHING, node: this.program.root };
    const imported = env.scope.imports.get(name);
    if (imported !== undefined) {
      const [head, ...rest] = imported;
      const outer: Env = { ...env, vars: new Map() };
      return rest.reduce<Value>(
        (value, key) => this.step(value, key, outer),
        this.variable(String(head!.value), outer),
      );
    }
    if (env.scope.names.has(name)) {
      return { ...NOTHING, node: env.scope.pkg.children.get(name)!, pending: true };
    }
    if (!isWildcard(name)) env.missed.add(name);
    return NOTHING;
  }

  private isUnbound(term: AstTerm, env: Env): boolean {
    if (term.type !== 'var') return false;
    const name = String(term.value);
    if (name === 'input' || name === 'data') return false;
    return !(env.vars.has(name) || env.scope.imports.has(name) || env.scope.names.has(name));
  }

  /** One key further down a value. */
  private step(from: Value, key: AstTerm, env: Env): Value {
    const value = this.settled(from, key.type === 'string' ? key : undefined);
    if (key.type === 'string') return this.field(value, String(key.value));
    if (key.type === 'number') return this.field(value, Number(key.value));

    if (this.isUnbound(key, env)) {
      const name = String(key.value);
      const entries = this.entries(value, isWildcard(name) ? null : ANY);
      if (!isWildcard(name)) {
        // `containers[c]` names the element of a set and the key of anything else.
        env.vars.set(name, value.isSet === true ? entries : this.keysOf(value));
      }
      return entries;
    }

    const chosen = this.term(key, env);
    if (value.isSet === true) this.compare('equal', chosen, value.items ?? NOTHING);
    const names = chosen.literals.filter((l) => l.type === 'string');
    const fixed = names.map((l) => this.field(value, String(l.value)));
    if (names.length > 0 && chosen.paths.length === 0) return join(fixed);
    for (const at of value.paths) this.relate(into(at, KEY), 'equal', chosen);
    return join([...fixed, this.entries(value, ANY)]);
  }

  /** The entry under a constant key or index. */
  private field(value: Value, segment: string | number): Value {
    const name = String(segment);
    if (value.splitOf !== undefined) {
      return segment === 0 ? { ...NOTHING, splitOf: { ...value.splitOf, first: true } } : NOTHING;
    }
    const found: Value[] = [place(value.paths.map((p) => into(p, segment)))];
    const own = value.fields?.get(name);
    if (own !== undefined) found.push(own);
    else if (value.items !== undefined) {
      found.push(value.items);
      if (value.keys !== undefined) {
        this.compare('equal', value.keys, this.constant({ type: 'string', value: name }));
      }
    }
    if (value.node !== undefined) {
      const below = value.node.children.get(name);
      // A name no module defines below a package is base data.
      found.push(
        below === undefined
          ? place([['data', ...value.node.path, segment]])
          : { ...NOTHING, node: below, pending: true },
      );
    }
    return join(found);
  }

  /** Every entry of a collection. */
  private entries(value: Value, segment: null | typeof ANY): Value {
    return join([
      place(value.paths.map((p) => into(p, segment))),
      ...(value.fields?.values() ?? []),
      value.items ?? NOTHING,
      ...[...(value.node?.children.values() ?? [])].map((node) =>
        this.settled({ ...NOTHING, node, pending: true }),
      ),
    ]);
  }

  private keysOf(value: Value): Value {
    return join([
      place(value.paths.map((p) => into(p, KEY))),
      value.keys ?? NOTHING,
      ...[...(value.fields?.keys() ?? [])].map((k) => this.constant({ type: 'string', value: k })),
    ]);
  }

  private read(found: Value): Value {
    const value = this.settled(found);
    for (const path of value.paths) {
      if (path.length > 1 && path.at(-1) !== KEY) {
        this.observer.read(path, this.negated, this.by);
      }
    }
    return value;
  }

  // ── Terms ──

  private term(t: unknown, env: Env): Value {
    if (!isTerm(t)) return NOTHING;
    switch (t.type) {
      case 'string':
      case 'number':
      case 'boolean':
      case 'null':
        return this.constant(t);
      case 'var':
        return this.read(this.variable(String(t.value), env));
      case 'ref': {
        const [head, ...rest] = t.value as AstTerm[];
        const from =
          head?.type === 'var' ? this.variable(String(head.value), env) : this.term(head, env);
        return this.read(rest.reduce<Value>((value, key) => this.step(value, key, env), from));
      }
      case 'call': {
        const [op, ...args] = t.value as AstTerm[];
        return this.call(op, args, env, false);
      }
      case 'array':
      case 'set': {
        const items = ((t.value as AstTerm[] | null) ?? []).map((i) => this.term(i, env));
        const value: Value = { ...NOTHING, items: join(items) };
        if (t.type === 'set') value.isSet = true;
        if (t.type === 'array') value.fields = new Map(items.map((v, i) => [String(i), v]));
        // A document holds arrays and objects but no sets, so only those can equal one.
        if (t.type === 'array' && groundLiteral(t) !== undefined) value.literals = [t];
        return value;
      }
      case 'object': {
        const fields = new Map<string, Value>();
        const computed: Value[] = [];
        for (const [k, v] of (t.value as Array<[AstTerm, AstTerm]> | null) ?? []) {
          const entry = this.term(v, env);
          if (k.type === 'string') fields.set(String(k.value), entry);
          else computed.push({ ...NOTHING, items: entry, keys: this.term(k, env) });
        }
        const ground = groundLiteral(t) !== undefined;
        return join([{ ...NOTHING, literals: ground ? [t] : [], fields }, ...computed]);
      }
      case 'templatestring': {
        // `$"container {c.name}"`: each `{...}` part is an expression.
        const parts = (t.value as { parts?: unknown[] } | undefined)?.parts ?? [];
        for (const part of parts) {
          const terms = (part as { terms?: unknown }).terms;
          if (Array.isArray(terms)) this.term({ type: 'call', value: terms }, env);
          else this.term(terms ?? part, env);
        }
        return NOTHING;
      }
      case 'arraycomprehension':
      case 'setcomprehension':
      case 'objectcomprehension': {
        const c = (t.value ?? {}) as Partial<Record<'term' | 'key' | 'value', AstTerm>> & {
          body?: AstExpr[];
        };
        const inner: Env = { ...env, vars: new Map(env.vars) };
        this.body(c.body, inner);
        if (c.term !== undefined) {
          const isSet = t.type === 'setcomprehension';
          return { ...NOTHING, items: this.term(c.term, inner), ...(isSet ? { isSet } : {}) };
        }
        return { ...NOTHING, items: this.term(c.value, inner), keys: this.term(c.key, inner) };
      }
      default:
        return NOTHING;
    }
  }

  /** The function a call names, from this package, an import or a full `data.` path. */
  private functionNamed(op: AstTerm | undefined, env: Env): Definition | undefined {
    if (op?.type !== 'ref') return undefined;
    let terms = op.value as AstTerm[];
    const imported = env.scope.imports.get(String(terms[0]?.value));
    if (imported !== undefined) terms = [...imported, ...terms.slice(1)];
    const [head, ...rest] = terms;
    let node: RuleNode | undefined;
    if (head?.value === 'data') node = this.program.root;
    else if (env.scope.names.has(String(head?.value))) {
      node = env.scope.pkg.children.get(String(head?.value));
    }
    for (const key of rest) node = node?.children.get(String(key.value));
    return node?.rule?.kind === 'function' ? node.rule : undefined;
  }

  /**
   * A call, as a term or, with `asCondition`, as an expression of a body,
   * where its result has to be true.
   */
  private call(
    op: AstTerm | undefined,
    args: AstTerm[],
    env: Env,
    asCondition: boolean,
    negate = false,
  ): Value {
    const def = this.functionNamed(op, env);
    if (def !== undefined) {
      const values = args.map((a) => this.term(a, env));
      return this.under(negate, () => {
        const result = this.callFunction(def, values);
        if (asCondition) this.holds(result);
        return result;
      });
    }

    const name = refName(op) ?? '';
    this.observer.calls(name, this.by);
    if (name === 'object.get' && args.length >= 2) return this.objectGet(args, env);

    const comparison = COMPARISONS.get(name);
    // `count(deny) == 0` needs what is counted to be empty, so its conditions must fail.
    const empties = !negate && comparison !== undefined && asksForEmpty(comparison, args);
    const values = args.map((a) => this.under(empties, () => this.term(a, env)));
    this.noteArguments(name, values);

    if (comparison !== undefined && values.length === 2) {
      this.under(negate, () => this.compare(comparison, values[0]!, values[1]!));
      return NOTHING;
    }
    if (name === 'net.cidr_contains' && values.length === 2) {
      this.under(negate, () => this.compare('inside', values[1]!, values[0]!));
      return NOTHING;
    }
    if (name === 'internal.member_2') {
      const entries = this.under(negate, () => this.read(this.entries(values[1]!, null)));
      this.under(negate, () => this.compare('equal', values[0]!, entries));
      return NOTHING;
    }
    if (name === 'internal.member_3') {
      const entries = this.under(negate, () => this.read(this.entries(values[2]!, ANY)));
      this.under(negate, () => {
        this.compare('equal', values[0]!, this.keysOf(values[2]!));
        this.compare('equal', values[1]!, entries);
      });
      return NOTHING;
    }
    const first = values[0] ?? NOTHING;
    if (name === 'count') return { ...NOTHING, countOf: first, type: 'number' };
    if (name === 'split' && first.paths.length === 1) {
      const delimiter = values[1]?.literals[0]?.value;
      if (typeof delimiter === 'string') {
        return { ...NOTHING, splitOf: { path: first.paths[0]!, delimiter } };
      }
    }
    const type = NUMERIC_RESULT.has(name) ? 'number' : undefined;
    if (PASS_THROUGH.has(name)) return { ...NOTHING, paths: first.paths, converted: true, type };
    if (type !== undefined) return { ...NOTHING, type };
    if (name === 'minus' && values.some((v) => isNumeric(v))) return { ...NOTHING, type: 'number' };
    if (COMBINING.has(name)) return join(values);
    if (name === 'object.keys') return { ...NOTHING, items: this.keysOf(first), isSet: true };
    return NOTHING;
  }

  private objectGet(args: AstTerm[], env: Env): Value {
    const key = args[1]!;
    const keys = key.type === 'array' ? ((key.value as AstTerm[] | null) ?? []) : [key];
    const value = keys.reduce<Value>((v, k) => this.step(v, k, env), this.term(args[0], env));
    return join([this.read(value), this.term(args[2], env)]);
  }

  private noteArguments(name: string, values: Value[]): void {
    const type = TYPE_CHECKS.get(name);
    if (type !== undefined && values[0] !== undefined) this.noteType(values[0], type);
    ARGUMENT_TYPES.get(name)?.forEach((t, i) => {
      if (t !== undefined && values[i] !== undefined) this.noteType(values[i], t);
    });
    SAMPLE_ARGUMENTS.get(name)?.forEach((sample, i) => {
      for (const path of values[i]?.paths ?? []) this.observer.sample(path, sample);
    });
  }

  private noteType(value: Value, type: ScalarType): void {
    if (value.converted) return;
    for (const path of value.paths) {
      if (path.length > 1 && path.at(-1) !== KEY) this.observer.type(path, type);
    }
  }

  // ── Conditions ──

  private test(test: PathTest): void {
    this.observer.test(this.negated ? { ...test, negated: true } : test);
  }

  /** The value is a condition of its own: `input.admin`, `exempt`. */
  private holds(value: Value): void {
    for (const path of value.paths) this.test({ path, op: 'truthy' });
  }

  private relate(
    path: DocPath,
    op: TestOp,
    value: Value,
    extra: Pick<PathTest, 'count' | 'converted'> = {},
  ): void {
    if (value.literals.length > 0) this.test({ path, op, values: value.literals, ...extra });
    for (const other of value.paths) {
      if (pathKey(other) !== pathKey(path)) this.test({ path, op, other, ...extra });
    }
  }

  private compare(op: TestOp, a: Value, b: Value): void {
    for (const [x, y, as] of [
      [a, b, op],
      [b, a, FLIPPED[op] ?? op],
    ] as const) {
      // "abc" startswith input.x says little about input.x.
      if (x === b && ['startswith', 'endswith', 'contains', 'inside'].includes(op)) continue;
      for (const path of x.paths) {
        this.relate(path, as, y, x.converted === true ? { converted: true } : {});
      }
      for (const path of x.countOf?.paths ?? []) this.relate(path, as, y, { count: true });
      if (op === 'equal') this.matchParts(x, y);
      for (const type of new Set(y.literals.map((l) => l.type))) {
        this.noteType(x, type as ScalarType);
      }
      if (y.type !== undefined) this.noteType(x, y.type);
    }
  }

  /** `input.path == ["users", id]`, and the same for `split(input.path, "/")`. */
  private matchParts(x: Value, y: Value): void {
    if (x.splitOf !== undefined) {
      const { path, delimiter, first } = x.splitOf;
      for (const literal of y.literals) {
        // The first part alone is the shortest path that has it.
        if (first === true) this.test({ path, op: 'equal', values: [literal] });
        else if (literal.type === 'array') {
          const parts = (literal.value as AstTerm[]).map((part) => String(part.value));
          const whole: AstTerm = { type: 'string', value: parts.join(delimiter) };
          this.test({ path, op: 'equal', values: [whole] });
        }
      }
      return;
    }
    if (y.fields === undefined || y.literals.length > 0 || x.paths.length === 0) return;
    const isArray = y.items !== undefined;
    for (const [name, part] of y.fields) {
      const own = this.field(place(x.paths), isArray ? Number(name) : name);
      this.compare('equal', this.read(own), part);
    }
  }

  // ── Bodies ──

  /** Bind the names in a pattern to the matching parts of a value. */
  private bind(pattern: AstTerm, value: Value, env: Env): void {
    switch (pattern.type) {
      case 'var': {
        const name = String(pattern.value);
        if (env.given.has(name)) this.compare('equal', value, env.vars.get(name)!);
        else if (!isWildcard(name)) env.vars.set(name, value);
        return;
      }
      case 'array': {
        const items = (pattern.value as AstTerm[] | null) ?? [];
        if (value.splitOf !== undefined) {
          this.bindSplit(items, value.splitOf, env);
          return;
        }
        items.forEach((item, i) => {
          this.bind(item, this.read(this.field(value, i)), env);
        });
        return;
      }
      case 'object':
        for (const [k, v] of (pattern.value as Array<[AstTerm, AstTerm]> | null) ?? []) {
          this.bind(v, this.read(this.step(value, k, env)), env);
        }
        return;
      default:
        this.compare('equal', value, this.term(pattern, env));
    }
  }

  /** `["users", id] = split(input.path, "/")`: the path is `users/` and then something. */
  private bindSplit(items: AstTerm[], split: NonNullable<Value['splitOf']>, env: Env): void {
    const parts = items.map((item) => {
      if (this.isUnbound(item, env)) {
        this.bind(item, NOTHING, env);
        return 'x';
      }
      const literal = this.term(item, env).literals[0];
      return typeof literal?.value === 'string' ? literal.value : 'x';
    });
    this.test({
      path: split.path,
      op: 'equal',
      values: [{ type: 'string', value: parts.join(split.delimiter) }],
    });
  }

  /** `lhs := rhs` binds; `lhs = rhs` binds what is unbound and compares the rest. */
  private unify(op: string, lhs: AstTerm, rhs: AstTerm, env: Env): boolean {
    const binds = (t: AstTerm): boolean =>
      this.isUnbound(t, env) ||
      ((t.type === 'array' || t.type === 'object') &&
        (t.value as Array<AstTerm | [AstTerm, AstTerm]>).some((i) =>
          Array.isArray(i) ? binds(i[1]) : binds(i),
        ));
    const empty = lhs.type === 'var' && env.empty.has(String(lhs.value));
    if (op === 'assign' || binds(lhs)) {
      this.bind(
        lhs,
        this.under(empty, () => this.term(rhs, env)),
        env,
      );
    } else if (binds(rhs)) this.bind(rhs, this.term(lhs, env), env);
    else return false;
    return true;
  }

  private body(exprs: readonly AstExpr[] | undefined, outer: Env): void {
    if (exprs === undefined) return;
    const env: Env = { ...outer, missed: new Set(), empty: new Set(emptyVariables(exprs)) };
    for (const e of exprs) this.expr(e, env);
    // `msg := sprintf("%s", [x]); x := input.y` is one body in any order.
    if ([...env.missed].some((name) => env.vars.has(name))) {
      for (const e of exprs) this.expr(e, env);
    }
    // A name a comprehension did not find may still be bound around it.
    for (const name of env.missed) if (!env.vars.has(name)) outer.missed.add(name);
  }

  private expr(e: AstExpr, env: Env): void {
    for (const w of e.with ?? []) this.term(w.value, env);
    // Under `with input as`, what is read is the replacement.
    if (e.with?.some((w) => refName(w.target) === 'input')) return;

    const { terms } = e;
    const negate = e.negated === true;
    if (Array.isArray(terms)) {
      const [op, ...args] = terms as AstTerm[];
      const name = refName(op);
      if ((name === 'assign' || name === 'eq') && args.length === 2 && !negate) {
        if (this.unify(name, args[0]!, args[1]!, env)) return;
      }
      this.call(op, args, env, true, negate);
      return;
    }
    if (typeof terms !== 'object' || terms === null) return;
    const node = terms as Record<string, unknown>;
    const inner = (): Env => ({ ...env, vars: new Map(env.vars) });
    if (Array.isArray(node['symbols'])) {
      for (const symbol of node['symbols'] as AstTerm[]) this.declare(symbol, env);
    } else if (isTerm(node['domain'])) {
      // `every k, v in domain { body }`
      const scope = inner();
      const domain = this.term(node['domain'], env);
      const key = isTerm(node['key']) ? node['key'] : undefined;
      if (key !== undefined) this.bind(key, this.keysOf(domain), scope);
      const entries = this.read(this.entries(domain, key === undefined ? null : ANY));
      if (isTerm(node['value'])) this.bind(node['value'], entries, scope);
      this.under(negate, () => this.body(node['body'] as AstExpr[], scope));
    } else if (node['type'] === 'not') {
      this.under(true, () => this.body(node['body'] as AstExpr[], inner()));
    } else if (node['type'] === 'and' || node['type'] === 'or') {
      this.body(node['lhs'] as AstExpr[], inner());
      if (node['type'] === 'and' || this.observer.bothSides) {
        this.body(node['rhs'] as AstExpr[], inner());
      }
    } else if (isTerm(terms)) {
      if (terms.type === 'call') {
        const [op, ...args] = terms.value as AstTerm[];
        this.call(op, args, env, true, negate);
      } else this.under(negate, () => this.holds(this.term(terms, env)));
    }
  }

  /** `some x`, `some x in xs`, `some k, v in xs`. */
  private declare(symbol: AstTerm, env: Env): void {
    if (symbol.type === 'var') {
      if (!env.given.has(String(symbol.value))) env.vars.delete(String(symbol.value));
      return;
    }
    if (symbol.type !== 'call') return;
    const [op, ...args] = symbol.value as AstTerm[];
    const name = refName(op);
    if (name === 'internal.member_2') {
      const entries = this.entries(this.term(args[1], env), null);
      this.bind(args[0]!, this.read(entries), env);
    } else if (name === 'internal.member_3') {
      const domain = this.term(args[2], env);
      this.bind(args[0]!, this.keysOf(domain), env);
      this.bind(args[1]!, this.read(this.entries(domain, ANY)), env);
    }
  }
}

/** The variables a body asks to be empty. */
function* emptyVariables(exprs: readonly AstExpr[]): Iterable<string> {
  for (const { terms, negated } of exprs) {
    if (!Array.isArray(terms) || negated === true) continue;
    const [op, ...args] = terms as AstTerm[];
    const comparison = COMPARISONS.get(refName(op) ?? '');
    if (comparison === undefined || !asksForEmpty(comparison, args)) continue;
    for (const arg of args) {
      const counted = arg.type === 'call' ? (arg.value as AstTerm[])[1] : arg;
      if (counted?.type === 'var') yield String(counted.value);
    }
  }
}

/** `count(x) == 0`, `count(x) < 1` and `x == set()`, either way round. */
function asksForEmpty(op: TestOp, args: AstTerm[]): boolean {
  const [a, b] = args;
  const isCount = (t: AstTerm | undefined): boolean =>
    t?.type === 'call' && refName((t.value as AstTerm[])[0]) === 'count';
  const isEmptySet = (t: AstTerm | undefined): boolean =>
    t?.type === 'set' && ((t.value as unknown[] | null) ?? []).length === 0;
  if (op === 'equal' && (isEmptySet(a) || isEmptySet(b))) return true;
  if (isCount(a)) {
    return b?.type === 'number' && ((op === 'equal' && b.value === 0) || atMostNone(op, b.value));
  }
  if (isCount(b)) {
    const flipped = FLIPPED[op] ?? op;
    return (
      a?.type === 'number' && ((op === 'equal' && a.value === 0) || atMostNone(flipped, a.value))
    );
  }
  return false;
}

const atMostNone = (op: TestOp, n: unknown): boolean =>
  (op === 'lt' && n === 1) || (op === 'lte' && n === 0);

// ─── Questions ────────────────────────────────────────────────────────────────

/** Distinct paths, in the order they were first read. */
class PathSet {
  readonly byKey = new Map<string, DocPath>();
  add(path: DocPath): void {
    const key = pathKey(path);
    if (!this.byKey.has(key)) this.byKey.set(key, path);
  }
  get list(): DocPath[] {
    return [...this.byKey.values()];
  }
}

const ignore = (): void => undefined;

/** A clause that decides nothing by itself: a default, or one that gives `false`. */
const givesNothing = (c: RuleClause): boolean =>
  c.isDefault || (c.head.value?.type === 'boolean' && c.head.value.value === false);

/** How many alternatives of a clause's conditions are worth building inputs from. */
const MAX_ALTERNATIVES = 6;

export function policyShape(modules: ReadonlyArray<{ file: string; ast: AstModule }>): PolicyShape {
  const program = buildProgram(modules);
  const seen = new PathSet();
  const types = new Map<string, Set<ScalarType>>();
  const samples = new Map<string, string>();
  const tests = new Map<string, PathTest[]>();
  const testKeys = new Set<string>();
  const reads = new Map<Definition, PathSet>();
  const uses = new Map<Definition, Map<string, string[]>>();
  const listOf = <K, V>(map: Map<K, V>, key: K, make: () => V): V => {
    let v = map.get(key);
    if (v === undefined) map.set(key, (v = make()));
    return v;
  };

  const everything = new Evaluation(program, {
    read: (path, _negated, by) => {
      const open = path.map((s) => (typeof s === 'number' ? null : s));
      listOf(reads, by, () => new PathSet()).add(open);
      if (open[0] === 'input') seen.add(open);
    },
    test: (test) => {
      const key = JSON.stringify(test);
      if (testKeys.has(key)) return;
      testKeys.add(key);
      listOf(tests, pathKey(test.path), () => []).push(test);
    },
    type: (path, type) => listOf(types, pathKey(path), () => new Set<ScalarType>()).add(type),
    sample: (path, sample) => samples.set(pathKey(path), sample),
    uses: (rule, by) => {
      if (rule !== by) {
        listOf(uses, by, () => new Map<string, string[]>()).set(pathKey(rule.path), rule.path);
      }
    },
    calls: (builtin, by) => {
      if (VOLATILE.has(builtin) && !by.volatile.includes(builtin)) by.volatile.push(builtin);
    },
    choose: (rule) => rule.clauses,
    bothSides: true,
  });
  // Functions last: what they read depends on what they are called with, and
  // by themselves they add only what no caller leads to.
  const isFunction = (def: Definition): boolean => def.kind === 'function';
  for (const def of [
    ...program.rules.filter((r) => !isFunction(r)),
    ...program.rules.filter(isFunction),
  ]) {
    for (const clause of def.clauses) everything.clause(def, clause);
  }

  // Every reference that names `input` directly counts too, wherever it sits
  // in the tree, so a construct not modelled above can cost detail but never
  // a field written out in full.
  const walk = (node: unknown): void => {
    if (node === null || typeof node !== 'object') return;
    if (Array.isArray(node)) {
      for (const item of node) walk(item);
      return;
    }
    const t = node as AstTerm;
    if (t.type === 'ref' && Array.isArray(t.value)) {
      const [head, ...rest] = t.value as AstTerm[];
      if (head?.type === 'var' && head.value === 'input') {
        const path: DocPath = ['input'];
        for (const seg of rest) {
          if (seg.type === 'string') path.push(String(seg.value));
          else if (seg.type === 'number') path.push(null);
          else if (seg.type === 'var') path.push(isWildcard(String(seg.value)) ? null : ANY);
          else break;
        }
        if (path.length > 1) seen.add(path);
      }
    }
    for (const value of Object.values(node)) walk(value);
  };
  for (const { ast } of modules) walk(ast.rules);

  for (const def of program.rules) {
    const own = reads.get(def)?.list ?? [];
    def.input = own.filter((p) => p[0] === 'input');
    def.data = own.filter((p) => p[0] === 'data');
    def.uses = [...(uses.get(def)?.values() ?? [])];
  }

  const conditions = (
    rule: RuleShape,
    clause: RuleClause,
    limit = MAX_ALTERNATIVES,
  ): PathTest[][] => {
    const def = rule as Definition;
    const run = (varied?: { rule: Definition; index: number }) => {
      const met = new Map<Definition, RuleClause[]>();
      const found = new Map<string, PathTest>();
      const note = (test: PathTest): void => {
        if (found.size < MAX_TESTS) found.set(JSON.stringify(test), test);
      };
      const one = new Evaluation(program, {
        read: (path, negated) => {
          note({ path, op: 'present', ...(negated ? { negated } : {}) });
        },
        test: note,
        type: ignore,
        sample: ignore,
        uses: ignore,
        calls: ignore,
        choose: (used) => {
          const useful = used.clauses.filter((c) => !givesNothing(c));
          const options = useful.length > 0 ? useful : used.clauses;
          met.set(used, options);
          return [options[varied?.rule === used ? varied.index : 0]!];
        },
        bothSides: false,
      });
      one.clause(def, clause);
      return { met, tests: [...found.values()] };
    };

    const first = run();
    const out = [first.tests];
    const known = new Set([JSON.stringify(first.tests)]);
    for (const [used, options] of first.met) {
      for (let index = 1; index < options.length && out.length < limit; index++) {
        const next = run({ rule: used, index }).tests;
        const key = JSON.stringify(next);
        if (known.has(key)) continue;
        known.add(key);
        out.push(next);
      }
    }
    return out;
  };

  return {
    paths: seen.list.map((p) => p.slice(1)),
    types,
    samples,
    tests,
    rules: program.rules,
    conditions,
  };
}
