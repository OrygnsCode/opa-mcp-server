/**
 * SMT encoder: translates a VerifyWalkResult into Z3 formulas.
 *
 * The encoder knows Z3 API details but knows nothing about OPA AST.
 * It receives typed IR from the walker and produces Z3 Bool expressions.
 *
 * Design:
 *   - One Z3 constant per input path, typed by the type inferencer.
 *   - One Z3 constant per local variable, scoped per clause.
 *   - Each clause body becomes an AND of its expression formulas, plus a
 *     presence guard for every input path the clause reads.
 *   - "the rule is TRUE" is the OR of the bodies of clauses whose head value is
 *     literally true, OR'd with the default when no clause body holds. Encoding
 *     the OR of all clause bodies instead conflated "the rule is defined" with
 *     "the rule is true", which made `default allow := true` and non-boolean
 *     heads silently wrong.
 *   - Uninterpreted sorts get a dedicated Z3 uninterpreted sort and
 *     can only participate in equality/inequality constraints.
 */
import type { init as Z3Init } from 'z3-solver';

import type { Z3Sort } from './rego-type-inferencer.js';
import type { VerifyExpr, VerifyRuleClause, VerifyValue } from './rego-ir.js';

/**
 * A string literal for Z3. Its parser reads `\u{HH}` inside a literal as an
 * escape, so a policy literal that happens to spell one, or that holds any
 * backslash, would be stored as something else. Every backslash is written
 * as `\u{5c}`, which Z3 stores as the character and renders back as an
 * escape the counterexample decoder undoes.
 */
export function z3String(Z3: Z3Context, value: string): ReturnType<Z3Context['String']['val']> {
  return Z3.String.val(value.replace(/\\/g, '\\u{5c}'));
}

type Z3Context = ReturnType<Awaited<ReturnType<typeof Z3Init>>['Context']>;
type Z3Bool = ReturnType<Z3Context['Bool']['const']>;
type Z3AnyExpr =
  Z3Bool | ReturnType<Z3Context['Int']['const']> | ReturnType<Z3Context['String']['const']>;

export interface EncoderContext {
  Z3: Z3Context;
  inputVars: Map<string, Z3AnyExpr>;
  /**
   * One Bool per input path, true when that field is present in the input.
   *
   * Rego evaluates a body to undefined when it reads a missing field, and an
   * undefined body does not make the rule true. Modelling every path as a
   * total, always-present constant made vacuous predicates look like
   * tautologies, so always_true could be PROVEN for a rule that is merely
   * undefined when a field is absent.
   */
  presenceVars: Map<string, Z3Bool>;
  /**
   * For each string, number or boolean input path, whether the input holds a
   * value of another JSON type there, and if so whether that type sorts above
   * the path's own in OPA's order (null < boolean < number < string <
   * composite). Optional only for callers that model a single type.
   */
  otherVars?: Map<string, OtherFlags>;
  sorts: Map<string, Z3Sort>;
  /** Per-call unique prefix for all Z3 constant names. Prevents sort conflicts
   *  when the same input path is inferred as different sorts across calls in the
   *  same Z3 singleton context (e.g. one policy treats input.x as string, another
   *  as int). Each call gets a fresh prefix so constants never collide. */
  callId: string;
}

/**
 * Typing a path from the literals it meets was an assumption: a rule reads
 * whatever JSON the input holds. A value of another type makes `==` with the
 * path's literals and its string built-ins fail, makes `!=` hold, is truthy
 * unless it is `false`, and orders against the path's literals by type, as
 * OPA does: `"a" > 1` is true. Modelling only the inferred type proved
 * `input.flag; input.flag != true` never true, though `{"flag": 1}` makes it
 * true.
 */
export interface OtherFlags {
  /** The value at this path is of a type other than its inferred sort. */
  other: Z3Bool;
  /** That other type sorts above the inferred one. Meaningful only with `other`. */
  above: Z3Bool;
}

let freshCounter = 0;

/**
 * A fresh Bool for a truth value the encoding leaves open, such as whether
 * two values of other types are equal. It is free in either polarity, which
 * keeps an UNSAT answer sound; a model that leans on it is checked against
 * OPA before it is reported.
 */
function fresh(Z3: Z3Context, callId: string, _kind: 'bool'): Z3Bool {
  return Z3.Bool.const(`${callId}__fresh${freshCounter++}`);
}

/**
 * The input path a local variable was bound to, per clause. A local that holds
 * an input value holds whatever type that value has, so it carries the path's
 * flags.
 */
const localOrigins = new WeakMap<Map<string, Z3AnyExpr>, Map<string, string>>();

function originsOf(localVars: Map<string, Z3AnyExpr>): Map<string, string> {
  let origins = localOrigins.get(localVars);
  if (origins === undefined) {
    origins = new Map();
    localOrigins.set(localVars, origins);
  }
  return origins;
}

/** The flags of the input path behind `value`, if it is backed by one. */
function flagsOf(
  value: VerifyValue,
  ctx: EncoderContext,
  localVars: Map<string, Z3AnyExpr>,
): OtherFlags | undefined {
  if (value.kind === 'input_ref') return ctx.otherVars?.get(value.path);
  if (value.kind === 'local_var') {
    const path = originsOf(localVars).get(value.name);
    return path === undefined ? undefined : ctx.otherVars?.get(path);
  }
  return undefined;
}

/** The input path behind `value`, following local bindings. */
function originOf(value: VerifyValue, localVars: Map<string, Z3AnyExpr>): string | undefined {
  if (value.kind === 'input_ref') return value.path;
  if (value.kind === 'local_var') return originsOf(localVars).get(value.name);
  return undefined;
}

export interface EncodedRule {
  formula: Z3Bool;
  warnings: string[];
  /**
   * True when at least one clause could not be encoded.
   *
   * The caller MUST treat the formula as meaningless in that case. Skipping the
   * clause and solving the rest is what turned an unencodable operand into a
   * confident PROVEN: dropping a clause makes the rule strictly easier to
   * satisfy in one direction and strictly harder in the other, and both
   * directions produce a wrong verdict.
   */
  unencodable: boolean;
}

/**
 * Create Z3 constants for all input paths based on inferred sorts.
 * Each constant name is prefixed with callId to ensure uniqueness across
 * verification calls in the same Z3 singleton context.
 */
export function createInputVars(
  Z3: Z3Context,
  inputPaths: Map<string, string[]>,
  sorts: Map<string, Z3Sort>,
  callId: string,
): {
  vars: Map<string, Z3AnyExpr>;
  presence: Map<string, Z3Bool>;
  other: Map<string, OtherFlags>;
} {
  const vars = new Map<string, Z3AnyExpr>();
  const presence = new Map<string, Z3Bool>();
  const other = new Map<string, OtherFlags>();

  for (const path of inputPaths.keys()) {
    const sort = sorts.get(path) ?? 'string';
    const varName = `${callId}_${pathToVarName(path)}`;
    presence.set(path, Z3.Bool.const(`${varName}__present`));
    // An uninterpreted sort already stands for any value, so only the
    // concrete sorts need the escape.
    if (sort !== 'uninterpreted') {
      other.set(path, {
        other: Z3.Bool.const(`${varName}__other`),
        above: Z3.Bool.const(`${varName}__above`),
      });
    }

    switch (sort) {
      case 'string':
        vars.set(path, Z3.String.const(varName));
        break;
      case 'real':
        // Rego numbers are JSON numbers, not integers. Encoding them as Z3 Ints
        // proved fractional ranges empty: `input.n > 0; input.n < 1` came back
        // UNSATISFIABLE even though 0.5 satisfies it.
        vars.set(path, Z3.Real.const(varName));
        break;
      case 'bool':
        vars.set(path, Z3.Bool.const(varName));
        break;
      case 'uninterpreted': {
        // Declare a fresh uninterpreted sort per path; equality-only semantics.
        const s = Z3.Sort.declare(varName + '_sort');
        vars.set(path, Z3.Const(varName, s) as unknown as Z3AnyExpr);
        break;
      }
    }
  }

  return { vars, presence, other };
}

/**
 * Facts about the shape of any input, added to the solver alongside the
 * property. A path the rule compared equal to a scalar literal, or fed to a
 * string built-in, is present only as a scalar wherever that read holds, so
 * it cannot also be the object holding a path beneath it: the two are never
 * present together. Without this, `input.a == "x"` and `input.a.b == "y"`
 * got two independent constants and a rule no input can satisfy was proved
 * satisfiable, with a witness OPA rejects.
 *
 * Only those reads qualify. `input.a != "x"`, `input.a > 1` and a bare
 * `input.a` all hold for an object, and a path with no evidence at all is
 * given the string sort by default; treating any of them as scalar proved
 * satisfiable rules never true.
 */
export function structuralAxioms(
  Z3: Z3Context,
  inputPaths: Map<string, string[]>,
  scalarPaths: ReadonlySet<string>,
  presence: Map<string, Z3Bool>,
): Z3Bool[] {
  const axioms: Z3Bool[] = [];
  const entries = [...inputPaths.entries()];
  for (const [parent, parentSegs] of entries) {
    if (!scalarPaths.has(parent)) continue;
    const parentPresent = presence.get(parent);
    if (parentPresent === undefined) continue;
    for (const [child, childSegs] of entries) {
      if (childSegs.length <= parentSegs.length) continue;
      if (!parentSegs.every((seg, i) => childSegs[i] === seg)) continue;
      const childPresent = presence.get(child);
      if (childPresent === undefined) continue;
      axioms.push(Z3.Not(Z3.And(parentPresent, childPresent)));
    }
  }
  return axioms;
}

/**
 * Every input path `clauses` reference, a negated body included.
 *
 * The presence guard below deliberately skips a negated body, since a
 * missing field satisfies it; a witness must still be able to name that
 * field. It must also never name a field the rule does not read: variables
 * are created for every path in the module, so a path belonging to another
 * rule is unconstrained here, and model completion would hand it an
 * arbitrary value. Where that path is the parent of one this rule reads,
 * the two collide and the witness stops satisfying the rule.
 */
export function clauseInputPaths(clauses: VerifyRuleClause[]): Set<string> {
  const out = new Set<string>();
  const walk = (expr: VerifyExpr): void => {
    if (expr.kind === 'negation') {
      for (const inner of expr.inner) walk(inner);
      return;
    }
    inputPathsOf(expr, out);
  };
  for (const clause of clauses) {
    for (const expr of clause.expressions) walk(expr);
  }
  return out;
}

/** Every input path an expression reads. Used to build the presence guard. */
function inputPathsOf(expr: VerifyExpr, out: Set<string>): void {
  const take = (v: VerifyValue | undefined): void => {
    if (v && v.kind === 'input_ref') out.add(v.path);
  };
  switch (expr.kind) {
    case 'eq':
    case 'neq':
    case 'lt':
    case 'lte':
    case 'gt':
    case 'gte':
      take(expr.left);
      take(expr.right);
      break;
    case 'startswith':
      take(expr.str);
      take(expr.prefix);
      break;
    case 'endswith':
      take(expr.str);
      take(expr.suffix);
      break;
    case 'contains':
      take(expr.str);
      take(expr.sub);
      break;
    case 'regex_match':
      take(expr.pattern);
      take(expr.str);
      break;
    case 'bool_check':
      take(expr.ref);
      break;
    case 'assign':
      take(expr.value);
      break;
    case 'negation':
      // Deliberately NOT recursed into. A negated body is SATISFIED by a missing
      // field, so requiring presence at the clause level would be wrong.
      break;
    default:
      break;
  }
}

/**
 * Encode a complete rule as a Z3 Bool formula.
 * rule_formula = clause_0 OR clause_1 OR ... OR clause_n
 */
/**
 * Encode "the rule evaluates to true".
 *
 * Rego semantics, and why the previous OR-of-all-clauses was wrong:
 *   - a clause whose body holds gives the rule that clause's HEAD value
 *   - the rule is DEFINED when any clause body holds
 *   - when no body holds the rule takes its `default`, or stays undefined
 *
 * So `rule == true` is the OR of the bodies of clauses whose head is literally
 * true, plus the default case when nothing else fired. Treating every satisfied
 * body as "true" made `allow := false if {...}` prove always-true, and ignoring
 * the default made `default allow := true` prove never-true.
 */
export function encodeRule(
  clauses: VerifyRuleClause[],
  ctx: EncoderContext,
  defaultValue?: boolean | number | string | null,
): EncodedRule {
  const { Z3 } = ctx;
  const warnings: string[] = [];

  const bodyFormulas: Z3Bool[] = [];
  const trueBodyFormulas: Z3Bool[] = [];

  for (const clause of clauses) {
    const localVars = new Map<string, Z3AnyExpr>();
    const localSorts = new Map<string, Z3Sort>();
    const clauseResult = encodeClause(clause, ctx, localVars, localSorts);
    warnings.push(...clauseResult.warnings);
    if (clauseResult.formula === null) {
      // Refuse the whole rule. Continuing here would silently solve a rule with
      // one of its clauses missing.
      return { formula: Z3.Bool.val(false), warnings, unencodable: true };
    }
    bodyFormulas.push(clauseResult.formula);
    if (clause.headValue === true) trueBodyFormulas.push(clauseResult.formula);
  }

  const anyBody =
    bodyFormulas.length === 0
      ? Z3.Bool.val(false)
      : bodyFormulas.length === 1
        ? bodyFormulas[0]!
        : Z3.Or(...bodyFormulas);

  let ruleTrue =
    trueBodyFormulas.length === 0
      ? Z3.Bool.val(false)
      : trueBodyFormulas.length === 1
        ? trueBodyFormulas[0]!
        : Z3.Or(...trueBodyFormulas);

  // A default applies only when no clause body holds.
  if (defaultValue === true) {
    ruleTrue = Z3.Or(ruleTrue, Z3.Not(anyBody));
  }

  return { formula: ruleTrue, warnings, unencodable: false };
}

interface ClauseResult {
  formula: Z3Bool | null;
  warnings: string[];
}

function encodeClause(
  clause: VerifyRuleClause,
  ctx: EncoderContext,
  localVars: Map<string, Z3AnyExpr>,
  localSorts: Map<string, Z3Sort>,
): ClauseResult {
  const { Z3 } = ctx;
  const warnings: string[] = [];
  const conjuncts: Z3Bool[] = [];
  const readPaths = new Set<string>();

  for (const expr of clause.expressions) {
    if (expr.kind === 'unsupported') {
      // The engine refuses the rule before reaching here, so this is a
      // defensive fail-closed rather than a reachable path.
      return { formula: null, warnings };
    }

    inputPathsOf(expr, readPaths);

    const encoded = encodeExpr(expr, ctx, localVars, localSorts, warnings);
    if (encoded === null) {
      // An expression the encoder could not translate. Dropping it made the
      // clause strictly easier to satisfy, which is how an unencodable operand
      // such as a null literal turned into a false PROVEN.
      warnings.push('A body expression could not be encoded; the clause is not verifiable.');
      return { formula: null, warnings };
    }
    conjuncts.push(encoded);
  }

  // Rego needs every field the body reads to exist. Without this guard a rule
  // that merely goes undefined on a missing field looked like a tautology.
  for (const path of readPaths) {
    const present = ctx.presenceVars.get(path);
    if (present !== undefined) conjuncts.push(present);
  }

  if (conjuncts.length === 0) {
    // Empty body (no constraints) = always true.
    return { formula: Z3.Bool.val(true), warnings };
  }
  if (conjuncts.length === 1) {
    return { formula: conjuncts[0]!, warnings };
  }

  return { formula: Z3.And(...conjuncts), warnings };
}

function encodeExpr(
  expr: VerifyExpr,
  ctx: EncoderContext,
  localVars: Map<string, Z3AnyExpr>,
  localSorts: Map<string, Z3Sort>,
  warnings: string[],
): Z3Bool | null {
  const { Z3 } = ctx;

  switch (expr.kind) {
    case 'contradiction':
      // A body term that can never hold, such as a literal `false`.
      return Z3.Bool.val(false);
    case 'negation': {
      // NOT (AND of inner). The presence guards belong INSIDE the negation: a
      // body that reads a missing field is undefined, so it does not hold, so
      // its negation does.
      const inner: Z3Bool[] = [];
      const innerPaths = new Set<string>();
      for (const e of expr.inner) {
        inputPathsOf(e, innerPaths);
        const enc = encodeExpr(e, ctx, localVars, localSorts, warnings);
        if (enc === null) return null;
        inner.push(enc);
      }
      for (const path of innerPaths) {
        const present = ctx.presenceVars.get(path);
        if (present !== undefined) inner.push(present);
      }
      if (inner.length === 0) return Z3.Bool.val(false);
      return Z3.Not(inner.length === 1 ? inner[0]! : Z3.And(...inner));
    }
    case 'eq': {
      const l = resolveValue(expr.left, ctx, localVars, localSorts, warnings);
      const r = resolveValue(expr.right, ctx, localVars, localSorts, warnings);
      if (l === null || r === null) return null;
      return sameValue(expr.left, expr.right, l, r, ctx, localVars);
    }
    case 'neq': {
      const l = resolveValue(expr.left, ctx, localVars, localSorts, warnings);
      const r = resolveValue(expr.right, ctx, localVars, localSorts, warnings);
      if (l === null || r === null) return null;
      return Z3.Not(sameValue(expr.left, expr.right, l, r, ctx, localVars));
    }
    case 'gt':
    case 'gte':
    case 'lt':
    case 'lte': {
      const l = resolveValue(expr.left, ctx, localVars, localSorts, warnings);
      const r = resolveValue(expr.right, ctx, localVars, localSorts, warnings);
      if (l === null || r === null) return null;
      return ordered(expr.kind, expr.left, expr.right, l, r, ctx, localVars);
    }
    case 'startswith': {
      const str = resolveValue(expr.str, ctx, localVars, localSorts, warnings);
      const prefix = resolveValue(expr.prefix, ctx, localVars, localSorts, warnings);
      if (str === null || prefix === null) return null;
      // Z3 string API: prefix.prefixOf(str) means "prefix is a prefix of str"
      type StringExpr = ReturnType<Z3Context['String']['const']>;
      return asStrings(
        [expr.str, expr.prefix],
        (prefix as StringExpr).prefixOf(str as StringExpr),
        ctx,
        localVars,
      );
    }
    case 'endswith': {
      const str = resolveValue(expr.str, ctx, localVars, localSorts, warnings);
      const suffix = resolveValue(expr.suffix, ctx, localVars, localSorts, warnings);
      if (str === null || suffix === null) return null;
      type StringExpr = ReturnType<Z3Context['String']['const']>;
      return asStrings(
        [expr.str, expr.suffix],
        (suffix as StringExpr).suffixOf(str as StringExpr),
        ctx,
        localVars,
      );
    }
    case 'contains': {
      const str = resolveValue(expr.str, ctx, localVars, localSorts, warnings);
      const sub = resolveValue(expr.sub, ctx, localVars, localSorts, warnings);
      if (str === null || sub === null) return null;
      type StringExpr = ReturnType<Z3Context['String']['const']>;
      return asStrings(
        [expr.str, expr.sub],
        (str as StringExpr).contains(sub as StringExpr),
        ctx,
        localVars,
      );
    }
    case 'regex_match': {
      const str = resolveValue(expr.str, ctx, localVars, localSorts, warnings);
      if (str === null) return null;
      type StringExpr = ReturnType<Z3Context['String']['const']>;

      if (expr.pattern.kind === 'literal_string') {
        // Walker guarantees only simple patterns reach here (see isSimpleRegexPattern).
        const simplified = tryRegexAsStringConstraint(Z3, str as StringExpr, expr.pattern.value);
        if (simplified !== null) return asStrings([expr.str], simplified, ctx, localVars);
        // Defensive: should not be reached in normal flow.
        warnings.push(
          `regex_match pattern '${expr.pattern.value}' bypassed walker guard; constraint skipped.`,
        );
        return null;
      }

      // Variable patterns are marked unsupported by the walker and never reach here.
      warnings.push('regex_match with variable pattern is not encodable; constraint skipped.');
      return null;
    }
    case 'bool_check': {
      const ref = resolveValue(expr.ref, ctx, localVars, localSorts, warnings);
      if (ref === null) return null;
      const origin = originOf(expr.ref, localVars);
      const sort =
        origin !== undefined
          ? ctx.sorts.get(origin)
          : expr.ref.kind === 'local_var'
            ? localSorts.get(expr.ref.name)
            : undefined;
      const flags = flagsOf(expr.ref, ctx, localVars);
      // A bare term holds for every value except `false`.
      if (sort === 'bool' || (sort === undefined && expr.ref.kind === 'literal_bool')) {
        const isTrue = Z3.Eq(ref, Z3.Bool.val(true));
        // Every non-boolean value is truthy.
        return flags ? Z3.Or(Z3.And(Z3.Not(flags.other), isTrue), flags.other) : isTrue;
      }
      // A number or a string is truthy; a value of another type may be `false`.
      return flags
        ? Z3.Or(Z3.Not(flags.other), Z3.And(flags.other, fresh(Z3, ctx.callId, 'bool')))
        : Z3.Bool.val(true);
    }
    case 'assign': {
      // x := value → determine the sort from the RHS, create a correctly-typed
      // local constant, then constrain it to equal the value.
      const rhsSort = sortOfVerifyValue(expr.value, ctx, localSorts);
      const val = resolveValue(expr.value, ctx, localVars, localSorts, warnings);
      if (val === null) return null;
      const localConst = createLocalVar(Z3, expr.local, rhsSort, localVars, localSorts, ctx.callId);
      // The local holds whatever the input holds, of whatever type.
      const origin = originOf(expr.value, localVars);
      if (origin !== undefined) originsOf(localVars).set(expr.local, origin);
      return Z3.Eq(localConst, val);
    }
    case 'unsupported':
      return null;
  }
}

/**
 * `left == right` over every JSON value, not only the inferred sort. A value
 * of another type never equals one of the path's own type. Two values that
 * are both of another type may or may not be equal, which is left open.
 */
function sameValue(
  left: VerifyValue,
  right: VerifyValue,
  l: Z3AnyExpr,
  r: Z3AnyExpr,
  ctx: EncoderContext,
  localVars: Map<string, Z3AnyExpr>,
): Z3Bool {
  const { Z3 } = ctx;
  const native = Z3.Eq(l, r);
  const fl = flagsOf(left, ctx, localVars);
  const fr = flagsOf(right, ctx, localVars);
  if (fl === undefined && fr === undefined) return native;
  if (fl === undefined) return Z3.And(Z3.Not(fr!.other), native);
  if (fr === undefined) return Z3.And(Z3.Not(fl.other), native);
  return Z3.Or(
    Z3.And(Z3.Not(fl.other), Z3.Not(fr.other), native),
    Z3.And(fl.other, fr.other, fresh(Z3, ctx.callId, 'bool')),
  );
}

/**
 * An order comparison over every JSON value. OPA orders values of different
 * types by type, so a value of a type above the path's own is greater than
 * any literal of the path's type, and one below is smaller: `"a" > 10` holds.
 * Between two input values not both of their own type the answer is left open.
 */
function ordered(
  op: 'gt' | 'gte' | 'lt' | 'lte',
  left: VerifyValue,
  right: VerifyValue,
  l: Z3AnyExpr,
  r: Z3AnyExpr,
  ctx: EncoderContext,
  localVars: Map<string, Z3AnyExpr>,
): Z3Bool {
  const { Z3 } = ctx;
  type Num = ReturnType<Z3Context['Int']['const']>;
  const native =
    op === 'gt'
      ? Z3.GT(l as Num, r as Num)
      : op === 'gte'
        ? Z3.GE(l as Num, r as Num)
        : op === 'lt'
          ? Z3.LT(l as Num, r as Num)
          : Z3.LE(l as Num, r as Num);
  const greater = op === 'gt' || op === 'gte';
  const fl = flagsOf(left, ctx, localVars);
  const fr = flagsOf(right, ctx, localVars);
  if (fl === undefined && fr === undefined) return native;
  if (fr === undefined) {
    // left is the input value: left > literal exactly when its type is above.
    const byType = greater ? fl!.above : Z3.Not(fl!.above);
    return Z3.Or(Z3.And(Z3.Not(fl!.other), native), Z3.And(fl!.other, byType));
  }
  if (fl === undefined) {
    // right is the input value: literal > right exactly when its type is below.
    const byType = greater ? Z3.Not(fr.above) : fr.above;
    return Z3.Or(Z3.And(Z3.Not(fr.other), native), Z3.And(fr.other, byType));
  }
  return Z3.Or(
    Z3.And(Z3.Not(fl.other), Z3.Not(fr.other), native),
    Z3.And(Z3.Or(fl.other, fr.other), fresh(Z3, ctx.callId, 'bool')),
  );
}

/**
 * A string built-in holds only when every operand is a string: on any other
 * type it is an error, and the expression is undefined.
 */
function asStrings(
  operands: VerifyValue[],
  formula: Z3Bool,
  ctx: EncoderContext,
  localVars: Map<string, Z3AnyExpr>,
): Z3Bool {
  const { Z3 } = ctx;
  const guards = operands
    .map((v) => flagsOf(v, ctx, localVars))
    .filter((f): f is OtherFlags => f !== undefined)
    .map((f) => Z3.Not(f.other));
  return guards.length === 0 ? formula : Z3.And(...guards, formula);
}

/**
 * Return the Z3Sort for a VerifyValue without creating any Z3 expressions.
 * Used to determine the sort of a local variable at assignment time.
 */
function sortOfVerifyValue(
  value: VerifyValue,
  ctx: EncoderContext,
  localSorts: Map<string, Z3Sort>,
): Z3Sort {
  switch (value.kind) {
    case 'literal_string':
      return 'string';
    case 'literal_number':
      return 'real';
    case 'literal_bool':
      return 'bool';
    case 'literal_null':
      return 'string'; // best-effort; null is untyped in Rego
    case 'input_ref':
      return ctx.sorts.get(value.path) ?? 'string';
    case 'local_var':
      return localSorts.get(value.name) ?? 'string';
  }
}

/**
 * Resolve a VerifyValue to a Z3 expression.
 */
function resolveValue(
  value: VerifyValue,
  ctx: EncoderContext,
  localVars: Map<string, Z3AnyExpr>,
  localSorts: Map<string, Z3Sort>,
  warnings: string[],
): Z3AnyExpr | null {
  const { Z3, inputVars } = ctx;

  switch (value.kind) {
    case 'input_ref': {
      const v = inputVars.get(value.path);
      if (v === undefined) {
        warnings.push(`No Z3 variable for input path '${value.path}'.`);
        return null;
      }
      return v;
    }
    case 'local_var': {
      const v = localVars.get(value.name);
      if (v !== undefined) return v;
      // Local referenced before its assign expression -- create with the sort
      // recorded by a prior encodeExpr call, or default to string.
      const sort = localSorts.get(value.name) ?? 'string';
      return createLocalVar(Z3, value.name, sort, localVars, localSorts, ctx.callId);
    }
    case 'literal_string':
      return z3String(Z3, value.value);
    case 'literal_number':
      // Real, not Int: a fractional literal and a fractional witness inside an
      // integer-looking range must both be representable.
      return Z3.Real.val(value.value);
    case 'literal_bool':
      return Z3.Bool.val(value.value);
    case 'literal_null':
      // The sort model has no null. Returning null now aborts the clause rather
      // than silently dropping the comparison, which used to leave an empty,
      // always-true body behind.
      warnings.push('null is not representable in the current sort model.');
      return null;
  }
}

/**
 * Create a Z3 constant for a local variable with an explicitly-known sort.
 * Caches it so subsequent references to the same local reuse the same constant.
 * The callId prefix ensures names are unique across calls in the same Z3 context.
 */
function createLocalVar(
  Z3: Z3Context,
  name: string,
  sort: Z3Sort,
  localVars: Map<string, Z3AnyExpr>,
  localSorts: Map<string, Z3Sort>,
  callId: string,
): Z3AnyExpr {
  if (localVars.has(name)) return localVars.get(name)!;

  const z3Name = `${callId}_${name}`;
  let c: Z3AnyExpr;
  switch (sort) {
    case 'string':
      c = Z3.String.const(z3Name);
      break;
    case 'real':
      // Must match the input-path sort. Creating an Int here while input paths
      // are Real made Z3 refuse the comparison with "Can't cast Real to IntSort".
      c = Z3.Real.const(z3Name);
      break;
    case 'bool':
      c = Z3.Bool.const(z3Name);
      break;
    case 'uninterpreted': {
      const s = Z3.Sort.declare(z3Name + '_sort');
      c = Z3.Const(z3Name, s) as unknown as Z3AnyExpr;
      break;
    }
  }

  localVars.set(name, c);
  localSorts.set(name, sort);
  return c;
}

/**
 * Convert an input path like "input.user.role" to a valid Z3 constant name.
 *
 * Must be INJECTIVE. Replacing "." with "__" was not: a quoted key holding a
 * dot or an underscore pair, ordinary in Kubernetes and cloud policies such as
 * `input.labels["app.kubernetes.io/name"]`, collided with a different path and
 * two distinct fields became a single SMT variable.
 */
export function pathToVarName(path: string): string {
  let out = '';
  for (const ch of path) {
    if (/[A-Za-z0-9]/.test(ch)) out += ch;
    else if (ch === '.') out += '__';
    else out += `_x${ch.codePointAt(0)!.toString(16)}_`;
  }
  return out;
}

/** Reconstruct a nested JSON object from flat Z3 var name → value pairs. */
export function varNameToPath(varName: string): string {
  return varName
    .replace(/_x([0-9a-f]+)_/g, (_m, hex: string) => String.fromCodePoint(parseInt(hex, 16)))
    .replace(/__/g, '.');
}

// ─── Regex simplifier ────────────────────────────────────────────────────────
// Detects structurally simple patterns and maps them to cheap Z3 string
// predicates (prefixOf / suffixOf / contains / Eq). These are the only
// regex.match idioms the verifier can encode -- complex patterns (character
// classes, quantifiers, alternation, etc.) are caught by the walker before
// they reach the encoder.

/** True if every char in s is a non-metacharacter (safe as a literal). */
function isRegexLiteral(s: string): boolean {
  return s.length > 0 && !/[.+*?^${}()|[\]\\]/.test(s);
}

/**
 * Return true if the pattern can be encoded as a cheap Z3 string predicate.
 *
 * Handled idioms:
 *   .*  / ^.*$ / ^.* / .*$   → Bool.val(true)  (matches any string)
 *   ^lit$                     → Eq(str, lit)
 *   ^lit.*                    → prefixOf(lit, str)
 *   .*lit$                    → suffixOf(lit, str)
 *   .*lit.*                   → contains(str, lit)
 *
 * Everything else returns false. The walker uses this to guard which
 * regex.match expressions reach the encoder, preventing Z3 InRe hangs.
 */
export function isSimpleRegexPattern(pattern: string): boolean {
  const hasStart = pattern.startsWith('^');
  const hasEnd = pattern.endsWith('$') && !pattern.endsWith('\\$');
  const core = pattern.slice(hasStart ? 1 : 0, hasEnd ? pattern.length - 1 : undefined);

  if (core === '.*') return true;
  if (hasStart && hasEnd && isRegexLiteral(core)) return true;
  if (hasStart && !hasEnd && isRegexLiteral(core)) return true;
  if (hasEnd && !hasStart && isRegexLiteral(core)) return true;
  if (!hasStart && !hasEnd && isRegexLiteral(core) && core.length > 0) return true;
  if (hasStart && core.endsWith('.*') && isRegexLiteral(core.slice(0, -2))) return true;
  if (hasEnd && core.startsWith('.*') && isRegexLiteral(core.slice(2))) return true;
  if (core.startsWith('.*') && core.endsWith('.*') && isRegexLiteral(core.slice(2, -2)))
    return true;

  return false;
}

type StringExpr = ReturnType<Z3Context['String']['const']>;

/**
 * Try to encode a regex pattern as a cheap Z3 string predicate.
 * Returns null only if the pattern is not one of the supported idioms.
 * The walker guarantees only simple patterns reach here, so null is defensive.
 *
 * OPA's regex.match is Go's RE2: `.` matches any character but a newline,
 * `^` and `$` mark the ends of the whole text, and a pattern without them
 * may match anywhere. So `.*` between an anchor and the literal (or the
 * other anchor) is a stretch with no newline in it. Reading `^admin-.*$` as
 * plain startswith proved a rule unreachable that `"admin-\nx"` reaches: the
 * newline is exactly what such an allow-list is there to stop. A `.*` that
 * faces an open end can match nothing, so it adds no condition.
 *
 * Every stretch is cut out of the string itself rather than named by a
 * fresh variable: a rule can reach this through a negation, and a negated
 * formula with a free variable in it holds for the wrong reason.
 */
function tryRegexAsStringConstraint(
  Z3: Z3Context,
  str: StringExpr,
  pattern: string,
): Z3Bool | null {
  const hasStart = pattern.startsWith('^');
  const hasEnd = pattern.endsWith('$') && !pattern.endsWith('\\$');
  const core = pattern.slice(hasStart ? 1 : 0, hasEnd ? pattern.length - 1 : undefined);
  const NL = '\n';
  const newline = z3String(Z3, NL);
  const noNewline = (s: StringExpr): Z3Bool => Z3.Not(s.contains(newline));
  // Z3 counts code points, as Array.from does.
  const lengthOf = (s: string): number => Array.from(s).length;
  const len = str.length();
  /** The text before the first newline, or all of it. */
  const firstLine = (): StringExpr => {
    const at = str.indexOf(newline);
    const line: StringExpr = Z3.If(Z3.LT(at, 0), str, str.extract(0, at));
    return line;
  };
  /** The text after the last newline, or all of it. */
  const lastLine = (): StringExpr => {
    const at = str.lastIndexOf(newline);
    const line: StringExpr = Z3.If(
      Z3.LT(at, 0),
      str,
      str.extract(Z3.Sum(at, 1), Z3.Sub(len, Z3.Sum(at, 1))),
    );
    return line;
  };

  // .* alone: with both anchors the whole text has no newline; with an open
  // end it can match nothing there.
  if (core === '.*') {
    return hasStart && hasEnd ? noNewline(str) : Z3.Bool.val(true);
  }

  // ^lit$ → exact equality
  if (hasStart && hasEnd && isRegexLiteral(core)) {
    return Z3.Eq(str, z3String(Z3, core));
  }

  // ^lit.*  → startswith;  ^lit.*$ → lit, then a tail with no newline.
  if (hasStart && core.endsWith('.*')) {
    const prefix = core.slice(0, -2);
    if (isRegexLiteral(prefix)) {
      const starts = z3String(Z3, prefix).prefixOf(str);
      if (!hasEnd) return starts;
      const n = lengthOf(prefix);
      return Z3.And(starts, noNewline(str.extract(n, Z3.Sub(len, n))));
    }
  }

  // .*lit$ → endswith;  ^.*lit$ → a head with no newline, then lit.
  if (hasEnd && core.startsWith('.*') && !core.endsWith('.*')) {
    const suffix = core.slice(2);
    if (isRegexLiteral(suffix)) {
      const ends = z3String(Z3, suffix).suffixOf(str);
      if (!hasStart) return ends;
      return Z3.And(ends, noNewline(str.extract(0, Z3.Sub(len, lengthOf(suffix)))));
    }
  }

  // ^lit → startswith. An unanchored tail matches anything, so "starts with
  // lit" is exactly prefixOf. Previously only ^lit.* was recognised, so the
  // commoner form fell through to unsupported.
  if (hasStart && !hasEnd && isRegexLiteral(core)) {
    return z3String(Z3, core).prefixOf(str);
  }

  // lit$ → endswith, by the same argument at the other end.
  if (hasEnd && !hasStart && isRegexLiteral(core)) {
    return z3String(Z3, core).suffixOf(str);
  }

  // lit (no anchors) → contains. An unanchored literal matches when it occurs
  // anywhere in the string.
  if (!hasStart && !hasEnd && isRegexLiteral(core) && core.length > 0) {
    return str.contains(z3String(Z3, core));
  }

  // .*lit.* → contains, on the first line under ^, the last under $, and a
  // text with no newline at all under both.
  if (core.startsWith('.*') && core.endsWith('.*') && core.length >= 4) {
    const sub = core.slice(2, -2);
    if (isRegexLiteral(sub)) {
      const lit = z3String(Z3, sub);
      if (!hasStart && !hasEnd) return str.contains(lit);
      // A literal holding a newline would have to straddle the lines.
      if (sub.includes(NL)) return null;
      if (hasStart && hasEnd) return Z3.And(str.contains(lit), noNewline(str));
      return (hasStart ? firstLine() : lastLine()).contains(lit);
    }
  }

  return null;
}
