/**
 * Comparing a policy before and after its migration by what it decides: the
 * original evaluated as Rego v0 and the converted one as v1, on the inputs
 * given, rule by rule.
 */
import type { OpaCli } from './opa-cli.js';
import { mapLimit } from './map-limit.js';
import { ran } from './migration-project.js';
import { err, Refusal } from './errors.js';
import { tryParseJson } from './tool-helpers.js';

/** How many rule-level differences are reported. */
const MAX_DIFFERENCES = 20;

/** How many of the rules compared are listed by name. */
const MAX_RULES_LISTED = 50;

/**
 * Most single-rule evaluations spent pinning down inputs whose whole package
 * failed to evaluate, two per rule per input.
 */
const MAX_RULE_EVALS = 200;

/** One side's outcome for one rule and one input. */
type Outcome = { value: unknown; type: string } | { undefined: true } | { error: string };

export interface MigrationDifference {
  /** Index into `inputs`. */
  input: number;
  /** The rule that differs, by its original name. Absent when a whole evaluation failed on one side. */
  rule?: string;
  /** The expression from `queries` that differs. */
  query?: string;
  original: Outcome;
  migrated: Outcome;
}

export interface MigrationEquivalence {
  /** Inputs compared. */
  compared: number;
  /** The rules compared on each input, by their original name; functions are compared only through `queries`. */
  rules: string[];
  /** Rules compared and not listed. */
  rulesOmitted?: number;
  /** True when every rule gave the same value, of the same type, for every input. */
  identical: boolean;
  /** The differences found, up to 20. */
  differences: MigrationDifference[];
}

/** A version of the policy, as `opa eval` loads it. */
export interface EvalSide {
  paths: string[];
  v0Compatible: boolean;
}

/** A package to compare, by its rules. */
export interface ComparedPackage {
  /** What stands before a rule's name in the results: `data.lib.` or nothing. */
  prefix: string;
  /** The query for its document, in a form v0 and v1 both parse. */
  query: string;
  /** Its rules that are not functions, by their original names. */
  rules: string[];
  /** New names of its renamed rules. */
  renamed: ReadonlyMap<string, string>;
  /** Packages below this one, whose documents are part of its own. */
  nested: ReadonlySet<string>;
}

/** Each input's package document and the type of each of its rules. */
interface SideResult {
  doc?: Record<string, unknown>;
  types?: Record<string, string>;
  error?: string;
  /**
   * When the whole document failed on either side, each rule evaluated on
   * its own, keyed by its name in the original.
   */
  rules?: Map<string, Outcome>;
}

/** Did an evaluation fail before it began, and so for every input alike? */
function isCompileError(stdout: string): boolean {
  const errors = tryParseJson<{ errors?: Array<{ code?: string }> }>(stdout)?.errors ?? [];
  return errors.length > 0 && errors.every((e) => e.code?.startsWith('rego_'));
}

/** Both sides failing is the same outcome, whatever the wording of each error. */
const bothErrors = (a: Outcome, b: Outcome): boolean => 'error' in a && 'error' in b;

/** One expression's outcome on both sides for every input. */
interface QueryComparison {
  expr: string;
  original: Outcome[];
  migrated: Outcome[];
}

/** An expression's values for one input, from its `[value, type]` pairs. */
const queryOutcome = (pairs: Array<[unknown, string]>): Outcome =>
  pairs.length === 0
    ? { undefined: true }
    : pairs.length === 1
      ? { value: pairs[0]![0], type: pairs[0]![1] }
      : { value: pairs.map(([v]) => v), type: `${pairs.length} values` };

/** Order-independent JSON for comparing two values. */
const canonical = (value: unknown): string =>
  JSON.stringify(value, (_key, v: unknown) =>
    v !== null && typeof v === 'object' && !Array.isArray(v)
      ? Object.fromEntries(Object.entries(v).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))
      : v,
  );

const outcomeOf = (side: SideResult, rule: string): Outcome => {
  if (side.error !== undefined) return { error: side.error };
  if (!side.doc || !Object.hasOwn(side.doc, rule)) return { undefined: true };
  return { value: side.doc[rule], type: side.types?.[rule] ?? 'unknown' };
};

/**
 * Thrown when opa compiles neither version for evaluation, though it did for a
 * check: with OPA_MCP_ISOLATE_POLICIES some built-ins are withheld. Both sides
 * failing alike would otherwise read as agreement.
 */
export class NotEvaluated extends Error {}

type Bindings<T> = { result?: Array<{ bindings?: T }> };

export class MigrationComparer {
  private ruleEvals = 0;
  /** Why a side does not compile for evaluation. */
  private readonly uncompiled = new Map<EvalSide, string>();

  constructor(
    private readonly opa: OpaCli,
    private readonly before: EvalSide,
    private readonly after: EvalSide,
    private readonly options: {
      inputs: unknown[];
      /** Appended to each evaluation: ` with time.now_ns as ...`, or nothing. */
      mocks: string;
      /** Puts names the caller knows in place of the files opa was given. */
      named: (text: string) => string;
      signal: AbortSignal | undefined;
    },
  ) {}

  /**
   * Compare every rule of `packages`, and each of `queries` with the
   * spelling it has after the migration. `leftWhole` counts the inputs whose
   * package failed on some side and was compared as a whole.
   */
  async compare(
    packages: readonly ComparedPackage[],
    queries: ReadonlyArray<{ expr: string; migrated: string }>,
  ): Promise<{ equivalence: MigrationEquivalence; leftWhole: number }> {
    const { inputs } = this.options;
    const differences: MigrationDifference[] = [];
    let total = 0;
    const differs = (d: MigrationDifference): void => {
      if (bothErrors(d.original, d.migrated)) return;
      if (canonical(d.original) === canonical(d.migrated)) return;
      total++;
      if (differences.length < MAX_DIFFERENCES) differences.push(d);
    };

    for (const [i, { expr, migrated }] of queries.entries()) {
      const { original, migrated: after } = await this.query(i, expr, migrated);
      for (const input of inputs.keys()) {
        differs({ input, query: expr, original: original[input]!, migrated: after[input]! });
      }
    }

    let leftWhole = 0;
    const together = packages.length > 1 ? await this.evaluateTogether(packages) : undefined;
    for (const [n, pkg] of packages.entries()) {
      const before = together?.before[n] ?? (await this.evaluate(this.before, pkg.query));
      const after = together?.after[n] ?? (await this.evaluate(this.after, pkg.query));
      if (this.uncompiled.size === 2) {
        throw new NotEvaluated(this.uncompiled.get(this.after));
      }
      leftWhole += await this.pinDown(pkg, before, after);
      const back = new Map([...pkg.renamed].map(([from, to]) => [to, from]));
      for (const input of inputs.keys()) {
        const a = before[input]!;
        const b = after[input]!;
        const named = (rule: string) => ({ input, rule: pkg.prefix + rule });
        if (a.rules && b.rules) {
          for (const [rule, original] of a.rules) {
            const migrated = b.rules.get(rule) ?? { undefined: true };
            differs({ ...named(rule), original, migrated });
          }
          continue;
        }
        if (a.error !== undefined || b.error !== undefined) {
          // Both failing is the same outcome: a conflict the original raised
          // is one a faithful migration raises too.
          const whole = (side: SideResult): Outcome =>
            side.error !== undefined ? { error: side.error } : { value: side.doc, type: 'object' };
          differs({ input, original: whole(a), migrated: whole(b) });
          continue;
        }
        const rules = new Set([
          ...Object.keys(a.doc ?? {}),
          ...Object.keys(b.doc ?? {}).map((k) => back.get(k) ?? k),
        ]);
        for (const rule of [...rules].filter((k) => !pkg.nested.has(k)).sort()) {
          const migrated = outcomeOf(b, pkg.renamed.get(rule) ?? rule);
          differs({ ...named(rule), original: outcomeOf(a, rule), migrated });
        }
      }
    }
    const rules = packages.flatMap((p) => p.rules.map((rule) => p.prefix + rule));
    return {
      equivalence: {
        compared: inputs.length,
        rules: rules.slice(0, MAX_RULES_LISTED),
        ...(rules.length > MAX_RULES_LISTED
          ? { rulesOmitted: rules.length - MAX_RULES_LISTED }
          : {}),
        identical: total === 0,
        differences,
      },
      leftWhole,
    };
  }

  /** The first error message in an `opa eval` failure, without staged paths. */
  private evalError(stdout: string, stderr: string): string {
    const parsed = tryParseJson<{ errors?: Array<{ message?: string }> }>(stdout);
    return this.options.named(parsed?.errors?.[0]?.message ?? (stderr.trim() || 'opa eval failed'));
  }

  /** Evaluate one query on one side; the caller reads failures of the policy. */
  private async run(side: EvalSide, query: string, input: unknown) {
    return ran(
      await this.opa.eval(
        {
          paths: side.paths,
          query,
          input,
          ...(side.v0Compatible ? { v0Compatible: true } : {}),
        },
        this.options.signal,
      ),
    );
  }

  /**
   * Every package on every input, in one process per side. Undefined when
   * either fails, because some rule raises for some input: the packages are
   * then evaluated one at a time, to find which.
   */
  private async evaluateTogether(
    packages: readonly ComparedPackage[],
  ): Promise<{ before: SideResult[][]; after: SideResult[][] } | undefined> {
    const { inputs, mocks } = this.options;
    const docs = packages.map((p, i) => `"p${i}": ${p.query}`).join(', ');
    const query = `r := [[d, t] | some i; x := input[i]; d := {${docs}} with input as x${mocks}; t := {k: {n: type_name(v) | v := p[n]} | p := d[k]}]`;
    const [before, after] = await mapLimit([this.before, this.after], async (side) => {
      const result = await this.run(side, query, inputs);
      if (result.exitCode !== 0) return undefined;
      const rows = tryParseJson<
        Bindings<{
          r?: Array<
            [Record<string, Record<string, unknown>>, Record<string, Record<string, string>>]
          >;
        }>
      >(result.stdout)?.result?.[0]?.bindings?.r;
      if (rows?.length !== inputs.length) return undefined;
      return packages.map((_, i) =>
        rows.map(([doc, types]): SideResult => ({ doc: doc[`p${i}`], types: types[`p${i}`] })),
      );
    });
    return before && after ? { before, after } : undefined;
  }

  /**
   * Evaluate the package document for every input on one side. One process
   * evaluates them all under `with input as`; when that fails, because some
   * input raises a runtime error such as a rule conflict, each input is
   * evaluated alone so the failure is pinned to the inputs that cause it.
   */
  private async evaluate(side: EvalSide, query: string): Promise<SideResult[]> {
    const { inputs, mocks } = this.options;
    const batch = await this.run(
      side,
      `r := [[d, t] | some i; x := input[i]; d := ${query} with input as x${mocks}; t := {k: type_name(v) | v := d[k]}]`,
      inputs,
    );
    if (batch.exitCode === 0) {
      const rows = tryParseJson<
        Bindings<{ r?: Array<[Record<string, unknown>, Record<string, string>]> }>
      >(batch.stdout)?.result?.[0]?.bindings?.r;
      if (rows?.length === inputs.length) return rows.map(([doc, types]) => ({ doc, types }));
    } else if (isCompileError(batch.stdout)) {
      const error = this.evalError(batch.stdout, batch.stderr);
      this.uncompiled.set(side, error);
      return inputs.map(() => ({ error }));
    }
    return mapLimit(inputs, async (input): Promise<SideResult> => {
      const one = await this.run(
        side,
        `d := ${query}${mocks}; t := {k: type_name(v) | v := d[k]}`,
        input,
      );
      if (one.exitCode !== 0) return { error: this.evalError(one.stdout, one.stderr) };
      const bindings = tryParseJson<
        Bindings<{ d?: Record<string, unknown>; t?: Record<string, string> }>
      >(one.stdout)?.result?.[0]?.bindings;
      return bindings?.d
        ? { doc: bindings.d, types: bindings.t ?? {} }
        : { error: 'the package document was undefined' };
    });
  }

  /** One rule's value and type for one input, or its error. */
  private async evaluateRule(
    side: EvalSide,
    query: string,
    rule: string,
    input: unknown,
  ): Promise<Outcome> {
    const one = await this.run(
      side,
      `d := ${query}[${JSON.stringify(rule)}]${this.options.mocks}; t := type_name(d)`,
      input,
    );
    if (one.exitCode !== 0) return { error: this.evalError(one.stdout, one.stderr) };
    const bindings = tryParseJson<Bindings<{ d?: unknown; t?: string }>>(one.stdout)?.result?.[0]
      ?.bindings;
    return bindings?.t !== undefined
      ? { value: bindings.d, type: bindings.t }
      : { undefined: true };
  }

  /**
   * For each input whose whole package failed on either side, evaluate every
   * document rule on its own on both sides, so one rule's conflict does not
   * hide a difference in another. Returns how many such inputs were left
   * whole for want of budget.
   */
  private async pinDown(
    pkg: ComparedPackage,
    before: SideResult[],
    after: SideResult[],
  ): Promise<number> {
    if (pkg.rules.length === 0) return 0;
    const failing = [...before.keys()].filter(
      (i) => before[i]!.error !== undefined || after[i]!.error !== undefined,
    );
    const affordable = Math.floor((MAX_RULE_EVALS - this.ruleEvals) / (pkg.rules.length * 2));
    const chosen = failing.slice(0, Math.max(0, affordable));
    this.ruleEvals += chosen.length * pkg.rules.length * 2;

    const jobs = chosen.flatMap((i) => {
      before[i]!.rules = new Map();
      after[i]!.rules = new Map();
      return pkg.rules.flatMap((rule) => [
        { i, rule, into: before, side: this.before, name: rule },
        { i, rule, into: after, side: this.after, name: pkg.renamed.get(rule) ?? rule },
      ]);
    });
    await mapLimit(jobs, async ({ i, rule, into, side, name }) => {
      const outcome = await this.evaluateRule(side, pkg.query, name, this.options.inputs[i]);
      into[i]!.rules!.set(rule, outcome);
    });
    return failing.length - chosen.length;
  }

  /** One of `queries` on both sides, or the end of the call if it compiles on neither. */
  private async query(index: number, expr: string, migrated: string): Promise<QueryComparison> {
    const a = await this.evaluateQuery(this.before, expr);
    const b = await this.evaluateQuery(this.after, migrated);
    if ('compileError' in a && 'compileError' in b) {
      throw new Refusal(
        err('INVALID_INPUT', `\`queries[${index}]\` does not compile: ${a.compileError}`, {
          hint: "Give an expression, such as a call to one of the package's functions, that names the package by its full path: `data.<package>.<rule>`.",
        }),
      );
    }
    const outcomes = (r: typeof a): Outcome[] =>
      'compileError' in r ? this.options.inputs.map(() => ({ error: r.compileError })) : r.outcomes;
    return { expr, original: outcomes(a), migrated: outcomes(b) };
  }

  /**
   * One expression's outcome for every input on one side. One process
   * evaluates them all; when that fails at runtime, each input is evaluated
   * alone. An expression that does not compile fails alike for every input,
   * and comes back as `compileError`.
   */
  private async evaluateQuery(
    side: EvalSide,
    expr: string,
  ): Promise<{ outcomes: Outcome[] } | { compileError: string }> {
    const { inputs, mocks } = this.options;
    // The wrapper's variables carry a prefix, so a variable the expression
    // leaves free, such as `x` in `data.p.deny[x]`, cannot unify with one.
    const batch = await this.run(
      side,
      `q__r := {[q__i, q__v, type_name(q__v)] | some q__i; q__in := input[q__i]; q__v := (${expr}) with input as q__in${mocks}}`,
      inputs,
    );
    if (batch.exitCode === 0) {
      const rows =
        tryParseJson<Bindings<{ q__r?: Array<[number, unknown, string]> }>>(batch.stdout)
          ?.result?.[0]?.bindings?.q__r ?? [];
      const byInput = inputs.map((): Array<[unknown, string]> => []);
      for (const [i, value, type] of rows) byInput[i]?.push([value, type]);
      return { outcomes: byInput.map(queryOutcome) };
    }
    if (isCompileError(batch.stdout)) {
      return { compileError: this.evalError(batch.stdout, batch.stderr) };
    }
    const outcomes = await mapLimit(inputs, async (input): Promise<Outcome> => {
      const one = await this.run(
        side,
        `q__r := {[q__v, type_name(q__v)] | q__v := (${expr})${mocks}}`,
        input,
      );
      if (one.exitCode !== 0) return { error: this.evalError(one.stdout, one.stderr) };
      return queryOutcome(
        tryParseJson<Bindings<{ q__r?: Array<[unknown, string]> }>>(one.stdout)?.result?.[0]
          ?.bindings?.q__r ?? [],
      );
    });
    return { outcomes };
  }
}
