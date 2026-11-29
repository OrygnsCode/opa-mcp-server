/**
 * rego_verify engine - orchestrates the full verification pipeline:
 *
 *   Rego source
 *     → opa parse (JSON AST)
 *     → walkModule (IR)
 *     → inferTypes (Z3 sorts)
 *     → createInputVars (Z3 constants)
 *     → encodeRule (Z3 Bool formula)
 *     → negate / check property
 *     → solver.check() → sat | unsat | unknown
 *     → extractCounterexample (on sat)
 *     → VerifyResult
 */
import type { OpaModule } from './rego-ast-types.js';
import { walkModule } from './rego-ast-walker.js';
import { collectPathReads, inferTypes } from './rego-type-inferencer.js';
import {
  clauseInputPaths,
  createInputVars,
  structuralAxioms,
  encodeRule,
} from './rego-smt-encoder.js';
import {
  extractCounterexample,
  formatCounterexample,
  type CounterexampleInput,
} from './rego-counterexample.js';
import { describeProperty, type VerifyProperty } from './rego-property-parser.js';
import {
  getZ3,
  isZ3RecoverableMessage,
  isZ3UnavailableMessage,
  withZ3Lock,
  Z3_SOLVER_MAX_MEMORY_MB,
} from './rego-z3.js';

// Monotonically increasing counter used to generate a unique prefix for all
// Z3 constant names within each runVerify call. This prevents sort conflicts
// when the same input path is inferred with different sorts across calls
// (e.g. two policies using input.x as string vs int) within the shared Z3
// singleton context.
let _verifyCallCounter = 0;

export type VerifyVerdict = 'proven' | 'counterexample' | 'inconclusive' | 'unsatisfiable';

export interface VerifyResult {
  verdict: VerifyVerdict;
  property: string;
  rule: string;
  counterexample?: CounterexampleInput;
  counterexampleFormatted?: string;
  unsupportedConstructs: Array<{ constructType: string; description: string }>;
  warnings: string[];
  message: string;
}

/** Timeout for Z3 solver in milliseconds. */
const SOLVER_TIMEOUT_MS = 10_000;

/**
 * Run formal verification on a pre-parsed OPA module.
 * The caller must pass the JSON-parsed result of `opa parse --format=json`.
 */
export async function runVerify(
  ast: OpaModule,
  property: VerifyProperty,
  signal?: AbortSignal,
): Promise<VerifyResult> {
  return verifyAttempt(ast, property, signal, 0);
}

/** One attempt; a fault that cuts it short earns one more on a fresh module. */
async function verifyAttempt(
  ast: OpaModule,
  property: VerifyProperty,
  signal: AbortSignal | undefined,
  attempt: number,
): Promise<VerifyResult> {
  const walked = walkModule(ast);
  const warnings: string[] = [];

  const targetClauses = walked.rules.get(property.ruleName);

  // Collect only the construct types that actually appear in the target rule's
  // clause expressions. This prevents unsupported constructs from OTHER rules
  // in the same module (e.g. a "deny" rule with NAF) from being reported when
  // verifying an unrelated "allow" rule that is fully encodable.
  const unsupportedTypesInTarget = new Set<string>();
  for (const clause of targetClauses ?? []) {
    for (const expr of clause.expressions) {
      if (expr.kind === 'unsupported') unsupportedTypesInTarget.add(expr.constructType);
    }
  }
  const unsupportedInRule = walked.unsupported.filter((u) =>
    unsupportedTypesInTarget.has(u.constructType),
  );

  if (targetClauses === undefined || targetClauses.length === 0) {
    // A default-only rule (e.g. "default allow = false") has no clauses but a known
    // constant value -- derive the correct verdict without running Z3.
    const defaultValue = walked.defaults.get(property.ruleName);
    if (typeof defaultValue === 'boolean') {
      return solveDefaultOnlyRule(property, defaultValue, unsupportedInRule, warnings);
    }
    return inconclusive(
      property,
      `Rule "${property.ruleName}" not found in the provided policy.`,
      unsupportedInRule,
      warnings,
    );
  }

  // Any clause with an unsupported expression makes verification incomplete.
  const hasUnsupportedInClauses = targetClauses.some((c) =>
    c.expressions.some((e) => e.kind === 'unsupported'),
  );
  if (hasUnsupportedInClauses) {
    return inconclusive(
      property,
      `Rule "${property.ruleName}" contains constructs that cannot be encoded in Z3 (e.g. negation-as-failure, comprehensions, built-ins beyond string/comparison ops). Verification is inconclusive.`,
      unsupportedInRule,
      warnings,
    );
  }

  // Type inference, encoding, and solving. A Z3 "Sorts X and Y are
  // incompatible" error -- raised when a single input field is constrained to
  // conflicting sorts within a clause (e.g. compared to both a number and a
  // string) -- or any other encoder/solver failure is reported as inconclusive
  // rather than thrown. A verification tool must never crash on a valid policy,
  // and a raw stack trace (which leaks absolute filesystem paths) must never
  // reach the caller.
  try {
    const typeResult = inferTypes([...walked.rules.values()], walked.inputPaths);
    for (const conflict of typeResult.conflicts) {
      warnings.push(conflict.reason);
    }

    // How this rule reads each path. Scoped to the rule under test: what
    // another rule of the module does with a field says nothing about the
    // inputs that reach this one.
    const reads = collectPathReads(targetClauses);
    // Every path this rule reads, with its segments. Also what a witness may
    // name: a path from another rule has no constraint here, so model
    // completion would invent a value for it.
    const rulePaths = new Map<string, string[]>();
    for (const path of clauseInputPaths(targetClauses)) {
      const segs = walked.inputPaths.get(path);
      if (segs !== undefined) rulePaths.set(path, segs);
    }

    // A field the rule reads beneath is an object in any input that reaches
    // that read, yet the model gives it one scalar value. Comparing it as a
    // value in a way the structural axioms do not cover (anything but
    // equality with a scalar literal or a string built-in) can then be
    // satisfied by a model whose witness carries the object, on which OPA
    // decides the comparison the other way; under a negated property the
    // directions that happen to hold for an object flip. No verdict from such
    // a model can be trusted, so the rule is reported inconclusive.
    const comparedParents = [...reads.valueReads]
      .filter((path) => {
        const segs = rulePaths.get(path);
        if (segs === undefined) return false;
        for (const otherSegs of rulePaths.values()) {
          if (otherSegs.length > segs.length && segs.every((seg, i) => otherSegs[i] === seg)) {
            return true;
          }
        }
        return false;
      })
      .sort();
    if (comparedParents.length > 0) {
      return inconclusive(
        property,
        `Rule "${property.ruleName}" compares ${comparedParents.join(', ')} as a value and also reads a field beneath it. Such a field is an object wherever the deeper read holds, which the encoder cannot model, so verification is inconclusive.`,
        [
          ...unsupportedInRule,
          {
            constructType: 'parent_field_compared_as_value',
            description: `${comparedParents.join(', ')} compared as a value while a field beneath it is also read`,
          },
        ],
        warnings,
      );
    }

    signal?.throwIfAborted();

    // Everything below touches the shared Z3 Context, which is one
    // single-threaded WASM heap. Concurrent MCP tool calls must not overlap
    // here: two solves interleaving on that heap degraded verdicts to
    // inconclusive and crashed the WASM allocator. The lock also makes the
    // callId counter race-free.
    return await withZ3Lock(async () => {
      const Z3 = await getZ3();

      signal?.throwIfAborted();

      const callId = `v${_verifyCallCounter++}`;
      const {
        vars: inputVars,
        presence: presenceVars,
        other: otherVars,
      } = createInputVars(Z3, walked.inputPaths, typeResult.sorts, callId);
      const ctx = { Z3, inputVars, presenceVars, otherVars, sorts: typeResult.sorts, callId };
      // The rule's default participates in "is it true", so it must reach the
      // encoder. Consulting it only when there were no clauses at all is what made
      // `default allow := true` plus a guard clause verify as never-true.
      const encoded = encodeRule(targetClauses, ctx, walked.defaults.get(property.ruleName));
      warnings.push(...encoded.warnings);

      if (encoded.unencodable) {
        return inconclusive(
          property,
          `Rule "${property.ruleName}" contains a value or operand the encoder cannot represent (for example a null literal). Verification is inconclusive rather than guessed.`,
          unsupportedInRule,
          warnings,
        );
      }

      // Released in the finally below, along with its model, rather than
      // left to the collector, which cannot see Z3's memory: measured, that
      // release alone is what holds 1500 solves at about 210 MB. The
      // formula's nodes go through z3-solver's finalizers, which rego-z3
      // holds until no solve is running.
      const solver = new Z3.Solver();
      try {
        // Bounded in time and in memory. The solver's memory bound sits below
        // the process ceiling so that running out answers "unknown" at a
        // checkpoint instead of failing an allocation; see rego-z3.ts.
        solver.set('timeout', SOLVER_TIMEOUT_MS);
        solver.set('max_memory', Z3_SOLVER_MAX_MEMORY_MB);
        switch (property.kind) {
          case 'always_true':
            // Prove rule is always true: check if NOT(rule) is satisfiable.
            // SAT → counterexample (input where rule is false)
            // UNSAT → proven always true
            solver.add(Z3.Not(encoded.formula));
            break;
          case 'never_true':
            // Prove rule is never true: check if rule IS satisfiable.
            // SAT → counterexample (input where rule fires, violating "never")
            // UNSAT → proven never true
            solver.add(encoded.formula);
            break;
          case 'satisfiable':
            // Check if any input satisfies the rule.
            // SAT → witness found (not a bug, just a satisfying input)
            // UNSAT → rule is vacuously false / dead code
            solver.add(encoded.formula);
            break;
        }

        signal?.throwIfAborted();

        // What any real input looks like, alongside the property.
        for (const axiom of structuralAxioms(
          Z3,
          walked.inputPaths,
          reads.scalarPaths,
          presenceVars,
        )) {
          solver.add(axiom);
        }

        let solverResult = await solver.check();

        // Prefer a witness in which every field the rule reads is PRESENT.
        //
        // With absence modelled, Z3 will happily satisfy NOT(rule) by omitting a
        // field, which is sound but unhelpful: "it fails when the input is empty"
        // is rarely the case a reviewer is chasing. Re-ask with presence forced and
        // keep that model when one exists, otherwise fall back to the original.
        // Soundness is unaffected either way, since both are real models.
        if (solverResult === 'sat' && presenceVars.size > 0) {
          solver.push();
          for (const present of presenceVars.values()) solver.add(present);
          const withPresence = await solver.check();
          if (withPresence === 'sat') {
            solverResult = withPresence;
          } else {
            // The model belongs to the last check; after the pop that was an
            // unsat one, so ask again before reading it.
            solver.pop();
            solverResult = await solver.check();
          }
        }

        // And one in which every field holds a value of its own type: a
        // witness of `{"flag": "yes"}` is real, but rarely the case meant.
        // Kept on top of the presence preference when that held.
        if (solverResult === 'sat' && otherVars.size > 0) {
          solver.push();
          for (const flags of otherVars.values()) solver.add(Z3.Not(flags.other));
          const ownTypes = await solver.check();
          if (ownTypes === 'sat') {
            solverResult = ownTypes;
          } else {
            solver.pop();
            solverResult = await solver.check();
          }
        }

        if (solverResult === 'unknown') {
          return inconclusive(
            property,
            `Z3 solver returned "unknown": the ${SOLVER_TIMEOUT_MS}ms time limit or the ${Z3_SOLVER_MAX_MEMORY_MB} MB memory limit was reached. The policy may be too complex for automated verification.`,
            unsupportedInRule,
            warnings,
          );
        }

        if (solverResult === 'unsat') {
          if (property.kind === 'satisfiable') {
            // No satisfying input exists -- rule is dead code or has contradictory conditions.
            return {
              verdict: 'unsatisfiable',
              property: describeProperty(property),
              rule: property.ruleName,
              unsupportedConstructs: unsupportedInRule,
              warnings,
              message: `UNSATISFIABLE: No input can make "${property.ruleName}" true. The rule may be dead code or have contradictory conditions.`,
            };
          }
          // For always_true / never_true: UNSAT on the negation = property proven
          return {
            verdict: 'proven',
            property: describeProperty(property),
            rule: property.ruleName,
            unsupportedConstructs: unsupportedInRule,
            warnings,
            message: `PROVEN: ${describeProperty(property)}.`,
          };
        }

        // SAT: read the model and release it as soon as the witness is out; it
        // is Z3 memory the collector cannot see.
        const witnessVars = new Map([...inputVars].filter(([path]) => rulePaths.has(path)));
        const witnessPresence = new Map([...presenceVars].filter(([path]) => rulePaths.has(path)));
        const model = solver.model();
        let ce: CounterexampleInput;
        try {
          ce = extractCounterexample(
            model,
            witnessVars,
            typeResult.sorts,
            witnessPresence,
            otherVars,
          );
        } finally {
          model.release();
        }
        const ceFormatted = formatCounterexample(ce);

        if (property.kind === 'satisfiable') {
          return {
            verdict: 'proven',
            property: describeProperty(property),
            rule: property.ruleName,
            counterexample: ce,
            counterexampleFormatted: ceFormatted,
            unsupportedConstructs: unsupportedInRule,
            warnings,
            message: `SATISFIABLE: Found an input that makes "${property.ruleName}" true.\n\nWitness input:\n${ceFormatted}`,
          };
        }

        // always_true / never_true: SAT means we found a violation
        const ceLabel =
          property.kind === 'always_true'
            ? 'input where rule is FALSE'
            : 'input where rule is TRUE (violates "never")';

        return {
          verdict: 'counterexample',
          property: describeProperty(property),
          rule: property.ruleName,
          counterexample: ce,
          counterexampleFormatted: ceFormatted,
          unsupportedConstructs: unsupportedInRule,
          warnings,
          message: `COUNTEREXAMPLE: Property does NOT hold. Found ${ceLabel}:\n\n${ceFormatted}`,
        };
      } finally {
        solver.release();
      }
    });
  } catch (e) {
    // A cancellation must propagate as a cancellation, not be masked as a
    // verdict; everything else (most notably a Z3 sort conflict) becomes a
    // sound "inconclusive" instead of crashing the tool.
    if (signal?.aborted) throw e;
    const detail = e instanceof Error ? e.message : String(e);
    // A fault cut this solve short; the next getZ3 brings up a fresh module,
    // so the call is worth one more try before it is reported.
    if (attempt === 0 && isZ3RecoverableMessage(detail)) {
      return verifyAttempt(ast, property, signal, 1);
    }
    const isSortConflict = /sort/i.test(detail) && /incompat/i.test(detail);
    // A dead Z3 says so in its message; that is the one thing the caller can
    // act on (restart), so it goes through verbatim.
    const z3Down = isZ3UnavailableMessage(detail);
    return inconclusive(
      property,
      z3Down
        ? detail
        : isSortConflict
          ? 'The rule constrains an input field to conflicting types (for example, compared against both a number and a string), which cannot be encoded for SMT solving.'
          : 'Verification could not be completed due to an internal encoding or solver error.',
      [
        ...unsupportedInRule,
        {
          constructType: isSortConflict ? 'type_conflict' : 'encoding_error',
          description: detail,
        },
      ],
      warnings,
    );
  }
}

export function inconclusive(
  property: VerifyProperty,
  reason: string,
  unsupportedConstructs: Array<{ constructType: string; description: string }>,
  warnings: string[],
): VerifyResult {
  return {
    verdict: 'inconclusive',
    property: describeProperty(property),
    rule: property.ruleName,
    unsupportedConstructs,
    warnings,
    message: `INCONCLUSIVE: ${reason}`,
  };
}

/**
 * Return the correct verdict for a rule that has no non-default clauses
 * (e.g. "default allow = false"). The rule always evaluates to its constant
 * default value, so no Z3 solving is needed.
 */
function solveDefaultOnlyRule(
  property: VerifyProperty,
  defaultValue: boolean,
  unsupportedConstructs: Array<{ constructType: string; description: string }>,
  warnings: string[],
): VerifyResult {
  // An empty input object is a valid witness/counterexample since the rule
  // fires (or doesn't) unconditionally regardless of input.
  const emptyWitness: CounterexampleInput = {};
  const emptyFormatted = formatCounterexample(emptyWitness);
  const prop = describeProperty(property);
  const name = property.ruleName;

  switch (property.kind) {
    case 'always_true':
      if (defaultValue) {
        return {
          verdict: 'proven',
          property: prop,
          rule: name,
          unsupportedConstructs,
          warnings,
          message: `PROVEN: ${prop}. Rule "${name}" is defined only as "default = true" and is always true.`,
        };
      }
      return {
        verdict: 'counterexample',
        property: prop,
        rule: name,
        counterexample: emptyWitness,
        counterexampleFormatted: emptyFormatted,
        unsupportedConstructs,
        warnings,
        message: `COUNTEREXAMPLE: Rule "${name}" is defined only as "default = false" and is never true. Any input is a counterexample to "always true".`,
      };

    case 'never_true':
      if (!defaultValue) {
        return {
          verdict: 'proven',
          property: prop,
          rule: name,
          unsupportedConstructs,
          warnings,
          message: `PROVEN: ${prop}. Rule "${name}" is defined only as "default = false" and is never true.`,
        };
      }
      return {
        verdict: 'counterexample',
        property: prop,
        rule: name,
        counterexample: emptyWitness,
        counterexampleFormatted: emptyFormatted,
        unsupportedConstructs,
        warnings,
        message: `COUNTEREXAMPLE: Rule "${name}" is defined only as "default = true" and is always true. Any input is a counterexample to "never true".`,
      };

    case 'satisfiable':
      if (defaultValue) {
        return {
          verdict: 'proven',
          property: prop,
          rule: name,
          counterexample: emptyWitness,
          counterexampleFormatted: emptyFormatted,
          unsupportedConstructs,
          warnings,
          message: `SATISFIABLE: Rule "${name}" is defined only as "default = true" -- any input satisfies it.`,
        };
      }
      return {
        verdict: 'unsatisfiable',
        property: prop,
        rule: name,
        unsupportedConstructs,
        warnings,
        message: `UNSATISFIABLE: Rule "${name}" is defined only as "default = false" -- no input can make it true.`,
      };
  }
}
