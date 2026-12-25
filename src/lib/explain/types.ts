/** What an explanation is made of. */

/**
 * Why something came out as it did: a condition that did not hold (or, under
 * a `not`, one that did), or a definition that gave a rule its value.
 */
export interface Cause {
  /** The rule this belongs to, when it is another one than the cause above it. */
  rule?: string;
  /** The rule's name as shown there: `scope_ok`, or `data.rbac.allow` from another package. */
  name?: string;
  /** `rbac.rego:11`, or `line 11` for inline source. */
  at: string;
  /** The condition as written; absent when the definition as a whole is meant. */
  condition?: string;
  /** Evaluations that failed here, of those that got here, when there was more than one. */
  iterations?: Iterations;
  /** What the values were and what is odd about them. */
  why?: string;
  /** The built-in error that left the condition undefined. */
  error?: string;
  /** What follows from it, where that is not plain from the condition. */
  consequence?: string;
  /**
   * How telling it is. 60 and up: probably a mistake (an error, a field of a
   * near name, a wrong type). Below: how far the definition got.
   */
  weight: number;
  /** What it comes from: the definitions of the rules the condition reads. */
  because: Cause[];
  /** The same rule explained before, instead of `because`. */
  above?: Cause[];
  /** More definitions than are listed. */
  more?: number;
}

export interface Iterations {
  failed: number;
  of: number;
}

export interface ConditionResult {
  index: number;
  text: string;
  row: number;
  col: number;
  /**
   * `true` when it held in at least one iteration, `false` when it never did,
   * `unevaluable` when it was not reached.
   */
  result: 'true' | 'false' | 'unevaluable';
  /** Iterations in which it did not hold, when it held in others. */
  failed?: number;
}

/** A reason as reported, without what it comes from: the summary has that. */
export interface Reason {
  at: string;
  condition?: string;
  iterations?: Iterations;
  why?: string;
  error?: string;
}

export interface RuleAnalysis {
  /** Zero-based index of this definition among all listed. */
  ruleIndex: number;
  /** `data.app.allow`, given when the query reads more than one rule. */
  rule?: string;
  status: 'fired' | 'blocked' | 'not-evaluated';
  /** Whether this is a default rule (`default allow := false`). */
  isDefault: boolean;
  /** For an `else` branch, the row of the definition it belongs to. */
  elseOf?: number;
  location: { file: string; row: number; col: number };
  conditions: ConditionResult[];
  /** The condition that stopped it, or null when it was not stopped. */
  blockingCondition: (ConditionResult & Omit<Reason, 'at' | 'condition'>) | null;
  /** The condition at fault, when that one is in another rule. */
  cause?: Reason & { rule?: string };
  /** Other conditions that stopped some of the iterations. */
  alsoBlocked?: Reason[];
  /** `trace`, or `counts` when the evaluation was too large to trace. */
  source: 'trace' | 'counts';
}

/** An error in a built-in function, which leaves the expression around it undefined. */
export interface BuiltinError {
  message: string;
  file: string;
  row: number;
}

export type QueryResult = 'undefined' | 'defined' | 'default' | 'empty';
