/**
 * Runs in which a built-in failed.
 *
 * A built-in that errors, `to_number("api")` for one, leaves its rule
 * undefined, so a deny rule that broke on the config reads as one that found
 * nothing. conftest hides this unless it is run with --show-builtin-errors,
 * and then gives up at the first query that had one. The results are worth
 * having all the same, so a run that stops there is repeated without it.
 */
import type { SpawnResult } from '../../lib/subprocess.js';

/** What the errors were: `to_number: ... (p.rego:3)`. */
function builtinErrors(text: string): string[] {
  const found: string[] = [];
  // conftest test prints a Go struct, conftest verify the error's own text.
  const structs =
    /\{Code:eval_builtin_error Message:(.*?) Location:(.*?)(?: StackTrace:.*?)?(?: err:\S*)?\}/gs;
  for (const [, message, where] of text.matchAll(structs)) found.push(`${message} (${where})`);
  if (found.length === 0) {
    const plain =
      /(?:run test|evaluating policy): (?:.*occurred: )?(.+?): eval_builtin_error: (.+)/.exec(text);
    if (plain) found.push(`${plain[2]!.trim()} (${plain[1]})`);
  }
  return [...new Set(found)].map((e) => (e.length > 300 ? `${e.slice(0, 300)}...` : e));
}

export interface CheckedRun {
  result: SpawnResult;
  /** The built-in errors conftest stopped at. */
  errors: string[];
  /** This conftest cannot report them: older than 0.46. */
  unsupported: boolean;
}

/**
 * Run with built-in errors shown, and once more without when that is what
 * stopped it. `strict` false runs once, as conftest does by default.
 */
export async function runShowingErrors(
  run: (showBuiltinErrors: boolean) => Promise<SpawnResult>,
  strict: boolean,
): Promise<CheckedRun> {
  if (!strict) return { result: await run(false), errors: [], unsupported: false };
  const result = await run(true);
  if (result.exitCode === 0 || result.exitCode === null) {
    return { result, errors: [], unsupported: false };
  }
  const unsupported = /unknown flag: --show-builtin-errors/.test(result.stderr);
  const errors = unsupported ? [] : builtinErrors(result.stderr);
  if (!unsupported && errors.length === 0) return { result, errors, unsupported };
  return { result: await run(false), errors, unsupported };
}
