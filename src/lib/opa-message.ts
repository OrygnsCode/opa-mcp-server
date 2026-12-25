/**
 * The line that says what went wrong, out of the plain text opa prints when a
 * command has no JSON error format (`fmt`, `inspect`, `deps`, `build`).
 */

/** Words opa puts in front of an error that say only that it is one. */
const PREFIX = /^(?:error|load error|failed to format Rego source file): */i;

/**
 * opa's first error on one line, with a count of the others, or undefined when
 * the output holds none. `2 errors occurred during loading:` is followed by the
 * errors, one per line; a single error is on the same line.
 */
export function opaErrorLine(...streams: string[]): string | undefined {
  const lines = streams
    .join('\n')
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line !== '' && !/^(?:Warning|Usage):/.test(line));
  let first = lines[0];
  if (first === undefined) return undefined;
  while (PREFIX.test(first)) first = first.replace(PREFIX, '');
  const counted = /^(\d+) errors? occurred(?: during loading)?:\s*(.*)$/.exec(first);
  if (!counted) return first === '' ? lines[1] : first;
  const text = counted[2] || lines[1];
  if (text === undefined) return undefined;
  const more = Number(counted[1]) - 1;
  return more > 0 ? `${text} (and ${more} more)` : text;
}
