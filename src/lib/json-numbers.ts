/**
 * JSON numbers by value, not by the double JavaScript reads them into.
 *
 * OPA keeps numbers exact: 9007199254740993 and 9007199254740992 are two
 * numbers, and so are 0.1 and 0.10000000000000001. `JSON.parse` turns each
 * pair into one double, so a comparison of two outputs, or of a policy's
 * literals, said they were equal. Node 21 and later hand a reviver the
 * literal's source text, which these helpers read instead.
 */

/**
 * A decimal's value as a canonical key: sign, significant digits and
 * exponent, so `1.0`, `1` and `1e0` agree and `0.10000000000000001` and
 * `0.1` do not.
 */
export function decimalKey(text: string): string {
  const m = /^(-?)(\d*)(?:\.(\d*))?(?:[eE]([+-]?\d+))?$/.exec(text.trim());
  if (!m) return text;
  const int = m[2] ?? '';
  const frac = m[3] ?? '';
  let digits = (int + frac).replace(/^0+/, '');
  if (digits === '') return '0';
  let exponent = Number(m[4] ?? '0') - frac.length;
  const trailing = /0*$/.exec(digits)![0].length;
  digits = digits.slice(0, digits.length - trailing);
  exponent += trailing;
  return `${m[1]}${digits}e${exponent}`;
}

type Reviver = (key: string, value: unknown, context?: { source?: string }) => unknown;

/** Number literals in `json` whose value a double does not hold exactly. */
export function impreciseNumberLiterals(json: string): string[] {
  const found = new Set<string>();
  const reviver: Reviver = (_key, value, context) => {
    if (typeof value === 'number' && context?.source !== undefined) {
      if (decimalKey(context.source) !== decimalKey(String(value))) found.add(context.source);
    }
    return value;
  };
  try {
    JSON.parse(json, reviver);
  } catch {
    return [];
  }
  return [...found];
}

/**
 * `json` parsed for comparison: every number becomes a string holding its
 * exact value, so two documents compare equal only when OPA would say so.
 * Not for display. Undefined when the text is not JSON.
 */
export function parseForComparison(json: string): unknown {
  const reviver: Reviver = (_key, value, context) =>
    typeof value === 'number' ? `#number:${decimalKey(context?.source ?? String(value))}` : value;
  try {
    return JSON.parse(json, reviver);
  } catch {
    return undefined;
  }
}
