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
 * A number a double does not hold, kept as the text OPA printed. It serialises
 * and prints as that text, so a result carrying one leaves the server exact.
 * To everything else it is an object: check `isExactNumber` before walking or
 * comparing a parsed result.
 */
export class ExactNumber {
  readonly #text: string;

  constructor(text: string) {
    this.#text = text;
  }

  toString(): string {
    return this.#text;
  }

  toJSON(): unknown {
    return rawJson === undefined ? Number(this.#text) : rawJson(this.#text);
  }
}

export function isExactNumber(value: unknown): value is ExactNumber {
  return value instanceof ExactNumber;
}

/** `JSON.rawJSON`, in V8 since Node 21 and not in the ES2022 library types. */
const rawJson = (JSON as { rawJSON?: (text: string) => unknown }).rawJSON;

/** Text with no number a double could fail to hold: 15 digits always survive. */
const mayHoldInexact = (json: string): boolean => /[\d.]{16}|\d[eE]/.test(json);

/**
 * Parse what a policy computed. Numbers stay plain numbers wherever a double
 * holds them and become `ExactNumber` where it does not, so
 * 9007199254740993 or a nanosecond timestamp is returned as OPA printed it.
 * Undefined for blank or invalid text, like `tryParseJson`.
 */
export function parseExactJson<T = unknown>(json: string): T | undefined {
  if (json.trim() === '') return undefined;
  const reviver: Reviver = (_key, value, context) => {
    if (typeof value !== 'number' || context?.source === undefined) return value;
    const text = String(value);
    if (context.source === text || decimalKey(context.source) === decimalKey(text)) return value;
    return new ExactNumber(context.source);
  };
  try {
    return (
      rawJson !== undefined && mayHoldInexact(json) ? JSON.parse(json, reviver) : JSON.parse(json)
    ) as T;
  } catch {
    return undefined;
  }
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
