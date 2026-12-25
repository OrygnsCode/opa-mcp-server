/**
 * Re-hydrate structured tool arguments that arrive as JSON strings.
 *
 * MCP clients (Claude Code, Claude Desktop, and others) serialize a tool
 * argument declared with a permissive schema -- `z.unknown()` -- into a JSON
 * string before sending it over the wire. A handler that then embeds such a
 * value into an HTTP request body or pipes it to `opa eval` receives a string
 * where it expected an object or array, and silently produces a wrong result:
 * a decision evaluated against a string input falls through to the default,
 * and an array stored at a data path is corrupted into a string.
 *
 * `coerceJsonArg` repairs this at the boundary: when the value is a string that
 * parses to a JSON object or array, it returns the parsed value; otherwise it
 * returns the value unchanged. Scalars (including strings that happen to be
 * valid JSON like `"42"` or `"true"`) and non-JSON strings are left as-is, so a
 * genuinely-string argument is never silently retyped.
 *
 * Numbers in such a string keep every digit (see `parseExactJson`), so the
 * value can be serialised again without changing what the policy decides on.
 */
import type { ToolEnvelope } from '../types.js';
import { err } from './errors.js';
import { isExactNumber, parseExactJson } from './json-numbers.js';
import { keySegment } from './rego-names.js';

export function coerceJsonArg(value: unknown): unknown {
  if (typeof value !== 'string') return value;
  const parsed = parseExactJson(value);
  return isContainer(parsed) ? parsed : value;
}

/**
 * Why text that begins as a JSON object or list is not one: a trailing comma,
 * single quotes, an end that is missing. Undefined for any other value.
 */
export function brokenJson(value: unknown): string | undefined {
  if (typeof value !== 'string' || !/^\s*[{[]/.test(value)) return undefined;
  try {
    JSON.parse(value);
    return undefined;
  } catch (e) {
    return e instanceof Error ? e.message : 'not JSON';
  }
}

/**
 * Refuse such text as an input: as a string it has no fields, so
 * `allow if not input.blocked` allowed whatever the text said.
 */
export function brokenInput(value: unknown, name: string): ToolEnvelope<never> | undefined {
  const why = brokenJson(value);
  if (why === undefined) return undefined;
  return err('INVALID_INPUT', `\`${name}\` begins as JSON and is not: ${why}.`, {
    hint: 'Correct the JSON. To decide on the text itself, put it in the query: `... with input as "..."`.',
  });
}

const isContainer = (value: unknown): value is object =>
  value !== null && typeof value === 'object' && !isExactNumber(value);

/**
 * The document to pipe to a binary for an argument: an object or array that
 * arrived as text goes through as that text, anything else is serialised.
 */
export function jsonArgText(value: unknown): string {
  return typeof value === 'string' && isContainer(parseExactJson(value))
    ? value
    : JSON.stringify(value);
}

/**
 * The first integer in `value` too large for a double to hold every digit of,
 * as `{ path: '.user.id', number }`. A tool call's own JSON is read into
 * doubles before the server sees it, so such a number may already differ from
 * the one that was sent.
 */
export function firstRoundedInteger(
  value: unknown,
  path = '',
): { path: string; number: number } | undefined {
  if (typeof value === 'number') {
    // From 1e21 on a number is written with an exponent, which nobody does for an ID.
    const rounded = Number.isInteger(value) && !Number.isSafeInteger(value);
    return rounded && Math.abs(value) < 1e21 ? { path, number: value } : undefined;
  }
  if (value === null || typeof value !== 'object') return undefined;
  for (const [key, item] of Object.entries(value)) {
    const at = Array.isArray(value) ? `[${key}]` : keySegment(key);
    const found = firstRoundedInteger(item, `${path}${at}`);
    if (found !== undefined) return found;
  }
  return undefined;
}
