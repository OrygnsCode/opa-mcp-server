/**
 * How a document in OPA's data hierarchy is named: what callers type, the
 * REST path it stands for, and the Rego reference it is shown as.
 */
import { z } from 'zod';

import { err } from '../../lib/errors.js';
import { keySegment } from '../../lib/rego-names.js';
import type { ToolEnvelope } from '../../types.js';

/** The `segments` argument of every tool that also takes a `path`. */
export const segmentsField = z
  .array(z.string().min(1))
  .min(1)
  .optional()
  .describe(
    'The path as literal keys, for a key that holds a dot or a slash: ["labels", "app.kubernetes.io/name"]. In place of `path`.',
  );

/**
 * The data root. OPA answers `PATCH /v1/data` but redirects `/v1/data/`, so the
 * root has no trailing slash while every deeper path is built by joining onto
 * `${OPA_DATA_ROOT}/`.
 */
export const OPA_DATA_ROOT = '/v1/data';

const HOW_TO_WRITE =
  'Write a path as a.b.c, a/b/c or a.b["c.d"][0], or pass the keys one by one in `segments`.';

function decodeSegment(segment: string): string {
  try {
    return decodeURIComponent(segment);
  } catch {
    // A stray `%` is a literal character in a key, not an escape.
    return segment;
  }
}

/** The keys of a Rego reference below its root: `a.b["c.d"][0]`. Undefined for anything else. */
export function parseRef(ref: string): string[] | undefined {
  const keys: string[] = [];
  let rest = ref;
  while (rest !== '') {
    const name = (keys.length === 0 ? /^([^./[\]"`]+)/ : /^\.([^./[\]"`]+)/).exec(rest);
    const index = name
      ? null
      : /^\[\s*(?:("(?:[^"\\]|\\.)*")|`([^`]*)`|(0|[1-9]\d*))\s*\]/.exec(rest);
    const step = name ?? index;
    if (step === null) return undefined;
    if (index?.[1] !== undefined) {
      try {
        keys.push(JSON.parse(index[1]) as string);
      } catch {
        return undefined;
      }
    } else {
      keys.push(name?.[1] ?? index?.[2] ?? index?.[3] ?? '');
    }
    rest = rest.slice(step[0].length);
  }
  return keys;
}

/** Without the slashes at either end. A regular expression for the trailing ones is quadratic. */
function trimSlashes(text: string): string {
  let start = 0;
  let end = text.length;
  while (start < end && text[start] === '/') start++;
  while (end > start && text[end - 1] === '/') end--;
  return text.slice(start, end);
}

type Split = { keys: string[] } | { problem: string; hint: string };

/**
 * Split a path as typed into its keys.
 *
 * A path arrives dotted (`users.alice`), as a Rego reference with brackets
 * (`users["a.b"][0]`), slashed (`users/alice`) or copied from the REST API
 * (`/v1/data/users/alice`). Data keys are free to contain the other separator:
 * hostnames, image references and semver strings carry dots, so treating both
 * characters as separators addressed a document that was not the one asked
 * for. A slash outside brackets therefore makes the slash the only separator,
 * and a path with no slash is read as dotted. What fits none of these is
 * refused, since a write would otherwise create a document under a name
 * nobody meant.
 */
function splitDataPath(path: string): Split {
  const text = path.trim();
  if (/^https?:\/\//i.test(text)) {
    return {
      problem: 'is a URL',
      hint: 'Give only what follows /v1/data/; the server is OPA_URL.',
    };
  }
  const api = /^\/*v1\/data(?=\/|$)(.*)$/s.exec(text);
  const rest = trimSlashes(
    api ? api[1]! : text.replace(/^\/+/, '').replace(/^data(?=$|[./[])[./]?/, ''),
  );
  if (rest === '') return { keys: [] };

  if (rest.includes('[') && !api) {
    const keys = parseRef(rest);
    if (keys) return { keys };
  }
  if (/[[\]"]/.test(rest)) {
    const variable = /\[\s*([A-Za-z_]\w*)\s*\]/.exec(rest)?.[1];
    return variable !== undefined
      ? {
          problem: `has a variable in brackets, [${variable}]`,
          hint: `Quote a key: ["${variable}"]. For every value of a rule, name the rule without brackets.`,
        }
      : { problem: 'has a bracket or a quote that is not part of a key', hint: HOW_TO_WRITE };
  }
  // Copied from a URL, so read as one: escapes stand for characters.
  if (api) {
    return rest.includes('?')
      ? { problem: 'has a query string', hint: 'Drop the part from the question mark on.' }
      : { keys: rest.split('/').map(decodeSegment) };
  }
  return { keys: rest.split(rest.includes('/') ? '/' : '.') };
}

/**
 * Convert a user-supplied OPA data path to the `/v1/data/...` REST API path.
 *
 * Accepts the string forms above, or an array whose elements are literal keys.
 * Every segment is percent-encoded, which OPA decodes, so a key may hold a
 * dot, a slash, a question mark or any non-ASCII character. Rejects `.` and
 * `..` segments so a crafted input cannot traverse to unrelated OPA endpoints
 * such as `/v1/config`. The root is an error unless `root` allows it.
 */
export function parseOpaDataPath(
  path: string | readonly string[],
  options: { root?: boolean } = {},
): { ok: true; apiPath: string; segments: string[] } | { ok: false; error: ToolEnvelope<never> } {
  const shown = typeof path === 'string' ? path : JSON.stringify(path);
  const refuse = (message: string, hint?: string): { ok: false; error: ToolEnvelope<never> } => ({
    ok: false,
    error: err('INVALID_INPUT', message, hint === undefined ? undefined : { hint }),
  });

  let segments: string[];
  if (typeof path === 'string') {
    const split = splitDataPath(path);
    if ('problem' in split) return refuse(`The path ${split.problem}: ${shown}`, split.hint);
    segments = split.keys;
  } else {
    segments = [...path];
    // `data.data` is a possible document, but this is how the root gets
    // written twice, and a write would then land beside the document meant.
    if (segments[0] === 'data') {
      return refuse(
        `The keys start below \`data\`, so the first one names data.data: ${shown}`,
        'Leave the first "data" out. For a document that really is called data, use `path`: "data/data/...".',
      );
    }
  }

  if (segments.length === 0) {
    if (options.root) return { ok: true, apiPath: OPA_DATA_ROOT, segments };
    return refuse(
      `Data path must name at least one segment: ${shown}`,
      'The root of the data hierarchy is not addressable here. Supply a path such as "users" or "users/alice"; opa_get_data with path "data" lists the top-level names.',
    );
  }

  for (const segment of segments) {
    if (segment.length === 0) {
      return refuse(
        `Data path has an empty segment: ${shown}`,
        'Remove the repeated separator. OPA has no path for an empty key: read or patch its parent.',
      );
    }
    // Encoding below already stops `%2e%2e` reaching the wire as a traversal,
    // but a caller writing one means to traverse, so say no rather than look up
    // a key of that literal name.
    const decoded = decodeSegment(segment);
    if (decoded === '.' || decoded === '..') {
      return refuse(`Path traversal not allowed: ${shown}`);
    }
  }

  const apiPath = `${OPA_DATA_ROOT}/${segments.map(encodeURIComponent).join('/')}`;

  // Backstop. Encoding already neutralises `%2e%2e` and friends, but a resolved
  // path outside the data prefix must never reach the server.
  if (!new URL(`http://h${apiPath}`).pathname.startsWith(`${OPA_DATA_ROOT}/`)) {
    return refuse(`Path traversal not allowed: ${shown}`);
  }
  return { ok: true, apiPath, segments };
}

/** The one of `path` and `segments` a call gave, or why it cannot be used. */
export function oneTarget(
  path: string | undefined,
  segments: string[] | undefined,
): { target: string | string[] } | { error: ToolEnvelope<never> } {
  if (path !== undefined && segments !== undefined) {
    return { error: err('INVALID_INPUT', 'Supply `path` or `segments`, not both.') };
  }
  const target = segments ?? path;
  return target === undefined
    ? { error: err('INVALID_INPUT', 'Supply either `path` or `segments`.') }
    : { target };
}

/** The number a key stands for where the document above it is an array. */
export function arrayIndex(key: string): number | undefined {
  return /^(?:0|[1-9]\d{0,8})$/.test(key) ? Number(key) : undefined;
}

/** The document at these keys as Rego spells it: `data.users["a.b"][0]`. */
export function dataRef(keys: readonly string[]): string {
  return (
    'data' + keys.map((k) => (arrayIndex(k) === undefined ? keySegment(k) : `[${k}]`)).join('')
  );
}
