/**
 * Rules with more than one body: `p[x] { ... } { ... }`.
 *
 * `opa fmt` writes each body as a rule of its own, and for a head that holds an
 * object, a list or a set it goes by the text at that body. OPA 1.x reports the
 * body itself there, so with a comment in it
 *
 *     violation contains {"msg": m} if { ... } {
 *       # why
 *       input.b[m]
 *     }
 *
 * becomes `violation contains { # why\n input.b[m] } if ...`: another rule
 * altogether, and no error. The same goes for whatever formats through it.
 */
import { readFile } from 'node:fs/promises';

import type { ToolEnvelope } from '../types.js';
import { err } from './errors.js';
import type { OpaCli } from './opa-cli.js';
import { applyEdits, decode, type Edit } from './rego-migrate.js';
import { tryParseJson } from './tool-helpers.js';

interface Located {
  type?: string;
  value?: unknown;
  location?: { row?: number; col?: number; text?: string };
}
interface Rule extends Located {
  head?: Located & { key?: Located; value?: Located; args?: Located[] };
}

/** A look at the text, so that a module without such a rule need not be parsed. */
const MAY_CHAIN = /\}(?:\s|#[^\n]*\n)*\{/;

const rulesOf = (ast: unknown): Rule[] => (ast as { rules?: Rule[] } | undefined)?.rules ?? [];

/**
 * Each further body with what stands before the first one, `head` or `head if`,
 * which is undefined where opa gives no text.
 */
function chained(ast: unknown): Array<{ rule: Rule; head: string | undefined }> {
  let head: string | undefined;
  return rulesOf(ast).flatMap((rule) => {
    const text = decode(rule.location?.text);
    if (text?.startsWith('{')) return [{ rule, head }];
    head = decode(rule.head?.location?.text);
    if (head && text?.startsWith(head) && /^\s+if\b/.test(text.slice(head.length))) head += ' if';
    return [];
  });
}

/** The source with those bodies as rules of their own on the same lines, or undefined without any. */
export function withBodiesApart(source: string, ast: unknown): string | undefined {
  const edits: Edit[] = [];
  for (const { rule, head } of chained(ast)) {
    const { row, col } = rule.location!;
    // One line, so that the lines keep their numbers.
    if (row === undefined || col === undefined || !head || /#|`[^`]*\n/.test(head))
      return undefined;
    const replacement = `${head.replace(/\s*\n\s*/g, ' ')} {`;
    edits.push({ row, col, expected: '{', replacement, from: '', to: '' });
  }
  return edits.length === 0 ? undefined : applyEdits(source, edits);
}

const isSimple = (term: Located | undefined): boolean =>
  term === undefined || /^(?:var|string|number|boolean|null)$/.test(term.type ?? '');

/** The line of the first body `opa fmt` would take for a head. */
function misreadAt(ast: unknown): number | undefined {
  const found = chained(ast).find(({ rule }) => {
    const { key, value, args = [] } = rule.head ?? {};
    return ![key, value, ...args].every(isSimple) && decode(rule.location?.text)?.includes('#');
  });
  return found?.rule.location?.row;
}

async function parsed(
  opa: OpaCli,
  source: string,
  v0: boolean,
  signal: AbortSignal | undefined,
): Promise<unknown> {
  if (!MAY_CHAIN.test(source)) return undefined;
  for (const v0Compatible of [v0, !v0]) {
    const run = await opa.parse({ source, includeLocations: true, v0Compatible }, signal);
    if (run.exitCode === 0) return tryParseJson(run.stdout);
  }
  return undefined;
}

/** The source to give `opa fmt` in place of this one, so that it reads every body as one. */
export async function safeToFormat(
  opa: OpaCli,
  source: string,
  v0: boolean,
  signal?: AbortSignal,
): Promise<string> {
  const ast = await parsed(opa, source, v0, signal);
  return misreadAt(ast) === undefined ? source : (withBodiesApart(source, ast) ?? source);
}

/** Refuse to have files formatted in place while one holds such a body. */
export async function misreadBody(
  opa: OpaCli,
  files: readonly string[],
  v0: boolean,
  signal?: AbortSignal,
): Promise<ToolEnvelope<never> | undefined> {
  for (const file of files) {
    const text = await readFile(file, 'utf8').catch(() => '');
    const row = misreadAt(await parsed(opa, text, v0, signal));
    if (row === undefined) continue;
    return err(
      'INVALID_INPUT',
      `Nothing was changed: the formatter in opa takes the second body at ${file}:${row} for the head of the rule, which would change what it decides.`,
      {
        hint: 'Write each body of that rule, `{ ... } { ... }`, as a rule of its own; rego_format does it for the text of the file. Then run this again.',
      },
    );
  }
  return undefined;
}
