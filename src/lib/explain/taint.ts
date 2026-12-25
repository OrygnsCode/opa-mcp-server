/**
 * Values an explanation names and does not show.
 *
 * What `opa.runtime()` returns holds the environment OPA runs in, which is
 * this server's own, less what `child-env.ts` keeps back. A policy may use it
 * and the query's result may hold it, but an explanation repeats values
 * nobody asked for. So anything computed from it is left out, followed
 * through variables, functions and rules; and so is a field whose name says
 * it is a secret, and a variable that was given one.
 */
import type { Sources } from './sources.js';
import { pathKey, readPiece, rulesIn, variablesIn, wholeRef } from './text.js';
import type { Frame, PrettyTrace } from './trace.js';
import { isSecretName } from './values.js';

const ENVIRONMENT = 'it comes from opa.runtime()';
const SECRET = 'its name says it is a secret';

export interface Taint {
  /** Why the value of this text, evaluated in this frame, is not for showing. */
  reason(text: string, frame: Frame): string | undefined;
}

/** `password` for `input.user.password` and for a variable of that name. */
function nameOf(text: string): string {
  const ref = wholeRef(text);
  return (ref?.path.at(-1) ?? ref?.root ?? '').replace(/^\.|^\["|"\]$/g, '');
}

/** The definition a frame belongs to, whatever body of it that is. */
function definitionOf(frame: Frame): string {
  let f = frame;
  while (f.kind === 'body' && f.caller !== undefined) f = f.caller.step.frame;
  return `${f.file}:${f.row}`;
}

export function findTaint(
  trace: PrettyTrace,
  source: Sources,
  isRule: (path: string) => boolean,
): Taint {
  // One entry per expression of each definition, however often it ran.
  const expressions = new Map<string, { at: string; text: string; frame: Frame }>();
  for (const { op, text, frame } of trace.lines) {
    if (op !== 'Eval' || frame === undefined) continue;
    const at = definitionOf(frame);
    expressions.set(`${at} ${text}`, { at, text, frame });
  }

  const secrets = new Set<string>();
  for (const { at, text } of expressions.values()) {
    const { op, args } = readPiece(text);
    if (op !== '=' || !args.some((a) => isSecretName(nameOf(a)))) continue;
    for (const a of args) if (/^\w+$/.test(a)) secrets.add(`${at} ${a}`);
  }

  const { variables, rules } = fromEnvironment([...expressions.values()], trace, source, isRule);
  return {
    reason: (text, frame) => {
      const at = definitionOf(frame);
      if (
        text.includes('opa.runtime(') ||
        variablesIn(text).some((v) => variables.has(`${at} ${v}`)) ||
        rulesIn(text, isRule).some((r) => rules.has(pathKey(r)))
      ) {
        return ENVIRONMENT;
      }
      return isSecretName(nameOf(text)) || secrets.has(`${at} ${text}`) ? SECRET : undefined;
    },
  };
}

/** The variables (with their definition) and rules that hold something from the environment. */
function fromEnvironment(
  expressions: ReadonlyArray<{ at: string; text: string; frame: Frame }>,
  trace: PrettyTrace,
  source: Sources,
  isRule: (path: string) => boolean,
): { variables: Set<string>; rules: Set<string> } {
  const variables = new Set<string>();
  const rules = new Set<string>();
  if (!expressions.some(({ text }) => text.includes('opa.runtime('))) return { variables, rules };
  for (let before = -1; before !== variables.size + rules.size;) {
    before = variables.size + rules.size;
    for (const { at, text, frame } of expressions) {
      const holds =
        text.includes('opa.runtime(') ||
        variablesIn(text).some((v) => variables.has(`${at} ${v}`)) ||
        rulesIn(text, isRule).some((r) => rules.has(pathKey(r)));
      if (!holds) continue;
      for (const v of variablesIn(text)) variables.add(`${at} ${v}`);
      // Into the functions called with it, and out through the rule itself.
      const { op, args } = readPiece(text);
      if (op !== undefined && isRule(op)) {
        for (const f of trace.ruleFrames) {
          if (pathKey(f.text) !== pathKey(op)) continue;
          const params = source.clauseOf(f)?.args ?? args;
          for (const v of params.flatMap(variablesIn)) variables.add(`${definitionOf(f)} ${v}`);
        }
      }
      let owner: Frame | undefined = frame;
      while (owner !== undefined && owner.kind !== 'rule') owner = owner.caller?.step.frame;
      if (owner !== undefined && source.clauseOf(owner)?.constant === undefined) {
        rules.add(pathKey(owner.text));
      }
    }
  }
  return { variables, rules };
}
