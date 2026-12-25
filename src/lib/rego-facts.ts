/**
 * What a Rego module declares and refers to, read from its text.
 *
 * Deciding which folders hold tests, and which policy a test needs, means
 * looking at every module of a repository, before it is known which of them
 * load together. Parsing each with `opa parse` would start one process per
 * file. This reads what decides the question and no more, and errs towards
 * finding too much: opa has the last word on what a test is.
 */
import { dataQuerySegments } from './loaded-rules.js';

export interface RegoFacts {
  /** `['authz', 'api']` for `package authz.api`; undefined when there is none. */
  package: string[] | undefined;
  /** References into `data`, imports included, as far as they are fixed names. */
  refs: string[][];
  /** Whether it has a rule opa would run as a test. */
  tests: boolean;
  /** Whether it has any other rule. */
  rules: boolean;
}

const COMMENT_OR_STRING = /#[^\n]*|"(?:[^"\\\n]|\\.)*"|`[^`]*`/g;
const PATH = String.raw`(?:\.[A-Za-z_]\w*|\["(?:[^"\\\n]|\\.)*"\])`;
const PACKAGE = new RegExp(String.raw`^\s*package\s+([A-Za-z_]\w*${PATH}*)`, 'm');
const DATA_REF = new RegExp(String.raw`(?<![\w."])data${PATH}+`, 'g');
/** opa runs a rule whose name, or a segment of it such as `a.test_b`, starts so. */
const TEST_RULE = /^[ \t]*(?:default[ \t]+)?(?:[A-Za-z_]\w*\.)*(?:todo_)?test_/m;
const OTHER_RULE =
  /^(?:default[ \t]+)?(?!(?:package|import|default|else)\b)(?!(?:[A-Za-z_]\w*\.)*(?:todo_)?test_)[A-Za-z_]/m;

/** The text without comments and strings, but for a string that is a path segment. */
function code(text: string): string {
  return text.replace(COMMENT_OR_STRING, (token, at: number) => {
    if (token.startsWith('#')) return '';
    const segment = text[at - 1] === '[' && text[at + token.length] === ']';
    return segment && token.startsWith('"') ? token : '""';
  });
}

export function regoFacts(text: string): RegoFacts {
  const source = code(text);
  const name = PACKAGE.exec(source)?.[1];
  const refs = [...source.matchAll(DATA_REF)].map((m) => dataQuerySegments(m[0]));
  return {
    package: name === undefined ? undefined : dataQuerySegments(`data.${name}`),
    refs: refs.filter((ref) => ref !== undefined && ref.length > 0) as string[][],
    tests: TEST_RULE.test(source),
    rules: OTHER_RULE.test(source),
  };
}

/** A part of `data` some module needs another one to define. */
export interface Need {
  path: string[];
  /**
   * The need is for the rest of a package: the module holds tests of rules it
   * names without `data.`, being in the package that declares them.
   */
  ownPackage: boolean;
}

/** What `facts` needs from other modules. `file` tells a test file from a policy holding its own tests. */
export function needsOf(facts: RegoFacts, file: string): Need[] {
  const needs = facts.refs.map((path): Need => ({ path, ownPackage: false }));
  if (facts.tests && facts.package !== undefined && (!facts.rules || /_test\.rego$/.test(file))) {
    needs.push({ path: facts.package, ownPackage: true });
  }
  return needs;
}

/**
 * How well a module answers a need, 0 for not at all. The longest package that
 * starts the reference wins, `data.authz.rbac.allow` being about the package
 * `authz.rbac` rather than `authz` where both exist; a package below the
 * reference, as for `import data.lib`, counts when there is none.
 */
export function answers(need: Need, facts: RegoFacts): number {
  const declared = facts.package;
  if (declared === undefined) return 0;
  const shared = Math.min(declared.length, need.path.length);
  if (!declared.slice(0, shared).every((segment, i) => segment === need.path[i])) return 0;
  if (need.ownPackage) {
    return facts.rules && !facts.tests && declared.length === need.path.length ? shared : 0;
  }
  return declared.length <= need.path.length ? declared.length : 0.5;
}
