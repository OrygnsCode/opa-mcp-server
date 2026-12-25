/**
 * Which tests a policy deserves first: for every definition of the rules it
 * offers to the outside an input that makes the definition hold, and the same
 * input with one field the definition depends on taken away.
 *
 * The inputs are built from the conditions of the definition and run through
 * OPA, so what a test expects is what the policy gives today. That is a
 * starting point to be read, not a verdict: a definition with a bug gets a
 * test that has the bug.
 */
import { evalJobs, sameOutcome, type EvalJob, type EvalSide, type Outcome } from './eval-inputs.js';
import { buildCase, literalValue, type BuiltCase } from './input-cases.js';
import { places } from './input-changes.js';
import {
  ANY,
  KEY,
  isTestRule,
  pathKey,
  saysNo,
  type DocPath,
  type PathTest,
  type PolicyShape,
  type RuleClause,
  type RuleShape,
} from './input-shape.js';
import {
  ABSENT,
  renderPath,
  startsWith,
  valueAt,
  withValueAt,
  type JsonPath,
} from './json-paths.js';
import { dataRef } from './loaded-rules.js';
import type { OpaCli } from './opa-cli.js';
import { sourceText, type AstAnnotations, type AstExpr } from './policy-modules.js';
import { groundLiteral, type AstTerm } from './rego-names.js';
import type { SpawnResult } from './subprocess.js';

/** One test: an input, and what the rule gives for it. */
export interface PlannedCase {
  /** For the test's name: `role_is_admin`, `role_is_admin_without_role`. */
  slug: string;
  /** What to tell the reader above the test. */
  comment: string;
  input: unknown;
  /** For a case made from another one: that one, and the single change. */
  from?: { input: unknown; path: JsonPath; value: unknown };
  /** Undefined when the policy was not run, or did not get to this definition. */
  outcome?: Written;
  /** For a set: the member this definition is about, as Rego. */
  member?: string;
  /** The value, or for a set the member, the definition gives, as Rego, when it is a constant. */
  gives?: string;
}

/** A result with its text as Rego, which tells a set from a list where JSON does not. */
export type Written = Outcome & {
  text?: string;
  /** For a set: its members as Rego. */
  members?: string[];
};

export interface PlannedRule {
  rule: RuleShape;
  /** In full: `data.app.allow`. */
  ref: string;
  /** Base data the rule reads, as references and the values that go with them. */
  mocks: Array<{ ref: string; values: unknown[] }>;
  cases: PlannedCase[];
}

export interface TestPlan {
  rules: PlannedRule[];
  /** Rules without a test of their own, and why. */
  skipped: { constants: string[]; usedByOthers: string[] };
  /** Set when the policy was not run for its results. */
  notRun?: string;
}

/** Names a caller of the policy asks for, even when another rule uses them too. */
const DECISION =
  /^(?:allow|authz|authori[sz]ed|decision|den(?:y|ied|ies)|main|response|result|violations?|warn(?:ings?)?)(?:_|$)/i;

/** Variations of one definition's input that are worth a test; fewer for a rule of many. */
const maxVariations = (rule: RuleShape): number => (rule.clauses.length > 4 ? 2 : 3);
/** Ways to meet a definition's conditions that are tried. */
const MAX_WAYS = 4;

/** Built-ins that must not run for a test skeleton: they reach out, or name the host. */
const NOT_RUN = [
  'http.send',
  'net.lookup_ip_addr',
  'json.match_schema',
  'json.verify_schema',
  'opa.runtime',
];

const isConstant = (rule: RuleShape): boolean =>
  rule.kind !== 'function' &&
  rule.input.length + rule.data.length + rule.uses.length + rule.volatile.length === 0 &&
  rule.clauses.every((c) => c.body.every((e) => (e.terms as AstTerm)?.type === 'boolean'));

const annotationsOf = (clause: RuleClause): AstAnnotations[] => {
  const { annotations } = clause.rule;
  return annotations === undefined ? [] : [annotations].flat();
};

/** The rules worth a test, without the constants and the helpers behind them. */
export function chooseRules(
  shape: PolicyShape,
  inPackage: (rule: RuleShape) => boolean,
): Pick<TestPlan, 'skipped'> & { rules: RuleShape[] } {
  const own = shape.rules.filter((r) => !isTestRule(r) && inPackage(r));
  const used = new Set(
    shape.rules.filter((r) => !isTestRule(r)).flatMap((r) => r.uses.map(pathKey)),
  );
  const isEntrypoint = (r: RuleShape): boolean =>
    DECISION.test(r.name) || r.clauses.some((c) => annotationsOf(c).some((a) => a.entrypoint));
  const constants = own.filter(isConstant);
  const rest = own.filter((r) => !constants.includes(r));
  const helpers = rest.filter((r) => used.has(pathKey(r.path)) && !isEntrypoint(r));
  const chosen = rest.filter((r) => !helpers.includes(r));
  const names = (rules: RuleShape[]): string[] => rules.map((r) => r.name);
  // A library has only rules that others use.
  return chosen.length > 0
    ? { rules: chosen, skipped: { constants: names(constants), usedByOthers: names(helpers) } }
    : { rules: helpers, skipped: { constants: names(constants), usedByOthers: [] } };
}

// ─── Naming a definition ──────────────────────────────────────────────────────

export const slugify = (text: string, max = 36): string =>
  text
    .replace(/%[-+ #0-9.]*[a-zA-Z]/g, ' ')
    .replace(/([a-z])([A-Z])/g, '$1_$2')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .split('_')
    .reduce((name, word) => (name.length + word.length < max ? `${name}_${word}` : name), '')
    .replace(/^_/, '');

/** The text a set's member carries: a constant, a `sprintf` format or a template. */
function messageOf(
  clause: RuleClause,
): { text: string; matches: (member: unknown) => boolean } | undefined {
  const definition = (name: string): AstTerm | undefined => {
    for (const { terms } of clause.body) {
      if (!Array.isArray(terms) || terms.length !== 3) continue;
      const [, lhs, rhs] = terms as [AstTerm, AstTerm, AstTerm];
      if (lhs.type === 'var' && lhs.value === name) return rhs;
    }
    return undefined;
  };
  const resolved = (term: AstTerm | undefined): AstTerm | undefined =>
    term?.type === 'var' ? definition(String(term.value)) : term;

  let term = resolved(clause.head.key);
  let field: string | undefined;
  if (term?.type === 'object') {
    // `violation contains {"msg": msg, ...}`
    const entries = term.value as Array<[AstTerm, AstTerm]>;
    const entry = entries.find(([k]) => /^(?:msg|message|reason)$/.test(String(k.value)));
    if (entry === undefined) return undefined;
    field = String(entry[0].value);
    term = resolved(entry[1]);
  }
  let parts: string[];
  if (term?.type === 'string') parts = [String(term.value)];
  else if (term?.type === 'call') {
    const [op, format] = term.value as AstTerm[];
    const isSprintf = ((op?.value as AstTerm[] | undefined)?.[0]?.value as string) === 'sprintf';
    if (!isSprintf || format?.type !== 'string') return undefined;
    parts = String(format.value).split(/%[-+ #0-9.]*[a-zA-Z]/);
  } else if (term?.type === 'templatestring') {
    const pieces = (term.value as { parts?: AstTerm[] }).parts ?? [];
    parts = pieces.map((p) => (p.type === 'string' ? String(p.value) : ''));
  } else return undefined;

  return {
    text: parts.join(' '),
    matches: (member) => {
      const said =
        field === undefined ? member : (member as Record<string, unknown> | null)?.[field];
      if (typeof said !== 'string') return false;
      // The constant pieces in their order, whatever is between them.
      let at = 0;
      return parts.every((part) => {
        const found = said.indexOf(part, at);
        at = found + part.length;
        return found !== -1;
      });
    },
  };
}

const WORDS: Array<[RegExp, string]> = [
  [/==/g, ' is '],
  [/!=/g, ' is not '],
  [/<=/g, ' at most '],
  [/>=/g, ' at least '],
  [/</g, ' below '],
  [/>/g, ' above '],
  [/\binput\./g, ' '],
];

/** `role_is_admin_not_suspended`, from the conditions that are not bindings. */
function conditionSlug(body: readonly AstExpr[]): string {
  const texts = body.flatMap((e) => {
    const isBinding =
      Array.isArray(e.terms) &&
      ((e.terms[0] as AstTerm).value as AstTerm[] | undefined)?.[0]?.value === 'assign';
    const isDeclaration = typeof e.terms === 'object' && e.terms !== null && 'symbols' in e.terms;
    // A rule without a body is given `true`, with the text of the whole rule.
    const isGenerated = (e.terms as AstTerm | undefined)?.type === 'boolean';
    const isCondition = !isBinding && !isDeclaration && !isGenerated;
    const text = isCondition ? sourceText(e.location) : undefined;
    return text === undefined ? [] : [WORDS.reduce((t, [re, word]) => t.replace(re, word), text)];
  });
  return slugify(texts.join(' '));
}

function clauseSlug(clause: RuleClause, message: string | undefined): string {
  const title = annotationsOf(clause).find((a) => a.scope !== 'document' && a.title)?.title;
  const value = clause.head.value;
  const isPlain = value === undefined || value.type === 'boolean';
  const literal = isPlain ? undefined : groundLiteral(value);
  return (
    slugify(title ?? '') ||
    slugify(message ?? '') ||
    slugify(literal ?? '') ||
    conditionSlug(clause.body)
  );
}

// ─── Building the cases ───────────────────────────────────────────────────────

/** The base data a rule and all behind it read, as the shortest references that cover it. */
function dataRead(shape: PolicyShape, rule: RuleShape): Array<{ names: string[]; empty: unknown }> {
  const byPath = new Map(shape.rules.map((r) => [pathKey(r.path), r]));
  const behind = new Set([rule]);
  for (const r of behind) {
    for (const path of r.uses) {
      const next = byPath.get(pathKey(path));
      if (next !== undefined) behind.add(next);
    }
  }
  const read = new Map<string, { names: string[]; empty: unknown }>();
  for (const path of [...behind].flatMap((r) => r.data)) {
    const computed = path.findIndex((s) => typeof s !== 'string' || s === ANY || s === KEY);
    const names = path.slice(1, computed === -1 ? undefined : computed) as string[];
    if (names.length === 0) continue;
    const empty = computed === -1 ? null : path[computed] === null ? [] : {};
    const known = read.get(dataRef(names));
    if (known === undefined || known.empty === null) read.set(dataRef(names), { names, empty });
  }
  const all = [...read.values()];
  return all.filter(
    ({ names }) => !all.some((o) => o.names.length < names.length && startsWith(names, o.names)),
  );
}

/** `value` and the text OPA prints for it, which is Rego but for what Go escapes its own way. */
const writtenTerm = (rule: RuleShape, ref: string): string => {
  const members = rule.kind === 'set' ? `[t | m := ${ref}[_]; t := sprintf("%v", [[m]])]` : '[]';
  return `[${ref}, sprintf("%v", [[${ref}]]), ${members}]`;
};

function written(outcome: Outcome): Written {
  if (outcome.kind !== 'value') return outcome;
  const [value, text, members] = outcome.value as [unknown, string, string[]];
  const [key] = JSON.parse(outcome.key) as [unknown];
  // Each was printed inside brackets, without which a string has no quotes.
  const bare = (t: string): string => t.slice(1, -1);
  const isRego = (t: string): boolean => !/(?<!\\)(?:\\\\)*\\[xUav]/.test(t);
  const all = members.map(bare);
  return {
    ...{ kind: 'value', value, key: JSON.stringify(key) },
    ...(isRego(text) ? { text: bare(text) } : {}),
    ...(all.every(isRego) ? { members: all } : {}),
  };
}

/** Whether an outcome shows that this definition held. */
function heldBy(
  rule: RuleShape,
  clause: RuleClause,
  message: ReturnType<typeof messageOf>,
): (outcome: Written) => { member?: string } | undefined {
  return (outcome) => {
    if (outcome.kind !== 'value') return undefined;
    const { value, key } = outcome;
    if (rule.kind === 'set') {
      const all = value as unknown[];
      const at = message === undefined ? -1 : all.findIndex(message.matches);
      if (at !== -1) return { member: outcome.members?.[at] };
      return message === undefined && all.length > 0 ? {} : undefined;
    }
    if (rule.kind === 'object') return key === '{}' ? undefined : {};
    if (clause.head.value === undefined) return value === true ? {} : undefined;
    const isValueOf = (head: AstTerm | undefined): boolean =>
      JSON.stringify(literalValue(head!)) === JSON.stringify(value);
    if (groundLiteral(clause.head.value) !== undefined) {
      return isValueOf(clause.head.value) ? {} : undefined;
    }
    // A computed value is whatever is not the default.
    const fallback = rule.clauses.find((c) => c.isDefault)?.head.value;
    return groundLiteral(fallback) !== undefined && isValueOf(fallback) ? undefined : {};
  };
}

interface Attempt {
  clause: RuleClause;
  slug: string;
  held: ReturnType<typeof heldBy>;
  ways: Array<{ tests: PathTest[]; built: BuiltCase }>;
}

/** One change to the input of a definition, to a field it tests or only uses. */
interface Variation {
  path: JsonPath;
  /** `ABSENT` to take the field away. */
  value: unknown;
  isTested: boolean;
  /** Instead of one field: an input for which a rule the definition negates holds. */
  helper?: { name: string; built: BuiltCase };
}

/** Rules a definition asks not to hold: `not blocked`, `not lib.blocked`. */
function negatedRules(shape: PolicyShape, rule: RuleShape, clause: RuleClause): RuleShape[] {
  const byPath = new Map(shape.rules.map((r) => [pathKey(r.path), r]));
  return clause.body.flatMap(({ negated, terms }) => {
    if (negated !== true || Array.isArray(terms)) return [];
    const { type, value } = (terms ?? {}) as { type?: string; value?: unknown };
    const names =
      type === 'var'
        ? [String(value)]
        : type === 'ref'
          ? (value as AstTerm[]).map((t) => String(t.value))
          : [];
    const [first, ...rest] = names;
    if (first === undefined || first === 'input') return [];
    const direct = byPath.get(pathKey(first === 'data' ? rest : [...rule.package, ...names]));
    // Through an import, only the end of the path is written out.
    const imported = rule.uses
      .map((used) => byPath.get(pathKey(used)))
      .find((r) => rest.length > 0 && r !== undefined && startsWithEnd(r.path, rest));
    const found = direct ?? imported;
    return found === undefined || found.kind === 'function' ? [] : [found];
  });
}

const startsWithEnd = (path: readonly string[], end: readonly string[]): boolean =>
  end.every((name, i) => path[path.length - end.length + i] === name);

/** For each rule the definition negates, the definition's own input with that rule made to hold. */
function helperVariations(
  shape: PolicyShape,
  rule: RuleShape,
  clause: RuleClause,
  tests: readonly PathTest[],
): Variation[] {
  return negatedRules(shape, rule, clause).flatMap((helper) =>
    helper.clauses
      .filter((c) => !c.isDefault)
      .slice(0, 1)
      .flatMap((c) => {
        const [holds] = shape.conditions(helper, c, 1);
        if (holds === undefined) return [];
        const built = buildCase([...tests, ...holds], shape);
        return [
          { path: [], value: undefined, isTested: true, helper: { name: helper.name, built } },
        ];
      }),
  );
}

function variationsOf(tests: readonly PathTest[], input: unknown): Variation[] {
  const tested = new Map<string, { path: DocPath; negated: boolean; isTested: boolean }>();
  for (const { path, op, negated } of tests) {
    if (path[0] !== 'input' || path.at(-1) === KEY) continue;
    const key = pathKey(path);
    const known = tested.get(key);
    const isTested = op !== 'present';
    if (negated === true && op !== 'truthy') continue;
    // An element a loop goes over: the list is the field.
    if (path.at(-1) === null && !isTested) continue;
    if (known === undefined) tested.set(key, { path, negated: negated === true, isTested });
    else {
      known.isTested ||= isTested;
      known.negated &&= negated === true;
    }
  }
  const all = [...tested.values()];
  return all.flatMap(({ path, negated, isTested }): Variation[] => {
    const at = places(input, path)[0];
    if (at === undefined || at.length === 0) return [];
    const here = valueAt(input, at) !== ABSENT;
    // `not input.suspended`: the field is not there yet, and matters when it is.
    if (negated) return here ? [] : [{ path: at, value: true, isTested }];
    const isParent = all.some(
      (o) => o.path.length > path.length && startsWith(o.path as JsonPath, path as JsonPath),
    );
    return here && !isParent ? [{ path: at, value: ABSENT, isTested }] : [];
  });
}

const lastName = (path: JsonPath): string =>
  slugify(String(path.filter((s) => typeof s === 'string').at(-1) ?? 'element'));

/** Plan the tests of the chosen rules, running the policy for what it gives. */
export async function planTests(
  opa: OpaCli,
  side: EvalSide,
  shape: PolicyShape,
  rules: readonly RuleShape[],
  signal?: AbortSignal,
): Promise<{ ok: true; plan: Omit<TestPlan, 'skipped'> } | { ok: false; failed: SpawnResult }> {
  const planned = rules
    .filter((r) => r.kind !== 'function')
    .map((rule) => {
      const attempts = rule.clauses
        .filter((c) => !c.isDefault)
        .map((clause): Attempt => {
          const message = rule.kind === 'set' ? messageOf(clause) : undefined;
          const ways = shape
            .conditions(rule, clause, MAX_WAYS)
            .map((tests) => ({ tests, built: buildCase(tests, shape) }));
          const slug = clauseSlug(clause, message?.text);
          return { clause, slug, held: heldBy(rule, clause, message), ways };
        });
      const ref = `${dataRef(rule.package)}.${rule.name}`;
      return { rule, ref, attempts, data: dataRead(shape, rule) };
    });
  type Entry = (typeof planned)[number];

  /** The values of an entry's data references for a case, empty where the case leaves them open. */
  const mockValues = ({ data }: Entry, built?: BuiltCase): unknown[] =>
    data.map(({ names, empty }) => {
      const value = built === undefined ? ABSENT : valueAt(built.data, names);
      return value === ABSENT ? empty : value;
    });
  const job = (entry: Entry, cases: Array<{ input: unknown; built?: BuiltCase }>): EvalJob => ({
    term: writtenTerm(entry.rule, entry.ref),
    inputs: cases.map((c) => c.input),
    mocks: {
      refs: entry.data.map(({ names }) => dataRef(names)),
      values: cases.map((c) => mockValues(entry, c.built)),
    },
  });

  const blocked = [...new Set(shape.rules.flatMap((r) => r.volatile))].find((name) =>
    NOT_RUN.includes(name),
  );
  const run = async (jobs: EvalJob[]): Promise<Written[][] | SpawnResult> => {
    if (blocked !== undefined) {
      return jobs.map((j) => j.inputs.map((): Written => ({ kind: 'not evaluated' })));
    }
    const result = await evalJobs(opa, side, jobs, signal);
    return result.ok ? result.outcomes.map((all) => all.map(written)) : result.failed;
  };

  // 1. Each definition on the inputs built for it, and each rule on an empty one.
  const first = await run(
    planned.map((entry) =>
      job(entry, [
        { input: {} },
        ...entry.attempts.flatMap((a) =>
          a.ways.map(({ built }) => ({ input: built.input, built })),
        ),
      ]),
    ),
  );
  if (!Array.isArray(first)) return { ok: false, failed: first };
  const settled = planned.map((entry, i) => {
    const [empty, ...rest] = first[i]!;
    return {
      entry,
      empty: empty!,
      definitions: entry.attempts.map((attempt) => {
        const outcomes = rest.splice(0, attempt.ways.length);
        const at = outcomes.findIndex((o) => attempt.held(o) !== undefined);
        const way = attempt.ways[Math.max(at, 0)]!;
        const outcome = at === -1 ? undefined : outcomes[at]!;
        const variations =
          outcome === undefined
            ? []
            : [
                ...helperVariations(shape, entry.rule, attempt.clause, way.tests),
                ...variationsOf(way.tests, way.built.input),
              ];
        return { attempt, way, outcome, variations };
      }),
    };
  });

  // 2. The ones that hold, with one field taken away or put in.
  const varied = await run(
    settled.map(({ entry, definitions }) =>
      job(
        entry,
        definitions.flatMap(({ way, variations }) =>
          variations.map(({ path, value, helper }) =>
            helper === undefined
              ? { input: withValueAt(way.built.input, path, value), built: way.built }
              : { input: helper.built.input, built: helper.built },
          ),
        ),
      ),
    ),
  );
  if (!Array.isArray(varied)) return { ok: false, failed: varied };

  const out = settled.map(({ entry, empty, definitions }, i): PlannedRule => {
    const { rule, ref, data } = entry;
    const outcomes = [...varied[i]!];
    const cases: Array<PlannedCase & { built?: BuiltCase }> = [];
    for (const { attempt, way, outcome, variations } of definitions) {
      const { clause, slug, held } = attempt;
      const { input } = way.built;
      const text = sourceText(clause.rule.location) ?? '';
      const quoted = text.length > 100 ? `${text.slice(0, 97)}...` : text;
      const where = clause.row === undefined ? clause.file : `${clause.file}:${clause.row}`;
      const { member } = (outcome && held(outcome)) ?? {};
      const own = { input, built: way.built };
      const { key, value: head } = clause.head;
      const gives =
        rule.kind === 'set'
          ? groundLiteral(key)
          : head === undefined
            ? 'true'
            : groundLiteral(head);
      cases.push({ ...own, slug, comment: `${where}: ${quoted}`, outcome, member, gives });

      const changed = variations.map(({ path, value, isTested, helper }) => {
        const now = outcomes.shift()!;
        const same = held(now) !== undefined;
        if (helper !== undefined) {
          const planned: PlannedCase & { built?: BuiltCase } = {
            slug: slugify(`${slug} when ${helper.name}`, 80),
            comment: '',
            input: helper.built.input,
            built: helper.built,
            outcome: now,
            member,
          };
          return { planned, isSurprise: false, matters: !same, isHelper: true };
        }
        const name = lastName(path);
        const at = renderPath('input', path);
        const denies = saysNo(rule.name);
        // An allow that does not need the field, a deny that is lost without it.
        const isOpen = same && isTested && now.kind === 'value' && now.value === true;
        const isSurprise = value === ABSENT && (denies ? !same && !isTested : isOpen);
        const comment = isSurprise
          ? `${denies ? 'Not reported' : 'Still holds'} without ${at}: is that meant?`
          : '';
        const planned: PlannedCase & { built?: BuiltCase } = {
          slug: slugify(`${slug} ${value === ABSENT ? 'without' : 'with'} ${name}`, 80),
          comment,
          input: withValueAt(input, path, value),
          built: way.built,
          from: { input, path, value },
          outcome: now,
          member,
        };
        const matters = !sameOutcome(now, outcome!) || isSurprise;
        return { planned, isSurprise, matters, isHelper: false };
      });
      cases.push(
        ...changed.filter((c) => c.isHelper && c.matters).map((c) => c.planned),
        ...changed
          .filter((c) => c.matters && !c.isHelper)
          .sort((x, y) => Number(y.isSurprise) - Number(x.isSurprise))
          .slice(0, maxVariations(rule))
          .map((c) => c.planned),
      );
    }
    const denies = saysNo(rule.name);
    const isOpen = !denies && empty.kind === 'value' && empty.value === true;
    const isEmpty = (c: { input: unknown }): boolean => JSON.stringify(c.input) === '{}';
    if (isOpen || !cases.some(isEmpty)) {
      cases.push({
        slug: 'empty_input',
        comment: isOpen ? 'Holds for an empty input: is that meant?' : '',
        input: {},
        outcome: blocked === undefined ? empty : undefined,
      });
    }
    const mocks = data.map(({ names }, n) => ({
      ref: dataRef(names),
      values: cases.map((c) => mockValues(entry, c.built)[n]),
    }));
    return { rule, ref, mocks, cases: cases.map(({ built: _, ...c }) => c) };
  });
  const notRun = blocked === undefined ? {} : { notRun: blocked };
  return { ok: true, plan: { rules: out, ...notRun } };
}
