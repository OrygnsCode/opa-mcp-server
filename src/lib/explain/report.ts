/** The explanation as text: the answer in one line, then every definition. */
import type { Sources } from './sources.js';
import { cut, oneLine, pathKey } from './text.js';
import type { Cause, QueryResult, Reason, RuleAnalysis } from './types.js';

/** Weight from which a reason is pointed out as a likely mistake. */
const SUSPECT = 60;
/** Definitions shown in the text; `rules` has them all. */
const MAX_LISTED = 15;
const MAX_LINES = 80;

/** A definition with the causes behind it; `finish` makes the reported form. */
export interface Analysed {
  rule: Omit<RuleAnalysis, 'blockingCondition' | 'cause' | 'alsoBlocked'>;
  /** The condition that stopped it. */
  main?: Cause;
  /** Its position among the conditions, or -1. */
  index: number;
  others: Cause[];
}

/** What was found, and what follows from it. */
const saidOf = ({ why, consequence }: Cause): string | undefined =>
  why === undefined && consequence === undefined
    ? undefined
    : [why, consequence].filter(Boolean).join(', ');

const reasonOf = (cause: Cause): Reason => {
  const { at, condition, iterations, error } = cause;
  const why = saidOf(cause);
  return {
    at,
    ...(condition === undefined ? {} : { condition }),
    ...(iterations === undefined ? {} : { iterations }),
    ...(error === undefined ? {} : { error }),
    ...(why === undefined ? {} : { why }),
  };
};

/** The reported form of each definition. A cause several share is written out once. */
export function finish(definitions: readonly Analysed[]): RuleAnalysis[] {
  const written = new Set<Cause>();
  return definitions.map((d) => finishOne(d, written));
}

function finishOne({ rule, main, index, others }: Analysed, written: Set<Cause>): RuleAnalysis {
  const { source, ...rest } = rule;
  let blockingCondition: RuleAnalysis['blockingCondition'] = null;
  let cause: RuleAnalysis['cause'];
  if (main !== undefined) {
    const { at, condition, ...why } = reasonOf(main);
    const row = Number(/(\d+)$/.exec(at)?.[1] ?? 0);
    blockingCondition = {
      ...(rule.conditions[index] ?? { index: 0, text: condition ?? '', row, col: 0 }),
      result: 'false',
      ...why,
    };
    const leaf = rootOf(main);
    if (leaf !== main) {
      const reason = written.has(leaf) ? { at: leaf.at } : reasonOf(leaf);
      written.add(leaf);
      cause = { ...(leaf.rule === undefined ? {} : { rule: leaf.rule }), ...reason };
    }
  }
  return {
    ...rest,
    blockingCondition,
    ...(cause === undefined ? {} : { cause }),
    ...(others.length > 0 ? { alsoBlocked: others.map(reasonOf) } : {}),
    source,
  };
}

/** What a cause comes from, also when that was written out elsewhere. */
const behind = (cause: Cause): Cause[] => cause.above ?? cause.because;

/** The heaviest weight at or under a cause. A rule may be reached twice, never through itself. */
function heaviest(cause: Cause, depth = 0): number {
  return depth > 10
    ? cause.weight
    : Math.max(cause.weight, ...behind(cause).map((c) => heaviest(c, depth + 1)));
}

/** The condition at fault: the most telling one, followed to where it ends. */
function rootOf(cause: Cause): Cause {
  let at = cause;
  for (let depth = 0; depth < 10; depth++) {
    const next = behind(at)
      .filter((c) => c.condition !== undefined || behind(c).length > 0)
      .sort((a, b) => heaviest(b) - heaviest(a))[0];
    if (next === undefined || (at.weight >= SUSPECT && at.weight > heaviest(next))) break;
    at = next;
  }
  // A definition met on the way without a condition of its own says little.
  return at.condition === undefined ? cause : at;
}

const sentence = (text: string): string => (text.endsWith('.') ? text : `${text}.`);

/** `rbac.rego:11 `grant.scope == "own"` (2 of 3): grant.scope is "any"` */
function causeLine(cause: Cause, place = cause.at): string {
  const { condition, iterations, error, more } = cause;
  const said = [error && `built-in error, ${error}`, saidOf(cause)].filter(Boolean).join('; ');
  return [
    place,
    condition === undefined ? '' : ` \`${condition}\``,
    iterations ? ` (${iterations.failed} of ${iterations.of})` : '',
    said === '' ? '' : `${condition === undefined ? ' ' : ': '}${said}`,
    more === undefined ? '' : ` (and ${more} more definitions)`,
  ].join('');
}

function causeLines(causes: readonly Cause[], indent: string): string[] {
  return causes.flatMap((c) => [
    `${indent}- ${c.name === undefined ? '' : `${c.name}: `}${causeLine(c)}`,
    ...causeLines(c.because, `${indent}  `),
  ]);
}

export interface Report {
  query: string;
  /** The query's value in each row of its result. */
  values: unknown[];
  queryResult: QueryResult;
  targets: string[];
  definitions: readonly Analysed[];
  /** Why the query has no value though the rule it reads does. */
  queryCause?: Cause;
  source: Sources;
}

export function reportText(report: Report): string {
  const definitions = report.definitions.filter((a) => !a.rule.isDefault);
  const lines = [headline({ ...report, definitions })];
  const odd = (a: Analysed): number =>
    a.rule.status === 'fired'
      ? 1000
      : Math.max(0, ...[...(a.main ? [a.main] : []), ...a.others].map((c) => heaviest(c)));
  let listed = definitions;
  if (definitions.length > MAX_LISTED) {
    const chosen = new Set([...definitions].sort((x, y) => odd(y) - odd(x)).slice(0, MAX_LISTED));
    listed = definitions.filter((a) => chosen.has(a));
  }
  const [only] = definitions;
  // The first line has said it all when one condition stopped the one definition.
  const told =
    definitions.length === 1 && only?.main?.because.length === 0 && only.others.length === 0;
  if (!told) lines.push(...listedLines(listed, report.source));
  if (listed.length < definitions.length) {
    lines.push(
      `- and ${definitions.length - listed.length} more that did not match: see \`rules\`.`,
    );
  }
  if (lines.length > MAX_LINES) {
    const cutOff = lines.length - MAX_LINES;
    lines.length = MAX_LINES;
    lines.push(`(${cutOff} more lines: ask about one of the rules named above)`);
  }
  return lines.join('\n');
}

/** The lines of each definition, those stopped by the same thing as an earlier one together. */
function listedLines(listed: readonly Analysed[], source: Sources): string[] {
  const blocks: Array<{ first: Analysed; like: Analysed[] }> = [];
  for (const a of listed) {
    const same = blocks.find(({ first }) => isRepeat(a, first));
    if (same) same.like.push(a);
    else blocks.push({ first: a, like: [] });
  }
  return blocks.flatMap(({ first, like }) => [
    ...definitionLines(first, source),
    ...(like.length === 0
      ? []
      : [
          `- ${like.map((a) => placeOf(a, source)).join(', ')}: the same as ${placeOf(first, source)}`,
        ]),
  ]);
}

/** Stopped by a condition of the same text, on a rule already explained? */
function isRepeat(a: Analysed, first: Analysed): boolean {
  return (
    a.main !== undefined &&
    a.others.length === 0 &&
    a.rule.rule === first.rule.rule &&
    a.main.condition === first.main?.condition &&
    a.main.because.length > 0 &&
    a.main.because.every((c) => c.above !== undefined)
  );
}

const placeOf = ({ rule: { location } }: Analysed, source: Sources): string =>
  source.place(location.file === '<inline>' ? undefined : location.file, location.row);

function definitionLines(a: Analysed, source: Sources): string[] {
  const { rule, main } = a;
  const name = `- ${rule.rule === undefined ? '' : `${rule.rule}, `}${placeOf(a, source)}`;
  if (rule.status === 'not-evaluated') {
    return [
      rule.elseOf === undefined
        ? `${name} was not reached`
        : `${name} (else) was not reached: an earlier branch matched`,
    ];
  }
  const lines: string[] = [];
  if (rule.status === 'fired') lines.push(`${name} matched`);
  else if (main === undefined) lines.push(`${name} did not match`);
  else {
    const row = rule.conditions[a.index]?.row ?? rule.location.row;
    const place = row === rule.location.row ? 'stopped at' : `stopped at line ${row},`;
    lines.push(`${name} ${causeLine(main, place)}`, ...causeLines(main.because, '  '));
  }
  for (const c of a.others) {
    lines.push(`  also stopped at ${causeLine(c)}`, ...causeLines(c.because, '    '));
  }
  return lines;
}

function headline(report: Report): string {
  const { query, values, queryResult, targets, definitions, queryCause, source } = report;
  const [target = ''] = targets;
  const asked = cut(oneLine(query), 120);
  const fired = definitions.filter((a) => a.rule.status === 'fired');
  const from = [...new Set(fired.map((a) => placeOf(a, source)))].slice(0, 5).join(', ');
  const none =
    fired.length > 0
      ? 'OPA matched no definition, though without its rule index one does match (see `note`)'
      : definitions.length === 0
        ? 'it has no other definition'
        : definitions.length === 1
          ? 'its one definition did not match'
          : `none of its ${definitions.length} definitions matched`;
  const shown = cut(JSON.stringify(values.length > 1 ? values : values[0]) ?? '', 160);

  let answer: string;
  if (targets.length > 1) {
    answer = `${asked} is ${shown || 'undefined'}. It reads ${targets.length} rules.`;
  } else if (pathKey(query.trim()) !== pathKey(target)) {
    answer = `${asked} is ${shown || 'undefined'}: `;
    if (fired.length === 0) answer += `for ${target}, ${none}.`;
    else {
      answer += queryCause?.why ? `${queryCause.why}. ` : '';
      answer += `${target} matched at ${from}.`;
    }
  } else if (queryResult === 'default') answer = `${asked} is ${shown}, its default: ${none}.`;
  else if (queryResult === 'empty') answer = `${asked} is empty: ${none}.`;
  else if (queryResult === 'undefined') answer = `${asked} is undefined: ${none}.`;
  else answer = `${asked} is ${shown}${from === '' ? '' : `, from ${from}`}.`;
  return targets.length > 1 ? answer : `${answer}${culprit(definitions)}`;
}

/** The sentence naming the cause, when one stands out. */
function culprit(definitions: readonly Analysed[]): string {
  const stopped = definitions.filter((a) => a.main !== undefined);
  const roots = stopped.map((a) => rootOf(a.main!));
  const all = [...roots, ...definitions.flatMap((a) => a.others.map(rootOf))];
  const suspect = all.filter((c) => c.weight >= SUSPECT).sort((a, b) => b.weight - a.weight)[0];
  if (suspect) return ` Look at ${sentence(causeLine(suspect))}`;
  const [first] = roots;
  if (first === undefined) return '';
  if (definitions.length === 1) return ` Cause: ${sentence(causeLine(first))}`;
  // Several definitions stopped by one helper have one cause between them.
  if (stopped.length === definitions.length && roots.every((r) => r === first)) {
    return ` All of them come down to ${sentence(causeLine(first))}`;
  }
  return '';
}
