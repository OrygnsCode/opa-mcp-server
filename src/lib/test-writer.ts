/**
 * A test plan written out as Rego: one `todo_test_` rule per case, or one
 * table of cases per rule.
 *
 * Every test is a `todo_test_`, which `opa test` reports as skipped and exits
 * non-zero for. What it expects was read off the policy, so counted as a pass
 * it would say that the policy does what it does.
 */
import { ABSENT, isContainer, valueAt, type JsonPath } from './json-paths.js';
import type { RuleShape } from './input-shape.js';
import { dataRef } from './loaded-rules.js';
import { groundLiteral, isRegoIdentifier, keySegment } from './rego-names.js';
import { slugify, type PlannedCase, type PlannedRule } from './test-plan.js';
import { tryParseJson } from './tool-helpers.js';

export interface WriteOptions {
  tableStyle: boolean;
  /** Leave out the cases made from another one, to save room. */
  brief?: boolean;
  /** Tests whose expected value turned out not to hold as written. */
  wrong?: ReadonlySet<string>;
}

/** Longest value written into the test itself; a longer one gets a name of its own. */
const MAX_INLINE = 80;

const HEADER = [
  '# Written from the policy: each test expects what the policy gives for its input today.',
  '# opa test skips a todo_test_ and exits non-zero. Read each one, put in values that mean',
  '# something to you, correct what it expects, and rename it to test_.',
];

/**
 * The test package's declaration: the policy's package with `_test` on its
 * last segment. `package x["my-pkg"]` gives `x["my-pkg_test"]`, since
 * `x.my-pkg_test` does not parse.
 */
export function testPackage(parts: readonly string[]): string {
  if (parts.length === 0) return 'main_test';
  const names = [...parts];
  names[names.length - 1] += '_test';
  const [first, ...rest] = names;
  return first + rest.map(keySegment).join('');
}

/** JSON is Rego; what does not fit on a line goes over several. */
function literal(value: unknown, indent = ''): string {
  const text = JSON.stringify(value) ?? 'null';
  if (text.length <= MAX_INLINE || !isContainer(value)) return text;
  const inner = `${indent}\t`;
  const [open, entries, close] = Array.isArray(value)
    ? ['[', value.map((v) => literal(v, inner)), ']']
    : [
        '{',
        Object.entries(value).map(([k, v]) => `${JSON.stringify(k)}: ${literal(v, inner)}`),
        '}',
      ];
  return `${open}\n${entries.map((e) => `${inner}${e},\n`).join('')}${indent}${close}`;
}

/** First names of OPA's built-ins, which an import of that name would hide. */
const BUILTIN_NAMES =
  /^(?:array|base64|base64url|bits|crypto|glob|graph|graphql|hex|http|input|io|json|net|numbers|object|opa|providers|rand|regex|rego|semver|strings|time|units|urlquery|uuid|yaml)$/;

/**
 * The name a package is imported under in its test, or undefined when it cannot
 * be: `data.authz.v1` would take the name of `import rego.v1`.
 */
function importName(pkg: readonly string[]): string | undefined {
  const name = pkg.at(-1);
  if (
    name === undefined ||
    !pkg.every(isRegoIdentifier) ||
    BUILTIN_NAMES.test(name) ||
    name === 'v1'
  ) {
    return undefined;
  }
  return name;
}

const pointer = (path: JsonPath): string =>
  path.map((s) => `/${String(s).replace(/~/g, '~0').replace(/\//g, '~1')}`).join('');

const joined = (...parts: string[]): string => parts.filter(Boolean).join('_');

const isSetRule = (rule: RuleShape): boolean => rule.kind === 'set';

/** What a rule gave, as Rego; undefined when the policy did not say. */
function result({ outcome }: PlannedCase): string | undefined {
  if (outcome?.kind !== 'value') return undefined;
  const { value, text } = outcome;
  // OPA's own text keeps the sets; without any, the value can go over several lines.
  const hasSets = text !== undefined && tryParseJson(text) === undefined;
  return hasSets ? text : literal(value);
}

/**
 * The condition that states what a rule gives, or should give when that is
 * not known; undefined when there is nothing to say yet.
 */
function assertion(rule: RuleShape, ref: string, planned: PlannedCase): string | undefined {
  const { outcome, member, gives } = planned;
  if (outcome === undefined || outcome.kind === 'not evaluated') {
    if (planned.slug === 'empty_input')
      return isSetRule(rule) ? `count(${ref}) == 0` : `not ${ref}`;
    if (gives === undefined) return undefined;
    if (isSetRule(rule)) return `${gives} in ${ref}`;
    return gives === 'true' ? ref : gives === 'false' ? `not ${ref}` : `${ref} == ${gives}`;
  }
  if (outcome.kind !== 'value') return `not ${ref}`;
  const { value } = outcome;
  if (typeof value === 'boolean') return value ? ref : `not ${ref}`;
  if (isSetRule(rule)) {
    if ((value as unknown[]).length === 0) return `count(${ref}) == 0`;
    if (member !== undefined) {
      const isIn = outcome.members?.includes(member) === true;
      return `${isIn ? '' : 'not '}${member} in ${ref}`;
    }
  }
  return `${ref} == ${result(planned)}`;
}

class Writer {
  private readonly names = new Set<string>();
  /** Named values, by the text of the value. */
  private readonly constants = new Map<string, string>();

  constructor(
    private readonly options: WriteOptions,
    /** `data.app.authz`, or the name it is imported under. */
    private readonly pkg: string,
  ) {
    this.names.add(pkg);
  }

  private ref(rule: RuleShape): string {
    return `${this.pkg}.${rule.name}`;
  }

  private unique(name: string): string {
    let free = name;
    for (let i = 2; this.names.has(free); i++) free = `${name}_${i}`;
    this.names.add(free);
    return free;
  }

  /** `value` as written in a test: itself when short, else the name it is declared under. */
  private named(value: unknown, name: string, lines: string[]): string {
    const text = literal(value);
    if (text.length <= MAX_INLINE) return text;
    const known = this.constants.get(text);
    if (known !== undefined) return known;
    const constant = this.unique(name);
    this.constants.set(text, constant);
    lines.push(`${constant} := ${text}`, '');
    return constant;
  }

  /** The input of a case, as a change to another one's when that has a name. */
  private input({ input, from, slug }: PlannedCase, rule: string, lines: string[]): string {
    const base = from && this.constants.get(literal(from.input));
    if (literal(input).length <= MAX_INLINE || from === undefined || base === undefined) {
      return this.named(input, joined(rule, slug, 'input'), lines);
    }
    if (from.value === ABSENT)
      return `json.remove(${base}, [${JSON.stringify(pointer(from.path))}])`;
    // Add at the first level that is missing, with the rest inside.
    let depth = 1;
    while (valueAt(from.input, from.path.slice(0, depth)) !== ABSENT) depth++;
    const value = from.path
      .slice(depth)
      .reduceRight<unknown>((inner, key) => ({ [key]: inner }), from.value);
    const path = pointer(from.path.slice(0, depth));
    return `json.patch(${base}, [${JSON.stringify({ op: 'add', path, value })}])`;
  }

  /** The base data of a case; a value the case says nothing about is left as loaded. */
  private mocks({ mocks }: PlannedRule, index: number, lines: string[]): string {
    return mocks
      .filter(({ values }) => values[index] !== null)
      .map(({ ref, values }) => {
        const value = this.named(values[index], slugify(ref), lines);
        return `\n\t\twith ${ref} as ${value}`;
      })
      .join('');
  }

  private cases(planned: PlannedRule): Array<{ planned: PlannedCase; index: number }> {
    return planned.cases
      .map((c, index) => ({ planned: c, index }))
      .filter(
        ({ planned: c }) =>
          // An error has no value to expect.
          c.outcome?.kind !== 'error' && !(this.options.brief === true && c.from !== undefined),
      );
  }

  single(planned: PlannedRule): string[] {
    const out: string[] = [];
    const rule = slugify(planned.rule.name) || 'rule';
    for (const { planned: c, index } of this.cases(planned)) {
      const lines: string[] = [];
      const input = this.input(c, rule, lines);
      const mocks = this.mocks(planned, index, lines);
      const name = this.unique(joined('todo_test', rule, c.slug));
      if (c.comment !== '') lines.push(`# ${c.comment}`);
      if (c.outcome === undefined && c.slug !== 'empty_input') {
        lines.push('# TODO: this input does not make the definition hold yet.');
      }
      lines.push(`${name} if {`);
      const ref = this.ref(planned.rule);
      const states = assertion(planned.rule, ref, c);
      const isWrong = this.options.wrong?.has(name) === true && c.outcome !== undefined;
      const given = `with input as ${input}${mocks}`;
      if (states === undefined || isWrong) {
        // Kept from failing the compile, and from passing.
        lines.push('\t# TODO: write what to expect:');
        lines.push(...`${ref} == ... ${given}`.split('\n').map((l) => `\t# ${l.trim()}`));
        lines.push('\tfalse');
      } else lines.push(`\t${states} ${given}`);
      lines.push('}', '');
      out.push(...lines);
    }
    return out;
  }

  table(planned: PlannedRule): string[] {
    const rule = slugify(planned.rule.name) || 'rule';
    const mocks = planned.mocks.filter((m) => m.values.some((v) => v !== null));
    const lines: string[] = [];
    const rows = this.cases(planned).filter(({ planned: c }) => {
      if (c.outcome !== undefined) return true;
      lines.push(`# TODO: add a case for ${c.comment || c.slug}`);
      return false;
    });
    // A rule without a value cannot be compared, so then what it gives is
    // collected: {true}, or set() for nothing.
    const isMaybeUndefined = rows.some(({ planned: c }) => c.outcome?.kind !== 'value');
    const cases = rows.map(({ planned: c, index }) => {
      const value = result(c);
      const expected = isMaybeUndefined ? (value === undefined ? 'set()' : `{${value}}`) : value;
      const data = mocks.map(
        (m) => `${JSON.stringify(m.ref)}: ${literal(m.values[index], '\t\t\t')}`,
      );
      const isLong = data.join(', ').length > MAX_INLINE;
      const allData = isLong
        ? `\n${data.map((d) => `\t\t\t${d},\n`).join('')}\t\t`
        : data.join(', ');
      const description = c.slug === '' ? rule : c.slug;
      return [
        '\t{',
        `\t\t"description": ${JSON.stringify(description.replace(/_/g, ' '))},`,
        `\t\t"input": ${this.input(c, rule, lines)},`,
        ...(data.length > 0 ? [`\t\t"data": {${allData}},`] : []),
        `\t\t"expected": ${expected},`,
        '\t},',
      ];
    });
    const table = this.unique(`${rule}_cases`);
    const name = this.unique(`todo_test_${rule}`);
    const replaced = mocks.map((m) => `\n\t\t\twith ${m.ref} as tc.data[${JSON.stringify(m.ref)}]`);
    const query = `${this.ref(planned.rule)} with input as tc.input${replaced.join('')}`;
    if (this.options.wrong?.has(name) === true) {
      lines.push('# TODO: a value expected here is not right as Rego.');
    }
    if (isMaybeUndefined) lines.push('# `expected` holds what the rule gives: set() is no value.');
    lines.push(`${table} := [`, ...cases.flat(), ']', '');
    lines.push(`${name} if {`, `\tevery tc in ${table} {`);
    if (isMaybeUndefined) lines.push(`\t\tactual := {v | v := ${query}}`);
    else lines.push(`\t\tactual := ${query}`);
    lines.push('\t\tactual == tc.expected', '\t}', '}', '');
    return lines;
  }

  /**
   * A function no rule calls. A placeholder argument such as null fails the
   * type check of any function that uses it, which fails the whole file, so
   * the call is written out for the reader to complete.
   */
  call(rule: RuleShape): string[] {
    const name = this.unique(`todo_test_${slugify(rule.name) || 'rule'}`);
    const args = rule.clauses.find((c) => !c.isDefault)?.head.args ?? [];
    const params = args.map((a, i) => {
      const isNamed = a.type === 'var' && isRegoIdentifier(String(a.value));
      return isNamed ? String(a.value) : (groundLiteral(a) ?? `arg${i + 1}`);
    });
    return [
      '# TODO: call the function with real arguments and compare with the value expected.',
      `${name} if {`,
      `\t# ${this.ref(rule)}(${params.join(', ')}) == expected`,
      '\tfalse',
      '}',
      '',
    ];
  }
}

/** The test file of one package, before `opa fmt`. */
export function writeTests(
  pkg: readonly string[],
  planned: readonly PlannedRule[],
  functions: readonly RuleShape[],
  options: WriteOptions,
): string {
  const name = planned.length > 0 ? importName(pkg) : undefined;
  const writer = new Writer(options, name ?? dataRef(pkg));
  return [
    `package ${testPackage(pkg)}`,
    '',
    'import rego.v1',
    '',
    ...(name === undefined ? [] : [`import ${dataRef(pkg)}`, '']),
    ...HEADER,
    '',
    ...planned.flatMap((p) => (options.tableStyle ? writer.table(p) : writer.single(p))),
    ...functions.flatMap((f) => writer.call(f)),
  ].join('\n');
}
