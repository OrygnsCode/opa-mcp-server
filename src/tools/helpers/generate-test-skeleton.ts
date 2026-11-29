/**
 * `rego_generate_test_skeleton` -- given a policy, parse its AST and
 * emit a `*_test.rego` skeleton with one stub test per rule.
 *
 * The skeleton is mechanical -- the agent fills in real assertions.
 */
import { z } from 'zod';

import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';

import type { Config } from '../../config.js';
import { OpaCli } from '../../lib/opa-cli.js';
import { err, ok } from '../../lib/errors.js';
import { decimalKey } from '../../lib/json-numbers.js';
import { mapSubprocessFailure, withToolEnvelope } from '../../lib/tool-helpers.js';

const RegoGenerateTestSkeletonInput = {
  source: z.string().min(1).describe('Rego source to generate tests for.'),
  tableStyle: z
    .boolean()
    .optional()
    .describe(
      'Generate table-driven test stubs instead of single-case stubs. Each rule gets a `cases` array and an `every tc in cases { ... }` assertion loop. Pair with `rego_test varValues: true` to see which case failed.',
    ),
  v0Compatible: z
    .boolean()
    .optional()
    .describe(
      'Read the policy as Rego v0 (`--v0-compatible`). The stubs are still written with `import rego.v1`, which a v0 test run (`rego_test` with `v0Compatible`) accepts too.',
    ),
};

interface AstTerm {
  type?: string;
  value?: unknown;
}

interface AstPackage {
  path?: AstTerm[];
}

interface AstRule {
  head?: {
    name?: string;
    ref?: AstTerm[];
    key?: AstTerm;
    value?: AstTerm;
    args?: AstTerm[];
  };
}

/**
 * What a rule produces, read from its head. A stub has to reference the rule
 * the way Rego allows and compare it to something of the right shape: a
 * function needs arguments or the whole test file fails to compile, and a
 * set or object is never `== true`.
 */
type RuleKind =
  | { kind: 'boolean' }
  | { kind: 'set' }
  | { kind: 'object' }
  | { kind: 'function'; params: string[] }
  /** A value rule; `literal` is the head's value when it is a ground literal. */
  | { kind: 'value'; literal?: string };

interface RuleStub {
  /** The rule's path below its package, as Rego spells it: `a.b["c-d"]`. */
  name: string;
  shape: RuleKind;
}

/** A number OPA printed that a double does not hold exactly, kept as written. */
interface ExactNumber {
  exactNumber: string;
}

/**
 * Parse `opa parse` output keeping every number literal's exact text, so a
 * head such as `big := 9007199254740993` is not asserted as ...992.
 */
function parseAst(text: string): ParsedAst | undefined {
  if (text.trim().length === 0) return undefined;
  const reviver = (_key: string, value: unknown, context?: { source?: string }): unknown => {
    if (typeof value === 'number' && context?.source !== undefined) {
      if (decimalKey(context.source) !== decimalKey(String(value))) {
        return { exactNumber: context.source } satisfies ExactNumber;
      }
    }
    return value;
  };
  try {
    return JSON.parse(text, reviver) as ParsedAst;
  } catch {
    return undefined;
  }
}

const REGO_KEYWORDS = new Set([
  'as',
  'contains',
  'default',
  'else',
  'every',
  'false',
  'if',
  'import',
  'in',
  'not',
  'null',
  'package',
  'some',
  'true',
  'with',
]);

function isIdentifier(text: string): boolean {
  return /^[A-Za-z_][A-Za-z0-9_]*$/.test(text) && !REGO_KEYWORDS.has(text);
}

/** A ground scalar, array, object or set term as Rego source, else undefined. */
function groundLiteral(term: AstTerm | undefined): string | undefined {
  if (term === undefined) return undefined;
  const { type, value } = term;
  switch (type) {
    case 'null':
      return 'null';
    case 'boolean':
      return typeof value === 'boolean' ? String(value) : undefined;
    case 'number':
      if (typeof value === 'number') return String(value);
      if (typeof value === 'object' && value !== null && 'exactNumber' in value) {
        return String((value as ExactNumber).exactNumber);
      }
      return undefined;
    case 'string':
      return typeof value === 'string' ? JSON.stringify(value) : undefined;
    case 'array':
    case 'set': {
      if (!Array.isArray(value)) return undefined;
      const items = (value as AstTerm[]).map(groundLiteral);
      if (items.some((i) => i === undefined)) return undefined;
      if (type === 'set') return items.length === 0 ? 'set()' : `{${items.join(', ')}}`;
      return `[${items.join(', ')}]`;
    }
    case 'object': {
      if (!Array.isArray(value)) return undefined;
      const entries: string[] = [];
      for (const pair of value as unknown[]) {
        if (!Array.isArray(pair) || pair.length !== 2) return undefined;
        const k = groundLiteral(pair[0] as AstTerm);
        const v = groundLiteral(pair[1] as AstTerm);
        if (k === undefined || v === undefined) return undefined;
        entries.push(`${k}: ${v}`);
      }
      return `{${entries.join(', ')}}`;
    }
    default:
      return undefined;
  }
}

/**
 * One ref segment after the first, as Rego spells it: `.name` for an
 * identifier, `["my-name"]` or `[1]` otherwise. Undefined for a variable or
 * any other term that is not a constant.
 */
function refSegment(term: AstTerm): string | undefined {
  if (term.type === 'string' && typeof term.value === 'string') return keySegment(term.value);
  const literal = groundLiteral(term);
  return literal === undefined ? undefined : `[${literal}]`;
}

function keySegment(name: string): string {
  return isIdentifier(name) ? `.${name}` : `[${JSON.stringify(name)}]`;
}

/** The package's names below `data`; empty when one is not a string. */
function packageParts(ast: ParsedAst): string[] {
  const names = (ast.package?.path ?? []).slice(1).map((p) => p.value);
  return names.every((n): n is string => typeof n === 'string' && n !== '') ? names : [];
}

/** `data.x["my-pkg"]` for the package, or `data` for none. */
function packageRef(parts: string[]): string {
  return 'data' + parts.map(keySegment).join('');
}

/**
 * The test package's declaration: the policy's package with `_test` on its
 * last segment. `package x["my-pkg"]` gives `x["my-pkg_test"]`, since
 * `x.my-pkg_test` does not parse.
 */
function testPackageName(parts: string[]): string {
  if (parts.length === 0) return 'main_test';
  const names = [...parts];
  names[names.length - 1] += '_test';
  const [first, ...rest] = names;
  return first + rest.map(keySegment).join('');
}

/**
 * The value a rule defines and how to test it. A ref head names its rule up
 * to the first variable: `users[name].role := "admin"` builds the object
 * `users`, so the stub tests `users`, not a key named `name`. OPA gives
 * `a.b := 2` the name `a` and the key `b`, so the name is read from the ref
 * rather than from `head.name`.
 */
function ruleStubFromAst(rule: AstRule): RuleStub | undefined {
  const head = rule.head ?? {};
  const ref =
    Array.isArray(head.ref) && head.ref.length > 0
      ? head.ref
      : typeof head.name === 'string' && head.name !== ''
        ? [{ type: 'var', value: head.name }]
        : undefined;
  const root = ref?.[0]?.value;
  if (ref === undefined || typeof root !== 'string' || root === '') return undefined;

  let name = root;
  let keyed = false;
  for (const term of ref.slice(1)) {
    const segment = refSegment(term);
    if (segment === undefined) {
      keyed = true;
      break;
    }
    name += segment;
  }

  if (Array.isArray(head.args)) {
    const params = head.args.map((a, i) =>
      a.type === 'var' && typeof a.value === 'string' && isIdentifier(a.value)
        ? a.value
        : `arg${i + 1}`,
    );
    return { name, shape: { kind: 'function', params } };
  }
  // Entries under a variable key make an object, whatever each entry holds.
  if (keyed) return { name, shape: { kind: 'object' } };
  // `deny contains msg` and v0 `deny[msg]` carry a key and no value.
  if (head.key !== undefined && head.value === undefined) return { name, shape: { kind: 'set' } };
  const value = head.value;
  if (value === undefined || value.type === 'boolean') return { name, shape: { kind: 'boolean' } };
  return { name, shape: { kind: 'value', literal: groundLiteral(value) } };
}

/** Test names are identifiers, and no two stubs may share one. */
function uniqueSafeNames(stubs: RuleStub[]): string[] {
  const used = new Set<string>();
  return stubs.map(({ name }) => {
    const base = name.replace(/[^A-Za-z0-9_]+/g, '_').replace(/_+$/, '') || 'rule';
    let safe = base;
    for (let i = 2; used.has(safe); i++) safe = `${base}_${i}`;
    used.add(safe);
    return safe;
  });
}

/** The expected value a stub compares against, and what to tell the reader. */
function expectation(shape: RuleKind): { expected: string; note: string } {
  switch (shape.kind) {
    case 'function':
      return {
        expected: 'true',
        note: `# Function rule: put real arguments in place of the ${shape.params.length} placeholder(s) and the expected value.`,
      };
    case 'set':
      return {
        expected: 'set()',
        note: '# Set rule: expected is the set of values, or set() when nothing should match.',
      };
    case 'object':
      return {
        expected: '{}',
        note: '# Object rule: expected is the object of entries, or {} when nothing should match.',
      };
    case 'value':
      return shape.literal !== undefined
        ? {
            expected: shape.literal,
            note: '# Value rule: the head assigns a value; expected is that value for this input.',
          }
        : {
            expected: 'null',
            note: '# Value rule with a computed head: no expected value could be read from it.',
          };
    case 'boolean':
      return {
        expected: 'true',
        note: '# Boolean rule: expected is true or false; an undefined rule fails the comparison.',
      };
  }
}

interface ParsedAst {
  package?: AstPackage;
  rules?: AstRule[];
}

export interface RegoGenerateTestSkeletonOutput {
  testFile: string;
  ruleNames: string[];
  /** Inferred input shape derived from field accesses in the policy body. */
  inferredInputShape: Record<string, unknown>;
}

/** Nested template type for inferred input fields. */
interface InputShape {
  [key: string]: InputShape | null;
}

/**
 * Recursively walk any JSON value and record every `input.<field>...` path
 * found in OPA AST ref nodes. Builds a nested shape object where leaves are
 * `null` (placeholder to be filled in by the developer). Deeper paths take
 * precedence: a parent leaf is upgraded to an object if a deeper access is
 * found for the same key.
 */
function walkForInputRefs(value: unknown, shape: InputShape): void {
  if (value === null || typeof value !== 'object') return;
  if (Array.isArray(value)) {
    for (const item of value) walkForInputRefs(item, shape);
    return;
  }

  const obj = value as Record<string, unknown>;

  // Detect an OPA AST ref node starting with `input`.
  // Shape: { type: "ref", value: [{type:"var", value:"input"}, {type:"string", value:"field"}, ...] }
  if (
    obj['type'] === 'ref' &&
    Array.isArray(obj['value']) &&
    (obj['value'] as unknown[]).length >= 2
  ) {
    const parts = obj['value'] as Array<{ type?: string; value?: unknown }>;
    const head = parts[0];
    if (head?.type === 'var' && head?.value === 'input') {
      let current: InputShape = shape;
      for (let i = 1; i < parts.length; i++) {
        const part = parts[i]!;
        // Only follow string-keyed accesses; var/number keys are dynamic.
        if (part.type !== 'string' || typeof part.value !== 'string') break;
        const key = part.value;
        const isLast = i === parts.length - 1;
        if (isLast) {
          // Don't downgrade an existing object to null (deeper access wins).
          if (!(key in current)) current[key] = null;
        } else {
          // Upgrade an existing null leaf to an object so we can go deeper.
          if (!(key in current) || current[key] === null) current[key] = {};
          const next = current[key];
          if (typeof next !== 'object' || next === null) break;
          current = next;
        }
      }
    }
  }

  for (const v of Object.values(obj)) {
    walkForInputRefs(v, shape);
  }
}

function inferInputShape(ast: ParsedAst): InputShape {
  const shape: InputShape = {};
  walkForInputRefs(ast, shape);
  return shape;
}

/** Serialize an InputShape to an inline Rego object literal. */
function shapeToRegoLiteral(shape: InputShape): string {
  const entries = Object.entries(shape);
  if (entries.length === 0) return '{}';
  const inner = entries
    .map(([k, v]) => `${JSON.stringify(k)}: ${v === null ? 'null' : shapeToRegoLiteral(v)}`)
    .join(', ');
  return `{${inner}}`;
}

/**
 * Every stub is a `todo_test_` rule until someone fills it in. A placeholder
 * input with a placeholder expectation can pass as written (an empty input
 * against `set()` does for most deny rules), so a generated file reported a
 * passing suite that tested nothing. opa test reports a `todo_test_` rule as
 * skipped and exits non-zero, and the name says what is left to do.
 */
const TODO_NOTE =
  '# todo_test_: opa test skips this and exits non-zero until you put a realistic input and\n# the expected value in it and rename it test_.';

/**
 * Up to this length the placeholder input is written into every stub. A
 * longer one is written once, as `todo_input`: repeated per stub, a policy
 * reading many fields with many rules gave a file that grew with their
 * product and ran past the response limit.
 */
const INLINE_INPUT_MAX = 80;

const SHARED_INPUT = 'todo_input';

interface SkeletonParts {
  header: string[];
  input: string;
  reference: (stub: RuleStub) => string;
}

function skeletonParts(parts: string[], inputShape: InputShape): SkeletonParts {
  const literal = shapeToRegoLiteral(inputShape);
  const header = [`package ${testPackageName(parts)}`, '', 'import rego.v1'];
  // The stubs reference rules by their full data path, so an import of the
  // package would go unused, which opa check --strict rejects.
  header.push('');
  let input = literal;
  if (literal.length > INLINE_INPUT_MAX) {
    header.push(
      '# The input fields the policy reads, with placeholder values. Each stub uses this until',
      '# you give it a realistic input of its own.',
      `${SHARED_INPUT} := ${literal}`,
      '',
    );
    input = SHARED_INPUT;
  }
  const base = packageRef(parts);
  return { header, input, reference: (stub) => `${base}.${stub.name}` };
}

function makeTableSkeleton(parts: string[], rules: RuleStub[], inputShape: InputShape): string {
  const { header, input, reference } = skeletonParts(parts, inputShape);
  const lines = [...header];
  const safeNames = uniqueSafeNames(rules);
  rules.forEach((stub, i) => {
    const safeName = safeNames[i]!;
    const { expected, note } = expectation(stub.shape);
    const casesVar = `${safeName}_cases`;
    const call =
      stub.shape.kind === 'function'
        ? `${reference(stub)}(${stub.shape.params.map((_, n) => `tc.args[${n}]`).join(', ')})`
        : reference(stub);
    lines.push(`# TODO: add test cases -- one object per scenario.`);
    lines.push(note);
    lines.push(TODO_NOTE);
    lines.push(`${casesVar} := [`);
    lines.push(`\t{`);
    lines.push(`\t\t"description": "TODO: describe what this case tests",`);
    if (stub.shape.kind === 'function') {
      const args = stub.shape.params.map(() => 'null').join(', ');
      lines.push(`\t\t"args": [${args}], # ${stub.shape.params.join(', ')}`);
    }
    lines.push(`\t\t"input": ${input},`);
    lines.push(`\t\t"expected": ${expected},`);
    lines.push(`\t},`);
    lines.push(`]`);
    lines.push('');
    lines.push(`todo_test_${safeName} if {`);
    lines.push(`\tevery tc in ${casesVar} {`);
    lines.push(`\t\tactual := ${call} with input as tc.input`);
    lines.push(`\t\tactual == tc.expected`);
    lines.push(`\t}`);
    lines.push(`}`);
    lines.push('');
  });
  return lines.join('\n');
}

function makeSkeleton(parts: string[], rules: RuleStub[], inputShape: InputShape): string {
  const { header, input, reference } = skeletonParts(parts, inputShape);
  const lines = [...header];
  const safeNames = uniqueSafeNames(rules);
  rules.forEach((stub, i) => {
    const { shape } = stub;
    const testName = `todo_test_${safeNames[i]}`;
    const { expected, note } = expectation(shape);
    if (shape.kind === 'function') {
      // A placeholder argument such as null fails the type check of any
      // function that uses it, which fails the whole file, so the call is
      // written out for the reader to complete.
      lines.push(
        `# TODO: call the function with real arguments and compare with the expected value.`,
      );
      lines.push(TODO_NOTE);
      lines.push(`${testName} if {`);
      lines.push(
        `\t# ${reference(stub)}(${shape.params.join(', ')}) == expected with input as ${input}`,
      );
      lines.push(`\tfalse`);
      lines.push(`}`);
      lines.push('');
      return;
    }
    lines.push(`# TODO: replace the placeholder input and expected value with a realistic case.`);
    lines.push(note);
    lines.push(TODO_NOTE);
    lines.push(`${testName} if {`);
    lines.push(`\tactual := ${reference(stub)} with input as ${input}`);
    if (shape.kind === 'value' && shape.literal === undefined) {
      // Compared with a placeholder of the wrong type, the file fails the type
      // check, and the type of a computed head is not known here. This line
      // checks for any type and fails until it is replaced.
      lines.push(`\t# Replace this line with: actual == <the expected value>`);
      lines.push(`\tjson.marshal(actual) == "TODO"`);
    } else {
      lines.push(`\tactual == ${expected}`);
    }
    lines.push(`}`);
    lines.push('');
  });
  return lines.join('\n');
}

export function registerRegoGenerateTestSkeleton(server: McpServer, config: Config): void {
  const opa = new OpaCli(config);

  server.registerTool(
    'rego_generate_test_skeleton',
    {
      title: 'Generate Rego test skeleton',
      description:
        'Generate a `*_test.rego` skeleton from a policy. Parses the AST, finds each non-test rule, and emits one stub test per rule. Existing `test_*` and `todo_test_*` rules are skipped automatically -- only production rules get stubs. Every stub is a `todo_test_` rule, which `opa test` reports as skipped (and exits non-zero for) until a realistic input and the expected value are filled in and it is renamed `test_`: a placeholder input against a placeholder expectation would otherwise pass while testing nothing. The AST is walked to infer which `input.*` fields the policy accesses; the inferred shape is used as the placeholder `with input as {...}` in each stub (a long one is written once, as `todo_input`), so the developer only needs to fill in realistic values rather than guess the structure. A rule written with a ref head is tested by the document it builds: `users[name].role := ...` gets a stub for `users`. With `tableStyle: true`, each stub uses an `every tc in cases { ... }` loop so you can add multiple input/expected pairs without duplicating assertion code. The `inferredInputShape` field in the response shows the detected shape for reference.',
      inputSchema: RegoGenerateTestSkeletonInput,
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async ({ source, tableStyle, v0Compatible }, { signal }) => {
      return withToolEnvelope<RegoGenerateTestSkeletonOutput>(config, async () => {
        const result = await opa.parse({ source, v0Compatible }, signal);
        const subprocessFailure = mapSubprocessFailure(result, 'opa');
        if (subprocessFailure) return subprocessFailure;
        if (result.exitCode !== 0) {
          return err('INVALID_REGO', 'opa parse rejected the source.', {
            details: { stderr: result.stderr.trim() },
          });
        }

        const ast = parseAst(result.stdout);
        if (ast === undefined) {
          return err('UNKNOWN_ERROR', 'opa parse produced no parseable JSON.');
        }

        // One stub per rule, shaped by the first head that defines it.
        // Existing test rules get none.
        const stubs = new Map<string, RuleStub>();
        for (const rule of ast.rules ?? []) {
          const stub = ruleStubFromAst(rule);
          if (stub === undefined || stubs.has(stub.name)) continue;
          if (stub.name.startsWith('test_') || stub.name.startsWith('todo_test_')) continue;
          stubs.set(stub.name, stub);
        }

        if (stubs.size === 0) {
          return err('INVALID_INPUT', 'No testable rules found in the source -- nothing to test.');
        }

        // Infer input shape from AST ref accesses.
        const inputShape = inferInputShape(ast);

        const parts = packageParts(ast);
        const rules = [...stubs.values()];
        const testFile = tableStyle
          ? makeTableSkeleton(parts, rules, inputShape)
          : makeSkeleton(parts, rules, inputShape);

        return ok<RegoGenerateTestSkeletonOutput>({
          testFile,
          ruleNames: rules.map((r) => r.name),
          inferredInputShape: inputShape,
        });
      });
    },
  );
}
