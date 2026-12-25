import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import {
  baseConfig,
  callTool,
  fixturePath,
  makeServer,
  spawnFailure,
  spawnSuccess,
  spawnUnreachable,
} from './_helpers.js';

vi.mock('../../../src/lib/subprocess.js', () => ({
  runBinary: vi.fn(),
}));

import { runBinary } from '../../../src/lib/subprocess.js';

import { registerHelperTools } from '../../../src/tools/helpers/index.js';

const mockRun = vi.mocked(runBinary);

beforeEach(() => {
  mockRun.mockReset();
});

afterEach(() => {
  vi.restoreAllMocks();
});

// ─── the explain tools ─────────────────────────────────────────────────────

/** What OPA 1.23.3 answers to each question the explain tools ask about one policy. */
const captured = JSON.parse(readFileSync(fixturePath('traces', 'explain-authz.json'), 'utf8')) as {
  source: string;
  input: unknown;
  ast: string;
} & Record<'allow' | 'deny', { plain: string; trace: string; values: string }>;

type Question = 'plain' | 'trace' | 'ast' | 'values' | 'deps';

const questionOf = (args: string[]): Question => {
  if (args[0] === 'parse') return 'ast';
  if (args[0] === 'deps') return 'deps';
  if (args.includes('--format=pretty')) return 'trace';
  return args.at(-1)!.includes('q_rows') ? 'values' : 'plain';
};

/** Answer as OPA does for a rule of the captured policy, but for what is given in `instead`. */
function playOpa(
  rule: 'allow' | 'deny',
  instead: Partial<Record<Question, ReturnType<typeof spawnSuccess>>> = {},
): void {
  mockRun.mockImplementation((_binary, { args }) => {
    const question = questionOf(args);
    const usual =
      question === 'ast' ? captured.ast : question === 'deps' ? '{}' : captured[rule][question];
    return Promise.resolve(instead[question] ?? spawnSuccess(usual));
  });
}

/** The answers for a query that names no rule. */
const NO_SUCH_RULE = {
  plain: spawnSuccess('{}'),
  trace: spawnSuccess(
    'query:1    Enter data.authz.alow = _    {}\nquery:1    | Eval data.authz.alow = _    {}\n',
  ),
  deps: spawnSuccess(
    JSON.stringify({ virtual: [[{ value: 'data' }, { value: 'authz' }, { value: 'allow' }]] }),
  ),
};

const asked = (): Question[] => mockRun.mock.calls.map(([, { args }]) => questionOf(args));
const argsOf = (question: Question): string[] =>
  mockRun.mock.calls.map(([, { args }]) => args).find((args) => questionOf(args) === question)!;

describe('rego_explain_decision', () => {
  interface Decision {
    explanation?: string;
    hint?: string;
    result: unknown;
    errors?: Array<Record<string, unknown>>;
    rulesFired: string[];
    defaults?: string[];
    rulesEvaluated: string[];
    trace: string[];
    traceTruncated?: { shown: number; total: number };
    summary: Record<string, number>;
  }
  const decide = async (
    rule: 'allow' | 'deny',
    more: Record<string, unknown> = {},
    cap?: number,
  ) => {
    const server = makeServer();
    registerHelperTools(server, cap ? { ...baseConfig, maxResponseBytes: cap } : baseConfig);
    return callTool<Decision>(server, 'rego_explain_decision', {
      query: `data.authz.${rule}`,
      source: captured.source,
      input: captured.input,
      ...more,
    });
  };

  it('returns the result, the explanation and the way OPA went', async () => {
    playOpa('allow');
    const { data } = await decide('allow');
    expect(data?.result).toBe(false);
    expect(data?.explanation).toMatch(/^data\.authz\.allow is false, its default/);
    expect(data?.trace).toEqual([
      'query:1 Eval data.authz.allow',
      'line 5  | Enter data.authz.allow',
      'line 6  | | Fail is_editor',
      'line 13 | | | Enter data.authz.is_editor',
      'line 14 | | | | Eval some role in input.user.roles',
      'line 15 | | | | Fail role == "editor" (x2)  {role: "viewer"}',
      'line 11 | Enter data.authz.allow',
      'line 11 | | Fail input.user.name == "root"',
      'line 3  | Enter data.authz.allow (default)',
      'line 3  | | Exit data.authz.allow',
    ]);
    expect(data?.summary).toMatchObject({ enterEvents: 5, exitEvents: 2, failEvents: 4 });
  });

  it('does not count a default among the rules that fired', async () => {
    playOpa('allow');
    const { data } = await decide('allow');
    expect(data?.rulesFired).toEqual([]);
    expect(data?.defaults).toEqual(['data.authz.allow (line 3)']);
    expect(data?.rulesEvaluated).toEqual(['data.authz.allow', 'data.authz.is_editor']);
  });

  it('enters every definition: rule indexing would leave out the ones that explain a denial', async () => {
    playOpa('allow');
    await decide('allow');
    expect(argsOf('trace')).toEqual(
      expect.arrayContaining(['full', '--disable-indexing', '--disable-early-exit']),
    );
    expect(argsOf('plain')).not.toContain('--disable-indexing');
  });

  it('gives built-in errors without the stack OPA adds', async () => {
    playOpa('deny');
    const { data } = await decide('deny');
    expect(data?.errors).toHaveLength(1);
    expect(data?.errors?.[0]).toHaveProperty('message');
    expect(data?.errors?.[0]).not.toHaveProperty('stack_trace');
  });

  it('asks for built-in errors one way or the other, never both', async () => {
    playOpa('allow');
    await decide('allow', { strictBuiltinErrors: true });
    expect(argsOf('plain')).toContain('--strict-builtin-errors');
    expect(argsOf('plain')).not.toContain('--show-builtin-errors');
  });

  it('cuts the trace, not the answer, when the response is over the cap', async () => {
    playOpa('allow');
    const env = await decide('allow', {}, 1_100);
    expect(env.truncated).toBe(true);
    expect(env.data?.result).toBe(false);
    expect(env.data?.explanation).toMatch(/^data\.authz\.allow is false/);
    expect(env.data?.traceTruncated).toEqual({ shown: env.data?.trace.length, total: 10 });
  });

  it('propagates underlying eval errors', async () => {
    mockRun.mockResolvedValueOnce(spawnFailure(1, 'compile error'));
    expect((await decide('allow')).error?.code).toBe('EVAL_ERROR');
  });

  it('says that a rule does not exist rather than that it did not match', async () => {
    playOpa('allow', NO_SUCH_RULE);
    const { data } = await decide('allow', { query: 'data.authz.alow' });
    expect(data?.hint).toContain('Did you mean data.authz.allow?');
    expect(data?.explanation).toBeUndefined();
    expect(data?.rulesFired).toEqual([]);
  });

  it('still gives the result when there is no trace', async () => {
    playOpa('allow', { trace: spawnFailure(2, 'out of memory') });
    const { data } = await decide('allow');
    expect(data?.result).toBe(false);
    expect(data?.trace).toEqual([]);
    expect(data?.summary['totalEvents']).toBe(0);
  });
});

// ─── rego_generate_test_skeleton ───────────────────────────────────────────

// What it writes is tested on real policies in tests/integration/generate-test-skeleton.test.ts.

describe('rego_generate_test_skeleton', () => {
  const moduleOf = (...rules: object[]) =>
    spawnSuccess(
      JSON.stringify({
        package: {
          path: [
            { type: 'var', value: 'data' },
            { type: 'string', value: 'authz' },
          ],
        },
        rules,
      }),
    );
  const named = (name: string) => ({ head: { name, value: { type: 'boolean', value: true } } });
  const generate = (args: object = { source: 'package authz' }) => {
    const server = makeServer();
    registerHelperTools(server, baseConfig);
    return callTool<{ testFile: string; ruleNames: string[] }>(
      server,
      'rego_generate_test_skeleton',
      { ...args },
    );
  };

  it('maps a parse failure to INVALID_REGO, with the hint for pre-1.0 Rego', async () => {
    mockRun.mockResolvedValueOnce(
      spawnFailure(1, 'p.rego:3: rego_parse_error: `if` keyword is required before rule body'),
    );
    const env = await generate({ source: 'broken' });
    expect(env.error?.code).toBe('INVALID_REGO');
    expect(env.error?.hint).toMatch(/v0Compatible/);
  });

  it('reports output of opa parse that is not JSON, and a missing binary', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess('definitely not json'));
    expect((await generate()).error?.code).toBe('UNKNOWN_ERROR');
    mockRun.mockResolvedValueOnce(spawnUnreachable());
    expect((await generate()).error?.code).toBe('OPA_BINARY_NOT_FOUND');
  });

  it('reports a policy with nothing to test', async () => {
    mockRun.mockResolvedValueOnce(moduleOf());
    expect((await generate()).error?.code).toBe('INVALID_INPUT');
    mockRun.mockResolvedValueOnce(moduleOf(named('test_allow'), named('todo_test_deny')));
    expect((await generate()).error?.code).toBe('INVALID_INPUT');
    mockRun.mockResolvedValueOnce(moduleOf(named('enabled')));
    expect((await generate()).error?.hint).toBe('It only defines constants: enabled.');
  });

  it('does not run a policy that reaches the network, and says so', async () => {
    const call = {
      index: 0,
      terms: [
        {
          type: 'ref',
          value: ['http', 'send'].map((v, i) => ({ type: i ? 'string' : 'var', value: v })),
        },
        { type: 'object', value: [] },
      ],
    };
    mockRun
      .mockResolvedValueOnce(moduleOf({ ...named('allow'), body: [call] }))
      .mockResolvedValue(spawnSuccess(''));
    const env = await generate();
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    expect(env.data?.testFile).toContain('todo_test_allow');
    expect(env.warnings?.[0]).toMatch(/calls http\.send, so it was not run/);
    expect(mockRun.mock.calls.map(([, { args }]) => args[0])).toEqual(['parse', 'fmt']);
  });
});

// ─── rego_describe_policy ─────────────────────────────────────────────────

describe('rego_describe_policy', () => {
  // Heads as OPA 1.23.0 parses them: `a.b := 2` and `a.c := 3` both carry
  // name "a", and `users[name].role` carries no name at all.
  it('names a ref-head rule by its ref, up to the first variable', async () => {
    const ast = {
      package: { path: [{ value: 'data' }, { value: 't' }] },
      rules: [
        {
          head: {
            name: 'a',
            ref: [
              { type: 'var', value: 'a' },
              { type: 'string', value: 'b' },
            ],
          },
          body: [],
        },
        {
          head: {
            name: 'a',
            ref: [
              { type: 'var', value: 'a' },
              { type: 'string', value: 'c' },
            ],
          },
          body: [],
        },
        {
          head: {
            ref: [
              { type: 'var', value: 'users' },
              { type: 'var', value: 'name' },
              { type: 'string', value: 'role' },
            ],
          },
          body: [],
        },
        {
          head: {
            name: 'a',
            ref: [
              { type: 'var', value: 'a' },
              { type: 'string', value: 'b-c' },
            ],
          },
          body: [],
        },
      ],
    };
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify(ast)));
    const server = makeServer();
    registerHelperTools(server, baseConfig);
    const env = await callTool<{ rules: Array<{ name: string; clauseCount: number }> }>(
      server,
      'rego_describe_policy',
      { source: 'package t' },
    );
    expect(env.data?.rules.map((r) => r.name)).toEqual(['a.b', 'a.c', 'users', 'a["b-c"]']);
    expect(env.data?.rules.every((r) => r.clauseCount === 1)).toBe(true);
  });

  it('summarizes package, imports, and rules with annotations', async () => {
    const ast = {
      package: { path: [{ value: 'data' }, { value: 'rbac' }] },
      imports: [
        { path: { value: [{ value: 'rego' }, { value: 'v1' }] } },
        { path: { value: [{ value: 'data' }, { value: 'helpers' }] }, alias: 'h' },
      ],
      rules: [
        { head: { name: 'allow' }, default: true, body: [] },
        {
          head: { name: 'deny' },
          body: [{ a: 1 }, { a: 2 }],
          annotations: { title: 'Deny rule', description: 'denies things' },
        },
        { head: { name: 'deny' }, body: [{ a: 3 }] },
      ],
    };
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify(ast)));
    const server = makeServer();
    registerHelperTools(server, baseConfig);
    const env = await callTool<{
      package: string;
      imports: string[];
      ruleCount: number;
      rules: Array<{
        name: string;
        isDefault: boolean;
        clauseCount: number;
        bodyLength: number;
        annotations?: { title?: string };
      }>;
    }>(server, 'rego_describe_policy', { source: 'package rbac' });
    expect(env.ok).toBe(true);
    expect(env.data?.package).toBe('rbac');
    expect(env.data?.imports).toEqual(['rego.v1', 'data.helpers as h']);
    // `deny` appears twice - should be merged with bodyLength accumulated.
    expect(env.data?.ruleCount).toBe(2);
    const allow = env.data?.rules.find((r) => r.name === 'allow');
    const deny = env.data?.rules.find((r) => r.name === 'deny');
    expect(allow?.isDefault).toBe(true);
    expect(deny?.bodyLength).toBe(3); // 2 from first + 1 from second
    expect(deny?.clauseCount).toBe(2); // deny has two clauses -- no longer collapsed silently
    expect(deny?.annotations?.title).toBe('Deny rule');
  });

  it('handles policies with no rules', async () => {
    const ast = {
      package: { path: [{ value: 'data' }, { value: 'empty' }] },
      rules: [],
    };
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify(ast)));
    const server = makeServer();
    registerHelperTools(server, baseConfig);
    const env = await callTool<{ ruleCount: number; rules: unknown[] }>(
      server,
      'rego_describe_policy',
      { source: 'package empty' },
    );
    expect(env.data?.ruleCount).toBe(0);
    expect(env.data?.rules).toEqual([]);
  });

  it('maps parse failure to INVALID_REGO', async () => {
    mockRun.mockResolvedValueOnce(spawnFailure(1, 'parse error'));
    const server = makeServer();
    registerHelperTools(server, baseConfig);
    const env = await callTool(server, 'rego_describe_policy', { source: 'broken' });
    expect(env.error?.code).toBe('INVALID_REGO');
  });

  it('skips rules with no resolvable name', async () => {
    const ast = {
      package: { path: [{ value: 'data' }, { value: 'mixed' }] },
      rules: [
        { head: {} }, // unnamed, skipped
        { head: { name: 'real_rule' } },
      ],
    };
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify(ast)));
    const server = makeServer();
    registerHelperTools(server, baseConfig);
    const env = await callTool<{ rules: Array<{ name: string }> }>(server, 'rego_describe_policy', {
      source: 'package mixed',
    });
    expect(env.data?.rules.map((r) => r.name)).toEqual(['real_rule']);
  });

  it('handles undefined rule body when merging duplicates (defaults to 0)', async () => {
    const ast = {
      package: { path: [{ value: 'data' }, { value: 'd' }] },
      rules: [
        { head: { name: 'allow' }, body: [{ a: 1 }] },
        { head: { name: 'allow' } }, // no body field
      ],
    };
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify(ast)));
    const server = makeServer();
    registerHelperTools(server, baseConfig);
    const env = await callTool<{ rules: Array<{ bodyLength: number }> }>(
      server,
      'rego_describe_policy',
      { source: 'package d' },
    );
    expect(env.data?.rules[0]?.bodyLength).toBe(1);
  });

  it('returns UNKNOWN_ERROR when parse produces unparseable JSON', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess('garbage'));
    const server = makeServer();
    registerHelperTools(server, baseConfig);
    const env = await callTool(server, 'rego_describe_policy', { source: 'package x' });
    expect(env.error?.code).toBe('UNKNOWN_ERROR');
  });
});

// ─── rego_suggest_fix ─────────────────────────────────────────────────────

describe('rego_suggest_fix', () => {
  it('produces a high-confidence suggestion for rego_unsafe_var_error with a named var', async () => {
    const server = makeServer();
    registerHelperTools(server, baseConfig);
    const env = await callTool<{
      suggestions: Array<{ code: string; suggestion: string; confidence: string }>;
    }>(server, 'rego_suggest_fix', {
      diagnostics: [{ code: 'rego_unsafe_var_error', message: 'var x is unsafe' }],
    });
    expect(env.ok).toBe(true);
    expect(env.data?.suggestions).toHaveLength(1);
    expect(env.data?.suggestions[0]?.code).toBe('rego_unsafe_var_error');
    expect(env.data?.suggestions[0]?.confidence).toBe('high');
    expect(env.data?.suggestions[0]?.suggestion).toContain('`x`');
  });

  it('is not sure about a rego_parse_error it does not recognize', async () => {
    const server = makeServer();
    registerHelperTools(server, baseConfig);
    const env = await callTool<{
      suggestions: Array<{ confidence: string; suggestion: string }>;
    }>(server, 'rego_suggest_fix', {
      diagnostics: [{ code: 'rego_parse_error', message: 'unexpected token' }],
    });
    expect(env.data?.suggestions[0]?.confidence).toBe('low');
    // rego_format needs a module that parses.
    expect(env.data?.suggestions[0]?.suggestion).toMatch(/rego_format cannot repair it/);
  });

  it('takes rego_lint violations exactly as rego_lint returns them', async () => {
    // Regal 0.43 output for `allow if input.roles[_] != "banned"`: no code, no message.
    const violations = [
      {
        title: 'not-equals-in-loop',
        description: 'Use of != in loop',
        category: 'bugs',
        level: 'error',
        related_resources: [
          {
            description: 'documentation',
            ref: 'https://www.openpolicyagent.org/projects/regal/rules/bugs/not-equals-in-loop',
          },
        ],
        location: {
          file: '<inline>',
          row: 3,
          col: 25,
          text: 'allow if input.roles[_] != "banned"',
        },
      },
      {
        title: 'prefer-some-in-iteration',
        description: 'Prefer `some .. in` for iteration',
        category: 'style',
        level: 'error',
        related_resources: [
          {
            description: 'documentation',
            ref: 'https://www.openpolicyagent.org/projects/regal/rules/style/prefer-some-in-iteration',
          },
        ],
      },
    ];
    const server = makeServer();
    registerHelperTools(server, baseConfig);
    const env = await callTool<{
      suggestions: Array<{
        code: string;
        message: string;
        suggestion: string;
        confidence: string;
        docs?: string;
      }>;
    }>(server, 'rego_suggest_fix', { diagnostics: violations });
    expect(env.ok).toBe(true);
    const [bug, style] = env.data!.suggestions;
    expect(bug).toMatchObject({
      code: 'not-equals-in-loop',
      message: 'Use of != in loop',
      confidence: 'high',
    });
    expect(bug!.suggestion).toMatch(/not v in xs/);
    expect(bug!.docs).toMatch(/not-equals-in-loop$/);
    expect(style).toMatchObject({ code: 'prefer-some-in-iteration', confidence: 'medium' });
    expect(style!.suggestion).toMatch(/prefer-some-in-iteration/);
  });

  it('matches Regal violations by their title (used as the code)', async () => {
    const server = makeServer();
    registerHelperTools(server, baseConfig);
    const env = await callTool<{
      suggestions: Array<{ code: string; confidence: string; suggestion: string }>;
    }>(server, 'rego_suggest_fix', {
      diagnostics: [
        {
          code: '',
          message: 'print() call in rule body',
          title: 'print-or-trace-call',
          category: 'style',
        },
      ],
    });
    expect(env.data?.suggestions[0]?.code).toBe('print-or-trace-call');
    expect(env.data?.suggestions[0]?.confidence).toBe('high');
  });

  it('returns a low-confidence fallback for unrecognized codes', async () => {
    const server = makeServer();
    registerHelperTools(server, baseConfig);
    const env = await callTool<{
      suggestions: Array<{ confidence: string; suggestion: string }>;
    }>(server, 'rego_suggest_fix', {
      diagnostics: [{ code: 'rego_brand_new_error', message: 'something we have not seen' }],
    });
    expect(env.data?.suggestions[0]?.confidence).toBe('low');
    expect(env.data?.suggestions[0]?.suggestion).toMatch(/No automated suggestion/);
  });

  it('is not sure about a rego_type_error it does not recognize', async () => {
    const server = makeServer();
    registerHelperTools(server, baseConfig);
    const env = await callTool<{
      suggestions: Array<{ suggestion: string; confidence: string }>;
    }>(server, 'rego_suggest_fix', {
      diagnostics: [
        { code: 'rego_type_error', message: 'rego_type_error: cannot compare string and number' },
      ],
    });
    expect(env.data?.suggestions[0]?.confidence).toBe('low');
    expect(env.data?.suggestions[0]?.suggestion).toMatch(/Type mismatch/);
    // Suggestion should strip the `rego_type_error:` prefix from the message.
    expect(env.data?.suggestions[0]?.suggestion).not.toContain('rego_type_error:');
  });

  it('produces high-confidence suggestion for rego_recursion_error', async () => {
    const server = makeServer();
    registerHelperTools(server, baseConfig);
    const env = await callTool<{
      suggestions: Array<{ confidence: string; suggestion: string }>;
    }>(server, 'rego_suggest_fix', {
      diagnostics: [{ code: 'rego_recursion_error', message: 'recursion detected' }],
    });
    expect(env.data?.suggestions[0]?.confidence).toBe('high');
    expect(env.data?.suggestions[0]?.suggestion).toMatch(/cycle|recursion/i);
  });

  it('produces high-confidence suggestion for directory-package-mismatch (Regal)', async () => {
    const server = makeServer();
    registerHelperTools(server, baseConfig);
    const env = await callTool<{
      suggestions: Array<{ confidence: string; suggestion: string }>;
    }>(server, 'rego_suggest_fix', {
      diagnostics: [
        {
          code: 'directory-package-mismatch',
          message: 'package does not match path',
        },
      ],
    });
    expect(env.data?.suggestions[0]?.confidence).toBe('high');
    expect(env.data?.suggestions[0]?.suggestion).toMatch(/package/);
  });

  it('produces low-confidence suggestion for rego_compile_error (catch-all)', async () => {
    const server = makeServer();
    registerHelperTools(server, baseConfig);
    const env = await callTool<{
      suggestions: Array<{ confidence: string; suggestion: string }>;
    }>(server, 'rego_suggest_fix', {
      diagnostics: [{ code: 'rego_compile_error', message: 'unresolved import' }],
    });
    expect(env.data?.suggestions[0]?.confidence).toBe('low');
  });

  it('produces one suggestion per diagnostic and preserves order', async () => {
    const server = makeServer();
    registerHelperTools(server, baseConfig);
    const env = await callTool<{ suggestions: Array<{ code: string }> }>(
      server,
      'rego_suggest_fix',
      {
        diagnostics: [
          { code: 'rego_unsafe_var_error', message: 'var a is unsafe' },
          { code: 'rego_recursion_error', message: 'recursion detected' },
          { code: 'rego_compile_error', message: 'unknown' },
        ],
      },
    );
    expect(env.data?.suggestions).toHaveLength(3);
    expect(env.data?.suggestions.map((s) => s.code)).toEqual([
      'rego_unsafe_var_error',
      'rego_recursion_error',
      'rego_compile_error',
    ]);
  });
});

// ─── rego_explain_undefined ───────────────────────────────────────────────

describe('rego_explain_undefined', () => {
  interface Explained {
    summary: string;
    queryResult: string;
    value?: unknown;
    defaultValue?: unknown;
    builtinErrors?: Array<{ location: string; message: string }>;
    rulesFound: number;
    note?: string;
    rules: Array<{
      status: string;
      isDefault: boolean;
      source: string;
      location: { file: string; row: number };
      conditions: Array<{ text: string; result: string; failed?: number }>;
      blockingCondition: { text: string; row: number; why?: string; error?: string } | null;
      cause?: { rule?: string; at: string; condition?: string; why?: string };
    }>;
  }
  const explain = async (rule: string, more: Record<string, unknown> = {}) => {
    const server = makeServer();
    registerHelperTools(server, baseConfig);
    return callTool<Explained>(server, 'rego_explain_undefined', {
      query: `data.authz.${rule}`,
      source: captured.source,
      input: captured.input,
      ...more,
    });
  };

  it('answers in the first line and follows the condition into the helper rule', async () => {
    playOpa('allow');
    const { data } = await explain('allow');
    expect(data?.queryResult).toBe('default');
    expect(data?.value).toBe(false);
    expect(data?.defaultValue).toBe(false);
    expect(data?.rulesFound).toBe(2);
    expect(data?.summary.split('\n')).toEqual([
      'data.authz.allow is false, its default: none of its 2 definitions matched. Look at line 15 `role == "editor"` (2 of 2): role is "Editor", which differs from "editor" only in case or spaces; role is "viewer".',
      '- line 5 stopped at line 6, `is_editor`: is_editor has no value',
      '  - is_editor: line 15 `role == "editor"` (2 of 2): role is "Editor", which differs from "editor" only in case or spaces; role is "viewer"',
      '- line 11 stopped at `input.user.name == "root"`: input.user.name is "ann"',
    ]);
  });

  it('reports each definition with its conditions and the one at fault', async () => {
    playOpa('allow');
    const { data } = await explain('allow');
    const [fallback, editor, root] = data!.rules;
    expect(fallback).toMatchObject({ isDefault: true, status: 'fired', blockingCondition: null });
    expect(editor).toMatchObject({
      status: 'blocked',
      location: { file: '<inline>', row: 5 },
      blockingCondition: { text: 'is_editor', row: 6 },
      cause: { rule: 'data.authz.is_editor', at: 'line 15', condition: 'role == "editor"' },
    });
    expect(editor!.conditions.map((c) => c.result)).toEqual([
      'false',
      'unevaluable',
      'unevaluable',
    ]);
    expect(root!.blockingCondition).toMatchObject({ why: 'input.user.name is "ann"' });
  });

  it('puts a built-in error before the condition the healthy elements stopped at', async () => {
    playOpa('deny');
    const { data } = await explain('deny');
    expect(data?.queryResult).toBe('empty');
    expect(data?.value).toEqual([]);
    const [rule] = data!.rules;
    expect(rule!.blockingCondition).toMatchObject({ text: 'n := to_number(p)', row: 20 });
    expect(rule!.blockingCondition?.error).toMatch(/^to_number: .*22\/tcp/);
    expect(rule!.conditions[1]).toMatchObject({ result: 'true', failed: 1 });
    expect(data?.builtinErrors).toEqual([
      { location: 'line 20', message: expect.stringMatching(/^to_number: /) as string },
    ]);
    expect(data?.summary).toContain('also stopped at line 21 `n < 1024`: n is 8443');
  });

  it('takes four processes: the result, the trace, the module and the values', async () => {
    playOpa('allow');
    await explain('allow');
    expect(asked()).toEqual(['plain', 'trace', 'ast', 'values']);
    expect(argsOf('trace')).toEqual(
      expect.arrayContaining([
        'full',
        '--var-values',
        '--disable-indexing',
        '--disable-early-exit',
      ]),
    );
  });

  it('asks an OPA before 0.66 for the trace without the flag it does not have', async () => {
    playOpa('allow');
    const usual = mockRun.getMockImplementation()!;
    mockRun.mockImplementation((binary, options) =>
      options.args.includes('--var-values')
        ? Promise.resolve(spawnFailure(1, 'Error: unknown flag: --var-values\nUsage:'))
        : usual(binary, options),
    );
    const { data } = await explain('allow');
    expect(asked()).toEqual(['plain', 'trace', 'trace', 'ast', 'values']);
    expect(data?.summary).toMatch(/^data\.authz\.allow is false, its default/);
  });

  it('falls back to the values in the trace when the values query fails', async () => {
    playOpa('allow', { values: spawnFailure(2, 'no') });
    const { data } = await explain('allow');
    expect(data?.summary).toContain('`role == "editor"` (2 of 2): role is "viewer"');
  });

  it('says where a rule stopped from the counts when there is no trace', async () => {
    playOpa('allow', {
      trace: { ...spawnSuccess(''), exitCode: null as never, outputTruncated: true } as never,
      values: spawnFailure(2, 'no'),
    });
    const { data } = await explain('allow');
    expect(data?.queryResult).toBe('default');
    expect(data?.note).toMatch(/could not be traced/);
    const editor = data?.rules.find((r) => r.location.row === 5);
    expect(editor).toMatchObject({ source: 'counts', blockingCondition: { text: 'is_editor' } });
  });

  it('says that a rule does not exist rather than that it did not match', async () => {
    playOpa('allow', NO_SUCH_RULE);
    const { data } = await explain('alow');
    expect(data?.summary).toBe(
      'Nothing is defined at data.authz.alow. Did you mean data.authz.allow?',
    );
    expect(data).toMatchObject({ queryResult: 'undefined', rulesFound: 0, rules: [] });
  });

  it('gives up the breakdown before the summary when the response is over the cap', async () => {
    playOpa('allow');
    const server = makeServer();
    registerHelperTools(server, { ...baseConfig, maxResponseBytes: 1_200 });
    const env = await callTool<Explained>(server, 'rego_explain_undefined', {
      query: 'data.authz.allow',
      source: captured.source,
      input: captured.input,
    });
    expect(env.truncated).toBe(true);
    expect(env.data?.summary).toMatch(/^data\.authz\.allow is false, its default/);
    expect(env.data?.value).toBe(false);
    expect(env.data?.note).toMatch(/`rules` is cut for its size: \d of 3/);
  });

  it('says so when no policy was loaded', async () => {
    mockRun.mockResolvedValue(spawnSuccess('{}'));
    const { data } = await explain('allow', { source: undefined });
    expect(data).toMatchObject({ queryResult: 'undefined', rulesFound: 0 });
    expect(data?.note).toMatch(/No policy or data was loaded/);
  });

  it('parses only the modules the trace names, under their own paths', async () => {
    const dir = fixturePath('policies', 'valid');
    playOpa('allow', {
      trace: spawnSuccess(captured.allow.trace.replace(/^input\.rego:(\d+)/gm, 'rbac.rego:$1 ')),
    });
    const { data } = await explain('allow', { source: undefined, paths: [dir] });
    expect(asked().filter((q) => q === 'ast')).toHaveLength(1);
    expect(data?.rules[0]?.location.file).toBe(join(dir, 'rbac.rego'));
    expect(data?.summary).toContain('rbac.rego:15');
  });

  it('names the full rule when `data.` was left out of the query', async () => {
    playOpa('allow', {
      plain: spawnFailure(
        2,
        '',
        JSON.stringify({
          errors: [{ message: 'var authz is unsafe', code: 'rego_unsafe_var_error' }],
        }),
      ),
      deps: spawnSuccess(
        JSON.stringify({ virtual: [[{ value: 'data' }, { value: 'authz' }, { value: 'allow' }]] }),
      ),
    });
    const env = await explain('allow', { query: 'authz.allow' });
    expect(env.error).toMatchObject({ code: 'INVALID_REGO' });
    expect(env.error?.hint).toContain('try data.authz.allow');
  });

  it('returns EVAL_ERROR when the policy fails while it runs', async () => {
    const conflict = { errors: [{ code: 'eval_conflict_error', message: 'conflict' }] };
    mockRun.mockResolvedValueOnce(spawnFailure(2, '', JSON.stringify(conflict)));
    const env = await explain('allow');
    expect(env.error?.code).toBe('EVAL_ERROR');
    expect(env.error?.hint).toMatch(/failed while it ran/);
  });

  it.each([
    ['the first evaluation', 'plain'],
    ['parsing a module', 'ast'],
  ] as const)('reports a missing binary at %s by its code', async (_when, question) => {
    playOpa('allow', { [question]: spawnUnreachable() as never });
    expect((await explain('allow')).error?.code).toBe('OPA_BINARY_NOT_FOUND');
  });

  it('returns PATH_NOT_ALLOWED when paths fall outside allowedPaths', async () => {
    const outside = process.platform === 'win32' ? 'C:\\Windows\\x.rego' : '/etc/x.rego';
    const env = await explain('allow', { source: undefined, paths: [outside] });
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
  });

  it('passes the validated inputPath to opa, not the argument as written', async () => {
    playOpa('allow');
    const file = fixturePath('inputs', 'rbac.json');
    await explain('allow', { input: undefined, inputPath: join(file, '..', '.', 'rbac.json') });
    for (const question of ['plain', 'trace', 'values'] as const) {
      const args = argsOf(question);
      expect(args[args.indexOf('--input') + 1], question).toBe(file);
    }
  });
});
