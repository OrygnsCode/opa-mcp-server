import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import {
  baseConfig,
  callTool,
  fixturePath,
  getToolHandler,
  makeServer,
  resolvedArgs,
  spawnFailure,
  spawnSuccess,
  spawnTimedOut,
  spawnUnreachable,
} from './_helpers.js';

vi.mock('../../../src/lib/subprocess.js', () => ({
  runBinary: vi.fn(),
}));

import { runBinary } from '../../../src/lib/subprocess.js';

import { registerEvaluationTools } from '../../../src/tools/evaluation/index.js';
import { registerHelperTools } from '../../../src/tools/helpers/index.js';

const mockRun = vi.mocked(runBinary);

const validRegoPath = () => fixturePath('policies', 'valid', 'rbac.rego');
const validInputPath = () => fixturePath('inputs', 'rbac.json');

const evalSuccessStdout = (overrides: Record<string, unknown> = {}): string =>
  JSON.stringify({
    result: [{ expressions: [{ value: true, text: 'data.rbac.allow' }] }],
    ...overrides,
  });

beforeEach(() => {
  mockRun.mockReset();
  // A run beyond the ones a test sets up, such as the look for a mistyped rule
  // name or for the traces of failing tests, finds nothing.
  mockRun.mockResolvedValue(spawnFailure(1));
});

afterEach(() => {
  vi.restoreAllMocks();
});

// ─── rego_eval (the bread-and-butter case) ────────────────────────────────

describe('rego_eval', () => {
  it('evaluates against fixture paths and returns the parsed result', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(evalSuccessStdout()));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool<{ result?: unknown[] }>(server, 'rego_eval', {
      query: 'data.rbac.allow',
      paths: [validRegoPath()],
    });
    expect(env.ok).toBe(true);
    expect(env.data?.result).toBeDefined();
    const args = mockRun.mock.calls[0]![1].args;
    expect(args[0]).toBe('eval');
    expect(args).toContain('--data');
    expect(args).toContain(validRegoPath());
    expect(args[args.length - 1]).toBe('data.rbac.allow');
  });

  it('writes inline source to a temp file and adds it to --data', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(evalSuccessStdout()));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'rego_eval', {
      query: 'data.x.allow',
      source: 'package x\nimport rego.v1\nallow := true',
    });
    expect(env.ok).toBe(true);
    const args = mockRun.mock.calls[0]![1].args;
    const dataIdx = args.indexOf('--data');
    expect(dataIdx).toBeGreaterThan(-1);
    expect(args[dataIdx + 1]).toMatch(/orygn-opa-mcp-[^/\\]+[/\\]input\.rego$/);
  });

  it('pipes inline input via --stdin-input', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(evalSuccessStdout()));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    await callTool(server, 'rego_eval', {
      query: 'input.user',
      paths: [validRegoPath()],
      input: { user: 'alice' },
    });
    const opts = mockRun.mock.calls[0]![1];
    expect(opts.args).toContain('--stdin-input');
    expect(opts.stdin).toBe('{"user":"alice"}');
  });

  it('parses a JSON string passed as input (LLM serialization mistake)', async () => {
    // LLMs often pass JSON as a string: input: '{"user":"alice"}' instead of
    // input: {user: "alice"}. coerceJsonArg in opa-cli repairs it, so OPA gets
    // an object on stdin.
    mockRun.mockResolvedValueOnce(spawnSuccess(evalSuccessStdout()));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    await callTool(server, 'rego_eval', {
      query: 'input.user',
      paths: [validRegoPath()],
      input: '{"user":"alice"}',
    });
    const opts = mockRun.mock.calls[0]![1];
    expect(opts.args).toContain('--stdin-input');
    expect(opts.stdin).toBe('{"user":"alice"}');
  });

  // "42" is the string "42", not the number 42, and '"alice"' is a string
  // holding quotes, not alice. Parsing every string input retyped scalars and
  // unwrapped quoted strings, and a policy comparing input to a string saw
  // something else.
  it.each([
    ['42', '"42"'],
    ['true', '"true"'],
    ['null', '"null"'],
    ['"alice"', '"\\"alice\\""'],
  ])('keeps the string input %j as a string on stdin', async (given, stdin) => {
    mockRun.mockResolvedValueOnce(spawnSuccess(evalSuccessStdout()));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    await callTool(server, 'rego_eval', { query: 'input', paths: [validRegoPath()], input: given });
    const opts = mockRun.mock.calls[0]![1];
    expect(opts.stdin).toBe(stdin);
  });

  it('hides the inline temp path in an eval failure', async () => {
    const tempFile = '/tmp/orygn-opa-mcp-xyz789/input.rego';
    mockRun.mockResolvedValueOnce(
      spawnFailure(1, `1 error occurred: ${tempFile}:3: rego_parse_error: unexpected token`),
    );
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'rego_eval', {
      query: 'data.x',
      source: 'package x\nbroken',
    });
    expect(env.ok).toBe(false);
    const text = JSON.stringify(env.error?.details);
    expect(text).not.toContain('orygn-opa-mcp-');
    expect(text).toContain('<inline>');
  });

  it('passes a non-JSON string input through as-is', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(evalSuccessStdout()));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    await callTool(server, 'rego_eval', {
      query: 'input',
      paths: [validRegoPath()],
      input: 'plain string',
    });
    const opts = mockRun.mock.calls[0]![1];
    expect(opts.stdin).toBe('"plain string"');
  });

  it('uses --input flag when inputPath is provided', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(evalSuccessStdout()));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    await callTool(server, 'rego_eval', {
      query: 'data.rbac.allow',
      paths: [validRegoPath()],
      inputPath: validInputPath(),
    });
    const opts = mockRun.mock.calls[0]![1];
    expect(opts.args).toContain('--input');
    expect(opts.args).toContain(validInputPath());
    expect(opts.args).not.toContain('--stdin-input');
  });

  it('runs a query with no policy loaded', async () => {
    mockRun.mockResolvedValueOnce(
      spawnSuccess(JSON.stringify({ result: [{ expressions: [{ value: 2, text: '1 + 1' }] }] })),
    );
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool<{ result?: unknown[]; hint?: string }>(server, 'rego_eval', {
      query: '1 + 1',
    });
    expect(env.ok).toBe(true);
    expect(env.data?.hint).toBeUndefined();
    const args = mockRun.mock.calls[0]![1].args;
    expect(args).not.toContain('--data');
    expect(args[args.length - 1]).toBe('1 + 1');
  });

  it('says whether the result is defined and returns what print() wrote', async () => {
    // opa sends print() output to stderr; the query was undefined for this input.
    mockRun.mockResolvedValueOnce(spawnSuccess('{}', 'x is 2\n'));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool<{ defined?: boolean; printed?: string[] }>(server, 'rego_eval', {
      query: 'data.rbac.allow',
      paths: [validRegoPath()],
      input: { x: 2 },
    });
    expect(env.ok).toBe(true);
    expect(env.data?.defined).toBe(false);
    expect(env.data?.printed).toEqual(['x is 2']);

    mockRun.mockResolvedValueOnce(
      spawnSuccess(JSON.stringify({ result: [{ expressions: [{ value: false }] }] })),
    );
    const decided = await callTool<{ defined?: boolean; printed?: string[] }>(server, 'rego_eval', {
      query: 'data.rbac.allow',
      paths: [validRegoPath()],
    });
    // false is a value; only an empty result is undefined.
    expect(decided.data?.defined).toBe(true);
    expect(decided.data?.printed).toBeUndefined();
  });

  it('says so when a data query comes back undefined with nothing loaded', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess('{}'));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool<{ hint?: string }>(server, 'rego_eval', { query: 'data.x.allow' });
    expect(env.ok).toBe(true);
    expect(env.data?.hint).toMatch(/No policy or data was loaded/);
  });

  it('gives no such hint for a field of input that happens to be called data', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess('{}'));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool<{ hint?: string }>(server, 'rego_eval', {
      query: 'input.data.x',
      input: {},
    });
    expect(env.data?.hint).toBeUndefined();
  });

  it('gives no such hint when a policy was loaded', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess('{}'));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool<{ hint?: string }>(server, 'rego_eval', {
      query: 'data.x.allow',
      paths: [validRegoPath()],
    });
    expect(env.data?.hint).toBeUndefined();
  });

  it('passes --v0-compatible when v0Compatible is true', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(evalSuccessStdout()));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    await callTool(server, 'rego_eval', {
      query: 'data.rbac.allow',
      paths: [validRegoPath()],
      v0Compatible: true,
    });
    expect(mockRun.mock.calls[0]![1].args).toContain('--v0-compatible');
  });

  it('does not emit --v0-compatible when omitted', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(evalSuccessStdout()));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    await callTool(server, 'rego_eval', { query: 'data.rbac.allow', paths: [validRegoPath()] });
    expect(mockRun.mock.calls[0]![1].args).not.toContain('--v0-compatible');
  });

  it('rejects calls with both input and inputPath', async () => {
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'rego_eval', {
      query: 'data.x',
      paths: [validRegoPath()],
      input: { a: 1 },
      inputPath: validInputPath(),
    });
    expect(env.error?.code).toBe('INVALID_INPUT');
  });

  it('rejects paths outside allowed roots', async () => {
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'rego_eval', {
      query: 'data.x',
      paths: ['/outside/p.rego'],
    });
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
  });

  it('rejects inputPath outside allowed roots', async () => {
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'rego_eval', {
      query: 'data.x',
      paths: [validRegoPath()],
      inputPath: '/outside/i.json',
    });
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
  });

  it('maps a non-zero opa exit to EVAL_ERROR', async () => {
    mockRun.mockResolvedValueOnce(
      spawnFailure(1, 'eval failed', JSON.stringify({ errors: [{ message: 'unexpected' }] })),
    );
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'rego_eval', {
      query: 'data.x',
      paths: [validRegoPath()],
    });
    expect(env.error?.code).toBe('EVAL_ERROR');
  });

  it('maps a missing binary to OPA_BINARY_NOT_FOUND', async () => {
    mockRun.mockResolvedValueOnce(spawnUnreachable());
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'rego_eval', {
      query: 'data.x',
      paths: [validRegoPath()],
    });
    expect(env.error?.code).toBe('OPA_BINARY_NOT_FOUND');
  });
});

// ─── rego_eval with `inputs` ──────────────────────────────────────────────

describe('rego_eval batch', () => {
  interface BatchOut {
    batch: Array<{
      index: number;
      defined?: boolean;
      result?: unknown[];
      partial?: unknown;
      error?: { code: string };
    }>;
    errorCount: number;
    hint?: string;
  }

  const resultFor = (value: unknown) =>
    JSON.stringify({ result: [{ expressions: [{ value, text: 'data.rbac.allow' }] }] });

  it('evaluates each input in its own opa eval and keeps them in order', async () => {
    // Answer by the input piped in, not by call order: the batch runs in parallel.
    mockRun.mockImplementation((_bin, opts) => {
      const input = JSON.parse(opts.stdin!) as { user: string };
      return Promise.resolve(
        spawnSuccess(input.user === 'none' ? '{}' : resultFor(input.user === 'alice')),
      );
    });
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool<BatchOut>(server, 'rego_eval', {
      query: 'data.rbac.allow',
      paths: [validRegoPath()],
      inputs: [{ user: 'alice' }, { user: 'bob' }, { user: 'none' }],
    });
    expect(env.ok).toBe(true);
    expect(mockRun).toHaveBeenCalledTimes(3);
    expect(env.data?.batch.map((e) => e.index)).toEqual([0, 1, 2]);
    expect(env.data?.batch[0]!.result).toEqual(JSON.parse(resultFor(true)).result);
    expect(env.data?.batch[1]!.result).toEqual(JSON.parse(resultFor(false)).result);
    // Undefined for that input: an empty result rather than a missing one.
    expect(env.data?.batch[2]!.result).toEqual([]);
    expect(env.data?.batch.map((e) => e.defined)).toEqual([true, true, false]);
    expect(env.data?.errorCount).toBe(0);
    for (const call of mockRun.mock.calls) {
      expect(call[1].args).toContain('--stdin-input');
      expect(call[1].args).toContain(validRegoPath());
    }
  });

  it('reports a failing input in its own entry and still runs the rest', async () => {
    mockRun.mockImplementation((_bin, opts) => {
      const input = JSON.parse(opts.stdin!) as { user: string };
      return Promise.resolve(
        input.user === 'bad'
          ? spawnFailure(
              2,
              '',
              JSON.stringify({ errors: [{ message: 'conflict', code: 'eval_conflict_error' }] }),
            )
          : spawnSuccess(resultFor(true)),
      );
    });
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool<BatchOut>(server, 'rego_eval', {
      query: 'data.rbac.allow',
      paths: [validRegoPath()],
      inputs: [{ user: 'a' }, { user: 'bad' }, { user: 'c' }],
    });
    expect(env.ok).toBe(true);
    expect(env.data?.errorCount).toBe(1);
    expect(env.data?.batch[1]!.error?.code).toBe('EVAL_ERROR');
    expect(env.data?.batch[0]!.result).toBeDefined();
    expect(env.data?.batch[2]!.result).toBeDefined();
  });

  it('fails the whole call once when the data does not load, whatever the input', async () => {
    // opa gives a data file that does not parse no error code at all.
    mockRun.mockResolvedValue(
      spawnFailure(
        1,
        '',
        JSON.stringify({ errors: [{ message: "bad.json: invalid character 'b'" }] }),
      ),
    );
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'rego_eval', {
      query: 'data.rbac.allow',
      paths: [validRegoPath()],
      inputs: Array.from({ length: 10 }, (_, i) => ({ i })),
    });
    expect(env.error?.code).toBe('EVAL_ERROR');
    expect(mockRun.mock.calls.length).toBeLessThan(10);
  });

  it('refuses partial evaluation of each input with nothing named unknown', async () => {
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'rego_eval', {
      query: 'data.rbac.allow',
      paths: [validRegoPath()],
      partial: true,
      inputs: [{ role: 'viewer' }, { role: 'admin' }],
    });
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(env.error?.hint).toMatch(/unknowns/);
    expect(mockRun).not.toHaveBeenCalled();

    // Naming the whole of `input` is the same thing spelled out.
    const spelled = await callTool(server, 'rego_eval', {
      query: 'data.rbac.allow',
      paths: [validRegoPath()],
      partial: true,
      unknowns: ['input'],
      inputs: [{ role: 'viewer' }, { role: 'admin' }],
    });
    expect(spelled.error?.code).toBe('INVALID_INPUT');
    expect(mockRun).not.toHaveBeenCalled();
  });

  it('fails the whole call when the binary is missing', async () => {
    mockRun.mockResolvedValue(spawnUnreachable());
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'rego_eval', {
      query: 'data.rbac.allow',
      paths: [validRegoPath()],
      inputs: Array.from({ length: 10 }, (_, i) => ({ i })),
    });
    expect(env.error?.code).toBe('OPA_BINARY_NOT_FOUND');
    // The workers stop at the first such failure instead of trying every input.
    expect(mockRun.mock.calls.length).toBeLessThan(10);
  });

  it('rejects `inputs` alongside `input` or `inputPath`', async () => {
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    for (const extra of [{ input: { a: 1 } }, { inputPath: validInputPath() }]) {
      const env = await callTool(server, 'rego_eval', {
        query: 'data.rbac.allow',
        paths: [validRegoPath()],
        inputs: [{ a: 2 }],
        ...extra,
      });
      expect(env.error?.code).toBe('INVALID_INPUT');
    }
    expect(mockRun).not.toHaveBeenCalled();
  });

  it('rejects more than 50 inputs', async () => {
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'rego_eval', {
      query: 'data.rbac.allow',
      paths: [validRegoPath()],
      inputs: Array.from({ length: 51 }, (_, i) => ({ i })),
    });
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(mockRun).not.toHaveBeenCalled();
  });

  it('carries the nothing-loaded hint through a batch', async () => {
    mockRun.mockResolvedValue(spawnSuccess('{}'));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool<BatchOut>(server, 'rego_eval', {
      query: 'data.x.allow',
      inputs: [{}, {}],
    });
    expect(env.data?.hint).toMatch(/No policy or data was loaded/);
  });

  it('keeps the residual of a partial evaluation for each input', async () => {
    const residual = { queries: [[{ index: 0, terms: [] }]] };
    mockRun.mockResolvedValue(spawnSuccess(JSON.stringify({ partial: residual })));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool<BatchOut>(server, 'rego_eval', {
      query: 'data.rbac.allow',
      paths: [validRegoPath()],
      partial: true,
      unknowns: ['input.role'],
      inputs: [{ user: 'a' }, { user: 'b' }],
    });
    expect(env.data?.batch.map((e) => e.partial)).toEqual([residual, residual]);
    expect(env.data?.batch.every((e) => e.result === undefined)).toBe(true);
  });

  it('stops at a policy that does not compile, since no input can fix that', async () => {
    mockRun.mockResolvedValue(
      spawnFailure(
        1,
        '',
        JSON.stringify({ errors: [{ code: 'rego_parse_error', message: 'unexpected eof' }] }),
      ),
    );
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'rego_eval', {
      query: 'data.rbac.allow',
      source: 'package p\nallow if {',
      inputs: Array.from({ length: 12 }, (_, i) => ({ i })),
    });
    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('INVALID_REGO');
    expect(mockRun.mock.calls.length).toBeLessThan(12);
  });

  it('reports a v0 policy as INVALID_REGO with the v0 hint, a runtime error as EVAL_ERROR', async () => {
    mockRun.mockResolvedValueOnce(
      spawnFailure(
        1,
        '',
        JSON.stringify({
          errors: [
            { code: 'rego_parse_error', message: '`if` keyword is required before rule body' },
          ],
        }),
      ),
    );
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const v0 = await callTool(server, 'rego_eval', {
      query: 'data.p.allow',
      source: 'package p\n\nallow {\n\ttrue\n}\n',
    });
    expect(v0.error?.code).toBe('INVALID_REGO');
    expect(v0.error?.hint).toMatch(/v0Compatible: true.*rego_migrate_v1/);

    mockRun.mockResolvedValueOnce(
      spawnFailure(
        1,
        '',
        JSON.stringify({
          errors: [
            {
              code: 'eval_conflict_error',
              message: 'complete rules must not produce multiple outputs',
            },
          ],
        }),
      ),
    );
    const runtime = await callTool(server, 'rego_eval', {
      query: 'data.p.allow',
      source: 'package p',
    });
    expect(runtime.error?.code).toBe('EVAL_ERROR');
    expect(runtime.error?.hint).toBeUndefined();
  });

  it('starts no more inputs after a timeout, and keeps the results it has', async () => {
    mockRun.mockImplementation((_bin, opts) => {
      const input = JSON.parse(opts.stdin!) as { i: number };
      return Promise.resolve(input.i === 1 ? spawnTimedOut() : spawnSuccess(resultFor(true)));
    });
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool<{
      batch: Array<{ result?: unknown[]; error?: { code: string; message: string } }>;
      errorCount: number;
    }>(server, 'rego_eval', {
      query: 'data.rbac.allow',
      paths: [validRegoPath()],
      inputs: Array.from({ length: 12 }, (_, i) => ({ i })),
    });

    expect(env.ok).toBe(true);
    const batch = env.data!.batch;
    expect(batch).toHaveLength(12);
    expect(batch[0]?.result).toBeDefined();
    expect(batch[1]?.error?.code).toBe('TIMEOUT');
    const notRun = batch.filter((e) => e.error?.code === 'NOT_EVALUATED');
    expect(notRun.length).toBeGreaterThan(0);
    expect(notRun[0]?.error?.message).toBe(
      'Not evaluated: the batch stopped when input 1 timed out.',
    );
    expect(mockRun.mock.calls.length).toBe(12 - notRun.length);
    expect(env.data!.errorCount).toBe(1 + notRun.length);
  });

  it("keeps a failing input's hint in its entry", async () => {
    mockRun.mockImplementation((_bin, opts) => {
      const input = JSON.parse(opts.stdin!) as { big?: boolean };
      return Promise.resolve(
        input.big
          ? { ...spawnSuccess(''), exitCode: null, outputTruncated: true }
          : spawnSuccess(resultFor(true)),
      );
    });
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool<{
      batch: Array<{ error?: { code: string; hint?: string } }>;
    }>(server, 'rego_eval', {
      query: 'data.rbac.allow',
      paths: [validRegoPath()],
      inputs: [{}, { big: true }],
    });
    expect(env.data?.batch[1]?.error?.code).toBe('OUTPUT_TOO_LARGE');
    expect(env.data?.batch[1]?.error?.hint).toBeDefined();
  });

  it('ends the call when a worker throws, instead of leaving others running', async () => {
    mockRun.mockRejectedValue(new Error('spawn exploded'));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'rego_eval', {
      query: 'data.rbac.allow',
      paths: [validRegoPath()],
      inputs: Array.from({ length: 12 }, (_, i) => ({ i })),
    });
    expect(env.error?.code).toBe('UNKNOWN_ERROR');
    expect(env.error?.message).toBe('spawn exploded');
    expect(mockRun.mock.calls.length).toBeLessThan(12);
  });
});

describe('exact numbers', () => {
  const call = async (tool: string, args: Record<string, unknown>) => {
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const signal = new AbortController().signal;
    const handler = getToolHandler(server, tool);
    const result = await handler(args, { mcpReq: { id: 0, signal } });
    // Read as text: JSON.parse would round what is being checked.
    return result.content[0]!.text;
  };

  it('returns a number too large for a double as opa printed it', async () => {
    mockRun.mockResolvedValue(
      spawnSuccess('{"result":[{"expressions":[{"value":1704067200123456789}]}]}'),
    );
    expect(await call('rego_eval', { query: 'x' })).toContain('"value":1704067200123456789}');
    expect(await call('rego_eval', { query: 'x', inputs: [{}] })).toContain('1704067200123456789}');
  });

  it('keeps one in a trace, a conflict and an exec result', async () => {
    mockRun.mockResolvedValueOnce(
      spawnSuccess('{"explanation":[{"Node":{"type":"number","value":9007199254740993}}]}'),
    );
    expect(await call('rego_eval_with_explain', { query: 'x' })).toContain('9007199254740993');
    mockRun.mockResolvedValueOnce(
      spawnFailure(2, '', '{"errors":[{"code":"eval_x","details":{"n":9007199254740993}}]}'),
    );
    expect(await call('rego_eval', { query: 'x' })).toContain('"n":9007199254740993');
    mockRun.mockResolvedValueOnce(
      spawnSuccess('{"result":[{"path":"/w/a.json","result":9007199254740993}]}'),
    );
    expect(await call('opa_exec', { inputPaths: [validInputPath()], decision: 'a/b' })).toContain(
      '"result":9007199254740993',
    );
  });

  it('says when an input value may have been rounded before it arrived', async () => {
    mockRun.mockResolvedValue(spawnSuccess(evalSuccessStdout()));
    const id = 9007199254740992;
    expect(await call('rego_eval', { query: 'x', input: { user: { id } } })).toMatch(
      /`input\.user\.id` arrived as 9007199254740992/,
    );
    expect(await call('rego_eval', { query: 'x', inputs: [{}, [id]] })).toMatch(
      /`inputs\[1\]\[0\]` arrived/,
    );
    expect(await call('rego_eval', { query: 'x', input: `{"id":${id}}` })).not.toMatch(/arrived/);
  });
});

describe('a query that names no rule', () => {
  const deps = (...rules: string[]) =>
    spawnSuccess(
      JSON.stringify({
        virtual: rules.map((r) => r.split('.').map((value) => ({ type: 'string', value }))),
      }),
    );
  const run = async (args: Record<string, unknown>, tool = 'rego_eval') => {
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    return callTool<{ hint?: string }>(server, tool, args);
  };
  const source = 'package authz\nallow if not input.banned';

  it('says so, for one input and for a batch in which nothing is defined', async () => {
    mockRun
      .mockResolvedValueOnce(spawnSuccess('{}'))
      .mockResolvedValueOnce(deps('data.authz.allow'));
    expect((await run({ query: 'data.authz.alow', source })).data?.hint).toMatch(
      /Did you mean data\.authz\.allow/,
    );
    mockRun
      .mockResolvedValueOnce(spawnSuccess('{}'))
      .mockResolvedValueOnce(spawnSuccess('{}'))
      .mockResolvedValueOnce(deps('data.authz.allow'));
    const env = await run({ query: 'data.main.allow', source, inputs: [{}, { banned: true }] });
    expect(env.data?.hint).toMatch(/Nothing is defined at data\.main\.allow/);
    // Before the entries, where it cannot be missed.
    expect(Object.keys(env.data!)[0]).toBe('hint');
  });

  it('asks opa nothing more when some input has a value', async () => {
    mockRun
      .mockResolvedValueOnce(spawnSuccess('{}'))
      .mockResolvedValueOnce(spawnSuccess(evalSuccessStdout()));
    const env = await run({ query: 'data.authz.allow', source, inputs: [{ banned: true }, {}] });
    expect(env.data?.hint).toBeUndefined();
    expect(mockRun).toHaveBeenCalledTimes(2);
  });

  it('gives the full name for a rule asked for without `data.`', async () => {
    const unsafe = JSON.stringify({
      errors: [{ code: 'rego_unsafe_var_error', message: 'var authz is unsafe' }],
    });
    for (const tool of ['rego_eval', 'rego_bench', 'rego_compile_query']) {
      mockRun.mockReset();
      mockRun.mockImplementation((_binary, { args }) =>
        Promise.resolve(
          args[0] === 'deps' ? deps('data.authz.allow') : spawnFailure(2, '', unsafe),
        ),
      );
      const env = await run({ query: 'authz.allow', paths: [validRegoPath()] }, tool);
      expect(env.error?.code, tool).toBe('INVALID_REGO');
      expect(env.error?.hint, tool).toContain('try data.authz.allow');
    }
  });
});

describe('a file path in place of its content', () => {
  const run = async (args: Record<string, unknown>, tool = 'rego_eval') => {
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    return callTool(server, tool, args);
  };

  it.each([
    ['input', { input: 'configs/input.json' }],
    ['input', { input: ' request.YAML ' }],
    ['input', { input: fixturePath('policies') }],
    ['inputs[1]', { inputs: [{}, validInputPath()] }],
  ])('is refused as `%s`', async (name, args) => {
    const env = await run({ query: 'data.x.allow', ...args });
    expect(env.error).toMatchObject({
      code: 'INVALID_INPUT',
      message: expect.stringContaining(`\`${name}\``),
      hint: expect.stringContaining('`inputPath`'),
    });
    expect(mockRun).not.toHaveBeenCalled();
  });

  it('is refused as a policy or a test module', async () => {
    const path = validRegoPath();
    expect((await run({ query: 'data.x', source: path })).error?.hint).toContain('`paths`');
    expect((await run({ source: path }, 'rego_test')).error?.code).toBe('INVALID_INPUT');
    const env = await run({ source: 'package x', tests: 'x_test.rego' }, 'rego_test');
    expect(env.error?.message).toContain('`tests`');
    expect(mockRun).not.toHaveBeenCalled();
  });

  it('leaves any other text alone, a path outside the allowed folders included', async () => {
    mockRun.mockResolvedValue(spawnSuccess(evalSuccessStdout()));
    for (const input of ['alice', '/api/v1/users', '../../secrets', 'a.b', '{"file":"a.json"}']) {
      expect((await run({ query: 'x', input })).ok, input).toBe(true);
    }
  });
});

describe('failures at evaluation', () => {
  const failing = async (stdout: object, stderr = '') => {
    mockRun.mockResolvedValueOnce(spawnFailure(2, stderr, JSON.stringify(stdout)));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    return callTool(server, 'rego_eval', { query: 'data.x', paths: [validRegoPath()] });
  };

  it('returns what the policy printed before it failed', async () => {
    const errors = [{ code: 'eval_conflict_error', message: 'conflict' }];
    const env = await failing({ errors }, 'dbg {"a": true}\n');
    expect(env.error?.details).toEqual({ errors, printed: ['dbg {"a": true}'] });
  });

  it('says how to leave out the fixtures that conflict', async () => {
    const env = await failing({ errors: [{ message: 'good.json: merge error: conflicting' }] });
    expect(env.error).toMatchObject({
      code: 'EVAL_ERROR',
      hint: expect.stringMatching(/`ignore`.*`bundle`/),
    });
  });
});

describe('an input file with more documents than opa reads', () => {
  let dir: string;
  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'orygn-docs-'));
  });
  afterEach(() => rm(dir, { recursive: true, force: true }));

  it.each([
    ['rego_eval', evalSuccessStdout()],
    ['rego_bench', JSON.stringify({ N: 1, T: 1 })],
    ['rego_compile_query', '# Query 1\ninput.x\n'],
  ])('is said to be one by %s', async (tool, stdout) => {
    const file = join(dir, 'all.yaml');
    await writeFile(file, 'kind: Service\n---\nkind: Pod\n');
    mockRun.mockResolvedValue(spawnSuccess(stdout));
    const server = makeServer();
    registerEvaluationTools(server, { ...baseConfig, allowedPaths: [dir] });
    const args = {
      query: 'x',
      inputPath: file,
      ...(tool === 'rego_compile_query' ? { unknowns: ['data.y'] } : {}),
    };
    const env = await callTool<{ hint?: string }>(server, tool, args);
    expect(env.data?.hint).toMatch(/all\.yaml holds 2 YAML documents.*conftest_test/);
    await writeFile(file, '---\nkind: Service\n');
    expect((await callTool<{ hint?: string }>(server, tool, args)).data?.hint).toBeUndefined();
  });
});

describe('eval results over the response cap', () => {
  const run = async (args: Record<string, unknown>, tool = 'rego_eval') => {
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    return callTool<Record<string, unknown>>(server, tool, { query: 'x', ...args });
  };
  const huge = 'x'.repeat(120_000);

  it('drops only the entry of a batch that is too large', async () => {
    mockRun.mockImplementation((_binary, { stdin }) =>
      Promise.resolve(
        spawnSuccess(
          evalSuccessStdout({
            result: [{ expressions: [{ value: stdin === '{"n":1}' ? huge : 'small' }] }],
          }),
        ),
      ),
    );
    const env = await run({ inputs: [{ n: 0 }, { n: 1 }, { n: 2 }] });
    expect(env.truncated).toBe(true);
    expect(env.data).toMatchObject({
      errorCount: 0,
      batch: [
        { index: 0, defined: true, result: [{ expressions: [{ value: 'small' }] }] },
        { index: 1, defined: true, resultOmitted: expect.any(Number) },
        { index: 2, defined: true, result: [{ expressions: [{ value: 'small' }] }] },
      ],
    });
  });

  it('keeps whether there was a value when the value itself does not fit', async () => {
    mockRun.mockResolvedValueOnce(
      spawnSuccess(evalSuccessStdout({ result: [{ expressions: [{ value: huge }] }] }), 'dbg\n'),
    );
    const env = await run({});
    expect(env.data).toEqual({
      defined: true,
      printed: [],
      printedOmitted: 1,
      resultOmitted: expect.any(Number),
    });
  });

  it('gives up covered lines before the result', async () => {
    const covered = Array.from({ length: 4000 }, (_, row) => ({ start: { row }, end: { row } }));
    const coverage = { files: { '/w/a.rego': { covered, coverage: 50 } }, coverage: 50 };
    mockRun.mockResolvedValueOnce(spawnSuccess(evalSuccessStdout({ coverage })));
    const env = await run({}, 'rego_eval_with_coverage');
    expect(env.data).toMatchObject({
      defined: true,
      result: [{}],
      coverage: { files: { '/w/a.rego': { coverage: 50 } }, coverage: 50 },
    });
  });
});

describe('the nothing-loaded hint', () => {
  const hintFor = async (args: Record<string, unknown>, tool = 'rego_eval') => {
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    registerHelperTools(server, baseConfig);
    const env = await callTool<{ hint?: string }>(server, tool, args);
    return env.data?.hint;
  };

  it('ignores the word data inside a string', async () => {
    mockRun.mockResolvedValue(spawnSuccess('{}'));
    expect(await hintFor({ query: 'input["data"]', input: {} })).toBeUndefined();
    expect(await hintFor({ query: 'input.kind == "data"', input: {} })).toBeUndefined();
    expect(await hintFor({ query: 'x := `data`', input: {} })).toBeUndefined();
  });

  it('reads a partial evaluation as undefined only when no residual is left', async () => {
    mockRun.mockResolvedValue(spawnSuccess(JSON.stringify({ partial: { queries: [[]] } })));
    expect(await hintFor({ query: 'data.x.allow', partial: true })).toBeUndefined();
    mockRun.mockResolvedValue(spawnSuccess(JSON.stringify({ partial: {} })));
    expect(await hintFor({ query: 'data.x.allow', partial: true })).toMatch(
      /No policy or data was loaded/,
    );
    mockRun.mockResolvedValue(spawnSuccess('# Query 1\n\n'));
    expect(await hintFor({ query: 'data.x.allow' }, 'rego_compile_query')).toBeUndefined();
    mockRun.mockResolvedValue(spawnSuccess(''));
    expect(await hintFor({ query: 'data.x.allow' }, 'rego_compile_query')).toMatch(
      /No policy or data was loaded/,
    );
  });

  it('reaches rego_explain_decision too', async () => {
    mockRun.mockResolvedValue(spawnSuccess(JSON.stringify({ explanation: [] })));
    expect(await hintFor({ query: 'data.x.allow' }, 'rego_explain_decision')).toMatch(
      /No policy or data was loaded/,
    );
  });
});

// ─── eval variants - verify each sets the right flag ──────────────────────

describe('rego_eval_with_explain', () => {
  it('attaches --explain=full', async () => {
    mockRun.mockResolvedValueOnce(
      spawnSuccess(evalSuccessStdout({ explanation: [{ op: 'enter' }] })),
    );
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool<{ explanation?: unknown[] }>(server, 'rego_eval_with_explain', {
      query: 'data.rbac.allow',
      paths: [validRegoPath()],
    });
    expect(env.ok).toBe(true);
    expect(env.data?.explanation).toEqual([{ op: 'enter' }]);
    const args = mockRun.mock.calls[0]![1].args;
    expect(args).toContain('--explain');
    expect(args).toContain('full');
  });
});

describe('rego_eval_with_profile', () => {
  it('attaches --profile and --metrics', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(evalSuccessStdout({ profile: [] })));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    await callTool(server, 'rego_eval_with_profile', {
      query: 'data.x',
      paths: [validRegoPath()],
    });
    const args = mockRun.mock.calls[0]![1].args;
    expect(args).toContain('--profile');
    expect(args).toContain('--metrics');
  });

  it('returns the slowest expressions and says how many there were', async () => {
    const profile = Array.from({ length: 61 }, (_, i) => ({ total_time_ns: 1000 - i }));
    mockRun.mockResolvedValue(spawnSuccess(evalSuccessStdout({ profile })));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const run = (args: object) =>
      callTool<{ profile: unknown[]; profileTotal: number }>(server, 'rego_eval_with_profile', {
        query: 'data.x',
        paths: [validRegoPath()],
        ...args,
      });
    const env = await run({});
    expect(env.data).toMatchObject({ profile: profile.slice(0, 10), profileTotal: 61 });
    expect((await run({ limit: 30 })).data?.profile).toHaveLength(30);
  });
});

describe('rego_eval_with_coverage', () => {
  it('attaches --coverage', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(evalSuccessStdout({ coverage: {} })));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    await callTool(server, 'rego_eval_with_coverage', {
      query: 'data.x',
      paths: [validRegoPath()],
    });
    const args = mockRun.mock.calls[0]![1].args;
    expect(args).toContain('--coverage');
  });
});

// ─── rego_test ────────────────────────────────────────────────────────────

// Real OPA JSON output for passing tests: NO `pass` field -- only `fail: true`
// for failures and `skip: true` for todo_* tests. The `passed` count is derived
// as `total - failed - skipped`, NOT by counting records with `pass: true`.
describe('rego_test', () => {
  it('computes pass/fail/skipped counts from real OPA output (no pass field on passing tests)', async () => {
    const records = [
      { name: 'test_admin', duration: 100 }, // passing -- no pass field
      { name: 'test_viewer', duration: 50 }, // passing -- no pass field
      { name: 'test_anon', fail: true, duration: 30 },
      { name: 'todo_pending', skip: true, duration: 0 },
    ];
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify(records)));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool<{
      passed: number;
      failed: number;
      skipped: number;
      total: number;
    }>(server, 'rego_test', { paths: [validRegoPath()] });
    expect(env.ok).toBe(true);
    expect(env.data?.passed).toBe(2); // total(4) - failed(1) - skipped(1)
    expect(env.data?.failed).toBe(1);
    expect(env.data?.skipped).toBe(1);
    expect(env.data?.total).toBe(4);
  });

  it('counts a record carrying `error` as errored, not as passed', async () => {
    // OPA 1.19 shape for a test it could not evaluate: an `error` object and
    // NO `fail`, so `total - failed - skipped` used to absorb it into passed.
    const records = [
      { name: 'test_ok', duration: 100 },
      {
        name: 'test_conflict',
        error: {
          code: 'eval_conflict_error',
          message: 'complete rules must not produce multiple outputs',
        },
        duration: 0,
      },
      { name: 'test_broken', fail: true, duration: 5 },
      { name: 'todo_pending', skip: true, duration: 0 },
    ];
    mockRun.mockResolvedValueOnce(spawnFailure(2, '', JSON.stringify(records)));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool<{
      passed: number;
      failed: number;
      skipped: number;
      errored: number;
      total: number;
    }>(server, 'rego_test', { paths: [validRegoPath()] });
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    expect(env.data).toMatchObject({ passed: 1, failed: 1, skipped: 1, errored: 1, total: 4 });
  });

  it('does not report a suite of only errored tests as passing', async () => {
    const records = [
      { name: 'test_a', error: { code: 'eval_conflict_error', message: 'x' } },
      { name: 'test_b', error: { code: 'eval_type_error', message: 'y' } },
    ];
    mockRun.mockResolvedValueOnce(spawnFailure(2, '', JSON.stringify(records)));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool<{ passed: number; errored: number; total: number }>(
      server,
      'rego_test',
      { paths: [validRegoPath()] },
    );
    expect(env.data).toMatchObject({ passed: 0, errored: 2, total: 2 });
  });

  it('groups the cases OPA reports under a parameterized rule', async () => {
    // OPA reports a `test_x[case]` rule as one record carrying `sub_results`,
    // not one record per case. Looking for a bracketed name meant the grouping
    // never fired and the per-case outcomes were passed through untouched: one
    // failing test, no indication of which case failed.
    mockRun.mockResolvedValueOnce(
      spawnFailure(
        2,
        '',
        JSON.stringify([
          {
            package: 'data.p',
            name: 'test_allow',
            fail: true,
            duration: 10,
            sub_results: {
              admin_allowed: { name: 'admin_allowed' },
              broken: { name: 'broken', fail: true },
              todo_case: { name: 'todo_case', skip: true },
            },
          },
        ]),
      ),
    );
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool<{
      total: number;
      failed: number;
      caseCounts?: { total: number; passed: number; failed: number; skipped: number };
      parameterizedGroups?: Record<string, Array<{ name?: string; fail?: boolean }>>;
    }>(server, 'rego_test', { paths: [validRegoPath()] });

    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    // The top-level counts stay OPA's: one rule, one failure.
    expect(env.data?.total).toBe(1);
    expect(env.data?.failed).toBe(1);
    expect(env.data?.caseCounts).toEqual({ total: 3, passed: 1, failed: 1, skipped: 1 });

    const group = env.data?.parameterizedGroups?.['test_allow'];
    expect(group).toHaveLength(3);
    expect(group?.find((c) => c.name === 'broken')?.fail).toBe(true);
    expect(group?.find((c) => c.name === 'admin_allowed')?.fail).toBeUndefined();
  });

  it('still reads the bracketed names older OPA emitted', async () => {
    mockRun.mockResolvedValueOnce(
      spawnFailure(
        2,
        '',
        JSON.stringify([
          { package: 'data.p', name: 'test_allow[{"k":"a"}]', duration: 1 },
          { package: 'data.p', name: 'test_allow[{"k":"b"}]', fail: true, duration: 1 },
        ]),
      ),
    );
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool<{
      caseCounts?: { total: number; failed: number };
      parameterizedGroups?: Record<string, unknown[]>;
    }>(server, 'rego_test', { paths: [validRegoPath()] });
    expect(env.data?.parameterizedGroups?.['test_allow']).toHaveLength(2);
    expect(env.data?.caseCounts).toMatchObject({ total: 2, failed: 1 });
  });

  it('omits the grouping when no test is parameterized', async () => {
    mockRun.mockResolvedValueOnce(
      spawnSuccess(JSON.stringify([{ package: 'data.p', name: 'test_a', duration: 1 }])),
    );
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool<{ caseCounts?: unknown; parameterizedGroups?: unknown }>(
      server,
      'rego_test',
      { paths: [validRegoPath()] },
    );
    expect(env.data?.parameterizedGroups).toBeUndefined();
    expect(env.data?.caseCounts).toBeUndefined();
  });

  it('reads the repeated arrays opa prints for count > 1', async () => {
    // opa test --count N prints one pretty-printed array per repetition, back
    // to back. That is neither one JSON value nor NDJSON, and reading only the
    // first form reported a repeated run as no tests at all.
    // Pretty-printed, as opa prints it: the arrays span many lines, so neither
    // JSON.parse nor a line-by-line read finds a complete value.
    const run = (fail: boolean) =>
      JSON.stringify(
        [
          { name: 'test_steady', duration: 10 },
          { name: 'test_flaky', duration: 10, ...(fail ? { fail: true } : {}) },
        ],
        null,
        2,
      );
    mockRun.mockResolvedValueOnce(spawnFailure(2, '', `${run(false)}\n${run(true)}\n`));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool<{
      total: number;
      passed: number;
      failed: number;
      repetitions?: number;
      results: Array<{ name?: string; fail?: boolean }>;
    }>(server, 'rego_test', { paths: [validRegoPath()], count: 2 });

    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    // One record per test, not one per repetition.
    expect(env.data?.total).toBe(2);
    expect(env.data?.repetitions).toBe(2);
    // A test that failed in any repetition is reported as failing.
    expect(env.data?.failed).toBe(1);
    expect(env.data?.passed).toBe(1);
    expect(env.data?.results.find((r) => r.name === 'test_flaky')?.fail).toBe(true);
    expect(env.data?.results.find((r) => r.name === 'test_steady')?.fail).toBeUndefined();
  });

  it('does not report repetitions for a single run', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify([{ name: 'test_a', duration: 1 }])));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool<{ repetitions?: number }>(server, 'rego_test', {
      paths: [validRegoPath()],
    });
    expect(env.data?.repetitions).toBeUndefined();
  });

  it('keeps an error from any repetition ahead of a pass', async () => {
    const clean = JSON.stringify([{ name: 'test_x', duration: 5 }], null, 2);
    const broken = JSON.stringify(
      [{ name: 'test_x', error: { code: 'eval_conflict_error', message: 'x' }, duration: 5 }],
      null,
      2,
    );
    mockRun.mockResolvedValueOnce(spawnFailure(2, '', `${clean}\n${broken}\n`));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool<{ errored: number; passed: number }>(server, 'rego_test', {
      paths: [validRegoPath()],
      count: 2,
    });
    expect(env.data).toMatchObject({ errored: 1, passed: 0 });
  });

  it('parses NDJSON output as a fallback', async () => {
    // Older OPA versions emit one JSON object per line rather than a wrapped array.
    const ndjson =
      JSON.stringify({ name: 'test_a', duration: 10 }) +
      '\n' +
      JSON.stringify({ name: 'test_b', fail: true, duration: 5 });
    mockRun.mockResolvedValueOnce(spawnSuccess(ndjson));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool<{ passed: number; failed: number }>(server, 'rego_test', {
      paths: [validRegoPath()],
    });
    expect(env.data?.passed).toBe(1);
    expect(env.data?.failed).toBe(1);
  });

  it('returns NO_TESTS_FOUND when opa exits 0 with no records', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(''));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'rego_test', { paths: [validRegoPath()] });
    expect(env.error?.code).toBe('NO_TESTS_FOUND');
  });

  it('surfaces a load failure instead of reporting a successful run of zero tests', async () => {
    // `opa test` exits non-zero with the errors on stderr and nothing on stdout
    // when the policies do not compile. Reporting ok/0-tests here would tell the
    // caller their suite is fine while the policies are broken.
    mockRun.mockResolvedValueOnce(
      spawnFailure(
        1,
        '1 error occurred during loading:\npolicy.rego:3: rego_parse_error: `if` keyword is required before rule body',
      ),
    );
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool<{ total: number }>(server, 'rego_test', {
      paths: [validRegoPath()],
    });
    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('INVALID_REGO');
    expect((env.error?.details as { stderr?: string }).stderr).toContain('rego_parse_error');
  });

  it('forwards --run', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify([{ name: 'test_a', duration: 1 }])));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    await callTool(server, 'rego_test', { paths: [validRegoPath()], runPattern: '^test_a' });
    const args = mockRun.mock.calls[0]![1].args;
    expect(args[args.indexOf('--run') + 1]).toBe('^test_a');
    expect(args).not.toContain('--coverage'); // not set
    expect(args).not.toContain('--threshold'); // not set
  });

  it.each([
    [
      'timeout',
      'Error: invalid argument "200" for "--timeout" flag: must be a duration like "30s"\nUsage:\n  opa test <path>',
    ],
    ['runPattern', 'error parsing regexp: missing closing ): `(`'],
  ])('reports a bad `%s` as an argument, not as a broken policy', async (name, stderr) => {
    mockRun.mockResolvedValueOnce(spawnFailure(1, stderr));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'rego_test', { paths: [validRegoPath()], [name]: '(' });
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(env.error?.message).toContain(`\`${name}\``);
    expect(JSON.stringify(env)).not.toContain('Usage');
  });

  it('keeps the results when only the coverage run times out', async () => {
    mockRun
      .mockResolvedValueOnce(spawnSuccess(JSON.stringify([{ name: 'test_a', duration: 1 }])))
      .mockResolvedValueOnce(spawnTimedOut());
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'rego_test', { paths: [validRegoPath()], coverage: true });
    expect(env.data).toMatchObject({ allPassed: true, passed: 1 });
    expect(env.warnings?.[0]).toMatch(/Coverage was not measured.*timeout/);
  });

  it.each([
    ['good.json: merge error: conflicting values', /`ignorePatterns`/],
    ['rego_type_error: multiple default rules data.main.allow found', /rego_test_multiroot/],
  ])('says what to do about %j', async (stderr, hint) => {
    mockRun.mockResolvedValueOnce(spawnFailure(1, stderr));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'rego_test', { paths: [validRegoPath()] });
    expect(env.error).toMatchObject({ code: 'INVALID_REGO', hint: expect.stringMatching(hint) });
  });

  describe('a file that was not given', () => {
    let dir: string;
    const run = async (...names: string[]) => {
      const server = makeServer();
      registerEvaluationTools(server, { ...baseConfig, allowedPaths: [dir] });
      return callTool<{ hint?: string }>(server, 'rego_test', {
        paths: names.map((name) => join(dir, name)),
      });
    };
    beforeEach(async () => {
      dir = await mkdtemp(join(tmpdir(), 'orygn-missing-'));
      await mkdir(join(dir, 'tests'));
      await writeFile(join(dir, 'authz.rego'), 'package authz\nallow if input.ok\n');
      await writeFile(
        join(dir, 'authz_test.rego'),
        'package authz_test\nimport data.authz\ntest_a if authz.allow\n',
      );
      await writeFile(join(dir, 'tests', 'own_test.rego'), 'package authz\ntest_b if allow\n');
      await writeFile(join(dir, 'alone.rego'), 'package alone\n');
    });
    afterEach(() => rm(dir, { recursive: true, force: true }));

    it('is named when it holds the tests', async () => {
      mockRun.mockResolvedValue(spawnSuccess('[]'));
      const env = await run('authz.rego');
      expect(env.error?.code).toBe('NO_TESTS_FOUND');
      expect(env.error?.hint).toContain(join(dir, 'authz_test.rego'));
      expect((await run('alone.rego')).error?.hint).not.toContain('alone_test.rego');
    });

    it('is named when it holds the policy the failing tests refer to', async () => {
      const failing = [{ name: 'test_a', fail: true, duration: 1 }];
      mockRun.mockResolvedValue(spawnFailure(2, '', JSON.stringify(failing)));
      for (const given of ['authz_test.rego', 'tests']) {
        const hint = (await run(given)).data?.hint;
        expect(hint, given).toContain(`data.authz (${join(dir, 'authz.rego')})`);
      }
      expect((await run('authz_test.rego', 'authz.rego')).data?.hint).toBeUndefined();
      expect((await run('.')).data?.hint).toBeUndefined();
    });
  });

  it('runs inline modules, alone or with paths', async () => {
    mockRun.mockResolvedValue(spawnSuccess(JSON.stringify([{ name: 'test_a', duration: 1 }])));
    // The mocked opa has no version, and one from before 1.20 loads from a single
    // drive: the policy goes beside the temp files, wherever the repository is.
    const dir = await mkdtemp(join(tmpdir(), 'orygn-tests-'));
    const server = makeServer();
    registerEvaluationTools(server, { ...baseConfig, allowedPaths: [dir] });
    const run = (args: Record<string, unknown>) => callTool(server, 'rego_test', args);
    expect((await run({ source: 'package a', tests: 'package a_test' })).ok).toBe(true);
    try {
      await writeFile(join(dir, 'rbac.rego'), 'package rbac\n');
      const beside = { paths: [join(dir, 'rbac.rego')], tests: 'package a_test' };
      expect((await run(beside)).ok).toBe(true);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
    const files = mockRun.mock.calls.map(([, { args }]) => args.slice(2).map((a) => basename(a)));
    expect(files).toEqual([
      ['source.rego', 'tests.rego'],
      ['rbac.rego', 'tests.rego'],
    ]);
    expect((await run({})).error?.message).toContain('`source` and `tests`');
    expect((await run({ source: 'package a', bundle: true })).error?.code).toBe('INVALID_INPUT');
  });

  // ─── coverage mode ────────────────────────────────────────────────────

  // opa's coverage output is a report with no test records in it, so coverage
  // mode runs the suite twice: once for the results, once for the report.
  const passingRecords = JSON.stringify([
    { name: 'test_a', duration: 1 },
    { name: 'test_b', duration: 1 },
  ]);
  type CoverageEnv = {
    allPassed?: boolean;
    passed: number;
    failed: number;
    skipped: number;
    total: number;
    repetitions?: number;
    coveragePct?: number;
    coverage?: unknown;
    thresholdMet?: boolean;
  };

  it('adds the coverage report to the real test counts when all tests pass', async () => {
    const coverageJson = JSON.stringify({
      files: { 'policy.rego': { covered_lines: 8, not_covered_lines: 2, coverage: 80 } },
      covered_lines: 8,
      not_covered_lines: 2,
      coverage: 80,
    });
    mockRun
      .mockResolvedValueOnce(spawnSuccess(passingRecords))
      .mockResolvedValueOnce(spawnSuccess(coverageJson));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool<CoverageEnv>(server, 'rego_test', {
      paths: [validRegoPath()],
      coverage: true,
    });
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    expect(env.data).toMatchObject({ allPassed: true, passed: 2, failed: 0, total: 2 });
    expect(env.data?.coveragePct).toBe(80);
    expect(env.data?.coverage).toBeDefined();
    expect(env.warnings).toBeUndefined();
    expect(mockRun).toHaveBeenCalledTimes(2);
    expect(mockRun.mock.calls[0]![1].args).not.toContain('--coverage');
    expect(mockRun.mock.calls[1]![1].args).toContain('--coverage');
  });

  it('repeats only the results run with count > 1, and reads the last coverage report', async () => {
    const first = JSON.stringify({
      files: {},
      covered_lines: 1,
      not_covered_lines: 9,
      coverage: 10,
    });
    const last = JSON.stringify({
      files: {},
      covered_lines: 9,
      not_covered_lines: 1,
      coverage: 90,
    });
    mockRun
      .mockResolvedValueOnce(spawnSuccess(passingRecords + '\n' + passingRecords + '\n'))
      .mockResolvedValueOnce(spawnSuccess(first + '\n' + last + '\n'));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool<CoverageEnv>(server, 'rego_test', {
      paths: [validRegoPath()],
      coverage: true,
      threshold: 50,
      count: 2,
    });
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    expect(env.data).toMatchObject({ passed: 2, total: 2, repetitions: 2 });
    expect(env.data?.coveragePct).toBe(90);
    expect(env.data?.thresholdMet).toBe(true);
    expect(mockRun.mock.calls[0]![1].args).toContain('--count');
    expect(mockRun.mock.calls[1]![1].args).not.toContain('--count');
  });

  it('passes --threshold on the coverage run and reports thresholdMet:true when met', async () => {
    const coverageJson = JSON.stringify({ coverage: 90, covered_lines: 9, not_covered_lines: 1 });
    mockRun
      .mockResolvedValueOnce(spawnSuccess(passingRecords))
      .mockResolvedValueOnce(spawnSuccess(coverageJson));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool<CoverageEnv>(server, 'rego_test', {
      paths: [validRegoPath()],
      threshold: 80,
    });
    expect(env.ok).toBe(true);
    expect(env.data?.thresholdMet).toBe(true);
    expect(env.data?.coveragePct).toBe(90);
    expect(env.data?.passed).toBe(2);

    const results = mockRun.mock.calls[0]![1].args;
    expect(results).not.toContain('--threshold');
    expect(results).not.toContain('--coverage');
    const coverage = mockRun.mock.calls[1]![1].args;
    expect(coverage).toContain('--threshold');
    expect(coverage[coverage.indexOf('--threshold') + 1]).toBe('80');
    // threshold implies coverage
    expect(coverage).toContain('--coverage');
  });

  it('returns COVERAGE_BELOW_THRESHOLD when the tests pass and OPA reports the threshold not met', async () => {
    // OPA emits this exact message on stderr (exit 2), stdout is empty.
    const thresholdMsg = 'Code coverage threshold not met: got 75.00 instead of 90.00';
    mockRun
      .mockResolvedValueOnce(spawnSuccess(passingRecords))
      .mockResolvedValueOnce(spawnFailure(2, thresholdMsg, ''));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'rego_test', {
      paths: [validRegoPath()],
      threshold: 90,
    });
    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('COVERAGE_BELOW_THRESHOLD');
    expect(env.error?.details).toMatchObject({ actualCoverage: 75, requiredThreshold: 90 });
  });

  it('reports a failing test as a failure in coverage mode, and skips the coverage run', async () => {
    // opa prints no coverage report for a run with a failing test, so there is
    // nothing a second run could add. The failure is reported as it is without
    // coverage, not as a broken tool.
    const records = JSON.stringify([
      { name: 'test_a', duration: 1 },
      { name: 'test_denied', fail: true, duration: 1 },
    ]);
    mockRun.mockResolvedValueOnce(spawnFailure(2, '', records));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool<CoverageEnv>(server, 'rego_test', {
      paths: [validRegoPath()],
      threshold: 80,
    });
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    expect(env.data).toMatchObject({ allPassed: false, passed: 1, failed: 1, total: 2 });
    expect(env.data?.coverage).toBeUndefined();
    expect(env.data?.thresholdMet).toBeUndefined();
    expect(env.warnings?.[0]).toMatch(/Coverage was not measured/);
    for (const [, { args }] of mockRun.mock.calls) expect(args).not.toContain('--coverage');
  });

  it('keeps the counts and the report for a suite holding a todo test', async () => {
    // A `todo_` test exits non-zero in coverage mode with an empty stderr and
    // the report on stdout.
    const records = JSON.stringify([
      { name: 'test_a', duration: 1 },
      { name: 'todo_test_later', skip: true, duration: 0 },
    ]);
    mockRun
      .mockResolvedValueOnce(spawnFailure(2, '', records))
      .mockResolvedValueOnce(spawnFailure(2, '', JSON.stringify({ coverage: 66.7 })));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool<CoverageEnv>(server, 'rego_test', {
      paths: [validRegoPath()],
      coverage: true,
    });
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    expect(env.data).toMatchObject({ allPassed: false, passed: 1, skipped: 1, total: 2 });
    expect(env.data?.coveragePct).toBe(66.7);
  });

  it('keeps the results and warns when the coverage run fails after the results run passed', async () => {
    // A test that does not pass every time can pass the first run and fail
    // the second. The results stand; the coverage is reported missing.
    mockRun
      .mockResolvedValueOnce(spawnSuccess(passingRecords))
      .mockResolvedValueOnce(spawnFailure(1, 'data.example_test.test_b: FAIL (0s)', ''));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool<CoverageEnv>(server, 'rego_test', {
      paths: [validRegoPath()],
      coverage: true,
    });
    expect(env.ok).toBe(true);
    expect(env.data).toMatchObject({ allPassed: true, passed: 2 });
    expect(env.data?.coverage).toBeUndefined();
    expect(env.warnings?.[0]).toContain('test_b: FAIL');
  });

  it('returns INVALID_REGO in coverage mode when the policies do not compile', async () => {
    // As without coverage: opa never reached the tests, and no coverage run is made.
    mockRun.mockResolvedValueOnce(
      spawnFailure(
        1,
        '1 error occurred: policy.rego:3: rego_parse_error: unexpected eof token',
        '',
      ),
    );
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'rego_test', {
      paths: [validRegoPath()],
      coverage: true,
    });
    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('INVALID_REGO');
    expect(mockRun).toHaveBeenCalledTimes(1);
  });

  it('rejects threshold values outside 0-100', async () => {
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    // Zod schema rejects values outside [0, 100] before the handler runs.
    const envHigh = await callTool(server, 'rego_test', {
      paths: [validRegoPath()],
      threshold: 101,
    });
    expect(envHigh.ok).toBe(false);
    const envNeg = await callTool(server, 'rego_test', {
      paths: [validRegoPath()],
      threshold: -1,
    });
    expect(envNeg.ok).toBe(false);
  });

  it('rejects paths outside allowed roots', async () => {
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'rego_test', { paths: ['/outside/x'] });
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
  });

  // ─── varValues ────────────────────────────────────────────────────────

  // ─── traces ───────────────────────────────────────────────────────────

  /** A trace event as opa prints it, for a test in p_test.rego. */
  const event = (Op: string, row: number, name = 'x') => ({
    Op,
    Node: { index: 0, terms: { type: 'var', value: name } },
    Location: { file: '/w/p_test.rego', row, col: 1 },
    QueryID: 1,
    ParentID: 0,
  });
  /** The events opa wraps around every test, which carry no file. */
  const wrapper = (Op: string) => ({ ...event(Op, 1), Location: { file: '', row: 1, col: 1 } });
  type TraceEnv = {
    failed: number;
    tracesOmitted?: number;
    results: Array<{ name?: string; fail?: boolean; trace?: string[]; printed?: string[] }>;
  };
  const runTraced = async (input: Record<string, unknown> = {}, config = baseConfig) => {
    const server = makeServer();
    registerEvaluationTools(server, config);
    return callTool<TraceEnv>(server, 'rego_test', { paths: [validRegoPath()], ...input });
  };

  it('runs the failing tests again with tracing and returns the trace as lines', async () => {
    const failing = { package: 'data.p_test', name: 'test_bad', fail: true, duration: 1 };
    mockRun
      .mockResolvedValueOnce(
        spawnFailure(
          2,
          '',
          JSON.stringify([{ package: 'data.p_test', name: 'test_ok', duration: 1 }, failing]),
        ),
      )
      .mockResolvedValueOnce(
        spawnFailure(
          2,
          '',
          JSON.stringify([
            {
              ...failing,
              trace: [wrapper('Enter'), event('Enter', 3), event('Fail', 4), wrapper('Fail')],
            },
          ]),
        ),
      );
    const env = await runTraced();
    expect(mockRun.mock.calls[0]![1].args).not.toContain('--verbose');
    const again = mockRun.mock.calls[1]![1].args;
    expect(again).toContain('--verbose');
    expect(again[again.indexOf('--run') + 1]).toBe('^(?:data\\.p_test\\.test_bad)$');
    // The failing test first, whatever order opa printed.
    expect(env.data?.results.map((r) => r.name)).toEqual(['test_bad', 'test_ok']);
    expect(env.data?.results[0]!.trace).toEqual([
      'p_test.rego:3 Enter x',
      'p_test.rego:4 | Fail x',
    ]);
    expect(env.data?.results[1]!.trace).toBeUndefined();
  });

  it('starts no second run when nothing failed', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify([{ name: 'test_ok', duration: 1 }])));
    await runTraced({ verbose: true });
    expect(mockRun).toHaveBeenCalledTimes(1);
  });

  it('keeps the outcome when the traced run brings nothing', async () => {
    mockRun
      .mockResolvedValueOnce(
        spawnFailure(2, '', JSON.stringify([{ name: 'test_bad', fail: true, duration: 1 }])),
      )
      .mockResolvedValueOnce(spawnTimedOut());
    const env = await runTraced();
    expect(env.ok).toBe(true);
    expect(env.data).toMatchObject({ failed: 1, results: [{ name: 'test_bad', fail: true }] });
    expect(env.data?.results[0]!.trace).toBeUndefined();
  });

  it('shortens a long trace unless verbose asks for all of it', async () => {
    const failing = { name: 'test_bad', fail: true, duration: 1 };
    const trace = Array.from({ length: 100 }, (_, i) => event('Fail', i + 1));
    const answers = () =>
      mockRun
        .mockResolvedValueOnce(spawnFailure(2, '', JSON.stringify([failing])))
        .mockResolvedValueOnce(spawnFailure(2, '', JSON.stringify([{ ...failing, trace }])));
    answers();
    const short = (await runTraced()).data!.results[0]!.trace!;
    expect(short).toHaveLength(31);
    expect(short[20]).toMatch(/70 lines left out/);
    expect(short.at(-1)).toContain('p_test.rego:100');
    answers();
    expect((await runTraced({ verbose: true })).data!.results[0]!.trace).toHaveLength(100);
  });

  it('asks for the traces of ten failing tests, and of all of them when verbose', async () => {
    const records = Array.from({ length: 12 }, (_, i) => ({
      name: `test_${i}`,
      fail: true,
      duration: 1,
    }));
    mockRun.mockResolvedValue(spawnFailure(2, '', JSON.stringify(records)));
    const asked = (call: number): number => {
      const args = mockRun.mock.calls[call]![1].args;
      return args[args.indexOf('--run') + 1]!.split('|').length;
    };
    await runTraced();
    expect(asked(1)).toBe(10);
    await runTraced({ verbose: true });
    expect(asked(3)).toBe(12);
  });

  it('returns what a test printed, decoded', async () => {
    const output = Buffer.from('hello from test 42\nzw\u00f6lf\n').toString('base64');
    mockRun.mockResolvedValueOnce(
      spawnSuccess(JSON.stringify([{ name: 'test_ok', duration: 1, output }])),
    );
    const env = await runTraced();
    expect(env.data?.results[0]).toEqual({
      name: 'test_ok',
      duration: 1,
      printed: ['hello from test 42', 'zw\u00f6lf'],
    });
  });

  // ─── new params: ignorePatterns, bundle, count, timeout ───────────────

  it('passes --ignore for each pattern in ignorePatterns', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify([{ name: 'test_a', duration: 1 }])));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    await callTool(server, 'rego_test', {
      paths: [validRegoPath()],
      ignorePatterns: ['*_generated.rego', 'fixtures/**'],
    });
    const args = mockRun.mock.calls[0]![1].args;
    const ignoreIdxs = args.map((a, i) => (a === '--ignore' ? i : -1)).filter((i) => i !== -1);
    expect(ignoreIdxs).toHaveLength(2);
    expect(args[ignoreIdxs[0]! + 1]).toBe('*_generated.rego');
    expect(args[ignoreIdxs[1]! + 1]).toBe('fixtures/**');
  });

  it('does not emit --ignore when ignorePatterns is empty', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify([{ name: 'test_a', duration: 1 }])));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    await callTool(server, 'rego_test', { paths: [validRegoPath()], ignorePatterns: [] });
    expect(mockRun.mock.calls[0]![1].args).not.toContain('--ignore');
  });

  it('passes --bundle when bundle: true', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify([{ name: 'test_a', duration: 1 }])));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    await callTool(server, 'rego_test', { paths: [validRegoPath()], bundle: true });
    expect(mockRun.mock.calls[0]![1].args).toContain('--bundle');
  });

  it('does not emit --bundle when bundle is false or omitted', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify([{ name: 'test_a', duration: 1 }])));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    await callTool(server, 'rego_test', { paths: [validRegoPath()], bundle: false });
    expect(mockRun.mock.calls[0]![1].args).not.toContain('--bundle');
  });

  it('passes --count N when count is set', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify([{ name: 'test_a', duration: 1 }])));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    await callTool(server, 'rego_test', { paths: [validRegoPath()], count: 5 });
    const args = mockRun.mock.calls[0]![1].args;
    expect(args).toContain('--count');
    expect(args[args.indexOf('--count') + 1]).toBe('5');
  });

  it('passes --strict-builtin-errors only when strictBuiltinErrors is set', async () => {
    mockRun.mockResolvedValue(spawnSuccess(JSON.stringify([{ name: 'test_a', duration: 1 }])));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    await callTool(server, 'rego_test', { paths: [validRegoPath()], strictBuiltinErrors: true });
    expect(mockRun.mock.calls[0]![1].args).toContain('--strict-builtin-errors');
    await callTool(server, 'rego_test', { paths: [validRegoPath()] });
    expect(mockRun.mock.calls[1]![1].args).not.toContain('--strict-builtin-errors');
  });

  it('says an opa before 1.23 has no --strict-builtin-errors for opa test', async () => {
    // What OPA 1.22.4 prints.
    mockRun.mockResolvedValueOnce(
      spawnFailure(1, 'Error: unknown flag: --strict-builtin-errors\nUsage:\n  opa test <path>'),
    );
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'rego_test', {
      paths: [validRegoPath()],
      strictBuiltinErrors: true,
    });
    expect(env.error?.code).toBe('OPA_VERSION_UNSUPPORTED');
    expect(env.error?.message).toMatch(/1\.23/);
  });

  it('does not emit --count when count is omitted', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify([{ name: 'test_a', duration: 1 }])));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    await callTool(server, 'rego_test', { paths: [validRegoPath()] });
    expect(mockRun.mock.calls[0]![1].args).not.toContain('--count');
  });

  it('rejects count: 0 with INVALID_INPUT before invoking opa', async () => {
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'rego_test', { paths: [validRegoPath()], count: 0 });
    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(mockRun).not.toHaveBeenCalled();
  });

  it('passes --timeout when timeout is set', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify([{ name: 'test_a', duration: 1 }])));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    await callTool(server, 'rego_test', { paths: [validRegoPath()], timeout: '30s' });
    const args = mockRun.mock.calls[0]![1].args;
    expect(args).toContain('--timeout');
    expect(args[args.indexOf('--timeout') + 1]).toBe('30s');
  });

  it('does not emit --timeout when timeout is omitted', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify([{ name: 'test_a', duration: 1 }])));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    await callTool(server, 'rego_test', { paths: [validRegoPath()] });
    expect(mockRun.mock.calls[0]![1].args).not.toContain('--timeout');
  });

  it('passes --explain <mode> when explain is set', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify([{ name: 'test_a', duration: 1 }])));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    await callTool(server, 'rego_test', { paths: [validRegoPath()], explain: 'full' });
    const args = mockRun.mock.calls[0]![1].args;
    expect(args).toContain('--explain');
    expect(args[args.indexOf('--explain') + 1]).toBe('full');
  });

  it('does not emit --explain when omitted', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify([{ name: 'test_a', duration: 1 }])));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    await callTool(server, 'rego_test', { paths: [validRegoPath()] });
    expect(mockRun.mock.calls[0]![1].args).not.toContain('--explain');
  });

  for (const explain of ['full', 'debug', 'notes'] as const) {
    it(`traces every test in one run when explain is ${explain}`, async () => {
      mockRun.mockResolvedValueOnce(
        spawnFailure(
          2,
          '',
          JSON.stringify([
            { name: 'test_pass', duration: 1, trace: [event('Eval', 3), event('Redo', 3)] },
            { name: 'test_fail', fail: true, duration: 1, trace: [event('Fail', 7)] },
          ]),
        ),
      );
      const env = await runTraced({ explain });
      expect(mockRun).toHaveBeenCalledTimes(1);
      expect(env.data?.results.map((r) => [r.name, r.trace])).toEqual([
        ['test_fail', ['p_test.rego:7 | Fail x']],
        ['test_pass', ['p_test.rego:3 | Eval x']],
      ]);
    });
  }

  it('with count, explains the run in which a flaky test failed', async () => {
    // opa test --count N prints one array per repetition, back to back.
    const printed = (text: string) => Buffer.from(text).toString('base64');
    const run1 = [
      { name: 'test_flaky', duration: 1, output: printed('good run'), trace: [event('Eval', 1)] },
    ];
    const run2 = [
      {
        name: 'test_flaky',
        fail: true,
        duration: 2,
        output: printed('bad run'),
        trace: [event('Fail', 2)],
      },
    ];
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify(run1) + JSON.stringify(run2)));
    const env = await runTraced({ explain: 'full', count: 2 });
    expect(env.data?.results[0]).toEqual({
      name: 'test_flaky',
      fail: true,
      duration: 2,
      printed: ['bad run'],
      trace: ['p_test.rego:2 | Fail x'],
    });
  });

  it('with count, keeps the worst outcome of each case', async () => {
    const run = (failing: string[]) =>
      JSON.stringify([
        {
          name: 'test_flaky',
          duration: 1,
          ...(failing.length > 0 ? { fail: true } : {}),
          sub_results: Object.fromEntries(
            ['a', 'b'].map((name) => [
              name,
              { name, ...(failing.includes(name) ? { fail: true } : {}) },
            ]),
          ),
        },
      ]);
    mockRun.mockResolvedValueOnce(spawnFailure(2, '', run([]) + run(['b'])));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'rego_test', { paths: [validRegoPath()], count: 2 });
    expect(env.data).toMatchObject({
      failed: 1,
      caseCounts: { total: 2, passed: 1, failed: 1, skipped: 0 },
      results: [{ sub_results: { a: { name: 'a' }, b: { name: 'b', fail: true } } }],
    });
  });

  it('counts the innermost cases of a test under several brackets', async () => {
    const inner = { '1': { name: '1' }, '2': { name: '2', fail: true } };
    mockRun.mockResolvedValueOnce(
      spawnFailure(
        2,
        '',
        JSON.stringify([
          {
            package: 'data.p',
            name: 'test_nested',
            fail: true,
            duration: 1,
            sub_results: {
              x: { name: 'x', fail: true, sub_results: inner },
              y: { name: 'y', fail: true, sub_results: inner },
            },
          },
        ]),
      ),
    );
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool<{
      caseCounts: unknown;
      parameterizedGroups: Record<string, Array<{ name: string; fail?: boolean }>>;
    }>(server, 'rego_test', { paths: [validRegoPath()] });
    expect(env.data?.caseCounts).toEqual({ total: 4, passed: 2, failed: 2, skipped: 0 });
    expect(
      env.data?.parameterizedGroups['test_nested']!.map((c) => [c.name, c.fail === true]),
    ).toEqual([
      ['x/1', false],
      ['x/2', true],
      ['y/1', false],
      ['y/2', true],
    ]);
  });

  // ─── over the response cap ────────────────────────────────────────────

  const underCap = (env: unknown) =>
    expect(Buffer.byteLength(JSON.stringify(env))).toBeLessThanOrEqual(baseConfig.maxResponseBytes);

  it('drops traces before the counts when the answer is over the cap', async () => {
    // Three failing tests, each with a trace of about 60 KB: one fits under
    // the 100 KB cap, two do not.
    const big = Array.from({ length: 600 }, (_, i) => event('Fail', i, 'n'.repeat(75)));
    const records = [
      { name: 'test_ok', duration: 1, trace: big },
      { name: 'test_one', fail: true, duration: 1, trace: big },
      { name: 'test_two', fail: true, duration: 1, trace: big },
      { name: 'test_three', fail: true, duration: 1, trace: big },
    ];
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify(records)));
    const env = await runTraced({ explain: 'full' });
    expect(env.truncated).toBe(true);
    expect(env.data).toMatchObject({ allPassed: false, passed: 1, failed: 3, total: 4 });
    const traced = env.data!.results.filter((r) => r.trace !== undefined).map((r) => r.name);
    expect(traced).toEqual(['test_one']);
    expect(env.data?.tracesOmitted).toBe(3);
    underCap(env);
  });

  it('keeps as many traces of passing tests as fit, when they were asked for', async () => {
    const big = Array.from({ length: 300 }, (_, i) => event('Eval', i, 'n'.repeat(75)));
    const records = Array.from({ length: 5 }, (_, i) => ({
      name: `test_${i}`,
      duration: 1,
      trace: big,
    }));
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify(records)));
    const env = await runTraced({ explain: 'full' });
    const kept = env.data!.results.filter((r) => r.trace !== undefined).length;
    expect(kept).toBeGreaterThan(1);
    expect(env.data?.tracesOmitted).toBe(5 - kept);
    underCap(env);
  });

  it('keeps the counts and the failing test of a suite too long to list', async () => {
    const records = Array.from({ length: 2500 }, (_, i) => ({
      name: `test_${'n'.repeat(40)}_${i}`,
      duration: 1,
      ...(i === 1200 ? { fail: true } : {}),
    }));
    mockRun.mockResolvedValueOnce(spawnFailure(2, '', JSON.stringify(records)));
    const env = await runTraced();
    expect(env.truncated).toBe(true);
    expect(env.data).toMatchObject({
      allPassed: false,
      passed: 2499,
      failed: 1,
      total: 2500,
      passingOmitted: 2499,
    });
    expect(env.data?.results).toEqual([expect.objectContaining({ fail: true })]);
  });

  it('keeps the verdict when every one of too many tests fails', async () => {
    const records = Array.from({ length: 2500 }, (_, i) => ({
      name: `test_${'n'.repeat(40)}_${i}`,
      duration: 1,
      fail: true,
    }));
    mockRun.mockResolvedValueOnce(spawnFailure(2, '', JSON.stringify(records)));
    const env = await runTraced();
    const data = env.data as unknown as { failed: number; failingOmitted: number };
    expect(data.failed).toBe(2500);
    expect(env.data!.results.length).toBeGreaterThan(100);
    expect(data.failingOmitted).toBe(2500 - env.data!.results.length);
    underCap(env);
  });

  it('keeps the failing case of a test with too many cases', async () => {
    const cases = Object.fromEntries(
      Array.from({ length: 3000 }, (_, i) => {
        const name = `case_${'c'.repeat(20)}_${i}`;
        return [name, { name, ...(i === 1500 ? { fail: true } : {}) }];
      }),
    );
    mockRun.mockResolvedValueOnce(
      spawnFailure(
        2,
        '',
        JSON.stringify([{ name: 'test_many', fail: true, duration: 1, sub_results: cases }]),
      ),
    );
    const env = await runTraced();
    expect(env.data).toMatchObject({
      failed: 1,
      caseCounts: { total: 3000, passed: 2999, failed: 1 },
      casesOmitted: 2999,
      results: [{ name: 'test_many', fail: true }],
      parameterizedGroups: { test_many: [{ name: expect.stringMatching(/_1500$/), fail: true }] },
    });
    underCap(env);
  });

  it('keeps the threshold verdict and the percentages when coverage is too long', async () => {
    const lines = Array.from({ length: 400 }, (_, i) => ({ start: { row: i }, end: { row: i } }));
    const files = Object.fromEntries(
      Array.from({ length: 30 }, (_, i) => [
        `/w/mod${i}.rego`,
        { covered: lines, not_covered: lines.slice(0, 5), coverage: 80 },
      ]),
    );
    mockRun
      .mockResolvedValueOnce(spawnSuccess(JSON.stringify([{ name: 'test_a', duration: 1 }])))
      .mockResolvedValueOnce(spawnSuccess(JSON.stringify({ files, coverage: 80 })));
    const env = await runTraced({ threshold: 10 });
    expect(env.data).toMatchObject({ allPassed: true, thresholdMet: true, coveragePct: 80 });
    const kept = (env.data as unknown as { coverage: { files: Record<string, object> } }).coverage;
    expect(Object.values(kept.files)).toHaveLength(30);
    expect(kept.files['/w/mod29.rego']).toEqual({
      not_covered: lines.slice(0, 5),
      coverage: 80,
    });
    underCap(env);
  });

  it('passes --v1-compatible when v1Compatible is true', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify([{ name: 'test_a', duration: 1 }])));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    await callTool(server, 'rego_test', { paths: [validRegoPath()], v1Compatible: true });
    expect(mockRun.mock.calls[0]![1].args).toContain('--v1-compatible');
  });

  it('does not emit --v1-compatible when omitted', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify([{ name: 'test_a', duration: 1 }])));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    await callTool(server, 'rego_test', { paths: [validRegoPath()] });
    expect(mockRun.mock.calls[0]![1].args).not.toContain('--v1-compatible');
  });

  it('passes --v0-compatible when v0Compatible is true', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify([{ name: 'test_a', duration: 1 }])));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    await callTool(server, 'rego_test', { paths: [validRegoPath()], v0Compatible: true });
    expect(mockRun.mock.calls[0]![1].args).toContain('--v0-compatible');
  });

  it('rejects v0Compatible together with v1Compatible', async () => {
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'rego_test', {
      paths: [validRegoPath()],
      v0Compatible: true,
      v1Compatible: true,
    });
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(mockRun).not.toHaveBeenCalled();
  });

  // ─── NO_TESTS_FOUND hint improvement ──────────────────────────────────

  it('includes runPattern in NO_TESTS_FOUND hint when no tests match', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(''));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'rego_test', {
      paths: [validRegoPath()],
      runPattern: '^test_admin',
    });
    expect(env.error?.code).toBe('NO_TESTS_FOUND');
    expect(env.error?.hint).toContain('^test_admin');
    expect(env.error?.hint).toContain('pattern');
  });

  it('returns plain NO_TESTS_FOUND hint when runPattern is absent', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(''));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'rego_test', { paths: [validRegoPath()] });
    expect(env.error?.code).toBe('NO_TESTS_FOUND');
    // Hint should not reference a pattern when none was given.
    expect(env.error?.hint).not.toContain('matched');
  });

  // ─── parameterizedGroups ──────────────────────────────────────────────

  it('populates parameterizedGroups for test_X[...] style records', async () => {
    const records = [
      { name: 'test_allow[{"role":"admin"}]', duration: 1 },
      { name: 'test_allow[{"role":"viewer"}]', fail: true, duration: 2 },
      { name: 'test_deny[{"action":"write"}]', duration: 1 },
      { name: 'test_plain', duration: 1 }, // non-parametrized, should not appear in groups
    ];
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify(records)));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool<{
      parameterizedGroups: Record<string, Array<{ name?: string; fail?: boolean }>>;
    }>(server, 'rego_test', { paths: [validRegoPath()] });

    expect(env.ok).toBe(true);
    const groups = env.data?.parameterizedGroups;
    expect(groups).toBeDefined();
    expect(Object.keys(groups!)).toContain('test_allow');
    expect(Object.keys(groups!)).toContain('test_deny');
    expect(Object.keys(groups!)).not.toContain('test_plain');
    // test_allow has 2 cases
    expect(groups!['test_allow']).toHaveLength(2);
    // The failing case is present in the group
    const allowCases = groups!['test_allow']!;
    expect(allowCases.some((r) => r.fail === true)).toBe(true);
    // test_deny has 1 case
    expect(groups!['test_deny']).toHaveLength(1);
  });

  it('omits parameterizedGroups when no test_X[...] records are present', async () => {
    const records = [
      { name: 'test_a', duration: 1 },
      { name: 'test_b', fail: true, duration: 2 },
    ];
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify(records)));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool<{ parameterizedGroups?: unknown }>(server, 'rego_test', {
      paths: [validRegoPath()],
    });
    expect(env.ok).toBe(true);
    // No parametrized groups -- field should be absent.
    expect(env.data?.parameterizedGroups).toBeUndefined();
  });

  it('counts parametrized cases correctly in pass/fail totals', async () => {
    // 2 parametrized cases for test_allow: 1 pass, 1 fail
    const records = [
      { name: 'test_allow[{"role":"admin"}]', duration: 1 },
      { name: 'test_allow[{"role":"viewer"}]', fail: true, duration: 2 },
    ];
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify(records)));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool<{ passed: number; failed: number; total: number }>(
      server,
      'rego_test',
      { paths: [validRegoPath()] },
    );
    expect(env.ok).toBe(true);
    expect(env.data?.total).toBe(2);
    expect(env.data?.passed).toBe(1);
    expect(env.data?.failed).toBe(1);
  });
});

// ─── rego_bench ───────────────────────────────────────────────────────────

describe('rego_bench', () => {
  it('reports per-iteration figures from the document opa prints', async () => {
    // opa bench --format=json prints Go's testing.BenchmarkResult; the tool
    // used to hand it through under names opa never uses.
    mockRun.mockResolvedValueOnce(
      spawnSuccess(
        JSON.stringify({
          N: 1000,
          T: 12_345_000,
          Bytes: 0,
          MemAllocs: 12_000,
          MemBytes: 2_048_000,
        }),
      ),
    );
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool<{
      iterations?: number;
      nsPerOp?: number;
      allocsPerOp?: number;
      bytesPerOp?: number;
      raw?: { N?: number };
    }>(server, 'rego_bench', { query: 'data.x', paths: [validRegoPath()], count: 1000 });
    expect(env.ok).toBe(true);
    expect(env.data?.iterations).toBe(1000);
    expect(env.data?.nsPerOp).toBe(12_345);
    expect(env.data?.allocsPerOp).toBe(12);
    expect(env.data?.bytesPerOp).toBe(2048);
    expect(env.data?.raw?.N).toBe(1000);
    const args = mockRun.mock.calls[0]![1].args;
    expect(args).toContain('--count');
    expect(args).toContain('1000');
  });

  it('reports whole numbers per iteration, as opa does', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify({ N: 3, T: 10, MemAllocs: 7 })));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool<{ nsPerOp?: number; allocsPerOp?: number }>(server, 'rego_bench', {
      query: 'data.x',
      paths: [validRegoPath()],
    });
    expect(env.data?.nsPerOp).toBe(3);
    expect(env.data?.allocsPerOp).toBe(2);
  });

  it('reads every repetition opa prints for count > 1', async () => {
    // opa bench prints one JSON document per repetition, back to back, which
    // JSON.parse rejects outright: any count above 1 failed as unparseable.
    const run = (n: number, t: number) => JSON.stringify({ N: n, T: t }, null, 2);
    mockRun.mockResolvedValueOnce(
      spawnSuccess([run(100, 2000), run(100, 1000), run(100, 3000)].join('\n')),
    );
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool<{
      nsPerOp?: number;
      raw?: { T?: number };
      runs?: Array<{ T?: number }>;
      repetitions?: number;
      fastest?: number;
    }>(server, 'rego_bench', { query: 'data.x', paths: [validRegoPath()], count: 3 });

    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    expect(env.data?.repetitions).toBe(3);
    expect(env.data?.runs).toHaveLength(3);
    // The top-level figures come from the fastest run by ns per iteration.
    expect(env.data?.nsPerOp).toBe(10);
    expect(env.data?.fastest).toBe(1);
    expect(env.data?.runs?.[1]?.T).toBe(1000);
    // The document is not repeated under raw when runs carries it.
    expect(env.data?.raw).toBeUndefined();
  });

  it('passes --v0-compatible when v0Compatible is true', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify({ N: 10, T: 100 })));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    await callTool(server, 'rego_bench', {
      query: 'data.x',
      paths: [validRegoPath()],
      v0Compatible: true,
    });
    expect(mockRun.mock.calls[0]![1].args).toContain('--v0-compatible');
  });

  it('omits runs and repetitions for a single document', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify({ N: 10, T: 100 })));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool<{ runs?: unknown; repetitions?: number }>(server, 'rego_bench', {
      query: 'data.x',
      paths: [validRegoPath()],
    });
    expect(env.data?.runs).toBeUndefined();
    expect(env.data?.repetitions).toBeUndefined();
  });

  it('surfaces the diagnostics opa writes to stdout on failure', async () => {
    // `opa bench --format=json` puts its errors on stdout and leaves stderr
    // empty, so reporting stderr alone returned a failure with nothing in it.
    const errors = [{ message: 'unexpected eof token', code: 'rego_parse_error' }];
    mockRun.mockResolvedValueOnce(spawnFailure(1, '', JSON.stringify({ errors })));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'rego_bench', {
      query: 'data.x ==',
      paths: [validRegoPath()],
    });
    // A query that does not compile is INVALID_REGO, as rego_eval reports it.
    expect(env.error?.code).toBe('INVALID_REGO');
    expect(JSON.stringify(env.error?.details)).toContain('rego_parse_error');
  });

  it('names `count` when repeating the benchmark ran out of time', async () => {
    mockRun.mockResolvedValue(spawnTimedOut());
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const hint = async (args: object) =>
      (await callTool(server, 'rego_bench', { query: '1 == 1', ...args })).error?.hint;
    expect(await hint({ count: 3 })).toContain('`count`');
    expect(await hint({})).not.toContain('`count`');
  });

  it('says why a query without a value cannot be timed, naming only its own arguments', async () => {
    const undefinedResult = JSON.stringify({ errors: [{ message: 'undefined result' }] });
    mockRun.mockResolvedValueOnce(spawnFailure(1, '', undefinedResult));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'rego_bench', {
      query: 'data.x',
      paths: [validRegoPath()],
    });
    expect(env.error?.hint).toContain('`paths`');
    expect(env.error?.hint).not.toContain('`source`');
  });

  it('rejects calls with both input and inputPath', async () => {
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'rego_bench', {
      query: 'data.x',
      paths: [validRegoPath()],
      input: { a: 1 },
      inputPath: validInputPath(),
    });
    expect(env.error?.code).toBe('INVALID_INPUT');
  });

  it('maps non-zero exit to EVAL_ERROR', async () => {
    mockRun.mockResolvedValueOnce(spawnFailure(1, 'bench failed'));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'rego_bench', {
      query: 'data.x',
      paths: [validRegoPath()],
    });
    expect(env.error?.code).toBe('EVAL_ERROR');
  });

  it('rejects inputPath outside the allow-list', async () => {
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'rego_bench', {
      query: 'data.x',
      paths: [validRegoPath()],
      inputPath: '/outside/i.json',
    });
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
  });

  it('rejects paths outside the allow-list', async () => {
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'rego_bench', {
      query: 'data.x',
      paths: ['/outside/p.rego'],
    });
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
  });

  it('returns UNKNOWN_ERROR when bench output is unparseable', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess('not json'));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'rego_bench', {
      query: 'data.x',
      paths: [validRegoPath()],
    });
    expect(env.error?.code).toBe('UNKNOWN_ERROR');
  });

  it('uses --input file when inputPath is provided (no --stdin-input)', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify({ iterations: 1 })));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    await callTool(server, 'rego_bench', {
      query: 'data.x',
      paths: [validRegoPath()],
      inputPath: validInputPath(),
    });
    const args = mockRun.mock.calls[0]![1].args;
    expect(args).toContain('--input');
    expect(args).toContain(validInputPath());
    expect(args).not.toContain('--stdin-input');
  });
});

// ─── rego_compile_query (partial eval) ────────────────────────────────────

describe('rego_compile_query', () => {
  const compile = async (args: Record<string, unknown> = {}) => {
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    return callTool<Record<string, unknown>>(server, 'rego_compile_query', {
      query: 'data.rbac.allow',
      paths: [validRegoPath()],
      ...args,
    });
  };

  it.each([
    ['', { outcome: 'never' }],
    ['# Query 1\n\n', { outcome: 'always' }],
    ['# Query 1\r\ninput.x\r\n\r\n# Query 2\r\n\r\n', { outcome: 'always' }],
    [
      '# Query 1\ndata.partial.a.d\n\n# Module 1\npackage partial.a\n\nd if input.y\n',
      {
        outcome: 'conditional',
        residual: '# Query 1\ndata.partial.a.d\n\n# Module 1\npackage partial.a\n\nd if input.y',
      },
    ],
  ])('reads %j', async (stdout, expected) => {
    mockRun.mockResolvedValueOnce(spawnSuccess(stdout));
    expect((await compile()).data).toEqual(expected);
    expect(mockRun.mock.calls[0]![1].args).toContain('--format=source');
  });

  it('adds the AST when asked, from a second run', async () => {
    const partial = { queries: [[{ index: 0 }]] };
    mockRun
      .mockResolvedValueOnce(spawnSuccess('# Query 1\ninput.x\n'))
      .mockResolvedValueOnce(spawnSuccess(JSON.stringify({ partial })));
    const env = await compile({ ast: true });
    expect(env.data).toEqual({
      outcome: 'conditional',
      residual: '# Query 1\ninput.x',
      partial,
    });
    expect(mockRun.mock.calls[1]![1].args).toContain('--format=json');
  });

  it('reports a policy that does not compile with the codes only JSON output has', async () => {
    const errors = [{ code: 'rego_parse_error', message: 'unexpected token' }];
    mockRun
      .mockResolvedValueOnce(spawnFailure(2, '1 error occurred: rego_parse_error'))
      .mockResolvedValueOnce(spawnFailure(2, '', JSON.stringify({ errors })));
    const env = await compile();
    expect(env.error).toMatchObject({ code: 'INVALID_REGO', details: { errors } });
  });

  it('keeps the outcome and the start of a residual over the response cap', async () => {
    const lines = Array.from({ length: 5000 }, (_, i) => `input.field_${i} == "some value"`);
    mockRun.mockResolvedValueOnce(spawnSuccess(`# Query 1\n${lines.join('\n')}\n`));
    const env = await compile();
    expect(env.data?.['outcome']).toBe('conditional');
    const kept = (env.data?.['residual'] as string).split('\n').length;
    expect(kept).toBeGreaterThan(1000);
    expect(env.data?.['residualLinesOmitted']).toBe(5001 - kept);
  });

  it('warns about a value it will not use in an input sent as a string too', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess('# Query 1\ninput.region\n'));
    const env = await compile({ input: '{"region":"eu"}', unknowns: ['input.region'] });
    expect(env.warnings?.[0]).toContain('input.region');
    // An empty document gives nothing to ignore, however it is spelled.
    mockRun.mockResolvedValueOnce(spawnSuccess('# Query 1\ninput.region\n'));
    expect((await compile({ input: '{}' })).ok).toBe(true);
  });

  it('forces --partial and defaults unknowns to ["input"]', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(evalSuccessStdout({ partial: { queries: [] } })));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    await callTool(server, 'rego_compile_query', {
      query: 'data.rbac.allow',
      paths: [validRegoPath()],
    });
    const args = mockRun.mock.calls[0]![1].args;
    expect(args).toContain('--partial');
    const unknownsIdx = args.indexOf('--unknowns');
    expect(unknownsIdx).toBeGreaterThan(-1);
    expect(args[unknownsIdx + 1]).toBe('input');
  });

  it('passes through caller-provided unknowns when set', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(evalSuccessStdout()));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    await callTool(server, 'rego_compile_query', {
      query: 'data.rbac.allow',
      paths: [validRegoPath()],
      unknowns: ['input.user', 'input.action'],
    });
    const args = mockRun.mock.calls[0]![1].args;
    const unknownIdxs = args.map((a, i) => (a === '--unknowns' ? i : -1)).filter((i) => i !== -1);
    expect(unknownIdxs).toHaveLength(2);
    expect(args[unknownIdxs[0]! + 1]).toBe('input.user');
    expect(args[unknownIdxs[1]! + 1]).toBe('input.action');
  });

  it('passes --v0-compatible when v0Compatible is true', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(evalSuccessStdout({ partial: { queries: [] } })));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    await callTool(server, 'rego_compile_query', {
      query: 'data.rbac.allow',
      paths: [validRegoPath()],
      v0Compatible: true,
    });
    expect(mockRun.mock.calls[0]![1].args).toContain('--v0-compatible');
  });
});

// ─── opa_exec ─────────────────────────────────────────────────────────────

const execSuccessStdout = (entries: Array<{ path: string; result?: unknown; error?: object }>) =>
  JSON.stringify({ result: entries });

describe('opa_exec', () => {
  it('issues correct argv and parses per-file results', async () => {
    const entries = [
      { path: validInputPath(), result: true },
      { path: fixturePath('inputs', 'rbac.json'), result: false },
    ];
    mockRun.mockResolvedValueOnce(spawnSuccess(execSuccessStdout(entries)));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool<{
      results: typeof entries;
      count: number;
      successCount: number;
      errorCount: number;
    }>(server, 'opa_exec', {
      inputPaths: [validInputPath()],
      decision: 'data.rbac.allow',
    });

    expect(env.ok).toBe(true);
    expect(env.data?.results).toEqual(entries);
    expect(env.data?.count).toBe(2);
    expect(env.data?.successCount).toBe(2);
    expect(env.data?.errorCount).toBe(0);

    const args = mockRun.mock.calls[0]![1].args;
    expect(args[0]).toBe('exec');
    expect(args).toContain('--format=json');
    expect(args).toContain('--decision');
    // opa exec names a decision by slash path with no `data.` prefix; passing
    // the Rego reference through left every input file undefined.
    expect(args[args.indexOf('--decision') + 1]).toBe('rbac/allow');
    // Input path is a positional arg at the end of argv.
    expect(args[args.length - 1]).toBe(validInputPath());
  });

  it('converts every spelling of a decision reference to the path opa exec wants', async () => {
    const forms: Array<[string, string]> = [
      ['data.rbac.allow', 'rbac/allow'],
      ['rbac/allow', 'rbac/allow'],
      ['rbac.allow', 'rbac/allow'],
      ['/rbac/allow', 'rbac/allow'],
      ['data/rbac/allow', 'rbac/allow'],
      ['data.a.b.c', 'a/b/c'],
      // A package that merely starts with "data" keeps its first segment.
      ['database.allow', 'database/allow'],
      ['data.foo["bar-baz"].allow', 'foo/bar-baz/allow'],
      ['data["foo"][`b.c`]["d"]', 'foo/b.c/d'],
      ['foo["bar"].allow', 'foo/bar/allow'],
      ['foo/bar-baz/allow', 'foo/bar-baz/allow'],
      ['foo-bar.allow', 'foo-bar/allow'],
    ];
    for (const [given, expected] of forms) {
      mockRun.mockReset();
      mockRun.mockResolvedValueOnce(
        spawnSuccess(execSuccessStdout([{ path: validInputPath(), result: true }])),
      );
      const server = makeServer();
      registerEvaluationTools(server, baseConfig);
      const env = await callTool(server, 'opa_exec', {
        inputPaths: [validInputPath()],
        decision: given,
      });
      expect(env.ok, given).toBe(true);
      const args = mockRun.mock.calls[0]![1].args;
      expect(args[args.indexOf('--decision') + 1], given).toBe(expected);
    }
  });

  it('rejects a decision opa exec cannot name', async () => {
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    for (const decision of ['data.a["b/c"].d', 'data.a[_]', 'data.a[x].b', 'data.a["b"', 'a..b']) {
      const env = await callTool(server, 'opa_exec', {
        inputPaths: [validInputPath()],
        decision,
      });
      expect(env.error?.code, decision).toBe('INVALID_INPUT');
    }
    expect(mockRun).not.toHaveBeenCalled();
  });

  describe('input files', () => {
    let dir: string;
    beforeEach(async () => {
      dir = await mkdtemp(join(tmpdir(), 'orygn-exec-'));
    });
    afterEach(() => rm(dir, { recursive: true, force: true }));

    interface ExecEnv {
      failed: boolean;
      hint?: string;
      count: number;
      errorCount: number;
      notEvaluated?: string[];
      resultsOmitted?: number;
      findingsOmitted?: number;
      results: Array<{ path: string; result?: unknown; error?: { code: string; message: string } }>;
    }
    const run = async (args: Record<string, unknown>) => {
      const server = makeServer();
      registerEvaluationTools(server, { ...baseConfig, allowedPaths: [dir] });
      return callTool<ExecEnv>(server, 'opa_exec', { decision: 'k8s/deny', ...args });
    };
    /** `opa exec` over real folders: each file's text is its result. */
    const echo = (exitCode = 0) =>
      mockRun.mockImplementation((_binary, { args }) => {
        const files = args
          .slice(3)
          .filter((a) => a.startsWith(dir) || a.includes('orygn-opa-mcp-exec-'))
          .flatMap((path) =>
            statSync(path).isDirectory()
              ? readdirSync(path)
                  .sort()
                  .map((name) => join(path, name))
              : [path],
          )
          .filter((path) => /\.(json|ya?ml)$/.test(path));
        const entries = files.map((path) => ({ path, result: readFileSync(path, 'utf8') }));
        return Promise.resolve({ ...spawnSuccess(execSuccessStdout(entries)), exitCode });
      });

    it('evaluates every document of a YAML file and says which is which', async () => {
      const documents = Array.from({ length: 12 }, (_, i) => `n: ${i + 1}\n`);
      await writeFile(join(dir, 'all.yaml'), documents.join('---\n'));
      await writeFile(join(dir, 'b.yml'), '---\nn: only\n---\n# nothing\n');
      await writeFile(join(dir, 'c.json'), '{}');
      echo(1);
      const env = await run({ inputPaths: [dir], failNonEmpty: true });
      expect(env.data?.failed).toBe(true);
      expect(env.data?.count).toBe(14);
      expect(env.data?.results.map((r) => r.path)).toEqual([
        ...documents.map((_, i) => `${join(dir, 'all.yaml')}#${i + 1}`),
        join(dir, 'b.yml'),
        join(dir, 'c.json'),
      ]);
      // The first document as opa read it from the file, the others from theirs.
      expect(env.data?.results[11]!.result).toBe('---\nn: 12\n');
      // Nothing of the split is left behind.
      const extra = mockRun.mock.calls[0]![1].args.at(-1)!;
      expect(extra).toContain('orygn-opa-mcp-exec-');
      expect(existsSync(dirname(extra))).toBe(false);
    });

    it('numbers documents by their place in the file', async () => {
      const file = join(dir, 'gap.yaml');
      await writeFile(file, 'n: 1\n---\n# left empty by a template\n---\nn: 3\n');
      echo();
      const env = await run({ inputPaths: [file] });
      expect(env.data?.results.map((r) => r.path)).toEqual([`${file}#1`, `${file}#3`]);
    });

    it('hands opa nothing extra when every file holds one document', async () => {
      const file = join(dir, 'one.yaml');
      await writeFile(file, 'text: |\n  ---\n  more\n');
      echo();
      const env = await run({ inputPaths: [file] });
      expect(env.data?.results.map((r) => r.path)).toEqual([file]);
      expect(mockRun.mock.calls[0]![1].args.at(-1)).toBe(file);
    });

    it('does not pass a gate for a named file that opa skipped', async () => {
      const tf = join(dir, 'main.tf');
      const ok = join(dir, 'ok.json');
      await writeFile(tf, 'x');
      await writeFile(ok, '{}');
      echo();
      const env = await run({ inputPaths: [tf, ok], failNonEmpty: true });
      expect(env.data).toMatchObject({ failed: true, count: 1, notEvaluated: [tf] });
      expect(env.data?.hint).toContain('conftest_test');
      // A folder is there to be searched; without a gate there is no verdict.
      expect((await run({ inputPaths: [dir], failNonEmpty: true })).data?.failed).toBe(false);
      expect((await run({ inputPaths: [tf, ok] })).data).not.toHaveProperty('failed');
    });

    it('says what is wrong with a file opa could not parse', async () => {
      const json = join(dir, 'broken.json');
      const yaml = join(dir, 'broken.yaml');
      await writeFile(json, '{"a": 1,}');
      await writeFile(yaml, 'a: [');
      const entries = [json, yaml, join(dir, 'gone.json')].map((path) => ({ path, error: {} }));
      mockRun.mockResolvedValueOnce(spawnSuccess(execSuccessStdout(entries)));
      const env = await run({ inputPaths: [dir] });
      const errors = env.data!.results.map((r) => r.error!);
      expect(errors.map((e) => e.code)).toEqual([
        'input_not_parsed',
        'input_not_parsed',
        'input_not_read',
      ]);
      expect(errors[0]!.message).toMatch(/position 8|line 1/);
      expect(errors[1]!.message).toContain('inputPath');
    });

    it('names the mistake when the decision exists nowhere', async () => {
      await writeFile(join(dir, 'a.json'), '{}');
      const undefinedEntry = {
        path: join(dir, 'a.json'),
        error: { code: 'opa_undefined_error', message: 'undefined' },
      };
      mockRun
        .mockResolvedValueOnce(spawnSuccess(execSuccessStdout([undefinedEntry])))
        .mockResolvedValueOnce(
          spawnSuccess(
            JSON.stringify({
              virtual: [['data', 'k8s', 'deny'].map((value) => ({ type: 'string', value }))],
            }),
          ),
        );
      const bundle = join(dir, 'b');
      await mkdir(bundle);
      const env = await run({
        inputPaths: [join(dir, 'a.json')],
        bundle,
        decision: 'k8s/dney',
        failNonEmpty: true,
      });
      expect(env.data?.failed).toBe(true);
      expect(env.data?.hint).toMatch(/Did you mean data\.k8s\.deny/);
      expect(mockRun.mock.calls[1]![1].args).toContain('--bundle');
    });

    it('reports a duration without a unit as the argument it is', async () => {
      await writeFile(join(dir, 'a.json'), '{}');
      mockRun.mockResolvedValueOnce(
        spawnFailure(1, 'Error: invalid argument "200" for "--timeout" flag: time: missing unit'),
      );
      const env = await run({ inputPaths: [dir], timeout: '200' });
      expect(env.error).toMatchObject({
        code: 'INVALID_INPUT',
        message: expect.stringContaining('`timeout`'),
      });
    });

    it('over the response cap keeps the verdict, the counts and the files with findings', async () => {
      const entries = Array.from({ length: 1500 }, (_, i) => ({
        path: `/w/${'d'.repeat(40)}/input_${i}.json`,
        result: i % 500 === 7 ? ['denied'] : [],
        decision_id: '7e8f656a-101e-4ba0-807e-3e8574571532',
      }));
      mockRun.mockResolvedValue({ ...spawnSuccess(execSuccessStdout(entries)), exitCode: 1 });
      const env = await run({ inputPaths: [dir], failNonEmpty: true });
      expect(env.truncated).toBe(true);
      expect(env.data).toMatchObject({ failed: true, count: 1500, resultsOmitted: 1497 });
      expect(env.data?.results).toEqual(
        [7, 507, 1007].map((i) => ({
          path: `/w/${'d'.repeat(40)}/input_${i}.json`,
          result: ['denied'],
        })),
      );
    });

    it('over the response cap drops the largest findings before any file name', async () => {
      const entries = [
        { path: '/w/big.json', result: ['x'.repeat(120_000)] },
        { path: '/w/small.json', result: ['denied'] },
      ];
      mockRun.mockResolvedValue({ ...spawnSuccess(execSuccessStdout(entries)), exitCode: 1 });
      const env = await run({ inputPaths: [dir], failDefined: true });
      expect(env.data).toMatchObject({
        failed: true,
        results: [
          { path: '/w/big.json', resultOmitted: expect.any(Number) },
          { path: '/w/small.json', result: ['denied'] },
        ],
      });
    });
  });

  it('rejects a decision that names nothing', async () => {
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    for (const decision of ['data', 'data.', '/', 'a..b']) {
      const env = await callTool(server, 'opa_exec', {
        inputPaths: [validInputPath()],
        decision,
      });
      expect(env.error?.code, decision).toBe('INVALID_INPUT');
    }
    expect(mockRun).not.toHaveBeenCalled();
  });

  it('flags a run where every input left the decision undefined', async () => {
    const undefinedEntry = (path: string) => ({
      path,
      error: { code: 'opa_undefined_error', message: 'decision was undefined' },
    });
    mockRun.mockResolvedValueOnce(
      spawnSuccess(
        JSON.stringify({
          result: [undefinedEntry(validInputPath()), undefinedEntry('other.json')],
        }),
      ),
    );
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool<{ hint?: string; errorCount: number }>(server, 'opa_exec', {
      inputPaths: [validInputPath()],
      decision: 'rbac/nosuch',
    });
    expect(env.data?.errorCount).toBe(2);
    // Undefined everywhere reads as a pass under a deny-style policy whether
    // the rule matched nothing or does not exist at all.
    expect(env.data?.hint).toContain('rbac/nosuch');
  });

  it('does not flag a run where some input produced a result', async () => {
    mockRun.mockResolvedValueOnce(
      spawnSuccess(
        JSON.stringify({
          result: [
            { path: validInputPath(), result: true },
            {
              path: 'other.json',
              error: { code: 'opa_undefined_error', message: 'undefined' },
            },
          ],
        }),
      ),
    );
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool<{ hint?: string }>(server, 'opa_exec', {
      inputPaths: [validInputPath()],
      decision: 'rbac/allow',
    });
    expect(env.data?.hint).toBeUndefined();
  });

  it('passes --bundle flag when bundle is provided', async () => {
    mockRun.mockResolvedValueOnce(
      spawnSuccess(execSuccessStdout([{ path: validInputPath(), result: true }])),
    );
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    await callTool(server, 'opa_exec', {
      inputPaths: [validInputPath()],
      decision: 'data.authz.allow',
      bundle: fixturePath('policies', 'valid'),
    });
    const call = mockRun.mock.calls[0]![1];
    expect(call.args).toContain('--bundle');
    // The bundle root is a load path, so it may be spelled relative to cwd.
    const resolved = resolvedArgs(call);
    expect(resolved[call.args.indexOf('--bundle') + 1]).toBe(fixturePath('policies', 'valid'));
    expect(call.args).not.toContain('--data');
  });

  describe('dataPaths', () => {
    // Answer `opa build` and `opa exec` separately; record what each was given.
    const answerBuildThenExec = (build = spawnSuccess('')) => {
      mockRun.mockImplementation((_bin, opts) =>
        Promise.resolve(
          opts.args[0] === 'build'
            ? build
            : spawnSuccess(execSuccessStdout([{ path: validInputPath(), result: true }])),
        ),
      );
    };
    const callsTo = (cmd: string) =>
      mockRun.mock.calls.map((c) => c[1]).filter((o) => o.args[0] === cmd);
    /** What each --bundle of a call names, as an absolute path. */
    const bundlesOf = (call: { args: string[]; cwd?: string }) => {
      const resolved = resolvedArgs(call);
      return call.args.flatMap((a, i) => (a === '--bundle' ? [resolved[i + 1]!] : []));
    };

    let workDir: string;
    beforeEach(async () => {
      workDir = await mkdtemp(join(tmpdir(), 'orygn-exec-unit-'));
    });
    afterEach(async () => {
      await rm(workDir, { recursive: true, force: true });
    });
    const withWorkDir = () => ({
      ...baseConfig,
      allowedPaths: [...baseConfig.allowedPaths, workDir],
    });

    it('builds plain files and directories into one bundle, as opa eval --data would load them', async () => {
      answerBuildThenExec();
      const server = makeServer();
      registerEvaluationTools(server, baseConfig);
      const env = await callTool(server, 'opa_exec', {
        inputPaths: [validInputPath()],
        decision: 'data.rbac.allow',
        dataPaths: [validRegoPath(), fixturePath('policies', 'valid')],
      });

      expect(env.ok).toBe(true);
      const [build] = callsTo('build');
      expect(resolvedArgs(build!)).toEqual(
        expect.arrayContaining([validRegoPath(), fixturePath('policies', 'valid')]),
      );
      const output = build!.args[build!.args.indexOf('-o') + 1]!;
      expect(output).toMatch(/orygn-opa-mcp-exec-[^/\\]+[/\\]policy\.tar\.gz$/);

      // One --bundle, the built archive; neither source path goes to exec.
      const [exec] = callsTo('exec');
      const bundleArgs = bundlesOf(exec!);
      expect(bundleArgs).toHaveLength(1);
      expect(bundleArgs[0]!.endsWith('policy.tar.gz')).toBe(true);
      expect(exec!.args).not.toContain('--data');
      // The built archive is removed afterwards.
      expect(existsSync(dirname(output))).toBe(false);
    });

    /** The gzip magic bytes are all the detection reads. */
    const gzip = Buffer.from([0x1f, 0x8b, 0x08, 0x00]);

    it('passes bundles straight to --bundle without building them', async () => {
      // Named as the caller likes: an archive is recognised by its bytes.
      const archive = join(workDir, 'policy.bundle');
      await writeFile(archive, gzip);
      const manifestDir = join(workDir, 'bundle-dir');
      await mkdir(manifestDir);
      await writeFile(join(manifestDir, '.manifest'), '{"roots": ["x"]}');
      answerBuildThenExec();
      const server = makeServer();
      registerEvaluationTools(server, withWorkDir());
      const env = await callTool(server, 'opa_exec', {
        inputPaths: [validInputPath()],
        decision: 'x/allow',
        dataPaths: [archive, manifestDir],
      });
      expect(env.ok).toBe(true);

      expect(callsTo('build')).toHaveLength(0);
      expect(bundlesOf(callsTo('exec')[0]!)).toEqual([archive, manifestDir]);
    });

    it('refuses bundles mixed with plain paths, whose built bundle would overlap them', async () => {
      const archive = join(workDir, 'policy.tar.gz');
      await writeFile(archive, gzip);
      const server = makeServer();
      registerEvaluationTools(server, withWorkDir());
      const env = await callTool(server, 'opa_exec', {
        inputPaths: [validInputPath()],
        decision: 'x/allow',
        dataPaths: [archive, validRegoPath()],
      });
      expect(env.error?.code).toBe('INVALID_INPUT');
      expect(mockRun).not.toHaveBeenCalled();
    });

    it("reports opa build's reason when the paths do not load, and does not run exec", async () => {
      answerBuildThenExec(
        spawnFailure(
          1,
          '',
          'error: load error: 1 error occurred during loading: b.json: merge error',
        ),
      );
      const server = makeServer();
      registerEvaluationTools(server, baseConfig);
      const env = await callTool(server, 'opa_exec', {
        inputPaths: [validInputPath()],
        decision: 'data.rbac.allow',
        dataPaths: [validRegoPath()],
      });
      expect(env.error?.code).toBe('INVALID_REGO');
      expect(env.error?.message).toBe(
        'The policy and data in `dataPaths` did not load: load error: 1 error occurred during loading: b.json: merge error',
      );
      // A merge conflict points at loading the directory as a bundle instead.
      expect(env.error?.hint).toMatch(/pass it as `bundle`/);
      expect(callsTo('exec')).toHaveLength(0);
      const output = callsTo('build')[0]!.args;
      expect(existsSync(dirname(output[output.indexOf('-o') + 1]!))).toBe(false);
    });

    it('names the first of several errors rather than their count', async () => {
      answerBuildThenExec(
        spawnFailure(
          1,
          '',
          [
            'error: 2 errors occurred:',
            't.rego:3: rego_type_error: plus: invalid argument(s)',
            '\thave: (number, string, ???)',
            't.rego:4: rego_type_error: count: invalid argument(s)',
          ].join('\n'),
        ),
      );
      const server = makeServer();
      registerEvaluationTools(server, baseConfig);
      const env = await callTool(server, 'opa_exec', {
        inputPaths: [validInputPath()],
        decision: 'data.rbac.allow',
        dataPaths: [validRegoPath()],
      });
      expect(env.error?.message).toBe(
        'The policy and data in `dataPaths` did not load: t.rego:3: rego_type_error: plus: invalid argument(s)',
      );
      expect(env.error?.hint).not.toMatch(/merge/);
    });

    it('suggests v0Compatible when a policy does not parse as v1', async () => {
      answerBuildThenExec(
        spawnFailure(
          1,
          '',
          'error: load error: 1 error occurred during loading: v0.rego:3: rego_parse_error: `if` keyword is required before rule body',
        ),
      );
      const server = makeServer();
      registerEvaluationTools(server, baseConfig);
      const env = await callTool(server, 'opa_exec', {
        inputPaths: [validInputPath()],
        decision: 'data.rbac.allow',
        dataPaths: [validRegoPath()],
      });
      expect(env.error?.hint).toMatch(/v0Compatible/);
    });

    it('names the first error when opa build prints only how many there were', async () => {
      answerBuildThenExec(
        spawnFailure(
          1,
          '',
          [
            'error: load error: 3 errors occurred during loading:',
            'legacy.rego:3: rego_parse_error: `if` keyword is required before rule body',
            'legacy.rego:7: rego_parse_error: `contains` keyword is required for partial set rules',
          ].join('\n'),
        ),
      );
      const server = makeServer();
      registerEvaluationTools(server, baseConfig);
      const env = await callTool(server, 'opa_exec', {
        inputPaths: [validInputPath()],
        decision: 'data.rbac.allow',
        dataPaths: [validRegoPath()],
      });
      expect(env.error?.message).toBe(
        'The policy and data in `dataPaths` did not load: legacy.rego:3: rego_parse_error: `if` keyword is required before rule body',
      );
      expect(env.error?.hint).toMatch(/v0Compatible/);
    });

    it('points a file that does not parse as data at `bundle`', async () => {
      answerBuildThenExec(
        spawnFailure(
          1,
          '',
          "error: load error: 1 error occurred during loading: .vscode\\settings.json: invalid character '/' looking for beginning of object key string",
        ),
      );
      const server = makeServer();
      registerEvaluationTools(server, baseConfig);
      const env = await callTool(server, 'opa_exec', {
        inputPaths: [validInputPath()],
        decision: 'data.rbac.allow',
        dataPaths: [fixturePath('policies', 'valid')],
      });
      expect(env.error?.code).toBe('INVALID_REGO');
      expect(env.error?.hint).toMatch(/pass it as `bundle`/);
    });

    it('reports dataPaths on two drives as an input error, not a data file that does not parse', async () => {
      answerBuildThenExec(
        spawnFailure(
          1,
          'load paths span more than one drive (c:\\, d:\\). opa reads an absolute path as prefix:path, so on Windows it can load documents from only one drive at a time. Use paths on a single drive.',
        ),
      );
      const server = makeServer();
      registerEvaluationTools(server, baseConfig);
      const env = await callTool(server, 'opa_exec', {
        inputPaths: [validInputPath()],
        decision: 'data.rbac.allow',
        dataPaths: [validRegoPath()],
      });
      expect(env.error?.code).toBe('INVALID_INPUT');
      expect(env.error?.hint).toMatch(/one drive/);
      expect(callsTo('exec')).toHaveLength(0);
    });

    it('names a bundle archive inside a directory, which the built bundle leaves out', async () => {
      await writeFile(join(workDir, 'policy.rego'), 'package p\n');
      await mkdir(join(workDir, 'vendor'));
      await writeFile(join(workDir, 'vendor', 'lib.tar.gz'), gzip);
      answerBuildThenExec();
      const server = makeServer();
      registerEvaluationTools(server, withWorkDir());
      const env = await callTool(server, 'opa_exec', {
        inputPaths: [validInputPath()],
        decision: 'data.rbac.allow',
        dataPaths: [workDir],
      });
      expect(env.ok, JSON.stringify(env.error)).toBe(true);
      expect(env.warnings).toHaveLength(1);
      expect(env.warnings?.[0]).toContain(join(workDir, 'vendor', 'lib.tar.gz'));
    });

    it('builds and executes a v0 policy as v0', async () => {
      answerBuildThenExec();
      const server = makeServer();
      registerEvaluationTools(server, baseConfig);
      await callTool(server, 'opa_exec', {
        inputPaths: [validInputPath()],
        decision: 'data.rbac.allow',
        dataPaths: [validRegoPath()],
        v0Compatible: true,
      });
      expect(callsTo('build')[0]!.args).toContain('--v0-compatible');
      expect(callsTo('exec')[0]!.args).toContain('--v0-compatible');
    });
  });

  it('rejects providing both bundle and dataPaths', async () => {
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'opa_exec', {
      inputPaths: [validInputPath()],
      decision: 'data.rbac.allow',
      bundle: fixturePath('policies', 'valid'),
      dataPaths: [validRegoPath()],
    });
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(mockRun).not.toHaveBeenCalled();
  });

  it('rejects inputPaths outside allowed roots', async () => {
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'opa_exec', {
      inputPaths: ['/outside/input.json'],
      decision: 'data.rbac.allow',
    });
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
    expect(mockRun).not.toHaveBeenCalled();
  });

  it('rejects bundle outside allowed roots', async () => {
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'opa_exec', {
      inputPaths: [validInputPath()],
      decision: 'data.rbac.allow',
      bundle: '/outside/bundle.tar.gz',
    });
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
    expect(mockRun).not.toHaveBeenCalled();
  });

  it('rejects dataPaths outside allowed roots', async () => {
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'opa_exec', {
      inputPaths: [validInputPath()],
      decision: 'data.rbac.allow',
      dataPaths: ['/outside/policy.rego'],
    });
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
    expect(mockRun).not.toHaveBeenCalled();
  });

  it('maps non-zero exit to EVAL_ERROR', async () => {
    mockRun.mockResolvedValueOnce(spawnFailure(1, 'bundle load failed'));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'opa_exec', {
      inputPaths: [validInputPath()],
      decision: 'data.rbac.allow',
    });
    expect(env.error?.code).toBe('EVAL_ERROR');
    expect((env.error?.details as { stderr?: string })?.stderr).toContain('bundle load failed');
  });

  /** What opa exec logs on stderr when its bundle does not load or activate. */
  const execLog = (msg: string) =>
    [
      JSON.stringify({ level: 'error', msg, name: '~0', plugin: 'bundle' }),
      JSON.stringify({ err: `runtime error: ${msg}`, level: 'error', msg: 'Unexpected error.' }),
    ].join('\n');

  it('reports a policy that does not activate as INVALID_REGO, naming the reason', async () => {
    mockRun.mockResolvedValueOnce(
      spawnFailure(
        1,
        execLog(
          'Bundle activation failed: 1 error occurred: /c1/p.rego:3: rego_compile_error: conflicting rule for data path authz/allow found',
        ),
      ),
    );
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'opa_exec', {
      inputPaths: [validInputPath()],
      decision: 'data.rbac.allow',
      bundle: fixturePath('policies', 'valid'),
    });
    expect(env.error?.code).toBe('INVALID_REGO');
    expect(env.error?.message).toBe(
      'The policy did not load: Bundle activation failed: 1 error occurred: /c1/p.rego:3: rego_compile_error: conflicting rule for data path authz/allow found',
    );
  });

  it('points a bundle of pre-1.0 Rego at v0Compatible, with or without a gate flag', async () => {
    for (const gate of [{}, { fail: true }]) {
      mockRun.mockResolvedValueOnce(
        spawnFailure(
          1,
          execLog(
            'Bundle load failed: 1 error occurred: /p.rego:3: rego_parse_error: `if` keyword is required before rule body\n\tallow {',
          ),
        ),
      );
      const server = makeServer();
      registerEvaluationTools(server, baseConfig);
      const env = await callTool(server, 'opa_exec', {
        inputPaths: [validInputPath()],
        decision: 'data.rbac.allow',
        bundle: fixturePath('policies', 'valid'),
        ...gate,
      });
      expect(env.error?.code).toBe('INVALID_REGO');
      expect(env.error?.message).not.toContain('allow {');
      expect(env.error?.hint).toMatch(/v0Compatible/);
    }
  });

  it('names the first of several errors, not only their count', async () => {
    mockRun.mockResolvedValueOnce(
      spawnFailure(
        1,
        execLog(
          'Bundle load failed: 3 errors occurred:\n/p.rego:3: rego_parse_error: `if` keyword is required before rule body\n\tallow {\n/p.rego:7: rego_parse_error: `contains` keyword is required for partial set rules',
        ),
      ),
    );
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'opa_exec', {
      inputPaths: [validInputPath()],
      decision: 'data.rbac.allow',
      bundle: fixturePath('policies', 'valid'),
    });
    expect(env.error?.code).toBe('INVALID_REGO');
    expect(env.error?.message).toBe(
      'The policy did not load: Bundle load failed: 3 errors occurred: /p.rego:3: rego_parse_error: `if` keyword is required before rule body',
    );
    expect(env.error?.hint).toMatch(/v0Compatible/);
  });

  it('gives the cause opa logs under a generic message', async () => {
    mockRun.mockResolvedValueOnce(
      spawnFailure(
        1,
        JSON.stringify({
          err: 'exec error: timed out before OPA was ready. This can happen when a remote bundle is malformed, or the timeout is set too low for normal OPA initialization',
          level: 'error',
          msg: 'Unexpected error.',
        }),
      ),
    );
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'opa_exec', {
      inputPaths: [validInputPath()],
      decision: 'data.rbac.allow',
      bundle: fixturePath('policies', 'valid'),
      timeout: '1ns',
    });
    expect(env.error?.code).toBe('EVAL_ERROR');
    expect(env.error?.message).toMatch(
      /^opa exec failed: exec error: timed out before OPA was ready/,
    );
  });

  it('names the reason of a failure that is not the policy', async () => {
    mockRun.mockResolvedValueOnce(
      spawnFailure(1, execLog('Bundle load failed: open missing.tar.gz: no such file')),
    );
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'opa_exec', {
      inputPaths: [validInputPath()],
      decision: 'data.rbac.allow',
      bundle: fixturePath('policies', 'valid'),
    });
    expect(env.error?.code).toBe('EVAL_ERROR');
    expect(env.error?.message).toBe(
      'opa exec failed: Bundle load failed: open missing.tar.gz: no such file',
    );
  });

  it('maps missing binary to OPA_BINARY_NOT_FOUND', async () => {
    mockRun.mockResolvedValueOnce(spawnUnreachable());
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'opa_exec', {
      inputPaths: [validInputPath()],
      decision: 'data.rbac.allow',
    });
    expect(env.error?.code).toBe('OPA_BINARY_NOT_FOUND');
  });

  it('maps subprocess timeout to TIMEOUT', async () => {
    mockRun.mockResolvedValueOnce(spawnTimedOut());
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'opa_exec', {
      inputPaths: [validInputPath()],
      decision: 'data.rbac.allow',
    });
    expect(env.error?.code).toBe('TIMEOUT');
  });

  it('computes successCount and errorCount correctly from mixed results', async () => {
    const entries = [
      { path: 'input1.json', result: true },
      { path: 'input2.json', error: { code: 'eval_error', message: 'failed' } },
      { path: 'input3.json', result: false },
    ];
    mockRun.mockResolvedValueOnce(spawnSuccess(execSuccessStdout(entries)));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool<{
      count: number;
      successCount: number;
      errorCount: number;
    }>(server, 'opa_exec', {
      inputPaths: [validInputPath()],
      decision: 'data.rbac.allow',
    });
    expect(env.ok).toBe(true);
    expect(env.data?.count).toBe(3);
    expect(env.data?.successCount).toBe(2);
    expect(env.data?.errorCount).toBe(1);
  });

  it('returns UNKNOWN_ERROR when opa exec produces no parseable JSON', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess('this is not json'));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'opa_exec', {
      inputPaths: [validInputPath()],
      decision: 'data.rbac.allow',
    });
    expect(env.error?.code).toBe('UNKNOWN_ERROR');
  });

  it('fails when opa found nothing to evaluate, rather than passing', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(execSuccessStdout([])));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'opa_exec', {
      inputPaths: [validInputPath()],
      decision: 'data.rbac.allow',
      fail: true,
    });
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(env.error?.message).toMatch(/Nothing was evaluated/);
    expect(env.error?.hint).toContain('conftest_test');
  });

  it('passes the --fail gate flag through to argv', async () => {
    mockRun.mockResolvedValueOnce(
      spawnSuccess(execSuccessStdout([{ path: validInputPath(), result: true }])),
    );
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    await callTool(server, 'opa_exec', {
      inputPaths: [validInputPath()],
      decision: 'data.rbac.allow',
      fail: true,
    });
    expect(mockRun.mock.calls[0]![1].args).toContain('--fail');
  });

  it('passes the --fail-defined gate flag through to argv', async () => {
    mockRun.mockResolvedValueOnce(
      spawnSuccess(execSuccessStdout([{ path: validInputPath(), result: true }])),
    );
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    await callTool(server, 'opa_exec', {
      inputPaths: [validInputPath()],
      decision: 'data.rbac.allow',
      failDefined: true,
    });
    expect(mockRun.mock.calls[0]![1].args).toContain('--fail-defined');
  });

  it('passes the --fail-non-empty gate flag through to argv', async () => {
    mockRun.mockResolvedValueOnce(
      spawnSuccess(execSuccessStdout([{ path: validInputPath(), result: true }])),
    );
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    await callTool(server, 'opa_exec', {
      inputPaths: [validInputPath()],
      decision: 'data.rbac.allow',
      failNonEmpty: true,
    });
    expect(mockRun.mock.calls[0]![1].args).toContain('--fail-non-empty');
  });

  it('passes --timeout and --v1-compatible through to argv', async () => {
    mockRun.mockResolvedValueOnce(
      spawnSuccess(execSuccessStdout([{ path: validInputPath(), result: true }])),
    );
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    await callTool(server, 'opa_exec', {
      inputPaths: [validInputPath()],
      decision: 'data.rbac.allow',
      timeout: '30s',
      v1Compatible: true,
    });
    const args = mockRun.mock.calls[0]![1].args;
    expect(args).toContain('--timeout');
    expect(args[args.indexOf('--timeout') + 1]).toBe('30s');
    expect(args).toContain('--v1-compatible');
  });

  it('passes --v0-compatible through to argv', async () => {
    mockRun.mockResolvedValueOnce(
      spawnSuccess(execSuccessStdout([{ path: validInputPath(), result: true }])),
    );
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    await callTool(server, 'opa_exec', {
      inputPaths: [validInputPath()],
      decision: 'data.rbac.allow',
      v0Compatible: true,
    });
    expect(mockRun.mock.calls[0]![1].args).toContain('--v0-compatible');
  });

  it('rejects v0Compatible together with v1Compatible', async () => {
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'opa_exec', {
      inputPaths: [validInputPath()],
      decision: 'data.rbac.allow',
      v0Compatible: true,
      v1Compatible: true,
    });
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(mockRun).not.toHaveBeenCalled();
  });

  it('rejects more than one gate flag', async () => {
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'opa_exec', {
      inputPaths: [validInputPath()],
      decision: 'data.rbac.allow',
      fail: true,
      failDefined: true,
    });
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(mockRun).not.toHaveBeenCalled();
  });

  it('gives no verdict without a gate', async () => {
    mockRun.mockResolvedValueOnce(
      spawnSuccess(execSuccessStdout([{ path: validInputPath(), result: true }])),
    );
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool<{ failed: boolean }>(server, 'opa_exec', {
      inputPaths: [validInputPath()],
      decision: 'data.rbac.allow',
    });
    expect(env.ok).toBe(true);
    expect(env.data).not.toHaveProperty('failed');
  });

  it('reports failed:true with parsed results when a gate fires', async () => {
    const entries = [
      { path: validInputPath(), result: true },
      { path: 'other.json', result: false },
    ];
    // A gate flag makes opa exit non-zero, but it still prints the per-file
    // JSON to stdout -- the tool surfaces the results rather than erroring.
    mockRun.mockResolvedValueOnce(spawnFailure(1, '', execSuccessStdout(entries)));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool<{
      failed: boolean;
      count: number;
      results: typeof entries;
    }>(server, 'opa_exec', {
      inputPaths: [validInputPath()],
      decision: 'data.rbac.allow',
      failDefined: true,
    });
    expect(env.ok).toBe(true);
    expect(env.data?.failed).toBe(true);
    expect(env.data?.count).toBe(2);
    expect(env.data?.results).toEqual(entries);
  });

  it('maps a gate-flag non-zero exit with no JSON to EVAL_ERROR', async () => {
    // Non-zero exit with unparseable stdout is a real failure (e.g. the
    // policy did not compile), not a gate decision.
    mockRun.mockResolvedValueOnce(spawnFailure(1, 'rego_parse_error: unexpected token'));
    const server = makeServer();
    registerEvaluationTools(server, baseConfig);
    const env = await callTool(server, 'opa_exec', {
      inputPaths: [validInputPath()],
      decision: 'data.rbac.allow',
      fail: true,
    });
    expect(env.error?.code).toBe('EVAL_ERROR');
    expect((env.error?.details as { stderr?: string })?.stderr).toContain('rego_parse_error');
  });
});
