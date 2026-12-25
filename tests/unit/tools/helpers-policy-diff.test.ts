import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { baseConfig, callTool, fixturePath, makeServer, spawnUnreachable } from './_helpers.js';

vi.mock('../../../src/lib/subprocess.js', () => ({
  runBinary: vi.fn(),
}));

import { runBinary } from '../../../src/lib/subprocess.js';
import {
  diffValues,
  extractResultValue,
  registerRegoPolicyDiff,
  resultChanges,
  type RegoPolicyDiffOutput,
} from '../../../src/tools/helpers/policy-diff.js';

const mockRun = vi.mocked(runBinary);
const okSpawn = {
  exitCode: 0,
  stdout: '',
  stderr: '',
  timedOut: false,
  aborted: false,
  durationMs: 1,
};

// OPA eval --format=json output helpers
const opaResult = (value: unknown): string =>
  JSON.stringify({
    result: [{ expressions: [{ value, text: 'data.test', location: { row: 1, col: 1 } }] }],
  });
const opaEmpty = '{}';
const opaError = (msg: string): string =>
  JSON.stringify({ errors: [{ message: msg, code: 'rego_parse_error' }] });

beforeEach(() => {
  mockRun.mockReset();
  mockRun.mockResolvedValue({ ...okSpawn });
});

afterEach(() => {
  vi.restoreAllMocks();
});

// ─── extractResultValue() ─────────────────────────────────────────────────────

describe('extractResultValue()', () => {
  it('returns undefined for empty stdout', () => {
    expect(extractResultValue('')).toBeUndefined();
    expect(extractResultValue('   ')).toBeUndefined();
  });

  it('returns undefined for "{}" (OPA undefined result)', () => {
    expect(extractResultValue('{}')).toBeUndefined();
  });

  it('extracts a boolean true value', () => {
    expect(extractResultValue(opaResult(true))).toBe(true);
  });

  it('extracts a boolean false value', () => {
    expect(extractResultValue(opaResult(false))).toBe(false);
  });

  it('extracts a plain object value', () => {
    const obj = { allow: true, roles: ['admin'] };
    expect(extractResultValue(opaResult(obj))).toEqual(obj);
  });

  it('extracts a null value', () => {
    expect(extractResultValue(opaResult(null))).toBeNull();
  });

  it('returns undefined for {"result":[]} (empty result array)', () => {
    expect(extractResultValue(JSON.stringify({ result: [] }))).toBeUndefined();
  });

  it('returns the full result array for multiple result rows', () => {
    const multiRow = {
      result: [
        { expressions: [{ value: true }], bindings: { x: 1 } },
        { expressions: [{ value: true }], bindings: { x: 2 } },
      ],
    };
    const extracted = extractResultValue(JSON.stringify(multiRow));
    expect(Array.isArray(extracted)).toBe(true);
    expect((extracted as unknown[]).length).toBe(2);
  });

  it('returns undefined on unparseable stdout', () => {
    expect(extractResultValue('not json')).toBeUndefined();
  });

  // `data.t.r[user] == "admin"` is true on both sides whoever `user` is; the
  // binding is what differs.
  it('keeps the bindings of a single row', () => {
    const row = (user: string) =>
      JSON.stringify({ result: [{ expressions: [{ value: true }], bindings: { user } }] });
    expect(extractResultValue(row('alice'))).toEqual({ value: true, bindings: { user: 'alice' } });
    expect(
      diffValues(extractResultValue(row('alice')), extractResultValue(row('mallory'))),
    ).toEqual(['bindings.user']);
  });

  it('compares numbers by exact value when asked to', () => {
    const out = (n: string) => `{"result":[{"expressions":[{"value":${n}}]}]}`;
    const a = out('9007199254740993');
    const b = out('9007199254740992');
    expect(diffValues(extractResultValue(a, true), extractResultValue(b, true))).toEqual(['.']);
    // And shows every digit.
    expect(JSON.stringify(extractResultValue(a))).toBe('9007199254740993');
    expect(
      diffValues(extractResultValue(out('1.0'), true), extractResultValue(out('1'), true)),
    ).toEqual([]);
  });
});

// ─── resultChanges() ──────────────────────────────────────────────────────────

describe('resultChanges()', () => {
  const result = (value: unknown) => ({ shown: value, exact: value });

  it('tells a set by its members, not by where they are in the printed list', () => {
    const a = result(['a', 'b', 'c']);
    const b = result(['b', 'bb', 'c']);
    expect(resultChanges(a, b, new Set(['[]']))).toEqual({
      changedPaths: ['.'],
      added: ['bb'],
      removed: ['a'],
    });
    expect(resultChanges(a, b, new Set())).toEqual({ changedPaths: ['[0]', '[1]'] });
  });

  it('finds sets inside an object, and leaves its lists to their indexes', () => {
    const a = result({ deny: [{ msg: 'x' }], steps: ['a', 'b'], n: 1 });
    const b = result({ deny: [], steps: ['a', 'c'], n: 1 });
    expect(resultChanges(a, b, new Set(['["deny"]']))).toEqual({
      changedPaths: ['deny', 'steps[1]'],
      sets: [{ path: 'deny', added: [], removed: [{ msg: 'x' }] }],
    });
  });
});

// ─── diffValues() ─────────────────────────────────────────────────────────────

describe('diffValues()', () => {
  it('returns [] for two identical primitives', () => {
    expect(diffValues(true, true)).toHaveLength(0);
    expect(diffValues(42, 42)).toHaveLength(0);
    expect(diffValues('a', 'a')).toHaveLength(0);
  });

  it('returns ["."] for two different primitives at root', () => {
    expect(diffValues(true, false)).toEqual(['.']);
    expect(diffValues(1, 2)).toEqual(['.']);
  });

  it('returns ["."] when one side is undefined and other is not', () => {
    expect(diffValues(undefined, true)).toEqual(['.']);
    expect(diffValues(true, undefined)).toEqual(['.']);
    expect(diffValues(undefined, undefined)).toHaveLength(0);
  });

  it('returns ["."] when types differ (object vs primitive)', () => {
    expect(diffValues({ a: 1 }, 1)).toEqual(['.']);
    expect(diffValues(null, {})).toEqual(['.']);
  });

  it('returns [] for two identical shallow objects', () => {
    expect(diffValues({ a: 1, b: 2 }, { a: 1, b: 2 })).toHaveLength(0);
  });

  it('returns the differing key for a single changed field', () => {
    const result = diffValues({ allow: true }, { allow: false });
    expect(result).toEqual(['allow']);
  });

  it('returns the key for a field present in A but missing in B', () => {
    const result = diffValues({ allow: true, extra: 1 }, { allow: true });
    expect(result).toEqual(['extra']);
  });

  it('returns the key for a field present in B but missing in A', () => {
    const result = diffValues({ allow: true }, { allow: true, extra: 1 });
    expect(result).toEqual(['extra']);
  });

  it('returns nested dot-path for deeply changed field', () => {
    const a = { user: { role: 'admin' } };
    const b = { user: { role: 'viewer' } };
    expect(diffValues(a, b)).toEqual(['user.role']);
  });

  it('returns ["."] for arrays with different lengths', () => {
    expect(diffValues([1, 2], [1])).toEqual(['.']);
    expect(diffValues([], [1])).toEqual(['.']);
  });

  it('returns [] for two identical arrays', () => {
    expect(diffValues([1, 2, 3], [1, 2, 3])).toHaveLength(0);
  });

  it('returns bracket-path for a changed array element', () => {
    expect(diffValues([1, 2, 3], [1, 9, 3])).toEqual(['[1]']);
  });

  it('returns multiple paths when several things differ', () => {
    const a = { allow: true, role: 'admin' };
    const b = { allow: false, role: 'viewer' };
    const result = diffValues(a, b);
    expect(result).toContain('allow');
    expect(result).toContain('role');
    expect(result).toHaveLength(2);
  });

  it('uses path prefix correctly in nested arrays', () => {
    const a = { items: [1, 2] };
    const b = { items: [1, 9] };
    expect(diffValues(a, b)).toEqual(['items[1]']);
  });
});

// ─── rego_policy_diff tool ────────────────────────────────────────────────────

describe('rego_policy_diff tool', () => {
  it('returns equal: true when both policies produce identical results', async () => {
    mockRun.mockResolvedValueOnce({ ...okSpawn, stdout: opaResult(true) });
    mockRun.mockResolvedValueOnce({ ...okSpawn, stdout: opaResult(true) });
    const server = makeServer();
    registerRegoPolicyDiff(server, baseConfig);
    const env = await callTool<RegoPolicyDiffOutput>(server, 'rego_policy_diff', {
      sourceA: 'package x\nimport rego.v1\nallow if true',
      sourceB: 'package x\nimport rego.v1\nallow if true',
      query: 'data.x.allow',
      explore: false,
    });
    expect(env.ok).toBe(true);
    expect(env.data?.equal).toBe(true);
    expect(env.data?.changedPaths).toHaveLength(0);
    expect(env.data?.resultA).toBe(true);
    expect(env.data?.resultB).toBe(true);
  });

  it('returns equal: false and changedPaths when results differ', async () => {
    mockRun.mockResolvedValueOnce({ ...okSpawn, stdout: opaResult(true) });
    mockRun.mockResolvedValueOnce({ ...okSpawn, stdout: opaEmpty });
    const server = makeServer();
    registerRegoPolicyDiff(server, baseConfig);
    const env = await callTool<RegoPolicyDiffOutput>(server, 'rego_policy_diff', {
      sourceA: 'package x',
      sourceB: 'package x',
      query: 'data.x.allow',
      explore: false,
    });
    expect(env.ok).toBe(true);
    expect(env.data?.equal).toBe(false);
    expect(env.data?.changedPaths).toEqual(['.']);
    // Both evals use inline source, so both go through withTempSource()'s async
    // writeFile. With Promise.all the write completion order is non-deterministic
    // across platforms -- assert the set of values rather than their assignment.
    const results = [env.data?.resultA, env.data?.resultB];
    expect(results).toContain(true);
    expect(results).toContain(undefined);
  });

  it('calls two undefined results neither equal nor different', async () => {
    mockRun.mockResolvedValueOnce({ ...okSpawn, stdout: opaEmpty });
    mockRun.mockResolvedValueOnce({ ...okSpawn, stdout: opaEmpty });
    const server = makeServer();
    registerRegoPolicyDiff(server, baseConfig);
    const env = await callTool<RegoPolicyDiffOutput>(server, 'rego_policy_diff', {
      sourceA: 'package x',
      sourceB: 'package x',
      query: 'data.x.allow',
      explore: false,
    });
    expect(env.ok).toBe(true);
    expect(env.data).toMatchObject({ equal: null, definedA: false, definedB: false });
    expect(env.data?.note).toMatch(/nothing was compared/);
  });

  it('echoes the query in output', async () => {
    mockRun.mockResolvedValueOnce({ ...okSpawn, stdout: opaEmpty });
    mockRun.mockResolvedValueOnce({ ...okSpawn, stdout: opaEmpty });
    const server = makeServer();
    registerRegoPolicyDiff(server, baseConfig);
    const env = await callTool<RegoPolicyDiffOutput>(server, 'rego_policy_diff', {
      sourceA: 'package x',
      sourceB: 'package x',
      query: 'data.x.allow',
      explore: false,
    });
    expect(env.ok).toBe(true);
    expect(env.data?.query).toBe('data.x.allow');
  });

  it('returns INVALID_REGO when policy A fails to evaluate', async () => {
    mockRun.mockResolvedValueOnce({
      ...okSpawn,
      exitCode: 2,
      stdout: opaError('unexpected token'),
      stderr: '1 error occurred',
    });
    mockRun.mockResolvedValueOnce({ ...okSpawn, stdout: opaResult(true) });
    const server = makeServer();
    registerRegoPolicyDiff(server, baseConfig);
    const env = await callTool(server, 'rego_policy_diff', {
      sourceA: 'package bad\n[broken',
      sourceB: 'package x',
      query: 'data.bad.allow',
      explore: false,
    });
    expect(env.ok).toBe(false);
    expect((env as { error: { code: string } }).error.code).toBe('INVALID_REGO');
    // opa eval --format=json reports why on stdout; that is what the caller gets.
    const details = env.error?.details as { errors?: Array<{ message?: string }> };
    expect(details.errors?.[0]?.message).toBe('unexpected token');
  });

  it('returns EVAL_ERROR when a side fails at runtime', async () => {
    // Both sides write a temp file before spawning, so either may reach opa
    // first; both fail alike, and A is the one reported.
    mockRun.mockResolvedValue({
      ...okSpawn,
      exitCode: 2,
      stdout: JSON.stringify({
        errors: [
          {
            message: 'complete rules must not produce multiple outputs',
            code: 'eval_conflict_error',
          },
        ],
      }),
    });
    const server = makeServer();
    registerRegoPolicyDiff(server, baseConfig);
    const env = await callTool(server, 'rego_policy_diff', {
      sourceA: 'package x',
      sourceB: 'package x',
      query: 'data.x.allow',
      explore: false,
    });
    expect(env.error?.code).toBe('EVAL_ERROR');
    expect(env.error?.message).toBe('Policy A failed to evaluate.');
  });

  it('returns INVALID_REGO when policy B fails to evaluate', async () => {
    mockRun.mockResolvedValueOnce({ ...okSpawn, stdout: opaResult(true) });
    mockRun.mockResolvedValueOnce({
      ...okSpawn,
      exitCode: 2,
      stderr: 'rego_parse_error',
    });
    const server = makeServer();
    registerRegoPolicyDiff(server, baseConfig);
    const env = await callTool(server, 'rego_policy_diff', {
      sourceA: 'package x',
      sourceB: 'package bad\n[broken',
      query: 'data.x.allow',
      explore: false,
    });
    expect(env.ok).toBe(false);
    expect((env as { error: { code: string } }).error.code).toBe('INVALID_REGO');
  });

  it('returns OPA_BINARY_NOT_FOUND when the binary is unreachable', async () => {
    mockRun.mockResolvedValueOnce(spawnUnreachable());
    mockRun.mockResolvedValueOnce(spawnUnreachable());
    const server = makeServer();
    registerRegoPolicyDiff(server, baseConfig);
    const env = await callTool(server, 'rego_policy_diff', {
      sourceA: 'package x',
      sourceB: 'package x',
      query: 'data.x.allow',
    });
    expect(env.ok).toBe(false);
    expect((env as { error: { code: string } }).error.code).toBe('OPA_BINARY_NOT_FOUND');
  });

  it('returns INVALID_INPUT when neither sourceA nor pathA is given', async () => {
    const server = makeServer();
    registerRegoPolicyDiff(server, baseConfig);
    const env = await callTool(server, 'rego_policy_diff', {
      sourceB: 'package x',
      query: 'data.x.allow',
    });
    expect(env.ok).toBe(false);
    expect((env as { error: { code: string } }).error.code).toBe('INVALID_INPUT');
  });

  it('returns INVALID_INPUT when both sourceA and pathA are given', async () => {
    const server = makeServer();
    registerRegoPolicyDiff(server, baseConfig);
    const env = await callTool(server, 'rego_policy_diff', {
      sourceA: 'package x',
      pathA: fixturePath('policies', 'valid', 'rbac.rego'),
      sourceB: 'package x',
      query: 'data.x.allow',
    });
    expect(env.ok).toBe(false);
    expect((env as { error: { code: string } }).error.code).toBe('INVALID_INPUT');
  });

  it('returns INVALID_INPUT when neither sourceB nor pathB is given', async () => {
    const server = makeServer();
    registerRegoPolicyDiff(server, baseConfig);
    const env = await callTool(server, 'rego_policy_diff', {
      sourceA: 'package x',
      query: 'data.x.allow',
    });
    expect(env.ok).toBe(false);
    expect((env as { error: { code: string } }).error.code).toBe('INVALID_INPUT');
  });

  it('returns INVALID_INPUT when both input and inputPath are given', async () => {
    const server = makeServer();
    registerRegoPolicyDiff(server, baseConfig);
    const env = await callTool(server, 'rego_policy_diff', {
      sourceA: 'package x',
      sourceB: 'package x',
      query: 'data.x.allow',
      input: { role: 'admin' },
      inputPath: fixturePath('inputs', 'rbac.json'),
    });
    expect(env.ok).toBe(false);
    expect((env as { error: { code: string } }).error.code).toBe('INVALID_INPUT');
  });

  it('returns PATH_NOT_ALLOWED for pathA outside allowed roots', async () => {
    const server = makeServer();
    registerRegoPolicyDiff(server, baseConfig);
    const env = await callTool(server, 'rego_policy_diff', {
      pathA: '/etc/passwd',
      sourceB: 'package x',
      query: 'data.x.allow',
    });
    expect(env.ok).toBe(false);
    expect((env as { error: { code: string } }).error.code).toBe('PATH_NOT_ALLOWED');
    expect(mockRun).not.toHaveBeenCalled();
  });

  it('returns PATH_NOT_ALLOWED for pathB outside allowed roots', async () => {
    const server = makeServer();
    registerRegoPolicyDiff(server, baseConfig);
    const env = await callTool(server, 'rego_policy_diff', {
      sourceA: 'package x',
      pathB: '/etc/passwd',
      query: 'data.x.allow',
    });
    expect(env.ok).toBe(false);
    expect((env as { error: { code: string } }).error.code).toBe('PATH_NOT_ALLOWED');
    expect(mockRun).not.toHaveBeenCalled();
  });

  it('surfaces changedPaths for object results with nested differences', async () => {
    const objA = { allow: true, reasons: ['admin-grant'] };
    const objB = { allow: false, reasons: [] };
    mockRun.mockResolvedValueOnce({ ...okSpawn, stdout: opaResult(objA) });
    mockRun.mockResolvedValueOnce({ ...okSpawn, stdout: opaResult(objB) });
    const server = makeServer();
    registerRegoPolicyDiff(server, baseConfig);
    const env = await callTool<RegoPolicyDiffOutput>(server, 'rego_policy_diff', {
      sourceA: 'package x',
      sourceB: 'package x',
      query: 'data.x',
      explore: false,
    });
    expect(env.ok).toBe(true);
    expect(env.data?.equal).toBe(false);
    expect(env.data?.changedPaths).toContain('allow');
    expect(env.data?.changedPaths).toContain('reasons');
  });

  it('accepts pathA pointing to fixture file', async () => {
    mockRun.mockResolvedValueOnce({ ...okSpawn, stdout: opaResult(true) });
    mockRun.mockResolvedValueOnce({ ...okSpawn, stdout: opaResult(true) });
    const server = makeServer();
    registerRegoPolicyDiff(server, baseConfig);
    const env = await callTool<RegoPolicyDiffOutput>(server, 'rego_policy_diff', {
      pathA: fixturePath('policies', 'valid', 'rbac.rego'),
      pathB: fixturePath('policies', 'valid', 'rbac.rego'),
      query: 'data.rbac.allow',
      input: { role: 'admin' },
    });
    expect(env.ok).toBe(true);
    expect(env.data?.equal).toBe(true);
    // Verify subprocess was called twice (both evals ran)
    expect(mockRun).toHaveBeenCalledTimes(2);
  });
});

describe('rego_policy_diff on a batch of inputs', () => {
  const A = fixturePath('policies', 'valid', 'rbac.rego');
  const B = fixturePath('policies', 'valid', 'http_authz.rego');
  const runtimeError = JSON.stringify({
    errors: [
      { code: 'eval_conflict_error', message: 'complete rules must not produce multiple outputs' },
    ],
  });

  // Answer by policy and by the input piped in: the batch runs in parallel.
  // A allows x == 1, B allows x == 2, and x == 99 raises a conflict in both.
  beforeEach(() => {
    const rules = JSON.stringify({ virtual: [['data', 'x', 'allow'].map((value) => ({ value }))] });
    mockRun.mockImplementation((_bin, opts) => {
      if (opts.args[0] === 'deps') return Promise.resolve({ ...okSpawn, stdout: rules });
      const side = opts.args.includes(A) ? 1 : 2;
      const { x } = JSON.parse(opts.stdin!) as { x: number };
      if (x === 99) return Promise.resolve({ ...okSpawn, exitCode: 1, stdout: runtimeError });
      return Promise.resolve({ ...okSpawn, stdout: x === side ? opaResult(true) : opaEmpty });
    });
  });

  const diff = (inputs: unknown[]) => {
    const server = makeServer();
    registerRegoPolicyDiff(server, { ...baseConfig, allowedPaths: [fixturePath()] });
    return callTool<{
      equal: boolean;
      differing: number;
      errorCount: number;
      note?: string;
      batch: Array<Record<string, unknown>>;
    }>(server, 'rego_policy_diff', { pathA: A, pathB: B, query: 'data.x.allow', inputs });
  };

  it('compares both policies on every input, in order', async () => {
    const env = await diff([{ x: 1 }, { x: 2 }, { x: 3 }]);
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    expect(env.data?.equal).toBe(false);
    expect(env.data?.differing).toBe(2);
    expect(env.data?.batch[0]).toMatchObject({
      index: 0,
      equal: false,
      definedA: true,
      definedB: false,
    });
    expect(env.data?.batch[1]).toMatchObject({
      index: 1,
      equal: false,
      definedA: false,
      definedB: true,
    });
    // Undefined on both sides is agreement, and said to be that.
    const undefinedOnBoth = { index: 2, equal: true, definedA: false, definedB: false };
    expect(env.data?.batch[2]).toEqual(undefinedOnBoth);
  });

  it('reports a runtime error in its own entry and compares the rest', async () => {
    const env = await diff([{ x: 99 }, { x: 3 }]);
    expect(env.ok).toBe(true);
    expect(env.data?.errorCount).toBe(1);
    expect(env.data?.batch[0]).toMatchObject({ index: 0, error: { code: 'EVAL_ERROR' } });
    expect(env.data?.batch[1]).toMatchObject({ index: 1, equal: true, definedA: false });
  });

  it('calls a batch no policy gave a value for neither equal nor different', async () => {
    const env = await diff([{ x: 3 }, { x: 4 }]);
    expect(env.data).toMatchObject({ equal: null, differing: 0 });
    expect(env.data?.note).toMatch(/nothing was compared/);
  });

  it('gives up the results before the verdict when the response is too large', async () => {
    const long = 'x'.repeat(2000);
    mockRun.mockImplementation((_bin, opts) => {
      if (opts.args.at(-1)!.includes('walk(')) return Promise.resolve({ ...okSpawn, exitCode: 1 });
      const side = opts.args.includes(A) ? 'a' : 'b';
      const { x } = JSON.parse(opts.stdin!) as { x: number };
      const value = x % 10 === 0 ? { side, long } : { long };
      return Promise.resolve({ ...okSpawn, stdout: opaResult(value) });
    });
    const inputs = Array.from({ length: 40 }, (_, x) => ({ x }));
    const cap = async (maxResponseBytes: number) => {
      const server = makeServer();
      const allowedPaths = [fixturePath()];
      registerRegoPolicyDiff(server, { ...baseConfig, allowedPaths, maxResponseBytes });
      const env = await callTool<{ batch: Array<Record<string, unknown>> }>(
        server,
        'rego_policy_diff',
        { pathA: A, pathB: B, query: 'data.x', inputs },
      );
      expect(env.data).toMatchObject({ equal: false, differing: 4 });
      expect(env.data?.batch.filter((e) => e['equal'] === false).map((e) => e['index'])).toEqual([
        0, 10, 20, 30,
      ]);
      return env.data!.batch;
    };
    const some = await cap(20_000);
    expect(some).toHaveLength(40);
    expect(some[0]).toHaveProperty('resultA.side', 'a');
    const few = await cap(1500);
    expect(few).toHaveLength(4);
    expect(few[0]).toEqual({
      index: 0,
      equal: false,
      definedA: true,
      definedB: true,
      changedPaths: ['side'],
      resultsOmitted: true,
    });
  });

  it('fails once when a policy does not compile, since no input can fix that', async () => {
    mockRun.mockImplementation(() =>
      Promise.resolve({ ...okSpawn, exitCode: 1, stdout: opaError('unexpected eof token') }),
    );
    const env = await diff(Array.from({ length: 12 }, (_, x) => ({ x })));
    expect(env.error?.code).toBe('INVALID_REGO');
    expect(mockRun.mock.calls.length).toBeLessThan(24);
  });

  it('refuses a file name where the content belongs, and points out rounded integers', async () => {
    const byName = await diff([{ x: 1 }, 'input.json']);
    expect(byName.error?.message).toMatch(/`inputs\[1\]` is the text "input\.json"/);
    const server = makeServer();
    registerRegoPolicyDiff(server, baseConfig);
    const source = await callTool(server, 'rego_policy_diff', {
      sourceA: 'authz.rego',
      sourceB: 'package x',
      query: 'data.x.allow',
    });
    expect(source.error?.hint).toBe('Pass the file as `pathA`.');
    // eslint-disable-next-line no-loss-of-precision -- what a client's JSON is read into
    const rounded = await diff([{ x: 1, id: 9007199254740993 }]);
    expect(rounded.warnings?.[0]).toMatch(/`inputs\[0\]\.id` arrived as/);
  });

  it('refuses inputs together with input', async () => {
    const server = makeServer();
    registerRegoPolicyDiff(server, baseConfig);
    const env = await callTool(server, 'rego_policy_diff', {
      sourceA: 'package x',
      sourceB: 'package x',
      query: 'data.x.allow',
      input: {},
      inputs: [{}],
    });
    expect(env.error?.code).toBe('INVALID_INPUT');
  });
});
