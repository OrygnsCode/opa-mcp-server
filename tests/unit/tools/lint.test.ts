import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../../src/lib/subprocess.js', () => ({ runBinary: vi.fn() }));

import { runBinary } from '../../../src/lib/subprocess.js';
import { registerRegoLint, type RegoLintOutput } from '../../../src/tools/authoring/lint.js';
import { baseConfig, callTool, makeServer, spawnFailure, spawnSuccess } from './_helpers.js';

const mockRun = vi.mocked(runBinary);
let root: string;

beforeEach(async () => {
  mockRun.mockReset();
  root = await mkdtemp(join(tmpdir(), 'orygn-lint-'));
  await mkdir(join(root, '.regal', 'rules'), { recursive: true });
  await writeFile(join(root, '.regal', 'config.yaml'), 'rules: {}\n');
  await writeFile(join(root, 'p.rego'), 'package p\n\nx if data.lib.y\n');
  await writeFile(join(root, 'alone.rego'), 'package p\n\nx := 1\n');
});
afterEach(async () => {
  await rm(root, { recursive: true, force: true });
});

function lint(args: Record<string, unknown>) {
  const server = makeServer();
  registerRegoLint(server, { ...baseConfig, allowedPaths: [root] });
  return callTool<RegoLintOutput>(server, 'rego_lint', args);
}

const report = (extra: Record<string, unknown> = {}, scanned = 2) =>
  spawnSuccess(JSON.stringify({ violations: [], summary: { files_scanned: scanned }, ...extra }));

describe('rego_lint', () => {
  it('drops the notices that only say a rule does not apply', async () => {
    mockRun.mockResolvedValueOnce(
      report({ notices: [{ title: 'use-if', level: 'notice', severity: 'none' }] }),
    );
    const env = await lint({ paths: [root] });
    expect(env).toEqual({ ok: true, data: { violations: [], summary: { files_scanned: 2 } } });
  });

  it('keeps a notice about a rule that could not run, under both names', async () => {
    const notice = { title: 'no-capability', level: 'notice', severity: 'warning' };
    mockRun.mockResolvedValueOnce(report({ notices: [notice, { severity: 'none' }] }));
    const env = await lint({ paths: [root] });
    expect(env.data?.regalNotices).toEqual([notice]);
    expect(env.data?.notices).toEqual([notice]);
  });

  it('reports absolute file names for a project linted by relative ones', async () => {
    const violations = [{ title: 't', location: { file: join('sub', 'p.rego'), row: 3 } }];
    mockRun.mockResolvedValueOnce(report({ violations }));
    const env = await lint({ paths: [root] });
    expect(env.data?.violations[0]?.location).toEqual({
      file: join(root, 'sub', 'p.rego'),
      row: 3,
    });
  });

  it('says what linting one file leaves unchecked, only when it refers to other modules', async () => {
    mockRun.mockResolvedValue(report({}, 1));
    expect((await lint({ paths: [join(root, 'p.rego')] })).warnings?.[0]).toMatch(
      /Only one file was linted/,
    );
    expect((await lint({ paths: [join(root, 'alone.rego')] })).warnings).toBeUndefined();
    expect((await lint({ paths: [root] })).warnings).toBeUndefined();
  });

  it('does not let a run that linted nothing read as a clean one', async () => {
    mockRun.mockResolvedValueOnce(report({}, 0));
    expect((await lint({ paths: [root] })).warnings?.[0]).toMatch(/^No file was linted/);
  });

  it('names a rule Regal does not have', async () => {
    mockRun.mockResolvedValueOnce(
      spawnFailure(1, 'input validation error(s):\n  - unknown rule: no-such-rule\n'),
    );
    const env = await lint({ paths: [root], disable: ['no-such-rule'] });
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(env.error?.message).toBe('Regal has no such rule: no-such-rule.');
  });

  it("loads the project's custom rules for inline source linted with its configuration", async () => {
    mockRun.mockResolvedValue(report({}, 1));
    const rules = join(root, '.regal', 'rules');
    await lint({ source: 'package a\n', configFile: join(root, '.regal', 'config.yaml') });
    await lint({ source: 'package a\n' });
    await lint({ paths: [root], configFile: join(root, '.regal', 'config.yaml') });
    const [withConfig, without, onPaths] = mockRun.mock.calls.map(([, o]) => o.args);
    expect(withConfig![withConfig!.indexOf('--rules') + 1]).toBe(rules);
    expect(without).not.toContain('--rules');
    // Regal finds them itself for files in the project.
    expect(onPaths).not.toContain('--rules');
  });
});
