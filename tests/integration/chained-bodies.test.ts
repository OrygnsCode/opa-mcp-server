/**
 * Rules with a second body, `{ ... } { ... }`, which `opa fmt` in OPA 1.x can
 * take for the head of the rule: formatting then changes what a policy
 * decides, without an error. Whatever formats has to keep the decision.
 */
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';

import { registerAuthoringTools } from '../../src/tools/authoring/index.js';
import { registerHelperTools } from '../../src/tools/helpers/index.js';
import { baseConfig, callTool, makeServer } from '../unit/tools/_helpers.js';

const OPA = process.env['OPA_BINARY'] ?? 'opa';
const REGAL = process.env['REGAL_BINARY'] ?? 'regal';
const hasRegal = spawnSync(REGAL, ['version']).status === 0;
const root = mkdtempSync(join(tmpdir(), 'orygn-chained-'));
afterAll(() => rmSync(root, { recursive: true, force: true }));

const call = <T>(name: string, args: Record<string, unknown>) => {
  const server = makeServer();
  const config = { ...baseConfig, opaBinary: OPA, regalBinary: REGAL, allowedPaths: [root] };
  registerAuthoringTools(server, config);
  registerHelperTools(server, config);
  return callTool<T>(server, name, args);
};

/** What the policy gives for each input. */
function decides(source: string): unknown[] {
  const file = join(root, 'decide.rego');
  writeFileSync(file, source);
  return [{ a: { j: 1 } }, { b: { k: 1 } }, { b: 2, x: 2 }].map((input) => {
    const run = spawnSync(OPA, ['eval', '-d', file, '-I', '--format', 'json', 'data.t'], {
      input: JSON.stringify(input),
      encoding: 'utf8',
    });
    expect(run.status, run.stdout).toBe(0);
    return (JSON.parse(run.stdout) as { result: unknown }).result;
  });
}

const rule = (head: string, first: string, second: string): string =>
  `package t\n\nimport rego.v1\n\n${head} if {\n\t${first}\n} {\n\t# why\n\t${second}\n}\n`;
const FORMS: Record<string, string> = {
  'an object as the key': rule('v contains {"m": m}', 'input.a[m]', 'input.b[m]'),
  'an object as the value': `${rule('f(x) := {"k": x}', 'x == 1', 'x == 2')}\nout := f(input.x)\n`,
  'an object as an argument': `${rule('f({"a": x})', 'x == 1', 'x == 2')}\nout if f({"a": input.x})\n`,
  'two conditions, a comment at the end':
    'package t\n\nimport rego.v1\n\nv contains {"m": m} if {\n\tinput.a[m]\n} {\n\tinput.b[m]\n\tm != "z" # not that one\n}\n',
  'a plain key': rule('v contains m', 'input.a[m]', 'input.b[m]'),
};

describe('a rule with a second body', () => {
  it.each(Object.entries(FORMS))('decides the same after rego_format: %s', async (_, source) => {
    const env = await call<{ formatted: string }>('rego_format', { source });
    expect(env.ok, env.error?.message).toBe(true);
    expect(decides(env.data!.formatted)).toEqual(decides(source));
    expect(env.data!.formatted).toContain('#');
  });

  it('is formatted in place without changing the decision, and rego_fix leaves it alone', async () => {
    const dir = join(root, 'project');
    mkdirSync(dir);
    const file = join(dir, 'p.rego');
    const source = FORMS['an object as the key']!;
    writeFileSync(file, source);
    if (hasRegal) {
      const env = await call('rego_fix', { paths: [dir] });
      expect(env.error?.message).toContain(`${file}:7`);
      expect(readFileSync(file, 'utf8')).toBe(source);
    }
    expect((await call('rego_format_write', { paths: [dir] })).ok).toBe(true);
    expect(readFileSync(file, 'utf8')).not.toBe(source);
    expect(decides(readFileSync(file, 'utf8'))).toEqual(decides(source));
  });

  it('is named when opa cannot format it at all, and no file is written', async () => {
    const dir = join(root, 'stuck');
    mkdirSync(dir);
    const [bad, other] = [join(dir, 'p.rego'), join(dir, 'q.rego')];
    writeFileSync(bad, FORMS['two conditions, a comment at the end']!);
    writeFileSync(other, 'package  q\n');
    const env = await call('rego_format_write', { paths: [dir] });
    // An OPA without the bug formats both.
    if (env.ok) return;
    expect(env.error?.message).toContain(`${bad}:7`);
    expect(readFileSync(other, 'utf8')).toBe('package  q\n');
  });
});

describe('formatting that would lose code', () => {
  // opa 1.23.3 drops what is in the list; a later one may not.
  const lossy = `package t

import rego.v1

p contains v if {
	some v in {
		# "a": input.a,
		"b": [input.b],
		# "c": input.c,
	}
}
`;

  it('is refused, or loses nothing', async () => {
    const file = join(root, 'lossy.rego');
    writeFileSync(file, lossy);
    const formatted = await call<{ formatted: string }>('rego_format', { source: lossy });
    const inPlace = await call('rego_format_write', { paths: [file] });
    expect(inPlace.ok).toBe(formatted.ok);
    if (formatted.ok) {
      expect(formatted.data!.formatted).toContain('"b": [input.b]');
      expect(readFileSync(file, 'utf8')).toContain('"b": [input.b]');
      return;
    }
    for (const env of [formatted, inPlace]) {
      expect(env.error?.code).toBe('OPA_VERSION_UNSUPPORTED');
      expect(env.error?.message).toMatch(/would change what .* says, in the rule p/);
    }
    expect(readFileSync(file, 'utf8')).toBe(lossy);
  });

  it.runIf(hasRegal)('is refused by rego_fix as well, or loses nothing', async () => {
    const dir = join(root, 'lossy');
    mkdirSync(dir);
    const file = join(dir, 'p.rego');
    writeFileSync(file, lossy.replace('p contains', 'p   contains'));
    const env = await call('rego_fix', { paths: [dir], disable: ['directory-package-mismatch'] });
    if (!env.ok) expect(env.error?.message).toMatch(/would change what .* says, in the rule p/);
    expect(readFileSync(file, 'utf8')).toContain('"b": [input.b]');
  });
});
