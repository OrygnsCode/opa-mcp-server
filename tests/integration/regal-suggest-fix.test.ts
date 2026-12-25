/**
 * rego_suggest_fix on what the real `opa check` and `regal lint` print, so
 * the messages it looks for are the ones they use.
 */
import { spawnSync } from 'node:child_process';
import { describe, expect, it } from 'vitest';

import { registerRegoCheck, type RegoCheckOutput } from '../../src/tools/authoring/check.js';
import {
  registerRegoSuggestFix,
  type RegoSuggestFixOutput,
} from '../../src/tools/helpers/suggest-fix.js';
import { baseConfig, callTool, makeServer } from '../unit/tools/_helpers.js';

const OPA = process.env['OPA_BINARY'] ?? 'opa';
const version = /Version:\s*(\d+)\.(\d+)/.exec(
  spawnSync(OPA, ['version'], { encoding: 'utf8', windowsHide: true }).stdout ?? '',
);
const [major, minor] = [Number(version?.[1] ?? 0), Number(version?.[2] ?? 0)];

const server = makeServer();
registerRegoCheck(server, { ...baseConfig, opaBinary: OPA });
registerRegoSuggestFix(server, { ...baseConfig, opaBinary: OPA });

/** Check a module, then ask about its errors exactly as rego_check returned them. */
async function advice(body: string) {
  const check = await callTool<RegoCheckOutput>(server, 'rego_check', {
    source: `package a\n\n${body}\n`,
    strict: true,
  });
  expect(check.data?.errors.length, JSON.stringify(check)).toBeGreaterThan(0);
  const env = await callTool<RegoSuggestFixOutput>(server, 'rego_suggest_fix', {
    diagnostics: check.data!.errors,
  });
  return env.data!.suggestions;
}

// OPA before 1.0 reads these modules as v0 and prints other messages.
describe.runIf(major >= 1)('rego_suggest_fix on the errors of opa check', () => {
  it.each([
    ['allow if json.macth_schema({}, {})', /Did you mean `json\.match_schema`\?/, 'high'],
    ['allow if strings.split("a", ",") == ["a"]', /Did you mean `split`/, 'medium'],
    ['allow if is_admn(input.user)', /Nothing defines a function `is_admn`/, 'medium'],
    ['allow if data.lib.ok(input)', /pass its folder in `paths`/, 'medium'],
    ['allow if startswith("a")', /`startswith\(search: string, base: string\) -> boolean`/, 'high'],
    ['allow if startswith(1, "a")', /number, order and types/, 'high'],
    ['deny[msg] {\n\tmsg := "x"\n}', /before OPA 1\.0.*rego_migrate_v1/, 'high'],
    ['allow if any([input.x])', /OPA 1\.0 removed `any`/, 'high'],
    ["allow if input.x == 'a'", /double quotes/, 'medium'],
    ['allow if !input.x', /negation is `not`/, 'medium'],
    ['allow if input.x && input.y', /no `&&`/, 'medium'],
    ['allow if input.x || input.y', /no `\|\|`/, 'medium'],
    ['allow if input.x; input.y', /Put several in braces/, 'medium'],
    ['allow if {\n\tinput.x', /not closed/, 'high'],
    ['allow if input.x == "a', /not closed/, 'high'],
    ['import foo.bar\n\nallow if bar', /write `import data\.foo`/, 'high'],
    ['import data.foo\n\nallow if input.y', /Nothing uses `import data\.foo`/, 'high'],
    ['allow if {\n\tx := 1\n\tinput.y\n}', /`x` is assigned and never used/, 'high'],
    ['f(x, y) := x', /does not use `y`/, 'high'],
    ['allow if {\n\tx := 1\n\tx := 2\n}', /`x` already has a value/, 'high'],
    ['allow if 1 == "a"', /different types/, 'medium'],
    ['allow if x == input.y', /`x` never gets a value/, 'high'],
    ['p if q\n\nq if p', /depends on itself/, 'high'],
    ['default p := 1\n\ndefault p := 2', /more than one `default`/, 'high'],
    ['p := 1\n\np(_) := 2', /different kinds of rule/, 'high'],
    ['p := {"x": 1}\n\nallow if p.y == 1', /Nothing is ever at `data\.a\.p\.y`/, 'medium'],
    ['allow if input.x := 1', /To compare, write `==`/, 'high'],
  ])('%j', async (body, expected, confidence) => {
    const [first] = await advice(body);
    expect(first!.suggestion).toMatch(expected);
    expect(first!.confidence).toBe(confidence);
  });

  it('does not take `or` without its import for syntax from before 1.0', async () => {
    const all = await advice('allow if input.a or input.b');
    for (const { suggestion } of all) {
      expect(suggestion).toMatch(/`import rego\.v2`/);
      expect(suggestion).not.toMatch(/rego_migrate_v1/);
    }
  });

  it('does not offer a built-in the target version lacks as the name meant', async () => {
    const check = await callTool<RegoCheckOutput>(server, 'rego_check', {
      source: 'package a\n\nimport rego.v1\n\nallow if strings.count("aa", "a") == 2\n',
      capabilities: 'v0.60.0',
    });
    const env = await callTool<RegoSuggestFixOutput>(server, 'rego_suggest_fix', {
      diagnostics: check.data!.errors,
    });
    const [first] = env.data!.suggestions;
    expect(first!.message).toContain('strings.count');
    expect(first!.suggestion).toMatch(/is a built-in of the installed OPA, but not of the version/);
    expect(first!.suggestion).not.toMatch(/Did you mean/);
  });

  it.runIf(major > 1 || minor >= 22)('has nothing to correct in a Rego v2 module', async () => {
    const check = await callTool<RegoCheckOutput>(server, 'rego_check', {
      source: 'package a\n\nimport rego.v2\n\nallow if input.a or input.b\n',
    });
    expect(check.data?.valid).toBe(true);
  });
});

describe.runIf(major < 1)('rego_suggest_fix on an OPA before 1.0', () => {
  it('says what `import rego.v2` needs', async () => {
    const [first] = await advice('import rego.v2\n\nallow = true');
    expect(first!.suggestion).toMatch(/needs OPA 1\.22 or later/);
  });
});
