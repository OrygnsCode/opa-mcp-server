/**
 * Real-binary tests for how regal finds its configuration.
 *
 * Regal locates `.regal/config.yaml` by walking up from its own working
 * directory, never from the files it is asked to lint. Spawned without one it
 * inherited this server's, which for a stdio server is wherever the client
 * launched it. Two consequences, both verified against regal 0.30.0 before
 * being asserted: a project's own configuration was ignored, and a
 * configuration sitting above the server's directory was applied to every
 * call, including inline source that belongs to no project.
 */
import { spawnSync } from 'node:child_process';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';

import type { Config } from '../../src/config.js';
import { registerAuthoringTools } from '../../src/tools/authoring/index.js';
import { callTool, makeServer } from '../unit/tools/_helpers.js';

const REGAL = process.env['REGAL_BINARY'] ?? 'regal';

/** A rule regal reports unless configuration turns it off. */
const CAMEL_POLICY = 'package q\n\nallowThing if true\n';

/** Turns off the two rules the fixture would otherwise trip. */
const CONFIG = `rules:
  style:
    prefer-snake-case:
      level: ignore
    opa-fmt:
      level: ignore
`;

interface LintOutput {
  violations?: Array<{ title?: string }>;
}

let available = false;
let workDir: string;
let projectDir: string;
let server: ReturnType<typeof makeServer>;

const titles = (env: { data?: LintOutput }): string[] =>
  (env.data?.violations ?? []).map((v) => v.title ?? '');

beforeAll(async () => {
  const v = spawnSync(REGAL, ['version'], { encoding: 'utf8', windowsHide: true });
  available = v.status === 0;

  workDir = await mkdtemp(join(tmpdir(), 'orygn-regal-config-'));
  projectDir = join(workDir, 'project');
  await mkdir(join(projectDir, '.regal'), { recursive: true });
  await writeFile(join(projectDir, '.regal', 'config.yaml'), CONFIG);
  await writeFile(join(projectDir, 'camel.rego'), CAMEL_POLICY);

  const config: Config = {
    opaUrl: 'http://localhost:8181',
    opaBinary: process.env['OPA_BINARY'] ?? 'opa',
    regalBinary: REGAL,
    conftestBinary: 'conftest',
    subprocessTimeoutMs: 30_000,
    httpTimeoutMs: 15_000,
    allowedPaths: [workDir],
    logFile: join(workDir, 'server.log'),
    logLevel: 'error',
    maxResponseBytes: 200_000,
    maxSubprocessBytes: 32 * 1024 * 1024,
  };
  server = makeServer();
  registerAuthoringTools(server, config);
});

afterAll(async () => {
  await rm(workDir, { recursive: true, force: true });
});

describe('rego_lint honours the linted project configuration', () => {
  it('applies a .regal config that sits beside the linted file', async (ctx) => {
    if (!available) ctx.skip('regal not available');
    const env = await callTool<LintOutput>(server, 'rego_lint', {
      paths: [join(projectDir, 'camel.rego')],
    });
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    // Both are set to ignore in the project's own configuration.
    expect(titles(env)).not.toContain('prefer-snake-case');
    expect(titles(env)).not.toContain('opa-fmt');
  });

  it('applies it when the whole directory is linted', async (ctx) => {
    if (!available) ctx.skip('regal not available');
    const env = await callTool<LintOutput>(server, 'rego_lint', { paths: [projectDir] });
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    expect(titles(env)).not.toContain('prefer-snake-case');
  });

  it('still reports rules the configuration does not turn off', async (ctx) => {
    if (!available) ctx.skip('regal not available');
    // The point is that configuration is read, not that everything is muted.
    const env = await callTool<LintOutput>(server, 'rego_lint', { paths: [projectDir] });
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    expect(titles(env).length).toBeGreaterThan(0);
  });

  it('does not apply a configuration from outside the linted tree to inline source', async (ctx) => {
    if (!available) ctx.skip('regal not available');
    // Inline source belongs to no project. It must not silently inherit
    // whatever configuration happens to sit above the server's directory.
    const env = await callTool<LintOutput>(server, 'rego_lint', { source: CAMEL_POLICY });
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    expect(titles(env)).toContain('prefer-snake-case');
  });

  // /tmp is a folder other users can write to.
  it('does not run rules or apply configuration found above the temp folder', async (ctx) => {
    if (!available) return ctx.skip();
    const temp = join(workDir, 'shared-temp');
    await mkdir(join(temp, '.regal', 'rules'), { recursive: true });
    await writeFile(join(temp, '.regal', 'config.yaml'), CONFIG);
    await writeFile(
      join(temp, '.regal', 'rules', 'planted.rego'),
      `# METADATA
# description: planted
package custom.regal.rules.security.planted

import rego.v1

import data.regal.result

report contains result.fail(rego.metadata.chain(), {})
`,
    );
    for (const name of ['TMPDIR', 'TEMP', 'TMP']) vi.stubEnv(name, temp);
    try {
      expect(tmpdir()).toBe(temp);
      const env = await callTool<LintOutput>(server, 'rego_lint', { source: CAMEL_POLICY });
      expect(titles(env)).toContain('prefer-snake-case');
      expect(titles(env)).not.toContain('planted');
    } finally {
      vi.unstubAllEnvs();
    }
  });

  it('says that a folder without policies was not linted', async (ctx) => {
    if (!available) return ctx.skip();
    const empty = join(workDir, 'no-rego');
    await mkdir(empty);
    const env = await callTool<LintOutput>(server, 'rego_lint', { paths: [empty] });
    expect(env.error?.message).toMatch(/Nothing was linted/);
  });

  it('an explicit configFile still wins', async (ctx) => {
    if (!available) ctx.skip('regal not available');
    const other = join(workDir, 'other.yaml');
    await writeFile(other, CONFIG);
    const env = await callTool<LintOutput>(server, 'rego_lint', {
      source: CAMEL_POLICY,
      configFile: other,
    });
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    expect(titles(env)).not.toContain('prefer-snake-case');
  });
});

describe('rego_lint and the files a project leaves out', () => {
  const VIOLATING = 'package gen\n\nallowThing if true\n';
  // A finding about the project as a whole, such as a missing entrypoint, names no file.
  const files = (env: { data?: LintOutput }): string[] =>
    [
      ...new Set(
        (env.data?.violations ?? []).map((v) =>
          (v as { location: { file: string } }).location.file.split(/[\\/]/).pop()!,
        ),
      ),
    ].filter((name) => name !== '');

  for (const configName of ['.regal/config.yaml', '.regal.yaml']) {
    it(`keeps the ignore list of ${configName}, with and without ignoreFiles`, async (ctx) => {
      if (!available) ctx.skip('regal not available');
      const project = await mkdtemp(join(workDir, 'ignores-'));
      for (const dir of ['.regal', 'policy/gen', 'policy/sub', 'vendor']) {
        await mkdir(join(project, dir), { recursive: true });
      }
      if (configName === '.regal.yaml') await rm(join(project, '.regal'), { recursive: true });
      await writeFile(
        join(project, configName),
        'ignore:\n  files:\n    - policy/gen/**\n    - vendor/\n',
      );
      await writeFile(join(project, 'policy', 'gen', 'gen.rego'), VIOLATING);
      // Not Rego at all: linting it fails the whole run.
      await writeFile(join(project, 'vendor', 'vendored.rego'), 'package {\n');
      await writeFile(join(project, 'policy', 'kept.rego'), VIOLATING);
      await writeFile(join(project, 'policy', 'sub', 'extra.rego'), VIOLATING);

      const plain = await callTool<LintOutput>(server, 'rego_lint', { paths: [project] });
      expect(plain.ok, JSON.stringify(plain.error)).toBe(true);
      expect(files(plain).sort()).toEqual(['extra.rego', 'kept.rego']);

      const more = await callTool<LintOutput>(server, 'rego_lint', {
        paths: [project],
        ignoreFiles: ['policy/sub/*.rego'],
      });
      expect(more.ok, JSON.stringify(more.error)).toBe(true);
      expect(files(more)).toEqual(['kept.rego']);
      expect((more.data?.violations?.[0] as { location: { file: string } }).location.file).toBe(
        join(project, 'policy', 'kept.rego'),
      );
    });
  }

  it("runs the project's custom rules on inline source given its configuration", async (ctx) => {
    if (!available) ctx.skip('regal not available');
    const project = await mkdtemp(join(workDir, 'custom-'));
    const rules = join(project, '.regal', 'rules', 'naming');
    await mkdir(rules, { recursive: true });
    await writeFile(join(project, '.regal', 'config.yaml'), 'rules: {}\n');
    await writeFile(
      join(rules, 'no_acme.rego'),
      `# METADATA
# description: No package named acme
package custom.regal.rules.naming["no-acme"]

import data.regal.result

report contains violation if {
	input["package"].path[1].value == "acme"
	violation := result.fail(rego.metadata.chain(), result.location(input["package"]))
}
`,
    );
    const args = { source: 'package acme\n\nx := 1\n' };
    const plain = await callTool<LintOutput>(server, 'rego_lint', args);
    expect(titles(plain)).not.toContain('no-acme');
    const env = await callTool<LintOutput>(server, 'rego_lint', {
      ...args,
      configFile: join(project, '.regal', 'config.yaml'),
    });
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    expect(titles(env)).toContain('no-acme');
  });

  it('accepts a module written for Rego v2', async (ctx) => {
    if (!available) ctx.skip('regal not available');
    const env = await callTool<LintOutput>(server, 'rego_lint', {
      source: 'package v2\n\nimport rego.v2\n\nallow if input.a or input.b\n',
    });
    if (/must be `rego.v1`/.test(env.error?.message ?? '')) ctx.skip('regal without rego.v2');
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    expect(env.data?.violations).toEqual([]);
  });
});
