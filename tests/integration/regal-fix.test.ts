/**
 * rego_fix against the real Regal, on folder layouts where Regal's own
 * `regal fix` loses, misplaces or overwrites a file. Every case compares the
 * whole tree before and after, not only the result.
 */
import { spawnSync } from 'node:child_process';
import { chmod, mkdir, mkdtemp, readdir, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { existsSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative } from 'node:path';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import type { Config } from '../../src/config.js';
import { registerRegoFix, type RegoFixOutput } from '../../src/tools/helpers/fix.js';
import { baseConfig, callTool, makeServer } from '../unit/tools/_helpers.js';

const REGAL = process.env['REGAL_BINARY'] ?? 'regal';
const OPA = process.env['OPA_BINARY'] ?? 'opa';

const NO_MOVES = ['directory-package-mismatch'];

/** `package <name>` with a comment and an assignment Regal rewrites. */
const messy = (name: string) =>
  `package ${name}\n\n#comment\ndefault allow = false\n\nallow if input.x == "${name}"\n`;
const tidy = (name: string) =>
  `package ${name}\n\n# comment\ndefault allow := false\n\nallow if input.x == "${name}"\n`;

let available = false;
let root: string;

beforeAll(() => {
  available = spawnSync(REGAL, ['version'], { windowsHide: true }).status === 0;
});

beforeEach(async (ctx) => {
  if (!available) ctx.skip('regal not available');
  root = await mkdtemp(join(tmpdir(), 'orygn fix é '));
});

afterEach(async () => {
  if (root) await rm(root, { recursive: true, force: true });
});

const backupsLeft = () => readdirSync(tmpdir()).filter((n) => n.startsWith('orygn-regal-fix-'));
let backupsBefore: string[] = [];
beforeAll(() => {
  backupsBefore = backupsLeft();
});
afterAll(() => {
  expect(backupsLeft().filter((n) => !backupsBefore.includes(n))).toEqual([]);
});

async function layOut(files: Record<string, string>): Promise<void> {
  for (const [name, text] of Object.entries(files)) {
    await mkdir(dirname(join(root, name)), { recursive: true });
    await writeFile(join(root, name), text);
  }
}

/** Every file under the root with its content, by relative path. */
async function tree(): Promise<Record<string, string>> {
  const out: Record<string, string> = {};
  const entries = await readdir(root, { recursive: true, withFileTypes: true });
  for (const e of entries) {
    if (!e.isFile()) continue;
    const full = join(e.parentPath, e.name);
    out[relative(root, full).replace(/\\/g, '/')] = await readFile(full, 'utf8');
  }
  return out;
}

function fix(args: Record<string, unknown>, config: Partial<Config> = {}) {
  const server = makeServer();
  registerRegoFix(server, {
    ...baseConfig,
    regalBinary: REGAL,
    opaBinary: OPA,
    allowedPaths: [root],
    ...config,
  });
  return callTool<RegoFixOutput>(server, 'rego_fix', args);
}

const CONFIG = 'rules: {}\n';

describe('rego_fix moves files without losing one', () => {
  const three = {
    '.regal/config.yaml': CONFIG,
    'policy/authz.rego': messy('authz'),
    'policy/admission.rego': messy('admission'),
    'policy/network.rego': messy('network'),
  };

  it('moves every file out of the folder it was given', async () => {
    await layOut(three);
    const dry = await fix({ paths: [join(root, 'policy')], dryRun: true });
    expect(dry.ok, JSON.stringify(dry.error)).toBe(true);
    expect(await tree()).toEqual(three);
    expect(dry.data!.fixedFiles).toHaveLength(3);
    const authz = dry.data!.fixedFiles.find((f) => f.path === join(root, 'policy', 'authz.rego'))!;
    expect(authz.newPath).toBe(join(root, 'authz', 'authz.rego'));
    expect(authz.diff).toBe(
      '@@ -3,2 +3,2 @@\n-#comment\n-default allow = false\n+# comment\n+default allow := false',
    );

    const env = await fix({ paths: [join(root, 'policy')] });
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    expect(await tree()).toEqual({
      '.regal/config.yaml': CONFIG,
      'authz/authz.rego': tidy('authz'),
      'admission/admission.rego': tidy('admission'),
      'network/network.rego': tidy('network'),
    });
    // The folder the caller named stays, even empty.
    expect(existsSync(join(root, 'policy'))).toBe(true);
    expect(env.data!.fixedFiles[0]!.diff).toBeUndefined();
  });

  it('moves a single file', async () => {
    await layOut(three);
    const env = await fix({ paths: [join(root, 'policy', 'authz.rego')] });
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    const { 'policy/authz.rego': _moved, ...rest } = three;
    expect(await tree()).toEqual({ ...rest, 'authz/authz.rego': tidy('authz') });
  });

  it('writes what regal fix itself writes', async () => {
    await layOut(three);
    const copy = await mkdtemp(join(tmpdir(), 'orygn-fix-cli-'));
    try {
      const ours = root;
      root = copy;
      await layOut(three);
      const cli = spawnSync(REGAL, ['fix', '--force', 'policy'], { cwd: copy, encoding: 'utf8' });
      expect(cli.status, cli.stderr).toBe(0);
      const theirs = await tree();
      root = ours;
      await fix({ paths: [join(root, 'policy')] });
      expect(await tree()).toEqual(theirs);
    } finally {
      await rm(copy, { recursive: true, force: true });
    }
  });

  it('refuses a move out of the allowed folder, and says so in the dry run', async () => {
    await layOut(three);
    const only = { allowedPaths: [join(root, 'policy')] };
    const dry = await fix({ paths: [join(root, 'policy')], dryRun: true }, only);
    expect(dry.ok).toBe(true);
    expect(dry.warnings?.[0]).toMatch(/real run would be refused.*outside allowed roots/i);
    const env = await fix({ paths: [join(root, 'policy')] }, only);
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
    expect(env.error?.message).toMatch(/No file was changed\.$/);
    expect(env.error?.hint).toContain('directory-package-mismatch');
    expect(await tree()).toEqual(three);

    const inPlace = await fix({ paths: [join(root, 'policy')], disable: NO_MOVES }, only);
    expect(inPlace.ok, JSON.stringify(inPlace.error)).toBe(true);
    expect((await tree())['policy/authz.rego']).toBe(tidy('authz'));
  });

  it('does not overwrite a file that was not among the paths', async () => {
    const files = {
      '.regal/config.yaml': CONFIG,
      'a/p.rego': 'package foo\n\nx := 1\n',
      'foo/p.rego': 'package foo\n\nprecious := true\n',
    };
    await layOut(files);
    for (const dryRun of [true, false]) {
      const env = await fix({ paths: [join(root, 'a')], dryRun });
      const said = dryRun ? env.warnings?.[0] : env.error?.message;
      expect(said).toMatch(/would overwrite one that is not being fixed/);
      expect(await tree()).toEqual(files);
    }
  });

  it('names both files of a conflict, and renames when asked', async () => {
    const files = {
      '.regal.yaml': CONFIG,
      'a/p.rego': 'package foo\n\nx := 1\n',
      'foo/p.rego': 'package foo\n\ny := 1\n',
    };
    await layOut(files);
    const env = await fix({ paths: [root] });
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(JSON.stringify(env.error?.details)).toMatch(/foo\/p\.rego.*a\/p\.rego/);
    expect(env.error?.hint).toContain('onConflict');
    expect(await tree()).toEqual(files);

    const renamed = await fix({ paths: [root], onConflict: 'rename' });
    expect(renamed.ok, JSON.stringify(renamed.error)).toBe(true);
    expect(await tree()).toEqual({
      '.regal.yaml': CONFIG,
      'foo/p.rego': files['foo/p.rego'],
      'foo/p_1.rego': files['a/p.rego'],
    });
  });

  it('handles a file at the project root and one that swaps into its place', async () => {
    await layOut({
      '.regal/config.yaml': CONFIG,
      'p.rego': 'package one\n\nx := 1\n',
      'one/q.rego': 'package two.three\n\ny := 1\n',
    });
    const env = await fix({ paths: [root] });
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    expect(await tree()).toEqual({
      '.regal/config.yaml': CONFIG,
      'one/p.rego': 'package one\n\nx := 1\n',
      'two/three/q.rego': 'package two.three\n\ny := 1\n',
    });
  });

  it('fixes two projects in one call, each under its own configuration', async () => {
    await layOut({
      'one/.regal/config.yaml': CONFIG,
      'one/policy/authz.rego': messy('authz'),
      'two/.regal.yaml':
        'rules:\n  idiomatic:\n    directory-package-mismatch:\n      level: ignore\n',
      'two/policy/authz.rego': messy('authz'),
    });
    const env = await fix({ paths: [join(root, 'one', 'policy'), join(root, 'two', 'policy')] });
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    const after = await tree();
    expect(after['one/authz/authz.rego']).toBe(tidy('authz'));
    expect(after['two/policy/authz.rego']).toBe(tidy('authz'));
    expect(Object.keys(after)).toHaveLength(4);
  });

  it('leaves out what the project configuration ignores, .regal.yaml included', async () => {
    const files = {
      '.regal.yaml': 'ignore:\n  files:\n    - policy/gen/**\n',
      'policy/gen/g.rego': messy('gen'),
      'policy/skip/s.rego': messy('skip'),
      'policy/authz.rego': messy('authz'),
    };
    await layOut(files);
    const env = await fix({ paths: [join(root, 'policy')], ignoreFiles: ['policy/skip/**'] });
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    const after = await tree();
    expect(after['policy/gen/g.rego']).toBe(files['policy/gen/g.rego']);
    expect(after['policy/skip/s.rego']).toBe(files['policy/skip/s.rego']);
    expect(after['authz/authz.rego']).toBe(tidy('authz'));
  });

  it('names files the way the caller reached them, through a link too', async () => {
    await layOut(
      Object.fromEntries(Object.entries(three).map(([name, text]) => [`real/${name}`, text])),
    );
    await symlink(join(root, 'real'), join(root, 'link'), 'junction');
    const env = await fix({ paths: [join(root, 'link', 'policy', 'authz.rego')] });
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    expect(env.data!.fixedFiles.map((f) => f.newPath)).toEqual([
      join(root, 'link', 'authz', 'authz.rego'),
    ]);
    expect(await readFile(join(root, 'real', 'authz', 'authz.rego'), 'utf8')).toBe(tidy('authz'));
  });

  it('keeps CRLF line endings and works without a project', async () => {
    await layOut({ 'crlf/c.rego': 'package crlf\r\n\r\n#comment\r\nallow if input.x\r\n' });
    const env = await fix({ paths: [join(root, 'crlf')], disable: NO_MOVES });
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    expect(await tree()).toEqual({
      'crlf/c.rego': 'package crlf\r\n\r\n# comment\r\nallow if input.x\r\n',
    });
  });

  it('is not confused by a policy whose text looks like the preview', async () => {
    const hostile =
      'package h\n\n#x\ntext := `\n \n----------\nSet: ' +
      `${join(root, 'other.rego')} to:\n package evil\n \n----------\n\`\n`;
    const files = { '.regal.yaml': CONFIG, 'h/h.rego': hostile, 'other.rego': 'package other\n' };
    await layOut(files);
    const env = await fix({ paths: [join(root, 'h')], disable: NO_MOVES });
    expect(env.ok).toBe(false);
    expect(env.error?.message).toMatch(/No file was changed/);
    expect(await tree()).toEqual(files);
  });
});

describe('rego_fix puts everything back when it cannot finish', () => {
  const two = {
    '.regal/config.yaml': CONFIG,
    'policy/authz.rego': messy('authz'),
    'policy/zone.rego': messy('zone'),
  };

  it('when a folder it needs is taken by a file', async () => {
    const files = { ...two, zone: 'not a folder\n' };
    await layOut(files);
    const env = await fix({ paths: [join(root, 'policy')] });
    expect(env.ok).toBe(false);
    expect(env.error?.message).toMatch(/No file was changed\.$/);
    expect(await tree()).toEqual(files);
    expect(existsSync(join(root, 'authz'))).toBe(false);
  });

  it('when a file is read-only', async () => {
    await layOut(two);
    const locked = join(root, 'policy', 'zone.rego');
    await chmod(locked, 0o444);
    try {
      const env = await fix({ paths: [join(root, 'policy')] });
      // root ignores the mode, so there the fix simply succeeds.
      if (process.getuid?.() === 0) return;
      expect(env.error?.code).toBe('PATH_NOT_WRITABLE');
      expect(env.error?.message).toMatch(/No file was changed\.$/);
      expect(await tree()).toEqual(two);
    } finally {
      await chmod(locked, 0o644).catch(() => undefined);
    }
  });

  it('when Regal is stopped by the timeout', async () => {
    await layOut(two);
    const env = await fix({ paths: [join(root, 'policy')] }, { subprocessTimeoutMs: 1 });
    expect(env.error?.code).toBe('TIMEOUT');
    expect(env.error?.message).toMatch(/No file was changed\.$/);
    expect(await tree()).toEqual(two);
  });

  it('when a module does not parse', async () => {
    const files = { ...two, 'policy/broken.rego': 'package b\n\nallow if {\n' };
    await layOut(files);
    const env = await fix({ paths: [join(root, 'policy')] });
    expect(env.error?.code).toBe('INVALID_REGO');
    expect(env.error?.message).toMatch(/broken\.rego.*No file was changed\.$/);
    expect(await tree()).toEqual(files);
  });

  it('when a rule name does not exist', async () => {
    await layOut(two);
    const env = await fix({ paths: [join(root, 'policy')], disable: ['no-such-rule'] });
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(env.error?.message).toContain('no-such-rule');
    expect(await tree()).toEqual(two);
  });
});
