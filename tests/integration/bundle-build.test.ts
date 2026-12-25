/**
 * `opa_bundle_build` against the real binary: what it says went into the
 * archive, and what it says when nothing was built. Signing and verification
 * are in bundle-sign-verify.test.ts.
 */
import { generateKeyPairSync } from 'node:crypto';
import { existsSync, symlinkSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { gzipSync } from 'node:zlib';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import type { Config } from '../../src/config.js';
import type { OpaBundleBuildOutput } from '../../src/tools/bundles/build.js';
import { registerBundleTools } from '../../src/tools/bundles/index.js';
import { tarGz } from '../unit/lib/_tar.js';
import { baseConfig, callTool, makeServer } from '../unit/tools/_helpers.js';

let root: string;
let config: Config;
let src: string;
let output: string;
let n = 0;

const build = (input: Record<string, unknown>) => {
  const server = makeServer();
  registerBundleTools(server, config);
  return callTool<OpaBundleBuildOutput>(server, 'opa_bundle_build', {
    paths: [src],
    output,
    ...input,
  });
};

const write = async (file: string, text: string) => {
  await mkdir(dirname(file), { recursive: true });
  await writeFile(file, text);
  return file;
};

beforeAll(async () => {
  root = await mkdtemp(join(tmpdir(), 'opa mcp build-'));
  config = {
    ...baseConfig,
    opaBinary: process.env['OPA_BINARY'] ?? 'opa',
    subprocessTimeoutMs: 60_000,
    allowedPaths: [root],
  };
  src = join(root, 'src');
  await write(
    join(src, 'authz', 'p.rego'),
    'package authz\n\nimport rego.v1\n\nallow if input.role == data.authz.role\n',
  );
  await write(join(src, 'authz', 'data.json'), '{"role": "admin"}');
});
beforeEach(() => {
  output = join(root, `out-${n++}.tar.gz`);
});
afterAll(() => rm(root, { recursive: true, force: true }));

// opa reads --ignore as a line of CSV, and the check that no link leads outside
// goes by the whole name.
it('leaves out a folder whose name holds a comma', async () => {
  const outside = await mkdtemp(join(tmpdir(), 'opa mcp outside-'));
  try {
    await write(join(outside, 'leak.rego'), 'package leak\n');
    const dir = join(root, 'comma');
    await write(join(dir, 'p.rego'), 'package p\n');
    symlinkSync(outside, join(dir, 'x,y'), 'junction');
    const env = await build({ paths: [dir], ignore: ['x,y'] });
    expect(env.data?.files).toEqual(['data.json', 'comma/p.rego']);
    expect((await build({ paths: [dir], ignore: ['x', 'y'] })).ok).toBe(false);
  } finally {
    await rm(outside, { recursive: true, force: true });
  }
});

describe('what was built', () => {
  it('names the files, the roots, the revision and whether it is signed', async () => {
    const env = await build({ bundle: true, revision: 'r1' });
    expect(env.data).toMatchObject({
      files: ['data.json', 'authz/p.rego'],
      fileCount: 2,
      roots: [''],
      revision: 'r1',
      signed: false,
    });
    expect(env.data).not.toHaveProperty('warnings');
    expect(env.data).not.toHaveProperty('entrypoints');
  });

  it('warns about test files and hidden folders, with the pattern that leaves them out', async () => {
    const dir = join(root, 'with-tests');
    await write(join(dir, 'p.rego'), 'package p\n\nx := 1\n');
    await write(join(dir, 'p_test.rego'), 'package p_test\n\ny := 1\n');
    await write(join(dir, '.cache', 'old.rego'), 'package old\n\nz := 1\n');
    const env = await build({ paths: [dir], bundle: true });
    expect(env.data?.warnings).toEqual([
      expect.stringMatching(/Test files.*p_test\.rego.*\*_test\.rego/),
      expect.stringMatching(/Hidden files.*\.cache\/old\.rego/),
    ]);
    const clean = await build({ paths: [dir], bundle: true, ignore: ['.*', '*_test.rego'] });
    expect(clean.data?.files).toEqual(['data.json', 'p.rego']);
    expect(clean.data).not.toHaveProperty('warnings');
  });

  it('says when no policy went in', async () => {
    const empty = join(root, 'empty');
    await mkdir(empty);
    const env = await build({ paths: [empty] });
    expect(env.data?.warnings).toEqual([expect.stringMatching(/No policy file/)]);
  });

  it('takes an entrypoint by the name of the rule, and reports it as opa writes it', async () => {
    for (const name of ['data.authz.allow', 'authz.allow', 'authz/allow']) {
      const env = await build({ entrypoints: [name], optimize: 1 });
      expect(env.ok, JSON.stringify(env.error)).toBe(true);
      expect(env.data?.entrypoints).toEqual(['authz/allow']);
    }
    const wasm = await build({ entrypoints: ['data.authz.allow'], target: 'wasm' });
    expect(wasm.data?.entrypoints).toContain('authz/allow');
    expect(wasm.data?.files).toContain('policy.wasm');
    const idle = await build({ entrypoints: ['authz/no_such_rule'] });
    expect(idle.data?.warnings).toEqual([expect.stringMatching(/`entrypoints` had no effect/)]);
  });
});

describe('the output path', () => {
  it('gets the folders it is missing', async () => {
    const env = await build({ output: join(root, 'dist', 'new', 'b.tar.gz') });
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    expect(existsSync(join(root, 'dist', 'new', 'b.tar.gz'))).toBe(true);
  });

  it('leaves no folder it made behind when the build fails, and only those', async () => {
    const empty = join(root, 'was-here', 'empty');
    await mkdir(empty, { recursive: true });
    const env = await build({ output: join(empty, 'new', 'er', 'b.tar.gz'), target: 'wasm' });
    expect(env.ok).toBe(false);
    expect(existsSync(join(empty, 'new'))).toBe(false);
    expect(existsSync(empty)).toBe(true);
  });

  it('does not take the place of a file that is not a bundle', async () => {
    const policy = await write(join(root, 'keep', 'p.rego'), 'package keep\n');
    const key = await write(join(root, 'keep', 'key.txt'), 'a-signing-secret');
    for (const [file, extra] of [
      [policy, { paths: [policy] }],
      [key, { signingKey: key, signingAlg: 'HS256' }],
    ] as const) {
      const before = await readFile(file, 'utf8');
      const env = await build({ output: file, ...extra });
      expect(env.error?.message, file).toMatch(/is not a bundle/);
      expect(await readFile(file, 'utf8')).toBe(before);
    }
    // Nor of an archive that no build wrote, whatever its name.
    for (const [name, bytes] of [
      ['key.gz', gzipSync('a-signing-secret')],
      ['photos.tar.gz', tarGz([{ name: 'a.jpg', data: 'x' }])],
      ['notes.tgz', Buffer.from('plain text')],
    ] as const) {
      const file = join(root, 'keep', name);
      await writeFile(file, bytes);
      expect((await build({ output: file })).error?.message, name).toMatch(/is not a bundle/);
      expect(await readFile(file), name).toEqual(bytes);
    }
    // An earlier build is what one expects to replace.
    expect((await build({ revision: 'a' })).ok).toBe(true);
    expect((await build({ revision: 'b' })).data?.revision).toBe('b');
  });

  it('cannot be a folder', async () => {
    const env = await build({ output: src });
    expect(env.error).toMatchObject({
      code: 'INVALID_INPUT',
      message: expect.stringMatching(/folder/),
    });
  });
});

describe('a build that fails', () => {
  it('names the rule a misspelled entrypoint was meant for', async () => {
    const env = await build({ entrypoints: ['authz/alow'], optimize: 1 });
    expect(env.error).toMatchObject({
      code: 'INVALID_INPUT',
      message: 'No rule is defined at the entrypoint authz/alow.',
      hint: 'Did you mean authz/allow?',
    });
    const none = await build({ target: 'wasm' });
    expect(none.error?.code).toBe('INVALID_INPUT');
    expect(none.error?.hint).toContain('package/rule');
  });

  it('blames the key, not the policy, for a key that does not fit', async () => {
    const ec = generateKeyPairSync('ec', {
      namedCurve: 'P-256',
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });
    const signingKey = await write(join(root, 'ec.pem'), ec.privateKey);
    const wrongAlg = await build({ signingKey });
    expect(wrongAlg.error).toMatchObject({
      code: 'INVALID_INPUT',
      hint: expect.stringContaining('ES256'),
    });
    const secret = await write(join(root, 'secret.txt'), 'correct horse');
    const hmac = await build({ signingKey: secret });
    expect(hmac.error).toMatchObject({
      code: 'INVALID_INPUT',
      hint: expect.stringContaining('HS256'),
    });
    expect((await build({ signingKey, signingAlg: 'ES256' })).data?.signed).toBe(true);
  });

  it('asks for the key of a signed input, and takes the scope it was signed with', async () => {
    const key = await write(join(root, 'hmac.txt'), 'correct horse battery');
    const claimsFile = await write(join(root, 'claims.json'), '{"scope": "write"}');
    const signed = output;
    expect((await build({ signingKey: key, signingAlg: 'HS256', claimsFile })).ok).toBe(true);
    output = join(root, `out-${n++}.tar.gz`);
    const noKey = await build({ paths: [signed], bundle: true });
    expect(noKey.error).toMatchObject({
      code: 'INVALID_INPUT',
      hint: expect.stringContaining('verificationKey'),
    });
    const withKey = { paths: [signed], verificationKey: key, signingAlg: 'HS256' };
    expect((await build(withKey)).error?.details).toMatchObject({ reason: 'scope_mismatch' });
    expect((await build({ ...withKey, scope: 'write' })).ok).toBe(true);
  });

  it('explains data files that set the same key', async () => {
    const a = await write(join(root, 'merge', 'a', 'data.json'), '{"x": 1}');
    const b = await write(join(root, 'merge', 'b', 'data.json'), '{"x": 2}');
    const env = await build({ paths: [dirname(a), dirname(b)] });
    expect(env.error).toMatchObject({
      code: 'INVALID_BUNDLE',
      hint: expect.stringContaining('bundle: true'),
    });
    expect((await build({ paths: [join(root, 'merge')], bundle: true })).ok).toBe(true);
  });

  it('keeps INVALID_REGO for Rego, with the line opa gives and the v0 hint', async () => {
    const legacy = await write(join(root, 'v0', 'p.rego'), 'package p\n\ndeny[m] { m := "x" }\n');
    const env = await build({ paths: [legacy] });
    expect(env.error?.code).toBe('INVALID_REGO');
    expect(env.error?.message).toMatch(/`if` keyword is required/);
    expect(env.error?.hint).toMatch(/v0Compatible: true/);
    expect((await build({ paths: [legacy], v0Compatible: true })).ok).toBe(true);
  });

  it('checks the policy against the OPA version named', async () => {
    const newer = await write(
      join(root, 'newer', 'p.rego'),
      'package p\n\nx := array.flatten([[1]])\n',
    );
    const env = await build({ paths: [newer], capabilities: '1.0' });
    expect(env.error).toMatchObject({
      code: 'INVALID_REGO',
      message: expect.stringContaining('undefined function array.flatten'),
    });
    const unknown = await build({ paths: [newer], capabilities: 'v99.0.0' });
    expect(unknown.error?.message).toMatch(/no capabilities for version v99/);
  });
});

it('builds a bundle of a policy that imports rego.v2', async () => {
  const v2 = await write(
    join(root, 'v2', 'p.rego'),
    'package p\n\nimport rego.v2\n\nallow if not input.blocked\n',
  );
  expect((await build({ paths: [v2] })).ok).toBe(true);
  expect((await build({ paths: [v2], entrypoints: ['p/allow'], optimize: 1 })).ok).toBe(true);
});
