import { existsSync } from 'node:fs';
import {
  mkdir,
  mkdtemp,
  readFile,
  realpath,
  rm,
  symlink,
  utimes,
  writeFile,
} from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

import {
  baseConfig,
  callTool,
  fixturePath,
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

import { registerBundleTools } from '../../../src/tools/bundles/index.js';
import { tarGz, type TarEntry } from '../lib/_tar.js';

const mockRun = vi.mocked(runBinary);

const SNAPSHOT: TarEntry[] = [
  { name: '/data.json', data: '{}' },
  { name: '/policy.rego', data: 'package p\n' },
];
const DELTA: TarEntry[] = [
  { name: '/patch.json', data: '{"data":[{"op":"upsert","path":"/x","value":1}]}' },
  { name: '/.manifest', data: '{"roots":["x"]}' },
];

/** A successful opa run that writes `entries` where `-o` points, as opa build does. */
const writesArchive = (entries: TarEntry[]) => async (_bin: string, o: { args: string[] }) => {
  await writeFile(o.args[o.args.indexOf('-o') + 1]!, tarGz(entries));
  return spawnSuccess('');
};

let workDir: string;
let outputBundle: string;

beforeAll(async () => {
  workDir = await mkdtemp(join(tmpdir(), 'orygn-bundle-tests-'));
});

afterAll(async () => {
  await rm(workDir, { recursive: true, force: true });
});

beforeEach(async () => {
  mockRun.mockReset();
  // The build tool reads the produced bundle's size after a successful
  // build; mocked subprocess won't write the file, so we pre-create it
  // wherever a happy-path test points.
  outputBundle = join(workDir, `bundle-${Math.random().toString(36).slice(2)}.tar.gz`);
  await writeFile(outputBundle, tarGz([{ name: '/data.json', data: '{}' }]));
});

afterEach(() => {
  vi.restoreAllMocks();
});

/**
 * Directory link: a junction on Windows, which needs no privilege, a symlink
 * elsewhere. Node creates a junction natively, so no shell is involved.
 * Returns false when neither can be created.
 */
async function linkDir(link: string, target: string): Promise<boolean> {
  try {
    await symlink(target, link, process.platform === 'win32' ? 'junction' : 'dir');
    return true;
  } catch {
    return false;
  }
}

describe('opa_bundle_build', () => {
  it('refuses an output path that goes through a directory link pointing outside the roots', async (ctx) => {
    // The output does not exist yet, so its containment is decided by the
    // real location of its nearest existing ancestor. A junction or symlink
    // inside an allowed root that points outside must not become a write
    // destination.
    const outside = join(tmpdir(), `orygn-outside-${Math.random().toString(36).slice(2)}`);
    await mkdir(outside, { recursive: true });
    const link = join(workDir, 'escape-link');
    try {
      if (!(await linkDir(link, outside))) ctx.skip('cannot create directory links here');
      const server = makeServer();
      registerBundleTools(server, {
        ...baseConfig,
        allowedPaths: [...baseConfig.allowedPaths, workDir],
      });
      const env = await callTool(server, 'opa_bundle_build', {
        paths: [fixturePath('policies', 'valid')],
        output: join(link, 'bundle.tar.gz'),
      });
      expect(env.ok).toBe(false);
      expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
      expect(mockRun).not.toHaveBeenCalled();
      expect(existsSync(join(outside, 'bundle.tar.gz'))).toBe(false);
    } finally {
      await rm(link, { recursive: true, force: true });
      await rm(outside, { recursive: true, force: true });
    }
  });

  // opa's load error for a missing source came back as INVALID_REGO.
  it('reports a missing source path as PATH_NOT_FOUND without running opa', async () => {
    const server = makeServer();
    registerBundleTools(server, {
      ...baseConfig,
      allowedPaths: [...baseConfig.allowedPaths, workDir],
    });
    const env = await callTool(server, 'opa_bundle_build', {
      paths: [join(workDir, 'no-such-folder')],
      output: outputBundle,
    });
    expect(env.error?.code).toBe('PATH_NOT_FOUND');
    expect(mockRun).not.toHaveBeenCalled();
  });

  it('builds with the expected argv and reports the output bytes', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(''));
    const server = makeServer();
    // Allow both the source dir and the output bundle path.
    registerBundleTools(server, {
      ...baseConfig,
      allowedPaths: [...baseConfig.allowedPaths, workDir],
    });
    const env = await callTool<{ output: string; bytes: number }>(server, 'opa_bundle_build', {
      paths: [fixturePath('policies', 'valid')],
      output: outputBundle,
      revision: 'rev-1',
      optimize: 1,
    });
    expect(env.ok).toBe(true);
    expect(env.data?.output).toBe(outputBundle);
    expect(env.data?.bytes).toBeGreaterThan(0);

    const args = mockRun.mock.calls[0]![1].args;
    expect(args[0]).toBe('build');
    expect(args).toContain('-o');
    expect(args).toContain(outputBundle);
    expect(args).toContain('--revision');
    expect(args).toContain('rev-1');
    expect(args).toContain('--optimize');
    expect(args).toContain('1');
    expect(resolvedArgs(mockRun.mock.calls[0]![1])).toContain(fixturePath('policies', 'valid'));
  });

  // opa build names each module in the archive by the path it was given, so
  // an absolute one put the builder's home directory into the bundle.
  it('passes the paths relative to the folder that holds them all', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(''));
    const server = makeServer();
    registerBundleTools(server, {
      ...baseConfig,
      allowedPaths: [...baseConfig.allowedPaths, workDir],
    });
    await callTool(server, 'opa_bundle_build', {
      paths: [fixturePath('policies', 'valid')],
      output: outputBundle,
    });
    const lone = mockRun.mock.calls[0]![1];
    // By name from its parent: as `.`, an ignore pattern of `.*` dropped it.
    expect(lone.args.slice(lone.args.indexOf('--') + 1)).toEqual(['valid']);
    expect(lone.cwd).toBe(fixturePath('policies'));

    mockRun.mockResolvedValueOnce(spawnSuccess(''));
    await callTool(server, 'opa_bundle_build', {
      paths: [fixturePath('policies', 'valid'), fixturePath('policies', 'invalid')],
      output: outputBundle,
      bundle: true,
    });
    const two = mockRun.mock.calls[1]![1];
    expect(two.args.slice(two.args.indexOf('--') + 1)).toEqual(['valid', 'invalid']);
    expect(two.cwd).toBe(fixturePath('policies'));
    // The output is opened, not loaded, so it stays absolute.
    expect(two.args[two.args.indexOf('-o') + 1]).toBe(outputBundle);
  });

  it('returns what opa warned about, such as files left out of a re-rooted bundle', async () => {
    mockRun.mockImplementationOnce(async (bin, o) => ({
      ...(await writesArchive(SNAPSHOT)(bin, o)),
      stderr:
        'Warning: bundle "b5" is rooted at "b5\\\\inner", which contains its manifest. These files are not included in the bundle:\n  b5\\data.json\n  b5\\policy.rego\n',
    }));
    const server = makeServer();
    registerBundleTools(server, {
      ...baseConfig,
      allowedPaths: [...baseConfig.allowedPaths, workDir],
    });
    const env = await callTool<{ warnings?: string[] }>(server, 'opa_bundle_build', {
      paths: [fixturePath('policies', 'valid')],
      output: outputBundle,
      bundle: true,
    });
    expect(env.ok).toBe(true);
    expect(env.data?.warnings).toEqual([
      'bundle "b5" is rooted at "b5\\\\inner", which contains its manifest. These files are not included in the bundle:\nb5\\data.json\nb5\\policy.rego',
    ]);
  });

  it('leaves warnings out when opa printed none', async () => {
    mockRun.mockImplementationOnce(writesArchive(SNAPSHOT));
    const server = makeServer();
    registerBundleTools(server, {
      ...baseConfig,
      allowedPaths: [...baseConfig.allowedPaths, workDir],
    });
    const env = await callTool<{ warnings?: string[] }>(server, 'opa_bundle_build', {
      paths: [fixturePath('policies', 'valid')],
      output: outputBundle,
    });
    expect(env.data).not.toHaveProperty('warnings');
  });

  it('reports a failed re-verification as INVALID_BUNDLE with its reason, not as bad Rego', async () => {
    const verificationKey = join(workDir, 'verify.pem');
    await writeFile(verificationKey, '-----BEGIN PUBLIC KEY-----\nfake\n-----END PUBLIC KEY-----');
    mockRun.mockResolvedValueOnce(
      spawnFailure(1, '', 'error: load error: bundle signed.tar.gz: digest mismatch'),
    );
    const server = makeServer();
    registerBundleTools(server, {
      ...baseConfig,
      allowedPaths: [...baseConfig.allowedPaths, workDir],
    });
    const env = await callTool(server, 'opa_bundle_build', {
      paths: [outputBundle],
      output: join(workDir, 'rebuilt.tar.gz'),
      verificationKey,
    });
    expect(env.error?.code).toBe('INVALID_BUNDLE');
    expect((env.error?.details as { reason?: string }).reason).toBe('file_modified');

    // A Rego error comes after the signature passed, so it stays the policy's.
    mockRun.mockResolvedValueOnce(
      spawnFailure(1, '', '1 error occurred: policy.rego:3: rego_parse_error: unexpected eof'),
    );
    const rego = await callTool(server, 'opa_bundle_build', {
      paths: [outputBundle],
      output: join(workDir, 'rebuilt.tar.gz'),
      verificationKey,
    });
    expect(rego.error?.code).toBe('INVALID_REGO');
  });

  it('reports a file below the bundle root as INVALID_BUNDLE (OPA 1.23+)', async () => {
    mockRun.mockResolvedValueOnce(
      spawnFailure(
        1,
        '',
        'error: load error: bundle p1: bundle file "p1/sub/patch.json" must be at the bundle root',
      ),
    );
    const server = makeServer();
    registerBundleTools(server, {
      ...baseConfig,
      allowedPaths: [...baseConfig.allowedPaths, workDir],
    });
    const env = await callTool(server, 'opa_bundle_build', {
      paths: [fixturePath('policies', 'valid')],
      output: outputBundle,
      bundle: true,
    });
    expect(env.error?.code).toBe('INVALID_BUNDLE');
    expect(env.error?.hint).toMatch(/only at its root/);
  });

  it('passes target=wasm and entrypoints when set', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(''));
    const server = makeServer();
    registerBundleTools(server, {
      ...baseConfig,
      allowedPaths: [...baseConfig.allowedPaths, workDir],
    });
    await callTool(server, 'opa_bundle_build', {
      paths: [fixturePath('policies', 'valid')],
      output: outputBundle,
      target: 'wasm',
      entrypoints: ['rbac/allow', 'rbac/deny_reasons'],
    });
    const args = mockRun.mock.calls[0]![1].args;
    expect(args).toContain('--target');
    expect(args).toContain('wasm');
    const entryIdxs = args.map((a, i) => (a === '--entrypoint' ? i : -1)).filter((i) => i !== -1);
    expect(entryIdxs).toHaveLength(2);
    expect(args[entryIdxs[0]! + 1]).toBe('rbac/allow');
  });

  it('passes bundle, pruneUnused, v1Compatible, and ignore flags', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(''));
    const server = makeServer();
    registerBundleTools(server, {
      ...baseConfig,
      allowedPaths: [...baseConfig.allowedPaths, workDir],
    });
    await callTool(server, 'opa_bundle_build', {
      paths: [fixturePath('policies', 'valid')],
      output: outputBundle,
      bundle: true,
      pruneUnused: true,
      v1Compatible: true,
      ignore: ['.*', 'testdata'],
    });
    const args = mockRun.mock.calls[0]![1].args;
    expect(args).toContain('--bundle');
    expect(args).toContain('--prune-unused');
    expect(args).toContain('--v1-compatible');
    const ignoreIdxs = args.map((a, i) => (a === '--ignore' ? i : -1)).filter((i) => i !== -1);
    expect(ignoreIdxs).toHaveLength(2);
    expect(args[ignoreIdxs[0]! + 1]).toBe('.*');
    expect(args[ignoreIdxs[1]! + 1]).toBe('testdata');
  });

  it('validates verificationKey and passes --verification-key/-id', async () => {
    const keyPath = join(workDir, 'pub.pem');
    await writeFile(
      keyPath,
      '-----BEGIN PUBLIC KEY-----\nfake\n-----END PUBLIC KEY-----\n',
      'utf8',
    );
    mockRun.mockImplementationOnce(writesArchive(SNAPSHOT));
    const server = makeServer();
    registerBundleTools(server, {
      ...baseConfig,
      allowedPaths: [...baseConfig.allowedPaths, workDir],
    });
    const env = await callTool(server, 'opa_bundle_build', {
      paths: [fixturePath('policies', 'valid')],
      output: outputBundle,
      bundle: true,
      verificationKey: keyPath,
      verificationKeyId: 'my-key',
    });
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    expect(existsSync(outputBundle)).toBe(true);
    const args = mockRun.mock.calls[0]![1].args;
    const vkIdx = args.indexOf('--verification-key');
    expect(vkIdx).toBeGreaterThan(-1);
    expect(args[vkIdx + 1]).toMatch(/pub\.pem$/);
    expect(args).toContain('--verification-key-id');
    expect(args[args.indexOf('--verification-key-id') + 1]).toBe('my-key');
  });

  describe('with verificationKey, a delta bundle', () => {
    let keyPath: string;
    const buildWithKey = () => {
      const server = makeServer();
      registerBundleTools(server, {
        ...baseConfig,
        allowedPaths: [...baseConfig.allowedPaths, workDir],
      });
      return callTool(server, 'opa_bundle_build', {
        paths: [fixturePath('policies', 'valid')],
        output: outputBundle,
        verificationKey: keyPath,
      });
    };

    beforeEach(async () => {
      keyPath = join(workDir, 'delta-pub.pem');
      await writeFile(keyPath, '-----BEGIN PUBLIC KEY-----\nfake\n-----END PUBLIC KEY-----\n');
    });

    it('that old opa loads unchecked and exits 0 on is refused, and its archive removed', async () => {
      mockRun.mockImplementationOnce(writesArchive(DELTA));
      const env = await buildWithKey();
      expect(env.ok).toBe(false);
      expect(env.error?.code).toBe('INVALID_BUNDLE');
      expect((env.error?.details as { reason?: string }).reason).toBe('delta_bundle');
      expect(env.error?.message).toMatch(/delta bundle/);
      expect(existsSync(outputBundle)).toBe(false);
    });

    it('that newer opa refuses is reported the same way, not as INVALID_REGO', async () => {
      mockRun.mockResolvedValueOnce(
        spawnFailure(
          1,
          '',
          'error: load error: bundle d: delta bundles do not support signature verification',
        ),
      );
      const env = await buildWithKey();
      expect(env.error?.code).toBe('INVALID_BUNDLE');
      expect((env.error?.details as { reason?: string }).reason).toBe('delta_bundle');
    });

    it('is not claimed verified when the archive opa wrote cannot be read', async () => {
      mockRun.mockImplementationOnce(async () => {
        await writeFile(outputBundle, 'not an archive');
        return spawnSuccess('');
      });
      const env = await buildWithKey();
      expect(env.ok).toBe(false);
      expect(env.error?.code).toBe('UNKNOWN_ERROR');
      expect(existsSync(outputBundle)).toBe(false);
    });
  });

  it('still succeeds, and says so, when the archive opa wrote cannot be read back', async () => {
    mockRun.mockImplementationOnce(async () => {
      await writeFile(outputBundle, 'not an archive');
      return spawnSuccess('');
    });
    const server = makeServer();
    registerBundleTools(server, {
      ...baseConfig,
      allowedPaths: [...baseConfig.allowedPaths, workDir],
    });
    const built = await callTool<{ warnings?: string[] }>(server, 'opa_bundle_build', {
      paths: [fixturePath('policies', 'valid')],
      output: outputBundle,
    });
    expect(built.ok, JSON.stringify(built.error)).toBe(true);
    expect(built.data?.warnings).toEqual([expect.stringContaining('could not be read back')]);
    expect(built.data).not.toHaveProperty('signed');
  });

  it('rejects a verificationKey outside allowed roots', async () => {
    const server = makeServer();
    registerBundleTools(server, {
      ...baseConfig,
      allowedPaths: [...baseConfig.allowedPaths, workDir],
    });
    const env = await callTool(server, 'opa_bundle_build', {
      paths: [fixturePath('policies', 'valid')],
      output: outputBundle,
      verificationKey: '/outside/pub.pem',
    });
    expect(env.ok).toBe(false);
    expect(['PATH_NOT_ALLOWED', 'PATH_NOT_FOUND']).toContain(env.error?.code);
    expect(mockRun).not.toHaveBeenCalled();
  });

  it('rejects source paths outside allowed roots', async () => {
    const server = makeServer();
    registerBundleTools(server, {
      ...baseConfig,
      allowedPaths: [...baseConfig.allowedPaths, workDir],
    });
    const env = await callTool(server, 'opa_bundle_build', {
      paths: ['/outside/policies'],
      output: outputBundle,
    });
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
  });

  it('rejects output path outside allowed roots', async () => {
    const server = makeServer();
    registerBundleTools(server, baseConfig); // Does not allow workDir.
    const env = await callTool(server, 'opa_bundle_build', {
      paths: [fixturePath('policies', 'valid')],
      output: outputBundle,
    });
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
  });

  it.each([
    ['error: load error: 1 error occurred: a.rego:3: rego_parse_error: x', 'INVALID_REGO'],
    ['error: load error: bundle x: archive read failed: unexpected EOF', 'INVALID_BUNDLE'],
  ])('puts what opa printed in the message: %s', async (stdout, code) => {
    mockRun.mockResolvedValueOnce(spawnFailure(1, '', stdout));
    const server = makeServer();
    registerBundleTools(server, {
      ...baseConfig,
      allowedPaths: [...baseConfig.allowedPaths, workDir],
    });
    const env = await callTool(server, 'opa_bundle_build', {
      paths: [fixturePath('policies', 'valid')],
      output: outputBundle,
    });
    expect(env.error?.code).toBe(code);
    expect(env.error?.message).toContain(stdout.split(': ').at(-1));
  });

  it('lists the first files of a large bundle and counts them all', async () => {
    mockRun.mockImplementationOnce(
      writesArchive([
        ...Array.from({ length: 50 }, (_, i) => ({ name: `/p/${i}.rego`, data: 'package p\n' })),
        { name: '/.manifest', data: '{"revision":"r7","roots":["p"]}' },
        { name: '/.signatures.json', data: '{}' },
      ]),
    );
    const server = makeServer();
    registerBundleTools(server, {
      ...baseConfig,
      allowedPaths: [...baseConfig.allowedPaths, workDir],
    });
    const env = await callTool<{ files: string[] }>(server, 'opa_bundle_build', {
      paths: [fixturePath('policies', 'valid')],
      output: outputBundle,
    });
    expect(env.data).toMatchObject({ fileCount: 50, revision: 'r7', roots: ['p'], signed: true });
    expect(env.data?.files).toHaveLength(20);
    expect(env.data?.files[0]).toBe('p/0.rego');
  });

  it('passes scope with a verification key, and refuses it without one', async () => {
    mockRun.mockImplementationOnce(writesArchive(SNAPSHOT));
    const server = makeServer();
    registerBundleTools(server, {
      ...baseConfig,
      allowedPaths: [...baseConfig.allowedPaths, workDir],
    });
    const call = {
      paths: [fixturePath('policies', 'valid')],
      output: outputBundle,
      scope: 'write',
    };
    const key = join(workDir, 'scope.pub.pem');
    await writeFile(key, 'key');
    expect((await callTool(server, 'opa_bundle_build', { ...call, verificationKey: key })).ok).toBe(
      true,
    );
    const args = mockRun.mock.calls[0]![1].args;
    expect(args[args.indexOf('--scope') + 1]).toBe('write');
    const alone = await callTool(server, 'opa_bundle_build', call);
    expect(alone.error?.code).toBe('INVALID_INPUT');
    expect(alone.error?.hint).toContain('claimsFile');
    expect(mockRun).toHaveBeenCalledTimes(1);
  });

  it('rejects auxiliary signingKey path outside the allow-list', async () => {
    const server = makeServer();
    registerBundleTools(server, {
      ...baseConfig,
      allowedPaths: [...baseConfig.allowedPaths, workDir],
    });
    const env = await callTool(server, 'opa_bundle_build', {
      paths: [fixturePath('policies', 'valid')],
      output: outputBundle,
      signingKey: '/outside/key.pem',
    });
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
  });

  it('rejects claimsFile outside the allow-list', async () => {
    const server = makeServer();
    registerBundleTools(server, {
      ...baseConfig,
      allowedPaths: [...baseConfig.allowedPaths, workDir],
    });
    const env = await callTool(server, 'opa_bundle_build', {
      paths: [fixturePath('policies', 'valid')],
      output: outputBundle,
      claimsFile: '/outside/claims.json',
    });
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
  });

  it('rejects capabilities outside the allow-list', async () => {
    const server = makeServer();
    registerBundleTools(server, {
      ...baseConfig,
      allowedPaths: [...baseConfig.allowedPaths, workDir],
    });
    const env = await callTool(server, 'opa_bundle_build', {
      paths: [fixturePath('policies', 'valid')],
      output: outputBundle,
      capabilities: '/outside/caps.json',
    });
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
  });

  it('passes resolved (absolute) paths for signingKey and claimsFile to opa build', async () => {
    const signingKey = join(workDir, 'build-key.pem');
    const claimsFile = join(workDir, 'build-claims.json');
    await writeFile(signingKey, 'fake key');
    await writeFile(claimsFile, '{}');
    mockRun.mockResolvedValueOnce(spawnSuccess(''));
    const server = makeServer();
    registerBundleTools(server, {
      ...baseConfig,
      allowedPaths: [...baseConfig.allowedPaths, workDir],
    });
    await callTool(server, 'opa_bundle_build', {
      paths: [fixturePath('policies', 'valid')],
      output: outputBundle,
      signingKey,
      claimsFile,
    });
    const args = mockRun.mock.calls[0]![1].args;
    // Verify the resolved (real) paths appear in argv -- not some unresolved variant.
    const skIdx = args.indexOf('--signing-key');
    expect(skIdx).toBeGreaterThan(-1);
    expect(args[skIdx + 1]).toBe(signingKey);
    const cfIdx = args.indexOf('--claims-file');
    expect(cfIdx).toBeGreaterThan(-1);
    expect(args[cfIdx + 1]).toBe(claimsFile);
  });

  it('maps missing binary to OPA_BINARY_NOT_FOUND', async () => {
    mockRun.mockResolvedValueOnce(spawnUnreachable());
    const server = makeServer();
    registerBundleTools(server, {
      ...baseConfig,
      allowedPaths: [...baseConfig.allowedPaths, workDir],
    });
    const env = await callTool(server, 'opa_bundle_build', {
      paths: [fixturePath('policies', 'valid')],
      output: outputBundle,
    });
    expect(env.error?.code).toBe('OPA_BINARY_NOT_FOUND');
  });
});

/**
 * Build a `.signatures.json` with the shape OPA writes. The signature segment
 * is not a real signature; nothing in the sign tool verifies it, it only
 * reports what the file says, and the real check lives in the integration
 * suite against the real binary.
 */
async function writeFakeSignatures(
  dir: string,
  opts: { alg?: string; files?: number; keyid?: string; scope?: string } = {},
): Promise<string> {
  const b64url = (s: string) =>
    Buffer.from(s).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const header = b64url(JSON.stringify({ alg: opts.alg ?? 'RS256', typ: 'JWT' }));
  const files = Array.from({ length: opts.files ?? 2 }, (_, i) => ({
    name: `f${i}.rego`,
    hash: 'ab'.repeat(32),
    algorithm: 'SHA-256',
  }));
  const payload: Record<string, unknown> = { files };
  if (opts.keyid) payload['keyid'] = opts.keyid;
  if (opts.scope) payload['scope'] = opts.scope;
  const file = join(dir, '.signatures.json');
  await writeFile(
    file,
    JSON.stringify({ signatures: [`${header}.${b64url(JSON.stringify(payload))}.sig`] }),
  );
  return file;
}

describe('opa_bundle_build output', () => {
  it('does not write the bundle into an agent settings folder', async () => {
    const server = makeServer();
    registerBundleTools(server, {
      ...baseConfig,
      allowedPaths: [...baseConfig.allowedPaths, workDir],
    });
    const env = await callTool(server, 'opa_bundle_build', {
      paths: [fixturePath('policies', 'valid')],
      output: join(workDir, '.codex', 'bundle.tar.gz'),
    });
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
    expect(env.error?.message).toMatch(/does not write inside \.codex/);
    expect(mockRun).not.toHaveBeenCalled();
  });

  it('reads sources from such a folder', async () => {
    const src = join(workDir, '.devcontainer');
    await mkdir(src, { recursive: true });
    await writeFile(join(src, 'p.rego'), 'package p\n');
    mockRun.mockResolvedValueOnce(spawnSuccess(''));
    try {
      const server = makeServer();
      registerBundleTools(server, {
        ...baseConfig,
        allowedPaths: [...baseConfig.allowedPaths, workDir],
      });
      const env = await callTool(server, 'opa_bundle_build', {
        paths: [src],
        output: outputBundle,
      });
      expect(env.error?.message ?? '').not.toMatch(/does not write inside/);
      expect(mockRun).toHaveBeenCalled();
    } finally {
      await rm(src, { recursive: true, force: true });
    }
  });
});

describe('opa_bundle_sign', () => {
  let signingKey: string;
  let bundleDir: string;
  let realBundleDir: string;

  const serverWithWorkDir = () => {
    const server = makeServer();
    registerBundleTools(server, {
      ...baseConfig,
      allowedPaths: [...baseConfig.allowedPaths, workDir],
    });
    return server;
  };

  beforeEach(async () => {
    signingKey = join(workDir, 'signing.key');
    await writeFile(signingKey, '-----BEGIN PRIVATE KEY-----\nfake\n-----END PRIVATE KEY-----');
    bundleDir = join(workDir, `bundle-dir-${Math.random().toString(36).slice(2)}`);
    await mkdir(bundleDir);
    await writeFile(join(bundleDir, 'policy.rego'), 'package p\n');
    // The tool resolves with fs/promises realpath, which expands Windows 8.3
    // short names; the sync JS implementation does not, and CI temp paths
    // are short names.
    realBundleDir = await realpath(bundleDir);
    // A signatures file a previous test left in the shared workDir would
    // satisfy the archive cases below by accident.
    await rm(join(workDir, '.signatures.json'), { force: true });
  });

  it('does not sign a bundle inside a .git folder, since it writes .signatures.json there', async () => {
    const gitDir = join(workDir, '.git');
    await mkdir(gitDir, { recursive: true });
    await writeFile(join(gitDir, 'policy.rego'), 'package p\n');
    try {
      const env = await callTool(serverWithWorkDir(), 'opa_bundle_sign', {
        bundle: gitDir,
        signingKey,
      });
      expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
      expect(env.error?.message).toMatch(/does not write inside \.git/);
      expect(mockRun).not.toHaveBeenCalled();
    } finally {
      await rm(gitDir, { recursive: true, force: true });
    }
  });

  it('still reads a signing key from such a folder', async () => {
    const keyDir = join(workDir, '.vscode');
    await mkdir(keyDir, { recursive: true });
    const key = join(keyDir, 'signing.key');
    await writeFile(key, '-----BEGIN PRIVATE KEY-----\nfake\n-----END PRIVATE KEY-----');
    mockRun.mockResolvedValueOnce(spawnSuccess(''));
    await writeFakeSignatures(bundleDir);
    try {
      const env = await callTool(serverWithWorkDir(), 'opa_bundle_sign', {
        bundle: bundleDir,
        signingKey: key,
      });
      expect(env.ok, JSON.stringify(env.error)).toBe(true);
    } finally {
      await rm(keyDir, { recursive: true, force: true });
    }
  });

  it('signs a directory in place, by name from its parent', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(''));
    await writeFakeSignatures(bundleDir);
    const env = await callTool<{ signed: boolean; signaturesPath: string }>(
      serverWithWorkDir(),
      'opa_bundle_sign',
      { bundle: bundleDir, signingKey },
    );
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    expect(env.data?.signaturesPath).toBe(join(realBundleDir, '.signatures.json'));

    const call = mockRun.mock.calls[0]![1];
    expect(call.args).toEqual([
      'sign',
      '--bundle',
      '--signing-key',
      signingKey,
      '--output-file-path',
      realBundleDir,
      '--',
      basename(realBundleDir),
    ]);
    expect(call.cwd).toBe(dirname(realBundleDir));
  });

  // OPA 1.23 and later sign the folder holding a nested .manifest and still
  // write the signature where they were told, where it is never read.
  const REROOTED =
    'Warning: bundle "b" is rooted at "b/inner", which contains its manifest. These files are not included in the bundle:\n  b/policy.rego\n';

  it('refuses a directory opa roots at a nested .manifest, leaving no signature behind', async () => {
    mockRun.mockImplementationOnce(async () => {
      await writeFakeSignatures(bundleDir);
      return spawnSuccess('', REROOTED);
    });
    const env = await callTool(serverWithWorkDir(), 'opa_bundle_sign', {
      bundle: bundleDir,
      signingKey,
    });
    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('INVALID_BUNDLE');
    expect((env.error?.details as { root?: string }).root).toBe(
      join(dirname(realBundleDir), 'b/inner'),
    );
    expect(env.error?.hint).toMatch(/holds \.manifest/);
    expect(existsSync(join(bundleDir, '.signatures.json'))).toBe(false);
  });

  it('puts back the .signatures.json that was there when it refuses a re-rooted directory', async () => {
    const signatures = join(bundleDir, '.signatures.json');
    await writeFile(signatures, '{"signatures":["earlier"]}');
    mockRun.mockImplementationOnce(async () => {
      await writeFakeSignatures(bundleDir);
      return spawnSuccess('', REROOTED);
    });
    const env = await callTool(serverWithWorkDir(), 'opa_bundle_sign', {
      bundle: bundleDir,
      signingKey,
    });
    expect(env.error?.code).toBe('INVALID_BUNDLE');
    expect(await readFile(signatures, 'utf8')).toBe('{"signatures":["earlier"]}');
  });

  // opa signs one and reports success; verifying it then fails.
  it('refuses a delta bundle without running opa', async () => {
    await writeFile(
      join(bundleDir, 'patch.json'),
      '{"data":[{"op":"upsert","path":"/x","value":1}]}',
    );
    const env = await callTool(serverWithWorkDir(), 'opa_bundle_sign', {
      bundle: bundleDir,
      signingKey,
    });
    expect(env.error?.code).toBe('INVALID_BUNDLE');
    expect((env.error?.details as { reason: string }).reason).toBe('delta_bundle');
    expect(mockRun).not.toHaveBeenCalled();
  });

  it('refuses an archive without running opa, pointing at opa_bundle_build', async () => {
    const env = await callTool(serverWithWorkDir(), 'opa_bundle_sign', {
      bundle: outputBundle,
      signingKey,
    });
    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(env.error?.hint).toMatch(/opa_bundle_build/);
    expect(mockRun).not.toHaveBeenCalled();
    expect(existsSync(join(dirname(outputBundle), '.signatures.json'))).toBe(false);
  });

  it('reports the signature file it observed, with algorithm, file count and claims', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(''));
    const file = await writeFakeSignatures(bundleDir, {
      alg: 'ES256',
      files: 3,
      keyid: 'k-v1',
      scope: 'write',
    });
    const env = await callTool<Record<string, unknown>>(serverWithWorkDir(), 'opa_bundle_sign', {
      bundle: bundleDir,
      signingKey,
    });
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    expect(env.data).toEqual({
      signed: true,
      signaturesPath: await realpath(file),
      algorithm: 'ES256',
      filesSigned: 3,
      keyId: 'k-v1',
      scope: 'write',
    });
  });

  it('does not claim success when opa exits 0 but writes no signature file', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(''));
    const env = await callTool(serverWithWorkDir(), 'opa_bundle_sign', {
      bundle: bundleDir,
      signingKey,
    });
    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('UNKNOWN_ERROR');
    expect(env.error?.message).toMatch(/did not write \.signatures\.json/);
  });

  it('does not claim success for a stale signature file from an earlier run', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(''));
    const file = await writeFakeSignatures(bundleDir);
    const tenSecondsAgo = new Date(Date.now() - 10_000);
    await utimes(file, tenSecondsAgo, tenSecondsAgo);
    const env = await callTool(serverWithWorkDir(), 'opa_bundle_sign', {
      bundle: bundleDir,
      signingKey,
    });
    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('UNKNOWN_ERROR');
  });

  it('reports a signature file it cannot read rather than guessing', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(''));
    await writeFile(
      join(bundleDir, '.signatures.json'),
      JSON.stringify({ signatures: ['a', 'b'] }),
    );
    const env = await callTool(serverWithWorkDir(), 'opa_bundle_sign', {
      bundle: bundleDir,
      signingKey,
    });
    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('UNKNOWN_ERROR');
    expect(env.error?.message).toMatch(/could not read/);
  });

  it('does not report success for a signature that covers no files', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(''));
    await writeFakeSignatures(bundleDir, { files: 0 });
    const env = await callTool(serverWithWorkDir(), 'opa_bundle_sign', {
      bundle: bundleDir,
      signingKey,
    });
    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('INVALID_BUNDLE');
    expect(env.error?.message).toMatch(/covered no files/);
  });

  // A signature over no files verifies any empty folder it is copied into.
  it('leaves no signature behind when the one opa wrote covers no files', async () => {
    mockRun.mockImplementationOnce(async () => {
      await writeFakeSignatures(bundleDir, { files: 0 });
      return spawnSuccess('');
    });
    const env = await callTool(serverWithWorkDir(), 'opa_bundle_sign', {
      bundle: bundleDir,
      signingKey,
    });
    expect(env.error?.code).toBe('INVALID_BUNDLE');
    expect(existsSync(join(bundleDir, '.signatures.json'))).toBe(false);
  });

  it('refuses to write through a symlinked .signatures.json', async (ctx) => {
    const target = join(workDir, `symlink-target-${Math.random().toString(36).slice(2)}.json`);
    await writeFile(target, 'precious');
    try {
      await symlink(target, join(bundleDir, '.signatures.json'), 'file');
    } catch {
      ctx.skip('creating symlinks needs a privilege this account lacks');
    }
    const env = await callTool(serverWithWorkDir(), 'opa_bundle_sign', {
      bundle: bundleDir,
      signingKey,
    });
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
    expect(env.error?.message).toMatch(/symbolic link/);
    expect(mockRun).not.toHaveBeenCalled();
    expect(await readFile(target, 'utf8')).toBe('precious');
  });

  it('rejects a bundle path outside allowed roots', async () => {
    const env = await callTool(serverWithWorkDir(), 'opa_bundle_sign', {
      bundle: '/outside/bundle.tar.gz',
      signingKey,
    });
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
    expect(mockRun).not.toHaveBeenCalled();
  });

  it('reports a key opa cannot parse as INVALID_INPUT, from stdout where opa prints it', async () => {
    mockRun.mockResolvedValueOnce(
      spawnFailure(1, '', 'error: failed to parse PEM block containing the key'),
    );
    const env = await callTool(serverWithWorkDir(), 'opa_bundle_sign', {
      bundle: bundleDir,
      signingKey,
    });
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(env.error?.hint).toMatch(/HS256/);
    expect((env.error?.details as { stdout?: string }).stdout).toMatch(/failed to parse PEM/);
  });

  it('reports an algorithm opa does not know as INVALID_INPUT', async () => {
    mockRun.mockResolvedValueOnce(
      spawnFailure(1, '', 'error: unknown signature algorithm: FOO256'),
    );
    const env = await callTool(serverWithWorkDir(), 'opa_bundle_sign', {
      bundle: bundleDir,
      signingKey,
      signingAlg: 'FOO256',
    });
    expect(env.error?.code).toBe('INVALID_INPUT');
  });

  it('maps any other non-zero exit to INVALID_BUNDLE with both streams', async () => {
    mockRun.mockResolvedValueOnce(spawnFailure(1, 'on stderr', 'error: on stdout'));
    const env = await callTool(serverWithWorkDir(), 'opa_bundle_sign', {
      bundle: bundleDir,
      signingKey,
    });
    expect(env.error?.code).toBe('INVALID_BUNDLE');
    const details = env.error?.details as { stdout?: string; stderr?: string };
    expect(details.stdout).toBe('error: on stdout');
    expect(details.stderr).toBe('on stderr');
  });

  it('passes signingAlg and claimsFile through to opa sign', async () => {
    const claimsFile = join(workDir, 'claims.json');
    await writeFile(claimsFile, '{"keyid":"k1"}');
    mockRun.mockResolvedValueOnce(spawnSuccess(''));
    await writeFakeSignatures(bundleDir);
    await callTool(serverWithWorkDir(), 'opa_bundle_sign', {
      bundle: bundleDir,
      signingKey,
      signingAlg: 'ES256',
      claimsFile,
    });
    const args = mockRun.mock.calls[0]![1].args;
    expect(args[args.indexOf('--signing-alg') + 1]).toBe('ES256');
    expect(args[args.indexOf('--claims-file') + 1]).toBe(claimsFile);
  });

  it('maps missing binary to OPA_BINARY_NOT_FOUND', async () => {
    mockRun.mockResolvedValueOnce(spawnUnreachable());
    const env = await callTool(serverWithWorkDir(), 'opa_bundle_sign', {
      bundle: bundleDir,
      signingKey,
    });
    expect(env.error?.code).toBe('OPA_BINARY_NOT_FOUND');
  });
});

describe('opa_bundle_verify', () => {
  let publicKey: string;
  let bundleDir: string;

  const serverWithWorkDir = () => {
    const server = makeServer();
    registerBundleTools(server, {
      ...baseConfig,
      allowedPaths: [...baseConfig.allowedPaths, workDir],
    });
    return server;
  };

  beforeEach(async () => {
    publicKey = join(workDir, `verify-key-${Math.random().toString(36).slice(2)}.pem`);
    await writeFile(
      publicKey,
      '-----BEGIN PUBLIC KEY-----\nfakepublickey\n-----END PUBLIC KEY-----',
    );
    bundleDir = join(workDir, `verify-dir-${Math.random().toString(36).slice(2)}`);
    await mkdir(bundleDir);
    await writeFile(join(bundleDir, 'policy.rego'), 'package p\n');
  });

  // OPA 1.23 verifies only the signed bundle under a nested .manifest and
  // exits 0, warning about the unsigned files above it.
  it('does not verify a folder whose signed bundle sits below unsigned files', async () => {
    mockRun.mockImplementationOnce(async (bin: string, o: { args: string[] }) => {
      await writesArchive(SNAPSHOT)(bin, o);
      return spawnSuccess(
        '',
        'Warning: bundle "outer" is rooted at "outer\\\\inner", which contains its manifest. These files are not included in the bundle:\n  outer\\evil.rego\n',
      );
    });
    const env = await callTool(serverWithWorkDir(), 'opa_bundle_verify', {
      bundle: bundleDir,
      verificationKey: publicKey,
    });
    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('INVALID_BUNDLE');
    const details = env.error?.details as { reason: string; rootedAt: string };
    expect(details.reason).toBe('file_added');
    expect(details.rootedAt).toBe('outer\\inner');
  });

  it('verifies a directory by name from its parent through opa build, never opa eval', async () => {
    mockRun.mockImplementationOnce(writesArchive(SNAPSHOT));
    const env = await callTool<{ bundle: string; verified: boolean }>(
      serverWithWorkDir(),
      'opa_bundle_verify',
      { bundle: bundleDir, verificationKey: publicKey },
    );
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    expect(env.data).toEqual({ bundle: bundleDir, verified: true });

    const real = await realpath(bundleDir);
    const call = mockRun.mock.calls[0]![1];
    const args = call.args;
    expect(args[0]).toBe('build');
    expect(args).not.toContain('eval');
    expect(args).not.toContain('true');
    expect(args[1]).toBe('--bundle');
    expect(args[args.indexOf('--verification-key') + 1]).toBe(publicKey);
    const out = args[args.indexOf('-o') + 1]!;
    expect(out.startsWith(tmpdir())).toBe(true);
    expect(out.endsWith('verified.tar.gz')).toBe(true);
    expect(args.slice(-2)).toEqual(['--', basename(real)]);
    expect(call.cwd).toBe(dirname(real));
  });

  it('verifies an archive by absolute path with no working directory', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(''));
    await callTool(serverWithWorkDir(), 'opa_bundle_verify', {
      bundle: outputBundle,
      verificationKey: publicKey,
    });
    const call = mockRun.mock.calls[0]![1];
    expect(call.args.slice(-2)).toEqual(['--', await realpath(outputBundle)]);
    expect(call.cwd).toBeUndefined();
  });

  it('passes --v0-compatible when asked', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(''));
    await callTool(serverWithWorkDir(), 'opa_bundle_verify', {
      bundle: outputBundle,
      verificationKey: publicKey,
      v0Compatible: true,
    });
    expect(mockRun.mock.calls[0]![1].args).toContain('--v0-compatible');
  });

  it('removes its temp directory after a successful call', async () => {
    mockRun.mockImplementationOnce(writesArchive(SNAPSHOT));
    const env = await callTool(serverWithWorkDir(), 'opa_bundle_verify', {
      bundle: outputBundle,
      verificationKey: publicKey,
    });
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    const args = mockRun.mock.calls[0]![1].args;
    const out = args[args.indexOf('-o') + 1]!;
    expect(existsSync(dirname(out))).toBe(false);
  });

  it('removes its temp directory after a failed call', async () => {
    mockRun.mockResolvedValueOnce(spawnFailure(1, '', 'error: load error'));
    await callTool(serverWithWorkDir(), 'opa_bundle_verify', {
      bundle: outputBundle,
      verificationKey: publicKey,
    });
    const args = mockRun.mock.calls[0]![1].args;
    const out = args[args.indexOf('-o') + 1]!;
    expect(existsSync(dirname(out))).toBe(false);
  });

  it('does not report a delta bundle as verified when opa exits 0 on it', async () => {
    // OPA before 1.21.3 skipped verification for delta bundles entirely.
    mockRun.mockImplementationOnce(writesArchive(DELTA));
    const env = await callTool(serverWithWorkDir(), 'opa_bundle_verify', {
      bundle: bundleDir,
      verificationKey: publicKey,
    });
    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('INVALID_BUNDLE');
    expect(env.error?.message).toMatch(/verification failed: the bundle is a delta bundle/);
    expect((env.error?.details as { reason?: string }).reason).toBe('delta_bundle');
    expect(env.error?.hint).toMatch(/snapshot/);
  });

  it('does not report verified when opa exits 0 but its archive cannot be read', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(''));
    const env = await callTool(serverWithWorkDir(), 'opa_bundle_verify', {
      bundle: bundleDir,
      verificationKey: publicKey,
    });
    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('UNKNOWN_ERROR');
    expect(env.error?.message).toMatch(/not reported as verified/);
  });

  it('passes optional verificationKeyId, signingAlg, and scope through to opa', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(''));
    await callTool(serverWithWorkDir(), 'opa_bundle_verify', {
      bundle: outputBundle,
      verificationKey: publicKey,
      verificationKeyId: 'key-v1',
      signingAlg: 'PS256',
      scope: 'read',
    });
    const args = mockRun.mock.calls[0]![1].args;
    expect(args[args.indexOf('--verification-key-id') + 1]).toBe('key-v1');
    expect(args[args.indexOf('--signing-alg') + 1]).toBe('PS256');
    expect(args[args.indexOf('--scope') + 1]).toBe('read');
  });

  it('omits optional flags when they are not provided', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(''));
    await callTool(serverWithWorkDir(), 'opa_bundle_verify', {
      bundle: outputBundle,
      verificationKey: publicKey,
    });
    const args = mockRun.mock.calls[0]![1].args;
    expect(args).not.toContain('--verification-key-id');
    expect(args).not.toContain('--signing-alg');
    expect(args).not.toContain('--scope');
    expect(args).not.toContain('--v0-compatible');
  });

  // Each message is what OPA printed, on stdout, for that case: 1.19 unless noted.
  const FAILURES: Array<[string, string]> = [
    ['failed to verify JWT signature: crypto/rsa: verification error', 'signature_invalid'],
    ['scope mismatch', 'scope_mismatch'],
    ['C:\\b\\policy.rego: digest mismatch (want: 2b0a, got: af83)', 'file_modified'],
    ['file C:\\b\\extra.json not included in bundle signature', 'file_added'],
    [
      'file(s) [C:\\b\\data.json] specified in bundle signatures but not found in the target bundle',
      'file_missing',
    ],
    ['bundle missing .signatures.json file', 'unsigned'],
    [
      "bundle load failed on signatures decode: invalid character 'o' in literal null (expecting 'u')",
      'signatures_malformed',
    ],
    ['.signatures.json: missing JWT (expected exactly one)', 'signatures_malformed'],
    ["yaml: line 1: did not find expected ',' or '}'", 'file_unparseable'],
    [
      '1 error occurred: C:\\b\\policy.rego:4: rego_parse_error: unexpected eof token',
      'bundle_load_error',
    ],
    ['bundle read failed: archive read failed: gzip: invalid header', 'not_a_bundle'],
    // OPA 1.21.3 and 1.22.
    ['delta bundles do not support signature verification', 'delta_bundle'],
    [
      'bundle contains multiple signatures files: "/a/.signatures.json" and "/.signatures.json"',
      'signatures_malformed',
    ],
    ['something this tool has never seen', 'unknown'],
  ];
  for (const [message, reason] of FAILURES) {
    it(`classifies "${message.slice(0, 40)}" as ${reason}`, async () => {
      mockRun.mockResolvedValueOnce(
        spawnFailure(1, '', `error: load error: bundle C:\\b: ${message}`),
      );
      // For these the hint depends on the OPA version, which the tool asks for.
      if (reason === 'file_added' || reason === 'file_missing') {
        mockRun.mockResolvedValueOnce(spawnSuccess('Version: 1.22.4\n'));
      }
      const env = await callTool(serverWithWorkDir(), 'opa_bundle_verify', {
        bundle: outputBundle,
        verificationKey: publicKey,
      });
      expect(env.ok).toBe(false);
      expect(env.error?.code).toBe('INVALID_BUNDLE');
      expect(env.error?.message).toMatch(/verification failed/i);
      const details = env.error?.details as { reason?: string; stdout?: string };
      expect(details.reason).toBe(reason);
      expect(details.stdout).toContain(message);
    });
  }

  it('reports a key or algorithm opa cannot use as INVALID_INPUT, not as a bad bundle', async () => {
    mockRun.mockResolvedValueOnce(
      spawnFailure(
        1,
        '',
        'error: load error: bundle C:\\b: failed to parse PEM block containing the key',
      ),
    );
    const env = await callTool(serverWithWorkDir(), 'opa_bundle_verify', {
      bundle: outputBundle,
      verificationKey: publicKey,
    });
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect((env.error?.details as { reason?: string }).reason).toBe('key_invalid');
    expect(env.error?.hint).toMatch(/HS256/);
  });

  for (const [version, hint] of [
    ['1.22.4', /another name than it was signed with/],
    ['1.23.0', /signed by OPA before 1\.23/],
  ] as const) {
    it(`explains how OPA ${version} names a directory's files when one is not covered`, async () => {
      mockRun
        .mockResolvedValueOnce(
          spawnFailure(
            1,
            '',
            'error: load error: bundle C:\\b: file C:\\b\\x not included in bundle signature',
          ),
        )
        .mockResolvedValueOnce(spawnSuccess(`Version: ${version}\n`));
      const env = await callTool(serverWithWorkDir(), 'opa_bundle_verify', {
        bundle: outputBundle,
        verificationKey: publicKey,
      });
      expect(env.error?.hint).toMatch(hint);
      expect(mockRun.mock.calls[1]?.[1]?.args).toEqual(['version']);
    });
  }

  it('asks for no version for a failure whose hint does not depend on it', async () => {
    mockRun.mockResolvedValueOnce(
      spawnFailure(1, '', 'error: load error: bundle C:\\b: digest mismatch'),
    );
    await callTool(serverWithWorkDir(), 'opa_bundle_verify', {
      bundle: outputBundle,
      verificationKey: publicKey,
    });
    expect(mockRun).toHaveBeenCalledTimes(1);
  });

  it('rejects a bundle path outside the allow-list without calling opa', async () => {
    const env = await callTool(serverWithWorkDir(), 'opa_bundle_verify', {
      bundle: '/outside/signed.tar.gz',
      verificationKey: publicKey,
    });
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
    expect(mockRun).not.toHaveBeenCalled();
  });

  it('rejects a verificationKey path outside the allow-list without calling opa', async () => {
    const env = await callTool(serverWithWorkDir(), 'opa_bundle_verify', {
      bundle: outputBundle,
      verificationKey: '/outside/public.pem',
    });
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
    expect(mockRun).not.toHaveBeenCalled();
  });

  it('maps missing opa binary to OPA_BINARY_NOT_FOUND', async () => {
    mockRun.mockResolvedValueOnce(spawnUnreachable());
    const env = await callTool(serverWithWorkDir(), 'opa_bundle_verify', {
      bundle: outputBundle,
      verificationKey: publicKey,
    });
    expect(env.error?.code).toBe('OPA_BINARY_NOT_FOUND');
  });

  it('maps subprocess timeout to TIMEOUT', async () => {
    mockRun.mockResolvedValueOnce(spawnTimedOut());
    const env = await callTool(serverWithWorkDir(), 'opa_bundle_verify', {
      bundle: outputBundle,
      verificationKey: publicKey,
    });
    expect(env.error?.code).toBe('TIMEOUT');
  });

  it('rejects non-existent bundle path with PATH_NOT_FOUND', async () => {
    const env = await callTool(serverWithWorkDir(), 'opa_bundle_verify', {
      bundle: join(workDir, 'does-not-exist.tar.gz'),
      verificationKey: publicKey,
    });
    expect(env.error?.code).toBe('PATH_NOT_FOUND');
    expect(mockRun).not.toHaveBeenCalled();
  });

  it('rejects non-existent verification key path with PATH_NOT_FOUND', async () => {
    const env = await callTool(serverWithWorkDir(), 'opa_bundle_verify', {
      bundle: outputBundle,
      verificationKey: join(workDir, 'no-such-key.pem'),
    });
    expect(env.error?.code).toBe('PATH_NOT_FOUND');
    expect(mockRun).not.toHaveBeenCalled();
  });
});
