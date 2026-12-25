#!/usr/bin/env node
/**
 * End-to-end test of the bundled OPA and Regal for the CURRENT host platform.
 *
 * Proves the real install path without needing the packages on a registry:
 *   1. the binaries for this host were fetched into its package dir
 *   2. `npm pack` produces a tarball that contains them
 *   3. installing that tarball into a clean project places them
 *   4. with an empty PATH, the resolver returns the bundled binaries
 *   5. each executes and reports its pinned version
 *
 * Regal is skipped where it publishes no build (Intel macOS): there the
 * resolver has to fall back to the bare name.
 *
 * Prereqs (the workflow runs these first):
 *   node scripts/fetch-opa-binaries.mjs --current   # fetch this host's binary
 *   npm run build                                    # produce dist/lib/resolve-binary.js
 *
 * Exits 0 on pass, 1 on failure. On an unsupported host (no package for this
 * platform/arch) it exits 0 with a note -- nothing to test.
 */
import { execFileSync, execSync } from 'node:child_process';
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, '..');
const manifest = JSON.parse(readFileSync(join(here, 'opa-binaries.json'), 'utf8'));

function fail(msg) {
  console.error(`FAIL: ${msg}`);
  process.exit(1);
}

const key = `${process.platform}-${process.arch}`;
const entry = Object.entries(manifest.packages).find(([, m]) => `${m.os}-${m.cpu}` === key);
if (!entry) {
  console.log(`No bundled package for ${key}; nothing to test.`);
  process.exit(0);
}
const pkg = { name: entry[0], ...entry[1] };
const binaries = [
  { bin: 'opa', file: pkg.binary, version: manifest.opaVersion },
  ...(pkg.regal ? [{ bin: 'regal', file: pkg.regal.binary, version: manifest.regalVersion }] : []),
];
console.log(
  `Testing bundle for ${key} (${pkg.name}: ${binaries.map((b) => `${b.bin} ${b.version}`).join(', ')})`,
);

const pkgDir = join(repoRoot, pkg.dir);
for (const { file } of binaries) {
  if (!existsSync(join(pkgDir, file))) {
    fail(`binary not fetched: ${pkg.dir}/${file} (run fetch --current first)`);
  }
}
const builtResolver = join(repoRoot, 'dist', 'lib', 'resolve-binary.js');
if (!existsSync(builtResolver))
  fail('dist/lib/resolve-binary.js missing (run npm run build first)');

const version = JSON.parse(readFileSync(join(pkgDir, 'package.json'), 'utf8')).version;
const tarballName = `${pkg.name.replace('@', '').replace('/', '-')}-${version}.tgz`;

const work = mkdtempSync(join(tmpdir(), 'opa-bundle-test-'));
try {
  // 2. pack the platform package.
  execSync(`npm pack --pack-destination "${work}"`, { cwd: pkgDir, stdio: 'ignore' });
  const tarball = join(work, tarballName);
  if (!existsSync(tarball)) fail(`npm pack did not produce ${tarballName}`);
  console.log('  pack ok');

  // 3. install into a clean project. A binary appearing in node_modules
  //    proves npm pack included it (install extracts what pack wrote).
  execSync('npm init -y', { cwd: work, stdio: 'ignore' });
  execSync(`npm install "${tarball}"`, { cwd: work, stdio: 'ignore' });
  for (const { file } of binaries) {
    if (!existsSync(join(work, 'node_modules', pkg.name, file))) {
      fail(`install did not place ${pkg.name}/${file} (pack may have omitted it)`);
    }
  }
  console.log('  pack + install ok: binaries present in node_modules');

  // 4. + 5. resolver finds the bundle with nothing on PATH, and it runs.
  const resolverCopy = join(work, 'resolve-binary.mjs');
  cpSync(builtResolver, resolverCopy);
  const { resolveBinary, binOnPath } = await import(pathToFileURL(resolverCopy).href);

  process.env.PATH = ''; // simulate: neither binary anywhere on PATH
  const dirName = pkg.name.replace('@orygn/', '');
  for (const { bin, file, version: want } of binaries) {
    if (binOnPath(bin) !== false) fail('binOnPath should be false with empty PATH');
    const resolved = resolveBinary(bin, bin);
    console.log(`  resolveBinary("${bin}") ->`, resolved);
    if (!resolved.endsWith(file) || !resolved.includes(dirName)) {
      fail(`resolver did not return the bundled ${bin} (got ${resolved})`);
    }
    const ver = execFileSync(resolved, ['version'], { encoding: 'utf8' }).split(/\r?\n/)[0];
    console.log(`  bundled ${bin} reports:`, ver);
    if (!ver.includes(want)) fail(`expected ${bin} ${want}, got: ${ver}`);
  }
  if (!pkg.regal && resolveBinary('regal', 'regal') !== 'regal') {
    fail('resolver named a Regal this package does not carry');
  }

  console.log(`PASS: ${pkg.name} resolves and runs what it bundles.`);
} finally {
  rmSync(work, { recursive: true, force: true });
}
