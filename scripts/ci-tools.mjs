#!/usr/bin/env node
/**
 * Download the opa, regal and conftest that CI tests against, check each
 * against a published digest, and put them in one folder.
 *
 * Usage: node scripts/ci-tools.mjs <folder> <tool>...   (tools: opa, regal, conftest)
 *
 * Versions come from OPA_VERSION, REGAL_VERSION and CONFTEST_VERSION. Each
 * download is checked against a digest pinned in the repository: opa's in
 * scripts/opa-binaries.json, regal's and conftest's in
 * scripts/ci-tool-digests.json, so a version has to be pinned there before CI
 * uses it. A digest taken from the release's own checksums.txt would not
 * catch an asset replaced together with that file. Linux x64 and Windows x64
 * only, the runners CI uses. Prints each tool's version at the end.
 */
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const [folder, ...tools] = process.argv.slice(2);
if (!folder || tools.length === 0) {
  console.error('usage: node scripts/ci-tools.mjs <folder> <tool>...');
  process.exit(1);
}
const windows = process.platform === 'win32';
if (process.arch !== 'x64' || !(windows || process.platform === 'linux')) {
  console.error(`unsupported platform ${process.platform}/${process.arch}`);
  process.exit(1);
}
const here = dirname(fileURLToPath(import.meta.url));
const exe = windows ? '.exe' : '';
const dest = resolve(folder);
mkdirSync(dest, { recursive: true });

function version(name) {
  const v = process.env[name];
  if (!v || !/^\d+\.\d+\.\d+$/.test(v)) throw new Error(`${name} is not set to a version: ${v}`);
  return v;
}

async function fetchBytes(url) {
  const res = await fetch(url);
  if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
  return Buffer.from(await res.arrayBuffer());
}

function check(bytes, want, what) {
  const got = createHash('sha256').update(bytes).digest('hex');
  if (got !== want) throw new Error(`${what}: sha256 ${got}, expected ${want}`);
}

/** The digest pinned for `asset` of `tool` at version `v`. */
function pinnedDigest(tool, v, asset) {
  const pins = JSON.parse(readFileSync(join(here, 'ci-tool-digests.json'), 'utf8'))[tool];
  if (pins?.version !== v) {
    throw new Error(
      `${tool} ${v} is not the version pinned in scripts/ci-tool-digests.json (${pins?.version}); pin its digests there first`,
    );
  }
  const want = pins.sha256?.[asset];
  if (!want) throw new Error(`${asset} has no digest in scripts/ci-tool-digests.json`);
  return want;
}

function install(name, bytes) {
  const path = join(dest, name + exe);
  writeFileSync(path, bytes);
  chmodSync(path, 0o755);
  return path;
}

const steps = {
  async opa() {
    const v = version('OPA_VERSION');
    const manifest = JSON.parse(readFileSync(join(here, 'opa-binaries.json'), 'utf8'));
    if (manifest.opaVersion !== v) {
      throw new Error(
        `OPA_VERSION ${v} is not the OPA pinned in scripts/opa-binaries.json (${manifest.opaVersion})`,
      );
    }
    const pkg =
      manifest.packages[windows ? '@orygn/opa-mcp-win32-x64' : '@orygn/opa-mcp-linux-x64'];
    const bytes = await fetchBytes(`${manifest.baseUrl}/v${v}/${pkg.asset}`);
    check(bytes, pkg.sha256, pkg.asset);
    return install('opa', bytes);
  },
  async regal() {
    const v = version('REGAL_VERSION');
    const bundled = JSON.parse(readFileSync(join(here, 'opa-binaries.json'), 'utf8')).regalVersion;
    if (bundled !== v) {
      throw new Error(
        `REGAL_VERSION ${v} is not the Regal pinned in scripts/opa-binaries.json (${bundled})`,
      );
    }
    const asset = windows ? 'regal_Windows_x86_64.exe' : 'regal_Linux_x86_64';
    const want = pinnedDigest('regal', v, asset);
    const bytes = await fetchBytes(
      `https://github.com/open-policy-agent/regal/releases/download/v${v}/${asset}`,
    );
    check(bytes, want, asset);
    return install('regal', bytes);
  },
  async conftest() {
    const v = version('CONFTEST_VERSION');
    const asset = `conftest_${v}_${windows ? 'Windows_x86_64.zip' : 'Linux_x86_64.tar.gz'}`;
    const want = pinnedDigest('conftest', v, asset);
    const bytes = await fetchBytes(
      `https://github.com/open-policy-agent/conftest/releases/download/v${v}/${asset}`,
    );
    check(bytes, want, asset);
    const archive = join(dest, asset);
    writeFileSync(archive, bytes);
    // Windows' own tar (bsdtar) reads the .zip; a GNU tar earlier on PATH, as
    // Git Bash has, would take `C:` for a remote host.
    const tar = windows
      ? join(process.env['SystemRoot'] ?? 'C:\\Windows', 'System32', 'tar.exe')
      : 'tar';
    execFileSync(tar, ['-xf', archive, '-C', dest, 'conftest' + exe], { stdio: 'inherit' });
    rmSync(archive);
    const path = join(dest, 'conftest' + exe);
    chmodSync(path, 0o755);
    return path;
  },
};

for (const tool of tools) {
  const step = steps[tool];
  if (!step) throw new Error(`unknown tool ${tool}`);
  const path = await step();
  const args = tool === 'conftest' ? ['--version'] : ['version'];
  const out = execFileSync(path, args, { encoding: 'utf8' });
  console.log(`${tool}: ${path}\n  ${out.trim().split(/\r?\n/).slice(0, 2).join('\n  ')}`);
}
