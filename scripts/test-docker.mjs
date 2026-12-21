#!/usr/bin/env node
/**
 * Start a built Docker image the way an MCP client runs it (docker run -i,
 * a policy folder mounted read-only) and talk MCP to it.
 *
 * Usage: node scripts/test-docker.mjs <image>
 *
 * It checks that:
 *
 *   1. the server answers initialize and lists its tools
 *   2. the opa, regal and conftest in the image are the versions the
 *      Dockerfile pins
 *   3. rego_eval runs a policy on that opa, and rego_lint runs regal
 *   4. conftest_test reads a file from the mounted folder, and conftest_verify
 *      runs a policy's tests there
 *   5. rego_fix runs in a folder that has no Regal configuration
 *   6. git is on PATH, which conftest pull needs for Git URLs
 *   7. Node is the pinned release, and npm is not in the image
 *   8. conftest embeds the pinned OPA
 *
 * Usage stats are off for the run. Exits 0 on pass, 1 on failure.
 */
import { spawn, spawnSync } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const image = process.argv[2];
if (!image) {
  console.error('usage: node scripts/test-docker.mjs <image>');
  process.exit(1);
}

const here = dirname(fileURLToPath(import.meta.url));
const dockerfile = readFileSync(resolve(here, '..', 'Dockerfile'), 'utf8');
const pinned = (name) => dockerfile.match(new RegExp(`^ARG ${name}=(\\S+)`, 'm'))?.[1];

function fail(msg) {
  throw new Error(msg);
}

const work = mkdtempSync(join(tmpdir(), 'opa-mcp-docker-test-'));
let child;
let done = false;
const waiting = new Map();
try {
  // The container runs as its own user, so the mounted folder has to be
  // readable by anyone.
  chmodSync(work, 0o755);
  writeFileSync(
    join(work, 'deploy.yaml'),
    'apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec: {}\n',
    { mode: 0o644 },
  );
  // Unformatted (two-space indent), so regal fix has one fix to preview. The
  // package matches the folder it is mounted as, /policies.
  writeFileSync(
    join(work, 'authz.rego'),
    'package policies\n\nallow if {\n  input.user == "alice"\n}\n',
    {
      mode: 0o644,
    },
  );
  // A conftest policy with its tests, for conftest_verify.
  mkdirSync(join(work, 'k8s'), { mode: 0o755 });
  writeFileSync(
    join(work, 'k8s', 'policy.rego'),
    'package main\n\ndeny contains "no replicas" if not input.spec.replicas\n',
    { mode: 0o644 },
  );
  writeFileSync(
    join(work, 'k8s', 'policy_test.rego'),
    'package main\n\ntest_denied if deny["no replicas"] with input as {"spec": {}}\n\ntest_allowed if count(deny) == 0 with input as {"spec": {"replicas": 2}}\n',
    { mode: 0o644 },
  );

  child = spawn(
    'docker',
    [
      'run',
      '--rm',
      '-i',
      '-e',
      'DO_NOT_TRACK=1',
      '-e',
      'OPA_MCP_NO_NOTICES=1',
      '-e',
      'OPA_MCP_ALLOWED_PATHS=/policies',
      '-v',
      `${work}:/policies:ro`,
      image,
    ],
    { stdio: ['pipe', 'pipe', 'pipe'] },
  );
  child.stderr.on('data', (chunk) => process.stderr.write(chunk));
  child.on('exit', (code, signal) => {
    if (done) return;
    const why = new Error(`the container exited early (code ${code}, signal ${signal})`);
    for (const reply of waiting.values()) reply({ error: why });
  });

  let buffer = '';
  child.stdout.on('data', (chunk) => {
    buffer += chunk;
    let nl;
    while ((nl = buffer.indexOf('\n')) !== -1) {
      const line = buffer.slice(0, nl).trim();
      buffer = buffer.slice(nl + 1);
      if (!line) continue;
      const msg = JSON.parse(line);
      waiting.get(msg.id)?.(msg);
    }
  });
  let nextId = 1;
  const request = (method, params, timeoutMs = 60_000) =>
    new Promise((resolveReply, rejectReply) => {
      const id = nextId++;
      const timer = setTimeout(() => rejectReply(new Error(`${method} timed out`)), timeoutMs);
      waiting.set(id, (msg) => {
        clearTimeout(timer);
        waiting.delete(id);
        if (msg.error) rejectReply(new Error(`${method}: ${msg.error.message}`));
        else resolveReply(msg.result);
      });
      child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
    });
  const call = async (name, args) => {
    const result = await request('tools/call', { name, arguments: args });
    const text = result.content?.find((c) => c.type === 'text')?.text;
    return result.structuredContent ?? (text ? JSON.parse(text) : undefined);
  };

  // 1. Start and list.
  await request('initialize', {
    protocolVersion: '2025-06-18',
    capabilities: {},
    clientInfo: { name: 'opa-mcp-docker-test', version: '0' },
  });
  child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n');
  const { tools } = await request('tools/list', {});
  if (!tools?.length) fail('the server listed no tools');
  console.log(`  ${tools.length} tools listed`);

  // 2. The binaries are the pinned ones.
  const info = (await call('mcp_server_info', {}))?.data;
  for (const [field, arg] of [
    ['opaVersion', 'OPA_VERSION'],
    ['regalVersion', 'REGAL_VERSION'],
    ['conftestVersion', 'CONFTEST_VERSION'],
  ]) {
    if (info?.[field] !== pinned(arg)) {
      fail(`mcp_server_info reports ${field} ${info?.[field]}, the Dockerfile pins ${pinned(arg)}`);
    }
  }
  console.log(
    `  opa-mcp ${info.version}: OPA ${info.opaVersion}, Regal ${info.regalVersion}, Conftest ${info.conftestVersion}`,
  );

  // 3. opa and regal run.
  const evaluated = await call('rego_eval', {
    query: 'data.docker_test.allow',
    source: 'package docker_test\n\nallow if input.user == "alice"\n',
    input: { user: 'alice' },
  });
  if (evaluated?.data?.result?.[0]?.expressions?.[0]?.value !== true) {
    fail(`rego_eval did not allow the test input: ${JSON.stringify(evaluated).slice(0, 300)}`);
  }
  const linted = await call('rego_lint', {
    source: 'package docker_test\n\nallow if input.user == "alice"\n',
  });
  if (!linted?.ok || !Array.isArray(linted.data?.violations)) {
    fail(`rego_lint did not run: ${JSON.stringify(linted).slice(0, 300)}`);
  }
  console.log('  rego_eval and rego_lint ok');

  // 4. conftest reads the mounted file.
  const tested = await call('conftest_test', {
    files: ['/policies/deploy.yaml'],
    inlinePolicy:
      'package main\n\ndeny contains "runs as root" if {\n  input.kind == "Deployment"\n  not input.spec.template.spec.securityContext.runAsNonRoot\n}\n',
  });
  const failures = tested?.data?.results?.[0]?.failures?.map((f) => f.msg);
  if (tested?.data?.passed !== false || failures?.[0] !== 'runs as root') {
    fail(`conftest_test did not report the failure: ${JSON.stringify(tested).slice(0, 300)}`);
  }
  console.log('  conftest_test ok');
  const verified = await call('conftest_verify', { policy: '/policies/k8s' });
  if (verified?.data?.passed !== true || verified.data.summary?.totalPassed !== 2) {
    fail(`conftest_verify did not pass both tests: ${JSON.stringify(verified).slice(0, 300)}`);
  }
  console.log('  conftest_verify ok');

  // 5. regal fix runs in a folder with no Regal configuration, where Regal
  // 0.45.0 panics unless the server hands it an empty one.
  const fixed = await call('rego_fix', { paths: ['/policies/authz.rego'], dryRun: true });
  if (!fixed?.ok || fixed.data?.fixCount !== 1) {
    fail(`rego_fix did not preview the format fix: ${JSON.stringify(fixed).slice(0, 300)}`);
  }
  console.log('  rego_fix ok');

  // 6. git, for conftest pull.
  const inImage = (entrypoint, ...args) =>
    spawnSync('docker', ['run', '--rm', '--entrypoint', entrypoint, image, ...args], {
      encoding: 'utf8',
    });
  const git = inImage('git', '--version');
  if (git.status !== 0) fail(`git is not in the image: ${git.stderr || git.error}`);
  console.log(`  ${git.stdout.trim()}`);

  // 7. Node is the pinned release, and npm, which the server never runs, is gone.
  const nodePin = dockerfile.match(
    /^FROM node:(\d+\.\d+\.\d+)-alpine(?:@sha256:[0-9a-f]{64})? AS runtime$/m,
  )?.[1];
  const node = inImage('node', '--version');
  if (!nodePin || node.stdout.trim() !== `v${nodePin}`) {
    fail(`the image runs Node ${node.stdout.trim()}, the Dockerfile pins ${nodePin}`);
  }
  const npm = inImage('sh', '-c', 'command -v npm npx || ls /usr/local/lib/node_modules/npm');
  if (npm.status === 0) fail(`npm is still in the image: ${npm.stdout.trim()}`);
  console.log(`  Node ${nodePin}, no npm`);

  // 8. Conftest is built with the pinned OPA.
  const conftestOpa = inImage('conftest', '--version').stdout.match(/^OPA: (\S+)$/m)?.[1];
  if (conftestOpa !== pinned('OPA_VERSION')) {
    fail(`conftest embeds OPA ${conftestOpa}, the Dockerfile pins ${pinned('OPA_VERSION')}`);
  }
  console.log(`  conftest embeds OPA ${conftestOpa}`);

  console.log(`PASS: ${image} starts and runs`);
} catch (e) {
  console.error(`FAIL: ${e instanceof Error ? e.message : String(e)}`);
  process.exitCode = 1;
} finally {
  done = true;
  if (child && child.exitCode === null && child.signalCode === null) {
    child.stdin.end();
    await new Promise((r) => {
      const t = setTimeout(() => {
        child.kill();
        r();
      }, 10_000);
      child.once('exit', () => {
        clearTimeout(t);
        r();
      });
    });
  }
  rmSync(work, { recursive: true, force: true, maxRetries: 10, retryDelay: 300 });
}
