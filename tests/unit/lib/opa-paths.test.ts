/**
 * Tests for rewriting load paths before they reach `opa`.
 *
 * The rewriter only acts on paths that exist on disk, so these use a real temp
 * tree rather than invented ones. The platform-specific cases are split
 * because the behaviour genuinely differs: an absolute path on POSIX carries
 * no drive letter and needs nothing done to it.
 */
import { existsSync } from 'node:fs';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import {
  isUnder,
  rewriteLoadPaths,
  spellRelativeToCommonDirectory,
  usableCwd,
} from '../../../src/lib/opa-paths.js';

const WINDOWS = process.platform === 'win32';

let workDir: string;
let dataFile: string;
let otherData: string;
let policyFile: string;

beforeAll(async () => {
  workDir = await mkdtemp(join(tmpdir(), 'orygn-opa-paths-'));
  await mkdir(join(workDir, 'sub'), { recursive: true });
  dataFile = join(workDir, 'data.json');
  otherData = join(workDir, 'sub', 'more.json');
  policyFile = join(workDir, 'policy.rego');
  await writeFile(dataFile, '{"a":1}');
  await writeFile(otherData, '{"b":2}');
  await writeFile(policyFile, 'package p\n');
});

afterAll(async () => {
  await rm(workDir, { recursive: true, force: true });
});

describe('rewriteLoadPaths', () => {
  it('returns the arguments untouched when there are no load paths', () => {
    const args = ['eval', '--format=json', 'data.example.allow'];
    expect(rewriteLoadPaths(args, [])).toEqual({ args });
  });

  it('ignores a load path that does not exist on disk', () => {
    const missing = join(workDir, 'not-here.json');
    const out = rewriteLoadPaths(['eval', '--data', missing, 'data'], [missing]);
    expect(out.args).toEqual(['eval', '--data', missing, 'data']);
    expect(out.cwd).toBeUndefined();
  });

  it('never touches an argument that was not declared a load path', () => {
    // The same file as an --input value, which opa opens rather than mounts.
    const args = ['eval', '--input', dataFile, 'data.p.allow'];
    expect(rewriteLoadPaths(args, []).args).toEqual(args);
  });

  it('does not respell a .rego module, since it mounts by package', () => {
    // Respelling modules would also catch the temp file used for inline source,
    // whose absolute path is matched afterwards to redact it from output.
    const out = rewriteLoadPaths(['eval', '--data', policyFile], [policyFile]);
    expect(out.args).toEqual(['eval', '--data', policyFile]);
  });

  it.runIf(WINDOWS)("still runs the child on the module's drive", () => {
    // OPA opens a module by the remainder after the colon, a root-relative
    // path it resolves against the drive the child runs on. Left to the
    // server's own working directory, a module on another drive is not found.
    const out = rewriteLoadPaths(['eval', '--data', policyFile], [policyFile]);
    expect(out.cwd).toBe(dirname(policyFile));
    expect(out.conflict).toBeUndefined();
  });

  it.runIf(!WINDOWS)('chooses no working directory for a module without a drive letter', () => {
    const out = rewriteLoadPaths(['eval', '--data', policyFile], [policyFile]);
    expect(out.cwd).toBeUndefined();
  });

  it.runIf(WINDOWS)('rewrites data paths relative to their common directory', () => {
    const out = rewriteLoadPaths(
      ['eval', '--data', dataFile, '--data', otherData, 'data'],
      [dataFile, otherData],
    );
    expect(out.cwd).toBe(workDir);
    expect(out.args).toEqual([
      'eval',
      '--data',
      'data.json',
      '--data',
      join('sub', 'more.json'),
      'data',
    ]);
    // Nothing reaching opa still carries a drive letter.
    for (const a of out.args) expect(a).not.toMatch(/^[A-Za-z]:[\\/]/);
    // And each rewritten argument still names the same file.
    expect(join(out.cwd!, out.args[2]!)).toBe(dataFile);
    expect(join(out.cwd!, out.args[4]!)).toBe(otherData);
  });

  it.runIf(WINDOWS)('rewrites a directory load path relative to its parent', () => {
    // A directory argument is itself a load path, so it cannot also be the
    // place opa runs from; the parent is.
    const out = rewriteLoadPaths(['test', workDir], [workDir]);
    expect(out.cwd).toBe(dirname(workDir));
    expect(out.args).toEqual(['test', basename(workDir)]);
    expect(join(out.cwd!, out.args[1]!)).toBe(workDir);
  });

  it.runIf(WINDOWS)(
    'spells a module inside a listed directory as that directory is spelled',
    () => {
      // Left absolute, the module differs from the path OPA's own walk of the
      // directory gives it, and is loaded a second time.
      const out = rewriteLoadPaths(
        ['eval', '--data', workDir, '--data', policyFile],
        [workDir, policyFile],
      );
      const dir = basename(workDir);
      expect(out.args).toEqual(['eval', '--data', dir, '--data', join(dir, basename(policyFile))]);
    },
  );

  it.runIf(WINDOWS)(
    'keeps a rewritten path that starts with a dash from reading as a flag',
    async () => {
      const dashed = join(workDir, '-data');
      await mkdir(dashed, { recursive: true });
      const out = rewriteLoadPaths(['build', '-o', 'out.tar.gz', '--', dashed], [dashed]);
      expect(out.args[4]).toBe(`.\\-data`);
      expect(join(out.cwd!, out.args[4]!)).toBe(dashed);
    },
  );

  it.runIf(WINDOWS)('keeps flags and the query untouched while rewriting paths', () => {
    const out = rewriteLoadPaths(
      ['eval', '--format=json', '--data', dataFile, 'data.p.allow'],
      [dataFile],
    );
    expect(out.args[0]).toBe('eval');
    expect(out.args[1]).toBe('--format=json');
    expect(out.args[4]).toBe('data.p.allow');
  });

  it.runIf(WINDOWS)('reports a conflict when load paths span two drives', () => {
    // Both entries must exist for the rewriter to consider them, so this runs
    // only where a second drive is actually present.
    const otherDrive = ['D:\\', 'E:\\'].find((d) => existsSync(d));
    if (otherDrive === undefined) return;
    const out = rewriteLoadPaths(
      ['eval', '--data', dataFile, '--data', otherDrive],
      [dataFile, otherDrive],
    );
    expect(out.conflict?.drives.length).toBeGreaterThan(1);
    expect(out.cwd).toBeUndefined();
    // The arguments come back untouched rather than half-rewritten.
    expect(out.args).toEqual(['eval', '--data', dataFile, '--data', otherDrive]);
  });

  it.runIf(!WINDOWS)('is a no-op where absolute paths have no drive letter', () => {
    const args = ['eval', '--data', dataFile, '--data', otherData, 'data'];
    const out = rewriteLoadPaths(args, [dataFile, otherData]);
    expect(out.args).toEqual(args);
    expect(out.cwd).toBeUndefined();
  });
  it.runIf(WINDOWS)('with respell off, only the working directory is chosen', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'orygn-anchor-'));
    try {
      const policy = join(dir, 'policy');
      await mkdir(policy);
      const cfg = join(dir, 'deploy.yaml');
      await writeFile(cfg, 'a: 1');
      const args = ['test', '--policy', policy, cfg];
      const out = rewriteLoadPaths(args, [policy, cfg], { respell: false });
      expect(out.cwd).toBe(dir);
      expect(out.args).toEqual(args);
      expect(out.conflict).toBeUndefined();
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});

describe('spellRelativeToCommonDirectory', () => {
  // Passed as `.`, a folder matched an ignore pattern of `.*` and OPA 1.22
  // did not find a signed folder's signature, so a folder goes by its name.
  it('names a lone directory from its parent', () => {
    expect(spellRelativeToCommonDirectory([workDir])).toEqual({
      paths: [basename(workDir)],
      cwd: dirname(workDir),
    });
  });

  it('names sibling directories and files under the folder that holds them', () => {
    const sub = join(workDir, 'sub');
    expect(spellRelativeToCommonDirectory([sub, dataFile])).toEqual({
      paths: ['sub', 'data.json'],
      cwd: workDir,
    });
  });

  it('anchors a lone file at the directory holding it', () => {
    expect(spellRelativeToCommonDirectory([otherData])).toEqual({
      paths: ['more.json'],
      cwd: join(workDir, 'sub'),
    });
  });

  it("names a folder and a file inside it from the folder's parent", () => {
    expect(spellRelativeToCommonDirectory([workDir, otherData])).toEqual({
      paths: [basename(workDir), join(basename(workDir), 'sub', 'more.json')],
      cwd: dirname(workDir),
    });
  });

  it('leaves every path as given when one is relative or missing', () => {
    expect(spellRelativeToCommonDirectory([workDir, 'rel'])).toEqual({ paths: [workDir, 'rel'] });
    const missing = join(workDir, 'not-here');
    expect(spellRelativeToCommonDirectory([missing])).toEqual({ paths: [missing] });
    expect(spellRelativeToCommonDirectory([])).toEqual({ paths: [] });
  });

  it.runIf(WINDOWS)('reports paths on two drives as a conflict', () => {
    // The system drive always exists; a second one may not, so the check
    // runs only where both resolve.
    const other = ['D:\\', 'E:\\'].find((d) => existsSync(d) && !workDir.startsWith(d[0]!));
    if (other === undefined) return;
    const out = spellRelativeToCommonDirectory([workDir, other]);
    expect(out.conflict?.drives).toHaveLength(2);
    expect(out.cwd).toBeUndefined();
  });
});

describe('usableCwd', () => {
  // Windows will not start a child in a folder of 259 characters or more, and
  // Node reports that as ENOENT, which read as a missing opa binary.
  it.runIf(WINDOWS)('climbs to the nearest ancestor Windows can run a child in', () => {
    let deep = 'C:\\work';
    while (deep.length <= 300) deep = join(deep, 'segment_xxxxxxxxxxxx');
    const cwd = usableCwd(deep);
    expect(cwd.length).toBeLessThanOrEqual(258);
    expect(join(cwd, 'segment_xxxxxxxxxxxx').length).toBeGreaterThan(258);
    expect(deep.startsWith(cwd)).toBe(true);
  });

  it('keeps a folder short enough to use', () => {
    expect(usableCwd(workDir)).toBe(workDir);
  });

  it.runIf(!WINDOWS)('never changes a folder elsewhere', () => {
    const deep = '/work/' + 'segment_xxxxxxxxxxxx/'.repeat(20);
    expect(usableCwd(deep)).toBe(deep);
  });
});

describe('isUnder', () => {
  it('takes only what lies below the folder', () => {
    const dir = join(tmpdir(), 'root');
    expect(isUnder(join(dir, 'a', 'b.rego'), dir)).toBe(true);
    expect(isUnder(join(dir, '..b'), dir)).toBe(true);
    expect(isUnder(dir, dir)).toBe(false);
    expect(isUnder(join(tmpdir(), 'root2', 'a'), dir)).toBe(false);
    expect(isUnder(tmpdir(), dir)).toBe(false);
  });
});
