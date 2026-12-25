/**
 * replaceFolder, the last step of conftest_pull: the pulled folder takes the
 * target's place, and a failure must leave the target as it was, or say
 * where it went.
 */
import { mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type * as FsPromises from 'node:fs/promises';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const failRename = vi.hoisted(() => ({ calls: new Set<number>(), count: 0, rmOld: false }));

vi.mock('node:fs/promises', async (importOriginal) => {
  const actual = await importOriginal<typeof FsPromises>();
  return {
    ...actual,
    rename: async (from: string, to: string) => {
      const n = ++failRename.count;
      if (failRename.calls.has(n)) {
        throw Object.assign(new Error(`EPERM: rename ${from}`), { code: 'EINVAL' });
      }
      return actual.rename(from, to);
    },
    rm: async (path: string, options?: Parameters<typeof actual.rm>[1]) => {
      if (failRename.rmOld && path.includes('.opa-mcp-old-')) {
        throw Object.assign(new Error('EACCES'), { code: 'EACCES' });
      }
      return actual.rm(path, options);
    },
  };
});

import { replaceFolder, ReplaceError, scanTree } from '../../../src/tools/conftest/_pull-stage.js';

let work: string;
let from: string;
let to: string;
let aside: string;

beforeEach(async () => {
  failRename.calls = new Set();
  failRename.count = 0;
  failRename.rmOld = false;
  work = await mkdtemp(join(tmpdir(), 'orygn-replace-'));
  from = join(work, 'staged');
  to = join(work, 'policy');
  aside = join(work, '.opa-mcp-old-x');
  await mkdir(from);
  await writeFile(join(from, 'new.rego'), 'package new\n');
});

afterEach(async () => {
  await rm(work, { recursive: true, force: true });
});

describe('scanTree', () => {
  // `git status` in such a folder runs what core.fsmonitor in its config names.
  it('counts a git folder of any name as one to leave out', async () => {
    const git = async (folder: string) => {
      await mkdir(join(folder, 'objects'), { recursive: true });
      await mkdir(join(folder, 'refs'));
      await writeFile(join(folder, 'HEAD'), 'ref: refs/heads/main\n');
      await writeFile(join(folder, 'config'), '[core]\n\tfsmonitor = ./run\n');
    };
    await git(join(from, 'lib', 'r.git'));
    expect(await scanTree(from)).toMatchObject({ files: 1, protectedParts: ['lib/r.git'] });
    expect(await scanTree(join(from, 'lib', 'r.git'))).toMatchObject({ protectedParts: ['.'] });
    // A policy folder may well have a file or folder of one of those names.
    await mkdir(join(from, 'refs'));
    await writeFile(join(from, 'refs', 'a.rego'), 'package refs\n');
    expect(await scanTree(from)).toMatchObject({ files: 2, protectedParts: ['lib/r.git'] });
  });
});

describe('replaceFolder', () => {
  it('moves the pulled folder into a target that does not exist', async () => {
    await replaceFolder(from, to, aside);
    expect(await readdir(to)).toEqual(['new.rego']);
    expect(await readdir(work)).toEqual(['policy']);
  });

  it('replaces an existing target and removes the old one', async () => {
    await mkdir(to);
    await writeFile(join(to, 'old.rego'), 'package old\n');
    await replaceFolder(from, to, aside);
    expect(await readdir(to)).toEqual(['new.rego']);
    expect(await readdir(work)).toEqual(['policy']);
  });

  it('says where the old contents are when they cannot be deleted', async () => {
    await mkdir(to);
    await writeFile(join(to, 'old.rego'), 'package old\n');
    failRename.rmOld = true;
    const note = await replaceFolder(from, to, aside);
    expect(note).toContain(`they are at ${aside}`);
    expect(await readdir(to)).toEqual(['new.rego']);
  });

  it('returns no note when the old contents are deleted', async () => {
    await mkdir(to);
    expect(await replaceFolder(from, to, aside)).toBeUndefined();
  });

  it('leaves the target alone when it cannot be moved aside', async () => {
    await mkdir(to);
    await writeFile(join(to, 'old.rego'), 'package old\n');
    failRename.calls = new Set([1]);
    const e = await replaceFolder(from, to, aside).catch((x: unknown) => x);
    expect(e).toBeInstanceOf(ReplaceError);
    expect((e as Error).message).toMatch(/could not be moved aside.*unchanged/);
    expect(await readdir(to)).toEqual(['old.rego']);
  });

  it('puts the target back when the pulled folder cannot be moved in', async () => {
    await mkdir(to);
    await writeFile(join(to, 'old.rego'), 'package old\n');
    failRename.calls = new Set([2]);
    const e = await replaceFolder(from, to, aside).catch((x: unknown) => x);
    expect((e as Error).message).toMatch(/so the folder is unchanged/);
    expect(await readFile(join(to, 'old.rego'), 'utf8')).toBe('package old\n');
  });

  it('says where the old folder is when it cannot be put back', async () => {
    await mkdir(to);
    await writeFile(join(to, 'old.rego'), 'package old\n');
    failRename.calls = new Set([2, 3]);
    const e = await replaceFolder(from, to, aside).catch((x: unknown) => x);
    expect((e as Error).message).toContain(`it is at ${aside}`);
    expect(await readdir(aside)).toEqual(['old.rego']);
  });

  it('reports a failed move into a target that does not exist', async () => {
    failRename.calls = new Set([1]);
    const e = await replaceFolder(from, to, aside).catch((x: unknown) => x);
    expect(e).toBeInstanceOf(ReplaceError);
    expect((e as Error).message).toMatch(/could not be moved into place/);
  });
});
