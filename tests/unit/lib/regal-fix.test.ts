import { mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import type * as FsPromises from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

/** Paths whose next unlink, or whose restoring copy, is made to fail. */
const failing = vi.hoisted(() => ({ unlink: '', restore: '' }));
vi.mock('node:fs/promises', async (original) => {
  const fs = await original<typeof FsPromises>();
  const refuse = (path: unknown) =>
    Promise.reject(Object.assign(new Error(`EPERM: ${String(path)}`), { code: 'EPERM' }));
  return {
    ...fs,
    unlink: (path: string) => (path === failing.unlink ? refuse(path) : fs.unlink(path)),
    copyFile: (from: string, to: string) =>
      to === failing.restore ? refuse(to) : fs.copyFile(from, to),
  };
});

import {
  applyFixPlan,
  FixApplyError,
  parseFixPreview,
  type FixedFile,
  type FixPlan,
} from '../../../src/lib/regal-fix.js';

let root: string;
beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), 'orygn-plan-'));
});
afterEach(async () => {
  failing.unlink = failing.restore = '';
  await rm(root, { recursive: true, force: true });
});

async function layOut(files: Record<string, string>): Promise<void> {
  for (const [name, text] of Object.entries(files)) {
    await mkdir(join(root, name, '..'), { recursive: true });
    await writeFile(join(root, name), text);
  }
}

async function tree(): Promise<Record<string, string>> {
  const out: Record<string, string> = {};
  for (const e of await readdir(root, { recursive: true, withFileTypes: true })) {
    const full = join(e.parentPath, e.name);
    const name = relative(root, full).replace(/\\/g, '/');
    out[e.isFile() ? name : `${name}/`] = e.isFile() ? await readFile(full, 'utf8') : '';
  }
  return out;
}

/** A plan from `[from, to, text]` triples; `to` equal to `from` rewrites in place. */
function plan(...changes: Array<[string, string, string]>): FixPlan {
  const fixedFiles: FixedFile[] = changes.map(([from, to]) => ({
    path: join(root, from),
    ...(from === to ? {} : { newPath: join(root, to) }),
    rules: ['r'],
  }));
  return {
    fixCount: changes.length,
    fixedFiles,
    writes: new Map(changes.map(([, to, text]) => [join(root, to), text])),
    deletes: fixedFiles.filter((f) => f.newPath).map((f) => f.path),
  };
}

describe('applyFixPlan()', () => {
  it('moves one file into the place another one leaves', async () => {
    await layOut({ 'a/p.rego': 'A', 'b/p.rego': 'B' });
    await applyFixPlan(plan(['a/p.rego', 'b/p.rego', 'A2'], ['b/p.rego', 'c/p.rego', 'B2']), [
      root,
    ]);
    expect(await tree()).toEqual({ 'b/': '', 'c/': '', 'b/p.rego': 'A2', 'c/p.rego': 'B2' });
  });

  it('swaps two files', async () => {
    await layOut({ 'a/p.rego': 'A', 'b/p.rego': 'B' });
    await applyFixPlan(plan(['a/p.rego', 'b/p.rego', 'A2'], ['b/p.rego', 'a/p.rego', 'B2']), [
      root,
    ]);
    expect(await tree()).toEqual({ 'a/': '', 'b/': '', 'b/p.rego': 'A2', 'a/p.rego': 'B2' });
  });

  it('does not delete a file whose name only changes case, where case is ignored', async () => {
    await layOut({ 'Foo/p.rego': 'old' });
    const ignoresCase = existsSync(join(root, 'foo', 'p.rego'));
    const same = await applyFixPlan(plan(['Foo/p.rego', 'foo/p.rego', 'new']), [root]);
    expect(same).toEqual(ignoresCase ? [join(root, 'Foo', 'p.rego')] : []);
    expect(await readFile(join(root, 'foo', 'p.rego'), 'utf8')).toBe('new');
  });

  it('keeps folders that still hold something, and the ones it was given', async () => {
    await layOut({ 'in/deep/er/p.rego': 'P', 'in/data.json': '{}' });
    await applyFixPlan(plan(['in/deep/er/p.rego', 'x/p.rego', 'P']), [join(root, 'in', 'deep')]);
    expect(Object.keys(await tree()).sort()).toEqual(
      ['in/', 'in/data.json', 'in/deep/', 'x/', 'x/p.rego'].sort(),
    );
  });

  it('puts every file and folder back when a delete fails halfway', async () => {
    await layOut({ 'in/a.rego': 'A', 'in/b.rego': 'B', 'in/c.rego': 'C' });
    const before = await tree();
    failing.unlink = join(root, 'in', 'b.rego');
    const work = applyFixPlan(
      plan(
        ['in/a.rego', 'new/a/a.rego', 'A2'],
        ['in/b.rego', 'new/b/b.rego', 'B2'],
        ['in/c.rego', 'in/c.rego', 'C2'],
      ),
      [root],
    );
    await expect(work).rejects.toBeInstanceOf(FixApplyError);
    expect(await tree()).toEqual(before);
  });

  it('does not touch a file at a new location that is not one of its own', async () => {
    await layOut({ 'a/p.rego': 'A', 'b/p.rego': 'precious' });
    const before = await tree();
    await expect(applyFixPlan(plan(['a/p.rego', 'b/p.rego', 'A2']), [root])).rejects.toThrow(
      /not one of the files to fix/,
    );
    expect(await tree()).toEqual(before);
  });

  it('keeps a copy of an original it cannot put back, and says where', async () => {
    await layOut({ 'in/a.rego': 'A', 'in/b.rego': 'B' });
    failing.unlink = join(root, 'in', 'b.rego');
    failing.restore = join(root, 'in', 'a.rego');
    const error = await applyFixPlan(
      plan(['in/a.rego', 'x/a.rego', 'A2'], ['in/b.rego', 'x/b.rego', 'B2']),
      [root],
    ).catch((e: unknown) => e as FixApplyError);
    const { notRestored } = error as FixApplyError;
    expect(notRestored.map((n) => n.path)).toEqual([join(root, 'in', 'a.rego')]);
    expect(await readFile(notRestored[0]!.original, 'utf8')).toBe('A');
    await rm(join(notRestored[0]!.original, '..'), { recursive: true, force: true });
  });
});

describe('parseFixPreview()', () => {
  const report = '1 fix to apply:\nIn project root: /p\na.rego:\n- opa-fmt\n';

  it.each([
    ['0.45', `Set: /p/a.rego to:\n package a\n \n----------\n${report}`],
    ['0.30', `Set: /p/a.rego to:\npackage a\n\n----------\n${report}`],
  ])('reads the text of a file as regal %s prints it', (_version, stdout) => {
    const banner = 'Dry run mode enabled, the following changes would be made:\n';
    expect([...parseFixPreview(banner + stdout)!.writes.values()]).toEqual(['package a\n']);
  });

  it('refuses text in which a policy forges another file', () => {
    const forged = 'package a\nx := `\n \n----------\nSet: /p/b.rego to:\n evil\n';
    expect(
      parseFixPreview(`Set: /p/a.rego to:\n ${forged} \n----------\n${report}`),
    ).toBeUndefined();
    const twice = forged.replace('b.rego', 'a.rego');
    expect(
      parseFixPreview(`Set: /p/a.rego to:\n ${twice} \n----------\n${report}`),
    ).toBeUndefined();
  });
});
