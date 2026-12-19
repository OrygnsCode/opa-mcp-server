/**
 * Path-allow-list security tests.
 *
 * The validatePath function is the entire boundary between
 * agent-supplied paths and the host filesystem. These tests cover the
 * traversal attacks, edge-case input shapes, and platform-specific
 * resolution rules that the function has to get right.
 */
import { realpathSync } from 'node:fs';
import { mkdir, mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { isDirectory, validatePath, windowsDrivePath } from '../../../src/lib/security.js';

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

let workDir: string;
let allowedRoot: string;
let realFile: string;
let realSubDir: string;

beforeAll(async () => {
  // mkdtemp, not a predictable name under tmpdir: a fixed name is a
  // squattable path, and CodeQL flags writes to one.
  workDir = await mkdtemp(join(tmpdir(), 'orygn-sec-test-'));
  allowedRoot = join(workDir, 'policies');
  realSubDir = join(allowedRoot, 'sub');
  realFile = join(allowedRoot, 'main.rego');
  await mkdir(realSubDir, { recursive: true });
  await writeFile(realFile, 'package x', 'utf8');
  await writeFile(join(realSubDir, 'inner.rego'), 'package y', 'utf8');
});

afterAll(async () => {
  await rm(workDir, { recursive: true, force: true });
});

describe('validatePath — input shape', () => {
  it('rejects empty string', () => {
    const result = validatePath('', [allowedRoot]);
    expect(result.ok).toBe(false);
    expect(result.error?.error?.code).toBe('INVALID_INPUT');
  });

  // The function signature requires `string`, but defensive runtime
  // check should still reject malformed inputs.
  it('rejects non-string inputs at runtime', () => {
    const result = validatePath(undefined as unknown as string, [allowedRoot]);
    expect(result.ok).toBe(false);
    expect(result.error?.error?.code).toBe('INVALID_INPUT');
  });

  it('rejects when allowedRoots is empty (fail-secure default)', () => {
    const result = validatePath(realFile, []);
    expect(result.ok).toBe(false);
    expect(result.error?.error?.code).toBe('PATH_NOT_ALLOWED');
    expect(result.error?.error?.hint).toMatch(/OPA_MCP_ALLOWED_PATHS/);
  });
});

describe('validatePath — happy paths', () => {
  it('accepts an absolute path inside an allowed root', () => {
    const result = validatePath(realFile, [allowedRoot]);
    expect(result.ok).toBe(true);
    expect(result.resolved).toBe(resolve(realFile));
  });

  it('accepts a path nested deeper than the root', () => {
    const deep = join(realSubDir, 'inner.rego');
    const result = validatePath(deep, [allowedRoot]);
    expect(result.ok).toBe(true);
  });

  it('accepts the allowed root itself', () => {
    const result = validatePath(allowedRoot, [allowedRoot]);
    expect(result.ok).toBe(true);
  });

  it('accepts when one of multiple allowed roots matches', () => {
    const otherRoot = join(workDir, 'something-else');
    const result = validatePath(realFile, [otherRoot, allowedRoot]);
    expect(result.ok).toBe(true);
  });
});

describe('validatePath - Git Bash, Cygwin and WSL drive spellings', () => {
  const windows = process.platform === 'win32';

  it.runIf(windows)('reads /c/..., /cygdrive/c/... and /mnt/c/... as the drive', () => {
    expect(windowsDrivePath('/c/Users/x/p.rego')).toBe('C:\\Users\\x\\p.rego');
    expect(windowsDrivePath('/cygdrive/d/work')).toBe('D:\\work');
    expect(windowsDrivePath('/mnt/c')).toBe('C:\\');
    expect(windowsDrivePath('/usr/local')).toBe('/usr/local');
    expect(windowsDrivePath('C:\\x')).toBe('C:\\x');
  });

  it.runIf(windows)('accepts the Git Bash spelling of a path inside a root', () => {
    const real = resolve(realFile);
    const msys = `/${real[0]!.toLowerCase()}/${real.slice(3).replace(/\\/g, '/')}`;
    const result = validatePath(msys, [allowedRoot]);
    expect(result.ok).toBe(true);
    expect(result.resolved?.toLowerCase()).toBe(real.toLowerCase());
  });

  it.runIf(!windows)('leaves such paths alone off Windows', () => {
    expect(windowsDrivePath('/c/Users/x')).toBe('/c/Users/x');
  });
});

describe('validatePath — traversal and overlap protection', () => {
  it('blocks `..` traversal that escapes the allowed root', () => {
    const escape = join(allowedRoot, '..', '..', 'etc', 'passwd');
    const result = validatePath(escape, [allowedRoot]);
    expect(result.ok).toBe(false);
    expect(result.error?.error?.code).toBe('PATH_NOT_ALLOWED');
  });

  it('does not treat a sibling that prefix-matches the root as inside it', () => {
    // /tmp/xxx/policies vs /tmp/xxx/policies-evil — the second must NOT
    // be considered inside the first even though `startsWith` would
    // succeed without the path-separator boundary check.
    const sibling = `${allowedRoot}-evil`;
    const result = validatePath(sibling, [allowedRoot]);
    expect(result.ok).toBe(false);
    expect(result.error?.error?.code).toBe('PATH_NOT_ALLOWED');
  });

  it('blocks an unrelated absolute path', () => {
    const unrelated = process.platform === 'win32' ? 'C:\\Windows\\System32' : '/etc/hosts';
    const result = validatePath(unrelated, [allowedRoot]);
    expect(result.ok).toBe(false);
    expect(result.error?.error?.code).toBe('PATH_NOT_ALLOWED');
  });

  it('resolves a relative path against process.cwd() before checking the allow-list', () => {
    // A relative path resolves to <cwd>/relative — outside the
    // tmp-based allow-list — so we expect a rejection.
    const result = validatePath('relative.rego', [allowedRoot]);
    expect(result.ok).toBe(false);
    expect(result.error?.error?.code).toBe('PATH_NOT_ALLOWED');
  });

  it('reports the resolved path and allowedRoots in the error details', () => {
    const result = validatePath('/etc/shadow', [allowedRoot]);
    expect(result.ok).toBe(false);
    const details = result.error?.error?.details as {
      resolved?: string;
      allowedRoots?: string[];
    };
    expect(details.resolved).toBeDefined();
    expect(details.allowedRoots).toEqual([allowedRoot]);
  });
});

describe('validatePath — mustExist option', () => {
  it('returns PATH_NOT_FOUND when mustExist is true and the file is missing', () => {
    const missing = join(allowedRoot, 'nope.rego');
    const result = validatePath(missing, [allowedRoot], { mustExist: true });
    expect(result.ok).toBe(false);
    expect(result.error?.error?.code).toBe('PATH_NOT_FOUND');
    // The allowed folder is there, so it is only the file that is missing.
    expect(result.error?.error?.hint).toBeUndefined();
  });

  it('says nothing is mounted when the allowed folder itself is missing', () => {
    // A container run with no folder mounted at the allowed path.
    const unmounted = join(allowedRoot, 'not-mounted');
    const result = validatePath(join(unmounted, 'policy.rego'), [unmounted], { mustExist: true });
    expect(result.error?.error?.code).toBe('PATH_NOT_FOUND');
    expect(result.error?.error?.hint).toContain('nothing has been mounted');
    expect(result.error?.error?.hint).toContain('inline');
  });

  it('passes when mustExist is true and the file exists', () => {
    const result = validatePath(realFile, [allowedRoot], { mustExist: true });
    expect(result.ok).toBe(true);
  });

  it('says a missing file is missing when it is spelled through a link to the root', async (ctx) => {
    // The root is the link; the path names the target. Both lead to one folder,
    // so the file is missing there, not outside the roots.
    const link = join(allowedRoot, '..', `link-${Date.now()}`);
    if (!(await linkDir(link, allowedRoot))) return ctx.skip();
    try {
      const viaTarget = validatePath(join(allowedRoot, 'gone.rego'), [link], { mustExist: true });
      expect(viaTarget.error?.error?.code).toBe('PATH_NOT_FOUND');
      const viaLink = validatePath(join(link, 'gone.rego'), [allowedRoot], { mustExist: true });
      expect(viaLink.error?.error?.code).toBe('PATH_NOT_FOUND');
      // A missing file outside both is still outside.
      const outside = validatePath(join(link, '..', 'elsewhere', 'gone.rego'), [link], {
        mustExist: true,
      });
      expect(outside.error?.error?.code).toBe('PATH_NOT_ALLOWED');
    } finally {
      await rm(link, { recursive: false, force: true });
    }
  });

  it('passes when mustExist is false and the file is missing (write case)', () => {
    const futureFile = join(allowedRoot, 'future.tar.gz');
    const result = validatePath(futureFile, [allowedRoot], { mustExist: false });
    expect(result.ok).toBe(true);
  });
});

describe('validatePath — symlink traversal', () => {
  // Symlink creation requires elevated rights on Windows (no developer mode).
  // The fix is exercised on Linux/macOS where symlinks are unprivileged.
  it.skipIf(process.platform === 'win32')(
    'blocks a symlink inside the allowed root that points outside',
    async () => {
      // Create a target outside the allowed root.
      const outsideDir = join(workDir, 'outside');
      const outsideFile = join(outsideDir, 'secret.txt');
      await mkdir(outsideDir, { recursive: true });
      await writeFile(outsideFile, 'top secret', 'utf8');

      // Create a symlink inside the allowed root pointing to the outside file.
      const linkPath = join(allowedRoot, 'evil-link.rego');
      await symlink(outsideFile, linkPath);

      const result = validatePath(linkPath, [allowedRoot], { mustExist: true });
      expect(result.ok).toBe(false);
      expect(result.error?.error?.code).toBe('PATH_NOT_ALLOWED');
    },
  );

  it('blocks a directory link (symlink or junction) to a directory outside the allowed root', async (ctx) => {
    const outsideDir = join(workDir, 'outside-dir');
    await mkdir(outsideDir, { recursive: true });
    await writeFile(join(outsideDir, 'data.json'), '{}', 'utf8');

    const linkPath = join(allowedRoot, 'evil-dir-link');
    if (!(await linkDir(linkPath, outsideDir))) ctx.skip('cannot create directory links here');

    const result = validatePath(linkPath, [allowedRoot], { mustExist: true });
    expect(result.ok).toBe(false);
    expect(result.error?.error?.code).toBe('PATH_NOT_ALLOWED');

    // A file that already exists behind the link is caught the same way.
    const behind = validatePath(join(linkPath, 'data.json'), [allowedRoot], { mustExist: true });
    expect(behind.ok).toBe(false);
    expect(behind.error?.error?.code).toBe('PATH_NOT_ALLOWED');
  });

  it.skipIf(process.platform === 'win32')(
    'allows a symlink that points to a file still inside the allowed root',
    async () => {
      const linkPath = join(allowedRoot, 'safe-link.rego');
      await symlink(realFile, linkPath);

      const result = validatePath(linkPath, [allowedRoot], { mustExist: true });
      expect(result.ok).toBe(true);
      // validatePath returns the syntactic resolved path (the symlink path),
      // not the realpath target, for cross-OS compatibility.
      expect(result.resolved).toBe(resolve(linkPath));
    },
  );
});

describe('validatePath — path normalization', () => {
  it('normalizes redundant separators and dot segments', () => {
    const messy = join(allowedRoot, '.', 'sub', '..', 'main.rego');
    const result = validatePath(messy, [allowedRoot]);
    expect(result.ok).toBe(true);
    expect(result.resolved).toBe(resolve(realFile));
  });

  it('blocks a path that normalizes outside the root via mid-path `..`', () => {
    // <root>/../escape.rego — after normalization, escapes the root.
    const tricky = join(allowedRoot, '..', 'escape.rego');
    const result = validatePath(tricky, [allowedRoot]);
    expect(result.ok).toBe(false);
  });
});

describe('isDirectory', () => {
  it('returns true for an existing directory', () => {
    expect(isDirectory(allowedRoot)).toBe(true);
  });

  it('returns false for a regular file', () => {
    expect(isDirectory(realFile)).toBe(false);
  });

  it('returns false for a missing path (does not throw)', () => {
    expect(isDirectory(join(allowedRoot, 'missing'))).toBe(false);
  });
});

describe('validatePath - write destinations that do not exist yet', () => {
  // A tool that writes (opa build -o, conftest pull --policy, opa sign) gets
  // a path that is not on disk. The real location of such a path is the real
  // location of its nearest existing ancestor plus the missing segments, and
  // that is what has to be inside a root.

  it('rejects a new file under a directory link that points outside the root', async (ctx) => {
    const outside = join(workDir, 'wd-outside');
    await mkdir(outside, { recursive: true });
    const link = join(allowedRoot, 'wd-link');
    if (!(await linkDir(link, outside))) ctx.skip('cannot create directory links here');

    const direct = validatePath(join(link, 'bundle.tar.gz'), [allowedRoot]);
    expect(direct.ok).toBe(false);
    expect(direct.error?.error?.code).toBe('PATH_NOT_ALLOWED');

    const nested = validatePath(join(link, 'a', 'b', 'c.rego'), [allowedRoot]);
    expect(nested.ok).toBe(false);
    expect(nested.error?.error?.code).toBe('PATH_NOT_ALLOWED');
  });

  it('accepts a new file under a directory link that stays inside the root', async (ctx) => {
    const link = join(allowedRoot, 'wd-inside-link');
    if (!(await linkDir(link, realSubDir))) ctx.skip('cannot create directory links here');
    const result = validatePath(join(link, 'new.rego'), [allowedRoot]);
    expect(result.ok).toBe(true);
  });

  it('accepts a new path with several missing segments under a real directory', () => {
    const result = validatePath(join(allowedRoot, 'x', 'y', 'z', 'out.tar.gz'), [allowedRoot]);
    expect(result.ok).toBe(true);
    expect(result.resolved).toBe(resolve(join(allowedRoot, 'x', 'y', 'z', 'out.tar.gz')));
  });

  it('rejects a dangling symlink as the target, whether or not it must exist', async (ctx) => {
    const link = join(allowedRoot, 'dangling.txt');
    try {
      await symlink(join(workDir, 'nowhere', 'target.txt'), link, 'file');
    } catch {
      ctx.skip('creating file symlinks needs a privilege this account lacks');
    }
    const asWrite = validatePath(link, [allowedRoot]);
    expect(asWrite.ok).toBe(false);
    expect(asWrite.error?.error?.code).toBe('PATH_NOT_ALLOWED');
    expect(asWrite.error?.error?.message).toMatch(/target does not exist/);

    const asRead = validatePath(link, [allowedRoot], { mustExist: true });
    expect(asRead.ok).toBe(false);
  });

  it('accepts a path under a root that is itself a directory link', async (ctx) => {
    const target = join(workDir, 'linked-root-target');
    await mkdir(target, { recursive: true });
    const linkRoot = join(workDir, 'linked-root');
    if (!(await linkDir(linkRoot, target))) ctx.skip('cannot create directory links here');

    // Spelled through the link and spelled through the target both resolve
    // to the same real place, which is inside the (real) root.
    expect(validatePath(join(linkRoot, 'new.rego'), [linkRoot]).ok).toBe(true);
    expect(validatePath(join(target, 'new.rego'), [linkRoot]).ok).toBe(true);
    // A missing sub-tree under the linked root is fine too.
    expect(validatePath(join(linkRoot, 'a', 'b', 'c.rego'), [linkRoot]).ok).toBe(true);
  });

  it('rejects a path under a root that is a link, when the path escapes through a second link', async (ctx) => {
    const target = join(workDir, 'lr2-target');
    const outside = join(workDir, 'lr2-outside');
    await mkdir(target, { recursive: true });
    await mkdir(outside, { recursive: true });
    const linkRoot = join(workDir, 'lr2-root');
    if (!(await linkDir(linkRoot, target))) ctx.skip('cannot create directory links here');
    if (!(await linkDir(join(target, 'escape'), outside)))
      ctx.skip('cannot create directory links here');

    const result = validatePath(join(linkRoot, 'escape', 'new.rego'), [linkRoot]);
    expect(result.ok).toBe(false);
    expect(result.error?.error?.code).toBe('PATH_NOT_ALLOWED');
  });

  it.runIf(process.platform === 'win32')(
    'compares the root without regard to case on Windows, then exactly in canonical form',
    () => {
      const shouted = realFile.toUpperCase();
      const result = validatePath(shouted, [allowedRoot], { mustExist: true });
      expect(result.ok).toBe(true);
    },
  );
});

describe('validatePath - spellings Windows rewrites before it opens them', () => {
  // Node checks a path literally; opa, regal, conftest and a child's working
  // directory go through Win32 rules that drop a trailing dot or space and
  // read `name:stream` as a data stream. `root\link.` was checked as a new
  // folder inside the root and opened as the junction `root\link`.
  it.runIf(process.platform === 'win32')(
    'refuses a trailing dot or space, a stream name and the device prefixes',
    () => {
      for (const path of [
        join(allowedRoot, 'link.', 'x.rego'),
        join(allowedRoot, 'sub ', 'x.rego'),
        join(allowedRoot, 'main.rego.'),
        join(allowedRoot, 'main.rego:stream'),
        `${allowedRoot}:stream`,
        `\\\\?\\${realFile}`,
        `\\\\.\\${realFile}`,
        `//?/${realFile.replace(/\\/g, '/')}`,
      ]) {
        const result = validatePath(path, [allowedRoot]);
        expect(result.ok, path).toBe(false);
        expect(result.error?.error?.code, path).toBe('PATH_NOT_ALLOWED');
        expect(result.error?.error?.hint, path).toMatch(/Windows rewrites/);
      }
    },
  );

  it('still accepts dots inside a name and a drive letter', () => {
    expect(validatePath(realFile, [allowedRoot], { mustExist: true }).ok).toBe(true);
    expect(validatePath(join(allowedRoot, 'a.b.rego'), [allowedRoot]).ok).toBe(true);
    expect(validatePath(join(allowedRoot, 'sub', '..', 'main.rego'), [allowedRoot]).ok).toBe(true);
  });
});

describe('validatePath - links inside a folder', () => {
  // opa, regal and conftest follow links when they walk a folder, so a link
  // anywhere under a folder that passed the check read what it pointed at.
  it('refuses a folder with a link at any depth that leads outside the roots', async (ctx) => {
    const outside = join(workDir, 'nested-outside');
    const folder = join(allowedRoot, 'nested-escape');
    await mkdir(join(folder, 'deep'), { recursive: true });
    await mkdir(outside, { recursive: true });
    if (!(await linkDir(join(folder, 'deep', 'out'), outside)))
      ctx.skip('cannot create directory links here');

    const result = validatePath(folder, [allowedRoot], { mustExist: true });
    expect(result.ok).toBe(false);
    expect(result.error?.error?.code).toBe('PATH_NOT_ALLOWED');
    // Reported in canonical form: CI temp folders are spelled through a short
    // name on Windows and through /var on macOS.
    expect((result.error?.error?.details as { link: string }).link).toBe(
      join(realpathSync.native(folder), 'deep', 'out'),
    );
    // A parent folder of it is refused too; a sibling with no link is not.
    expect(validatePath(allowedRoot, [allowedRoot], { mustExist: true }).ok).toBe(false);
    expect(validatePath(realSubDir, [allowedRoot], { mustExist: true }).ok).toBe(true);
    await rm(folder, { recursive: true, force: true });
  });

  it('follows a link that stays inside to find one that does not', async (ctx) => {
    const outside = join(workDir, 'chain-outside');
    const a = join(allowedRoot, 'chain-a');
    const b = join(allowedRoot, 'chain-b');
    await mkdir(a, { recursive: true });
    await mkdir(b, { recursive: true });
    await mkdir(outside, { recursive: true });
    if (!(await linkDir(join(a, 'to-b'), b)) || !(await linkDir(join(b, 'out'), outside)))
      ctx.skip('cannot create directory links here');

    const result = validatePath(a, [allowedRoot], { mustExist: true });
    expect(result.ok).toBe(false);
    expect((result.error?.error?.details as { link: string }).link).toBe(
      join(realpathSync.native(b), 'out'),
    );
    await rm(a, { recursive: true, force: true });
    await rm(b, { recursive: true, force: true });
  });

  it('accepts a folder whose links all stay inside the roots, even in a cycle', async (ctx) => {
    const folder = join(allowedRoot, 'loop');
    await mkdir(folder, { recursive: true });
    if (!(await linkDir(join(folder, 'self'), folder)))
      ctx.skip('cannot create directory links here');
    expect(validatePath(folder, [allowedRoot], { mustExist: true }).ok).toBe(true);
    await rm(folder, { recursive: true, force: true });
  });
});
