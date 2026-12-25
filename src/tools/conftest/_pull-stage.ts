/**
 * The filesystem half of `conftest_pull`: conftest fetches into a fresh
 * staging folder beside the target, and the tool keeps the subfolder asked
 * for, checks what arrived, and only then puts it in place of the target.
 *
 * Fetching straight into the target let conftest empty it first (go-getter
 * removes it for a `//subfolder` source), let a source carry `.git`,
 * `.claude` or `.codex` folders into an allowed folder, and left the links a
 * fetched repository holds there, which can lead anywhere on the machine.
 */
import { chmod, lstat, readdir, rename, rm } from 'node:fs/promises';
import { realpathSync } from 'node:fs';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';

import { goPattern } from '../../lib/go-pattern.js';
import { isGitFolder, isProtectedName } from '../../lib/security.js';

const WINDOWS = process.platform === 'win32';

/** More entries than this in a folder to check or to replace is refused. */
export const MAX_ENTRIES = 100_000;

/** Is `inner` the folder `outer` or inside it? */
export function within(outer: string, inner: string): boolean {
  const rel = relative(outer, inner);
  return rel === '' || (rel !== '..' && !rel.startsWith('..' + sep) && !isAbsolute(rel));
}

function realOr(p: string): string {
  try {
    return realpathSync.native(p);
  } catch {
    return p;
  }
}

/**
 * Why `target` may not be replaced, or undefined. It must not be an allowed
 * folder, hold one, or hold the server's working folder; if it exists it must
 * be a real folder (not a link or a file) with nothing protected and no link
 * in it, since replacing it deletes what it holds.
 */
export async function targetProblem(
  target: string,
  roots: readonly string[],
  cwd: string | undefined,
): Promise<string | undefined> {
  const spellings = [resolve(target), realOr(target)];
  for (const root of roots) {
    for (const r of [resolve(root), realOr(root)]) {
      if (spellings.some((t) => within(t, r))) {
        return `${target} is an allowed folder or holds one, and the pull replaces the folder it is given.`;
      }
    }
  }
  if (cwd !== undefined && spellings.some((t) => within(t, cwd) || within(t, realOr(cwd)))) {
    return `${target} holds the server's working folder, and the pull replaces the folder it is given.`;
  }

  let info;
  try {
    info = await lstat(target);
  } catch {
    return undefined;
  }
  if (info.isSymbolicLink()) {
    return `${target} is a link. Give the folder it leads to, or a new folder.`;
  }
  if (!info.isDirectory()) return `${target} is a file, not a folder.`;

  const scan = await scanTree(target);
  if (scan.tooMany) {
    return `${target} holds more than ${MAX_ENTRIES} entries, more than a policy folder does. Choose a new folder.`;
  }
  if (scan.protectedParts.length > 0) {
    return `${target} holds ${scan.protectedParts.slice(0, 5).join(', ')}, which the pull would delete. Choose a folder without them, or a new one.`;
  }
  if (scan.links.length > 0) {
    return `${target} holds a link (${scan.links[0]}), and the pull deletes what the folder holds. Remove the link, or choose a new folder.`;
  }
  if (scan.special.length > 0) {
    return `${target} holds ${scan.special[0]}, which is not a file or a folder, and the pull deletes what the folder holds. Choose a new folder.`;
  }
  return undefined;
}

export interface TreeScan {
  /** Links, junctions included, relative to the scanned folder. */
  links: string[];
  /**
   * Protected names and git folders of any name, relative to the scanned folder
   * and not descended into; `.` when that is a git folder itself.
   */
  protectedParts: string[];
  /** Neither a file, a folder nor a link (a pipe, a socket, a device). */
  special: string[];
  /** Regular files outside the protected parts. */
  files: number;
  tooMany: boolean;
}

/** Walk `dir` without following links. */
export async function scanTree(dir: string): Promise<TreeScan> {
  const out: TreeScan = { links: [], protectedParts: [], special: [], files: 0, tooMany: false };
  if (isGitFolder(dir)) return { ...out, protectedParts: ['.'] };
  const pending: string[] = [''];
  let count = 0;
  while (pending.length > 0) {
    const rel = pending.pop()!;
    const entries = await readdir(join(dir, rel), { withFileTypes: true });
    for (const entry of entries) {
      if (++count > MAX_ENTRIES) {
        out.tooMany = true;
        return out;
      }
      const child = rel === '' ? entry.name : `${rel}/${entry.name}`;
      if (entry.isSymbolicLink()) out.links.push(child);
      else if (isProtectedName(entry.name)) out.protectedParts.push(child);
      else if (entry.isDirectory()) {
        // Git takes a folder for a repository by what it holds (`r.git`,
        // `.bare`), and runs what the config in it names.
        if (isGitFolder(join(dir, child))) out.protectedParts.push(child);
        else pending.push(child);
      } else if (entry.isFile()) out.files++;
      else out.special.push(child);
    }
  }
  return out;
}

/** Does a subfolder segment hold Go glob syntax? */
function hasMeta(segment: string): boolean {
  return /[*?[]/.test(segment);
}

export type Picked = { ok: true; path: string } | { ok: false; message: string };

/**
 * The one folder under `staging` that `subdir` names, with go-getter's
 * `SubdirGlob` rules: each segment may be a glob, and it must match exactly
 * one entry. Every folder on the way must be a real folder, not a link.
 */
export async function pickSubdir(staging: string, subdir: string): Promise<Picked> {
  let candidates = [staging];
  for (const segment of subdir === '' ? [] : subdir.split('/')) {
    const next: string[] = [];
    const pattern = hasMeta(segment) ? goPattern(segment) : undefined;
    if (hasMeta(segment) && pattern === undefined) {
      return { ok: false, message: `The subfolder pattern "${segment}" is malformed.` };
    }
    for (const dir of candidates) {
      const info = await lstat(dir).catch(() => undefined);
      if (info === undefined || !info.isDirectory()) continue;
      if (pattern === undefined) {
        const p = join(dir, segment);
        if (await lstat(p).catch(() => undefined)) next.push(p);
      } else {
        // Go's Glob treats a folder it cannot read as holding no match.
        const names = (await readdir(dir).catch(() => [] as string[])).sort();
        for (const name of names) if (pattern.test(name)) next.push(join(dir, name));
      }
    }
    candidates = next;
  }
  if (candidates.length === 0) {
    return { ok: false, message: `The subfolder "${subdir}" is not in the downloaded source.` };
  }
  if (candidates.length > 1) {
    return { ok: false, message: `The subfolder "${subdir}" matches more than one folder.` };
  }
  const picked = candidates[0]!;
  const what = subdir === '' ? 'The pulled source' : `The subfolder "${subdir}"`;
  // The way down was walked with lstat, which does not follow a link; a link
  // on it was skipped as not a folder. The end must be a real folder too.
  const info = await lstat(picked).catch(() => undefined);
  if (info === undefined)
    return { ok: false, message: 'conftest pull reported success but wrote nothing.' };
  if (info.isSymbolicLink()) return { ok: false, message: `${what} is a link.` };
  if (!info.isDirectory()) return { ok: false, message: `${what} is a file, not a folder.` };
  return { ok: true, path: picked };
}

/**
 * Give the owner write access to every folder under `dir`, without following
 * links. A tar archive sets its folders' modes, and one marked read-only
 * kept its contents from being deleted, so content the tool had not checked
 * stayed behind in the allowed folder.
 */
export async function makeWritable(dir: string): Promise<void> {
  const pending = [dir];
  while (pending.length > 0) {
    const current = pending.pop()!;
    const info = await lstat(current).catch(() => undefined);
    if (info === undefined || !info.isDirectory()) continue;
    await chmod(current, (info.mode & 0o777) | 0o700).catch(() => undefined);
    const entries = await readdir(current, { withFileTypes: true }).catch(() => []);
    for (const entry of entries) {
      if (entry.isDirectory()) pending.push(join(current, entry.name));
    }
  }
}

/** Delete a staging folder, writable first. */
export async function removeStaging(dir: string): Promise<void> {
  await makeWritable(dir);
  await rm(dir, { recursive: true, force: true, maxRetries: 5 });
}

const RETRYABLE = new Set(['EPERM', 'EACCES', 'EBUSY']);

/** A folder move that failed, said for the caller; what is where is in the message. */
export class ReplaceError extends Error {}

export const errCode = (e: unknown) => (e as NodeJS.ErrnoException).code ?? String(e);

/**
 * rename with a few retries on Windows, where a virus scanner or indexer
 * that has just opened a fresh file blocks moving its folder for a moment.
 */
async function renameRetrying(from: string, to: string): Promise<void> {
  for (let attempt = 0; ; attempt++) {
    try {
      await rename(from, to);
      return;
    } catch (e) {
      const code = (e as NodeJS.ErrnoException).code ?? '';
      if (!WINDOWS || !RETRYABLE.has(code) || attempt >= 8) throw e;
      await new Promise((r) => setTimeout(r, 50 * (attempt + 1)));
    }
  }
}

/**
 * Put `from` in place of `to`. An existing `to` is moved aside first and
 * put back if the move fails, so a failure leaves it as it was; if even that
 * fails, the error says where it is. Throws ReplaceError. Returns a note
 * when the old folder, set aside, could not be deleted afterwards.
 */
export async function replaceFolder(
  from: string,
  to: string,
  aside: string,
): Promise<string | undefined> {
  const exists = await lstat(to).then(
    () => true,
    () => false,
  );
  if (!exists) {
    try {
      await renameRetrying(from, to);
    } catch (e) {
      throw new ReplaceError(`The pulled policies could not be moved into place (${errCode(e)}).`);
    }
    return undefined;
  }
  try {
    await renameRetrying(to, aside);
  } catch (e) {
    throw new ReplaceError(
      `The policy folder could not be moved aside to replace it (${errCode(e)}), so it is unchanged. A file in it may be open in another program.`,
    );
  }
  try {
    await renameRetrying(from, to);
  } catch (e) {
    const restored = await renameRetrying(aside, to).then(
      () => true,
      () => false,
    );
    throw new ReplaceError(
      restored
        ? `The pulled policies could not be moved into place (${errCode(e)}), so the folder is unchanged.`
        : `The pulled policies could not be moved into place (${errCode(e)}), and the old folder could not be put back: it is at ${aside}.`,
    );
  }
  // The old policies, in a folder of their own: one marked read-only kept
  // them from being deleted, and they stayed behind under a hidden name.
  return removeStaging(aside).then(
    () => undefined,
    (e: unknown) =>
      `The previous contents of the policy folder could not be deleted (${errCode(e)}); they are at ${aside}.`,
  );
}

/** A sibling name for staging or setting aside, in the target's parent. */
export function siblingName(target: string, kind: 'pull' | 'old', id: string): string {
  return join(dirname(target), `.opa-mcp-${kind}-${id}`);
}
