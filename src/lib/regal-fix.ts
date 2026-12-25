/**
 * Applying what `regal fix` proposes, without letting Regal write.
 *
 * Regal deletes the files it moves before it writes the new ones, stops half
 * way when a folder cannot be removed (on Windows, the one it runs in), and
 * overwrites a file at a new location that was not among its targets. Each of
 * those loses a policy. So its dry run, which prints the full text of every
 * file, is read into a plan here, and the plan is applied in an order that
 * always leaves each policy on disk: back up, write, then delete.
 */
import { constants } from 'node:fs';
import {
  access,
  copyFile,
  mkdir,
  mkdtemp,
  readdir,
  realpath,
  rm,
  rmdir,
  stat,
  unlink,
  writeFile,
} from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, dirname, join, normalize } from 'node:path';

import { expandRegoPaths } from './rego-files.js';

export interface FixedFile {
  /** Absolute path to the file that was (or would be) fixed. */
  path: string;
  /**
   * Present only when the file was moved by the directory-package-mismatch
   * fix. This is the absolute destination path.
   */
  newPath?: string;
  /** Which fix rules were applied to this file. */
  rules: string[];
  /** Dry run only: the lines that would change. Absent when the file only moves. */
  diff?: string;
}

/**
 * Parse the plain-text output of `regal fix --no-color` into a structured
 * result. regal 0.30.0 prints one of:
 *
 *   No fixes to apply.        (dry run)
 *   No fixes applied.         (real run)
 *
 * or a count followed by one or more blocks, each headed by a project root:
 *
 *   X fix(es) to apply:       (dry run)
 *   X fix(es) applied:        (real run)
 *   In project root: <absolute-root>
 *   <path>[ -> <new-path>]:
 *   - <rule-name>
 *   ...
 *
 * Paths are relative to their block's root, or absolute when the root is
 * blank. A file that moves may be listed twice across blocks, once under its
 * old name with the arrow and once under its new one; that is one file.
 */
export function parseFixOutput(stdout: string): { fixCount: number; fixedFiles: FixedFile[] } {
  const text = stdout.trim();
  const firstLine = text.split('\n')[0]?.trim() ?? '';

  if (!text || /^No fixes (?:to apply|applied)\.$/.test(firstLine)) {
    return { fixCount: 0, fixedFiles: [] };
  }

  // A real run says "applied" where a dry run says "to apply". Reading only
  // the dry-run form reported every real run as having changed nothing.
  const countMatch = /^(\d+) fix(?:es)? (?:to apply|applied):?$/.exec(firstLine);
  if (!countMatch) return { fixCount: 0, fixedFiles: [] };
  const fixCount = parseInt(countMatch[1] ?? '0', 10);

  const fixedFiles: FixedFile[] = [];
  for (const block of text.split(/\n(?=In project root:)/).slice(1)) {
    const lines = block.split('\n');
    const root = (lines[0] ?? '').replace('In project root:', '').trim();
    const resolve = (name: string): string => (root ? join(root, name) : name);
    let current: FixedFile | null = null;

    for (const raw of lines.slice(1)) {
      const line = raw.trim();
      if (!line) continue;
      if (line.startsWith('- ')) {
        // Rule entry under the current file
        if (current) current.rules.push(line.slice(2));
      } else if (line.endsWith(':')) {
        // New file entry: "path:" or "old -> new:"
        if (current) fixedFiles.push(current);
        const entry = line.slice(0, -1);
        const arrowIdx = entry.indexOf(' -> ');
        current =
          arrowIdx === -1
            ? { path: resolve(entry.trim()), rules: [] }
            : {
                path: resolve(entry.slice(0, arrowIdx).trim()),
                newPath: resolve(entry.slice(arrowIdx + 4).trim()),
                rules: [],
              };
      }
    }
    if (current) fixedFiles.push(current);
  }

  return { fixCount, fixedFiles: foldMoved(fixedFiles) };
}

/**
 * Report a moved file once. regal lists a file that moves in every block that
 * touched it, with the arrow each time, so entries are grouped by original
 * path with their rules joined. An entry listed at a moved file's destination
 * without the arrow is folded into the move as well.
 */
function foldMoved(entries: FixedFile[]): FixedFile[] {
  const byPath = new Map<string, FixedFile>();
  for (const e of entries) {
    const key = normalize(e.path);
    const seen = byPath.get(key);
    if (seen === undefined) {
      byPath.set(key, { ...e, rules: [...e.rules] });
      continue;
    }
    for (const r of e.rules) if (!seen.rules.includes(r)) seen.rules.push(r);
    if (seen.newPath === undefined && e.newPath !== undefined) seen.newPath = e.newPath;
  }
  const merged = [...byPath.values()];
  const movers = new Map<string, FixedFile>();
  for (const e of merged) if (e.newPath) movers.set(normalize(e.newPath), e);
  const out: FixedFile[] = [];
  for (const e of merged) {
    const mover = e.newPath ? undefined : movers.get(normalize(e.path));
    if (mover) {
      for (const r of e.rules) if (!mover.rules.includes(r)) mover.rules.push(r);
      continue;
    }
    out.push(e);
  }
  return out;
}

/** What a fix would leave on disk. */
export interface FixPlan {
  fixCount: number;
  fixedFiles: FixedFile[];
  /** The full text of every file to write, by absolute path. */
  writes: Map<string, string>;
  /** Files whose policy moves elsewhere. */
  deletes: string[];
}

/** One spelling per file, for comparing paths that Regal printed with our own. */
export const pathKey = (p: string): string =>
  process.platform === 'win32' ? normalize(p).toLowerCase() : normalize(p);

const FILE_END = '\n----------\n';

/**
 * Read `regal fix --dry-run --verbose`:
 *
 *   Dry run mode enabled, the following changes would be made:
 *   Set: <path> to:
 *    <text>
 *   ----------
 *   Delete: <path>
 *   1 fix to apply:
 *   ...the report parseFixOutput() reads
 *
 * A policy can contain any of these lines in a raw string, so the text counts
 * only when the files it names are exactly those of the report, which comes
 * after the last file and so cannot be part of one. Undefined otherwise.
 */
export function parseFixPreview(stdout: string): FixPlan | undefined {
  const bodyEnd = stdout.lastIndexOf(FILE_END);
  const tail = bodyEnd === -1 ? stdout : stdout.slice(bodyEnd + FILE_END.length);
  const report = /^(?:No fixes to apply\.|\d+ fix(?:es)? to apply:)/m.exec(tail);
  if (report === null) return undefined;
  const { fixCount, fixedFiles } = parseFixOutput(tail.slice(report.index));
  const deletes = [...tail.slice(0, report.index).matchAll(/^Delete: (.+?)\r?$/gm)].map(
    (m) => m[1]!,
  );

  const entries: Array<{ path: string; text: string }> = [];
  if (bodyEnd !== -1) {
    const first = stdout.search(/^Set: /m);
    if (first === -1 || first > bodyEnd) return undefined;
    for (const part of stdout.slice(first, bodyEnd).split(FILE_END)) {
      const head = /^Set: (.+) to:\n/.exec(part);
      if (head === null) return undefined;
      entries.push({ path: head[1]!, text: part.slice(head[0].length) });
    }
  }
  // Regal 0.40 prints a space on either side of the text; 0.35 did not.
  const padded = entries.every(({ text }) => text.startsWith(' ') && text.endsWith(' '));
  const writes = new Map(entries.map((e) => [e.path, padded ? e.text.slice(1, -1) : e.text]));

  const keys = (paths: Iterable<string>) => [...paths].map(pathKey).sort().join('\n');
  const moved = fixedFiles.filter((f) => f.newPath !== undefined).map((f) => f.path);
  if (
    entries.length !== fixedFiles.length ||
    keys(writes.keys()) !== keys(fixedFiles.map((f) => f.newPath ?? f.path)) ||
    keys(deletes) !== keys(moved)
  ) {
    return undefined;
  }
  return { fixCount, fixedFiles, writes, deletes };
}

/** Size and time of every module under `paths`, to notice one that changes while Regal runs. */
export async function moduleStamps(paths: readonly string[]): Promise<Map<string, string>> {
  const stamps = new Map<string, string>();
  for (const file of await expandRegoPaths(paths)) {
    const s = await stat(file);
    stamps.set(pathKey(file), `${s.size} ${s.mtimeMs}`);
  }
  return stamps;
}

/** The first file of the plan that is not what Regal read any more. */
export async function changedSince(
  plan: FixPlan,
  stamps: ReadonlyMap<string, string>,
): Promise<string | undefined> {
  for (const { path } of plan.fixedFiles) {
    const seen = stamps.get(pathKey(path));
    // Reached through a link, which the walk does not follow.
    if (seen === undefined) continue;
    const now = await stat(path).catch(() => undefined);
    if (now === undefined || `${now.size} ${now.mtimeMs}` !== seen) return path;
  }
  return undefined;
}

/** The text the plan gives each file of `fixedFiles`, in the same order. */
export function plannedTexts(plan: FixPlan): string[] {
  const byKey = new Map([...plan.writes].map(([path, text]) => [pathKey(path), text]));
  return plan.fixedFiles.map((f) => byKey.get(pathKey(f.newPath ?? f.path)) ?? '');
}

/** The real location of an existing file, or undefined. */
const real = (p: string): Promise<string | undefined> => realpath(p).catch(() => undefined);

/** Files at a new location that the fix was not asked about, and would overwrite. */
export async function occupiedLocations(plan: FixPlan): Promise<string[]> {
  const sources = new Set(await Promise.all(plan.fixedFiles.map((f) => real(f.path))));
  const occupied: string[] = [];
  for (const path of plan.writes.keys()) {
    const there = await real(path);
    if (there !== undefined && !sources.has(there)) occupied.push(path);
  }
  return occupied;
}

/** The change could not be made, and the files are as they were except for `notRestored`. */
export class FixApplyError extends Error {
  constructor(
    readonly reason: unknown,
    /** Files that could not be put back, and where a copy of each original is. */
    readonly notRestored: Array<{ path: string; original: string }>,
  ) {
    super(reason instanceof Error ? reason.message : String(reason));
  }
}

/**
 * Write the plan. Either every change is made, or the files are put back as
 * they were and FixApplyError is thrown. The originals stay in a backup
 * folder until then, and it is left in place when one cannot be put back.
 *
 * Folders emptied by a move are removed, but never one in `keep` (the folders
 * the caller named) or above. Returns the moves that only change the case of
 * a name on a file system that ignores case: those files keep their old name.
 */
export async function applyFixPlan(plan: FixPlan, keep: readonly string[]): Promise<string[]> {
  if (plan.fixedFiles.length === 0) return [];
  const backupDir = await mkdtemp(join(tmpdir(), 'orygn-regal-fix-'));
  const backups = new Map(
    plan.fixedFiles.map((f, i) => [
      pathKey(f.path),
      { path: f.path, original: join(backupDir, `${i}-${basename(f.path)}`) },
    ]),
  );
  /** The original at each real location. */
  const originalAt = new Map<string, string>();
  /** Originals written over or removed so far. */
  const changed = new Set<string>();
  const newFiles: string[] = [];
  const newDirs: string[] = [];
  const caseOnly: string[] = [];
  try {
    for (const [key, { path, original }] of backups) {
      await access(path, constants.R_OK | constants.W_OK);
      await copyFile(path, original);
      originalAt.set(await realpath(path), key);
    }
    for (const [path, text] of plan.writes) {
      const there = await real(path);
      if (there !== undefined) {
        // In place, so permissions, owner and links stay as they are.
        const key = originalAt.get(there);
        if (key === undefined) throw new Error(`${path} exists and is not one of the files to fix`);
        changed.add(key);
        await writeFile(path, text, 'utf8');
        continue;
      }
      const made = await mkdir(dirname(path), { recursive: true });
      if (made !== undefined) newDirs.push(made);
      const from = plan.fixedFiles.find((f) => pathKey(f.newPath ?? '') === pathKey(path));
      const mode = from === undefined ? 0o600 : (await stat(from.path)).mode & 0o777;
      try {
        await writeFile(path, text, { encoding: 'utf8', flag: 'wx', mode });
        newFiles.push(path);
      } catch (e) {
        // Anything but "exists already" may have left part of the file.
        if ((e as NodeJS.ErrnoException).code !== 'EEXIST') newFiles.push(path);
        throw e;
      }
    }
    const written = new Set(await Promise.all([...plan.writes.keys()].map(real)));
    for (const path of plan.deletes) {
      if (written.has(await real(path))) {
        // Another policy moved in here, or it is the file just written under
        // a name that differs in case.
        if (sameButCase(plan, path)) caseOnly.push(path);
        continue;
      }
      changed.add(pathKey(path));
      await unlink(path);
    }
  } catch (reason) {
    for (const path of newFiles) await rm(path, { force: true }).catch(() => undefined);
    for (const dir of newDirs) await removeEmptyTree(dir);
    const notRestored: FixApplyError['notRestored'] = [];
    for (const [key, backup] of backups) {
      if (!changed.has(key)) continue;
      await copyFile(backup.original, backup.path).catch(() => notRestored.push(backup));
    }
    if (notRestored.length === 0) {
      await rm(backupDir, { recursive: true, force: true }).catch(() => undefined);
    }
    throw new FixApplyError(reason, notRestored);
  }
  await rm(backupDir, { recursive: true, force: true }).catch(() => undefined);
  await removeEmptied(plan.deletes, keep);
  return caseOnly;
}

/** Is the move of `path` one that only changes the case of its name? */
function sameButCase(plan: FixPlan, path: string): boolean {
  const to = plan.fixedFiles.find((f) => f.path === path)?.newPath;
  return to !== undefined && normalize(to).toLowerCase() === normalize(path).toLowerCase();
}

/** Remove `dir` when it holds nothing but empty folders. */
async function removeEmptyTree(dir: string): Promise<void> {
  const entries = await readdir(dir, { withFileTypes: true }).catch(() => []);
  for (const e of entries) if (e.isDirectory()) await removeEmptyTree(join(dir, e.name));
  // Fails on a folder that still holds something, which is what is wanted.
  await rmdir(dir).catch(() => undefined);
}

async function removeEmptied(deleted: readonly string[], keep: readonly string[]): Promise<void> {
  const kept = new Set<string>();
  const real = await Promise.all(keep.map((dir) => realpath(dir).catch(() => dir)));
  for (const start of [...keep, ...real]) {
    for (let dir = start; !kept.has(pathKey(dir)); dir = dirname(dir)) kept.add(pathKey(dir));
  }
  for (const path of deleted) {
    for (let dir = dirname(path); !kept.has(pathKey(dir)); dir = dirname(dir)) {
      try {
        await rmdir(dir);
      } catch {
        break;
      }
    }
  }
}
