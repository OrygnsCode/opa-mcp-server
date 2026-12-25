/**
 * What a path given to a tool means, before anything asks whether it is
 * allowed: the spellings agents and shells produce (`file:` addresses,
 * quotes, `~`, Git Bash drives), and which folder a relative path starts in.
 */
import { existsSync, lstatSync, readlinkSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, join, parse, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const WINDOWS = process.platform === 'win32';

/**
 * A Windows drive path spelled the way Git Bash, Cygwin or WSL write it:
 * `/c/Users/x`, `/cygdrive/c/Users/x`, `/mnt/c/Users/x`. Node on Windows reads
 * `/c/Users/x` as `\c\Users\x` on the current drive, which is never what an
 * agent running in one of those shells meant, so it was refused as outside
 * the allowed roots. Returns the drive spelling (`C:\Users\x`), or the path
 * unchanged off Windows, for any other shape, and when a real top-level folder
 * of that name exists on the current drive.
 */
export function windowsDrivePath(inputPath: string): string {
  if (!WINDOWS) return inputPath;
  const m = /^\/(cygdrive\/|mnt\/)?([a-zA-Z])(?:\/(.*))?$/.exec(inputPath);
  if (!m) return inputPath;
  const top = m[1] !== undefined ? m[1].slice(0, -1) : m[2]!;
  if (existsSync(resolve(`/${top}`))) return inputPath;
  return `${m[2]!.toUpperCase()}:\\${(m[3] ?? '').replace(/\//g, '\\')}`;
}

/**
 * The plain path a caller's spelling stands for, or why there is none. One
 * pair of quotes around the whole path and a leading `~/` are left over from
 * a shell, and `file:` addresses are how MCP clients name files.
 */
export function plainPath(inputPath: string): { path: string } | { problem: string } {
  let p = inputPath;
  const quoted = /^(["'])(.+)\1$/s.exec(p);
  if (quoted) p = quoted[2]!;
  if (/^file:/i.test(p)) {
    try {
      return { path: fileURLToPath(p) };
    } catch (e) {
      return {
        problem: `not a usable file address (${e instanceof Error ? e.message : 'invalid'})`,
      };
    }
  }
  if (p === '~' || p.startsWith('~/') || (WINDOWS && p.startsWith('~\\'))) {
    return { path: join(homedir(), p.slice(1)) };
  }
  if (WINDOWS && /^[a-zA-Z]:(?![\\/])./.test(p)) {
    return {
      problem: `relative to the current folder of drive ${p.slice(0, 2)}; write ${p.slice(0, 2)}\\ and the full path`,
    };
  }
  return { path: windowsDrivePath(p) };
}

/**
 * The network share a Windows path is on, as `host\share` in lower case, or
 * undefined for a path on a drive. Merely looking at such a path makes
 * Windows open a connection to the host and offer it the account's
 * credentials, so the question has to be settled from the text.
 */
export function networkShare(p: string): string | undefined {
  if (!WINDOWS) return undefined;
  const m = /^[\\/]{2}(?:\?[\\/]UNC[\\/]+|(?![?.][\\/]))([^\\/]+)(?:[\\/]+([^\\/]*))?/i.exec(p);
  return m ? `${m[1]!}\\${m[2] ?? ''}`.toLowerCase() : undefined;
}

/**
 * The first link on the way to `p` that leads to a network share outside
 * `shares`, read one link at a time so that nothing follows it. `plain`
 * collects the folders found not to be links, for a caller that asks about
 * many paths in one tree.
 */
export function networkLinkOnTheWay(
  p: string,
  shares: ReadonlySet<string>,
  plain: Set<string> = new Set(),
): string | undefined {
  if (!WINDOWS) return undefined;
  let { root: current } = parse(p);
  let rest = p.slice(current.length).split(sep).filter(Boolean);
  // Windows follows at most 63 links in one path.
  for (let links = 0; rest.length > 0;) {
    const next = join(current, rest[0]!);
    rest = rest.slice(1);
    let target: string | undefined;
    if (!plain.has(next)) {
      try {
        if (lstatSync(next).isSymbolicLink()) target = readlinkSync(next);
      } catch {
        return undefined;
      }
    }
    if (target === undefined) {
      plain.add(next);
      current = next;
      continue;
    }
    if (++links > 63) return undefined;
    const full = resolve(dirname(next), target);
    const share = networkShare(full);
    if (share !== undefined && !shares.has(share)) return next;
    current = parse(full).root;
    rest = [...full.slice(current.length).split(sep).filter(Boolean), ...rest];
  }
  return undefined;
}

export interface RelativeChoice {
  /** Where the path leads, when that is settled. */
  resolved?: string;
  /** Existing matches in several folders, or the folders a new file could go in. */
  ambiguous?: string[];
  /** Nothing is there: the places looked at. */
  looked?: string[];
  /** No candidate lies inside an allowed folder. */
  outside?: true;
}

/**
 * Which allowed folder a relative path starts in.
 *
 * The folder the server was started in comes first when it is allowed: that
 * is the project the client opened, and what an agent's own shell would
 * mean. It is often not allowed (a desktop app starts servers in its install
 * folder), and then the path is looked up in the allowed folders. Something
 * that exists in several of them is reported rather than guessed at, and so
 * is a new file (`create`), which could overwrite or land in the wrong
 * project.
 */
export function placeRelative(
  relativePath: string,
  roots: readonly string[],
  options: {
    inside: (p: string) => boolean;
    exists: (p: string) => boolean;
    same: (p: string) => string;
    create: boolean;
  },
): RelativeChoice {
  const { inside, exists, same, create } = options;
  const distinct = (paths: string[]): string[] => {
    const seen = new Set<string>();
    return paths.filter((p) => {
      const key = same(p);
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });
  };

  let started: string | undefined;
  try {
    const p = resolve(process.cwd(), relativePath);
    if (inside(p)) started = p;
  } catch {
    // The start folder was deleted.
  }
  if (started !== undefined && (create || exists(started))) return { resolved: started };

  const folders = distinct([...roots]);
  const candidates = folders.map((r) => resolve(r, relativePath)).filter(inside);
  if (create) {
    if (candidates.length === 0) return { outside: true };
    return candidates.length === 1 ? { resolved: candidates[0]! } : { ambiguous: candidates };
  }

  let found = distinct(candidates.filter(exists));
  if (found.length === 0) {
    // `project/policies`, said from the folder above the project.
    const first = relativePath.replace(/^(?:\.[\\/]+)+/, '').split(/[\\/]/, 1)[0]!;
    const fold = (s: string): string => (WINDOWS ? s.toLowerCase() : s);
    found = distinct(
      folders
        .filter((r) => fold(basename(r)) === fold(first))
        .map((r) => resolve(dirname(r), relativePath))
        .filter((p) => inside(p) && exists(p)),
    );
  }
  if (found.length === 1) return { resolved: found[0]! };
  if (found.length > 1) return { ambiguous: found };
  const looked = distinct(started === undefined ? candidates : [started, ...candidates]);
  return looked.length === 0 ? { outside: true } : { looked };
}
