/**
 * Path validation against the configured allow-list.
 *
 * Tools that accept filesystem paths must validate inputs through
 * `validatePath` to prevent reading or writing outside the
 * agreed-upon roots.
 */
import { existsSync, lstatSync, readdirSync, readFileSync, realpathSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, isAbsolute, join, resolve, sep } from 'node:path';

import { err } from './errors.js';
import type { ToolEnvelope } from '../types.js';

export interface PathValidationResult {
  ok: boolean;
  resolved?: string;
  error?: ToolEnvelope<never>;
}

export interface PathValidationOptions {
  mustExist?: boolean;
  /**
   * The tool writes at this path. Write targets inside version-control
   * internals, git hook folders and the settings of AI agents and editors
   * are refused; see `PROTECTED_NAMES`.
   */
  write?: boolean;
  /** Message and hint when there are no roots at all. */
  noRoots?: { message: string; hint: string };
  /** Hint for a path outside the roots. */
  outsideHint?: string;
}

const DEFAULT_NO_ROOTS = {
  message: 'File-based tools are disabled because OPA_MCP_ALLOWED_PATHS is empty.',
  hint: 'Set OPA_MCP_ALLOWED_PATHS to a comma-separated list of directories the server may read or write.',
};

const DEFAULT_OUTSIDE_HINT =
  'Set OPA_MCP_ALLOWED_PATHS to a comma-separated list of directories, or use a path under the current allowed roots.';

const WINDOWS = process.platform === 'win32';

/**
 * Folders and files that other programs act on without being asked: git and
 * other version-control systems read their own folder on every command (a
 * hook or a `core.fsmonitor` setting there runs a program), hook managers
 * install what they hold as git hooks, and AI agents and editors load MCP
 * servers, hooks, tasks and skills from their settings. A tool that writes
 * into one of these hands whoever chose the content a way to run a program,
 * so write targets inside them are refused. Reading them stays allowed:
 * conftest is used to check files such as `.mcp.json` and
 * `.devcontainer/devcontainer.json`.
 */
const PROTECTED_NAMES: ReadonlySet<string> = new Set([
  '.git',
  '.hg',
  '.svn',
  '.bzr',
  '.jj',
  '.husky',
  '.githooks',
  '.pre-commit-config.yaml',
  '.envrc',
  '.devcontainer',
  '.mcp.json',
  '.agents',
  '.amazonq',
  '.claude',
  '.codex',
  '.continue',
  '.cursor',
  '.gemini',
  '.idea',
  '.kiro',
  '.roo',
  '.vscode',
  '.windsurf',
  '.zed',
]);

/**
 * Code points that some filesystems drop from a name (HFS+ ignores them), so
 * `.g` + U+200C + `it` and `.git` can name the same folder. Git refuses such
 * paths for the same reason.
 */
const IGNORABLE_CODE_POINTS = /[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u206a-\u206f\ufeff]/gu;

/**
 * Is this one path segment a protected name? Compared without regard to
 * case (Windows and macOS folders are case-insensitive), after Unicode
 * normalisation, without ignorable code points and without the trailing dots
 * and spaces Windows drops.
 */
export function isProtectedName(segment: string): boolean {
  const folded = segment
    .normalize('NFC')
    .replace(IGNORABLE_CODE_POINTS, '')
    .toLowerCase()
    .replace(/[. ]+$/u, '');
  return PROTECTED_NAMES.has(folded);
}

/** The protected names, for messages and documentation. */
export const PROTECTED_PATH_NAMES: readonly string[] = [...PROTECTED_NAMES];

/**
 * The first segment of `p` below `root` that is a protected name, `''` when
 * there is none, or undefined when `p` is not under `root`.
 */
function protectedBelow(p: string, root: string, caseInsensitive: boolean): string | undefined {
  if (!isUnderRoots(p, [root], caseInsensitive)) return undefined;
  // Counted in segments rather than characters: folding case can change a
  // string's length, separators never.
  const segments = (s: string) => s.split(/[\\/]/).filter((x) => x !== '');
  for (const segment of segments(p).slice(segments(root).length)) {
    if (isProtectedName(segment)) return segment;
  }
  return '';
}

/**
 * The protected segment that `p` passes through below the roots that hold
 * it, or undefined. A segment only counts below a root: an allowed root that
 * is itself inside such a folder was chosen by the user. When several roots
 * hold `p`, it is clean if it is clean below any one of them.
 */
function protectedPart(p: string, roots: string[], caseInsensitive: boolean): string | undefined {
  let found: string | undefined;
  for (const root of roots) {
    const part = protectedBelow(p, root, caseInsensitive);
    if (part === '') return undefined;
    if (part !== undefined) found ??= part;
  }
  return found;
}

const isFileAt = (p: string) => {
  try {
    return statSync(p).isFile();
  } catch {
    return false;
  }
};
const isDirAt = (p: string) => {
  try {
    return statSync(p).isDirectory();
  } catch {
    return false;
  }
};

/**
 * Is `p` a git folder, whatever its name: HEAD, and objects and refs or a
 * worktree's commondir. A bare repository (`repo.git`) or the git folder of
 * a `.git` file layout (`.bare`) holds hooks and a config as `.git` does.
 */
function isGitFolder(p: string): boolean {
  return (
    isFileAt(join(p, 'HEAD')) &&
    ((isDirAt(join(p, 'objects')) && isDirAt(join(p, 'refs'))) || isFileAt(join(p, 'commondir')))
  );
}

/** The folder a `.git` file names, or undefined. */
function gitdirOf(dotGitFile: string, top: string): string | undefined {
  try {
    const first = readFileSync(dotGitFile, 'utf8').slice(0, 4096).split('\n', 1)[0]!;
    const m = /^gitdir:[ \t]*(.+?)[ \t\r]*$/.exec(first);
    return m && !/^[\\/]{2}/.test(m[1]!) ? resolve(top, m[1]!) : undefined;
  } catch {
    return undefined;
  }
}

/**
 * The hooks folder a repository's config sets with core.hooksPath, resolved
 * against the top of its work tree, or undefined. Git runs what is there as
 * it would run .git/hooks.
 */
function hooksPathOf(top: string): string | undefined {
  const dotGit = join(top, '.git');
  let gitdir: string | undefined = isDirAt(dotGit) ? dotGit : undefined;
  if (gitdir === undefined && isFileAt(dotGit)) gitdir = gitdirOf(dotGit, top);
  if (gitdir === undefined) return undefined;
  const configs = [join(gitdir, 'config')];
  try {
    const common = readFileSync(join(gitdir, 'commondir'), 'utf8').trim();
    if (common !== '') configs.unshift(join(resolve(gitdir, common), 'config'));
  } catch {
    // Not a worktree.
  }
  let hooks: string | undefined;
  for (const file of configs) {
    let text: string;
    try {
      text = readFileSync(file, 'utf8').slice(0, 1 << 16);
    } catch {
      continue;
    }
    let section = '';
    for (const raw of text.split('\n')) {
      const line = raw.trim();
      const header = /^\[\s*([A-Za-z0-9.-]+)(?:\s+"[^"]*")?\s*\]/.exec(line);
      if (header) {
        section = header[1]!.toLowerCase();
        continue;
      }
      const kv = /^([A-Za-z][A-Za-z0-9-]*)\s*=\s*(.*)$/.exec(line);
      if (section === 'core' && kv && kv[1]!.toLowerCase() === 'hookspath') {
        hooks = kv[2]!
          .replace(/\s[#;].*$/, '')
          .trim()
          .replace(/^"(.*)"$/, '$1');
      }
    }
  }
  if (hooks === undefined || hooks === '') return undefined;
  if (hooks.startsWith('~/')) return join(homedir(), hooks.slice(2));
  return isAbsolute(hooks) ? resolve(hooks) : resolve(top, hooks);
}

/**
 * Why git would act on a write at the real location `p`, or undefined: `p`
 * or a folder on the way down to it from a root is a git folder by its
 * content, or the repository `p` is in names a hooks folder that holds `p`.
 */
function gitWriteProblem(p: string, roots: string[]): string | undefined {
  for (let d = p; ; d = dirname(d)) {
    const holder = roots.find((r) => isUnderRoots(d, [r], false) && d !== r);
    if (holder !== undefined && isGitFolder(d)) return basename(d);
    if (existsSync(join(d, '.git'))) {
      const hooks = hooksPathOf(d);
      if (hooks !== undefined) {
        let real = hooks;
        try {
          real = canonical(hooks);
        } catch {
          // Not there yet: compare as configured.
        }
        if (isUnderRoots(p, [real], WINDOWS))
          return "the repository's hooks folder (core.hooksPath)";
      }
      return undefined;
    }
    if (dirname(d) === d) return undefined;
  }
}

/** Does any segment of `p` name a protected folder or file? */
export function hasProtectedSegment(p: string): string | undefined {
  for (const segment of p.split(/[\\/]/)) {
    if (segment !== '' && isProtectedName(segment)) return segment;
  }
  return undefined;
}

/**
 * Canonical form of an existing path: every link resolved, and on Windows
 * 8.3 short names expanded and on-disk casing restored. The JavaScript
 * `realpathSync` resolves links but leaves short names and casing alone, so
 * two spellings of one directory could compare unequal.
 */
function canonical(p: string): string {
  return realpathSync.native(p);
}

/** Does `p` fall under at least one of `roots`? */
function isUnderRoots(p: string, roots: string[], caseInsensitive: boolean): boolean {
  const fold = (s: string) => (caseInsensitive ? s.toLowerCase() : s);
  const candidate = fold(p);
  return roots.some((root) => {
    const r = fold(root);
    const rootWithSep = r.endsWith(sep) ? r : r + sep;
    return candidate === r || candidate.startsWith(rootWithSep);
  });
}

type RealLocation =
  | { kind: 'real'; path: string; exists: boolean }
  | { kind: 'dangling'; link: string }
  | { kind: 'unresolvable'; reason: string };

/**
 * Where a path really leads, whether or not it exists yet.
 *
 * Walks up from `p` to the nearest entry that exists, resolves that entry's
 * real location, and re-attaches the segments below it. A write to `p` lands
 * under that real location, so that is what has to be checked against the
 * roots. Checking only paths that already exist left every not-yet-created
 * write target unchecked, and a junction or symlink inside a root could point
 * it anywhere.
 *
 * An entry that exists only as a link to something that does not exist (a
 * dangling link) is reported on its own: a write through it would create the
 * target wherever the link points.
 */
function realLocation(p: string): RealLocation {
  const below: string[] = [];
  let cur = p;
  for (;;) {
    let entry;
    try {
      entry = lstatSync(cur);
    } catch (e) {
      const code = (e as NodeJS.ErrnoException).code;
      if (code === 'ENOENT' || code === 'ENOTDIR') {
        const parent = dirname(cur);
        if (parent === cur) return { kind: 'unresolvable', reason: 'no existing ancestor' };
        below.unshift(basename(cur));
        cur = parent;
        continue;
      }
      return { kind: 'unresolvable', reason: code ?? String(e) };
    }
    let real: string;
    try {
      real = canonical(cur);
    } catch (e) {
      if (entry.isSymbolicLink()) return { kind: 'dangling', link: cur };
      return { kind: 'unresolvable', reason: (e as NodeJS.ErrnoException).code ?? String(e) };
    }
    return {
      kind: 'real',
      path: below.length === 0 ? real : join(real, ...below),
      exists: below.length === 0,
    };
  }
}

/**
 * Why Windows would open a different file than this path names, if it would.
 *
 * Node reaches the disk through `\\?\` paths, which Windows takes literally.
 * opa, regal and conftest, and the working directory of any child, go
 * through the ordinary Win32 path rules, which drop a trailing dot or space
 * from each segment and read `name:stream` as an alternate data stream. So
 * `allowed\link.` was checked as a folder that does not exist yet, inside the
 * root, and opened as `allowed\link`, a junction leading anywhere. The device
 * prefixes are refused for the same reason: they turn those rules off for
 * this check and not for the binaries.
 */
function windowsSpellingProblem(resolved: string): string | undefined {
  if (!WINDOWS) return undefined;
  if (/^[\\/]{2}[?.][\\/]/.test(resolved)) {
    return 'it starts with the \\\\?\\ or \\\\.\\ device prefix';
  }
  const segments = resolved.split(/[\\/]/);
  for (let i = 0; i < segments.length; i++) {
    const segment = segments[i]!;
    if (segment === '' || segment === '.' || segment === '..') continue;
    if (i === 0 && /^[a-zA-Z]:$/.test(segment)) continue;
    if (segment.includes(':')) return `"${segment}" names an alternate data stream`;
    if (/[. ]$/.test(segment)) return `"${segment}" ends in a dot or a space, which Windows drops`;
  }
  return undefined;
}

/**
 * A link at any depth under the folder `dir` whose target is outside `roots`.
 *
 * opa, regal and conftest follow links, junctions and symlinks alike, when
 * they walk a folder, so a folder inside a root with a link in it read
 * whatever the link pointed at. A link that stays inside the roots is
 * followed here too, since its target may hold a link that does not. A
 * dangling link leads nowhere a read can reach and is skipped.
 */
function escapingLinkUnder(dir: string, realRoots: string[]): string | undefined {
  const pending = [dir];
  const seen = new Set<string>();
  while (pending.length > 0) {
    const current = pending.pop()!;
    if (seen.has(current)) continue;
    seen.add(current);
    let entries;
    try {
      entries = readdirSync(current, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      const full = join(current, entry.name);
      if (entry.isSymbolicLink()) {
        let target: string;
        try {
          target = canonical(full);
        } catch {
          continue;
        }
        if (!isUnderRoots(target, realRoots, false)) return full;
        if (isDirectory(target)) pending.push(target);
      } else if (entry.isDirectory()) {
        pending.push(full);
      }
    }
  }
  return undefined;
}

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
 * Resolve `inputPath` and confirm it is contained within at least one
 * `allowedRoots` entry. Returns the resolved absolute path on success.
 *
 * Two checks, both of which must pass. The first is syntactic: `..` segments
 * are collapsed without touching the disk and the result must sit under a
 * root as written. The second follows the filesystem: the path's real
 * location, including the part of it that does not exist yet, must sit under
 * a root's real location. A link is still followed at read or write time by
 * the tool that receives the path, so the check is against the layout at the
 * moment of validation.
 */
export function validatePath(
  inputPath: string,
  allowedRoots: string[],
  options: PathValidationOptions = {},
): PathValidationResult {
  if (typeof inputPath !== 'string' || inputPath.length === 0) {
    return {
      ok: false,
      error: err('INVALID_INPUT', 'Path must be a non-empty string'),
    };
  }

  if (allowedRoots.length === 0) {
    const noRoots = options.noRoots ?? DEFAULT_NO_ROOTS;
    return {
      ok: false,
      error: err('PATH_NOT_ALLOWED', noRoots.message, { hint: noRoots.hint }),
    };
  }

  inputPath = windowsDrivePath(inputPath);
  const resolved = isAbsolute(inputPath) ? resolve(inputPath) : resolve(process.cwd(), inputPath);
  const resolvedRoots = allowedRoots.map((r) => resolve(r));
  const outsideHint = options.outsideHint ?? DEFAULT_OUTSIDE_HINT;

  const spelling = windowsSpellingProblem(resolved);
  if (spelling !== undefined) {
    return {
      ok: false,
      error: err('PATH_NOT_ALLOWED', `Path is not allowed: ${spelling}: ${inputPath}`, {
        hint: 'Windows rewrites such a path before it opens it, so the file opened would not be the one checked. Spell the path without a trailing dot or space in any part, a colon after the drive, or a \\\\?\\ prefix.',
        details: { resolved },
      }),
    };
  }

  // Phase 1: syntactic containment, cheap and free of I/O. It is not the
  // decision on its own: a root spelled through a link (macOS /var, a Windows
  // short name, a junction) and a path spelled through the target land in the
  // same real place and must be accepted. It settles which message an
  // escaping path gets. Windows compares without regard to case.
  const syntacticallyInside = isUnderRoots(resolved, resolvedRoots, WINDOWS);
  const outsideRoots = () =>
    err('PATH_NOT_ALLOWED', `Path is outside allowed roots: ${inputPath}`, {
      hint: outsideHint,
      details: { resolved, allowedRoots },
    });

  // Phase 2: real location. This is the decision.
  const location = realLocation(resolved);
  if (location.kind === 'dangling') {
    return {
      ok: false,
      error: err(
        'PATH_NOT_ALLOWED',
        `Path goes through a link whose target does not exist: ${inputPath}`,
        {
          hint: 'A write through a dangling link would create its target wherever the link points. Remove the link or use a path that does not go through it.',
          details: { resolved, link: location.link },
        },
      ),
    };
  }
  if (location.kind === 'unresolvable') {
    if (!syntacticallyInside) return { ok: false, error: outsideRoots() };
    return {
      ok: false,
      error: err('PATH_NOT_FOUND', `Path could not be fully resolved: ${inputPath}`, {
        details: { resolved, reason: location.reason },
      }),
    };
  }
  // A root that is itself a link, or spelled with a short name, compares
  // correctly only in canonical form. A root that does not exist stays as
  // written; nothing under it can resolve to it anyway.
  const realRoots = resolvedRoots.map((r) => {
    try {
      return canonical(r);
    } catch {
      return r;
    }
  });

  // A write target inside a protected folder, by spelling or by real
  // location: a link or a short name (`GIT~1`) leads to the same folder.
  const protectedTarget = (): PathValidationResult | undefined => {
    if (!options.write) return undefined;
    const part =
      protectedPart(resolved, resolvedRoots, WINDOWS) ??
      protectedPart(location.path, realRoots, false) ??
      gitWriteProblem(location.path, realRoots);
    if (part === undefined) return undefined;
    return {
      ok: false,
      error: err(
        'PATH_NOT_ALLOWED',
        `Path is not allowed: the server does not write inside ${part}: ${inputPath}`,
        {
          hint: 'Write tools stay out of version-control folders, git hook folders and the settings of AI agents and editors (.git, .husky, .claude, .codex, .agents, .cursor, .vscode, .mcp.json and similar), since git, agents and editors run what they find there. Choose a path outside them.',
          details: { resolved, protected: part },
        },
      ),
    };
  };

  if (options.mustExist && !location.exists) {
    // By real location as well as by spelling: a missing file spelled through
    // a root's link or short name is missing, not outside.
    if (!syntacticallyInside && !isUnderRoots(location.path, realRoots, false)) {
      return { ok: false, error: outsideRoots() };
    }
    const refused = protectedTarget();
    if (refused) return refused;
    // An allowed folder that is not there at all is usually a container run
    // with nothing mounted at it, not a mistyped file name.
    const missingRoot = resolvedRoots.find(
      (r) => isUnderRoots(resolved, [r], WINDOWS) && !existsSync(r),
    );
    return {
      ok: false,
      error: err('PATH_NOT_FOUND', `Path does not exist: ${inputPath}`, {
        hint: missingRoot
          ? `The allowed folder ${missingRoot} does not exist here, so nothing has been mounted at it. Mount your policy folder there, or pass the policy text inline as source.`
          : undefined,
        details: { resolved },
      }),
    };
  }

  if (!isUnderRoots(location.path, realRoots, false)) {
    if (!syntacticallyInside) return { ok: false, error: outsideRoots() };
    return {
      ok: false,
      error: err(
        'PATH_NOT_ALLOWED',
        `Path resolves outside allowed roots via a link: ${inputPath}`,
        {
          hint: outsideHint,
          details: { resolved, realPath: location.path, allowedRoots },
        },
      ),
    };
  }

  const refused = protectedTarget();
  if (refused) return refused;

  if (location.exists && isDirectory(location.path)) {
    const link = escapingLinkUnder(location.path, realRoots);
    if (link !== undefined) {
      return {
        ok: false,
        error: err(
          'PATH_NOT_ALLOWED',
          `The folder holds a link that leads outside the allowed roots: ${link}`,
          {
            hint: 'opa, regal and conftest follow links inside a folder they load. Remove the link, or pass the files you mean directly.',
            details: { resolved, link, allowedRoots },
          },
        ),
      };
    }
  }

  // The syntactic path is returned, not the canonical one: on macOS the
  // system temp directory is itself a link, and tools compare and report
  // paths as the caller spelled them.
  return { ok: true, resolved };
}

/** Convenience: returns true if the path is a directory (after validation). */
export function isDirectory(path: string): boolean {
  try {
    return statSync(path).isDirectory();
  } catch {
    return false;
  }
}
