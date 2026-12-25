/**
 * Making load paths safe to hand to the `opa` binary.
 *
 * OPA's loader reads every load path as an optional `prefix:path` pair and
 * splits on the FIRST colon, mounting the document under `data.<prefix>`.
 * Every absolute Windows path begins with one:
 *
 *     opa eval -d "C:\policies\data.json" data
 *       -> {"C": {...}}      the document is at data.C, not where it belongs
 *
 * Forward slashes do not help, since `C:/policies` still has the colon, and
 * there is no escape syntax; the `\\?\` prefix is rejected outright. The only
 * spelling OPA reads correctly is a relative one, so load paths are rewritten
 * relative to a directory the child is then started in.
 *
 * Two things narrow this. Only paths OPA MOUNTS are affected: a `--input`,
 * `--signing-key` or `--capabilities` file is opened directly and works fine
 * absolute, so callers pass only their genuine load paths. And a `.rego`
 * module mounts at its own `package` whatever path it arrived by, so only data
 * documents and the directories holding them are respelled. That is why this
 * stayed invisible: policies loaded correctly and their data silently did not.
 *
 * A module is still opened by the remainder after the colon, which is a
 * root-relative path OPA resolves against the drive the child is running on.
 * That works only when the working directory is on the module's drive, which
 * on a developer machine it usually is and on a CI runner that keeps its
 * workspace and its temp directory on different drives it is not. So every
 * load path, module or not, takes part in choosing the working directory;
 * only the non-module ones are respelled.
 *
 * OPA 1.20 stopped splitting a drive-rooted or UNC path on its colon, so a
 * current binary loads the absolute spelling correctly and `OpaCli` leaves it
 * alone; its output then names files absolutely, and load paths may be on
 * several drives. The rewrite stays for an older binary reached through
 * `OPA_BINARY` or `PATH`, for one whose version is not known, and for
 * `opa exec --bundle`, which still drops the drive in 1.23.
 */
import { existsSync, statSync } from 'node:fs';
import { dirname, extname, isAbsolute, parse, relative, sep } from 'node:path';

/** The first OPA whose loader takes an absolute Windows path as it is. */
export const DRIVE_PATHS_SINCE = '1.20.0';

/** A path OPA would split: a drive letter followed by a separator. */
const DRIVE_PATH = /^[A-Za-z]:[\\/]/;

/**
 * Would loading this path by an absolute spelling put its contents in the
 * wrong place?
 *
 * A `.rego` module mounts at its own `package` whatever path it arrived by,
 * verified against OPA 1.19: an absolute `p.rego` lands at `data.p` while an
 * absolute `d.json` lands at `data.C`. Modules are therefore not respelled,
 * which also keeps the rewrite away from the temp file this server writes for
 * inline source, whose absolute path is matched afterwards to redact it from
 * output, unless they lie in a directory that is. They still count toward the
 * working directory: see `rewriteLoadPaths`.
 */
function needsRewrite(path: string): boolean {
  return extname(path).toLowerCase() !== '.rego';
}

/** Whether `path` lies below the folder `dir`; both absolute. */
export function isUnder(path: string, dir: string): boolean {
  const rel = relative(dir, path);
  return rel !== '' && !isAbsolute(rel) && rel !== '..' && !rel.startsWith(`..${sep}`);
}

export interface RewrittenArgs {
  args: string[];
  /** Working directory the child must run in, when any path was rewritten. */
  cwd?: string;
  /**
   * Set when the load paths span more than one drive, so no single working
   * directory can serve them. The caller reports this rather than loading
   * documents into the wrong place.
   */
  conflict?: { drives: string[] };
}

/** Longest directory containing every one of `paths`. */
function commonAncestor(paths: string[]): string | undefined {
  const split = paths.map((p) => p.split(/[\\/]+/));
  const first = split[0];
  if (!first) return undefined;
  const shared: string[] = [];
  for (let i = 0; i < first.length; i++) {
    const segment = first[i]!;
    // Windows compares path segments without regard to case.
    if (!split.every((parts) => parts[i]?.toLowerCase() === segment.toLowerCase())) break;
    shared.push(segment);
  }
  if (shared.length === 0) return undefined;
  const joined = shared.join(sep);
  // A drive root keeps its separator: "C:" alone is drive-relative, not root.
  return shared.length === 1 ? joined + sep : joined;
}

/**
 * Rewrite the given load paths, wherever they appear in `args`, into paths
 * relative to a common working directory.
 *
 * `loadPaths` are the arguments OPA will mount as documents. Anything else in
 * `args` is left exactly as it was, so a query, a rule name, or a file OPA
 * merely opens cannot be touched. On a platform whose absolute paths carry no
 * drive letter nothing matches and the arguments come back unchanged.
 */
export interface RewriteOptions {
  /**
   * Respell the non-module load paths relative to the working directory.
   * Off, only the working directory is chosen and every argument is returned
   * as given. That is what a caller wants when the child echoes its paths and
   * the caller matches them afterwards, as the conftest wrapper does to redact
   * the temp files it writes for inline input.
   */
  respell?: boolean;
}

export function rewriteLoadPaths(
  args: string[],
  loadPaths: readonly string[],
  options: RewriteOptions = {},
): RewrittenArgs {
  // Every drive-letter load path anchors the working directory, modules
  // included, since a module is opened relative to the child's drive even
  // though it mounts by package. Only the non-module ones are respelled.
  const anchors = [...new Set(loadPaths.filter((p) => DRIVE_PATH.test(p) && existsSync(p)))];
  if (anchors.length === 0) return { args };

  const drives = [...new Set(anchors.map((p) => parse(p).root.toLowerCase()))];
  if (drives.length > 1) return { args, conflict: { drives } };

  // The ancestor is taken over the containing directories, never the paths
  // themselves: the ancestor of a single file would be that file, and a file
  // cannot be a working directory.
  const ancestor = commonAncestor(anchors.map(dirname));
  if (ancestor === undefined || !existsSync(ancestor)) return { args };
  const cwd = usableCwd(ancestor);

  if (options.respell === false) return { args, cwd };

  // A module listed beside the folder holding it must be spelled as the
  // folder's own walk spells it, or OPA loads the file twice.
  const respelled = anchors.filter(needsRewrite);
  const targets = anchors.filter((p) => needsRewrite(p) || respelled.some((d) => isUnder(p, d)));

  const rewritten = args.map((a) => {
    if (!targets.includes(a)) return a;
    const rel = relative(cwd, a);
    // A load path that IS the working directory.
    if (rel === '') return '.';
    // Defensive: a result that is still absolute, or climbs out of the
    // working directory, would not help, so the original is kept.
    if (isAbsolute(rel) || rel.startsWith('..')) return a;
    // An absolute path never looks like a flag; a relative one can, and opa
    // would read `-data` given as a positional argument as `-d ata`.
    return rel.startsWith('-') ? `.${sep}${rel}` : rel;
  });

  return { args: rewritten, cwd };
}

export interface RelativeSpelling {
  /** The paths to pass, in the order given. */
  paths: string[];
  /** Working directory the child must run in, when the paths were respelled. */
  cwd?: string;
  /** As in `RewrittenArgs`: the paths are on more than one drive. */
  conflict?: { drives: string[] };
}

function isDirectory(path: string): boolean {
  try {
    return statSync(path).isDirectory();
  } catch {
    return false;
  }
}

/**
 * Spell absolute load paths relative to the deepest directory holding all of
 * them, for a command whose output records the spelling it was given.
 *
 * `opa build` names each module in the bundle by the path it was loaded
 * through. Handed absolute paths, it wrote the builder's directory layout,
 * home directory and user name into the archive, where they become the policy
 * ids on every server that loads it, and two machines built different archives
 * from the same files. Each path is anchored at the folder holding it, so a
 * lone folder goes by its own name from its parent, as `opa sign` and the
 * verify path already pass one. Passed as `.` instead, a folder matched an
 * ignore pattern of `.*`, which then dropped every file, and OPA 1.22 did
 * not find the signature of a signed folder loaded that way.
 *
 * Every path is respelled or none is: a relative path would resolve against
 * the new working directory. Paths that do not exist, UNC paths, and a path
 * that would have to climb out of the working directory leave the paths as
 * given.
 */
export function spellRelativeToCommonDirectory(paths: readonly string[]): RelativeSpelling {
  const unchanged = { paths: [...paths] };
  if (paths.length === 0) return unchanged;
  if (!paths.every((p) => isAbsolute(p) && existsSync(p))) return unchanged;
  if (paths.some((p) => p.startsWith('\\') || p.startsWith('//'))) return unchanged;

  const drives = [...new Set(paths.map((p) => parse(p).root.toLowerCase()))];
  if (drives.length > 1) return { ...unchanged, conflict: { drives } };

  const ancestor = commonAncestor(paths.map((p) => dirname(p)));
  if (ancestor === undefined || !isDirectory(ancestor)) return unchanged;
  const cwd = usableCwd(ancestor);

  const spelled: string[] = [];
  for (const p of paths) {
    const rel = relative(cwd, p);
    // A case-insensitive ancestor on a case-sensitive file system can leave
    // a path outside it; the absolute spelling is still correct there.
    if (isAbsolute(rel) || rel.startsWith('..')) return unchanged;
    spelled.push(rel === '' ? '.' : rel);
  }
  return { paths: spelled, cwd };
}

/**
 * Windows refuses a working directory of 259 characters or more: the child
 * never starts, and Node reports that as ENOENT, which reads as a missing
 * binary. Measured: 258 works, 259 does not.
 */
const MAX_WINDOWS_CWD = 258;

/**
 * `dir`, or on Windows its nearest ancestor short enough to run a child in.
 * A path given relative to the result is longer but still opens: the limit
 * is on the working directory, not on the paths the child is handed.
 */
export function usableCwd(dir: string): string {
  if (process.platform !== 'win32') return dir;
  let current = dir;
  while (current.length > MAX_WINDOWS_CWD) {
    const parent = dirname(current);
    if (parent === current) break;
    current = parent;
  }
  return current;
}
