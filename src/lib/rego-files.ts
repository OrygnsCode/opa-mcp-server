/**
 * Finding `.rego` modules under the paths a caller gave, the way `opa` loads
 * them: a file is taken as is, a directory is walked recursively. Symbolic
 * links are not followed, so a walk stays inside the validated root.
 */
import { readdir, realpath, stat } from 'node:fs/promises';
import { basename, extname, join } from 'node:path';

import { isIgnored } from './go-pattern.js';

export async function findRegoFiles(root: string): Promise<string[]> {
  const files: string[] = [];
  const entries = await readdir(root, { withFileTypes: true });
  for (const entry of entries) {
    const full = join(root, entry.name);
    if (entry.isDirectory()) {
      files.push(...(await findRegoFiles(full)));
    } else if (entry.isFile() && extname(entry.name) === '.rego') {
      files.push(full);
    }
  }
  return files;
}

/** Every `.rego` module named by `paths`, directories expanded. */
export async function expandRegoPaths(paths: readonly string[]): Promise<string[]> {
  const files: string[] = [];
  for (const path of paths) {
    const info = await stat(path);
    if (info.isDirectory()) files.push(...(await findRegoFiles(path)));
    else if (extname(path) === '.rego') files.push(path);
  }
  return files;
}

/**
 * Every `.rego` module `opa` would load from `paths`, links followed as it
 * follows them. For checks that must see at least what opa sees; validatePaths
 * has made sure no link in a folder leads outside the allowed roots.
 */
export const loadedRegoPaths = (paths: readonly string[]): Promise<string[]> =>
  loadedPaths(paths, (name) => extname(name) === '.rego');

/** The same for the bundle archives, which it loads from any folder. */
export const loadedArchives = (
  paths: readonly string[],
  ignore: readonly string[] = [],
): Promise<string[]> => loadedPaths(paths, (name) => name.endsWith('.tar.gz'), ignore);

/** `ignore`: patterns of names to leave out below the paths, as `opa --ignore` takes them. */
async function loadedPaths(
  paths: readonly string[],
  wanted: (name: string) => boolean,
  ignore: readonly string[] = [],
): Promise<string[]> {
  const files: string[] = [];
  const seen = new Set<string>();
  const visit = async (path: string): Promise<void> => {
    const info = await stat(path).catch(() => undefined);
    if (info === undefined) return;
    if (!info.isDirectory()) {
      if (wanted(basename(path))) files.push(path);
      return;
    }
    const real = await realpath(path).catch(() => path);
    if (seen.has(real)) return;
    seen.add(real);
    for (const name of await readdir(path)) {
      if (!isIgnored(name, ignore)) await visit(join(path, name));
    }
  };
  for (const path of paths) await visit(path);
  return files;
}

/**
 * The package a module declares, read from its text without parsing, as a
 * `data.`-rooted dotted path; undefined when the declaration is not a plain
 * dotted name. Lets a caller skip parsing modules that cannot hold a rule.
 */
export function declaredPackage(source: string): string | undefined {
  const m = /^\s*package\s+([A-Za-z_][\w]*(?:\.[A-Za-z_][\w]*)*)\s*(?:#.*)?$/m.exec(source);
  return m ? `data.${m[1]}` : undefined;
}
