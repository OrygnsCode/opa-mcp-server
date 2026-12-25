/**
 * Finding the test roots of a folder tree, for `rego_test_multiroot`.
 *
 * Every folder that directly holds a test is a root, run on its own, since the
 * policies of one repository often declare packages that cannot be loaded
 * together. `opa test <folder>` loads everything below the folder, so two
 * things need care. A root above another one leaves it out with `--ignore`.
 * And tests kept apart from their policy, in `authz/tests` or beside it, are
 * run with the policy: the root moves up to a folder above it that declares
 * what the tests refer to, or takes in one beside it. A data file in a folder
 * above, which `opa test` on the whole tree would load, is taken in when it has
 * a name they refer to.
 *
 * Between them the roots run every test below the scanned folder. Folders that
 * hold tests and were not run are named.
 */
import { readdir, readFile, realpath, stat } from 'node:fs/promises';
import { basename, join, sep } from 'node:path';

import { isPlainObject } from '../../lib/json-paths.js';
import { dataQuerySegments, dataRef } from '../../lib/loaded-rules.js';
import { answers, needsOf, regoFacts, type Need, type RegoFacts } from '../../lib/rego-facts.js';
import { tryParseJson } from '../../lib/tool-helpers.js';

export interface TestRoot {
  path: string;
  /** Folders holding packages its tests refer to, and data files above it, loaded with it. */
  include: string[];
  /** Folder names left out of it, as `--ignore` patterns. */
  ignore: string[];
  /**
   * What its tests and their policy refer to that nothing in the tree
   * declares, when no data file is loaded that might hold it.
   */
  undeclared?: string[];
  /** A data file elsewhere that would answer one of those if the whole tree were loaded. */
  heldBy?: string;
}

export interface Discovery {
  roots: TestRoot[];
  /** Folders that hold tests and are in no root. */
  notRun: string[];
}

export interface DiscoveryOptions {
  maxDepth: number;
  ignorePatterns: readonly string[];
  /** Loaded with every root, so what they declare is there, and never roots. */
  sharedPaths: readonly string[];
}

interface Folder {
  path: string;
  name: string;
  parent: Folder | undefined;
  children: Folder[];
  /** The `.rego` files directly in it, by name. */
  modules: Array<{ file: string; facts: RegoFacts }>;
  holdsTests: boolean;
  /** The JSON and YAML files directly in it. */
  dataFiles: string[];
}

interface Entry {
  name: string;
  isFile(): boolean;
  isDirectory(): boolean;
  isSymbolicLink(): boolean;
}

/** Folders of tools and dependencies, besides those whose name starts with a dot. */
const TOOL_FOLDERS = new Set(['node_modules', '__pycache__']);

/** Entries looked at below a folder that is not run, to see whether it holds tests. */
const MAX_ENTRIES_SEARCHED = 200_000;

function matchesPattern(name: string, patterns: readonly string[]): boolean {
  return patterns.some((p) => {
    if (p === name) return true;
    if (!p.includes('*')) return false;
    const escaped = p.replace(/[.+^${}()|[\]\\?]/g, '\\$&').replace(/\*/g, '[^/\\\\]*');
    return new RegExp(`^${escaped}$`).test(name);
  });
}

async function entriesOf(path: string): Promise<Entry[]> {
  const entries = await readdir(path, { withFileTypes: true }).catch(() => []);
  return entries.sort((a, b) => (a.name < b.name ? -1 : 1));
}

async function factsOf(path: string): Promise<RegoFacts> {
  return regoFacts(await readFile(path, 'utf8').catch(() => ''));
}

/** Whether a folder that will not be run holds a test at any depth. */
async function holdsTestsBelow(path: string): Promise<boolean> {
  // git keeps no file under its own name there, and often a great many.
  if (basename(path) === '.git') return false;
  let left = MAX_ENTRIES_SEARCHED;
  const queue = [path];
  for (let dir = queue.pop(); dir !== undefined; dir = queue.pop()) {
    for (const entry of await entriesOf(dir)) {
      if (left-- <= 0) return false;
      const full = join(dir, entry.name);
      if (entry.isDirectory()) queue.push(full);
      else if (entry.isFile() && entry.name.endsWith('.rego') && (await factsOf(full)).tests) {
        return true;
      }
    }
  }
  return false;
}

class Scan {
  readonly folders: Folder[] = [];
  /** Tool folders, which are not run and are left out of the root around them. */
  readonly passedOver: Array<{ in: Folder; name: string }> = [];
  /**
   * Folders that were not walked and hold tests. A root around one runs them
   * unless it is a tool folder.
   */
  readonly unread: Array<{ in: Folder; path: string; tool: boolean }> = [];

  constructor(
    private readonly realRoot: string,
    private readonly options: DiscoveryOptions,
  ) {}

  async walk(path: string, depth: number, parent: Folder | undefined): Promise<void> {
    const { sharedPaths, ignorePatterns, maxDepth } = this.options;
    if (sharedPaths.some((shared) => path === shared || path.startsWith(shared + sep))) return;

    const folder: Folder = {
      path,
      name: basename(path),
      parent,
      children: [],
      modules: [],
      holdsTests: false,
      dataFiles: [],
    };
    this.folders.push(folder);
    parent?.children.push(folder);

    for (const entry of await entriesOf(path)) {
      // First of all: a link by such a name was not checked, and may lead
      // out of the allowed roots.
      if (matchesPattern(entry.name, ignorePatterns)) continue;
      const full = join(path, entry.name);
      let isFolder = entry.isDirectory();
      let isFile = entry.isFile();
      if (entry.isSymbolicLink()) {
        // opa follows links, and the folder was checked to hold none that
        // leads out of the allowed roots. One back into the scanned folder
        // leads to what is walked in its own place.
        const target = await realpath(full).catch(() => undefined);
        const info = await stat(full).catch(() => undefined);
        if (target === undefined || info === undefined) continue;
        isFile = info.isFile();
        isFolder = info.isDirectory();
        if (isFolder) {
          const inside = target === this.realRoot || target.startsWith(this.realRoot + sep);
          if (!inside && (await holdsTestsBelow(full))) {
            this.unread.push({ in: folder, path: full, tool: false });
          }
          continue;
        }
      }
      if (isFile && entry.name.endsWith('.rego')) {
        const facts = await factsOf(full);
        folder.modules.push({ file: entry.name, facts });
        if (facts.tests) folder.holdsTests = true;
      }
      if (isFile && /\.(?:json|ya?ml)$/.test(entry.name)) folder.dataFiles.push(full);
      if (!isFolder) continue;
      const tool = entry.name.startsWith('.') || TOOL_FOLDERS.has(entry.name);
      if (tool) this.passedOver.push({ in: folder, name: entry.name });
      if (!tool && depth < maxDepth) await this.walk(full, depth + 1, folder);
      else if (await holdsTestsBelow(full)) this.unread.push({ in: folder, path: full, tool });
    }
  }
}

/** A folder and everything below it, without the folders in `except` and theirs. */
function treeOf(folder: Folder, except: ReadonlySet<Folder> = new Set()): Folder[] {
  if (except.has(folder)) return [];
  return [folder, ...folder.children.flatMap((child) => treeOf(child, except))];
}

/** A folder and those above it, nearest first. */
function lineage(folder: Folder | undefined): Folder[] {
  return folder === undefined ? [] : [folder, ...lineage(folder.parent)];
}

/** How many of the folders above it `a` shares with `b`, itself included. */
function kinship(a: Folder, b: Folder): number {
  const above = new Set(lineage(b));
  return lineage(a).filter((f) => above.has(f)).length;
}

/** What one test folder is run as. */
interface Plan {
  folder: Folder;
  /** The folder given to opa: the test folder, or the one above it holding the policy. */
  base: Folder;
  /** Folders whose modules the tests depend on. */
  needed: Set<Folder>;
  include: Folder[];
  /** Test folders below what is loaded that are left out by name. */
  leftOut: Set<Folder>;
  /** References no module of the tree answers. */
  unanswered: Set<string>;
}

/** The folders that answer a need best, over the whole tree. */
type Providers = (need: Need) => { score: number; folders: Folder[] };

function providersIn(folders: readonly Folder[]): Providers {
  const known = new Map<string, ReturnType<Providers>>();
  return (need) => {
    const key = JSON.stringify(need);
    let found = known.get(key);
    if (found === undefined) {
      const scored = folders.map((f) => ({ f, score: folderAnswers(need, f) }));
      const score = Math.max(0, ...scored.map((s) => s.score));
      const best = score === 0 ? [] : scored.filter((s) => s.score === score).map((s) => s.f);
      found = { score, folders: best };
      known.set(key, found);
    }
    return found;
  };
}

const folderAnswers = (need: Need, folder: Folder): number =>
  Math.max(0, ...folder.modules.map((m) => answers(need, m.facts)));

function plan(
  folder: Folder,
  testFolders: ReadonlySet<Folder>,
  shared: readonly RegoFacts[],
  providers: Providers,
): Plan {
  const others = new Set([...testFolders].filter((f) => f !== folder));
  const needed = new Set(treeOf(folder, others));
  const unanswered = new Set<string>();

  // Follow references from the tests to the modules they need, and on from
  // those. A set grows while it is iterated, so each addition is visited too.
  for (const from of needed) {
    for (const module of from.modules) {
      for (const need of needsOf(module.facts, module.file)) {
        const best = providers(need);
        const answered = (score: number): boolean => score > 0 && score >= best.score;
        if (shared.some((facts) => answered(answers(need, facts)))) continue;
        if ([...needed].some((f) => answered(folderAnswers(need, f)))) continue;
        if (best.score === 0) {
          if (!need.ownPackage) unanswered.add(dataRef(need.path));
          continue;
        }
        // The nearest of several; in a tie all of them, as opa would load
        // them for the folder above.
        const nearest = Math.max(...best.folders.map((f) => kinship(f, folder)));
        for (const f of best.folders) if (kinship(f, folder) === nearest) needed.add(f);
      }
    }
  }

  const above = lineage(folder);
  const base = above.filter((f) => needed.has(f)).at(-1) ?? folder;
  const outside = [...needed].filter((f) => !lineage(f).includes(base));
  const include = outside.filter((f) => !lineage(f.parent).some((p) => outside.includes(p)));

  // `--ignore` takes a name, not a path, and drops every folder of that name.
  // One that would take something else with it stays in: its tests are then
  // run here as well, and counted once.
  const loadedFrom = [base, ...include];
  const loaded = loadedFrom.flatMap((f) => treeOf(f));
  const kept = new Set([...needed].flatMap(lineage));
  const leftOut = new Set(loaded.filter((f) => testFolders.has(f) && !kept.has(f)));
  for (;;) {
    const stays = loaded.filter(
      (f) => !loadedFrom.includes(f) && !lineage(f).some((g) => leftOut.has(g)),
    );
    const names = new Set(stays.map((f) => f.name));
    const clashing = [...leftOut].filter((f) => names.has(f.name));
    if (clashing.length === 0) break;
    // One that stays in after all may hold a folder of another's name.
    for (const f of clashing) leftOut.delete(f);
  }
  return { folder, base, needed, include, leftOut, unanswered };
}

/** The names a data file defines at its top, as far as a look at its text tells. */
async function namesIn(file: string): Promise<Set<string>> {
  const text = await readFile(file, 'utf8').catch(() => '');
  if (file.endsWith('.json')) {
    const document = tryParseJson<unknown>(text);
    return new Set(isPlainObject(document) ? Object.keys(document) : []);
  }
  return new Set(
    [...text.matchAll(/^(["']?)([^\s"'#:{}[\],-][^"':]*)\1[ \t]*:(?:\s|$)/gm)].map((m) => m[2]!),
  );
}

/**
 * The data files above a root that define what it refers to and nothing
 * declares. One given to opa by its own path is mounted at `data`, as it is for
 * `opa test` on the folder it lies in.
 */
async function dataAbove(base: Folder, unanswered: Set<string>): Promise<string[]> {
  const files: string[] = [];
  for (const folder of lineage(base.parent)) {
    for (const file of folder.dataFiles) {
      const names = await namesIn(file);
      const answered = [...unanswered].filter((ref) =>
        names.has(dataQuerySegments(ref)?.[0] ?? ''),
      );
      if (answered.length === 0) continue;
      files.push(file);
      for (const ref of answered) unanswered.delete(ref);
    }
  }
  return files;
}

/** A data file whose folders spell the start of a reference: `conf/limits.yaml` for `data.conf.max`. */
function dataNamedLike(refs: Iterable<string>, folders: readonly Folder[]): string | undefined {
  for (const ref of refs) {
    const wanted = dataQuerySegments(ref) ?? [];
    for (const folder of folders) {
      const names = lineage(folder)
        .slice(0, -1)
        .map((f) => f.name)
        .reverse();
      const matches = names.length > 0 && names.every((name, i) => name === wanted[i]);
      if (matches && folder.dataFiles.length > 0) return folder.dataFiles[0];
    }
  }
  return undefined;
}

/** Escape a name for the shell pattern `--ignore` takes, which knows no backslash on Windows. */
const asPattern = (name: string): string => name.replace(/[[*?]/g, '[$&]');

export async function discoverTestRoots(
  scanDir: string,
  options: DiscoveryOptions,
): Promise<Discovery> {
  const scan = new Scan(await realpath(scanDir).catch(() => scanDir), options);
  await scan.walk(scanDir, 0, undefined);

  const shared: RegoFacts[] = [];
  for (const path of options.sharedPaths) shared.push(...(await modulesUnder(path)));

  const testFolders = new Set(scan.folders.filter((f) => f.holdsTests));
  const providers = providersIn(scan.folders);
  const plans = [...testFolders].map((f) => {
    const p = plan(f, testFolders, shared, providers);
    const run = new Set(treeOf(p.base, p.leftOut));
    return {
      ...p,
      run,
      loaded: new Set([...run, ...p.include.flatMap((i) => treeOf(i, p.leftOut))]),
    };
  });

  // A folder whose tests already run, with all they need, in the root of
  // another is not run again. The widest roots are taken first.
  const picked = new Set<(typeof plans)[number]>();
  for (const p of [...plans].sort((a, b) => b.run.size - a.run.size)) {
    const covered = [...picked].some(
      (q) => q.run.has(p.folder) && [...p.needed].every((f) => q.loaded.has(f)),
    );
    if (!covered) picked.add(p);
  }

  const roots: TestRoot[] = [];
  for (const p of plans.filter((plan) => picked.has(plan))) {
    // With data of its own, the root may well hold what no module declares.
    const isOpen = p.unanswered.size > 0 && ![...p.loaded].some((f) => f.dataFiles.length > 0);
    const above = isOpen ? await dataAbove(p.base, p.unanswered) : [];
    const heldBy = isOpen ? dataNamedLike(p.unanswered, scan.folders) : undefined;
    roots.push({
      path: p.base.path,
      include: [...p.include.map((f) => f.path), ...above],
      ignore: [
        ...new Set([
          ...[...p.leftOut].map((f) => f.name),
          ...scan.passedOver.filter((o) => p.loaded.has(o.in)).map((o) => o.name),
        ]),
      ].map(asPattern),
      ...(isOpen && p.unanswered.size > 0 ? { undeclared: [...p.unanswered] } : {}),
      ...(heldBy === undefined ? {} : { heldBy }),
    });
  }
  const notRun = scan.unread
    .filter((u) => u.tool || ![...picked].some((p) => p.run.has(u.in)))
    .map((u) => u.path);
  return { roots, notRun };
}

async function modulesUnder(path: string): Promise<RegoFacts[]> {
  if (path.endsWith('.rego')) return [await factsOf(path)];
  const facts: RegoFacts[] = [];
  for (const entry of await entriesOf(path)) {
    const full = join(path, entry.name);
    if (entry.isDirectory()) facts.push(...(await modulesUnder(full)));
    else if (entry.isFile() && entry.name.endsWith('.rego')) facts.push(await factsOf(full));
  }
  return facts;
}
