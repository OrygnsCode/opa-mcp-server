/**
 * The Regal project a file belongs to: where its configuration is, and which
 * files that configuration leaves out.
 *
 * Regal reads the ignore patterns of a project relative to its root, but only
 * when it is given relative paths, or when the root holds a `.regal` folder.
 * With `.regal.yaml` and absolute paths a pattern such as `policy/gen/**`
 * matches nothing. So Regal runs in the root, on paths relative to it.
 */
import { readFile } from 'node:fs/promises';
import { existsSync, readdirSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';

import type { OpaCli } from './opa-cli.js';
import { tryParseJson } from './tool-helpers.js';

export interface RegalProject {
  /** The folder that holds `.regal/` or `.regal.yaml`. */
  root: string;
  /** Absent when `.regal/` holds custom rules only. */
  configFile?: string;
}

const isDir = (p: string): boolean => {
  try {
    return statSync(p).isDirectory();
  } catch {
    return false;
  }
};

const isFile = (p: string): boolean => {
  try {
    return statSync(p).isFile();
  } catch {
    return false;
  }
};

/** The nearest folder at or above `path` with a Regal configuration, as Regal looks for it. */
export function findRegalProject(path: string): RegalProject | undefined {
  for (let dir = isDir(path) ? path : dirname(path); ; dir = dirname(dir)) {
    if (isDir(join(dir, '.regal'))) {
      const configFile = join(dir, '.regal', 'config.yaml');
      return { root: dir, ...(isFile(configFile) ? { configFile } : {}) };
    }
    if (isFile(join(dir, '.regal.yaml')))
      return { root: dir, configFile: join(dir, '.regal.yaml') };
    if (dirname(dir) === dir) return undefined;
  }
}

/**
 * The configuration files Regal may read for a target: those of the nearest
 * folder at or above it that has any. `regal lint` stops at a `.regal` without
 * one; `regal fix` goes on up.
 */
export function configFilesFor(path: string, command: 'lint' | 'fix'): string[] {
  for (let dir = isDir(path) ? path : dirname(path); ; dir = dirname(dir)) {
    const found = [join(dir, '.regal', 'config.yaml'), join(dir, '.regal.yaml')].filter(isFile);
    if (found.length > 0) return found;
    if (command === 'lint' && isDir(join(dir, '.regal'))) return [];
    if (dirname(dir) === dir) return [];
  }
}

/** A folder of the project's own Regal rules at or above `path`, when it holds any. */
export function projectRules(path: string): string | undefined {
  for (let dir = path; ; dir = dirname(dir)) {
    const rules = join(dir, '.regal', 'rules');
    if (isDir(rules) && readdirSync(rules).length > 0) return rules;
    if (dirname(dir) === dir) return undefined;
  }
}

/** The configuration Regal applies: the one named, the project's, or the user's own. */
export function effectiveConfig(
  project: RegalProject | undefined,
  configFile: string | undefined,
): string | undefined {
  if (configFile !== undefined) return configFile;
  if (project?.configFile !== undefined) return project.configFile;
  const global = join(homedir(), '.config', 'regal', 'config.yaml');
  return existsSync(global) ? global : undefined;
}

/** Is `path` the folder `dir` or something below it? */
export function isWithin(dir: string, path: string): boolean {
  const rel = relative(dir, path);
  return rel === '' || (rel !== '..' && !rel.startsWith(`..${sep}`) && !isAbsolute(rel));
}

/**
 * Targets that one Regal run can serve: those of one project, or of one
 * folder when there is none. Regal takes a single configuration per run, and
 * for a file with no project it takes the file's own folder as the root.
 * A target inside another one is dropped.
 */
export function groupByProject(paths: readonly string[]): string[][] {
  const unique = [...new Set(paths)];
  const outermost = unique.filter((p) => !unique.some((q) => q !== p && isWithin(q, p)));
  const groups = new Map<string, string[]>();
  for (const path of outermost) {
    const key = findRegalProject(path)?.root ?? (isDir(path) ? path : dirname(path));
    groups.set(key, [...(groups.get(key) ?? []), path]);
  }
  return [...groups.values()];
}

/** A `--ignore-files` pattern for exactly one file, given the folder Regal's paths start from. */
export function ignorePatternFor(file: string, base: string | undefined): string {
  const literal = (p: string) => p.replace(/[\\*?[\]{}]/g, '\\$&');
  // A leading slash anchors the pattern at the root; without one, a bare file
  // name matches in every folder.
  const name = literal(ignoreName(file, base));
  return base !== undefined && isWithin(base, file) ? `/${name}` : `**/${name}`;
}

/** The name Regal matches ignore patterns against. */
export function ignoreName(file: string, base: string | undefined): string {
  const name = base !== undefined && isWithin(base, file) ? relative(base, file) : resolve(file);
  return name.replace(/\\/g, '/').replace(/^\/+/, '');
}

// Regal expands an ignore pattern the way .gitignore does and matches it with
// the glob library OPA's own glob.match uses, so OPA gives the same answer.
const IGNORE_POLICY = `package orygn

import rego.v1

default project := []

project := yaml.unmarshal(input.config).ignore.files

patterns := array.concat([p | some p in project], input.extra)

anchored(p) := trim_prefix(p, "/") if contains(substring(p, 0, count(p) - 1), "/")

anchored(p) := concat("", ["**/", p]) if not contains(substring(p, 0, count(p) - 1), "/")

globs contains q if {
	some p in patterns
	p != ""
	some a in {anchored(p), trim_prefix(anchored(p), "**/")}
	some q in expand(a)
}

expand(p) := {concat("", [p, "**"])} if endswith(p, "/")

expand(p) := {p, concat("", [p, "/**"])} if {
	not endswith(p, "/")
	not endswith(p, "**")
	not endswith(p, ".rego")
}

expand(p) := {p} if endswith(p, "**")

expand(p) := {p} if endswith(p, ".rego")

ignored contains f if {
	some f in input.files
	some q in globs
	glob.match(replace(q, "/**/", "/{**/,}"), ["/"], f)
}

result := {
	"readable": yaml.is_valid(input.config),
	"project": [p | some p in project],
	"ignored": ignored,
}
`;

export interface IgnoreAnswer {
  /** The project's own `ignore.files`. */
  project: string[];
  /** Those of the names asked about that a pattern leaves out. */
  ignored: Set<string>;
}

/**
 * The ignore list of a Regal configuration, and which of `files` (named by
 * ignoreName) it leaves out together with the `extra` patterns.
 * Read by OPA, since the configuration is YAML. Undefined when it cannot be
 * read, which includes a missing `opa`.
 */
export async function regalIgnores(
  opa: OpaCli,
  configFile: string | undefined,
  options: { extra?: readonly string[]; files?: readonly string[] } = {},
  signal?: AbortSignal,
): Promise<IgnoreAnswer | undefined> {
  const { extra = [], files = [] } = options;
  let config = '';
  if (configFile !== undefined) {
    try {
      config = await readFile(configFile, 'utf8');
    } catch (e) {
      // A folder by that name configures nothing.
      if ((e as NodeJS.ErrnoException).code !== 'EISDIR') return undefined;
    }
  }
  if (config.trim() === '' && (extra.length === 0 || files.length === 0)) {
    return { project: [], ignored: new Set() };
  }
  const run = await opa.eval(
    {
      source: IGNORE_POLICY,
      query: 'data.orygn.result',
      input: { config, extra, files },
    },
    signal,
  );
  if (run.exitCode !== 0) return undefined;
  const value = tryParseJson<{
    result?: Array<{
      expressions?: Array<{
        value?: { readable: boolean; project: string[]; ignored: string[] };
      }>;
    }>;
  }>(run.stdout)?.result?.[0]?.expressions?.[0]?.value;
  if (value?.readable !== true) return undefined;
  return { project: value.project, ignored: new Set(value.ignored) };
}

/** YAML may be UTF-16, which its byte order mark says. */
function decoded(bytes: Buffer): string {
  const mark = bytes.subarray(0, 2).toString('hex');
  const encoding = mark === 'fffe' ? 'utf-16le' : mark === 'feff' ? 'utf-16be' : 'utf-8';
  return new TextDecoder(encoding).decode(bytes);
}

/** Where a Regal configuration has the capabilities come from. */
export interface CapabilitiesSource {
  url?: unknown;
  /** Relative to the folder Regal runs in. */
  file?: unknown;
}

/**
 * `capabilities.from` of a Regal configuration, which Regal fetches or opens
 * before it reads a policy. Undefined when there is none, and null when the
 * configuration cannot be read.
 */
export async function regalCapabilitiesSource(
  opa: OpaCli,
  configFile: string,
  signal?: AbortSignal,
): Promise<CapabilitiesSource | undefined | null> {
  const text = decoded(await readFile(configFile).catch(() => Buffer.alloc(0)));
  // Escapes and anchors can spell the key; neither stands in one without `\` or `*`.
  if (!/from|\\|\*/.test(text)) return undefined;
  const run = await opa.eval({ query: 'x := yaml.unmarshal(input.text)', input: { text } }, signal);
  const document = tryParseJson<{ result?: Array<{ bindings?: { x?: unknown } }> }>(run.stdout)
    ?.result?.[0]?.bindings?.x;
  if (run.exitCode !== 0 || document === undefined) return null;
  const { capabilities } = (document ?? {}) as { capabilities?: { from?: unknown } };
  const from = capabilities?.from;
  return typeof from === 'object' && from !== null ? from : undefined;
}
