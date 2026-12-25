/**
 * Policy modules as syntax trees, from inline source or from files and
 * folders, for the tools that read a policy without evaluating it.
 */
import { stat } from 'node:fs/promises';
import { basename, relative } from 'node:path';

import type { OpaCli } from './opa-cli.js';
import { err } from './errors.js';
import { mapLimit } from './map-limit.js';
import { findRegoFiles } from './rego-files.js';
import { parseAstExact, type AstRuleHead, type AstTerm } from './rego-names.js';
import { mapSubprocessFailure } from './tool-helpers.js';
import type { ToolEnvelope } from '../types.js';

export interface AstLocation {
  row?: number;
  col?: number;
  /** The node's source text, base64. */
  text?: string;
}

export interface AstExpr {
  /**
   * One term, a call as `[operator, ...operands]`, or an object for `some`,
   * `every` and the `not`, `and` and `or` of rego.v2.
   */
  terms?: unknown;
  negated?: boolean;
  with?: Array<{ target?: AstTerm; value?: AstTerm }>;
  location?: AstLocation;
}

export interface AstAnnotations {
  scope?: string;
  title?: string;
  description?: string;
  entrypoint?: boolean;
  [key: string]: unknown;
}

export interface AstRule {
  head?: AstRuleHead;
  body?: AstExpr[];
  default?: boolean;
  else?: AstRule;
  location?: AstLocation;
  annotations?: AstAnnotations | AstAnnotations[];
}

export interface AstModule {
  package?: { path?: AstTerm[] };
  imports?: Array<{ path?: AstTerm; alias?: string }>;
  rules?: AstRule[];
  annotations?: AstAnnotations[];
}

export interface PolicyModule {
  /** The file relative to the folder it was found under, or `<inline>`. */
  file: string;
  ast: AstModule;
  /** What `opa parse` printed, for a caller that reads it its own way. */
  json: string;
  /** Absolute path; absent for inline source. */
  path?: string;
}

export interface LoadedModules {
  modules: PolicyModule[];
  /** Files `opa parse` refused, with what it said. */
  unparsed: Array<{ file: string; error: string }>;
}

export interface ModuleSource {
  source?: string;
  /** Validated files and folders; a folder is searched for `.rego` files. */
  paths?: readonly string[];
  v0Compatible?: boolean;
  /** Ask for the line and source text of each node. */
  locations?: boolean;
}

/**
 * Name files of one name by as much of their folders as tells them apart:
 * `a/policy.rego` and `b/policy.rego`.
 */
function tellApart(files: Array<{ path: string; file: string }>): void {
  const byName = new Map<string, Array<{ path: string; file: string }>>();
  for (const f of files) byName.set(f.file, [...(byName.get(f.file) ?? []), f]);
  for (const same of byName.values()) {
    if (same.length < 2) continue;
    const parts = same.map((f) => f.path.split(/[\\/]/));
    const most = Math.max(...parts.map((p) => p.length));
    let n = 2;
    const named = (): string[] => parts.map((p) => p.slice(-n).join('/'));
    while (n < most && new Set(named()).size < same.length) n++;
    same.forEach((f, i) => (f.file = named()[i]!));
  }
}

/** What a location in inline source is called, as in every other tool. */
const INLINE_FILE = '<inline>';

/**
 * Parse every module, or return the failure that ends the call: a missing
 * binary, a timeout, a cancelled call. A file that does not parse is listed
 * in `unparsed`; whether that is fatal is the caller's to say.
 */
export async function loadModules(
  opa: OpaCli,
  input: ModuleSource,
  signal?: AbortSignal,
): Promise<{ ok: true; loaded: LoadedModules } | { ok: false; error: ToolEnvelope<never> }> {
  const { v0Compatible, locations } = input;
  if (input.source !== undefined) {
    const result = await opa.parse(
      { source: input.source, v0Compatible, includeLocations: locations },
      signal,
    );
    const failure = mapSubprocessFailure(result, 'opa');
    if (failure) return { ok: false, error: failure };
    if (result.exitCode !== 0) {
      const error = result.stderr.trim();
      return { ok: true, loaded: { modules: [], unparsed: [{ file: INLINE_FILE, error }] } };
    }
    const ast = parseAstExact<AstModule>(result.stdout);
    if (ast === undefined) {
      return { ok: false, error: err('UNKNOWN_ERROR', 'opa parse produced no parseable JSON.') };
    }
    const modules = [{ file: INLINE_FILE, ast, json: result.stdout }];
    return { ok: true, loaded: { modules, unparsed: [] } };
  }

  const files: Array<{ path: string; file: string }> = [];
  for (const p of input.paths ?? []) {
    if ((await stat(p)).isDirectory()) {
      for (const f of await findRegoFiles(p)) files.push({ path: f, file: relative(p, f) });
    } else {
      files.push({ path: p, file: basename(p) });
    }
  }
  tellApart(files);

  const args = [
    'parse',
    '--format=json',
    ...(locations ? ['--json-include', 'locations,-comments'] : []),
    ...(v0Compatible ? ['--v0-compatible'] : []),
  ];
  let failure: ToolEnvelope<never> | undefined;
  type Parsed = PolicyModule | { file: string; error: string } | undefined;
  const parsed = await mapLimit(files, async ({ path, file }): Promise<Parsed> => {
    // `opa parse` takes one file. Once one run is lost, the rest would be too.
    if (failure !== undefined) return undefined;
    const result = await opa.run([...args, path], undefined, signal);
    failure ??= mapSubprocessFailure(result, 'opa');
    const ast = result.exitCode === 0 ? parseAstExact<AstModule>(result.stdout) : undefined;
    if (ast === undefined) return { file, error: result.stderr.trim() };
    return { file, path, ast, json: result.stdout };
  });
  if (failure !== undefined) return { ok: false, error: failure };

  const loaded: LoadedModules = { modules: [], unparsed: [] };
  for (const entry of parsed) {
    if (entry === undefined) continue;
    if ('ast' in entry) loaded.modules.push(entry);
    else loaded.unparsed.push(entry);
  }
  return { ok: true, loaded };
}

/** The names of a module's package below `data`; empty when one is not a plain name. */
export function packagePath(module: AstModule): string[] {
  const names = (module.package?.path ?? []).slice(1).map((p) => p.value);
  return names.every((n): n is string => typeof n === 'string' && n !== '') ? names : [];
}

/** A node's own source text, on one line. */
export function sourceText(location: AstLocation | undefined): string | undefined {
  if (location?.text === undefined) return undefined;
  return Buffer.from(location.text, 'base64').toString('utf8').replace(/\s+/g, ' ').trim();
}
