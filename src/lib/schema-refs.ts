/**
 * Keeping opa from following a schema's `$ref` out of the allowed folders.
 *
 * To type-check against a schema opa compiles it, and that follows every
 * `$ref`: a `file:` one opens any file the process can read, any other scheme
 * makes a request. The schema need not come from the caller, since a policy
 * carries its own in `# METADATA` / `schemas:` annotations. The errors then
 * name the property names of the file opened.
 *
 * Requests are stopped by opa itself, through a capabilities file whose
 * `allow_net` is empty. It has no such setting for files, so every schema opa
 * would compile is read here first and its `file:` refs are resolved, through
 * the files they lead to. A ref this module cannot resolve exactly as opa
 * would is refused rather than guessed at.
 */
import { lstat, readdir, readFile, stat } from 'node:fs/promises';
import { join, posix } from 'node:path';

import type { Config } from '../config.js';
import type { ToolEnvelope } from '../types.js';
import { loadCapabilities, withCapabilitiesFile } from './capabilities.js';
import { err } from './errors.js';
import { mapLimit } from './map-limit.js';
import type { OpaCli } from './opa-cli.js';
import { opaErrorLine } from './opa-message.js';
import { loadedArchives, loadedRegoPaths } from './rego-files.js';
import { isDirectory } from './security.js';
import { mapSubprocessFailure, tryParseJson, validatePaths } from './tool-helpers.js';

/** Everything one opa call takes schemas from. */
export interface SchemaSources {
  /** A schema given inline. */
  schema?: unknown;
  /** A schema file, or a folder of them, already validated. */
  schemaPath?: string;
  /** An inline policy, whose annotations may hold schemas. */
  source?: string;
  /** Policies held in memory, with what to call each. */
  modules?: ReadonlyArray<{ source: string; name: string }>;
  /** Policy files and folders, already validated. */
  paths?: readonly string[];
  /** `paths` are loaded as bundles, so one that is a file is an archive. */
  bundle?: boolean;
  /** Without `bundle`: the command loads the archives it finds in `paths`. */
  archives?: boolean;
  /** Names left out of `paths`. */
  ignore?: readonly string[];
  v0Compatible?: boolean;
}

export interface SchemaRefs {
  /** The refs that would make a request, for the caller to block or refuse. */
  remote: string[];
  /** How many `.rego` files `paths` hold, archives not counted. */
  modules: number;
}

const WINDOWS = process.platform === 'win32';

/** Most files followed from one another before the schema is refused. */
const MAX_FILES = 1000;

/** Most base locations one `$ref` is resolved against. */
const MAX_BASES = 16;

const isEnvelope = (v: unknown): v is ToolEnvelope<never> =>
  typeof v === 'object' && v !== null && 'ok' in v;

/**
 * The path a `file:` ref opens, or null for one that opa and this module could
 * read differently: a host, dot segments, a query, an escape that decodes to
 * another separator or escape, or `+`, which opa turns into a space.
 */
export function fileRefPath(ref: string): string | null {
  const m = /^file:\/\/(\/[^?#]*)(?:#[^]*)?$/i.exec(ref);
  if (!m) return null;
  let path: string;
  try {
    path = decodeURIComponent(m[1]!);
  } catch {
    return null;
  }
  // eslint-disable-next-line no-control-regex
  if (/[\\%+\u0000-\u001f]/.test(path)) return null;
  if (path.startsWith('//') || /(^|\/)\.{1,2}(\/|$)/.test(path)) return null;
  if (!WINDOWS) return path;
  return /^\/[A-Za-z]:\//.test(path) ? path.slice(1) : null;
}

const isFileRef = (ref: string): boolean => /^\s*file:/i.test(ref);
const hasScheme = (ref: string): boolean => /^\s*[a-z][a-z0-9+.-]*:/i.test(ref);

/**
 * `ref` resolved against the `file:` URL `base`, the way RFC 3986 and opa do:
 * the last segment of the base is replaced and dot segments are removed.
 */
function resolveAgainst(base: string, ref: string): string {
  if (hasScheme(ref) || ref.startsWith('//')) return ref;
  const path = base.slice('file://'.length).replace(/[?#][^]*$/, '');
  const cut = ref.search(/[?#]/);
  const relative = cut === -1 ? ref : ref.slice(0, cut);
  const rest = cut === -1 ? '' : ref.slice(cut);
  if (relative === '') return `file://${path}${rest}`;
  const joined = relative.startsWith('/')
    ? posix.normalize(relative)
    : posix.normalize(posix.join(posix.dirname(path), relative));
  return `file://${joined}${rest}`;
}

/** Could this text, as JSON or YAML, hold a `$ref` key, escapes and tags included? */
const mayHoldRef = (text: string): boolean => /\$ref|\\|!/.test(text);

/**
 * Could the annotations of this module hold a schema with a `$ref`? Read from
 * the comments on the lines after each `METADATA`, a superset of the block opa
 * reads, so a false "maybe" costs a parse and a "no" is certain.
 */
export function mayAnnotateRef(source: string): boolean {
  let block = '';
  let inBlock = false;
  for (const line of source.split('\n')) {
    const hash = line.indexOf('#');
    if (hash === -1) {
      inBlock = false;
      continue;
    }
    if (line.includes('METADATA', hash)) inBlock = true;
    if (inBlock) block += line.slice(hash + 1) + '\n';
  }
  return /\\|!/.test(block) || (block.includes('$ref') && /schemas/i.test(block));
}

const outside = (ref: string, where: string): ToolEnvelope<never> =>
  err('PATH_NOT_ALLOWED', `${where} refers to a file outside the allowed folders: ${ref}`, {
    hint: 'opa opens the file a schema `$ref` names. Copy the schema it needs into an allowed folder, or into `definitions` of the same schema and refer to it as `#/definitions/...`.',
    details: { ref },
  });

const unreadable = (ref: string, where: string): ToolEnvelope<never> =>
  err('PATH_NOT_ALLOWED', `${where} has a file reference this server does not follow: ${ref}`, {
    hint: 'Write it as file:///<absolute path>, without a host, `..`, `+`, a query or escaped separators, or put the schema under `definitions` and refer to it as `#/definitions/...`.',
    details: { ref },
  });

/** One schema document to read, and the `file:` URL it was opened by, if any. */
interface Pending {
  doc: unknown;
  base?: string;
  where: string;
}

/**
 * Follow every `$ref` of `pending`. Returns the remote ones, or the refusal of
 * the first that leads outside the allowed folders.
 */
async function followRefs(
  config: Config,
  pending: Pending[],
): Promise<string[] | ToolEnvelope<never>> {
  const remote = new Set<string>();
  const opened = new Set<string>();
  while (pending.length > 0) {
    const { doc, base, where } = pending.pop()!;
    // The base a `$ref` resolves against changes with every `$id` above it.
    // Both spellings of the key are tried, and the old base is kept, so the
    // one opa uses is among them whichever draft it reads the schema as.
    // Only `file:` bases matter: against any other a relative ref is not a file.
    const nodes: Array<{ node: unknown; bases: readonly string[] }> = [
      { node: doc, bases: base === undefined ? [] : [base] },
    ];
    while (nodes.length > 0) {
      const { node, bases } = nodes.pop()!;
      if (Array.isArray(node)) {
        for (const child of node) nodes.push({ node: child, bases });
        continue;
      }
      if (typeof node !== 'object' || node === null) continue;
      const map = node as Record<string, unknown>;
      const own = new Set(bases);
      for (const key of ['$id', 'id']) {
        const id = Object.hasOwn(map, key) ? map[key] : undefined;
        if (typeof id !== 'string') continue;
        for (const url of [id, ...bases.map((b) => resolveAgainst(b, id))]) {
          if (isFileRef(url)) own.add(url);
        }
      }
      const fileBases = [...own];
      const ref = Object.hasOwn(map, '$ref') ? map['$ref'] : undefined;
      if (typeof ref === 'string' && !ref.startsWith('#')) {
        if (fileBases.length > MAX_BASES) return unreadable(ref, where);
        const targets = hasScheme(ref) ? [ref] : fileBases.map((b) => resolveAgainst(b, ref));
        if (targets.length === 0) remote.add(ref);
        for (const target of targets) {
          if (!isFileRef(target)) {
            remote.add(target);
            continue;
          }
          const path = fileRefPath(target);
          if (path === null) return unreadable(ref, where);
          const allowed = validatePaths([path], config);
          if (!allowed.ok) return outside(ref, where);
          const file = allowed.resolved[0]!;
          if (opened.has(file)) continue;
          opened.add(file);
          if (opened.size > MAX_FILES) return unreadable(ref, where);
          const text = await readFile(file, 'utf8').catch(() => undefined);
          // Missing, or not a file: opa opens nothing either, and says so.
          if (text === undefined) continue;
          const next = tryParseJson(text);
          if (next === undefined) {
            return err('INVALID_INPUT', `A schema refers to a file that is not JSON: ${file}`, {
              hint: 'opa reads the target of a schema `$ref` as JSON only.',
            });
          }
          pending.push({
            doc: next,
            base: target.replace(/#[^]*$/, ''),
            where: `The schema ${file}`,
          });
        }
      }
      for (const child of Object.values(map)) nodes.push({ node: child, bases: fileBases });
    }
  }
  return [...remote];
}

/** The document in a schema file, which opa reads as JSON or else as YAML. */
async function readSchemaFile(
  opa: OpaCli,
  file: string,
  signal: AbortSignal | undefined,
): Promise<{ doc: unknown } | ToolEnvelope<never> | undefined> {
  const bytes = await readFile(file);
  // opa's YAML reader takes UTF-16, in which nothing below would be found.
  if (bytes.includes(0)) {
    return err('INVALID_INPUT', `The schema file is not UTF-8 text: ${file}`);
  }
  const text = bytes.toString('utf8').replace(/^\ufeff/, '');
  if (!mayHoldRef(text)) return undefined;
  const json = tryParseJson(text);
  if (json !== undefined) return { doc: json };
  const yaml = await opa.eval({ query: 'yaml.unmarshal(input.text)', input: { text } }, signal);
  const failure = mapSubprocessFailure(yaml, 'opa');
  if (failure) return failure;
  const result = tryParseJson<{ result?: Array<{ expressions?: Array<{ value?: unknown }> }> }>(
    yaml.stdout,
  )?.result;
  if (yaml.exitCode !== 0 || result === undefined) {
    return err('INVALID_INPUT', `The schema file is neither JSON nor YAML: ${file}`);
  }
  return { doc: result[0]?.expressions?.[0]?.value };
}

async function filesUnder(path: string, seen = new Set<string>()): Promise<string[]> {
  const info = await stat(path).catch(() => undefined);
  if (info === undefined) return [];
  if (!info.isDirectory()) return [path];
  const key = `${info.dev}:${info.ino}`;
  if (seen.has(key)) return [];
  seen.add(key);
  const files: string[] = [];
  for (const name of await readdir(path)) files.push(...(await filesUnder(join(path, name), seen)));
  return files;
}

/** The schemas in a module's annotations, or none for one opa cannot parse. */
async function annotatedSchemas(
  opa: OpaCli,
  source: string,
  v0Compatible: boolean | undefined,
  signal: AbortSignal | undefined,
): Promise<unknown[] | ToolEnvelope<never>> {
  // A bundle's manifest can set another Rego version for a module than the
  // call does. What parses as neither fails the check before any schema is read.
  for (const v0 of [v0Compatible === true, v0Compatible !== true]) {
    const parsed = await opa.parse({ source, v0Compatible: v0 }, signal);
    const failure = mapSubprocessFailure(parsed, 'opa');
    if (failure) return failure;
    if (parsed.exitCode !== 0) continue;
    const ast = tryParseJson<{ annotations?: Array<{ schemas?: unknown }> }>(parsed.stdout);
    return (ast?.annotations ?? []).map((a) => a.schemas);
  }
  return [];
}

/**
 * Read every schema opa would compile for this call and follow its refs.
 * Returns the remote refs, which opa blocks when run with
 * `withoutRemoteRefs`, or a refusal when a ref leads to a file outside the
 * allowed folders.
 */
export async function checkSchemaRefs(
  opa: OpaCli,
  config: Config,
  sources: SchemaSources,
  signal?: AbortSignal,
): Promise<SchemaRefs | ToolEnvelope<never>> {
  const pending: Pending[] = [];
  if (sources.schema !== undefined) pending.push({ doc: sources.schema, where: 'The schema' });
  if (sources.schemaPath !== undefined) {
    for (const file of await filesUnder(sources.schemaPath)) {
      // opa reads every file of a schema folder, whatever its name, so a link
      // that validatePaths passes over for its name is one to check here.
      if ((await lstat(file)).isSymbolicLink()) {
        const target = validatePaths([file], config);
        if (!target.ok) return target.error;
      }
      const read = await readSchemaFile(opa, file, signal);
      if (isEnvelope(read)) return read;
      if (read !== undefined) pending.push({ doc: read.doc, where: `The schema ${file}` });
    }
  }

  const files = await loadedRegoPaths(sources.paths ?? []);
  const modules: Array<{ source: string; where: string }> = [];
  if (sources.source !== undefined) {
    modules.push({ source: sources.source, where: 'A `schemas:` annotation' });
  }
  for (const { source, name } of sources.modules ?? []) {
    modules.push({ source, where: `A \`schemas:\` annotation in ${name}` });
  }
  for (const file of files) {
    const text = await readFile(file, 'utf8').catch(() => '');
    modules.push({ source: text, where: `A \`schemas:\` annotation in ${file}` });
  }
  const annotated = modules.filter((m) => mayAnnotateRef(m.source));
  const found = await mapLimit(annotated, (m) =>
    annotatedSchemas(opa, m.source, sources.v0Compatible, signal),
  );
  for (const [i, schemas] of found.entries()) {
    if (isEnvelope(schemas)) return schemas;
    for (const doc of schemas) pending.push({ doc, where: annotated[i]!.where });
  }

  // With --bundle opa reads any path that is not a folder as an archive,
  // whatever its name. Without it, `opa eval` and `opa test` load each
  // `.tar.gz` below the paths; `opa check` loads none.
  const archives = sources.bundle
    ? (sources.paths ?? []).filter((path) => !isDirectory(path))
    : sources.archives
      ? await loadedArchives(sources.paths ?? [], sources.ignore)
      : [];
  for (const target of archives) {
    const inspected = await opa.inspect({ target, v0Compatible: sources.v0Compatible }, signal);
    const failure = mapSubprocessFailure(inspected, 'opa');
    if (failure) return failure;
    if (inspected.exitCode !== 0) {
      // A module that does not parse fails the check the same way, before
      // any schema is read. For another reason the check might pass.
      if (/rego_parse_error/.test(inspected.stderr)) continue;
      const why = opaErrorLine(inspected.stderr, inspected.stdout);
      return err('INVALID_BUNDLE', `opa could not load ${target}${why ? `: ${why}` : ''}.`);
    }
    pending.push({
      doc: tryParseJson<{ annotations?: unknown }>(inspected.stdout)?.annotations,
      where: `A \`schemas:\` annotation in ${target}`,
    });
  }
  const remote = await followRefs(config, pending);
  return Array.isArray(remote) ? { remote, modules: files.length } : remote;
}

/**
 * Run `run` with capabilities whose `allow_net` is empty, which is how opa is
 * told to fetch no schema. The rest is what the call asked for: its own
 * capabilities file, the version it names, or the installed opa's.
 *
 * For `opa check`, where `allow_net` has no other effect. In an evaluation it
 * also governs `http.send`.
 */
export async function withoutRemoteRefs<T>(
  opa: OpaCli,
  capabilities: string | undefined,
  signal: AbortSignal | undefined,
  run: (capabilities: string) => Promise<T>,
): Promise<T | ToolEnvelope<never>> {
  const loaded = await loadCapabilities(opa, capabilities, signal);
  if ('ok' in loaded) return loaded;
  return withCapabilitiesFile({ ...loaded.capabilities, allow_net: [] }, run);
}

/**
 * What to do about a schema opa could not compile for one of its refs, as an
 * object to spread into a result.
 */
export function schemaRefHint(errors: ReadonlyArray<{ message?: string }>): { hint?: string } {
  const text = errors.map((e) => e.message ?? '').join('\n');
  if (/remote reference loading disabled/.test(text)) {
    return {
      hint: 'This server lets opa fetch no schema. Copy the schema under `definitions` and refer to it as `#/definitions/...`.',
    };
  }
  if (/must be canonical/.test(text)) {
    return {
      hint: 'opa does not resolve a relative `$ref` from the folder the schema is in. Copy the schema under `definitions` and refer to it as `#/definitions/...`, or use file:///<absolute path>.',
    };
  }
  return {};
}
