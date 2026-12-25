/**
 * Files that a config pulls in while conftest parses it.
 *
 * Of conftest's parsers, jsonnet (`import`, `importstr`, `importbin`) and
 * HOCON (`include`) read other files, by any path the text names, so a config
 * inside the allowed folders, or an inline one, could return any file on the
 * machine as `input`. The rest were tried and read none: CUE has no module to
 * import from, and Terraform's `file()`, nginx's `include`, XML entities and
 * YAML tags stay text.
 *
 * Each import is followed the way the parser follows it and has to stay in
 * the allowed folders. A form this cannot follow with certainty is refused.
 */
import { existsSync, realpathSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, isAbsolute, join, resolve } from 'node:path';

import type { Config } from '../config.js';
import type { ToolEnvelope } from '../types.js';
import { EMPTY_RUN_DIR } from './conftest-cli.js';
import { err } from './errors.js';
import { validatePaths } from './tool-helpers.js';

export type ImportingParser = 'jsonnet' | 'hocon';

export function isImportingParser(parser: string | undefined): parser is ImportingParser {
  return parser === 'jsonnet' || parser === 'hocon';
}

/** One import as written. No `path` when it is not a plain literal. */
export interface ConfigImport {
  /** The start of the statement, for a message. */
  text: string;
  path?: string;
  /** The file is parsed too, so its own imports count. */
  parsed: boolean;
}

/** `text` from `start`, cut to one short line. */
const excerpt = (text: string, start: number): string =>
  text
    .slice(start, start + 80)
    .split(/[\r\n]/, 1)[0]!
    .trim();

const JSONNET_WORD = /[A-Za-z_]\w*/y;
const JSONNET_BLOCK_OPEN = /\|\|\|-?[ \t\r]*\n/y;

/**
 * The imports in jsonnet source, scanned as go-jsonnet's lexer does, or
 * undefined where that lexer would stop with an error, in which case nothing
 * is evaluated. An import takes a string literal; anything else is an error
 * to go-jsonnet and comes back without a path.
 */
export function jsonnetImports(text: string): ConfigImport[] | undefined {
  const found: ConfigImport[] = [];
  let pending: { word: string; start: number } | undefined;
  let i = 0;
  /** Every token comes through here; `literal` is set for a plain string. */
  const token = (literal?: string): void => {
    if (pending === undefined) return;
    found.push({
      text: excerpt(text, pending.start),
      parsed: pending.word === 'import',
      ...(literal !== undefined ? { path: literal } : {}),
    });
    pending = undefined;
  };

  while (i < text.length) {
    const c = text[i]!;
    if (c === ' ' || c === '\t' || c === '\r' || c === '\n') {
      i++;
    } else if (c === '#' || text.startsWith('//', i)) {
      const end = text.indexOf('\n', i);
      i = end === -1 ? text.length : end;
    } else if (text.startsWith('/*', i)) {
      const end = text.indexOf('*/', i + 2);
      if (end === -1) return undefined;
      i = end + 2;
    } else if (c === '"' || c === "'") {
      const start = ++i;
      while (i < text.length && text[i] !== c) i += text[i] === '\\' ? 2 : 1;
      if (i >= text.length) return undefined;
      const body = text.slice(start, i++);
      token(body.includes('\\') ? undefined : body);
    } else if (c === '@') {
      const quote = text[i + 1];
      if (quote !== '"' && quote !== "'") return undefined;
      const start = (i += 2);
      for (;;) {
        const end = text.indexOf(quote, i);
        if (end === -1) return undefined;
        i = end + 1;
        if (text[i] !== quote) break;
        i++;
      }
      const body = text.slice(start, i - 1);
      token(/["']/.test(body) ? undefined : body);
    } else if (text.startsWith('|||', i)) {
      JSONNET_BLOCK_OPEN.lastIndex = i;
      const open = JSONNET_BLOCK_OPEN.exec(text);
      if (open === null) return undefined;
      const end = jsonnetBlockEnd(text, i + open[0].length);
      if (end === undefined) return undefined;
      token();
      i = end;
    } else {
      JSONNET_WORD.lastIndex = i;
      const word = JSONNET_WORD.exec(text)?.[0];
      token();
      if (word === 'import' || word === 'importstr' || word === 'importbin') {
        pending = { word, start: i };
      }
      i += word?.length ?? 1;
    }
  }
  token();
  return found;
}

/**
 * The index after the `|||` that closes a text block whose first line starts
 * at `i`: the first line that does not begin with the block's indentation.
 */
function jsonnetBlockEnd(text: string, i: number): number | undefined {
  while (text[i] === '\n') i++;
  const indent = /[ \t]*/y;
  indent.lastIndex = i;
  const margin = indent.exec(text)![0];
  if (margin === '') return undefined;
  for (;;) {
    const end = text.indexOf('\n', i);
    if (end === -1) return undefined;
    i = end;
    while (text[i] === '\n') i++;
    if (text.startsWith(margin, i)) continue;
    while (text[i] === ' ' || text[i] === '\t') i++;
    return text.startsWith('|||', i) ? i + 3 : undefined;
  }
}

/**
 * The includes in HOCON source. conftest's parser takes `include` followed by
 * whitespace or comments and a quoted name, wherever a key may stand; the
 * specification also has `file(...)`, `url(...)`, `classpath(...)` and
 * `required(...)`. Text in a comment or a string that reads as an include
 * counts as one: this parser's idea of where those end is its own.
 */
export function hoconIncludes(text: string): ConfigImport[] {
  const found: ConfigImport[] = [];
  // Where the comment lines from one line's start end. Without it, a file of
  // comments that each say `include` is read to the end once for each.
  const pastComments = new Map<number, number>();
  let newline = -1;
  for (const { index: start } of text.matchAll(/include/g)) {
    let i = start + 'include'.length;
    const lines: number[] = [];
    for (;;) {
      const space = /[\s\uFFFD\u200B\u2060]*/uy;
      space.lastIndex = i;
      i += space.exec(text)![0].length;
      if (text[i] !== '#' && !text.startsWith('//', i)) break;
      if (newline < i) {
        newline = text.indexOf('\n', i);
        if (newline === -1) newline = text.length;
      }
      i = Math.min(newline + 1, text.length);
      const known = pastComments.get(i);
      if (known !== undefined) {
        i = known;
        break;
      }
      lines.push(i);
    }
    for (const line of lines) pastComments.set(line, i);
    const plain = /"([^"\\\n]*)"/y;
    plain.lastIndex = i;
    const path = plain.exec(text)?.[1];
    if (path !== undefined || text[i] === '"') {
      if (i === start + 'include'.length) continue;
      found.push({ text: excerpt(text, start), parsed: true, ...(path ? { path } : {}) });
    } else if (/(?:required|file|url|classpath|package)\s*\(/y.test(text.slice(i, i + 40))) {
      found.push({ text: excerpt(text, start), parsed: true });
    }
  }
  return found;
}

function importsIn(text: string, parser: ImportingParser): ConfigImport[] {
  if (parser === 'hocon') return hoconIncludes(text);
  const found = jsonnetImports(text);
  if (found !== undefined) return found;
  // go-jsonnet reports the syntax error; nothing is read unless this scan
  // is what went wrong, so an import anywhere in the text is not let by.
  const at = text.search(/\bimport(?:str|bin)?\b/);
  return at === -1 ? [] : [{ text: excerpt(text, at), parsed: false }];
}

const HINT =
  'An operator whose own configs need it can set OPA_MCP_CONFTEST_FILE_READS=1, which lifts this check.';

/** Imports are not followed for an inline config: it has no folder of its own. */
export function inlineImportRefusal(
  text: string,
  parser: ImportingParser,
): ToolEnvelope<never> | undefined {
  const first = importsIn(text, parser)[0];
  if (first === undefined) return undefined;
  return err('INVALID_INPUT', `An inline config cannot read other files: ${first.text}`, {
    hint: `Save the config next to the files it imports, inside an allowed folder, and pass it in \`files\`. ${HINT}`,
  });
}

/** Go's filepath.IsAbs: on Windows a path that starts with one slash is not. */
const goAbsolute = (path: string): boolean =>
  process.platform === 'win32' ? /^(?:[A-Za-z]:[\\/]|[\\/]{2}[^\\/])/.test(path) : isAbsolute(path);

/**
 * A path the parser may open somewhere else than it reads: on Windows `/x`
 * and `C:x`, and a `..` after a folder that may be a link, which only a path
 * go-jsonnet joins to a folder has taken out first.
 */
function ambiguous(path: string, parser: ImportingParser): boolean {
  const absolute = goAbsolute(path);
  if (process.platform === 'win32' && !absolute && /^[\\/]|^[A-Za-z]:/.test(path)) return true;
  return (absolute || parser === 'hocon') && /[^\\/.][\\/]+(?:\.[\\/]+)*\.\.(?:[\\/]|$)/.test(path);
}

const MAX_IMPORTS = 5_000;

/** What {@link followImport} says of a file that is not in an allowed folder. */
const OUTSIDE = Symbol('outside');

/**
 * The refusal for config files whose imports, followed all the way, leave the
 * allowed folders, or undefined. `cwd` is where conftest will run, when it is
 * not the empty folder ConftestCli makes for the purpose.
 */
export async function importRefusal(
  files: ReadonlyArray<{ path: string; parser: ImportingParser }>,
  cwd: string | undefined,
  config: Config,
): Promise<ToolEnvelope<never> | undefined> {
  for (const { path: main, parser } of files) {
    const seen = new Set([main]);
    const pending = [main];
    while (pending.length > 0) {
      const file = pending.pop()!;
      const text = await readFile(file, 'utf8').catch(() => '');
      // Each path once: a file may import one 200,000 times.
      const paths = new Set<string>();
      for (const found of importsIn(text, parser)) {
        const refuse = (why: string): ToolEnvelope<never> =>
          err('PATH_NOT_ALLOWED', `${file} ${why}: ${found.text}`, {
            hint: `Import by a plain relative path to a file inside the allowed folders. ${HINT}`,
          });
        if (found.path === undefined || ambiguous(found.path, parser)) {
          return refuse('imports a file in a form the server cannot check');
        }
        if (paths.has(found.path)) continue;
        if (paths.size >= MAX_IMPORTS) return refuse('imports too many files to check');
        paths.add(found.path);
        const target = followImport(found.path, { file, main, cwd, parser, config });
        if (target === OUTSIDE) return refuse('imports a file outside the allowed folders');
        if (target === undefined && parser === 'hocon') {
          return err('INVALID_INPUT', `${file} includes a file that is not there: ${found.text}`, {
            hint: `conftest looks an include up in the folder it runs in${cwd === undefined ? '' : `, here ${cwd}`}, not next to the file.`,
          });
        }
        if (target === undefined || !found.parsed || seen.has(target)) continue;
        if (seen.size >= MAX_IMPORTS) return refuse('imports too many files to check');
        seen.add(target);
        pending.push(target);
      }
    }
  }
  return undefined;
}

/**
 * The file an import leads to, `outside` when it is not in an allowed folder,
 * undefined when there is none, which the parser reports itself.
 *
 * go-jsonnet tries the folder of the importing file, then the folder of the
 * config under test; for that config itself, whose name conftest does not
 * give it, the working directory comes first. HOCON has only the working
 * directory.
 */
function followImport(
  path: string,
  at: {
    file: string;
    main: string;
    cwd: string | undefined;
    parser: ImportingParser;
    config: Config;
  },
): string | typeof OUTSIDE | undefined {
  const inside = (candidate: string): boolean => validatePaths([candidate], at.config).ok;
  if (goAbsolute(path)) {
    if (!inside(path)) return OUTSIDE;
    return existsSync(path) ? resolve(path) : undefined;
  }
  // The working directory is opened as it is on disk, links resolved.
  const run = realpathSync(at.cwd ?? tmpdir());
  const from = at.cwd === undefined ? join(run, EMPTY_RUN_DIR) : run;
  const isMain = at.file === at.main;
  if (at.parser === 'hocon' || isMain) {
    const candidate = join(from, path);
    // What is not there is not read, and nothing outside is worth a mention.
    if (existsSync(candidate)) return inside(candidate) ? candidate : OUTSIDE;
    if (at.parser === 'hocon') return inside(candidate) ? undefined : OUTSIDE;
  }
  const folders = isMain ? [dirname(at.main)] : [dirname(at.file), dirname(at.main)];
  for (const folder of folders) {
    const candidate = join(folder, path);
    if (!inside(candidate)) return OUTSIDE;
    if (existsSync(candidate)) return candidate;
  }
  return undefined;
}
