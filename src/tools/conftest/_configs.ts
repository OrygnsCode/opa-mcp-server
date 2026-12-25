/**
 * What a run of conftest was given to check, as far as conftest itself does
 * not say: files it skipped, files that hold nothing, and text it did not
 * read as what it is.
 */
import { readdir, readFile, realpath, stat } from 'node:fs/promises';
import { basename, extname, join } from 'node:path';

import type { ConftestParser } from '../../lib/conftest-cli.js';
import { parserFor } from '../../lib/conftest-parsers.js';
import { readYaml } from './_yaml-documents.js';

/**
 * A name that says configuration although conftest has no parser for it: a
 * template (`deploy.yaml.tpl`), a Terraform state or plan, a Dockerfile or
 * nginx config under another name. A README in the folder is not worth a
 * warning.
 */
function looksLikeConfig(path: string): boolean {
  const name = basename(path).toLowerCase();
  return (
    /\.(?:ya?ml|jsonc?|tf|hcl|toml|ini|xml|env|properties)[._-]/.test(name) ||
    /\.(?:tfstate|tfplan|json5|jsonl|ndjson|conf|cfg|bicep|template)$/.test(name) ||
    /^(?:dockerfile|containerfile)/.test(name)
  );
}

/**
 * The files conftest finds under `paths`: a file as it is, and in a folder,
 * links followed, those it has a parser for by name.
 */
export async function listConfigs(
  paths: readonly string[],
): Promise<{ files: string[]; skipped: string[] }> {
  const files: string[] = [];
  const skipped: string[] = [];
  const seen = new Set<string>();
  const walk = async (dir: string): Promise<void> => {
    const real = await realpath(dir);
    if (seen.has(real)) return;
    seen.add(real);
    for (const entry of (await readdir(dir, { withFileTypes: true })).sort((a, b) =>
      a.name < b.name ? -1 : 1,
    )) {
      let path = join(dir, entry.name);
      let folder = entry.isDirectory();
      if (entry.isSymbolicLink()) {
        try {
          path = await realpath(path);
          folder = (await stat(path)).isDirectory();
        } catch {
          continue;
        }
      }
      if (folder) await walk(path);
      else if (parserFor(path) !== undefined) files.push(path);
      else if (looksLikeConfig(path)) skipped.push(path);
    }
  };
  for (const path of paths) {
    if ((await stat(path)).isDirectory()) await walk(path);
    else files.push(path);
  }
  return { files, skipped };
}

/** A file's text, decoded by its byte order mark. */
function decode(bytes: Buffer): { text: string; utf16: boolean } {
  if (bytes[0] === 0xff && bytes[1] === 0xfe) {
    return { text: bytes.toString('utf16le', 2), utf16: true };
  }
  if (bytes[0] === 0xfe && bytes[1] === 0xff) {
    const even = bytes.subarray(2, bytes.length - (bytes.length % 2));
    return { text: Buffer.from(even).swap16().toString('utf16le'), utf16: true };
  }
  return { text: bytes.toString('utf8').replace(/^\uFEFF/, ''), utf16: false };
}

/** Is the file UTF-16, which every parser but YAML's refuses? */
export async function isUtf16(path: string): Promise<boolean> {
  return decode(await readFile(path)).utf16;
}

export interface ConfigReading {
  /** There is nothing in it for a rule to look at. */
  empty: boolean;
  /** Why conftest did not see what the text holds, and what to change. */
  unread?: string;
  /** YAML that is one string: text of another format, most likely. */
  plainText?: boolean;
}

/** How conftest reads `text` with `parser`. */
export function readConfig(
  text: string,
  parser: ConftestParser | undefined,
  utf16 = false,
): ConfigReading {
  if (/^\s*$/.test(text)) return { empty: true };
  if (parser === 'json' || parser === 'jsonc') {
    return { empty: /^\s*(?:null|\[\s*\])\s*$/.test(text) };
  }
  if (parser !== 'yaml') return { empty: false };
  const yaml = readYaml(text, utf16);
  if (yaml.total === 0) return { empty: true };
  if (yaml.fix !== undefined) {
    return {
      empty: false,
      unread: `conftest read ${yaml.read} of ${yaml.total} documents. ${yaml.fix}`,
    };
  }
  if (yaml.plainText) {
    return {
      empty: false,
      plainText: true,
      unread: 'it reads as plain text, not as a mapping or a list, so no rule can match a field.',
    };
  }
  return { empty: false };
}

/** {@link readConfig} for a file; undefined when it cannot be read whole. */
export async function readConfigFile(
  path: string,
  parser: ConftestParser | undefined,
): Promise<ConfigReading | undefined> {
  try {
    const { text, utf16 } = decode(await readFile(path));
    return readConfig(text, parser, utf16);
  } catch {
    return undefined;
  }
}

/** The parser some text was probably meant for, when it is easy to tell. */
export function likelyParser(text: string): ConftestParser | undefined {
  const lines = text.split(/\r?\n/).filter((l) => !/^\s*(?:#|\/\/|;|$)/.test(l));
  const first = lines[0]?.trim() ?? '';
  if (/^(?:FROM|ARG)\s+\S/i.test(first)) return 'dockerfile';
  if (
    /^(?:resource|data|provider|variable|output|module|locals|terraform|moved|import)\b[^=:]*\{/.test(
      first,
    )
  ) {
    return 'hcl2';
  }
  if (first.startsWith('<')) return 'xml';
  if (/^\[\[?[\w."-]+\]\]?$/.test(first)) {
    return lines.some((l) => /=\s*(?:["[{]|true|false)/.test(l)) ? 'toml' : 'ini';
  }
  if (lines.length > 0 && lines.every((l) => /^\s*(?:export\s+)?[A-Za-z_]\w*=/.test(l))) {
    return 'dotenv';
  }
  return undefined;
}

/** Up to `max` names, and how many more there are. */
export function listed(names: readonly string[], max = 5): string {
  const more = names.length - max;
  return names.slice(0, max).join(', ') + (more > 0 ? ` and ${more} more` : '');
}

/** The file extension as conftest's "unknown parser" error gives it. */
export function extensionOf(path: string): string {
  return extname(path).slice(1).toLowerCase();
}
