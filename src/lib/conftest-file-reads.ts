/**
 * Keeping a conftest run inside the allowed folders.
 *
 * conftest's file-reading built-ins (see conftest-capabilities.ts) are
 * refused by its own compiler wherever that is possible. Where it is not, for
 * want of an `opa` that knows conftest's OPA version, the policies are
 * scanned for their names here: a Rego built-in can only be called by writing
 * its name. OPA_MCP_CONFTEST_FILE_READS lifts both, and the check on config
 * imports in conftest-imports.ts, for an operator whose own policies and
 * configs need them.
 */
import { readdir, readFile, realpath, stat } from 'node:fs/promises';
import { extname, join } from 'node:path';

import { FILE_READING_BUILTINS } from './conftest-capabilities.js';
import { err } from './errors.js';
import { allTokens, regoTokens } from './rego-tokens.js';
import { ON_OFF, settingValue } from './setting-value.js';
import type { ToolEnvelope } from '../types.js';

/** Has the operator allowed conftest to read files by name? */
export function conftestFileReadsAllowed(env: NodeJS.ProcessEnv = process.env): boolean {
  const value = settingValue(env['OPA_MCP_CONFTEST_FILE_READS'])?.toLowerCase() ?? '';
  return Object.hasOwn(ON_OFF, value) && ON_OFF[value] === true;
}

/**
 * The file-reading built-ins that `source` names outside comments and
 * strings. Source the scanner cannot read to the end counts with everything
 * in it.
 */
export function fileReadingCalls(source: string): string[] {
  const tokens = regoTokens(source);
  if (tokens === undefined) return FILE_READING_BUILTINS.filter((name) => source.includes(name));
  const names = new Set<string>();
  for (const token of allTokens(tokens)) if (token.kind === 'name') names.add(token.text);
  return FILE_READING_BUILTINS.filter((name) => names.has(name));
}

/**
 * Every `.rego` file at or under `path`, through links too, as OPA's loader
 * follows them.
 */
export async function regoFilesUnder(path: string, seen = new Set<string>()): Promise<string[]> {
  let folder: boolean;
  try {
    folder = (await stat(path)).isDirectory();
  } catch {
    return [];
  }
  if (!folder) return extname(path).toLowerCase() === '.rego' ? [path] : [];
  const real = await realpath(path);
  if (seen.has(real)) return [];
  seen.add(real);
  const found: string[] = [];
  for (const name of (await readdir(path)).sort()) {
    found.push(...(await regoFilesUnder(join(path, name), seen)));
  }
  return found;
}

/** The refusal for a policy that calls one of conftest's own built-ins. */
function refusal(calls: string[], files: string[]): ToolEnvelope<never> {
  const onlyText = calls.every((c) => c === 'parse_config');
  return err(
    'INVALID_INPUT',
    `The policy calls ${calls.join(' and ')}, which can read files outside the allowed folders.`,
    {
      hint: onlyText
        ? 'parse_config is off because its jsonnet and HOCON parsers read any file the text imports, and conftest cannot allow the others alone. In a test, write the parsed document itself: `deny with input as {"kind": "Pod"}`. An operator whose own policies need parse_config can set OPA_MCP_CONFTEST_FILE_READS=1.'
        : "conftest joins the name they are given onto the policy's own folder, so `..` reaches any file on the drive. An operator whose own policies use them can set OPA_MCP_CONFTEST_FILE_READS=1. To test a config, pass it in `files` or `inlineConfig` instead.",
      details: { files },
    },
  );
}

/**
 * The refusal to return when a policy conftest will load names a
 * file-reading built-in, or undefined to go ahead.
 */
export async function scanForFileReads(policy: {
  inline?: string | undefined;
  paths?: readonly string[] | undefined;
}): Promise<ToolEnvelope<never> | undefined> {
  const calls = new Set<string>();
  const files: string[] = [];
  const check = (source: string, file: string): void => {
    const found = fileReadingCalls(source);
    if (found.length > 0) files.push(file);
    for (const name of found) calls.add(name);
  };
  if (policy.inline !== undefined) check(policy.inline, '<inline>');
  for (const path of policy.paths ?? []) {
    for (const file of await regoFilesUnder(path)) {
      check(await readFile(file, 'utf8').catch(() => ''), file);
    }
  }
  return calls.size > 0 ? refusal([...calls], files) : undefined;
}

/**
 * The same refusal read from conftest's compile error, when it compiled
 * without the built-ins: `p.rego:4: rego_type_error: undefined function
 * parse_config_file`, or an unsafe variable of that name in `with f as ...`.
 */
export function refusedByCompiler(output: string): ToolEnvelope<never> | undefined {
  const pattern = new RegExp(
    String.raw`(?:^|\s)(\S[^\n]*?):\d+: rego_\w+_error: (?:undefined function|var) (${FILE_READING_BUILTINS.join('|')})\b`,
    'g',
  );
  const calls = new Set<string>();
  const files = new Set<string>();
  for (const [, file, name] of output.matchAll(pattern)) {
    files.add(file!.replace(/^.*occurred: /, ''));
    calls.add(name!);
  }
  return calls.size > 0 ? refusal([...calls], [...files]) : undefined;
}
