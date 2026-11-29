/**
 * Conftest's file-reading built-ins, refused unless the operator allows them.
 *
 * conftest adds `parse_config_file` and `parse_combined_config_files` to Rego.
 * They read the file named, joined onto the folder of the policy that calls
 * them, so `..` reaches any file on that drive that one of conftest's parsers
 * accepts: a `~/.docker/config.json`, a cloud credentials file, an `.env`.
 * OPA_MCP_ALLOWED_PATHS never sees the name, and an inline policy, which needs
 * no allowed path at all, could read the file and return it in its messages.
 *
 * A Rego built-in can only be called by writing its name, so a policy that
 * does not contain either name cannot call them. The check reads every
 * `.rego` file conftest will load (the inline policy, or each file under
 * the policy path) with comments taken out, and refuses the run when either
 * name is there. OPA_MCP_CONFTEST_FILE_READS opts back in for an operator
 * whose own policies use them.
 */
import { readdir, readFile, stat } from 'node:fs/promises';
import { extname, join } from 'node:path';

import { err } from './errors.js';
import { settingValue } from './setting-value.js';
import type { ToolEnvelope } from '../types.js';

const FILE_READING_BUILTINS = /\bparse_(?:config_file|combined_config_files)\b/;

/** Has the operator allowed the file-reading built-ins? */
export function conftestFileReadsAllowed(env: NodeJS.ProcessEnv = process.env): boolean {
  const value = settingValue(env['OPA_MCP_CONFTEST_FILE_READS'])?.toLowerCase();
  return value === '1' || value === 'true' || value === 'on' || value === 'yes';
}

/**
 * Rego source with its comments blanked out. A `#` starts a comment only
 * outside a string, so strings are skipped over: double-quoted ones with
 * their escapes, `$"..."` template strings, and backtick raw strings. String
 * contents are kept, so a name written inside a string still counts.
 */
export function withoutComments(source: string): string {
  let out = '';
  let i = 0;
  while (i < source.length) {
    const c = source[i]!;
    if (c === '"' || c === '`') {
      const end = stringEnd(source, i);
      out += source.slice(i, end);
      i = end;
    } else if (c === '#') {
      while (i < source.length && source[i] !== '\n') i++;
    } else {
      out += c;
      i++;
    }
  }
  return out;
}

/** Index just past the string that opens at `start`. */
function stringEnd(source: string, start: number): number {
  const quote = source[start]!;
  let i = start + 1;
  while (i < source.length) {
    const c = source[i]!;
    if (quote === '"' && c === '\\') {
      i += 2;
      continue;
    }
    if (c === quote) return i + 1;
    if (quote === '"' && c === '\n') return i;
    i++;
  }
  return i;
}

/** Every `.rego` file at or under `path`. */
async function regoFiles(path: string): Promise<string[]> {
  let info;
  try {
    info = await stat(path);
  } catch {
    return [];
  }
  if (!info.isDirectory()) return extname(path).toLowerCase() === '.rego' ? [path] : [];
  const found: string[] = [];
  for (const entry of await readdir(path, { withFileTypes: true })) {
    const full = join(path, entry.name);
    if (entry.isDirectory()) found.push(...(await regoFiles(full)));
    else if (extname(entry.name).toLowerCase() === '.rego') found.push(full);
  }
  return found;
}

/**
 * The refusal to return when a policy conftest will load calls a file-reading
 * built-in and the operator has not allowed them, or undefined to go ahead.
 */
export async function conftestFileReadRefusal(policy: {
  inline?: string | undefined;
  paths?: Array<string | undefined>;
}): Promise<ToolEnvelope<never> | undefined> {
  if (conftestFileReadsAllowed()) return undefined;
  const offenders: string[] = [];
  if (policy.inline !== undefined && FILE_READING_BUILTINS.test(withoutComments(policy.inline))) {
    offenders.push('<inline>');
  }
  for (const path of policy.paths ?? []) {
    if (path === undefined) continue;
    for (const file of await regoFiles(path)) {
      const source = await readFile(file, 'utf8').catch(() => '');
      if (FILE_READING_BUILTINS.test(withoutComments(source))) offenders.push(file);
    }
  }
  if (offenders.length === 0) return undefined;
  return err(
    'INVALID_INPUT',
    'The policy calls parse_config_file or parse_combined_config_files, which read files outside the allowed folders.',
    {
      hint: "conftest joins the name they are given onto the policy's own folder, so `..` reaches any file on the drive. An operator whose own policies use them can set OPA_MCP_CONFTEST_FILE_READS=1. To test a config, pass it in `files` or `inlineConfig` instead.",
      details: { files: offenders },
    },
  );
}
