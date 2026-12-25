/**
 * The capabilities a conftest run compiles policies with.
 *
 * conftest adds three built-ins to Rego. `parse_config_file` and
 * `parse_combined_config_files` read the files they are given, joined onto
 * the folder of the policy that calls them, so `..` reaches any file on that
 * drive that one of conftest's parsers accepts. `parse_config` takes text,
 * but its jsonnet and HOCON parsers read the files that text imports.
 * OPA_MCP_ALLOWED_PATHS never sees those names, and an inline policy, which
 * needs no allowed path at all, could return what it read in its messages.
 *
 * So the compiler is told they do not exist: conftest is given a capabilities
 * document without them. It has to be the document of the OPA conftest was
 * built with, or the policy would lose built-ins that version has, and `opa
 * capabilities --version` prints it for every release `opa` knows.
 */
import { statSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { delimiter, isAbsolute, join } from 'node:path';

import type { Config } from '../config.js';
import type { ToolEnvelope } from '../types.js';
import type { ConftestCli } from './conftest-cli.js';
import { err } from './errors.js';
import { isolated, notIsolated } from './isolation.js';
import { OpaCli } from './opa-cli.js';
import { mapSubprocessFailure, tryParseJson, validatePaths } from './tool-helpers.js';

/** The built-ins conftest adds to Rego, as its capabilities declare them. */
const anyObject = {
  dynamic: { key: { type: 'string' }, value: { type: 'any' } },
  type: 'object',
};
const CONFTEST_BUILTINS = [
  { name: 'parse_config', args: [{ type: 'string' }, { type: 'string' }] },
  { name: 'parse_config_file', args: [{ type: 'string' }] },
  {
    name: 'parse_combined_config_files',
    args: [{ dynamic: { type: 'string' }, type: 'array' }],
  },
].map(({ name, args }) => ({ name, decl: { args, result: anyObject, type: 'function' } }));

export const FILE_READING_BUILTINS: readonly string[] = CONFTEST_BUILTINS.map((b) => b.name);

interface Capabilities {
  builtins: Array<{ name?: unknown }>;
  [key: string]: unknown;
}

function parseCapabilities(text: string): Capabilities | undefined {
  const doc = tryParseJson<Capabilities>(text);
  return doc !== null && typeof doc === 'object' && Array.isArray(doc.builtins) ? doc : undefined;
}

/** The document with conftest's own built-ins taken out, or put in. */
function withConftestBuiltins(doc: Capabilities, allowed: boolean): string {
  const builtins = doc.builtins.filter(
    (b) => typeof b?.name !== 'string' || !FILE_READING_BUILTINS.includes(b.name),
  );
  return JSON.stringify({
    ...doc,
    builtins: allowed ? [...builtins, ...CONFTEST_BUILTINS] : builtins,
  });
}

/**
 * What tells one installed binary from the next: its file's date and size.
 * A bare name is looked up on PATH as the spawn does.
 */
function binaryStamp(binary: string): string {
  const names = process.platform === 'win32' ? ['.exe', '.cmd', '.bat', ''] : [''];
  const files = isAbsolute(binary)
    ? [binary]
    : (process.env['PATH'] ?? '')
        .split(delimiter)
        .filter((dir) => dir !== '')
        .flatMap((dir) => names.map((ext) => join(dir, binary + ext)));
  for (const file of files) {
    try {
      const { mtimeMs, size } = statSync(file);
      return `${file}|${mtimeMs}|${size}`;
    } catch {
      // Not this one.
    }
  }
  return binary;
}

/** A version manager's shim keeps its date when the tool behind it changes. */
const CACHE_MS = 10 * 60_000;
const cache = new Map<string, { at: number; text: string }>();

/** Forget what is known about the installed binaries. For tests. */
export function resetCapabilitiesCache(): void {
  cache.clear();
}

/**
 * The capabilities of the OPA inside this conftest, without conftest's own
 * built-ins. Undefined when they cannot be had: conftest does not say which
 * OPA it carries, or there is no `opa` that knows that version.
 */
async function builtInCapabilities(
  conftest: ConftestCli,
  config: Config,
  signal: AbortSignal,
): Promise<string | undefined> {
  const key = `${binaryStamp(config.conftestBinary)}\n${binaryStamp(config.opaBinary)}`;
  const known = cache.get(key);
  if (known !== undefined && Date.now() - known.at < CACHE_MS) return known.text;
  const version = (await conftest.versionInfo(signal))?.opa;
  if (version === undefined) return undefined;
  const printed = await new OpaCli(config).capabilities({ version: `v${version}` }, signal);
  const doc = printed.exitCode === 0 ? parseCapabilities(printed.stdout) : undefined;
  if (doc === undefined) return undefined;
  const text = withConftestBuiltins(doc, false);
  cache.set(key, { at: Date.now(), text });
  return text;
}

export type CapabilitiesResult =
  | {
      ok: true;
      json?: string;
      /** With `json`, the compiler refuses the file-reading built-ins. */
      enforced: boolean;
    }
  | { ok: false; error: ToolEnvelope<never> };

/**
 * `documentFor`, and with OPA_MCP_ISOLATE_POLICIES the document it gives with
 * the network and files closed off, or a refusal when it gives none.
 */
export async function conftestCapabilities(
  conftest: ConftestCli,
  config: Config,
  options: { requested?: string | undefined; fileReads: boolean; signal: AbortSignal },
): Promise<CapabilitiesResult> {
  const result = await documentFor(conftest, config, options);
  if (!config.isolatePolicies || !result.ok) return result;
  const document = result.json === undefined ? undefined : parseCapabilities(result.json);
  if (document === undefined) {
    throw notIsolated('no `opa` here knows the version of OPA inside this conftest');
  }
  return { ...result, json: JSON.stringify(isolated(document)) };
}

/**
 * The capabilities document to pass to conftest, if any. `requested` is the
 * caller's: a version `opa` knows, or a file. Neither brings back conftest's
 * file-reading built-ins, unless `fileReads` says the operator allowed them.
 */
async function documentFor(
  conftest: ConftestCli,
  config: Config,
  options: { requested?: string | undefined; fileReads: boolean; signal: AbortSignal },
): Promise<CapabilitiesResult> {
  const { requested, fileReads, signal } = options;
  if (requested === undefined) {
    if (fileReads) return { ok: true, enforced: false };
    const json = await builtInCapabilities(conftest, config, signal);
    return json === undefined ? { ok: true, enforced: false } : { ok: true, json, enforced: true };
  }

  const version = /^v?(\d+\.\d+\.\d+(?:-[\w.]+)?)$/.exec(requested)?.[1];
  let text: string;
  if (version !== undefined) {
    const printed = await new OpaCli(config).capabilities({ version: `v${version}` }, signal);
    const failure = mapSubprocessFailure(printed, 'opa');
    if (failure) return { ok: false, error: failure };
    if (printed.exitCode !== 0) {
      return {
        ok: false,
        error: err('INVALID_INPUT', `opa has no capabilities for version v${version}.`, {
          hint: 'rego_capabilities lists the versions the local opa knows. A capabilities JSON file works too.',
        }),
      };
    }
    text = printed.stdout;
  } else {
    const v = validatePaths([requested], config, { mustExist: true });
    if (!v.ok) return v;
    text = await readFile(v.resolved[0]!, 'utf8').catch(() => '');
  }
  const doc = parseCapabilities(text);
  if (doc === undefined) {
    return {
      ok: false,
      error: err('INVALID_INPUT', `\`capabilities\` is not a capabilities document: ${requested}`, {
        hint: 'Give an OPA version such as v1.20.0, or a JSON file as `opa capabilities` prints it.',
      }),
    };
  }
  return { ok: true, json: withConftestBuiltins(doc, fileReads), enforced: !fileReads };
}
