/**
 * Asking what a policy needs that another OPA version does not have.
 *
 * `opa check --capabilities v1.4.0` answers yes or no, but stops at the first
 * kind of problem: a syntax the version lacks ends parsing, before any call to
 * a built-in it lacks is looked at. Each syntax found missing is therefore
 * allowed and the check run again, until what is left is the built-ins.
 */
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import type { ToolEnvelope } from '../types.js';
import { err } from './errors.js';
import type { OpaCli } from './opa-cli.js';
import type { SpawnResult } from './subprocess.js';
import { mapSubprocessFailure, tryParseJson } from './tool-helpers.js';

export interface Capabilities {
  builtins?: Array<{ name?: string }>;
  features?: string[];
  future_keywords?: string[];
  allow_net?: string[];
  [key: string]: unknown;
}

/** A diagnostic of `opa check --format=json`. */
export interface OpaDiagnostic {
  message?: string;
  code?: string;
  location?: { file?: string; row?: number; col?: number };
  details?: { line?: string };
}

/**
 * `v1.4.0` for `v1.4.0`, `1.4.0` or `1.4`, and undefined for what is not a
 * version, such as a file path.
 */
export function capabilitiesVersion(name: string): string | undefined {
  const m = /^v?(\d+\.\d+)(\.\d+)?(-[\w.]+)?$/.exec(name.trim());
  return m ? `v${m[1]}${m[2] ?? '.0'}${m[3] ?? ''}` : undefined;
}

/** OPA read Rego as v0 before 1.0. */
export const readsV0 = (version: string): boolean => version.startsWith('v0.');

/** Did `opa check` refuse a capabilities version it has no record of? */
export const isUnknownVersion = (result: SpawnResult): boolean =>
  result.exitCode !== 0 && /no such file or capabilities version/i.test(result.stderr);

export const diagnosticsOf = (result: SpawnResult): OpaDiagnostic[] | undefined => {
  const parsed = tryParseJson<{ errors?: OpaDiagnostic[] }>(result.stderr);
  return parsed === undefined ? undefined : (parsed.errors ?? []);
};

/**
 * The capabilities a call names, by file or version, or the installed OPA's
 * when it names none.
 */
export async function loadCapabilities(
  opa: OpaCli,
  named: string | undefined,
  signal: AbortSignal | undefined,
): Promise<{ capabilities: Capabilities } | ToolEnvelope<never>> {
  let text: string;
  if (named !== undefined && capabilitiesVersion(named) === undefined) {
    text = await readFile(named, 'utf8');
  } else {
    const printed = await opa.capabilities(
      named === undefined ? { current: true } : { version: capabilitiesVersion(named)! },
      signal,
    );
    const failure = mapSubprocessFailure(printed, 'opa');
    if (failure) return failure;
    if (named !== undefined && printed.exitCode !== 0) return unknownVersion(opa, named, signal);
    text = printed.stdout;
  }
  const parsed = tryParseJson<Capabilities>(text);
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    return err('INVALID_INPUT', 'The capabilities could not be read as a JSON object.');
  }
  return { capabilities: parsed };
}

/** The error for a version the installed OPA has no capabilities for. */
export async function unknownVersion(
  opa: OpaCli,
  named: string,
  signal: AbortSignal | undefined,
): Promise<ToolEnvelope<never>> {
  const listed = await opa.capabilities({}, signal);
  const newest = listed.exitCode === 0 ? listed.stdout.trim().split(/\s+/).at(-1) : undefined;
  return err('INVALID_INPUT', `The installed OPA has no capabilities for version ${named}.`, {
    hint:
      (newest ? `It knows OPA versions up to ${newest}. ` : '') +
      'Call rego_capabilities without arguments for the list.',
  });
}

/** Run `run` with `capabilities` written to a file only it sees. */
export async function withCapabilitiesFile<T>(
  capabilities: Capabilities,
  run: (path: string) => Promise<T>,
): Promise<T> {
  const dir = await mkdtemp(join(tmpdir(), 'orygn-opa-mcp-caps-'));
  try {
    const file = join(dir, 'capabilities.json');
    await writeFile(file, JSON.stringify(capabilities), 'utf8');
    return await run(file);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

/** Syntax a version lacks, as named to the caller, and what allows it. */
interface MissingSyntax {
  name: string;
  features?: string[];
  keywords?: string[];
}

function missingSyntax(e: OpaDiagnostic): MissingSyntax | undefined {
  const message = e.message ?? '';
  const imported = /invalid import, `(rego\.v\d+)` is not supported/.exec(message)?.[1];
  if (imported !== undefined) {
    const feature = imported.replace('.', '_');
    return { name: `import ${imported}`, features: [feature, `${feature}_import`] };
  }
  if (/template strings are not supported/.test(message)) {
    return { name: 'template strings', features: ['template_strings'] };
  }
  if (/rule heads with refs are not supported/.test(message)) {
    return {
      name: 'references in rule heads',
      features: ['rule_head_refs', 'rule_head_ref_string_prefixes'],
    };
  }
  if (/unexpected keyword, must be one of/.test(message)) {
    const keyword = /future\.keywords\.(\w+)/.exec(e.details?.line ?? '')?.[1];
    if (keyword !== undefined) return { name: `future.keywords.${keyword}`, keywords: [keyword] };
  }
  return undefined;
}

/** Most re-checks spent uncovering one missing syntax behind another. */
const MAX_ROUNDS = 8;

/**
 * The built-ins and syntax a policy uses that `version` lacks, given the
 * diagnostics of checking it against that version. `check` runs the same check
 * under other capabilities. Empty when the errors are about something else.
 */
export async function missingInVersion(
  first: OpaDiagnostic[],
  version: Capabilities,
  installed: Capabilities,
  check: (capabilities: Capabilities) => Promise<OpaDiagnostic[]>,
): Promise<string[]> {
  const names = new Set((installed.builtins ?? []).map((b) => b.name));
  const missing = new Set<string>();
  const allowed: Capabilities = {
    ...version,
    // Calls the compiler makes for a syntax, not the policy's own.
    builtins: [
      ...(version.builtins ?? []),
      ...(installed.builtins ?? []).filter((b) => b.name?.startsWith('internal.')),
    ],
    features: [...(version.features ?? [])],
    future_keywords: [...(version.future_keywords ?? [])],
  };
  let errors = first;
  for (let round = 0; round < MAX_ROUNDS; round++) {
    for (const { message } of errors) {
      const fn = /undefined function ([\w.]+)/.exec(message ?? '')?.[1];
      if (fn !== undefined && names.has(fn)) missing.add(fn);
    }
    const syntax = errors
      .flatMap((e) => missingSyntax(e) ?? [])
      .filter((s) => !missing.has(s.name));
    if (syntax.length === 0) break;
    for (const s of syntax) {
      missing.add(s.name);
      allowed.features!.push(...(s.features ?? []));
      allowed.future_keywords!.push(...(s.keywords ?? []));
    }
    errors = await check(allowed);
  }
  return [...missing];
}
