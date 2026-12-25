/**
 * OPA_MCP_ISOLATE_POLICIES: Rego that is evaluated reaches neither the network
 * nor files.
 *
 * Rego has two ways out of its evaluation. `http.send` and
 * `net.lookup_ip_addr` make requests, and OPA refuses every host when the
 * capabilities it is given have an empty `allow_net`. The JSON Schema
 * built-ins follow a `$ref`, and for a `file:` one `allow_net` does not apply,
 * so those two are taken out. `http.send` stays declared, since tests replace
 * it `with http.send as ...`.
 *
 * A program that takes no capabilities, or that runs rules it finds in the
 * project, is refused rather than run without them.
 *
 * Tools that try a policy on inputs they make up (`OpaCli` with `offline`) keep
 * it from both whatever the setting: nobody asked for those requests.
 */
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { err, Refusal } from './errors.js';

const READ_FILES: ReadonlySet<string> = new Set(['json.match_schema', 'json.verify_schema']);

interface Capabilities {
  builtins?: Array<{ name?: unknown }>;
  [key: string]: unknown;
}

/** A capabilities document with the ways out closed. */
export function isolated(document: Capabilities): Capabilities {
  return {
    ...document,
    allow_net: [],
    builtins: (document.builtins ?? []).filter(
      ({ name }) => typeof name !== 'string' || !READ_FILES.has(name),
    ),
  };
}

const files = new Map<string, Promise<string>>();

/**
 * The capabilities file for one `opa` binary, written on first use from what
 * that binary says it can do, and removed when the server exits.
 */
export function isolatedCapabilitiesFile(
  binary: string,
  print: () => Promise<string>,
): Promise<string> {
  const known = files.get(binary);
  if (known !== undefined) return known;
  const made = print().then((text) => {
    let document: Capabilities | undefined;
    try {
      document = JSON.parse(text) as Capabilities;
    } catch {
      // Refused below.
    }
    if (!Array.isArray(document?.builtins)) {
      throw new Refusal(
        err(
          'OPA_VERSION_UNSUPPORTED',
          'Not run: the policy has to be kept from the network and from files, and this opa does not print the capabilities that takes.',
        ),
      );
    }
    const dir = mkdtempSync(join(tmpdir(), 'orygn-opa-mcp-caps-'));
    process.once('exit', () => rmSync(dir, { recursive: true, force: true }));
    const file = join(dir, 'capabilities.json');
    writeFileSync(file, JSON.stringify(isolated(document)));
    return file;
  });
  files.set(binary, made);
  // A run that was cancelled or found no binary must not settle the question.
  made.catch(() => files.delete(binary));
  return made;
}

/** The refusal of a run that could not be kept from the network and files. */
export function notIsolated(why: string, instead?: string): Refusal {
  return new Refusal(
    err('INVALID_INPUT', `Not run: OPA_MCP_ISOLATE_POLICIES is set, and ${why}.`, {
      hint: `${instead === undefined ? '' : `${instead} `}The operator of this server set it to keep policies from the network and from files.`,
    }),
  );
}
