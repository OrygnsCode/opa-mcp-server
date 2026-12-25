/**
 * The project's own conftest settings file.
 *
 * conftest reads `conftest.toml` (or .json, .yaml, .yml) from the directory
 * it runs in. Which directory that is depends on how the client started the
 * server, and a setting there can turn a failing run into a pass (`no-fail`),
 * read data from anywhere or download policies, so the server runs conftest
 * without one. A project that has such a file gets other results from its own
 * command line, and is told so.
 */
import { readFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';

import type { Config } from '../../config.js';
import { isDirectory } from '../../lib/security.js';
import { validatePaths } from '../../lib/tool-helpers.js';

const NAMES = ['conftest.toml', 'conftest.json', 'conftest.yaml', 'conftest.yml'];

/** Settings that change what is checked or the verdict, and the argument for each. */
const SETTINGS: Readonly<Record<string, string | undefined>> = {
  policy: 'policy',
  data: 'data',
  namespace: 'namespace',
  'all-namespaces': 'allNamespaces',
  combine: 'combine',
  parser: 'parser',
  ignore: 'ignore',
  'fail-on-warn': 'failOnWarn',
  'rego-version': 'v0Compatible',
  capabilities: 'capabilities',
  'show-builtin-errors': 'strictBuiltinErrors',
  update: undefined,
  'no-fail': undefined,
  strict: undefined,
  'proto-file-dirs': undefined,
};

/** Those `conftest verify` has no flag for. */
const TEST_ONLY = new Set([
  'all-namespaces',
  'combine',
  'parser',
  'ignore',
  'fail-on-warn',
  'update',
  'no-fail',
]);

/** The top-level keys of a settings file, lower-cased as viper compares them. */
function topLevelKeys(name: string, text: string): string[] {
  if (name.endsWith('.json')) {
    try {
      return Object.keys(JSON.parse(text) as object).map((k) => k.toLowerCase());
    } catch {
      return [];
    }
  }
  const toml = name.endsWith('.toml');
  const top = toml ? text.split(/^[ \t]*\[/m, 1)[0]! : text;
  const key = toml ? /^[ \t]*["']?([\w-]+)["']?[ \t]*=/gm : /^["']?([\w-]+)["']?[ \t]*:/gm;
  return [...top.matchAll(key)].map((m) => m[1]!.toLowerCase());
}

/**
 * A warning naming the nearest settings file at or above the given paths,
 * inside the allowed folders, and what it sets that this call did not;
 * undefined when there is none or it sets nothing of the kind. Values are
 * left out: the file may hold anything.
 */
export async function projectSettingsWarning(
  command: 'test' | 'verify',
  paths: readonly string[],
  given: Readonly<Record<string, unknown>>,
  config: Config,
): Promise<string | undefined> {
  const seen = new Set<string>();
  for (const path of paths) {
    let outside = false;
    for (let dir = isDirectory(path) ? path : dirname(path); !outside; dir = dirname(dir)) {
      if (seen.has(dir)) break;
      seen.add(dir);
      for (const name of NAMES) {
        const file = join(dir, name);
        const v = validatePaths([file], config, { mustExist: true });
        if (!v.ok) {
          outside = v.error.error?.code !== 'PATH_NOT_FOUND';
          if (outside) break;
          continue;
        }
        const text = await readFile(file, 'utf8').catch(() => '');
        const ignored = topLevelKeys(name, text).filter((key) => {
          if (!Object.hasOwn(SETTINGS, key)) return false;
          if (command === 'verify' && TEST_ONLY.has(key)) return false;
          const argument = SETTINGS[key];
          return argument === undefined || given[argument] === undefined;
        });
        if (ignored.length === 0) return undefined;
        const args = ignored.flatMap((key) => SETTINGS[key] ?? []);
        return (
          `${file} sets ${ignored.join(', ')}, which this run did not use, so conftest's own command line can give another result.` +
          (args.length > 0 ? ` Pass ${args.map((a) => `\`${a}\``).join(', ')} to match it.` : '')
        );
      }
    }
  }
  return undefined;
}
