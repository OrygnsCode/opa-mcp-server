/**
 * Naming the file a test run was not given.
 *
 * `opa test` loads the paths it is handed and nothing beside them. A policy
 * passed alone has no tests, and tests passed alone fail as if the policy were
 * wrong; in both cases the missing file usually lies next to the one given.
 */
import { existsSync } from 'node:fs';
import { readdir, readFile } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';

import type { Config } from '../../config.js';
import { dataRef } from '../../lib/loaded-rules.js';
import { answers, needsOf, regoFacts, type Need, type RegoFacts } from '../../lib/rego-facts.js';
import { expandRegoPaths } from '../../lib/rego-files.js';
import { validatePaths } from '../../lib/tool-helpers.js';

/** Test files lying beside the policy files given, which were not loaded. */
export function unloadedTestFiles(paths: readonly string[]): string | undefined {
  const beside = paths
    .filter((path) => /(?<!_test)\.rego$/.test(path))
    .map((path) => path.replace(/\.rego$/, '_test.rego'))
    .filter((path) => !paths.includes(path) && existsSync(path));
  if (beside.length === 0) return undefined;
  return `opa test loads only the paths it is given, and ${beside.join(', ')} was not among them. Add it to \`paths\`, or pass the folder.`;
}

/** Modules read to find out what is loaded; a larger policy is not looked into. */
const MAX_MODULES = 500;

interface Module {
  file: string;
  facts: RegoFacts;
}

const readModules = (files: readonly string[]): Promise<Module[]> =>
  Promise.all(
    files.map(async (file) => ({
      file,
      facts: regoFacts(await readFile(file, 'utf8').catch(() => '')),
    })),
  );

/**
 * For tests that failed: the policy files they refer to that were not loaded,
 * looked for in the folders of the tests and the folders above those.
 */
export async function unloadedPolicy(
  paths: readonly string[],
  config: Config,
): Promise<string | undefined> {
  const files = (await expandRegoPaths(paths).catch(() => [])).map((file) => resolve(file));
  if (files.length === 0 || files.length > MAX_MODULES) return undefined;
  const loaded = await readModules(files);
  const tests = loaded.filter((m) => m.facts.tests);
  const unmet = tests
    .flatMap((m) => needsOf(m.facts, m.file))
    .filter((need) => !loaded.some((m) => answers(need, m.facts) > 0));
  if (unmet.length === 0) return undefined;

  const folders = new Set(tests.map((m) => dirname(m.file)));
  for (const folder of [...folders]) {
    const above = dirname(folder);
    if (validatePaths([above], config, { mustExist: true }).ok) folders.add(above);
  }
  const beside: string[] = [];
  for (const folder of folders) {
    const names = await readdir(folder).catch(() => []);
    beside.push(...names.filter((n) => n.endsWith('.rego')).map((n) => join(folder, n)));
  }
  const candidates = await readModules(
    beside.filter((file) => !files.includes(file)).slice(0, MAX_MODULES),
  );
  const answering = (need: Need): Module[] =>
    candidates.filter((m) => !m.facts.tests && answers(need, m.facts) > 0);
  const missing = new Map(unmet.flatMap(answering).map((m) => [m.file, m.facts.package ?? []]));
  if (missing.size === 0) return undefined;
  const named = [...missing].slice(0, 5).map(([file, name]) => `${dataRef(name)} (${file})`);
  return `The tests refer to a policy that was not loaded: ${named.join(', ')}. Add it to \`paths\`, or pass the folder that holds both.`;
}
