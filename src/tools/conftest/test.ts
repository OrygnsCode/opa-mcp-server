/**
 * `conftest_test` -- evaluate configuration files against Rego policies
 * using the `conftest test` command.
 *
 * Conftest is the standard CLI for policy-as-code testing of Kubernetes
 * manifests, Terraform plans, Dockerfiles, Helm charts, and any other
 * structured configuration. This tool surfaces pass/fail/warn results
 * per file and per namespace so an LLM can explain exactly which policies
 * fired and why.
 *
 * `passed` means that rules conftest understands ran on configs that hold
 * something, and none failed. conftest itself also passes a config it did not
 * read (an empty file, a second YAML document it missed), a rule it cannot
 * read (`deny := true`), one that broke on a built-in error, and a namespace
 * with no rules. Each of those makes `passed` false here, with the reason in
 * `notChecked`. What is worth knowing without being doubtful goes in the
 * warnings.
 *
 * Exit codes, measured with conftest 0.69.0: 0 for a pass, 1 for a denial, 2
 * for a denial with warnings under --fail-on-warn, and all print the full
 * result JSON. A command error also exits 1; it is told apart by stdout
 * holding no results. Any exit code with parseable results is an outcome, not
 * a malfunction.
 */
import { dirname, parse } from 'node:path';

import { z } from 'zod';

import type { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../../config.js';
import { conftestCapabilities } from '../../lib/conftest-capabilities.js';
import {
  CONFTEST_PARSERS,
  ConftestCli,
  drivePath,
  isConftestParser,
  parseConftestResults,
  type ConftestFileResult,
  type ConftestParser,
  type ConftestTestInput,
} from '../../lib/conftest-cli.js';
import { parserFor } from '../../lib/conftest-parsers.js';
import { conftestFileReadsAllowed, scanForFileReads } from '../../lib/conftest-file-reads.js';
import {
  importRefusal,
  inlineImportRefusal,
  isImportingParser,
} from '../../lib/conftest-imports.js';
import { err, ok } from '../../lib/errors.js';
import { mapSubprocessFailure, validatePaths, withToolEnvelope } from '../../lib/tool-helpers.js';
import type { ToolEnvelope } from '../../types.js';
import { runShowingErrors } from './_builtin-errors.js';
import {
  likelyParser,
  listConfigs,
  listed,
  readConfig,
  readConfigFile,
  type ConfigReading,
} from './_configs.js';
import { defaultPolicyDir } from './_default-policy.js';
import { conftestFailure } from './_failure.js';
import {
  allPackages,
  fieldReadOnly,
  ignoredRules,
  inNamespaces,
  missingData,
  namespacesWithChecks,
  readPolicyModules,
  type PolicyModule,
} from './_policy-rules.js';
import { capabilitiesField, policyField, v0Field } from './_policy-options.js';
import { projectSettingsWarning } from './_project-settings.js';
import { shrinkResults, type Omitted } from './_shrink.js';
import { normalizeYaml } from './_yaml-documents.js';

const PARSER_LIST = CONFTEST_PARSERS.join(', ');

const ConftestTestFields = {
  files: z
    .array(z.string())
    .optional()
    .describe(
      'Configuration files or folders to evaluate, inside an allowed root (OPA_MCP_ALLOWED_PATHS). ' +
        'Mutually exclusive with `inlineConfig`.',
    ),
  inlineConfig: z
    .string()
    .optional()
    .describe(
      'Configuration text to evaluate, e.g. a Kubernetes manifest. Read as YAML unless ' +
        '`inlineConfigParser` says otherwise. Mutually exclusive with `files`.',
    ),
  inlineConfigParser: z
    .enum(CONFTEST_PARSERS)
    .optional()
    .describe('Format of `inlineConfig`. Defaults to yaml.'),
  parser: z
    .enum(CONFTEST_PARSERS)
    .optional()
    .describe(
      'Format of all `files`, for names that do not give it (e.g. json for a `.tfstate`). ' +
        'By default conftest goes by each extension.',
    ),
  policy: policyField.describe(
    'Folder or file with Rego policies, or several, inside an allowed root. ' +
      'Defaults to `./policy`. Mutually exclusive with `inlinePolicy`.',
  ),
  inlinePolicy: z
    .string()
    .optional()
    .describe(
      'Rego policy source, in `package main` or the package given as `namespace`. ' +
        'Mutually exclusive with `policy`.',
    ),
  namespace: z
    .string()
    .optional()
    .describe('Rego package to test. Defaults to `main`; `allNamespaces: true` tests all of them.'),
  allNamespaces: z
    .boolean()
    .optional()
    .describe('Test the policies of every namespace. Overrides `namespace`.'),
  data: z
    .array(z.string())
    .optional()
    .describe('Folders or files of YAML and JSON data for the policies, inside an allowed root.'),
  combine: z
    .boolean()
    .optional()
    .describe(
      'Evaluate all files together: `input` becomes an array of `{path, contents}`, ' +
        'which the policy has to iterate.',
    ),
  failOnWarn: z
    .boolean()
    .optional()
    .describe('Return `passed: false` even when only warnings (no hard failures) are present.'),
  ignore: z
    .string()
    .optional()
    .describe('Regular expression; files whose path matches are left out.'),
  strictBuiltinErrors: z
    .boolean()
    .optional()
    .describe(
      'A built-in error in a rule makes `passed` false. Default true; false ignores them, as conftest does.',
    ),
  capabilities: capabilitiesField,
  v0Compatible: v0Field,
};

type Input = z.infer<z.ZodObject<typeof ConftestTestFields>>;

export interface ConftestTestOutput {
  /**
   * `true` when no rule failed (nor warned, with `failOnWarn`), at least one
   * was evaluated, and `notChecked` is empty.
   */
  passed: boolean;
  /**
   * What this run did not check although it was asked to, one sentence each
   * with what to change. Any entry makes `passed` false.
   */
  notChecked?: string[];
  /**
   * Set when nothing was evaluated at all: the namespace holds no `deny`,
   * `violation` or `warn` rule that conftest can read, or the configs hold
   * nothing, so every file "passed" unchecked.
   */
  nothingEvaluated?: boolean;
  /** The namespaces that hold rules, when this run did not test them all. */
  namespacesWithRules?: string[];
  /** One entry per (file, namespace) pair conftest evaluated, arrays always present. */
  results: ConftestFileResult[];
  /** What the response cap left out of `results`. */
  omitted?: Omitted;
  summary: {
    /** Distinct files with at least one rule evaluated and no failure in any namespace. */
    passed: number;
    /** Distinct files no rule was evaluated against, or that conftest did not read whole. */
    unchecked: number;
    /** Distinct files with at least one failure in any namespace. */
    failed: number;
    /** Warning messages across all entries. */
    warnings: number;
    /** Skipped-rule messages across all entries. */
    skipped: number;
    /** Rules an `exception` waived, across all entries. */
    exceptions?: number;
    /** Rule evaluations that passed across all entries (conftest's `successes`). */
    successes: number;
    /** Failure messages across all entries. */
    failures: number;
  };
}

export function registerConftestTest(server: McpServer, config: Config): void {
  const conftest = new ConftestCli(config);

  server.registerTool(
    'conftest_test',
    {
      title: 'Conftest test',
      description:
        'Check configuration files (Kubernetes manifests, Terraform plans, Helm output, Dockerfiles, any YAML/JSON/HCL/TOML/INI) against Rego policies with `conftest test`. Give the configuration as `files` or `inlineConfig`, and the policy as `policy` or `inlinePolicy` (neither: `./policy`). Returns failures, warnings and passes per file and namespace. `passed` means every config was read and every rule ran: where conftest itself would pass a run that checked nothing or not everything, it is false and `notChecked` says why. Policies run with network built-ins such as http.send, and may not read other files by name.',
      inputSchema: z.strictObject(ConftestTestFields),
      annotations: {
        // Runs Rego supplied by the caller; a policy can reach, and write to, a remote system through http.send.
        readOnlyHint: false,
        openWorldHint: true,
      },
    },
    async (input, { mcpReq: { signal } }) => {
      return withToolEnvelope<ConftestTestOutput>(
        config,
        () => conftestTest(conftest, config, input, signal),
        { shrink: shrinkResults<ConftestTestOutput>() },
      );
    },
  );
}

async function conftestTest(
  conftest: ConftestCli,
  config: Config,
  input: Input,
  signal: AbortSignal,
): Promise<ToolEnvelope<ConftestTestOutput>> {
  // ── Mutual exclusion checks ──────────────────────────────────────────
  if (input.files?.length && input.inlineConfig !== undefined) {
    return err('INVALID_INPUT', '`files` and `inlineConfig` are mutually exclusive.');
  }
  if (!input.files?.length && input.inlineConfig === undefined) {
    return err(
      'INVALID_INPUT',
      'Provide either `files` (array of config file paths) or `inlineConfig` (inline config string).',
    );
  }
  if (input.policy !== undefined && input.inlinePolicy !== undefined) {
    return err('INVALID_INPUT', '`policy` and `inlinePolicy` are mutually exclusive.');
  }

  // The schema restricts parser names to the closed set, and the check is
  // repeated here because the name becomes part of a temp file path: this
  // must never see free text there, whatever path it was reached by.
  for (const [field, value] of [
    ['inlineConfigParser', input.inlineConfigParser],
    ['parser', input.parser],
  ] as const) {
    if (value !== undefined && !isConftestParser(value)) {
      return err('INVALID_INPUT', `\`${field}\` must be one of: ${PARSER_LIST}.`, {
        details: { [field]: value },
      });
    }
  }

  // ── Path validation ──────────────────────────────────────────────────
  let files: string[] = [];
  if (input.files?.length) {
    const v = validatePaths(input.files, config, { mustExist: true });
    if (!v.ok) return v.error;
    files = v.resolved;
  }
  let policy: string[] = [];
  if (input.policy !== undefined) {
    const v = validatePaths([input.policy].flat(), config, { mustExist: true });
    if (!v.ok) return v.error;
    policy = v.resolved;
  } else if (input.inlinePolicy === undefined) {
    const d = defaultPolicyDir(config, { mustExist: true, inline: true });
    if (!d.ok) return d.error;
    policy = [d.path];
  }
  let data: string[] = [];
  if (input.data?.length) {
    const v = validatePaths(input.data, config, { mustExist: true });
    if (!v.ok) return v.error;
    data = v.resolved;
  }

  // ── What the policies and the configs may read ───────────────────────
  const fileReads = conftestFileReadsAllowed() && !config.isolatePolicies;
  const capabilities = await conftestCapabilities(conftest, config, {
    requested: input.capabilities,
    fileReads,
    signal,
  });
  if (!capabilities.ok) return capabilities.error;
  if (!fileReads && !capabilities.enforced) {
    const refused = await scanForFileReads({ inline: input.inlinePolicy, paths: policy });
    if (refused) return refused;
  }

  const configs = await listConfigs(files);
  const inline = inlineConfig(input);
  if (!inline.ok) return inline.error;
  const importing = configs.files.flatMap((path) => {
    const parser = input.parser ?? parserFor(path);
    return isImportingParser(parser) ? [{ path, parser }] : [];
  });
  const drive = drivePath([...policy, ...data]).cwd;
  const cwd = includeFolder(importing, drive) ?? drive;
  if (!fileReads) {
    const parser = inline.parser;
    const refused =
      inline.text !== undefined && isImportingParser(parser)
        ? inlineImportRefusal(inline.text, parser)
        : await importRefusal(importing, cwd, config);
    if (refused) return refused;
  }

  // ── Run conftest ─────────────────────────────────────────────────────
  const namespaces = (input.namespace ?? '')
    .split(',')
    .map((n) => n.trim())
    .filter((n) => n !== '');
  const testArgs: ConftestTestInput = {
    ...(inline.text !== undefined ? { inlineConfig: inline.text } : { files }),
    ...(input.inlinePolicy !== undefined ? { inlinePolicy: input.inlinePolicy } : { policy }),
    ...(input.inlineConfigParser && { inlineConfigParser: input.inlineConfigParser }),
    ...(input.parser && { parser: input.parser }),
    ...(namespaces.length > 0 && { namespace: namespaces }),
    ...(data.length > 0 && { data }),
    ...(input.allNamespaces && { allNamespaces: true }),
    ...(input.combine && { combine: true }),
    ...(input.failOnWarn && { failOnWarn: true }),
    ...(input.ignore && { ignore: input.ignore }),
    ...(input.v0Compatible && { regoV0: true }),
    ...(capabilities.json !== undefined && { capabilities: capabilities.json }),
    ...(cwd !== undefined && { cwd }),
  };
  const run = await runShowingErrors(
    (showBuiltinErrors) => conftest.test({ ...testArgs, showBuiltinErrors }, signal),
    input.strictBuiltinErrors ?? true,
  );
  const { result } = run;

  // ── Map universal subprocess failures ────────────────────────────────
  const subprocessFailure = mapSubprocessFailure(result, 'conftest');
  if (subprocessFailure) return subprocessFailure;

  // ── No results: a command-level error ────────────────────────────────
  const results = parseConftestResults(result.stdout);
  if (results === null) {
    return conftestFailure('test', result, {
      v0Compatible: input.v0Compatible,
      parser: input.parser ?? input.inlineConfigParser,
      ignore: input.ignore,
      ...(inline.assumed && { assumedYaml: input.inlineConfig }),
    });
  }

  // ── Results on stdout: an outcome, whatever the exit code ────────────
  const notChecked: string[] = [];
  const warnings: string[] = [];

  const modules = await readPolicyModules({ inline: input.inlinePolicy, paths: policy });
  const patterns = namespaces.length > 0 ? namespaces : ['main'];
  const tested = input.allNamespaces ? allPackages(modules) : patterns;

  const readings =
    inline.reading !== undefined
      ? new Map([['<inline>', inline.reading]])
      : await readConfigs(configs.files, results, input);
  const empty = [...readings].filter(([, r]) => r.empty).map(([file]) => file);
  const unread = [...readings].filter(([, r]) => r.unread !== undefined);
  const allEmpty = readings.size > 0 && empty.length === readings.size;
  const rules = ignoredRules(modules, tested);
  const reported = results.some((r) => r.failures.length + r.warnings.length > 0);
  const noReadableRule =
    !reported && rules.working === 0 && rules.ignored.some((rule) => !rule.unsure);

  let namespacesWithRules: string[] | undefined;
  let nothingEvaluated = false;
  if (allEmpty) {
    nothingEvaluated = true;
    notChecked.push(
      `${empty.length === 1 ? `${empty[0]} holds` : `All ${empty.length} files hold`} nothing to check: no content, only comments, null or an empty list. If a command wrote it, see whether that command failed.`,
    );
  } else if (noReadableRule) {
    nothingEvaluated = true;
  } else if (evaluatedNothing(results)) {
    nothingEvaluated = true;
    namespacesWithRules = input.allNamespaces
      ? []
      : await probeNamespaces(conftest, testArgs, signal);
    const where = input.allNamespaces
      ? 'in any namespace'
      : `in namespace ${patterns.map((n) => `\`${n}\``).join(', ')}`;
    notChecked.push(
      `No rule was evaluated ${where}: conftest found no \`deny\`, \`violation\` or \`warn\` rule there, so no file was checked. ` +
        (namespacesWithRules?.length
          ? `Namespaces with rules: ${namespacesWithRules.join(', ')}. Pass one as \`namespace\`, or set \`allNamespaces: true\`.`
          : 'Check that the policy declares those rules as sets of strings or of objects with a `msg`.'),
    );
  }

  // ── Configs ──────────────────────────────────────────────────────────
  if (empty.length > 0 && !allEmpty) {
    warnings.push(
      `Nothing to check in ${empty.length} of ${readings.size} files: ${listed(empty)}.`,
    );
  }
  for (const [file, reading] of unread.slice(0, 5)) notChecked.push(`${file}: ${reading.unread}`);
  if (unread.length > 5) {
    notChecked.push(`${unread.length - 5} more files were not read whole for the same reasons.`);
  }
  // With `ignore`, which of them were left out on purpose is for Go to say.
  if (configs.skipped.length > 0 && !input.ignore) {
    warnings.push(
      `Not read, since conftest has no parser for the name: ${listed(configs.skipped)}. Render a template first; pass any other file in \`files\` with \`parser\`.`,
    );
  }

  // ── Rules ────────────────────────────────────────────────────────────
  if (run.errors.length > 0) {
    notChecked.push(
      `A built-in failed, which leaves the rule that called it without a result: ${listed(run.errors, 3)}. conftest stops at the first rule this happens in. Fix the rule, or pass \`strictBuiltinErrors: false\` to accept it.`,
    );
  }
  if (run.unsupported) {
    warnings.push(
      'This conftest cannot report built-in errors (0.46 and later can), so a rule that broke on a config reads as passed.',
    );
  }
  const describe = (ignored: typeof rules.ignored): string =>
    listed(ignored.map((r) => `${r.rule} ${r.why}`));
  const lost = rules.ignored.filter((r) => !r.unsure && (r.denies || input.failOnWarn));
  if (lost.length > 0) {
    notChecked.push(
      `conftest cannot report anything from: ${describe(lost)}. It reads sets of strings or of objects with a \`msg\`: \`deny contains msg if { ... }\`.`,
    );
  }
  const minor = rules.ignored.filter((r) => !lost.includes(r));
  if (minor.length > 0) warnings.push(`conftest does not report: ${describe(minor)}.`);

  const field = input.combine && !reported ? fieldReadOnly(modules, tested) : undefined;
  if (field !== undefined) {
    notChecked.push(
      `With \`combine\`, input is an array of {path, contents}, and the policy reads input.${field} as for a single file, so no rule saw a config. Leave \`combine\` out, or iterate: \`some file in input\`, then \`file.contents.${field}\`.`,
    );
  }
  if (data.length === 0) {
    const missing = missingData(modules, tested);
    if (missing.length > 0) {
      warnings.push(
        `The policy reads ${listed(missing)}, which nothing loaded provides, so rules that depend on it saw no value. Pass the folder that holds it as \`data\`.`,
      );
    }
  }
  const untested = input.allNamespaces ? [] : untestedNamespaces(modules, patterns);
  if (!nothingEvaluated) {
    for (const name of namespaces) {
      if (/[*?[]/.test(name) || !evaluatedNothing(results.filter((r) => r.namespace === name))) {
        continue;
      }
      notChecked.push(`Namespace ${name} holds no rule that conftest runs.`);
    }
  }
  if (untested.length > 0 && namespacesWithRules === undefined) {
    namespacesWithRules = namespacesWithChecks(modules);
    if (input.namespace === undefined) {
      warnings.push(
        `Only namespace main was tested. ${listed(untested)} also hold${untested.length === 1 ? 's' : ''} rules: pass \`namespace\`, or \`allNamespaces: true\`.`,
      );
    }
  }

  const settings = await projectSettingsWarning(
    'test',
    [...policy, ...files],
    {
      ...input,
      namespace: input.namespace ?? input.allNamespaces,
      strictBuiltinErrors: input.strictBuiltinErrors ?? true,
    },
    config,
  );
  if (settings !== undefined) warnings.push(settings);

  const unchecked = new Set(
    nothingEvaluated || field !== undefined
      ? results.map((r) => r.filename)
      : [...empty, ...unread.map(([file]) => file)],
  );
  const summary = buildSummary(results, unchecked);
  return ok<ConftestTestOutput>(
    {
      passed:
        result.exitCode === 0 &&
        summary.failures === 0 &&
        !(input.failOnWarn && summary.warnings > 0) &&
        !nothingEvaluated &&
        notChecked.length === 0,
      ...(notChecked.length > 0 && { notChecked }),
      ...(nothingEvaluated && { nothingEvaluated }),
      ...(namespacesWithRules !== undefined && { namespacesWithRules }),
      results,
      summary,
    },
    warnings,
  );
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

type InlineConfig =
  | {
      ok: true;
      text?: string;
      parser?: ConftestParser;
      /** Read as YAML because no parser was named. */
      assumed?: boolean;
      reading?: ConfigReading;
    }
  | { ok: false; error: ToolEnvelope<never> };

/**
 * The inline config as it will be written for conftest: YAML documents it
 * would miss are set apart the way it needs, and text that is plainly another
 * format is sent back instead of passing as one long YAML string.
 */
function inlineConfig(input: Input): InlineConfig {
  const text = input.inlineConfig;
  if (text === undefined) return { ok: true };
  const named = input.parser ?? input.inlineConfigParser;
  const parser = named ?? 'yaml';
  const reading = readConfig(text, parser);
  if (reading.plainText && named === undefined) {
    const guess = likelyParser(text);
    return {
      ok: false,
      error: err('INVALID_INPUT', 'The inline config is plain text to a YAML parser.', {
        hint:
          guess !== undefined
            ? `It looks like ${guess}: set \`inlineConfigParser\` to ${guess}.`
            : 'Set `inlineConfigParser` to its format, for example dockerfile, hcl2 or dotenv.',
      }),
    };
  }
  const known = { ok: true, parser, assumed: named === undefined } as const;
  if (parser !== 'yaml' || reading.unread === undefined || reading.plainText) {
    return { ...known, text, reading };
  }
  const normalized = normalizeYaml(text);
  return { ...known, text: normalized, reading: readConfig(normalized, parser) };
}

/**
 * HOCON includes are looked up in the working directory, so conftest runs in
 * the folder of the first HOCON file, if the policies' drive allows it.
 */
function includeFolder(
  importing: ReadonlyArray<{ path: string; parser: string }>,
  drive: string | undefined,
): string | undefined {
  const hocon = importing.find((f) => f.parser === 'hocon');
  if (hocon === undefined) return undefined;
  const root = (path: string): string => parse(path).root.toLowerCase();
  return drive === undefined || root(drive) === root(hocon.path) ? dirname(hocon.path) : undefined;
}

/** What the files conftest tested hold, by path. */
async function readConfigs(
  files: readonly string[],
  results: readonly ConftestFileResult[],
  input: Input,
): Promise<Map<string, ConfigReading>> {
  const readings = new Map<string, ConfigReading>();
  // --combine reports one entry, "Combined", for all of them, so which ones
  // `ignore` left out is not known.
  const named = !input.combine && results.length > 0;
  if (!named && input.ignore) return readings;
  const names = new Set(results.map((r) => r.filename));
  for (const file of files) {
    if (named && !names.has(file)) continue;
    const reading = await readConfigFile(file, input.parser ?? parserFor(file));
    if (reading !== undefined) readings.set(file, reading);
  }
  return readings;
}

/** Whether conftest evaluated no rule for any file: `0 tests` in its own summary. */
function evaluatedNothing(results: ConftestFileResult[]): boolean {
  return results.every(
    (r) =>
      r.successes +
        r.failures.length +
        r.warnings.length +
        r.exceptions.length +
        r.skipped.length ===
      0,
  );
}

/** Namespaces with rules that none of `patterns` names. */
function untestedNamespaces(
  modules: readonly PolicyModule[],
  patterns: readonly string[],
): string[] {
  return namespacesWithChecks(modules).filter((name) => !inNamespaces(name, patterns));
}

/**
 * The namespaces that hold rules, found by running the same test with
 * `--all-namespaces`. Undefined when that run fails, so the caller can still
 * report the empty run.
 */
async function probeNamespaces(
  conftest: ConftestCli,
  input: ConftestTestInput,
  signal: AbortSignal,
): Promise<string[] | undefined> {
  let results: ConftestFileResult[] | null;
  try {
    const { namespace: _, ...rest } = input;
    const probe = await conftest.test({ ...rest, allNamespaces: true, failOnWarn: false }, signal);
    results = parseConftestResults(probe.stdout ?? '');
  } catch {
    return undefined;
  }
  if (results === null) return undefined;
  const found = new Set<string>();
  for (const r of results) {
    const checks = r.successes + r.failures.length + r.warnings.length + r.exceptions.length;
    if (checks > 0) found.add(r.namespace);
  }
  return [...found].sort();
}

/** Counts over the results. A file in `unchecked` counts as such unless it failed. */
function buildSummary(
  results: ConftestFileResult[],
  unchecked: ReadonlySet<string>,
): ConftestTestOutput['summary'] {
  // conftest emits one entry per (file, namespace); with --all-namespaces a
  // file appears once per namespace, so files are counted by name.
  const failedFiles = new Set<string>();
  const checkedFiles = new Set<string>();
  const allFiles = new Set<string>();
  let warnings = 0;
  let skipped = 0;
  let exceptions = 0;
  let successes = 0;
  let failures = 0;

  for (const r of results) {
    allFiles.add(r.filename);
    if (r.failures.length > 0) failedFiles.add(r.filename);
    const checks = r.successes + r.failures.length + r.warnings.length + r.exceptions.length;
    if (checks > 0 && (r.failures.length > 0 || !unchecked.has(r.filename))) {
      checkedFiles.add(r.filename);
    }
    warnings += r.warnings.length;
    skipped += r.skipped.length;
    exceptions += r.exceptions.length;
    successes += r.successes;
    failures += r.failures.length;
  }

  return {
    passed: [...checkedFiles].filter((f) => !failedFiles.has(f)).length,
    unchecked: allFiles.size - checkedFiles.size,
    failed: failedFiles.size,
    warnings,
    skipped,
    ...(exceptions > 0 && { exceptions }),
    successes,
    failures,
  };
}
