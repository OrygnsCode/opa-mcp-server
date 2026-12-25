/**
 * `rego_migrate_v1` -- migrate Rego v0 to Rego v1, one module or a project.
 *
 *   1. `opa parse --v0-compatible` locates every rule named with a word v1
 *      reserves and every call to a built-in v1 removed; see
 *      lib/rego-migrate.ts for how each is rewritten. Names are settled over
 *      all the modules given.
 *   2. `opa fmt --rego-v1` converts the rewritten source: `if`, `contains`,
 *      `:=` for rule values, `import rego.v1`.
 *   3. `opa check` compiles the results together as Rego v1, and on failure the
 *      originals as v0, to tell what the migration broke from what was
 *      missing before it (lib/migration-project.ts).
 *   4. Given `inputs`, the original is evaluated as v0 and the result as v1
 *      against each one, and every rule is compared, along with any `queries`,
 *      which is how functions get compared (lib/migration-compare.ts).
 *
 * The converted text of a `source` is returned even when check finds remaining
 * issues, so the caller can inspect it and decide how to resolve them. Files
 * are left as they are unless `write` is set.
 */
import { readFile } from 'node:fs/promises';
import { dirname } from 'node:path';
import { z } from 'zod';

import type { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../../config.js';
import { err, ok } from '../../lib/errors.js';
import {
  MigrationComparer,
  NotEvaluated,
  type ComparedPackage,
  type MigrationEquivalence,
} from '../../lib/migration-compare.js';
import {
  ProjectCompiler,
  ProjectConverter,
  shownPath,
  Stage,
  type ConversionError,
  type ConversionFailure,
  type ConvertedModule,
  type ConvertedProject,
  type ModuleText,
  type ProjectError,
  type Verdict,
} from '../../lib/migration-project.js';
import { OpaCli } from '../../lib/opa-cli.js';
import { fitPrefix } from '../../lib/output.js';
import { brokenInput } from '../../lib/json-coerce.js';
import { expandRegoPaths } from '../../lib/rego-files.js';
import {
  calledNames,
  documentRules,
  functionRules,
  isReservedInV1,
  packagePath,
  packageQuery,
  readsExternalData,
  renameProjectRefs,
  type MigrationRewrite,
} from '../../lib/rego-migrate.js';
import { dataQuerySegments, dataRef } from '../../lib/loaded-rules.js';
import { replaceFiles } from '../../lib/replace-files.js';
import { compactDiff } from '../../lib/text-diff.js';
import {
  sanitizeInlinePathsDeep,
  validatePaths,
  withToolEnvelope,
} from '../../lib/tool-helpers.js';
import type { ToolEnvelope } from '../../types.js';

export type { MigrationDifference, MigrationEquivalence } from '../../lib/migration-compare.js';

/** Most inputs one migration is checked against. */
const MAX_INPUTS = 20;

/** Most expressions compared besides the package's rules. */
const MAX_QUERIES = 10;

/** Most modules one call converts, two opa processes each. */
const MAX_MODULES = 500;

/** Most errors listed for a project. */
const MAX_ERRORS_LISTED = 30;

/** Characters of diff a project result holds before the rest is left out. */
const MAX_DIFF_CHARS = 30_000;

/**
 * Built-ins that can return a different value each time a policy is
 * evaluated. `time.now_ns` is not here: both sides get the same clock.
 */
const UNSTABLE_BUILTINS = [
  'http.send',
  'io.jwt.decode_verify',
  'io.jwt.encode_sign',
  'io.jwt.encode_sign_raw',
  'net.lookup_ip_addr',
  'rand.intn',
  'uuid.rfc4122',
];

const RegoMigrateV1Input = {
  source: z.string().min(1).optional().describe('Text of one Rego v0 module. Not with `paths`.'),
  paths: z
    .array(z.string())
    .min(1)
    .optional()
    .describe(
      'Policy files or folders to migrate together: what is loaded together, libraries included. Inside an allowed root.',
    ),
  write: z
    .boolean()
    .optional()
    .describe(
      'With `paths`: replace the files, all or none, and only if the result compiles and no input decides differently. Default: change nothing and return diffs.',
    ),
  inputs: z
    .array(z.unknown())
    .min(1)
    .max(MAX_INPUTS)
    .optional()
    .describe(
      `Up to ${MAX_INPUTS} inputs to compare the two versions on: every rule that is not a function, by value and type. \`[{}]\` compares the project's own tests.`,
    ),
  queries: z
    .array(z.string().min(1))
    .min(1)
    .max(MAX_QUERIES)
    .optional()
    .describe(
      `Up to ${MAX_QUERIES} more expressions to compare on \`inputs\`, which is how functions are compared: \`data.lib.label_ok(input.name)\`. Use the old name of a renamed rule.`,
    ),
  dataPaths: z
    .array(z.string())
    .optional()
    .describe(
      'What the policy needs and is not to be migrated here: data files it reads, and v0 modules it calls. Inside an allowed root.',
    ),
};

export interface RegoMigrateV1Output {
  /** The source as provided -- returned for side-by-side comparison. */
  original: string;
  /** The migrated source. Identical to `original` when no changes were needed. */
  migrated: string;
  /** Whether migration changed anything. */
  changed: boolean;
  /** Whether `opa check` found no errors in the migrated source. */
  valid: boolean;
  /**
   * Functions and rules the source uses that neither it nor `dataPaths`
   * defines. Everything else was checked.
   */
  definedElsewhere?: string[];
  /** Structured errors from `opa check`. Empty when `valid` is true. */
  errors: ProjectError[];
  /** Names changed before formatting, by line of the original. */
  rewrites: MigrationRewrite[];
  /** What was renamed or added, and anything else to check, one sentence each. */
  notes: string[];
  /** Present when `inputs` was given, the source was migrated, and the result is valid. */
  equivalence?: MigrationEquivalence;
}

/** One file of a project that changes, or that could not be converted. */
export interface MigratedFile {
  /** Path below `root`. */
  file: string;
  /** Why the file could not be converted. */
  errors?: ConversionError[];
  /** Names changed besides the syntax, by line of the original. */
  rewrites?: MigrationRewrite[];
  notes?: string[];
  /** What changes, whitespace aside. */
  diff?: string;
}

export interface RegoMigrateProjectOutput {
  /** Whether every file was converted and they compile together as Rego v1. */
  valid: boolean;
  /** Set when `write` was asked for: whether the files were replaced. */
  written?: boolean;
  summary: { files: number; changed: number; unchanged: number; failed: number };
  /** The folder `files` are named from. */
  root: string;
  definedElsewhere?: string[];
  errors?: ProjectError[];
  errorsOmitted?: number;
  equivalence?: MigrationEquivalence;
  notes?: string[];
  /** The files that change or failed; the rest are counted in `summary`. */
  files: MigratedFile[];
  filesOmitted?: number;
  diffsOmitted?: number;
}

/** The error for a `source` that could not be converted. */
function conversionError(failure: ConversionFailure, module: ConvertedModule): ToolEnvelope<never> {
  const first = failure.errors[0];
  if (failure.step === 'parse') {
    return err(
      'INVALID_REGO',
      `The source parses as neither Rego v0 nor Rego v1${first?.message ? `: ${first.message}` : ''}${first?.line ? ` (line ${first.line})` : ''}.`,
      {
        hint: 'Fix the syntax at the line given, then migrate again.',
        details: failure.stderr ? { stderr: failure.stderr } : { errors: failure.errors },
      },
    );
  }
  const place = first
    ? first.in === 'original'
      ? `line ${first.line}`
      : `line ${first.line} of the ${first.in}${first.text ? ` (\`${first.text}\`)` : ''}`
    : '';
  const more = failure.errors.length > 1 ? ` (and ${failure.errors.length - 1} more)` : '';
  return err(
    'INVALID_REGO',
    first
      ? `opa fmt --rego-v1 could not convert ${place}: ${first.message}${more}.`
      : 'opa fmt --rego-v1 could not convert the source.',
    {
      hint: 'Change what is named by hand, then migrate again. Each error says whether its line is one of the original, of a helper added to it, or of the formatted output.',
      details: {
        errors: failure.errors,
        rewrites: module.rewrites,
        notes: module.notes,
        ...(failure.stderr ? { stderr: failure.stderr } : {}),
      },
    },
  );
}

const list = (names: readonly string[], most = 5): string =>
  names
    .slice(0, most)
    .map((n) => `\`${n}\``)
    .join(', ') + (names.length > most ? ` and ${names.length - most} more` : '');

/** The folder that holds all of `files`. */
function commonFolder(files: readonly string[]): string {
  let folder = dirname(files[0]!);
  const holds = (file: string) => !/^(\.\.(\/|$)|[A-Za-z]:|\/)/.test(shownPath(folder, file));
  while (!files.every(holds) && dirname(folder) !== folder) folder = dirname(folder);
  return folder;
}

/** What has to be said about a comparison so that it is not read as more than it is. */
function comparisonNotes(
  modules: readonly ConvertedModule[],
  all: readonly ConvertedModule[],
  options: { rules: string[]; hasData: boolean; hasQueries: boolean; clock: boolean },
): string[] {
  const notes: string[] = [];
  const packages = all.map((m) => packagePath(m.ast)).filter((p) => p !== undefined);
  if (!options.hasData && modules.some((m) => readsExternalData(m.ast, packages))) {
    notes.push(
      'The policy reads `data` outside its own package and no `dataPaths` define it, so every such reference was undefined on both sides and the rules that use them agree about nothing. Pass `dataPaths` with the data the policy is deployed with.',
    );
  }
  const functions = [...new Set(modules.flatMap((m) => functionRules(m.ast)))].sort();
  if (functions.length > 0 && !options.hasQueries) {
    notes.push(
      `${options.rules.length === 0 ? 'Nothing was compared: ' : ''}the functions ${list(functions, 20)} have no value without arguments; pass \`queries\` that call them to compare them.`,
    );
  } else if (options.rules.length === 0 && !options.hasQueries) {
    notes.push('The package defines no rules, so nothing was compared.');
  }
  if (options.clock) {
    notes.push(
      '`time.now_ns()` gave both sides the same time, so rules that read the clock were compared.',
    );
  }
  const called = new Set(modules.flatMap((m) => [...calledNames(m.ast)]));
  const unstable = UNSTABLE_BUILTINS.filter((b) => called.has(b));
  if (unstable.length > 0) {
    notes.push(
      `${unstable.map((b) => `\`${b}\``).join(', ')} can return something different each time the policy is evaluated, and each side is evaluated separately, so a difference in a rule that depends on it need not come from the migration.`,
    );
  }
  return notes;
}

/** `future.keywords.not` changes how `not` evaluates, so a rule that negates an input deserves a look. */
const importsNot = (text: string | undefined): boolean =>
  /^\s*import\s+future\.keywords\.not\b/m.test(text ?? '');
const NOT_NOTE =
  'The result imports `future.keywords.not`, which changes how `not` evaluates; see the OPA documentation of that import. Probe each rule that negates an expression on an input field with that field missing, null and of the wrong type, or rewrite it to negate a helper rule over a bound value (`not trusted(c)`); then the import can go.';

/** The packages of `modules`, each with the rules all its modules define. */
function comparedPackages(
  modules: readonly ConvertedModule[],
  project: ConvertedProject,
  qualified: boolean,
): ComparedPackage[] {
  const byQuery = new Map<string, { path: string[]; rules: Set<string> }>();
  for (const m of modules) {
    const path = packagePath(m.ast);
    const query = packageQuery(m.ast);
    if (path === undefined || query === undefined) continue;
    const entry = byQuery.get(query) ?? { path, rules: new Set() };
    for (const rule of documentRules(m.ast)) entry.rules.add(rule);
    byQuery.set(query, entry);
  }
  const paths = project.modules.map((m) => packagePath(m.ast) ?? []);
  return [...byQuery].map(([query, { path, rules }]) => ({
    prefix: qualified ? `${dataRef(path)}.` : '',
    query,
    rules: [...rules].sort(),
    renamed: project.names.renamed.get(JSON.stringify(path)) ?? new Map<string, string>(),
    nested: new Set(
      paths
        .filter((p) => p.length > path.length && path.every((seg, i) => p[i] === seg))
        .map((p) => p[path.length]!)
        .filter((name) => !rules.has(name)),
    ),
  }));
}

/** The package of a module as its rules are addressed, `data.lib.k8s`. */
const packageName = (m: ConvertedModule): string =>
  ['data', ...(packagePath(m.ast) ?? [])].join('.');

/** Everything both forms of the tool do once the modules are converted. */
interface Checked {
  verdict: Verdict;
  equivalence?: MigrationEquivalence;
  notes: string[];
}

async function checkAndCompare(
  opa: OpaCli,
  config: Config,
  project: ConvertedProject,
  request: {
    inputs: unknown[] | undefined;
    queries: string[] | undefined;
    dataPaths: string[];
    /** Name rules by their full path, as a project with many packages needs. */
    qualified: boolean;
    signal: AbortSignal | undefined;
  },
): Promise<Checked> {
  const { inputs, queries, signal } = request;
  const reported = project.modules.filter((m) => !m.companion);
  const notes: string[] = [];
  const stage = await Stage.create(project.modules);
  let verdict: Verdict | undefined;
  try {
    const compiler = new ProjectCompiler(opa, config, project, stage, signal);
    verdict = await compiler.verdict();
    if (verdict.definedElsewhere.length > 0) {
      const several = verdict.definedElsewhere.length > 1;
      const bare = verdict.definedElsewhere.filter((name) => !name.startsWith('data.'));
      notes.push(
        `${list(verdict.definedElsewhere)} ${several ? 'are' : 'is'} not defined in what was given, before or after the migration. ` +
          (verdict.unchecked
            ? 'opa could not check the rest without that.'
            : 'The rest was checked with a stand-in.') +
          ` Pass the modules that define ${several ? 'them' : 'it'} in \`dataPaths\`${request.qualified ? ' or `paths`' : ''} to check those calls too.` +
          (bare.length > 0
            ? ` ${list(bare)} can only be a rule in another file of the same package; if there is none, the original does not compile either.`
            : ''),
      );
      const reserved = verdict.definedElsewhere.filter((name) => {
        const last = dataQuerySegments(name)?.at(-1);
        return last !== undefined && isReservedInV1(last);
      });
      if (reserved.length > 0) {
        notes.push(
          `No rule can be called ${list(reserved)} in Rego v1, so migrating its module renames it, and the calls here have to follow. Migrated together they do.`,
        );
      }
    }
    if (inputs === undefined) return { verdict, notes };
    if (!verdict.valid) {
      notes.push(
        `The migrated ${request.qualified ? 'project' : 'source'} does not pass \`opa check\`, so \`inputs\` were not compared.`,
      );
      return { verdict, notes };
    }
    if (verdict.definedElsewhere.length > 0) {
      notes.push('Without those modules nothing can be evaluated, so `inputs` were not compared.');
      return { verdict, notes };
    }
    if (compiler.needsNetwork) {
      notes.push(
        'An annotation refers to a schema on the network, which this server does not let opa fetch, so `inputs` were not compared.',
      );
      return { verdict, notes };
    }

    const packages = comparedPackages(reported, project, request.qualified);
    if (packages.length === 0) {
      notes.push('The package path could not be read, so `inputs` were not compared.');
      return { verdict, notes };
    }
    const data = await stage.data(request.dataPaths);
    const clock = project.modules.some((m) => calledNames(m.ast).has('time.now_ns'));
    const comparer = new MigrationComparer(
      opa,
      { paths: [...data, stage.dir('before')], v0Compatible: project.v0Flag },
      { paths: [...data, stage.dir('after')], v0Compatible: false },
      {
        inputs,
        // Each side is its own opa process, so a clock read on each would
        // differ; both get the same time.
        mocks: clock ? ` with time.now_ns as ${Date.now()}000000` : '',
        named: (text) => stage.named(text),
        signal,
      },
    );
    const compared = request.qualified ? packages.filter((p) => p.rules.length > 0) : packages;
    const { equivalence, leftWhole } = await comparer.compare(
      compared,
      (queries ?? []).map((expr) => ({ expr, migrated: renameProjectRefs(expr, project.names) })),
    );
    if (leftWhole > 0) {
      notes.push(
        `${leftWhole} input(s) raised an error on at least one side and were compared as a whole package, not rule by rule, so an error on both sides there counts as agreement.`,
      );
    }
    notes.push(
      ...comparisonNotes(reported, project.modules, {
        rules: equivalence.rules,
        hasData: data.length > 0,
        hasQueries: queries !== undefined,
        clock,
      }),
    );
    return { verdict, equivalence, notes };
  } catch (e) {
    if (!(e instanceof NotEvaluated) || verdict === undefined) throw e;
    notes.push(`opa evaluates neither version, so \`inputs\` were not compared: ${e.message}.`);
    return { verdict, notes };
  } finally {
    await stage.remove();
  }
}

/** Read the modules among `files`, named from `root`. */
const readModules = (
  files: readonly string[],
  name: (file: string) => string,
  companion?: true,
): Promise<ModuleText[]> =>
  Promise.all(
    files.map(async (file) => ({
      name: name(file),
      text: await readFile(file, 'utf8'),
      folder: dirname(file),
      ...(companion ? { companion } : {}),
    })),
  );

const LEFT_OUT = '(left out: the result was over the response cap)';

/** Over the response cap: fewer diffs, then fewer files, and always the verdict. */
function keepProjectVerdict(
  data: RegoMigrateProjectOutput,
  fits: (candidate: RegoMigrateProjectOutput) => boolean,
): RegoMigrateProjectOutput | undefined {
  const bare = data.files.map(({ diff: _diff, ...rest }) => rest);
  const withDiffs = data.files.filter((f) => f.diff !== undefined).length;
  const already = data.diffsOmitted ?? 0;
  return (
    fitPrefix(
      data.files,
      (kept) => ({
        ...data,
        files: [...kept, ...bare.slice(kept.length)],
        diffsOmitted: already + withDiffs - kept.filter((f) => f.diff !== undefined).length,
      }),
      fits,
    ) ??
    fitPrefix(
      bare,
      (kept) => ({
        ...data,
        files: kept,
        filesOmitted: bare.length - kept.length,
        diffsOmitted: already + withDiffs,
      }),
      fits,
    )
  );
}

/** The caller has the original; without it, or failing that without either text, the rest fits. */
const keepSourceVerdict = (
  data: RegoMigrateV1Output,
  fits: (candidate: RegoMigrateV1Output) => boolean,
): RegoMigrateV1Output | undefined =>
  [
    { ...data, original: LEFT_OUT },
    { ...data, original: LEFT_OUT, migrated: LEFT_OUT },
  ].find(fits);

export function registerRegoMigrateV1(server: McpServer, config: Config): void {
  const opa = new OpaCli(config);

  const migrateSource = async (
    source: string,
    companions: ModuleText[],
    request: Parameters<typeof checkAndCompare>[3],
  ): Promise<ToolEnvelope<RegoMigrateV1Output>> => {
    const project = await new ProjectConverter(opa, request.signal, false).convert([
      { name: '<inline>', text: source, folder: '' },
      ...companions,
    ]);
    const [module, ...others] = project.modules as [ConvertedModule, ...ConvertedModule[]];
    if (module.failure) return conversionError(module.failure, module);
    const unread = others.find((m) => m.failure);
    if (unread) {
      const why = unread.failure!.errors[0];
      return err(
        'INVALID_REGO',
        `${unread.name}, from \`dataPaths\`, could not be converted${why ? `: line ${why.line}: ${why.message}` : ''}.`,
        { details: unread.failure },
      );
    }

    const migrated = module.migrated!;
    const notes: string[] = [];
    let compared = request;
    if (module.version === 'v1' && migrated === source) {
      notes.push(
        request.inputs === undefined
          ? 'The source is already Rego v1, so nothing was changed.'
          : 'The source is already Rego v1, so nothing was changed and there was nothing to compare `inputs` against.',
      );
      compared = { ...request, inputs: undefined };
    }
    notes.push(...module.notes);
    for (const [rule, to] of Object.entries(module.foreignRules)) {
      notes.push(
        `Refers to \`${rule}\` as \`${to}\`, the name migrating that module gives it, since the old one is a keyword in Rego v1.`,
      );
    }
    if (module.version === 'v0' && importsNot(migrated)) notes.push(NOT_NOTE);

    const {
      verdict,
      equivalence,
      notes: more,
    } = await checkAndCompare(opa, config, project, compared);
    return ok<RegoMigrateV1Output>({
      original: source,
      migrated,
      changed: migrated !== source,
      valid: verdict.valid,
      ...(verdict.definedElsewhere.length > 0
        ? { definedElsewhere: verdict.definedElsewhere }
        : {}),
      errors: verdict.errors,
      rewrites: module.rewrites,
      notes: [...notes, ...more],
      ...(equivalence ? { equivalence } : {}),
    });
  };

  const migrateProject = async (
    files: string[],
    write: boolean,
    companions: ModuleText[],
    request: Parameters<typeof checkAndCompare>[3],
  ): Promise<ToolEnvelope<RegoMigrateProjectOutput>> => {
    const root = commonFolder(files);
    const given = await readModules(files, (file) => shownPath(root, file));
    const project = await new ProjectConverter(opa, request.signal, true).convert([
      ...given,
      ...companions,
    ]);
    const modules = project.modules.slice(0, files.length);
    const failed = project.modules.filter((m) => m.failure);
    const changed = modules.filter((m) => !m.failure && m.migrated !== m.text);

    const { verdict, equivalence, notes }: Checked =
      failed.length > 0
        ? {
            verdict: { valid: false, errors: [], definedElsewhere: [] },
            notes: [
              `${failed.length} file(s) could not be converted, so the project was not compiled. Change the lines named by hand, then migrate again.`,
            ],
          }
        : await checkAndCompare(opa, config, project, request);

    if (changed.some((m) => m.version === 'v0' && importsNot(m.migrated))) notes.push(NOT_NOTE);
    const companionRules = new Set(
      companions.length === 0
        ? []
        : modules
            .flatMap((m) => Object.entries(m.foreignRules))
            .filter(([rule]) => !modules.some((m) => rule.startsWith(`${packageName(m)}.`)))
            .map(([rule, to]) => `${rule} as ${to}`),
    );
    if (companionRules.size > 0) {
      notes.push(
        `These files now refer to ${list([...companionRules])}, the name that migrating the modules in \`dataPaths\` gives. They do not load together until those are migrated too.`,
      );
    }
    if (verdict.errors.length > 0 && verdict.errors.every((e) => e.inOriginal)) {
      notes.push(
        'The original has every one of these errors too. If the files are not all loaded together, migrate each policy folder on its own.',
      );
    }
    const tests = modules.flatMap((m) => documentRules(m.ast).filter((r) => r.startsWith('test_')));
    if (request.inputs === undefined && verdict.valid && tests.length > 0 && changed.length > 0) {
      notes.push(
        `The project has ${tests.length} test(s): \`inputs: [{}]\` compares their results before and after, along with every other rule.`,
      );
    }

    let written: boolean | undefined;
    if (write) {
      written = false;
      if (!verdict.valid) notes.push('Nothing was written: the result does not compile.');
      else if (equivalence?.identical === false) {
        notes.push('Nothing was written: some inputs are decided differently.');
      } else if (changed.length === 0) notes.push('Nothing was written: no file needs a change.');
      else if (companionRules.size > 0) {
        notes.push('Nothing was written: give those modules in `paths` too.');
      } else if (request.inputs !== undefined && equivalence === undefined) {
        notes.push('Nothing was written: `inputs` were asked for and not compared.');
      } else {
        const failure = await replaceFiles(
          changed.map((m) => ({
            path: files[modules.indexOf(m)]!,
            from: m.text,
            to: m.migrated!,
          })),
        );
        if (failure) return failure;
        written = true;
      }
    }

    let budget = MAX_DIFF_CHARS;
    let diffsOmitted = 0;
    const reported = [...failed, ...changed].map((m): MigratedFile => {
      // Files that were written are there to look at.
      let diff =
        m.failure || written
          ? undefined
          : compactDiff(m.text, m.migrated!, { ignoreWhitespace: true });
      if (diff !== undefined && diff.length > budget) {
        diff = undefined;
        diffsOmitted++;
      }
      budget -= diff?.length ?? 0;
      return {
        file: m.name,
        ...(m.failure
          ? {
              errors: m.failure.errors.length
                ? m.failure.errors
                : [{ line: 0, in: 'original', code: '', message: m.failure.stderr ?? '' }],
            }
          : {}),
        ...(m.rewrites.length > 0 ? { rewrites: m.rewrites } : {}),
        ...(m.notes.length > 0 ? { notes: m.notes } : {}),
        ...(diff ? { diff } : {}),
      };
    });
    if (diffsOmitted > 0) {
      notes.push(
        `${diffsOmitted} diff(s) are left out for length. Pass those files with the rest in \`dataPaths\` to see them, or use \`write\` and your version control.`,
      );
    }
    return ok<RegoMigrateProjectOutput>({
      valid: verdict.valid,
      ...(written !== undefined ? { written } : {}),
      summary: {
        files: modules.length,
        changed: changed.length,
        unchanged: modules.filter((m) => m.migrated === m.text).length,
        failed: modules.filter((m) => m.failure).length,
      },
      root,
      ...(verdict.definedElsewhere.length > 0
        ? { definedElsewhere: verdict.definedElsewhere }
        : {}),
      ...(verdict.errors.length > 0 ? { errors: verdict.errors.slice(0, MAX_ERRORS_LISTED) } : {}),
      ...(verdict.errors.length > MAX_ERRORS_LISTED
        ? { errorsOmitted: verdict.errors.length - MAX_ERRORS_LISTED }
        : {}),
      ...(equivalence ? { equivalence } : {}),
      ...(notes.length > 0 ? { notes } : {}),
      files: reported,
      ...(diffsOmitted > 0 ? { diffsOmitted } : {}),
    });
  };

  server.registerTool(
    'rego_migrate_v1',
    {
      title: 'Migrate Rego to v1 syntax',
      description:
        'Convert pre-1.0 Rego to Rego v1 and check the result: one module as `source`, or a project as `paths`, whose modules are converted together. Adds `if`, `contains` and `import rego.v1` (`opa fmt --rego-v1`), renames rules named with a word v1 reserves (`contains`, `every`, `if`, `in`) wherever they are used, and replaces built-ins v1 removed (`re_match`, `net.cidr_overlap`, `any`, `all`, `set_diff`, `cast_*`) so that behaviour stays the same, with a helper function where a rename would change it. `valid` says whether the result compiles, `errors` what is left to do by hand. Pass `inputs` to evaluate both versions and get any difference in `equivalence`; that runs the policy, http.send included. Files are changed only with `write`.',
      inputSchema: z.strictObject(RegoMigrateV1Input),
      annotations: {
        readOnlyHint: false,
        // With `inputs` it runs the policy, and a policy can reach the network through http.send.
        openWorldHint: true,
      },
    },
    async ({ source, paths, write, inputs, queries, dataPaths }, { mcpReq: { signal } }) => {
      return withToolEnvelope<RegoMigrateV1Output | RegoMigrateProjectOutput>(
        config,
        async () => {
          if ((source === undefined) === !paths?.length) {
            return err('INVALID_INPUT', 'Give either `source` or `paths`.');
          }
          if (write && source !== undefined) {
            return err(
              'INVALID_INPUT',
              '`write` replaces the files in `paths`; `source` has none.',
            );
          }
          for (const [i, input] of (inputs ?? []).entries()) {
            const refused = brokenInput(input, `inputs[${i}]`);
            if (refused) return refused;
          }
          if (inputs !== undefined && (inputs.length === 0 || inputs.length > MAX_INPUTS)) {
            return err(
              'INVALID_INPUT',
              `\`inputs\` must hold between 1 and ${MAX_INPUTS} documents; it holds ${inputs.length}.`,
            );
          }
          if (queries !== undefined) {
            if (queries.length === 0 || queries.length > MAX_QUERIES) {
              return err(
                'INVALID_INPUT',
                `\`queries\` must hold between 1 and ${MAX_QUERIES} expressions; it holds ${queries.length}.`,
              );
            }
            if (inputs === undefined) {
              return err(
                'INVALID_INPUT',
                '`queries` are compared on each of `inputs`; pass those too.',
                { hint: 'For expressions that read no input, pass `inputs: [{}]`.' },
              );
            }
          }

          let files: string[] = [];
          if (paths?.length) {
            // The modules are read one by one, and folders that are links are not
            // entered, so where one leads does not matter.
            const v = validatePaths(paths, config, {
              mustExist: true,
              write: write === true,
              follows: 'files',
            });
            if (!v.ok) return v.error;
            files = [...new Set(await expandRegoPaths(v.resolved))];
            if (files.length === 0) {
              return err(
                'INVALID_INPUT',
                '`paths` holds no .rego file, so there is nothing to migrate.',
              );
            }
            if (files.length > MAX_MODULES) {
              return err(
                'INVALID_INPUT',
                `\`paths\` holds ${files.length} .rego files, more than the ${MAX_MODULES} one call migrates.`,
                {
                  hint: 'Migrate one policy folder at a time, with the libraries it uses in `dataPaths`.',
                },
              );
            }
            // A folder may be writable where a file in it is not, such as one
            // in a protected folder below it.
            const each = validatePaths(files, config, { mustExist: true, write: write === true });
            if (!each.ok) return each.error;
          }

          let resolvedData: string[] = [];
          let companions: ModuleText[] = [];
          if (dataPaths?.length) {
            const v = validatePaths(dataPaths, config, { mustExist: true });
            if (!v.ok) return v.error;
            resolvedData = v.resolved;
            const own = new Set(files);
            const extra = (await expandRegoPaths(resolvedData)).filter((f) => !own.has(f));
            if (extra.length + files.length > MAX_MODULES) {
              return err(
                'INVALID_INPUT',
                `\`dataPaths\` holds ${extra.length} .rego files, too many to load with the rest.`,
              );
            }
            companions = await readModules([...new Set(extra)], (file) => file, true);
            if (companions.length === 0 && inputs === undefined) {
              return err(
                'INVALID_INPUT',
                '`dataPaths` holds data only, which is loaded to compare `inputs`; pass those too.',
              );
            }
          }

          const request = {
            inputs,
            queries,
            dataPaths: resolvedData,
            qualified: source === undefined,
            signal,
          };
          const result = await (source !== undefined
            ? migrateSource(source, companions, request)
            : migrateProject(files, write === true, companions, request));
          return sanitizeInlinePathsDeep(result) as typeof result;
        },
        {
          shrink: (data, fits) =>
            'files' in data ? keepProjectVerdict(data, fits) : keepSourceVerdict(data, fits),
        },
      );
    },
  );
}
