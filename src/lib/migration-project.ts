/**
 * Converting modules that are loaded together from Rego v0 to v1.
 *
 * A module on its own cannot be migrated or checked faithfully: a rule renamed
 * in a library is called from other files, a name that looks like a built-in
 * may be a rule of the same package in the next file, and a call into a library
 * that was not given does not compile on either side. So every module given is
 * parsed first, the names are settled for all of them, each is rewritten and
 * formatted, and the set is compiled as a whole: the original as v0, the result
 * as v1.
 */
import { withBodiesApart } from './chained-bodies.js';
import { copyFile, mkdir, mkdtemp, readdir, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, extname, join, parse, relative, sep } from 'node:path';

import type { Config } from '../config.js';
import { diagnosticsOf } from './capabilities.js';
import { Refusal } from './errors.js';
import { dataQuerySegments, dataRef } from './loaded-rules.js';
import { mapLimit } from './map-limit.js';
import type { OpaCli } from './opa-cli.js';
import { expandRegoPaths } from './rego-files.js';
import {
  assignedNames,
  callArity,
  hasRegoVersionImport,
  packagePath,
  planV0Migration,
  projectNames,
  type MigrationPlan,
  type MigrationRewrite,
  type ProjectNames,
} from './rego-migrate.js';
import { isRegoIdentifier, keySegment } from './rego-names.js';
import { checkSchemaRefs, withoutRemoteRefs } from './schema-refs.js';
import type { SpawnResult } from './subprocess.js';
import { mapSubprocessFailure, sanitizeInlineText, tryParseJson } from './tool-helpers.js';

/** A module without whitespace and the imports of `rego.v1` and future keywords. */
const withoutVersionImports = (text: string): string =>
  text
    .replace(/^\s*import\s+(?:rego\.v1|future\.keywords(?:\.\w+)?)\s*$/gm, '')
    .replace(/\s+/g, '');

/** Errors collected from one check of the whole project. */
const MAX_ERRORS = 1000;

/** The result of an opa run that ran, or the end of the migration. */
export function ran(result: SpawnResult): SpawnResult {
  const failure = mapSubprocessFailure(result, 'opa');
  if (failure) throw new Refusal(failure);
  return result;
}

/** One `.rego` module as given. */
export interface ModuleText {
  /** What results call it: a path, or `<inline>`. */
  name: string;
  text: string;
  /** The folder it is in, which decides who shares a helper function. */
  folder: string;
  /** Loaded so the others can be checked, and not itself reported. */
  companion?: boolean;
}

export interface ConversionError {
  line: number;
  /**
   * What `line` counts: the original source, a helper function appended to
   * it, or the formatter's own output, which has `import rego.v1` added and so
   * no line-for-line match with the original.
   */
  in: 'original' | 'added helper' | 'formatted output';
  code: string;
  message: string;
  /** The text of that line. */
  text?: string;
}

/** Why a module could not be converted. */
export interface ConversionFailure {
  /** Which step refused it. */
  step: 'parse' | 'format';
  errors: ConversionError[];
  /** What opa printed, when no error could be read from it. */
  stderr?: string;
}

export interface ConvertedModule extends ModuleText {
  ast?: unknown;
  /** The Rego version the original is written in. */
  version: 'v0' | 'v1' | 'neither';
  /**
   * The original as it is loaded next to v0 modules, when that is not its
   * text: a v1 module without `import rego.v1` gains it.
   */
  asV0?: string;
  /** The converted text; absent when `failure` is set. */
  migrated?: string;
  failure?: ConversionFailure;
  rewrites: MigrationRewrite[];
  notes: string[];
  foreignRules: Record<string, string>;
}

export interface ConvertedProject {
  modules: ConvertedModule[];
  names: ProjectNames;
  /**
   * Whether the originals are loaded with `--v0-compatible`: not when all are
   * v1 already, nor on OPA before 1.0, which reads v0 without the flag.
   */
  v0Flag: boolean;
}

const UNMATCHED =
  'The locations opa reported did not match the source, so no rule was renamed and no built-in replaced; the source went to the formatter as written.';

/**
 * `opa fmt` prints plain text, one `<file>:<line>: <code>: <message>` per
 * error. When it formatted the source but the result does not parse, the file
 * is named `formatted` and the line is one of its output.
 */
function parseFmtErrors(stderr: string): Array<Omit<ConversionError, 'in'> & { output: boolean }> {
  return [...stderr.matchAll(/(formatted)?:(\d+): (rego_[a-z_]+): ([^\r\n]*)/g)].map((m) => ({
    output: m[1] !== undefined,
    line: Number(m[2]),
    code: m[3]!,
    message: m[4]!.trim(),
  }));
}

export class ProjectConverter {
  constructor(
    private readonly opa: OpaCli,
    private readonly signal: AbortSignal | undefined,
    /**
     * Leave a module alone that already runs on v1, instead of formatting it:
     * for files on disk, where the change would be noise.
     */
    private readonly keepV1: boolean,
  ) {}

  async convert(modules: readonly ModuleText[]): Promise<ConvertedProject> {
    // OPA before 1.0 reads v0 by default and has no flag to ask for it, so the
    // flag is dropped for every call that reads an original.
    let v0Flag = true;
    const parsed = await mapLimit(modules, async (module) => {
      const read = (flag: boolean, source = module.text) =>
        this.opa.parse(
          {
            source,
            includeLocations: true,
            ...(flag ? { v0Compatible: true } : {}),
          },
          this.signal,
        );
      let asV0 = await read(v0Flag);
      if (asV0.exitCode !== 0 && /unknown flag: --v0-compatible/.test(asV0.stderr)) {
        v0Flag = false;
        asV0 = await read(false);
      }
      ran(asV0);
      if (asV0.exitCode === 0) {
        const ast = tryParseJson(asV0.stdout);
        const text = withBodiesApart(module.text, ast);
        const apart = text === undefined ? undefined : ran(await read(v0Flag, text));
        return apart?.exitCode === 0
          ? { module, text, version: 'v0' as const, ast: tryParseJson(apart.stdout) }
          : { module, version: 'v0' as const, ast };
      }
      const asV1 = ran(
        await this.opa.parse({ source: module.text, includeLocations: true }, this.signal),
      );
      if (asV1.exitCode === 0) {
        return { module, version: 'v1' as const, ast: tryParseJson(asV1.stdout) };
      }
      // opa parse writes its error report to stderr, and did to stdout.
      const errors = diagnosticsOf(asV0) ?? diagnosticsOf({ ...asV0, stderr: asV0.stdout });
      return { module, version: 'neither' as const, errors, stderr: asV0.stderr };
    });

    const names = projectNames(parsed.flatMap((p) => (p.ast === undefined ? [] : [p.ast])));
    const alone = modules.length === 1;
    // One after the other, since each may add a helper that the next shares.
    // A policy is deployed without its tests, and a companion is not written,
    // so those come last: a helper they share is then in the policy.
    const last = (m: ModuleText): number =>
      m.companion ? 2 : m.name.endsWith('_test.rego') ? 1 : 0;
    const plans = new Map<number, MigrationPlan | undefined>();
    for (const i of [...parsed.keys()].sort(
      (x, y) => last(parsed[x]!.module) - last(parsed[y]!.module) || x - y,
    )) {
      const { module, ast, text = module.text } = parsed[i]!;
      if (ast === undefined) continue;
      const context = alone ? undefined : { names, folder: module.folder };
      plans.set(i, planV0Migration(text, ast, context));
    }

    const anyV0 = parsed.some((p) => p.version === 'v0');
    const converted = await mapLimit(parsed, async (p, i): Promise<ConvertedModule> => {
      const plan = plans.get(i);
      const base: ConvertedModule = {
        ...p.module,
        version: p.version,
        rewrites: plan?.rewrites ?? [],
        notes: plan?.notes ?? [],
        foreignRules: plan?.foreignRules ?? {},
      };
      if (p.version === 'neither') {
        return {
          ...base,
          failure: {
            step: 'parse',
            errors: (p.errors ?? []).map((e) => ({
              line: e.location?.row ?? 0,
              in: 'original',
              code: e.code ?? '',
              message: e.message ?? '',
            })),
            ...(p.errors?.length ? {} : { stderr: sanitizeInlineText(p.stderr.trim()) }),
          },
        };
      }
      const isV1 = p.version === 'v1' || (this.keepV1 && hasRegoVersionImport(p.ast));
      if (p.version === 'v1' && anyV0) {
        const both = ran(
          await this.opa.fmt(
            { source: p.module.text, regoV1: true, v1Compatible: true },
            this.signal,
          ),
        );
        if (both.exitCode === 0) base.asV0 = both.stdout;
      }
      if (isV1 && !base.rewrites.length) {
        return { ...base, ast: p.ast, migrated: p.module.text };
      }
      // A v1 module changes only where it names a rule another module renames.
      if (p.version === 'v1') return { ...base, ast: p.ast, migrated: plan!.source };
      const notes = plan ? base.notes : [UNMATCHED];
      const result = await this.format(p.text ?? p.module.text, plan);
      // Nothing but the imports that let v0 read v1 syntax would change.
      const same =
        this.keepV1 &&
        'migrated' in result &&
        withoutVersionImports(result.migrated) === withoutVersionImports(p.module.text);
      return { ...base, notes, ast: p.ast, ...(same ? { migrated: p.module.text } : result) };
    });
    return { modules: converted, names, v0Flag: v0Flag && anyV0 };
  }

  /** Convert the syntax, with `opa fmt --rego-v1`. */
  private async format(
    original: string,
    plan: MigrationPlan | undefined,
  ): Promise<{ migrated: string } | { failure: ConversionFailure }> {
    const source = plan?.source ?? original;
    const formatted = ran(await this.opa.fmt({ source, regoV1: true }, this.signal));
    if (formatted.exitCode === 0) return { migrated: formatted.stdout };

    const stderr = sanitizeInlineText(formatted.stderr.trim());
    const parsed = parseFmtErrors(stderr);
    // A line of the formatter's output has no match in the original, so the
    // output is fetched to quote it.
    let output: string[] = [];
    if (parsed.some((e) => e.output)) {
      const unchecked = await this.opa.fmt(
        { source, regoV1: true, checkResult: false },
        this.signal,
      );
      if (unchecked.exitCode === 0) output = unchecked.stdout.split('\n');
    }
    const originalLines = original.split('\n').length;
    const sourceLines = source.split('\n');
    const errors = parsed.map(({ output: inOutput, ...e }): ConversionError => {
      const where = inOutput
        ? 'formatted output'
        : e.line > originalLines
          ? 'added helper'
          : 'original';
      const text = (inOutput ? output[e.line - 1] : sourceLines[e.line - 1])?.trim();
      return { ...e, in: where, ...(text ? { text } : {}) };
    });
    return { failure: { step: 'format', errors, ...(errors.length === 0 ? { stderr } : {}) } };
  }
}

/** A diagnostic of the whole set, located in the module it is about. */
export interface ProjectError {
  message?: string;
  code?: string;
  location?: { file?: string; row?: number; col?: number };
  details?: unknown;
  /** The text of that line in the converted module, which the caller may not have. */
  text?: string;
  /** The original has the same error, so the migration did not cause it. */
  inOriginal?: true;
}

export interface Verdict {
  /** The converted modules compile as v1, given whatever is defined elsewhere. */
  valid: boolean;
  errors: ProjectError[];
  /** Names the modules use and none of them defines, in the original too. */
  definedElsewhere: string[];
  /** `definedElsewhere` was not enough to check the rest of the modules. */
  unchecked?: true;
}

/** The two versions of a project, as folders opa loads. */
export type Side = 'before' | 'after';

/** The name an error says is not defined: `data.lib.f` or `f`. */
function undefinedName(e: ProjectError): string | undefined {
  const name =
    /^undefined function (.+)$/.exec(e.message ?? '')?.[1] ??
    (e.code === 'rego_unsafe_var_error'
      ? /^var (\S+) is unsafe$/.exec(e.message ?? '')?.[1]
      : undefined);
  if (name === undefined) return undefined;
  const segments = dataQuerySegments(name);
  return segments === undefined ? name : dataRef(segments);
}

const isData = (path: string): boolean => /^\.(json|ya?ml)$/i.test(extname(path));

/**
 * The files of both versions in a private temp folder, numbered, since two
 * modules may have one name and a path of the user's may be too long there.
 */
export class Stage {
  private constructor(
    private readonly root: string,
    private readonly names: string[],
  ) {}

  /** Write both versions of every module that has them. */
  static async create(modules: readonly ConvertedModule[]): Promise<Stage> {
    const stage = new Stage(
      await mkdtemp(join(tmpdir(), 'orygn-opa-mcp-migrate-')),
      modules.map((m) => m.name),
    );
    try {
      for (const side of ['before', 'after'] as const) {
        await mkdir(stage.dir(side));
        await mapLimit(modules, async (m, i) => {
          const text = side === 'before' ? (m.asV0 ?? m.text) : m.migrated;
          if (text !== undefined) await writeFile(stage.file(side, i), text, 'utf8');
        });
      }
    } catch (e) {
      await stage.remove();
      throw e;
    }
    return stage;
  }

  dir(side: Side): string {
    return join(this.root, side);
  }

  private file(side: Side, index: number): string {
    return join(this.dir(side), `m${index}.rego`);
  }

  /** Add the same module to both versions. */
  async addToBoth(name: string, text: string): Promise<void> {
    for (const side of ['before', 'after'] as const) {
      await writeFile(join(this.dir(side), name), text, 'utf8');
    }
  }

  /** `text` with the staged files under the names of the modules they hold. */
  named(text: string): string {
    const escape = (s: string) =>
      s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/\\\\|\//g, '[\\\\/]+');
    return text
      .replace(
        new RegExp(`(?:[A-Za-z]:)?${escape(this.root.replace(/^[A-Za-z]:/, ''))}[\\\\/]+`, 'gi'),
        '',
      )
      .replace(/\b(?:before|after)[\\/]+m(\d+)\.rego/g, (m, i) => this.names[Number(i)] ?? m);
  }

  /**
   * Data files for both versions. A folder that also holds modules, or is on
   * another drive than the stage, which opa on Windows cannot load together, is
   * given as a copy of its data files alone.
   */
  async data(paths: readonly string[]): Promise<string[]> {
    const out: string[] = [];
    for (const [i, path] of paths.entries()) {
      const isFolder = (await stat(path)).isDirectory();
      if (!isFolder && !isData(path)) continue;
      const files = isFolder ? await dataFiles(path) : [path];
      if (files.length === 0) continue;
      const holdsRego = isFolder && (await expandRegoPaths([path])).length > 0;
      if (!holdsRego && sameDrive(path, this.root)) {
        out.push(path);
        continue;
      }
      const copy = join(this.root, `data${i}`);
      for (const file of files) {
        const to = join(copy, relative(isFolder ? path : dirname(path), file));
        await mkdir(dirname(to), { recursive: true });
        await copyFile(file, to);
      }
      out.push(copy);
    }
    return out;
  }

  async remove(): Promise<void> {
    await rm(this.root, { recursive: true, force: true });
  }
}

const sameDrive = (a: string, b: string): boolean =>
  parse(a).root.toLowerCase() === parse(b).root.toLowerCase();

async function dataFiles(dir: string): Promise<string[]> {
  const files: string[] = [];
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) files.push(...(await dataFiles(full)));
    else if (entry.isFile() && isData(full)) files.push(full);
  }
  return files;
}

/** Rounds of standing in for undefined names before the check is given up. */
const MAX_ROUNDS = 5;

/** Compiles both versions of a staged project. */
export class ProjectCompiler {
  private remoteRefs = false;

  constructor(
    private readonly opa: OpaCli,
    private readonly config: Config,
    private readonly project: ConvertedProject,
    private readonly stage: Stage,
    private readonly signal: AbortSignal | undefined,
  ) {}

  /** Whether an annotation holds a schema that opa would have to fetch. */
  get needsNetwork(): boolean {
    return this.remoteRefs;
  }

  /**
   * Compile the converted modules as v1. What neither version can resolve is
   * code that was not given, and no fault of the migration: a stand-in for it
   * is added to both, so that everything else is still checked.
   */
  async verdict(): Promise<Verdict> {
    const { modules } = this.project;
    const refs = await checkSchemaRefs(
      this.opa,
      this.config,
      { modules: modules.map((m) => ({ source: m.text, name: m.name })), v0Compatible: true },
      this.signal,
    );
    if ('ok' in refs) throw new Refusal(refs);
    this.remoteRefs = refs.remote.length > 0;

    const elsewhere = new Set<string>();
    const given = new Set(modules.map((m) => JSON.stringify(packagePath(m.ast))));
    for (let round = 0; ; round++) {
      const after = await this.check('after');
      if (after === undefined) return { valid: true, errors: [], definedElsewhere: [...elsewhere] };
      if (after.some((e) => /\bstandin\d/.test(e.location?.file ?? ''))) {
        return { valid: true, errors: [], definedElsewhere: [...elsewhere], unchecked: true };
      }
      const before = (await this.check('before')) ?? [];

      const missing = new Map<string, ProjectError>();
      const undefinedAfter = new Set(after.map(undefinedName));
      for (const e of before) {
        const name = undefinedName(e);
        if (name === undefined || !undefinedAfter.has(name) || elsewhere.has(name)) continue;
        const segments = dataQuerySegments(name);
        if (segments !== undefined && given.has(JSON.stringify(segments.slice(0, -1)))) continue;
        const module = modules.find((m) => m.name === e.location?.file);
        if (e.code === 'rego_unsafe_var_error' && assignedNames(module?.ast).has(name)) continue;
        // The AST of a module changed on this side has the lines of the other.
        missing.set(
          name,
          module?.asV0 !== undefined ? (after.find((a) => undefinedName(a) === name) ?? e) : e,
        );
      }
      if (missing.size === 0 || round === MAX_ROUNDS) {
        return {
          valid: false,
          errors: this.located(after, before),
          definedElsewhere: [...elsewhere],
        };
      }
      const stubs = [...missing].map(([name, e]) => this.standIn(name, e));
      for (const name of missing.keys()) elsewhere.add(name);
      if (stubs.some((s) => s === undefined)) {
        return { valid: true, errors: [], definedElsewhere: [...elsewhere], unchecked: true };
      }
      for (const [i, stub] of stubs.entries()) {
        await this.stage.addToBoth(`standin${round}_${i}.rego`, stub!);
      }
    }
  }

  /** The errors of one version, or undefined when it compiles. */
  private async check(side: Side): Promise<ProjectError[] | undefined> {
    const run = (capabilities?: string) =>
      this.opa.check(
        {
          paths: [this.stage.dir(side)],
          maxErrors: MAX_ERRORS,
          capabilities,
          ...(side === 'after'
            ? { v1Compatible: true }
            : this.project.v0Flag
              ? { v0Compatible: true }
              : {}),
        },
        this.signal,
      );
    const result = this.remoteRefs
      ? await withoutRemoteRefs(this.opa, undefined, this.signal, run)
      : await run();
    if ('ok' in result) throw new Refusal(result);
    if (ran(result).exitCode === 0) return undefined;
    return (diagnosticsOf(result) ?? []).map((e): ProjectError => ({
      ...e,
      ...(e.message ? { message: this.stage.named(e.message) } : {}),
      ...(e.location?.file
        ? { location: { ...e.location, file: this.stage.named(e.location.file) } }
        : {}),
    }));
  }

  /** The converted version's errors, with their lines and whether the original has them. */
  private located(after: ProjectError[], before: ProjectError[]): ProjectError[] {
    const lineless = (e: ProjectError) =>
      `${e.location?.file ?? ''} ${(e.message ?? '').replace(/:\d+/g, '')}`;
    const known = new Set(before.map(lineless));
    return after.map((e) => {
      const module = this.project.modules.find((m) => m.name === e.location?.file);
      const text = module?.migrated?.split('\n')[(e.location?.row ?? 0) - 1]?.trim();
      return {
        ...e,
        ...(text ? { text } : {}),
        ...(known.has(lineless(e)) ? { inOriginal: true } : {}),
      };
    });
  }

  /**
   * A module that defines `name` as something of any type, or undefined when
   * the call it is used in cannot be found. `f(a) = input` parses as v0 and
   * v1, and so does a name v1 reserves as a quoted part of a longer one.
   */
  private standIn(name: string, e: ProjectError): string | undefined {
    const module = this.project.modules.find((m) => m.name === e.location?.file);
    const segments = dataQuerySegments(name);
    const pkg = segments?.slice(0, -1) ?? packagePath(module?.ast);
    const rule = segments?.at(-1) ?? name;
    if (pkg === undefined) return undefined;
    const path = isRegoIdentifier(rule) ? pkg : pkg.slice(0, -1);
    const head = isRegoIdentifier(rule) ? rule : `${pkg.at(-1)}${keySegment(rule)}`;
    if (path.length === 0 || !/^[A-Za-z_]\w*/.test(head)) return undefined;
    let args = '';
    if (e.code !== 'rego_unsafe_var_error') {
      const arity = callArity(module?.ast, e.location?.row, e.location?.col);
      if (arity === undefined) return undefined;
      args = `(${Array.from({ length: arity }, (_, i) => `a${i}`).join(', ')})`;
    }
    const packageName = path[0]! + path.slice(1).map(keySegment).join('');
    return `package ${packageName}\n\n${head}${args} = input\n`;
  }
}

/** A folder path as results show it: relative to `root`, with forward slashes. */
export const shownPath = (root: string, file: string): string =>
  relative(root, file).split(sep).join('/');
