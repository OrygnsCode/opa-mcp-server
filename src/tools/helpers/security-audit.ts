/**
 * `rego_security_audit` -- Regal's `bugs` rules, a project's own rules in a
 * `security` category, and a few authorization checks of ours
 * (lib/rego-audit.ts), over whole folders.
 *
 * It is a lint: nothing is evaluated. The description opens with that and
 * every result ends with what such a reading cannot see, because a short list
 * of findings otherwise reads as "fix these and the policy is safe".
 *
 * Regal's rules run at the levels the project gives them. A second run with
 * the levels ignored counts what the project turned off, so an audit of
 * someone else's repository does not pass over it in silence.
 *
 * A module that does not parse is left out and named in `unparseable`, and
 * the rest are audited: Regal stops at the first such module, which turned
 * one broken file in a fleet into no audit at all.
 *
 * Requires regal. Returns REGAL_NOT_FOUND if the binary is absent.
 */
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';

import { z } from 'zod';

import type { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../../config.js';
import { OpaCli } from '../../lib/opa-cli.js';
import { fitPrefix, type Shrink } from '../../lib/output.js';
import { RegalCli, type LintInput, type RegalRun } from '../../lib/regal-cli.js';
import {
  absoluteFile,
  PROJECT_IGNORE_UNREAD,
  regalFailure,
  regalParseError,
  regalParseFailure,
  type RegalParseFailure,
} from '../../lib/regal-errors.js';
import {
  effectiveConfig,
  findRegalProject,
  groupByProject,
  ignoreName,
  ignorePatternFor,
  regalIgnores,
} from '../../lib/regal-project.js';
import {
  AUDIT_REMEDIATION,
  AUDIT_TRIGGER,
  auditModules,
  type AuditHit,
  type AuditModule,
} from '../../lib/rego-audit.js';
import type { OpaModule } from '../../lib/rego-ast-types.js';
import { declaredPackage, expandRegoPaths } from '../../lib/rego-files.js';
import { err, ok } from '../../lib/errors.js';
import { isDirectory } from '../../lib/security.js';
import {
  mapSubprocessFailure,
  sanitizeInlinePathsDeep,
  tryParseJson,
  validatePaths,
  withToolEnvelope,
} from '../../lib/tool-helpers.js';
import type { ToolEnvelope } from '../../types.js';
import { pathAsSource } from '../evaluation/_shared.js';

const RegoSecurityAuditInput = {
  source: z.string().optional().describe('One policy as text, in place of `paths`.'),
  paths: z
    .array(z.string())
    .min(1)
    .optional()
    .describe('Policy folders or files to audit, inside an allowed root (OPA_MCP_ALLOWED_PATHS).'),
  configFile: z
    .string()
    .optional()
    .describe('Regal config file. Default: the one of the project the files are in.'),
  ignoreFiles: z
    .array(z.string())
    .optional()
    .describe("Glob patterns to skip, besides the project's own."),
};

interface RegalViolation {
  title?: string;
  description?: string;
  category?: string;
  level?: string;
  location?: { file?: string; row?: number; col?: number };
  related_resources?: Array<{ description?: string; ref?: string }>;
}

interface RegalOutput {
  violations?: RegalViolation[];
  summary?: { files_scanned?: number };
}

export interface SecurityFinding {
  title: string;
  description: string;
  /** `bugs` and `security` are Regal's; `opa-mcp` marks the checks this server adds. */
  category: string;
  /** `high`: can change a decision. `medium`: a defect that by itself does not, or one the project rates a warning. */
  severity: 'high' | 'medium';
  file: string;
  row?: number;
  col?: number;
  /** An input that is allowed, or the value of a field that passes the check. */
  getsThrough?: string;
  remediation: string;
  /** The Regal rule's documentation. */
  docs?: string;
}

export interface RegoSecurityAuditOutput {
  totalFindings: number;
  highSeverity: number;
  mediumSeverity: number;
  filesScanned: number;
  findings: SecurityFinding[];
  /** Findings of rules the project's Regal configuration turns off, by rule. */
  disabledByProject?: Record<string, number>;
  /** Modules left out because they do not parse. */
  unparseable?: Array<{ file: string; row: number; message: string }>;
  /** Findings left out to keep the result within the size limit, the least severe first. */
  findingsOmitted?: number;
}

/** Most unparseable modules skipped before the audit gives up; each costs a Regal run. */
const MAX_UNPARSEABLE = 20;

/** Most modules read for the checks of our own; each costs an `opa parse`. */
const MAX_PARSED = 400;

const PARSE_CONCURRENCY = 4;

const CAVEAT =
  'This reads the policy and does not run it, so it is not evidence that nothing gets past. It cannot see a deny rule that does not fire because a field is missing, null or of another type, a comparison that another spelling avoids (case, encoding, "//"), or roles and data that grant too much. Run rego_eval with `inputs` for those.';

/**
 * What to do about each rule of Regal's `bugs` category. None may be
 * followed into a policy that lets more through: where the obvious edit does,
 * the text says what else is needed.
 */
export const REMEDIATION_HINTS: Record<string, string> = {
  'annotation-without-metadata':
    'Put `# METADATA` on the line above the comment, or it stays a plain comment.',
  'argument-always-wildcard':
    'No definition of the function uses this argument. Use it where a check was meant, or remove it.',
  'constant-condition':
    'The condition does not depend on the input. Write the check it stands for; if it is the only condition, removing it leaves a rule that always applies.',
  'deprecated-builtin':
    'Replace the built-in: OPA 1.0 removed it. rego_migrate_v1 does so without changing what the policy decides.',
  'duplicate-rule':
    'Two definitions of the rule are identical. Remove one; a duplicate is usually a copy that was meant to check something else.',
  'if-empty-object':
    '`{}` after `if` is an empty object, not an empty body, and always holds, so the rule always applies. Write the conditions.',
  'if-object-literal':
    'The braces after `if` hold an object literal, not conditions, and a literal always holds, so the rule always applies. Write the conditions as expressions, such as `input.role == "admin"`.',
  'import-shadows-rule':
    'In this module the name means the import, so the rule cannot be reached by it. Give the import an alias or rename the rule.',
  'impossible-default':
    'Besides its `default`, the rule has a definition with no conditions that assigns a constant. That definition answers for every input, so the default is never used. Add the missing `if` conditions to it, or remove the default.',
  'impossible-not':
    'The negated value always exists, typically a set such as `deny`, which is empty when nothing matches, so `not deny` never holds. `count(deny) == 0` does hold then, but also when a deny rule cannot fire because a field it reads is missing. Before using it, add a rule for each such field: `deny contains "no role" if not input.user.role`.',
  'inconsistent-args':
    'The definitions of the function name their arguments differently, which usually means two were swapped. Check that each means the same in the same place, then use the same names.',
  'internal-entrypoint':
    'A rule whose name starts with `_` is internal by convention. Rename it, or mark a public rule that uses it as the entrypoint.',
  'invalid-metadata-attribute':
    'OPA ignores this attribute. Put it under `custom:` in the metadata.',
  'invalid-regexp':
    'The pattern does not compile, so the call has no value and the rule never applies: a deny rule with it denies nothing. Fix the pattern.',
  'leaked-internal-reference':
    'A name that starts with `_` is internal to its package by convention. Refer to a public rule, or rename it.',
  'not-equals-in-loop':
    '`xs[_] != v` holds when any element differs from v, so it does not say that v is absent. Write `not v in xs`; in a rule that allows, also require `is_array(xs)`, since `not v in xs` holds when xs is missing.',
  'redundant-existence-check':
    'The next expression already fails when the reference is missing. Remove the check; rego_fix does.',
  'redundant-loop-count':
    'A `some` loop over an empty collection does not hold, so the count before it adds nothing. Remove the count.',
  'rule-assigns-default':
    'This definition assigns the value the rule has by default, so it changes nothing. Remove it, or assign the value that was meant.',
  'rule-named-if':
    'Without `import rego.v1` this `if` is a rule of its own, so the rule before it has no conditions and always applies. rego_migrate_v1 converts the module.',
  'rule-shadows-builtin':
    'A rule is named after an OPA built-in, such as `count` or `contains`, which hides the built-in in this package. Rename the rule.',
  'sprintf-arguments-mismatch':
    'The number of `sprintf` arguments does not match the placeholders. The call still returns text, with `%!d(MISSING)` or `%!(EXTRA ...)` in it. Make them match.',
  'time-now-ns-twice':
    '`time.now_ns()` returns the same value throughout one evaluation, so the difference is always 0. Use rego_eval with `profile: true` or rego_bench to measure.',
  'top-level-iteration':
    'The rule gets one value per element, and more than one different value is a conflict error, which leaves no decision. Use a set (`names contains x if some x in xs`) or pick one element.',
  'unassigned-return-value':
    'The call returns a value that is not true or false, so as a condition it holds whatever the value is. Compare the result.',
  'unconditional-with-conditions':
    'One definition of the rule has no conditions, so it always applies: the others either conflict with it, which leaves no decision, or change nothing. Make the value that refuses the `default`, and give every other one its conditions.',
  'unused-output-variable':
    'The variable stands for any index and is not used again. Use it where a check was meant, or write `some x in xs`.',
  'var-shadows-builtin':
    'A variable is named after an OPA built-in, which hides the built-in in that rule body. Rename the variable.',
  'zero-arity-function':
    'Remove the parentheses: OPA treats a function without arguments as a rule.',
};

const DEFAULT_REMEDIATION = "See the rule's documentation.";

/** Rules of the `bugs` category whose defect can by itself change a decision. */
const CHANGES_DECISIONS = new Set([
  'constant-condition',
  'if-empty-object',
  'if-object-literal',
  'import-shadows-rule',
  'impossible-default',
  'impossible-not',
  'invalid-regexp',
  'not-equals-in-loop',
  'rule-named-if',
  'top-level-iteration',
  'unassigned-return-value',
  'unconditional-with-conditions',
]);

/** Rules Regal itself leaves off, which say nothing about the project's choices. */
const OFF_BY_DEFAULT = new Set(['if-empty-object', 'zero-arity-function']);

function fromRegal(v: RegalViolation, base: string | undefined): SecurityFinding {
  const { title = '', category = '', location } = v;
  // A project's own `security` rule is as serious as the project says it is.
  const serious = category === 'security' || CHANGES_DECISIONS.has(title);
  const docs = v.related_resources?.find((r) => r.ref)?.ref;
  return {
    title,
    description: v.description ?? '',
    category,
    severity: serious && v.level === 'error' ? 'high' : 'medium',
    file: absoluteFile(location?.file ?? '', base),
    row: location?.row,
    col: location?.col,
    remediation: REMEDIATION_HINTS[title] ?? DEFAULT_REMEDIATION,
    ...(docs ? { docs } : {}),
  };
}

function fromOurs(h: AuditHit): SecurityFinding {
  const { rule, severity, file, row, col, description, getsThrough } = h;
  return {
    title: rule,
    description,
    category: 'opa-mcp',
    severity,
    file,
    row,
    col,
    ...(getsThrough === undefined ? {} : { getsThrough }),
    remediation: AUDIT_REMEDIATION[rule],
  };
}

const AUDITED = new Set(['bugs', 'security']);

const audited = (output: RegalOutput): RegalViolation[] =>
  (output.violations ?? []).filter((v) => AUDITED.has(v.category ?? ''));

/** One Regal project, or one folder outside of any. */
interface GroupAudit {
  findings: SecurityFinding[];
  filesScanned: number;
  disabled: string[];
  unparseable: RegalParseFailure[];
  notes: string[];
}

class Auditor {
  private readonly regal: RegalCli;
  private readonly opa: OpaCli;

  constructor(
    config: Config,
    private readonly configFile: string | undefined,
    private readonly signal: AbortSignal,
  ) {
    this.regal = new RegalCli(config);
    this.opa = new OpaCli(config);
  }

  async group(
    paths: string[],
    ignoreFiles: readonly string[],
  ): Promise<{ audit: GroupAudit } | { failure: ToolEnvelope<never> }> {
    let targets = paths;
    const ignore = [...ignoreFiles];
    const unparseable: RegalParseFailure[] = [];
    let run: RegalRun;
    let output: RegalOutput | undefined;
    for (;;) {
      run = await this.lint(targets, ignore);
      const stopped = mapSubprocessFailure(run, 'regal');
      if (stopped) return { failure: stopped };
      output = tryParseJson<RegalOutput>(run.stdout);
      if (output) break;

      const parse = regalParseFailure(run.stderr);
      if (!parse) return { failure: this.unreadable(run) };
      const failed = { ...parse, file: absoluteFile(parse.file, run.base) };
      // A module reported again was not left out; stop rather than run Regal
      // for nothing.
      const again = unparseable.some((u) => u.file === failed.file);
      if (again || unparseable.length >= MAX_UNPARSEABLE)
        return { failure: regalParseError(failed) };
      unparseable.push(failed);
      const others = targets.filter(
        (t) => ignoreName(t, undefined) !== ignoreName(failed.file, undefined),
      );
      if (others.length === targets.length) ignore.push(ignorePatternFor(failed.file, run.base));
      targets = others;
      if (targets.length === 0) {
        return { audit: { findings: [], filesScanned: 0, disabled: [], unparseable, notes: [] } };
      }
    }

    const found = audited(output);
    const own = await this.ownChecks(targets, ignore, run.base, unparseable);
    const notes = run.projectIgnoreUnread ? [PROJECT_IGNORE_UNREAD, ...own.notes] : own.notes;
    return {
      audit: {
        findings: [...found.map((v) => fromRegal(v, run.base)), ...own.hits.map(fromOurs)],
        filesScanned: output.summary?.files_scanned ?? 0,
        disabled: await this.turnedOff(targets, ignore, found),
        unparseable,
        notes,
      },
    };
  }

  private lint(
    paths: string[],
    ignore: readonly string[],
    rules: LintInput = {},
  ): Promise<RegalRun> {
    const { configFile, signal } = this;
    return this.regal.lint({ paths, configFile, ignoreFiles: [...ignore], ...rules }, signal);
  }

  private unreadable(run: RegalRun): ToolEnvelope<never> {
    return (
      regalFailure(run) ??
      err('UNKNOWN_ERROR', 'regal lint produced no parseable JSON output.', {
        details: { stderr: run.stderr.trim(), exitCode: run.exitCode },
      })
    );
  }

  /** The rules that would have reported something had the project not turned them off. */
  private async turnedOff(
    targets: string[],
    ignore: readonly string[],
    found: readonly RegalViolation[],
  ): Promise<string[]> {
    const project = findRegalProject(targets[0]!);
    if (effectiveConfig(project, this.configFile) === undefined) return [];
    // Regal 0.31 and later refuse a category that no rule defines, and only a
    // project's custom rules define `security`.
    const custom = project !== undefined && isDirectory(join(project.root, '.regal', 'rules'));
    const sweep = (categories: string[]) =>
      this.lint(targets, ignore, { disableAll: true, enableCategory: categories });
    let run = await sweep(custom ? ['bugs', 'security'] : ['bugs']);
    if (custom && /unknown categor/i.test(run.stderr)) run = await sweep(['bugs']);
    const all = tryParseJson<RegalOutput>(run.stdout);
    if (all === undefined) return [];
    const key = (v: RegalViolation) =>
      JSON.stringify([v.title, v.location?.file, v.location?.row, v.location?.col]);
    const reported = new Set(found.map(key));
    return audited(all)
      .filter((v) => !reported.has(key(v)) && !OFF_BY_DEFAULT.has(v.title ?? ''))
      .map((v) => v.title ?? '');
  }

  /** The checks of lib/rego-audit.ts over the modules Regal read, tests left out. */
  private async ownChecks(
    targets: string[],
    ignore: readonly string[],
    base: string | undefined,
    unparseable: readonly RegalParseFailure[],
  ): Promise<{ hits: AuditHit[]; notes: string[] }> {
    const broken = new Set(unparseable.map((u) => ignoreName(u.file, undefined)));
    const all = (await expandRegoPaths(targets)).filter(
      (f) => !/_test\.rego$/i.test(f) && !broken.has(ignoreName(f, undefined)),
    );
    const names = new Map(all.map((file) => [ignoreName(file, base), file]));
    const config = effectiveConfig(findRegalProject(targets[0]!), this.configFile);
    const answer = await regalIgnores(
      this.opa,
      config,
      { extra: ignore, files: [...names.keys()] },
      this.signal,
    );
    if (answer === undefined) return { hits: [], notes: [NOT_RUN] };

    const sources: Array<{ file: string; pkg: string; source: string }> = [];
    for (const [name, file] of names) {
      if (answer.ignored.has(name)) continue;
      const source = await readFile(file, 'utf8').catch(() => '');
      sources.push({ file, source, pkg: declaredPackage(source) ?? file });
    }
    // A helper may be in another module of the package, so a package is read
    // whole or not at all.
    const relevant = new Set(sources.filter((s) => AUDIT_TRIGGER.test(s.source)).map((s) => s.pkg));
    const wanted = sources.filter((s) => relevant.has(s.pkg));
    const queue = wanted.slice(0, MAX_PARSED);
    const modules: AuditModule[] = [];
    let missed = wanted.length - queue.length;
    let unavailable = false;
    const worker = async (): Promise<void> => {
      for (let next = queue.shift(); next !== undefined; next = queue.shift()) {
        if (unavailable || this.signal.aborted) return;
        const ast = await this.parse(next.source);
        if (ast === 'unavailable') unavailable = true;
        else if (ast === undefined) missed++;
        else modules.push({ file: next.file, ast });
      }
    };
    await Promise.all(Array.from({ length: PARSE_CONCURRENCY }, worker));
    if (unavailable) return { hits: [], notes: [NOT_RUN] };

    const lines = new Map(sources.map((s) => [s.file, s.source.split('\n')]));
    const hits = auditModules(modules, sources).filter(
      (h) => !turnedOffInline(h, lines.get(h.file)),
    );
    const notes =
      missed > 0
        ? [`${missed} module(s) were not read for the opa-mcp checks, only by Regal.`]
        : [];
    return { hits, notes };
  }

  private async parse(source: string): Promise<OpaModule | 'unavailable' | undefined> {
    for (const v0Compatible of [false, true]) {
      const run = await this.opa.parse(
        { source, includeLocations: true, v0Compatible },
        this.signal,
      );
      if (run.exitCode === null && !run.timedOut && !run.aborted && !run.signal)
        return 'unavailable';
      if (run.exitCode === 0) return tryParseJson<OpaModule>(run.stdout);
    }
    return undefined;
  }
}

const NOT_RUN =
  'Only Regal ran: opa could not be run, or could not read the Regal configuration, and the opa-mcp checks need it.';

/** Regal's own way to accept a finding: `# regal ignore:<rule>` on the line above. */
function turnedOffInline(hit: AuditHit, lines: string[] | undefined): boolean {
  const above = /^\s*#\s*regal ignore:(.+)$/.exec(lines?.[hit.row - 2] ?? '');
  return above !== null && above[1]!.split(',').some((name) => name.trim() === hit.rule);
}

/** Drop findings from the end, the least severe, until the result fits. */
const fewerFindings: Shrink<RegoSecurityAuditOutput> = (data, fits) =>
  fitPrefix(
    data.findings,
    (findings) => ({
      ...data,
      findings,
      findingsOmitted: data.findings.length - findings.length,
    }),
    fits,
  );

export function registerRegoSecurityAudit(server: McpServer, config: Config): void {
  server.registerTool(
    'rego_security_audit',
    {
      title: 'Rego security audit',
      description:
        "Lint policies for likely bugs (Regal's `bugs` rules and your own `security` ones) plus a few authorization mistakes: a decision that is true by default, an unverified JWT, an unanchored regex or domain match, a request to a URL from the input. It does not run the policy: finding ways past one takes rego_eval with `inputs` in which each field is absent, null or of another type. Returns findings by severity, with the fix and, where it can be stated, a value that gets through. Modules that do not parse are listed and the rest audited. Requires regal.",
      inputSchema: z.strictObject(RegoSecurityAuditInput),
      annotations: {
        readOnlyHint: false,
        // Runs a project's custom Regal rules, which are Rego with the network built-ins.
        openWorldHint: true,
      },
    },
    async ({ source, paths, configFile, ignoreFiles }, { mcpReq: { signal } }) => {
      const audit = async (targets: string[]): Promise<ToolEnvelope<RegoSecurityAuditOutput>> => {
        let resolvedConfigFile: string | undefined;
        if (configFile) {
          const v = validatePaths([configFile], config, { mustExist: true });
          if (!v.ok) return v.error;
          resolvedConfigFile = v.resolved[0];
        }

        const auditor = new Auditor(config, resolvedConfigFile, signal);
        const audits: GroupAudit[] = [];
        for (const group of groupByProject(targets)) {
          const result = await auditor.group(group, ignoreFiles ?? []);
          if ('failure' in result) return result.failure;
          audits.push(result.audit);
        }

        const findings = audits
          .flatMap((a) => a.findings)
          .sort(
            (a, b) =>
              Number(b.severity === 'high') - Number(a.severity === 'high') ||
              a.file.localeCompare(b.file) ||
              (a.row ?? 0) - (b.row ?? 0),
          );
        const high = findings.filter((f) => f.severity === 'high').length;
        const filesScanned = audits.reduce((n, a) => n + a.filesScanned, 0);
        const unparseable = audits.flatMap((a) => a.unparseable);
        if (filesScanned === 0 && unparseable.length > 0) return regalParseError(unparseable[0]!);
        const disabled: Record<string, number> = {};
        for (const rule of audits.flatMap((a) => a.disabled)) {
          disabled[rule] = (disabled[rule] ?? 0) + 1;
        }

        const warnings = [...new Set(audits.flatMap((a) => a.notes))];
        if (unparseable.length > 0) {
          warnings.unshift(
            `${unparseable.length} module(s) do not parse and were not audited: ${unparseable.map((u) => `${u.file}:${u.row}`).join(', ')}.`,
          );
        }
        if (filesScanned === 0) {
          if ((await expandRegoPaths(targets)).length === 0) {
            return err('INVALID_INPUT', 'Nothing was audited: `paths` holds no .rego file.');
          }
          warnings.unshift('No module was audited: every one is ignored.');
        }
        return ok<RegoSecurityAuditOutput>(
          {
            totalFindings: findings.length,
            highSeverity: high,
            mediumSeverity: findings.length - high,
            filesScanned,
            findings,
            ...(Object.keys(disabled).length > 0 ? { disabledByProject: disabled } : {}),
            ...(unparseable.length > 0
              ? {
                  unparseable: unparseable.map(({ file, row, message }) => ({
                    file,
                    row,
                    message,
                  })),
                }
              : {}),
          },
          [...warnings, CAVEAT],
        );
      };
      return withToolEnvelope<RegoSecurityAuditOutput>(
        config,
        async () => {
          if ((source === undefined) === (paths === undefined)) {
            return err('INVALID_INPUT', 'Give either `source` or `paths`.');
          }
          if (source !== undefined) {
            const named = pathAsSource(source);
            if (named) return named;
            const regal = new RegalCli(config);
            return sanitizeInlinePathsDeep(
              await regal.withTempSource(source, (file) => audit([file])),
            ) as ToolEnvelope<RegoSecurityAuditOutput>;
          }
          const validation = validatePaths(paths!, config, { mustExist: true });
          return validation.ok ? audit(validation.resolved) : validation.error;
        },
        { shrink: fewerFindings },
      );
    },
  );
}
