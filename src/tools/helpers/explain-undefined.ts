/**
 * `rego_explain_undefined` -- determine why a Rego query produces no
 * value, falls back to its default, or (for a multi-value rule such as
 * `deny contains msg if ...`) comes back empty, by combining a plain eval,
 * a full-trace eval, and per-condition AST analysis.
 *
 * Three information sources are fused:
 *  1. Plain `opa eval` -- determines whether the result is defined at all.
 *  2. `opa eval --explain=full` -- captures which rule bodies OPA entered
 *     and which expressions failed at runtime.
 *  3. `opa parse --json-include locations,-comments` -- supplies
 *     base64-encoded expression text and row numbers for conditions that
 *     OPA's indexer eliminated before entering the rule body (the most
 *     common case for equality checks on `input.*`).
 *
 * For rules that appear in the trace (OPA entered them), the blocking
 * condition is identified by matching Fail-event rows against body-
 * expression rows from the AST. For rules that do not appear in the trace
 * (indexed out), the body is evaluated as cumulative prefixes inside the
 * rule's package, with its imports, to find the first condition that does
 * not hold.
 */
import { readFile } from 'node:fs/promises';
import type { McpServer } from '@modelcontextprotocol/server';
import { z } from 'zod';

import type { Config } from '../../config.js';
import type { ToolEnvelope } from '../../types.js';
import { err, ok } from '../../lib/errors.js';
import { OpaCli } from '../../lib/opa-cli.js';
import { declaredPackage, expandRegoPaths } from '../../lib/rego-files.js';
import {
  mapSubprocessFailure,
  sanitizeInlinePath,
  tryParseJson,
  inputParseFailure,
  validateInputFile,
  validatePaths,
  withToolEnvelope,
} from '../../lib/tool-helpers.js';
import { mentionsPreV1, PRE_V1_HINT, v0CompatibleField } from '../_rego-version.js';
import { compileErrors } from '../evaluation/_shared.js';

// ─── Input schema ───────────────────────────────────────────────────────────

const RegoExplainUndefinedInput = {
  query: z
    .string()
    .min(1)
    .describe(
      'Fully-qualified rule reference to explain, e.g. "data.authz.allow". ' +
        'Must match the path you would pass to rego_eval.',
    ),
  source: z
    .string()
    .optional()
    .describe('Inline Rego source to analyse. Mutually exclusive with paths.'),
  paths: z
    .array(z.string())
    .optional()
    .describe(
      'Policy and data paths to load, as for rego_eval: .rego files, data files, or directories (walked for .rego files). Mutually exclusive with source.',
    ),
  input: z.unknown().optional().describe('Input document (JSON value) for the query.'),
  inputPath: z.string().optional().describe('Path to an input JSON file.'),
  v0Compatible: v0CompatibleField,
};

// ─── OPA AST types (subset) ─────────────────────────────────────────────────

interface AstLoc {
  file?: string;
  row?: number;
  col?: number;
  text?: string; // base64-encoded source text when includeLocations: true
}

interface AstHead {
  name?: string;
  ref?: Array<{ value?: unknown }>;
  /** Set on a multi-value rule: `deny contains msg`, `obj[k] := v`. */
  key?: unknown;
  value?: { value?: unknown };
}

interface AstExpr {
  terms?: unknown;
  location?: AstLoc;
}

interface AstRule {
  head?: AstHead;
  body?: AstExpr[];
  location?: AstLoc;
  default?: boolean;
}

interface OpaAst {
  package?: { path?: Array<{ value?: string }> };
  imports?: Array<{ path?: { location?: { text?: string } }; alias?: string }>;
  rules?: AstRule[];
}

// ─── Trace event types ──────────────────────────────────────────────────────

interface TraceEvent {
  Op?: string;
  Node?: { head?: AstHead; location?: AstLoc };
  Location?: AstLoc;
  QueryID?: number;
  Message?: string;
}

// ─── Output types ───────────────────────────────────────────────────────────

export interface ConditionResult {
  /** Zero-based index of this expression in the rule body. */
  index: number;
  /** Decoded source text of the expression, or "<expression>" if unavailable. */
  text: string;
  /** Source line number. */
  row: number;
  /** Source column number. */
  col: number;
  /** Evaluation outcome for this condition. */
  result: 'true' | 'false' | 'unevaluable';
  /** Additional context when result is "unevaluable". */
  note?: string;
}

export interface RuleAnalysis {
  /** Zero-based index of this rule among all matched rules. */
  ruleIndex: number;
  /** Whether this is a default rule (default allow := false). */
  isDefault: boolean;
  /** Source location of the rule head. */
  location: { file: string; row: number; col: number };
  /** Per-condition results for each body expression. */
  conditions: ConditionResult[];
  /** First condition that is not satisfied, or null if undetermined. */
  blockingCondition: ConditionResult | null;
  /** How the conditions were determined. */
  source: 'trace' | 'standalone-eval';
}

export interface RegoExplainUndefinedOutput {
  /**
   * Whether the query produced a value.
   *
   * `default` means it produced one only because a `default` rule supplied it:
   * no other definition of the rule matched. `empty` means a multi-value rule
   * (`deny contains msg if ...`) holds no element: none of its definitions
   * matched. For both, the per-rule breakdown says why, which is the same
   * question `undefined` asks.
   */
  queryResult: 'undefined' | 'defined' | 'default' | 'empty';
  /** Present when queryResult is "defined", "default" or "empty". */
  value?: unknown;
  /** Human-readable explanation. */
  summary: string;
  /** Number of non-default rule definitions matched. */
  rulesFound: number;
  /** Set when not every module could be parsed for the per-rule analysis. */
  note?: string;
  /** Value from the default rule, if one was found. */
  defaultValue?: unknown;
  /** Per-rule breakdown. */
  rules: RuleAnalysis[];
}

// ─── Pure helpers ────────────────────────────────────────────────────────────

function decodeBase64Text(b64: string | undefined): string | undefined {
  if (!b64) return undefined;
  try {
    return Buffer.from(b64, 'base64').toString('utf8');
  } catch {
    return undefined;
  }
}

function extractPackagePath(ast: OpaAst): string {
  return (ast.package?.path ?? []).map((p) => String(p.value ?? '')).join('.');
}

/**
 * A rule head's path under its package: `allow`, or for a ref head such as
 * `rules.allow` every segment up to the first one that is not a literal
 * string (`perms[k]` is `perms`). Reading only the first segment made
 * `rules.allow` look like a rule named `rules`, so a query for it found
 * nothing.
 */
function ruleKey(head: AstHead | undefined): string | undefined {
  if (!head) return undefined;
  if (Array.isArray(head.ref) && head.ref.length > 0) {
    const first = head.ref[0]!.value;
    if (typeof first !== 'string') return undefined;
    const parts = [first];
    for (const term of head.ref.slice(1) as Array<{ type?: string; value?: unknown }>) {
      if (term.type !== 'string' || typeof term.value !== 'string') break;
      parts.push(term.value);
    }
    return parts.join('.');
  }
  return head.name;
}

/** Is `query` the package `pkg` or a path below it? */
function underPackage(query: string, pkg: string): boolean {
  return query === pkg || query.startsWith(`${pkg}.`);
}

/** Forward-slash, lower-cased on Windows, for comparing file names. */
function normalFile(file: string): string {
  const slashed = file.replace(/\\/g, '/');
  return process.platform === 'win32' ? slashed.toLowerCase() : slashed;
}

/**
 * Do a trace event's file and a rule's file name the same module? OPA
 * reports the path it loaded, which may be relative to the folder it ran in,
 * so one is matched as a suffix of the other. A side with no file matches:
 * inline source is a single module.
 */
function sameFile(traceFile: string | undefined, ruleFile: string | undefined): boolean {
  if (!traceFile || !ruleFile) return true;
  const a = normalFile(traceFile);
  const b = normalFile(ruleFile);
  if (a === b) return true;
  const [longer, shorter] = a.length >= b.length ? [a, b] : [b, a];
  return longer.endsWith(shorter) && longer[longer.length - shorter.length - 1] === '/';
}

/**
 * The source row a trace event refers to.
 *
 * OPA does not populate `Node.location` on trace events; the row lives on the
 * event's own `Location`. Reading only the node meant every row comparison fell
 * through to matching on the rule name alone, so all clauses of a multi-clause
 * rule looked present in the trace as soon as any one of them was, and the ones
 * the indexer had eliminated were never evaluated standalone. They came back as
 * `unevaluable` with no blocking condition, which is the answer this tool
 * exists to give.
 */
function traceEventRow(ev: TraceEvent): number | undefined {
  return ev.Node?.location?.row ?? ev.Location?.row;
}

/**
 * Is this the Enter (or another `op`) of the clause at `ruleRow` in
 * `ruleFile`? Rows are compared within the file: two files with a rule on the
 * same row are different clauses.
 */
function isClauseEvent(
  ev: TraceEvent,
  op: 'enter' | 'exit',
  key: string,
  ruleRow: number | undefined,
  ruleFile: string | undefined,
): boolean {
  if (ev.Op?.toLowerCase() !== op) return false;
  if (!ev.Node) return false;
  if (ruleKey(ev.Node.head) !== key) return false;
  if (!sameFile(ev.Location?.file ?? ev.Node.location?.file, ruleFile)) return false;
  const row = traceEventRow(ev);
  // Disambiguate the clauses of an incremental rule by source row.
  if (ruleRow !== undefined && row !== undefined) return row === ruleRow;
  return true;
}

function ruleAppearsInTrace(
  key: string,
  ruleRow: number | undefined,
  ruleFile: string | undefined,
  trace: TraceEvent[],
): boolean {
  return trace.some((ev) => isClauseEvent(ev, 'enter', key, ruleRow, ruleFile));
}

/**
 * The body expression the clause got stuck on: of the expressions OPA reports
 * failing, the latest in the body.
 *
 * A body that iterates fails once per iteration, at a different expression
 * each time: `some x in input.items; x == "b"; input.c > 10` fails at
 * `x == "b"` for "a" and at `input.c > 10` for "b". The first failure named a
 * condition that held; the furthest one any iteration reached is the one
 * that stopped the rule. Expressions are matched by row and column, so two on
 * one line are told apart, and by file.
 */
function findBlockingIndexFromTrace(
  rule: AstRule,
  ruleFile: string | undefined,
  trace: TraceEvent[],
): number | undefined {
  const body = rule.body ?? [];
  if (body.length === 0) return undefined;
  let deepest: number | undefined;
  for (const ev of trace) {
    if (ev.Op?.toLowerCase() !== 'fail' || ev.Location?.row === undefined) continue;
    if (!sameFile(ev.Location.file, ruleFile)) continue;
    const { row, col } = ev.Location;
    let index = body.findIndex((e) => e.location?.row === row && e.location?.col === col);
    // An event without a column, or one placed off the expression's start,
    // still names its row when only one expression is on it.
    if (index < 0) {
      const onRow = body.flatMap((e, i) => (e.location?.row === row ? [i] : []));
      if (onRow.length === 1) index = onRow[0]!;
    }
    if (index >= 0 && (deepest === undefined || index > deepest)) deepest = index;
  }
  return deepest;
}

/**
 * Did a definition other than the default produce the value? OPA exits a
 * clause whose body held and does not consult the default then, so an Exit
 * of such a clause in the trace means the value came from it. Comparing the
 * value with the default's said "falls back to its default" for
 * `allow := false if input.blocked`, and compared an object default in AST
 * form against JSON, so it never matched.
 */
function nonDefaultClauseExited(key: string, trace: TraceEvent[]): boolean {
  return trace.some(
    (ev) =>
      ev.Op?.toLowerCase() === 'exit' &&
      ruleKey(ev.Node?.head) === key &&
      (ev.Node as { default?: boolean } | undefined)?.default !== true,
  );
}

/** A literal AST term as the JSON value OPA would print, or undefined. */
function termToJson(term: unknown): unknown {
  if (typeof term !== 'object' || term === null) return undefined;
  const t = term as { type?: string; value?: unknown };
  switch (t.type) {
    case 'null':
      return null;
    case 'boolean':
    case 'number':
    case 'string':
      return t.value;
    case 'array':
    case 'set':
      return Array.isArray(t.value) ? t.value.map(termToJson) : undefined;
    case 'object':
      return Array.isArray(t.value)
        ? Object.fromEntries(
            (t.value as Array<[unknown, unknown]>).map(([k, v]) => [
              String(termToJson(k)),
              termToJson(v),
            ]),
          )
        : undefined;
    default:
      return undefined;
  }
}

/**
 * The module's import statements as `--import` takes them: the path as
 * written, plus the alias when there is one. `--package` alone does not bring
 * them, and a body expression through an import is unsafe without them.
 */
function moduleImports(ast: OpaAst): string[] {
  const out: string[] = [];
  for (const imp of ast.imports ?? []) {
    const path = decodeBase64Text(imp.path?.location?.text);
    if (!path) continue;
    out.push(imp.alias ? `${path} as ${imp.alias}` : path);
  }
  return out;
}

/**
 * Ceiling on the query text handed to opa. Windows caps a command line at
 * 32 KiB, and the prefixes grow with every condition that held.
 */
const MAX_PREFIX_CHARS = 16_000;

/**
 * Evaluate a prefix of a rule body as a query inside the rule's package. The
 * prefix carries the locals assigned earlier, and the package makes a bare
 * reference to a sibling rule resolve, so the answer is the one the rule
 * itself would get up to that point.
 */
async function evalPrefixStandalone(
  prefixText: string,
  pkg: string,
  imports: string[],
  evalBase: {
    source?: string;
    paths?: string[];
    input?: unknown;
    inputPath?: string;
    v0Compatible?: boolean;
  },
  opa: OpaCli,
  signal: AbortSignal | undefined,
): Promise<Pick<ConditionResult, 'result' | 'note'> | { spawnFailure: ToolEnvelope<never> }> {
  const result = await opa.eval(
    {
      query: prefixText,
      source: evalBase.source,
      paths: evalBase.paths,
      input: evalBase.input,
      inputPath: evalBase.inputPath,
      v0Compatible: evalBase.v0Compatible,
      // The parsed path carries the `data` root; the flag takes the package
      // name as written in the module.
      package: pkg.replace(/^data\./, '') || undefined,
      imports,
    },
    signal,
  );

  // A binary that could not be run, or a run that was killed, is the tool's
  // failure, not a fact about this condition.
  const spawnFailure = mapSubprocessFailure(result, 'opa');
  if (spawnFailure) return { spawnFailure };

  if (result.exitCode === null || result.exitCode !== 0) {
    // With --format=json OPA writes its error document to stdout; the first
    // line of that is a brace. Read the messages out of it.
    const errors = tryParseJson<{ errors?: Array<{ message?: string }> }>(result.stdout)?.errors;
    const detail =
      errors
        ?.map((e) => e.message)
        .filter((m): m is string => typeof m === 'string' && m.length > 0)
        .join('; ') ||
      (result.stderr.trim() || result.stdout.trim()).split('\n')[0] ||
      'unknown error';
    return { result: 'unevaluable', note: `Standalone eval failed: ${detail}` };
  }

  // For a single-expression query OPA returns a row even when the value is
  // `false`; with several expressions an unsatisfied one yields no row at
  // all. Either way a condition is satisfied only when some row has every
  // expression defined and not `false`, so inspect the values rather than the
  // presence of a row.
  const parsed = tryParseJson<{
    result?: Array<{ expressions?: Array<{ value?: unknown }> }>;
  }>(result.stdout);
  const satisfied = (parsed?.result ?? []).some((row) => {
    const exprs = row.expressions ?? [];
    return exprs.length > 0 && exprs.every((e) => e.value !== undefined && e.value !== false);
  });
  return satisfied ? { result: 'true' } : { result: 'false' };
}

/** An empty set, array or object: what a multi-value rule with no matching definition gives. */
function isEmptyCollection(v: unknown): boolean {
  if (Array.isArray(v)) return v.length === 0;
  return typeof v === 'object' && v !== null && Object.keys(v).length === 0;
}

/** Most modules parsed for the per-rule analysis; each parse is an `opa` process. */
const MAX_PARSED_MODULES = 200;

function buildSummary(
  query: string,
  rules: RuleAnalysis[],
  defaultValue: unknown,
  viaDefault: boolean,
  empty = false,
): string {
  const lines: string[] = [];
  const state = viaDefault
    ? `falls back to its default value ${JSON.stringify(defaultValue)} because no other definition matched`
    : empty
      ? 'is empty because no definition added an element'
      : 'is undefined';

  if (rules.length === 0) {
    lines.push(`${query} ${state}: no matching rules found in the analysed source.`);
  } else {
    const count = rules.length;
    lines.push(`${query} ${state}. ${count} rule definition${count !== 1 ? 's' : ''} analysed:`);
    for (const r of rules) {
      const loc = r.location.row > 0 ? ` (row ${r.location.row})` : '';
      const bc = r.blockingCondition;
      if (bc) {
        const how = r.source === 'trace' ? 'trace' : 'standalone eval';
        lines.push(
          `  Rule ${r.ruleIndex}${loc}: blocked by condition ${bc.index + 1} -- ` +
            `\`${bc.text}\` (row ${bc.row}) is not satisfied [via ${how}].`,
        );
      } else if (r.conditions.length === 0) {
        lines.push(`  Rule ${r.ruleIndex}${loc}: no analysable body conditions.`);
      } else {
        // Conditions behind the one that stopped evaluation were never attempted
        // and are not what the summary is warning about.
        const unevalCount = r.conditions.filter(
          (c) => c.result === 'unevaluable' && !/^Not (reached|evaluated):/.test(c.note ?? ''),
        ).length;
        lines.push(
          `  Rule ${r.ruleIndex}${loc}: blocking condition could not be determined ` +
            `(${unevalCount} unevaluable expression${unevalCount !== 1 ? 's' : ''}).`,
        );
      }
    }
  }

  if (!viaDefault && defaultValue !== undefined) {
    lines.push(`Default value: ${JSON.stringify(defaultValue)}.`);
  }

  return lines.join('\n');
}

// ─── Tool registration ──────────────────────────────────────────────────────

export function registerRegoExplainUndefined(server: McpServer, config: Config): void {
  const opa = new OpaCli(config);

  server.registerTool(
    'rego_explain_undefined',
    {
      title: 'Explain why a Rego query is undefined',
      description:
        'Diagnose why a fully-qualified Rego query (e.g. "data.authz.allow") produces no ' +
        'value, or falls back to its default. Combines a plain eval, a full-trace eval, and ' +
        'per-condition AST analysis to identify the exact body expression blocking each rule. ' +
        'Handles both runtime failures (trace-based) and indexer elimination (standalone ' +
        'condition eval). A rule written with `default allow := false` always has a value, so ' +
        '`queryResult` reports `default` for it and the same per-rule breakdown follows: the ' +
        'question "why is allow false" is the question this answers. A multi-value rule such as ' +
        '`deny contains msg if ...` that holds no element reports `empty` with the same breakdown, ' +
        'which answers "why was this not denied". Returns a structured breakdown of which ' +
        'conditions blocked each rule plus a human-readable summary. `paths` may name ' +
        'directories, which are searched for the modules that declare the queried package.',
      inputSchema: z.strictObject(RegoExplainUndefinedInput),
      annotations: {
        readOnlyHint: false,
        // Runs Rego supplied by the caller; a policy can reach the network through http.send.
        openWorldHint: true,
      },
    },
    async (args, { mcpReq: { signal } }) => {
      return withToolEnvelope<RegoExplainUndefinedOutput>(config, async () => {
        // Evaluating both while analysing only the source explained a policy
        // other than the one evaluated.
        if (args.source !== undefined && args.paths?.length) {
          return err(
            'INVALID_INPUT',
            '`source` and `paths` are mutually exclusive: pass the policy one way.',
          );
        }

        // ── Path validation ───────────────────────────────────────────────
        let resolvedPaths: string[] = [];
        if (args.paths?.length) {
          const pv = validatePaths(args.paths, config, { mustExist: true });
          if (!pv.ok) return pv.error;
          resolvedPaths = pv.resolved;
        }
        let resolvedInputPath: string | undefined;
        if (args.inputPath) {
          const iv = validateInputFile(args.inputPath, config);
          if (!iv.ok) return iv.error;
          resolvedInputPath = iv.resolved;
        }

        const evalBase = {
          query: args.query,
          source: args.source,
          paths: resolvedPaths.length > 0 ? resolvedPaths : undefined,
          input: args.input,
          inputPath: resolvedInputPath,
          ...(args.v0Compatible ? { v0Compatible: true } : {}),
        };

        // ── Step 1: plain eval ────────────────────────────────────────────
        const plainResult = await opa.eval(evalBase, signal);
        const spawnErr = mapSubprocessFailure(plainResult, 'opa');
        if (spawnErr) return spawnErr;

        if (plainResult.exitCode !== 0) {
          const unparsed = inputParseFailure(plainResult.stderr, plainResult.stdout);
          if (unparsed) return unparsed;
          const detail =
            tryParseJson<{ errors?: unknown }>(plainResult.stderr) ??
            tryParseJson(plainResult.stdout) ??
            plainResult.stderr;
          const preV1 = !args.v0Compatible && mentionsPreV1(plainResult.stderr, plainResult.stdout);
          // Not compiling is the caller's Rego to fix, as rego_eval reports it.
          const compile = compileErrors((detail as { errors?: unknown } | undefined)?.errors);
          return err(
            compile ? 'INVALID_REGO' : 'EVAL_ERROR',
            compile ? 'The policy or query does not compile.' : 'OPA evaluation failed.',
            {
              details: { opaOutput: detail },
              hint: preV1
                ? PRE_V1_HINT
                : compile
                  ? 'Check for syntax errors or undefined references in the query or policy.'
                  : 'The policy failed while it ran; the error names the rule and line.',
            },
          );
        }

        const plainJson = tryParseJson<{ result?: unknown[] }>(plainResult.stdout);
        const isDefined = (plainJson?.result?.length ?? 0) > 0;
        const definedValue = isDefined
          ? (plainJson!.result as Array<{ expressions?: Array<{ value?: unknown }> }>)[0]
              ?.expressions?.[0]?.value
          : undefined;

        // ── Step 2: parse AST(s) ──────────────────────────────────────────
        const asts: OpaAst[] = [];
        /** The file each AST came from, index-aligned with asts; undefined for `source`. */
        const astFiles: Array<string | undefined> = [];
        let parseNote: string | undefined;

        if (args.source) {
          const pr = await opa.parse(
            { source: args.source, includeLocations: true, v0Compatible: args.v0Compatible },
            signal,
          );
          const parseFailure = mapSubprocessFailure(pr, 'opa');
          if (parseFailure) return parseFailure;
          if (pr.exitCode === 0) {
            const ast = tryParseJson<OpaAst>(pr.stdout);
            if (ast) {
              asts.push(ast);
              astFiles.push(undefined);
            }
          }
        } else if (resolvedPaths.length > 0) {
          // Directories are walked as opa walks them. Only modules declaring
          // the queried package are parsed: each parse is an `opa` process.
          let parsed = 0;
          for (const filePath of await expandRegoPaths(resolvedPaths)) {
            try {
              const src = await readFile(filePath, 'utf8');
              const declared = declaredPackage(src);
              // A ref head puts part of the rule path after the package, so a
              // module of any package the query starts with may hold the rule.
              if (declared !== undefined && !underPackage(args.query, declared)) continue;
              if (parsed >= MAX_PARSED_MODULES) {
                parseNote = `Analysed the first ${MAX_PARSED_MODULES} modules of the queried package; pass the module files to analyse others.`;
                break;
              }
              parsed += 1;
              const pr = await opa.parse(
                { source: src, includeLocations: true, v0Compatible: args.v0Compatible },
                signal,
              );
              const parseFailure = mapSubprocessFailure(pr, 'opa');
              if (parseFailure) return parseFailure;
              if (pr.exitCode === 0) {
                const ast = tryParseJson<OpaAst>(pr.stdout);
                if (ast) {
                  asts.push(ast);
                  // Parsed from its text, so opa labels it inline; keep the real path.
                  astFiles.push(filePath);
                }
              }
            } catch {
              // Unreadable file; still usable for eval
            }
          }
        }

        // ── Step 3: find matching rules ───────────────────────────────────

        const matchedRules: AstRule[] = [];
        /** Package and imports of each matched rule, index-aligned with matchedRules. */
        const matchedPackages: string[] = [];
        const matchedImports: string[][] = [];
        const matchedFiles: Array<string | undefined> = [];

        for (const [astIndex, ast] of asts.entries()) {
          const pkgPath = extractPackagePath(ast);
          if (!underPackage(args.query, pkgPath) || args.query === pkgPath) continue;
          const wantedKey = args.query.slice(pkgPath.length + 1);
          for (const rule of ast.rules ?? []) {
            if (ruleKey(rule.head) === wantedKey) {
              matchedRules.push(rule);
              matchedPackages.push(pkgPath);
              matchedImports.push(moduleImports(ast));
              matchedFiles.push(astFiles[astIndex]);
            }
          }
        }

        // A rule written with `default allow := false` always has a value, so the
        // query is never undefined and the analysis below used to be skipped for
        // the shape most policies are written in. When the value came from the
        // default and nothing else matched, the interesting question is unchanged.
        const defaultRule = matchedRules.find((r) => r.default === true);

        // The trace answers whether the value came from the default, so it is
        // read before that question whenever there is a default to ask about,
        // and skipped only for a value a definition plainly produced.
        const mayBeEmpty = matchedRules.length > 0 && isEmptyCollection(definedValue);
        let trace: TraceEvent[] = [];
        if (!isDefined || defaultRule !== undefined || mayBeEmpty) {
          const traceResult = await opa.eval({ ...evalBase, explain: 'full' }, signal);
          const traceSpawnErr = mapSubprocessFailure(traceResult, 'opa');
          if (traceSpawnErr) return traceSpawnErr;
          trace =
            tryParseJson<{ explanation?: TraceEvent[] }>(traceResult.stdout)?.explanation ?? [];
        }

        const queryKey = defaultRule ? ruleKey(defaultRule.head) : undefined;
        const viaDefault =
          isDefined &&
          defaultRule !== undefined &&
          queryKey !== undefined &&
          !nonDefaultClauseExited(queryKey, trace);

        // A multi-value rule is defined even when no definition matched: it is
        // the empty set. That is the "why was this not denied" question, so it
        // gets the same breakdown.
        const empty =
          isDefined &&
          !viaDefault &&
          matchedRules.length > 0 &&
          matchedRules.every((r) => r.default === true || r.head?.key !== undefined) &&
          isEmptyCollection(definedValue);

        if (isDefined && !viaDefault && !empty) {
          return ok<RegoExplainUndefinedOutput>({
            queryResult: 'defined',
            value: definedValue,
            summary: `${args.query} is defined with value: ${JSON.stringify(definedValue)}.`,
            rulesFound: matchedRules.filter((r) => r.default !== true).length,
            ...(parseNote !== undefined ? { note: parseNote } : {}),
            rules: [],
          });
        }

        // ── Step 5: analyse each rule ─────────────────────────────────────
        let defaultValue: unknown;
        const rules: RuleAnalysis[] = [];

        for (let ruleIndex = 0; ruleIndex < matchedRules.length; ruleIndex++) {
          const rule = matchedRules[ruleIndex]!;
          const location = {
            file: matchedFiles[ruleIndex] ?? sanitizeInlinePath(rule.location?.file ?? ''),
            row: rule.location?.row ?? 0,
            col: rule.location?.col ?? 0,
          };

          if (rule.default) {
            // As OPA prints it, not as the AST holds it.
            defaultValue = termToJson(rule.head?.value) ?? rule.head?.value?.value;
            rules.push({
              ruleIndex,
              isDefault: true,
              location,
              conditions: [],
              blockingCondition: null,
              source: 'trace',
            });
            continue;
          }

          const key = ruleKey(rule.head) ?? '';
          // The real path for a module read from a file; inline source is one
          // module, parsed and evaluated through different temp files, so its
          // events are not matched by file.
          const ruleFile = matchedFiles[ruleIndex];
          const bodyExprs = rule.body ?? [];

          const conditions: ConditionResult[] = bodyExprs.map((expr, i) => ({
            index: i,
            text: decodeBase64Text(expr.location?.text) ?? '<expression>',
            row: expr.location?.row ?? 0,
            col: expr.location?.col ?? 0,
            result: 'unevaluable' as const,
          }));

          const inTrace = ruleAppearsInTrace(key, rule.location?.row, ruleFile, trace);

          if (inTrace) {
            // Trace-based: find first Fail event that hits a body row.
            const blockingIndex = findBlockingIndexFromTrace(rule, ruleFile, trace);
            if (blockingIndex !== undefined) {
              for (const cond of conditions) {
                // Every condition before the one the rule got stuck on held,
                // at least for the iteration that got furthest.
                if (cond.index < blockingIndex) cond.result = 'true';
                else if (cond.index === blockingIndex) cond.result = 'false';
              }
            }
            const blockingCondition = conditions.find((c) => c.result === 'false') ?? null;
            rules.push({
              ruleIndex,
              isDefault: false,
              location,
              conditions,
              blockingCondition,
              source: 'trace',
            });
          } else {
            // Standalone eval: OPA's indexer eliminated this rule before
            // entering its body. Each condition is judged inside the rule's
            // package, with its imports, and with the conditions before it in
            // scope, so a local assigned earlier and a bare reference to a
            // sibling rule both resolve. Evaluation stops at the first
            // condition that does not hold, as on the traced path.
            // Evaluating each condition alone left the dependent ones
            // unevaluable and named the first non-true one as the blocker,
            // often a satisfied guard sitting ahead of the real one.
            const pkg = matchedPackages[ruleIndex] ?? '';
            const imports = matchedImports[ruleIndex] ?? [];
            const held: string[] = [];
            let stopped: string | undefined;
            for (const cond of conditions) {
              if (cond.text === '<expression>') {
                cond.note = 'No location text available; cannot evaluate standalone.';
                stopped = 'Not evaluated: an earlier condition has no location text.';
                break;
              }
              // Keep the query under the command-line limit by dropping the
              // oldest held terms. A shorter prefix only widens the solutions,
              // so a false stays a real blocker; a dropped assignment makes a
              // later term unsafe, which comes back unevaluable, not guessed.
              let prefix = [...held, cond.text];
              while (prefix.length > 1 && prefix.join('; ').length > MAX_PREFIX_CHARS) {
                prefix = prefix.slice(1);
              }
              let evalOut:
                Pick<ConditionResult, 'result' | 'note'> | { spawnFailure: ToolEnvelope<never> };
              try {
                evalOut = await evalPrefixStandalone(
                  prefix.join('; '),
                  pkg,
                  imports,
                  evalBase,
                  opa,
                  signal,
                );
              } catch (e) {
                if (signal?.aborted) throw e;
                evalOut = {
                  result: 'unevaluable',
                  note: `Standalone eval failed: ${e instanceof Error ? e.message : String(e)}`,
                };
              }
              if ('spawnFailure' in evalOut) return evalOut.spawnFailure;
              cond.result = evalOut.result;
              if (evalOut.note) cond.note = evalOut.note;
              if (evalOut.result === 'true') {
                held.push(cond.text);
                continue;
              }
              stopped =
                evalOut.result === 'false'
                  ? 'Not reached: an earlier condition does not hold.'
                  : 'Not evaluated: an earlier condition could not be evaluated.';
              break;
            }
            if (stopped !== undefined) {
              for (const cond of conditions) {
                if (cond.result === 'unevaluable' && cond.note === undefined) cond.note = stopped;
              }
            }
            // The blocker is the first condition that is not true, and only
            // when it is a definite false; past one that could not be
            // evaluated, naming a later condition would be a guess.
            const firstNotTrue = conditions.find((c) => c.result !== 'true');
            const blockingCondition = firstNotTrue?.result === 'false' ? firstNotTrue : null;
            rules.push({
              ruleIndex,
              isDefault: false,
              location,
              conditions,
              blockingCondition,
              source: 'standalone-eval',
            });
          }
        }

        const nonDefaultRules = rules.filter((r) => !r.isDefault);
        const summary = buildSummary(args.query, nonDefaultRules, defaultValue, viaDefault, empty);

        return ok<RegoExplainUndefinedOutput>({
          queryResult: viaDefault ? 'default' : empty ? 'empty' : 'undefined',
          ...(viaDefault || empty ? { value: definedValue } : {}),
          summary,
          rulesFound: nonDefaultRules.length,
          ...(parseNote !== undefined ? { note: parseNote } : {}),
          defaultValue,
          rules,
        });
      });
    },
  );
}
