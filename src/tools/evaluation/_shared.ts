/**
 * Shared helpers for the evaluation tool category.
 *
 * `rego_eval` and its three trace/profile/coverage variants all share
 * the same input/output shape and error handling -- only the OPA flags
 * differ. The shared `runEval` helper takes the resolved EvalInput and
 * returns an envelope; each tool's handler is a thin adapter that
 * preps inputs and forwards.
 */
import { readFileSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { basename, extname, isAbsolute, resolve } from 'node:path';

import { z } from 'zod';

import type { Config } from '../../config.js';
import { allowedRoots } from '../../lib/client-roots.js';
import { err, ok } from '../../lib/errors.js';
import { wholeFiles } from '../../lib/coverage.js';
import { brokenInput, coerceJsonArg, firstRoundedInteger } from '../../lib/json-coerce.js';
import { parseExactJson } from '../../lib/json-numbers.js';
import { missingDataPrefix, noSuchRule } from '../../lib/loaded-rules.js';
import type { OpaCli, EvalInput } from '../../lib/opa-cli.js';
import { isUnder } from '../../lib/opa-paths.js';
import type { Shrink } from '../../lib/output.js';
import {
  checkPartialInput,
  overlapWarnings,
  WHOLE_INPUT_IGNORED,
  WHOLE_INPUT_IGNORED_HINT,
} from '../../lib/partial-input.js';
import {
  inputParseFailure,
  mapSubprocessFailure,
  sanitizeInlinePathsDeep,
  validateInputFile,
  validatePaths,
} from '../../lib/tool-helpers.js';
import { documentsUnread, yamlDocuments } from '../../lib/yaml-documents.js';
import type { ToolEnvelope } from '../../types.js';
import { mentionsPreV1, PRE_V1_HINT, v0CompatibleField } from '../_rego-version.js';
import { allOrNone, jsonBytes, shrinkInSteps, type CutStep } from './_shrink.js';

/** How `paths` are loaded, alike in every tool that runs a query. */
export const LoadFields = {
  ignore: z
    .array(z.string())
    .optional()
    .describe('Names in `paths` to leave out, `*` allowed, e.g. ["testdata"].'),
  bundle: z
    .boolean()
    .optional()
    .describe('Load `paths` as bundles (`--bundle`): data only from data.json and data.yaml.'),
};

export const INPUT_DESCRIPTION =
  'Input document: a JSON value, not a file path. Integers above 2^53 arrive rounded unless it is sent as a JSON string.';

/** Common input fields shared across rego_eval and its variants. */
export const SharedEvalInput = {
  query: z.string().min(1).describe('Query; a rule with its full name: "data.example.allow".'),
  source: z.string().optional().describe('Policy text. Not a file path.'),
  paths: z
    .array(z.string())
    .optional()
    .describe('Policy and data files or folders. Inside an allowed root.'),
  ...LoadFields,
  input: z.unknown().optional().describe(INPUT_DESCRIPTION),
  inputPath: z.string().optional().describe('JSON or YAML input file. Not with `input`.'),
  unknowns: z.array(z.string()).optional().describe('With `partial`: references to leave unknown.'),
  partial: z.boolean().optional().describe('Partial evaluation: return what is left to decide.'),
  strictBuiltinErrors: z
    .boolean()
    .optional()
    .describe('Fail on a built-in error instead of leaving the rule undefined.'),
  v0Compatible: v0CompatibleField,
};

export interface RegoEvalOutput {
  /**
   * Whether the query produced a value. Absent for a partial evaluation. An
   * undefined result is not `false`: a rule with no `default` that matched
   * nothing is undefined, which opa reports as an empty object.
   */
  defined?: boolean;
  /** What a partial evaluation comes to; see `partialOutcome`. */
  outcome?: PartialOutcome;
  /**
   * What the result does not show by itself: that the query names no rule the
   * policy defines, that nothing was loaded for it, or that the input file
   * held more documents than the one opa read.
   */
  hint?: string;
  result?: unknown[];
  /** Bytes of `result` or `partial`, when leaving it out made the rest fit. */
  resultOmitted?: number;
  /** The residual of a partial evaluation, in place of `result`. */
  partial?: unknown;
  errors?: unknown[];
  metrics?: Record<string, unknown>;
  explanation?: unknown[];
  /** Set when a trace was cut to fit the response cap. */
  explanationTruncated?: ExplanationCut;
  /** The slowest expressions, slowest first. */
  profile?: unknown[];
  /** How many expressions were timed, `profile` holding the first of them. */
  profileTotal?: number;
  coverage?: CoverageReport;
  /** Lines the policy wrote with `print()`, which opa sends to stderr. */
  printed?: string[];
  /** Lines of `printed` left out to fit the response cap. */
  printedOmitted?: number;
}

export interface ExplanationCut {
  shown: number;
  total: number;
  /** Whether the events' `Locals` and `LocalMetadata` were removed. */
  localsDropped: boolean;
}

interface CoverageRange {
  start: { row: number };
  end: { row: number };
}

export interface CoverageFile {
  covered?: CoverageRange[];
  not_covered?: CoverageRange[];
  covered_lines?: number;
  not_covered_lines?: number;
  coverage?: number;
}

export interface CoverageReport {
  files?: Record<string, CoverageFile>;
  covered_lines?: number;
  not_covered_lines?: number;
  /** Overall coverage percentage (0-100). */
  coverage?: number;
}

/**
 * `never`: no input can satisfy the query. `always`: every input does.
 * `conditional`: it depends on the unknowns, as the residual says.
 */
export type PartialOutcome = 'never' | 'always' | 'conditional';

/**
 * opa prints a partial evaluation as alternative queries, any of which
 * satisfies the original: none at all when nothing can, and one with an empty
 * body when nothing is left to decide.
 */
export function partialOutcome(queries: ReadonlyArray<unknown> | undefined): PartialOutcome {
  if (!queries?.length) return 'never';
  return queries.some((body) => (body as unknown[] | string).length === 0)
    ? 'always'
    : 'conditional';
}

/** Whether a query refers to the data document, outside its string literals. */
function readsData(query: string): boolean {
  const code = query.replace(/"(?:[^"\\]|\\.)*"|`[^`]*`/g, '""');
  // `input.data` is a field of the input, not the data document.
  return /(?<![.\w])data\b/.test(code);
}

export interface EvalArgs {
  query: string;
  source?: string;
  paths?: string[];
  ignore?: string[];
  bundle?: boolean;
  input?: unknown;
  inputPath?: string;
  unknowns?: string[];
  partial?: boolean;
  strictBuiltinErrors?: boolean;
  v0Compatible?: boolean;
}

interface EvalFlags {
  explain?: 'full' | 'notes' | 'fails' | 'debug';
  /** How many expressions of the profile to return. */
  profile?: number;
  coverage?: boolean;
  metrics?: boolean;
}

/** Whether `text` names a file or folder the server may read. Looks only inside the allowed roots. */
function namesAllowedPath(text: string, config: Config): boolean {
  if (text.length > 1024 || !/[\\/.]/.test(text) || /\p{Cc}/u.test(text)) return false;
  const roots = allowedRoots(config).paths.map((root) => resolve(root));
  const places = isAbsolute(text) ? [resolve(text)] : roots.map((root) => resolve(root, text));
  return places.some(
    (path) =>
      roots.some((root) => isUnder(path, root)) &&
      validatePaths([path], config, { mustExist: true }).ok,
  );
}

/**
 * Refuse the path of a file where its content belongs, and JSON that does not
 * parse. A path is a string like
 * any other to opa: as the input it is a document no rule matches, which reads
 * as an answer about the file. `name` is the argument it came in.
 */
export function pathAsInput(
  value: unknown,
  name: string,
  query: string,
  config: Config,
): ToolEnvelope<never> | undefined {
  const broken = brokenInput(value, name);
  if (broken) return broken;
  if (typeof value !== 'string' || /[\r\n]/.test(value)) return undefined;
  const text = value.trim();
  if (!/\.(?:json|ya?ml)$/i.test(text) && !namesAllowedPath(text, config)) return undefined;
  return err(
    'INVALID_INPUT',
    `\`${name}\` is the text ${JSON.stringify(text)}, which looks like a file path: the policy would decide on that text, not on the file.`,
    {
      hint: `Pass the file as \`inputPath\`, or its content as \`input\`. To decide on the text itself, put it in the query: \`${query} with input as ${JSON.stringify(text)}\`.`,
    },
  );
}

/** The same for a policy: Rego is never one line ending in `.rego`. */
export function pathAsSource(
  source: string | undefined,
  name = 'source',
): ToolEnvelope<never> | undefined {
  const text = source?.trim() ?? '';
  if (!/^[^\r\n]*\.rego$/i.test(text)) return undefined;
  return err('INVALID_INPUT', `\`${name}\` is a file path, not the text of a policy: ${text}`, {
    hint: 'Pass the file in `paths`.',
  });
}

/** What to say about an input value whose integers arrived rounded. */
export function roundedInputWarning(value: unknown, name: string): string | undefined {
  const found = firstRoundedInteger(value);
  if (found === undefined) return undefined;
  return `\`${name}${found.path}\` arrived as ${found.number}, above 2^53, where a number in a tool call loses digits, so the policy may have seen another number than the one sent. Send the input as a JSON string, or use \`inputPath\`.`;
}

/**
 * What to say when an input file holds more documents than the first, which
 * is the only one opa reads.
 */
export async function unreadDocumentsHint(path: string | undefined): Promise<string | undefined> {
  // A JSON file cannot hold a document marker.
  if (path === undefined || extname(path).toLowerCase() === '.json') return undefined;
  const text = await readFile(path, 'utf8').catch(() => '');
  const documents = yamlDocuments(text);
  const unread = documentsUnread(documents);
  if (unread === 0) return undefined;
  return `${basename(path)} holds ${unread + 1} YAML documents and opa read only the first: nothing here is about the other${unread === 1 ? '' : 's'}. conftest_test and opa_exec check every document.`;
}

/**
 * Validate inputs (paths, input/inputPath conflict) and build the arguments
 * for `opa eval`, or return the error envelope for the first problem.
 */
export function prepareEval(
  config: Config,
  args: EvalArgs,
  flags: EvalFlags,
  tool = 'rego_eval',
): { ok: true; evalInput: EvalInput } | { ok: false; error: ToolEnvelope<never> } {
  if (args.input !== undefined && args.inputPath) {
    return {
      ok: false,
      error: err('INVALID_INPUT', `${tool} accepts either \`input\` or \`inputPath\`, not both.`),
    };
  }

  const misplaced =
    pathAsSource(args.source) ?? pathAsInput(args.input, 'input', args.query, config);
  if (misplaced) return { ok: false, error: misplaced };

  const evalInput: EvalInput = { query: args.query };
  // An empty `source` is no policy, as it was before a policy became
  // optional; handed to opa it fails as an `empty module`.
  if (args.source !== undefined && args.source.trim() !== '') evalInput.source = args.source;

  if (args.paths?.length) {
    const validation = validatePaths(args.paths, config, { mustExist: true, ignore: args.ignore });
    if (!validation.ok) return validation;
    evalInput.paths = validation.resolved;
    if (args.ignore?.length) evalInput.ignore = args.ignore;
    if (args.bundle) evalInput.bundle = true;
  }

  if (args.input !== undefined) {
    // Passed through as given. A JSON object or array that arrived as a string
    // is recognized at the opa-cli boundary by jsonArgText, the same way for
    // every tool; parsing it here as well retyped a string such as "42" or
    // "true" into a number or boolean, and the policy saw a different input.
    evalInput.input = args.input;
  } else if (args.inputPath) {
    const inputPathValidation = validateInputFile(args.inputPath, config);
    if (!inputPathValidation.ok) return inputPathValidation;
    evalInput.inputPath = inputPathValidation.resolved;
  }

  if (args.partial) evalInput.partial = true;
  if (args.unknowns?.length) evalInput.unknowns = args.unknowns;
  if (args.strictBuiltinErrors) evalInput.strictBuiltinErrors = true;
  if (args.v0Compatible) evalInput.v0Compatible = true;

  if (flags.explain) evalInput.explain = flags.explain;
  if (flags.profile !== undefined) evalInput.profile = true;
  if (flags.coverage) evalInput.coverage = true;
  if (flags.metrics) evalInput.metrics = true;

  return { ok: true, evalInput };
}

/**
 * Whether OPA's `errors` say the policy or query does not compile: every one
 * carries a `rego_*` code (parse, type, safety). A failure while evaluating
 * carries an `eval_*` code instead.
 */
export function compileErrors(errors: unknown): boolean {
  return (
    Array.isArray(errors) &&
    errors.length > 0 &&
    errors.every((e) => {
      const code = (e as { code?: unknown } | null)?.code;
      return typeof code === 'string' && code.startsWith('rego_');
    })
  );
}

/**
 * opa's complaint about an argument rather than about the policy, as
 * INVALID_INPUT, or undefined when `stderr` holds none. Reported as a policy
 * that does not load, it sent the reader off to edit good Rego.
 */
export function badArgument(stderr: string): ToolEnvelope<never> | undefined {
  const flag = /invalid argument (".*?") for "(?:-\w, )?--([\w-]+)" flag: (.*)/.exec(stderr);
  if (flag) {
    const name = flag[2]!;
    return err('INVALID_INPUT', `\`${name}\` is not valid: ${flag[1]}: ${flag[3]!.trim()}`, {
      ...(name === 'timeout' ? { hint: 'Write a Go duration with its unit, e.g. "30s".' } : {}),
    });
  }
  const pattern = /error parsing regexp: (.*)/.exec(stderr);
  if (pattern) {
    return err(
      'INVALID_INPUT',
      `\`runPattern\` is not a valid regular expression: ${pattern[1]!.trim()}`,
      { hint: 'opa uses RE2 syntax, which has no lookaround or backreferences.' },
    );
  }
  return undefined;
}

/** Text from `opa test` or another command that names a `rego_*` compile error. */
export const COMPILE_ERROR_TEXT = /\brego_[a-z_]+_error\b/;

/** The lines a policy wrote with `print()`, which opa sends to stderr. */
function printedLines(stderr: string): string[] {
  const lines = stderr.split(/\r?\n/).filter((line) => line.trim() !== '');
  return sanitizeInlinePathsDeep(lines) as string[];
}

/** Why the policy, its data or the query was refused, and what to do about it. */
export function evalFailure(
  what: 'opa eval' | 'opa bench',
  result: { stdout: string; stderr: string },
  input: { v0Compatible?: boolean; ignore?: string[] },
): ToolEnvelope<never> {
  const parsed = parseExactJson<{ errors?: Array<{ code?: unknown; message?: unknown }> }>(
    result.stdout,
  );
  const unparsed = inputParseFailure(result.stderr, parsed ?? result.stdout);
  if (unparsed) return unparsed;
  const errors = parsed?.errors;
  // A policy or query that does not compile is the caller's Rego to fix, as
  // opa_exec and the conftest tools report it; EVAL_ERROR stays for a
  // failure at evaluation time.
  const compile = compileErrors(errors);
  const messages = [...(errors ?? []).map((e) => e.message), result.stderr];
  let hint: string | undefined;
  if (!input.v0Compatible && mentionsPreV1(...messages)) hint = PRE_V1_HINT;
  else if (messages.some((m) => MERGE_ERROR.test(String(m)))) hint = MERGE_HINT;
  // With the errors on stdout, stderr holds what the policy printed first.
  const printed = parsed === undefined ? [] : printedLines(result.stderr);
  return err(
    compile ? 'INVALID_REGO' : 'EVAL_ERROR',
    compile ? 'The policy or query does not compile.' : `${what} exited with an error.`,
    {
      ...(hint !== undefined ? { hint } : {}),
      details:
        parsed === undefined
          ? { stderr: result.stderr.trim(), stdout: result.stdout.trim() }
          : { ...parsed, ...(printed.length > 0 ? { printed } : {}) },
    },
  );
}

export const MERGE_ERROR = /merge error/;

const MERGE_HINT =
  'Every JSON and YAML file in a folder is loaded as data at its place in the folder, so two files setting the same key conflict. Test fixtures kept beside a policy are the usual cause: leave them out with `ignore`, e.g. ["testdata"], or set `bundle` to load only data.json and data.yaml files.';

/** Call `opa eval` and turn its output into the structured envelope. */
export async function executeEval(
  opa: OpaCli,
  evalInput: EvalInput,
  signal?: AbortSignal,
): Promise<ToolEnvelope<RegoEvalOutput>> {
  const result = await opa.eval(evalInput, signal);

  const subprocessFailure = mapSubprocessFailure(result, 'opa');
  if (subprocessFailure) return subprocessFailure;

  // `opa eval` returns exit code 0 even when the query produces no
  // results or partial results. A non-zero exit means a hard error
  // (parse, type, runtime). Output JSON is on stdout.
  if (result.exitCode !== 0) return evalFailure('opa eval', result, evalInput);

  const parsed = parseExactJson<RegoEvalOutput>(result.stdout);
  if (parsed === undefined) {
    return err('UNKNOWN_ERROR', 'opa eval produced no parseable JSON output.', {
      details: sanitizeInlinePathsDeep({ stdout: result.stdout.trim() }),
    });
  }

  // OPA references the temp file it wrote inline source to in trace, coverage,
  // and profile output. Normalize those paths to <inline> for consistency with
  // rego_check and to avoid exposing the temp directory layout.
  if (parsed.explanation) {
    parsed.explanation = sanitizeInlinePathsDeep(parsed.explanation) as unknown[];
  }
  if (parsed.coverage !== undefined) {
    const report = parsed.coverage;
    if (report.files !== undefined) report.files = wholeFiles(report.files);
    parsed.coverage = sanitizeInlinePathsDeep(report) as CoverageReport;
  }
  if (parsed.profile) {
    parsed.profile = sanitizeInlinePathsDeep(parsed.profile) as unknown[];
  }

  // A partial evaluation is undefined when no residual query is left.
  const outcome = evalInput.partial
    ? partialOutcome((parsed.partial as { queries?: unknown[] } | undefined)?.queries)
    : undefined;
  const hint = isUndefined({ outcome, result: parsed.result })
    ? nothingLoadedHint(evalInput)
    : undefined;
  const printed = printedLines(result.stderr);
  return ok<RegoEvalOutput>({
    // First, so that a reader who sees only the start sees the verdict.
    ...(outcome !== undefined ? { outcome } : { defined: (parsed.result?.length ?? 0) > 0 }),
    ...(hint !== undefined ? { hint } : {}),
    ...parsed,
    ...(printed.length > 0 ? { printed } : {}),
  });
}

/** Whether a query came back with nothing: no result, or no residual. */
function isUndefined(data: { outcome?: PartialOutcome; result?: unknown[] }): boolean {
  return data.outcome !== undefined ? data.outcome === 'never' : !data.result?.length;
}

/**
 * A query run with nothing loaded is how a built-in or an expression gets
 * tried out. The same call naming a rule is almost always a forgotten
 * `source`, and its undefined result would otherwise read as the policy
 * denying.
 */
export function nothingLoadedHint(evalInput: EvalInput): string | undefined {
  if (evalInput.source !== undefined || evalInput.paths?.length || !readsData(evalInput.query)) {
    return undefined;
  }
  return 'No policy or data was loaded (neither `source` nor `paths` was given), so every `data` reference in the query is undefined.';
}

/** `error` with the rule's full name as its hint, when the query lacked `data.`. */
export async function withDataPrefixHint(
  opa: OpaCli,
  error: ToolEnvelope<never>,
  evalInput: Pick<EvalInput, 'query' | 'source' | 'paths' | 'v0Compatible' | 'bundle' | 'ignore'>,
  signal?: AbortSignal,
): Promise<ToolEnvelope<never>> {
  const errors = (error.error?.details as { errors?: Array<{ code?: unknown }> } | undefined)
    ?.errors;
  if (error.error?.hint !== undefined || !Array.isArray(errors)) return error;
  if (!errors.some((e) => e?.code === 'rego_unsafe_var_error')) return error;
  const hint = await missingDataPrefix(opa, evalInput.query, evalInput, signal);
  return hint === undefined ? error : { ...error, error: { ...error.error!, hint } };
}

/** `hints` as one text, or undefined when there is none. */
function joinHints(...hints: Array<string | undefined>): string | undefined {
  const given = hints.filter((h) => h !== undefined);
  return given.length > 0 ? given.join(' ') : undefined;
}

/** `data` with `hint` at its head. */
export function withHint<T extends { hint?: string }>(
  data: T,
  ...more: Array<string | undefined>
): T {
  const { hint: own, ...rest } = data;
  const hint = joinHints(own, ...more);
  return hint === undefined ? data : ({ hint, ...rest } as T);
}

/**
 * Validate inputs, call `opa eval`, and return the structured envelope.
 */
export async function runEval(
  opa: OpaCli,
  config: Config,
  args: EvalArgs,
  flags: EvalFlags,
  signal?: AbortSignal,
): Promise<ToolEnvelope<RegoEvalOutput>> {
  const prepared = prepareEval(config, args, flags);
  if (!prepared.ok) return prepared.error;
  const { evalInput } = prepared;

  const partial = checkPartial(args, evalInput);
  if (!partial.ok) return partial.error;

  const envelope = await executeEval(opa, evalInput, signal);
  if (!envelope.ok) {
    return withDataPrefixHint(opa, envelope as ToolEnvelope<never>, evalInput, signal);
  }
  const data = envelope.data!;
  if (flags.profile !== undefined && data.profile !== undefined) {
    data.profileTotal = data.profile.length;
    data.profile = data.profile.slice(0, flags.profile);
  }
  const rounded = roundedInputWarning(args.input, 'input');
  return ok(
    withHint(
      data,
      isUndefined(data) ? await noSuchRule(opa, evalInput.query, evalInput, signal) : undefined,
      await unreadDocumentsHint(evalInput.inputPath),
    ),
    [...partial.warnings, ...(rounded !== undefined ? [rounded] : [])],
  );
}

/**
 * Whether partial evaluation would use the input given; see `partial-input.ts`.
 * opa eval --partial treats `input` as unknown when no unknowns are named.
 */
export function checkPartial(
  args: EvalArgs,
  evalInput: EvalInput,
): { ok: true; warnings: string[] } | { ok: false; error: ToolEnvelope<never> } {
  if (!args.partial) return { ok: true, warnings: [] };
  const given =
    args.input !== undefined ? coerceJsonArg(args.input) : inputFileDocument(evalInput.inputPath);
  const check = checkPartialInput(given, args.unknowns?.length ? args.unknowns : ['input']);
  if (check.wholeInputIgnored) {
    return {
      ok: false,
      error: err('INVALID_INPUT', WHOLE_INPUT_IGNORED, { hint: WHOLE_INPUT_IGNORED_HINT }),
    };
  }
  return { ok: true, warnings: overlapWarnings(check.overlaps) };
}

/** An event without the bound variables every event repeats. */
const leanEvent = ({ Locals: _l, LocalMetadata: _m, ...rest }: Record<string, unknown>) => rest;

/** A coverage report whose files after the first `kept` lost their `field` line ranges. */
export function withoutRanges(
  report: CoverageReport,
  field: 'covered' | 'not_covered',
  kept: number,
): CoverageReport {
  const files = Object.entries(report.files ?? {}).map(([name, file], i) => {
    if (i < kept || file[field] === undefined) return [name, file] as const;
    const { [field]: _ranges, ...rest } = file;
    return [name, rest] as const;
  });
  return { ...report, files: Object.fromEntries(files) };
}

const cutRanges =
  (field: 'covered' | 'not_covered'): CutStep<RegoEvalOutput> =>
  (data) => ({
    count: Object.keys(data.coverage?.files ?? {}).length,
    keep: (kept) => ({ ...data, coverage: withoutRanges(data.coverage!, field, kept) }),
  });

/**
 * Over the response cap: the trace, the profile and the covered lines go
 * before the lines a policy printed, and the result goes last, leaving
 * whether there was one.
 */
export const shrinkEval: Shrink<RegoEvalOutput> = shrinkInSteps<RegoEvalOutput>([
  (data) => {
    const events = (data.explanation ?? []) as Array<Record<string, unknown>>;
    return {
      count: events.length,
      keep: (shown) => ({
        ...data,
        explanation: events.slice(0, shown).map(leanEvent),
        explanationTruncated: { shown, total: events.length, localsDropped: true },
      }),
    };
  },
  (data) => ({
    count: data.profile?.length ?? 0,
    keep: (kept) => ({ ...data, profile: data.profile!.slice(0, kept) }),
  }),
  allOrNone(cutRanges('covered')),
  cutRanges('not_covered'),
  (data) => ({
    count: data.printed?.length ?? 0,
    keep: (kept) => ({
      ...data,
      printed: data.printed!.slice(0, kept),
      printedOmitted: data.printed!.length - kept,
    }),
  }),
  (data) => ({ count: 1, keep: () => withoutResult(data) }),
]);

/** The same data with the size of its result in place of the result. */
function withoutResult<T extends { result?: unknown[]; partial?: unknown }>(
  data: T,
): T & { resultOmitted: number } {
  const { result, partial, ...rest } = data;
  return { ...rest, resultOmitted: jsonBytes(result ?? partial) } as T & { resultOmitted: number };
}

/** Stands for an input file whose fields cannot be read here. */
const UNREAD_INPUT = { '(unread input file)': true };

/**
 * An input file's document, to see what partial evaluation will ignore. A
 * file that is not JSON, such as YAML, still counts as an input given, but
 * none of its fields can be checked.
 */
function inputFileDocument(path: string | undefined): unknown {
  if (path === undefined) return undefined;
  try {
    return JSON.parse(readFileSync(path, 'utf8')) as unknown;
  } catch {
    return UNREAD_INPUT;
  }
}

/** Most inputs one `rego_eval` call evaluates. */
export const MAX_BATCH_INPUTS = 50;

/** How many `opa eval` processes a batch runs at once. */
const BATCH_CONCURRENCY = 4;

export interface RegoEvalBatchEntry {
  /** Position of this input in `inputs`. */
  index: number;
  /** Whether the query produced a value for this input. Absent for a partial evaluation. */
  defined?: boolean;
  /** For a partial evaluation; see `partialOutcome`. */
  outcome?: PartialOutcome;
  /** OPA's result for this input. Empty when the query was undefined for it. */
  result?: unknown[];
  /** Lines the policy wrote with `print()` for this input. */
  printed?: string[];
  /** For a partial evaluation, the residual for this input, in place of `result`. */
  partial?: unknown;
  /** Bytes of the entry, when leaving out all but its verdict made the rest fit. */
  resultOmitted?: number;
  /**
   * Set instead of `result` when OPA could not evaluate this input. The code
   * is `NOT_EVALUATED` for an input the batch stopped before reaching.
   */
  error?: { code: string; message: string; hint?: string; details?: unknown };
}

export interface RegoEvalBatchOutput {
  /** See `RegoEvalOutput.hint`. */
  hint?: string;
  /** Inputs with an `error`, those not evaluated included. */
  errorCount: number;
  /** One entry per element of `inputs`, in the same order. */
  batch: RegoEvalBatchEntry[];
}

/** Over the response cap, only the largest entries lose their content. */
export const shrinkBatch: Shrink<RegoEvalBatchOutput> = shrinkInSteps<RegoEvalBatchOutput>([
  (data) => {
    const smallestFirst = data.batch
      .map((entry) => ({ index: entry.index, bytes: jsonBytes(entry) }))
      .sort((a, b) => a.bytes - b.bytes);
    return {
      count: smallestFirst.length,
      keep: (kept) => {
        const bytes = new Map(smallestFirst.slice(kept).map((e) => [e.index, e.bytes]));
        return {
          ...data,
          batch: data.batch.map((entry) => {
            const omitted = bytes.get(entry.index);
            if (omitted === undefined) return entry;
            const { result: _r, partial: _p, printed: _t, error, ...verdict } = entry;
            return {
              ...verdict,
              ...(error === undefined
                ? {}
                : { error: { code: error.code, message: error.message } }),
              resultOmitted: omitted,
            };
          }),
        };
      },
    };
  },
]);

/**
 * Whether a failure is the same whatever the input, so the call fails once
 * instead of once per input. Only a runtime error belongs to an input: an
 * EVAL_ERROR whose every error carries one of OPA's `eval_*` codes. Anything
 * else fails the same way for every input: cancellation, a missing binary, a
 * policy or query that does not compile (`rego_*`), and a data file that does
 * not load, which OPA reports with no code at all.
 */
function failsBatch(error: { code: string; details?: unknown }): boolean {
  if (['CANCELLED', 'OPA_BINARY_NOT_FOUND', 'INVALID_REGO'].includes(error.code)) return true;
  if (error.code !== 'EVAL_ERROR') return false;
  const errors = (error.details as { errors?: Array<{ code?: unknown }> } | undefined)?.errors;
  const runtime =
    Array.isArray(errors) &&
    errors.length > 0 &&
    errors.every((e) => typeof e.code === 'string' && e.code.startsWith('eval_'));
  return !runtime;
}

/**
 * A timeout or an outside kill may belong to one large input, so it is
 * reported against that input; but the next inputs would likely wait out the
 * same limit, one round at a time, so none are started after it.
 */
const stopsBatch = (code: string): boolean => code === 'TIMEOUT' || code === 'SUBPROCESS_KILLED';

/**
 * Evaluate the same query once per input document.
 *
 * One `opa eval` per input. Wrapping the caller's query in a comprehension
 * under `with input as` would evaluate them all in one process, but only for
 * a single-expression query, and a runtime error raised by one input (a rule
 * conflict) would then fail every input. Here an input that fails at runtime
 * is reported in its own entry and the rest still run; see `failsBatch` and
 * `stopsBatch` for the failures that end it.
 */
export async function runEvalBatch(
  opa: OpaCli,
  config: Config,
  args: EvalArgs,
  inputs: unknown[],
  signal?: AbortSignal,
): Promise<ToolEnvelope<RegoEvalBatchOutput>> {
  if (args.input !== undefined || args.inputPath) {
    return err('INVALID_INPUT', 'rego_eval accepts `inputs` or `input`/`inputPath`, not both.');
  }
  if (inputs.length === 0 || inputs.length > MAX_BATCH_INPUTS) {
    return err(
      'INVALID_INPUT',
      `\`inputs\` must hold between 1 and ${MAX_BATCH_INPUTS} documents; it holds ${inputs.length}.`,
    );
  }
  for (const [index, input] of inputs.entries()) {
    const misplaced = pathAsInput(input, `inputs[${index}]`, args.query, config);
    if (misplaced) return misplaced;
  }
  if (args.partial && (!args.unknowns?.length || args.unknowns.some((u) => u.trim() === 'input'))) {
    return err(
      'INVALID_INPUT',
      'With `partial` and the whole of `input` unknown, which is also what no `unknowns` means, opa ignores each input document, so every entry would get the same residual.',
      { hint: 'Name the part that stays unknown, for example `unknowns: ["input.region"]`.' },
    );
  }
  const prepared = prepareEval(config, args, {});
  if (!prepared.ok) return prepared.error;
  const base = prepared.evalInput;

  const entries = new Array<RegoEvalBatchEntry>(inputs.length);
  let fatal: ToolEnvelope<never> | undefined;
  let stoppedAt: { index: number; code: string } | undefined;
  let hint: string | undefined;
  let next = 0;

  const worker = async (): Promise<void> => {
    while (fatal === undefined && stoppedAt === undefined && next < inputs.length) {
      const index = next++;
      let envelope: ToolEnvelope<RegoEvalOutput>;
      try {
        envelope = await executeEval(opa, { ...base, input: inputs[index] }, signal);
      } catch (e) {
        // Stop the other workers too, rather than let them keep spawning.
        fatal ??= err('UNKNOWN_ERROR', e instanceof Error ? e.message : String(e));
        return;
      }
      if (envelope.ok) {
        const data = envelope.data!;
        entries[index] =
          data.partial !== undefined
            ? { index, outcome: data.outcome, partial: data.partial }
            : { index, defined: data.defined ?? false, result: data.result ?? [] };
        if (data.printed !== undefined) entries[index].printed = data.printed;
        hint ??= data.hint;
        continue;
      }
      const e = envelope.error!;
      if (failsBatch(e)) {
        fatal ??= err(e.code, e.message, { hint: e.hint, details: e.details });
        return;
      }
      entries[index] = {
        index,
        error: {
          code: e.code,
          message: e.message,
          ...(e.hint !== undefined ? { hint: e.hint } : {}),
          ...(e.details !== undefined ? { details: e.details } : {}),
        },
      };
      if (stopsBatch(e.code)) stoppedAt ??= { index, code: e.code };
    }
  };

  await Promise.all(
    Array.from({ length: Math.min(BATCH_CONCURRENCY, inputs.length) }, () => worker()),
  );
  if (fatal !== undefined) return withDataPrefixHint(opa, fatal, base, signal);

  if (stoppedAt !== undefined) {
    const cause = stoppedAt.code === 'TIMEOUT' ? 'timed out' : 'was killed';
    for (let index = 0; index < inputs.length; index++) {
      entries[index] ??= {
        index,
        error: {
          code: 'NOT_EVALUATED',
          message: `Not evaluated: the batch stopped when input ${stoppedAt.index} ${cause}.`,
        },
      };
    }
  }

  // A rule that has no value for any of the inputs is what a mistyped name
  // looks like too, and a batch is how a policy is probed for ways past it.
  const evaluated = entries.filter((e) => e.error === undefined);
  if (evaluated.length > 0 && evaluated.every(isUndefined)) {
    hint ??= await noSuchRule(opa, base.query, base, signal);
  }
  const rounded = inputs
    .map((input, index) => roundedInputWarning(input, `inputs[${index}]`))
    .find((w) => w !== undefined);

  return ok<RegoEvalBatchOutput>(
    {
      ...(hint !== undefined ? { hint } : {}),
      errorCount: entries.length - evaluated.length,
      batch: entries,
    },
    rounded !== undefined ? [rounded] : [],
  );
}
