/**
 * `opa_exec` -- batch-evaluate a policy decision against multiple input
 * files using `opa exec`.
 *
 * Unlike `rego_eval` (single input document), `opa exec` evaluates the
 * same decision for every file in a directory or explicit list. This is
 * the standard CI pattern for teams that gate deployments by checking
 * each config file independently: pass the configs directory, get back
 * a per-file allow/deny without writing a shell loop.
 */
import { existsSync } from 'node:fs';
import {
  mkdir,
  mkdtemp,
  open,
  readdir,
  readFile,
  rm,
  stat,
  writeFile,
  type FileHandle,
} from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

import { z } from 'zod';

import type { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../../config.js';
import { OpaCli } from '../../lib/opa-cli.js';
import { err, ok } from '../../lib/errors.js';
import { isExactNumber, parseExactJson } from '../../lib/json-numbers.js';
import { dataRef, noSuchRule } from '../../lib/loaded-rules.js';
import { isUnder } from '../../lib/opa-paths.js';
import type { Shrink } from '../../lib/output.js';
import type { SpawnResult } from '../../lib/subprocess.js';
import type { ToolEnvelope } from '../../types.js';
import {
  mapSubprocessFailure,
  tryParseJson,
  validatePaths,
  withToolEnvelope,
} from '../../lib/tool-helpers.js';
import { documentsUnread, yamlDocuments } from '../../lib/yaml-documents.js';
import { PRE_V1_ERRORS, v0CompatibleField } from '../_rego-version.js';
import { badArgument } from './_shared.js';
import { jsonBytes, shrinkInSteps } from './_shrink.js';

const OpaExecInput = {
  inputPaths: z
    .array(z.string())
    .min(1)
    .describe(
      'Input files ending in .json, .yaml or .yml, or folders of them. Inside an allowed root.',
    ),
  decision: z
    .string()
    .min(1)
    .describe(
      'Decision to evaluate, e.g. "authz/allow". `data.authz.allow` is accepted and converted.',
    ),
  bundle: z
    .string()
    .optional()
    .describe(
      'Bundle folder or `.tar.gz`: only `.rego` files and data.json, data.yaml or data.yml are read. Not with `dataPaths`.',
    ),
  dataPaths: z
    .array(z.string())
    .optional()
    .describe(
      'Policy and data files or folders, loaded as `opa eval --data` does: every JSON and YAML file in a folder is data and must parse. A `.tar.gz` inside a folder is skipped, and named in `warnings`. Bundles and plain paths cannot be mixed. Not with `bundle`.',
    ),
  fail: z.boolean().optional().describe('`failed: true` when any decision is undefined or errors.'),
  failDefined: z
    .boolean()
    .optional()
    .describe(
      '`failed: true` when any decision is defined or errors, for a decision that means a violation.',
    ),
  failNonEmpty: z
    .boolean()
    .optional()
    .describe('`failed: true` when any result is non-empty or errors.'),
  timeout: z
    .string()
    .optional()
    .describe(
      'Evaluation limit as a Go duration, e.g. "30s"; the server\'s own limit (OPA_MCP_TIMEOUT_MS) still applies.',
    ),
  v1Compatible: z
    .boolean()
    .optional()
    .describe('`--v1-compatible`: v1 behaviour on an OPA older than 1.0.'),
  v0Compatible: v0CompatibleField,
};

export interface ExecResultEntry {
  /** opa's own, of use only next to a decision log. */
  decision_id?: string;
  /** The input file, with `#2` for the second document of a multi-document YAML file. */
  path: string;
  result?: unknown;
  /** Bytes of `result`, when it was left out to fit the response cap. */
  resultOmitted?: number;
  error?: { code?: string; message?: string };
}

interface OpaExecJsonOutput {
  result?: ExecResultEntry[];
}

export interface OpaExecOutput {
  /**
   * Only with a gate (`fail`, `failDefined` or `failNonEmpty`). True when it
   * fired, or when there was nothing for it to judge: an input named in
   * `inputPaths` was not evaluated, or the decision names no rule.
   */
  failed?: boolean;
  /** What the results do not show by themselves. */
  hint?: string;
  /** Number of evaluations: one per file, or per document of a YAML file with several. */
  count: number;
  /** Evaluations that produced a result without error. */
  successCount: number;
  /** Evaluations that produced an error. */
  errorCount: number;
  /** Entries of `inputPaths` that opa evaluated nothing for. */
  notEvaluated?: string[];
  results: ExecResultEntry[];
  /** Entries without a finding, left out of `results` to fit the response cap. */
  resultsOmitted?: number;
  /** Entries with a finding, left out when even their paths did not fit. */
  findingsOmitted?: number;
}

type Gate = 'fail' | 'failDefined' | 'failNonEmpty' | undefined;

/** The entries a reader looks for: what a gate fires on, or without a gate any non-empty result. */
function isFinding(entry: ExecResultEntry, gate: Gate): boolean {
  if (entry.error !== undefined) return true;
  const { result } = entry;
  if (result === undefined || result === null) return false;
  if (gate === 'fail') return false;
  if (gate === 'failDefined') return true;
  return typeof result !== 'object' || isExactNumber(result) || Object.keys(result).length > 0;
}

/** A result smaller than this is worth more than the note that it was left out. */
const SMALL_RESULT = 200;

/**
 * Over the response cap: entries without a finding go first, then the results
 * of those with one, largest first, and only then the entries themselves.
 */
const shrinkExec = (gate: Gate): Shrink<OpaExecOutput> =>
  shrinkInSteps<OpaExecOutput>([
    (data) => ({
      count: 1,
      keep: () => ({
        ...data,
        results: data.results.map(({ decision_id: _id, ...entry }) => entry),
      }),
    }),
    (data) => {
      const findings = data.results.filter((e) => isFinding(e, gate));
      const clean = data.results.length - findings.length;
      return {
        count: Math.min(1, clean),
        keep: (kept) => (kept === 0 ? { ...data, results: findings, resultsOmitted: clean } : data),
      };
    },
    (data) => {
      const smallestFirst = data.results
        .map((entry) => ({ entry, bytes: jsonBytes(entry.result) }))
        .filter(({ bytes }) => bytes > SMALL_RESULT)
        .sort((a, b) => a.bytes - b.bytes);
      return {
        count: smallestFirst.length,
        keep: (kept) => {
          const bytes = new Map(smallestFirst.slice(kept).map((e) => [e.entry, e.bytes]));
          return {
            ...data,
            results: data.results.map((entry) => {
              const omitted = bytes.get(entry);
              return omitted === undefined ? entry : { path: entry.path, resultOmitted: omitted };
            }),
          };
        },
      };
    },
    (data) => ({
      count: data.results.length,
      keep: (kept) => ({
        ...data,
        results: data.results.slice(0, kept),
        findingsOmitted: data.results.length - kept,
      }),
    }),
  ]);

/** Extensions `opa exec` evaluates, matched as opa matches them: case counts. */
const YAML_INPUT = /\.ya?ml$/;

/** Every YAML file `opa exec` will find under `inputs`. */
async function yamlInputs(inputs: readonly string[]): Promise<string[]> {
  const files: string[] = [];
  for (const input of inputs) {
    // A path that is not a folder, or is gone, is left to opa.
    const entries = await readdir(input, { recursive: true }).catch(() => undefined);
    const found = entries === undefined ? [input] : entries.map((entry) => join(input, entry));
    files.push(...found.filter((file) => YAML_INPUT.test(file)));
  }
  return [...new Set(files.map((file) => resolve(file)))];
}

/** The documents of the YAML inputs that `opa exec` does not read by itself. */
interface ExtraDocuments {
  /** Folder holding one file per document, to pass as one more input. */
  dir: string;
  /** The label of each of those files, by its path. */
  labels: Map<string, string>;
  /** Files with more documents than the first. */
  split: Set<string>;
}

/**
 * `opa exec` evaluates the first document of a YAML file and drops the rest
 * without a word, which is most of a Kubernetes manifest. Each further
 * document goes into a file of its own under `workDir`. One that is empty is
 * left out, as kubectl does.
 */
async function writeExtraDocuments(
  inputs: readonly string[],
  workDir: () => Promise<string>,
): Promise<ExtraDocuments | undefined> {
  const labels = new Map<string, string>();
  const split = new Set<string>();
  let dir: string | undefined;
  for (const file of await yamlInputs(inputs)) {
    const text = await readFile(file, 'utf8').catch(() => '');
    // Most files hold one document, and none of the rest applies to them.
    if (!/^---/m.test(text)) continue;
    const documents = yamlDocuments(text);
    if (documentsUnread(documents) === 0) continue;
    split.add(file);
    if (dir === undefined) {
      dir = join(await workDir(), 'documents');
      await mkdir(dir);
    }
    for (const [i, document] of documents.entries()) {
      if (i === 0 || document.empty) continue;
      const target = join(dir, `${labels.size}.yaml`);
      await writeFile(target, document.text, 'utf8');
      labels.set(target, `${file}#${i + 1}`);
    }
  }
  return dir === undefined ? undefined : { dir, labels, split };
}

/**
 * Name the results by the file, and the document in it, that they are about,
 * with the documents of one file next to each other.
 */
function labelDocuments(
  results: readonly ExecResultEntry[],
  extra: ExtraDocuments | undefined,
): ExecResultEntry[] {
  if (extra === undefined) return [...results];
  const later = new Map<string, ExecResultEntry[]>();
  for (const entry of results) {
    const label = extra.labels.get(resolve(entry.path));
    if (label === undefined) continue;
    const file = label.slice(0, label.lastIndexOf('#'));
    later.set(file, [...(later.get(file) ?? []), { ...entry, path: label }]);
  }
  // opa walks the folder of documents by name, where 10.yaml precedes 2.yaml.
  const position = (e: ExecResultEntry): number =>
    Number(e.path.slice(e.path.lastIndexOf('#') + 1));
  for (const entries of later.values()) entries.sort((a, b) => position(a) - position(b));

  const out: ExecResultEntry[] = [];
  for (const entry of results) {
    const file = resolve(entry.path);
    if (extra.labels.has(file)) continue;
    if (!extra.split.has(file)) {
      out.push(entry);
      continue;
    }
    out.push({ ...entry, path: `${entry.path}#1` }, ...(later.get(file) ?? []));
    // A file listed twice is evaluated twice by opa, its other documents once.
    later.delete(file);
  }
  return out;
}

/**
 * opa reports an input file it cannot parse as `"error": {}`, since its error
 * value has no JSON form.
 */
async function explainEmptyError(
  entry: ExecResultEntry,
  wholeFile: boolean,
): Promise<ExecResultEntry> {
  if (entry.error === undefined || Object.keys(entry.error).length > 0) return entry;
  let detail = wholeFile ? ' rego_eval with it as `inputPath` says where.' : '';
  try {
    const text = await readFile(entry.path, 'utf8');
    if (entry.path.endsWith('.json')) JSON.parse(text);
  } catch (e) {
    if (!(e instanceof SyntaxError)) {
      const error = { code: 'input_not_read', message: 'The file could not be opened.' };
      return { ...entry, error };
    }
    detail = ` ${e.message}.`;
  }
  const error = {
    code: 'input_not_parsed',
    message: `opa could not read this as JSON or YAML.${detail}`,
  };
  return { ...entry, error };
}

/** What a run was asked for, to read its output by. */
interface ExecRequest {
  inputs: string[];
  segments: string[];
  gate: Gate;
  /** The plain paths the policy came from, or the bundles. */
  policy: { paths: string[]; bundle: boolean };
  v0Compatible: boolean | undefined;
  extra: ExtraDocuments | undefined;
}

/**
 * A bundle archive, whatever its name (a gzip file, as `opa build` writes
 * one), or a directory holding a bundle `.manifest`.
 */
async function isBundlePath(path: string): Promise<boolean> {
  // Opened once and inspected through the handle, so what is read is what
  // was classified. Windows refuses to open a directory at all.
  let file: FileHandle;
  try {
    file = await open(path, 'r');
  } catch {
    return existsSync(join(path, '.manifest'));
  }
  try {
    if ((await file.stat()).isDirectory()) return existsSync(join(path, '.manifest'));
    const head = Buffer.alloc(2);
    const { bytesRead } = await file.read(head, 0, 2, 0);
    return bytesRead === 2 && head[0] === 0x1f && head[1] === 0x8b;
  } catch {
    return false;
  } finally {
    await file.close();
  }
}

/**
 * Bundle archives inside the plain `dataPaths` directories. `opa eval --data`
 * loads a `.tar.gz` it finds in a directory; `opa build`, which loads the
 * plain paths here, skips it, so each one found is named rather than dropped
 * without a word.
 */
async function archivesWithin(paths: readonly string[]): Promise<string[]> {
  const found: string[] = [];
  for (const path of paths) {
    let entries: string[];
    try {
      if (!(await stat(path)).isDirectory()) continue;
      entries = await readdir(path, { recursive: true });
    } catch {
      // Unreadable here is unreadable to opa build too, which says so.
      continue;
    }
    for (const entry of entries) {
      if (entry.endsWith('.tar.gz')) found.push(join(path, entry));
    }
  }
  return found;
}

/** The bundle a directory is loaded as reads these, and nothing else, as data. */
const BUNDLE_HINT =
  'To load a directory as a bundle instead, which reads only its `.rego` files and the files named data.json, data.yaml or data.yml, pass it as `bundle`.';

/**
 * The first thing `opa build` names as wrong, and a hint that fits it. It
 * prints errors on stdout, as `error: <summary>` and, when there are several,
 * one line per error after a summary that ends in a colon, such as `3 errors
 * occurred during loading:`.
 */
function describeBuildFailure(
  build: SpawnResult,
  v0Compatible: boolean | undefined,
): { reason: string; hint: string } {
  const lines = `${build.stdout}\n${build.stderr}`
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  const at = Math.max(
    0,
    lines.findIndex((l) => l.startsWith('error:')),
  );
  const summary = (lines[at] ?? '').replace(/^error:\s*/, '');
  const reason = summary.endsWith(':') && lines[at + 1] ? lines[at + 1]! : summary;
  const all = lines.join('\n');

  let hint: string;
  if (/merge error/.test(all)) {
    hint = `Paths load as \`opa eval --data\` loads them: every JSON and YAML file is merged into the data root at its directory, so two files setting the same key conflict. Test fixtures kept beside a policy are the usual cause. ${BUNDLE_HINT}`;
  } else if (!v0Compatible && PRE_V1_ERRORS.test(all)) {
    hint =
      'The policy looks like pre-1.0 Rego. Set `v0Compatible`, or migrate it with rego_migrate_v1.';
  } else if (/rego_[a-z_]+_error/.test(all)) {
    hint = 'Fix the policy at the file and line named.';
  } else if (/\.(json|ya?ml)\b/i.test(all)) {
    hint = `Paths load as \`opa eval --data\` loads them, so every JSON and YAML file under a directory must parse as data, editor settings and chart templates included. ${BUNDLE_HINT}`;
  } else {
    hint = 'Check that every path is one opa can load.';
  }
  return { reason, hint };
}

/**
 * Why `opa exec` failed before evaluating anything. It logs JSON lines on
 * stderr, and the first at level `error` names the cause, such as a bundle
 * that did not load or activate.
 */
function execFailure(result: SpawnResult, v0Compatible: boolean | undefined): ToolEnvelope<never> {
  let reason: string | undefined;
  for (const line of result.stderr.split(/\r?\n/)) {
    const entry = tryParseJson<{ level?: unknown; msg?: unknown; err?: unknown }>(line);
    if (entry?.level !== 'error') continue;
    // A failure at run time logs a generic `msg` and its cause in `err`.
    const text =
      typeof entry.msg === 'string' && entry.msg !== 'Unexpected error.' ? entry.msg : entry.err;
    if (typeof text !== 'string') continue;
    const lines = text
      .split('\n')
      .map((l) => l.trim())
      .filter(Boolean);
    // `N errors occurred:` names only a count; the first error follows it.
    reason = lines[0]!.endsWith(':') && lines[1] ? `${lines[0]} ${lines[1]}` : lines[0];
    break;
  }
  const details = { stderr: result.stderr.trim(), stdout: result.stdout.trim() };
  if (reason !== undefined && /rego_[a-z_]+_error/.test(reason)) {
    return err('INVALID_REGO', `The policy did not load: ${reason}`, {
      hint:
        !v0Compatible && PRE_V1_ERRORS.test(reason)
          ? 'The policy looks like pre-1.0 Rego. Set `v0Compatible`, or migrate it with rego_migrate_v1.'
          : 'Fix the policy at the file and line named. A path in it is the one inside the bundle opa loaded.',
      details,
    });
  }
  return err(
    'EVAL_ERROR',
    reason !== undefined ? `opa exec failed: ${reason}` : 'opa exec exited with a non-zero status.',
    { details },
  );
}

const NOT_EXEC_INPUT =
  'opa exec evaluates files whose names end in .json, .yaml or .yml, in lower case, and skips any other without a word. conftest_test reads Terraform, Dockerfile, TOML, INI and other formats.';

/** Turn what `opa exec` printed into the tool's result. */
async function readExecResult(
  opa: OpaCli,
  result: SpawnResult,
  request: ExecRequest,
  warnings: string[],
  signal: AbortSignal | undefined,
): Promise<ToolEnvelope<OpaExecOutput>> {
  const { gate, v0Compatible } = request;
  const subprocessFailure = mapSubprocessFailure(result, 'opa');
  if (subprocessFailure) return subprocessFailure;

  // Without a gate flag, opa exec exits non-zero only on an operational
  // failure (unloadable bundle, unreadable input). With a gate flag set,
  // a non-zero exit is the gate firing on purpose: opa still prints the
  // per-file JSON to stdout, so parse it and report `failed: true`.
  const parsed = parseExactJson<OpaExecJsonOutput>(result.stdout);
  if (result.exitCode !== 0 && (gate === undefined || !parsed)) {
    return badArgument(result.stderr) ?? execFailure(result, v0Compatible);
  }
  if (!parsed) {
    return err('UNKNOWN_ERROR', 'opa exec produced no parseable JSON output.', {
      details: { stdout: result.stdout.trim() },
    });
  }

  const raw = parsed.result ?? [];
  if (raw.length === 0) {
    return err('INVALID_INPUT', 'Nothing was evaluated: opa exec found no input file.', {
      hint: NOT_EXEC_INPUT,
      details: { inputPaths: request.inputs },
    });
  }

  const explained = await Promise.all(
    raw.map((entry) =>
      explainEmptyError(entry, request.extra?.labels.has(resolve(entry.path)) !== true),
    ),
  );
  const results = labelDocuments(explained, request.extra);
  const errorCount = results.filter((r) => r.error !== undefined).length;

  const evaluated = raw.map((entry) => resolve(entry.path));
  const notEvaluated = request.inputs.filter((input) => {
    const path = resolve(input);
    return !evaluated.some((file) => file === path || isUnder(file, path));
  });

  const hints: string[] = [];
  if (notEvaluated.length > 0) {
    hints.push(`Nothing was evaluated for ${notEvaluated.join(', ')}. ${NOT_EXEC_INPUT}`);
  }
  // A decision naming nothing is reported per file as an undefined
  // decision, indistinguishable from every input legitimately matching no
  // rule. Both read as a pass under a `deny`-style policy, so say so.
  let noRule: string | undefined;
  if (results.every((r) => r.error?.code === 'opa_undefined_error')) {
    const decision = dataRef(request.segments);
    noRule = await noSuchRule(opa, decision, { ...request.policy, v0Compatible }, signal);
    hints.push(
      noRule ??
        `Every input left \`${request.segments.join('/')}\` undefined. That is the expected outcome when no rule matched any of them, and it is also what a decision naming nothing in the loaded policy looks like. Confirm the rule exists at that path before reading this as a pass.`,
    );
  }

  return ok<OpaExecOutput>(
    {
      ...(gate !== undefined
        ? {
            failed: result.exitCode !== 0 || notEvaluated.length > 0 || noRule !== undefined,
          }
        : {}),
      ...(hints.length > 0 ? { hint: hints.join(' ') } : {}),
      count: results.length,
      successCount: results.length - errorCount,
      errorCount,
      ...(notEvaluated.length > 0 ? { notEvaluated } : {}),
      results,
    },
    warnings,
  );
}

/** The next part of a reference: `.name`, `["name"]` or a backquoted `[...]`. */
const REF_PART = /(?:^|\.)([^.[\]"`\s]+)|\[\s*("(?:[^"\\]|\\.)*"|`[^`]*`)\s*\]/y;

/** The segments of `authz.allow` or `authz["my-rule"].allow`, or undefined when it is neither. */
function refSegments(ref: string): string[] | undefined {
  const segments: string[] = [];
  REF_PART.lastIndex = 0;
  while (REF_PART.lastIndex < ref.length) {
    const part = REF_PART.exec(ref);
    if (part === null) return undefined;
    const quoted = part[2];
    if (quoted === undefined) segments.push(part[1]!);
    else if (quoted.startsWith('`')) segments.push(quoted.slice(1, -1));
    else {
      const text = parseExactJson<string>(quoted);
      if (text === undefined) return undefined;
      segments.push(text);
    }
  }
  return segments;
}

/**
 * Read a decision reference as the segments `opa exec --decision` joins with
 * slashes.
 *
 * `opa exec` names a decision by slash-separated path with no `data.` prefix.
 * Every other spelling, including the `data.authz.allow` this tool used to
 * document, is accepted by the flag and then resolves to nothing, so each input
 * file comes back with `opa_undefined_error` and the call looks like a policy
 * result rather than a mistake. Undefined when nothing is left to name, or for
 * a segment holding a slash, which the path cannot express.
 */
export function decisionSegments(decision: string): string[] | undefined {
  const trimmed = decision.trim().replace(/^[/]+/, '').replace(/[/]+$/, '');
  const segments =
    trimmed.includes('/') && !trimmed.includes('[') ? trimmed.split('/') : refSegments(trimmed);
  if (segments === undefined) return undefined;
  if (segments[0] === 'data') segments.shift();
  if (segments.length === 0) return undefined;
  if (segments.some((segment) => segment === '' || segment.includes('/'))) return undefined;
  return segments;
}

export function registerOpaExec(server: McpServer, config: Config): void {
  const opa = new OpaCli(config);

  server.registerTool(
    'opa_exec',
    {
      title: 'Batch-evaluate OPA policy against input files',
      description:
        'Evaluate one decision for many input files with `opa exec`: one result per file, and per document of a multi-document YAML file (`all.yaml#2`), for a CI-style check of a folder of configurations against a policy. For inputs you hold as JSON use rego_eval with `inputs`. Pass the policy as `bundle` or as `dataPaths`. A file that cannot be evaluated, or leaves the decision undefined, has `error` in place of `result`. With `fail`, `failDefined` or `failNonEmpty` (one of them) the result carries `failed: true` when the condition is met, instead of an error.',
      inputSchema: z.strictObject(OpaExecInput),
      annotations: {
        readOnlyHint: false,
        // Runs Rego supplied by the caller; a policy can reach the network through http.send.
        openWorldHint: true,
      },
    },
    async (
      {
        inputPaths,
        decision,
        bundle,
        dataPaths,
        fail,
        failDefined,
        failNonEmpty,
        timeout,
        v1Compatible,
        v0Compatible,
      },
      { mcpReq: { signal } },
    ) => {
      const gate: Gate = fail
        ? 'fail'
        : failDefined
          ? 'failDefined'
          : failNonEmpty
            ? 'failNonEmpty'
            : undefined;
      const body = async (): Promise<ToolEnvelope<OpaExecOutput>> => {
        if (v0Compatible && v1Compatible) {
          return err(
            'INVALID_INPUT',
            '`v0Compatible` and `v1Compatible` ask for opposite Rego versions; set one.',
          );
        }

        if (bundle && dataPaths?.length) {
          return err(
            'INVALID_INPUT',
            'opa_exec accepts either `bundle` or `dataPaths`, not both. Choose one policy source.',
          );
        }

        if ([fail, failDefined, failNonEmpty].filter(Boolean).length > 1) {
          return err(
            'INVALID_INPUT',
            'opa_exec accepts at most one of `fail`, `failDefined`, or `failNonEmpty`.',
          );
        }

        const segments = decisionSegments(decision);
        if (segments === undefined) {
          return err(
            'INVALID_INPUT',
            '`decision` must name a rule, for example "authz/allow" or "data.authz.allow". opa exec cannot name one whose path holds a slash or a variable.',
          );
        }

        // Validate input file paths.
        const inputValidation = validatePaths(inputPaths, config, { mustExist: true });
        if (!inputValidation.ok) return inputValidation.error;

        // Validate bundle path.
        let resolvedBundle: string | undefined;
        if (bundle) {
          const v = validatePaths([bundle], config, { mustExist: true });
          if (!v.ok) return v.error;
          resolvedBundle = v.resolved[0];
        }

        // Validate data paths.
        let resolvedDataPaths: string[] | undefined;
        if (dataPaths?.length) {
          const v = validatePaths(dataPaths, config, { mustExist: true });
          if (!v.ok) return v.error;
          resolvedDataPaths = v.resolved;
        }

        // `opa exec` loads policy only through --bundle, which takes an archive
        // or a bundle directory: a .rego file there fails as "gzip: invalid
        // header", two plain directories fail as bundles with overlapping
        // roots, and a data file not named data.json, data.yaml or data.yml is
        // skipped.
        // Plain paths are therefore built into one bundle first by `opa
        // build`, which loads them as `opa eval --data` does. Real bundles
        // still go straight to --bundle.
        const bundles = resolvedBundle ? [resolvedBundle] : [];
        let plain: string[] = [];
        if (resolvedDataPaths) {
          const isBundle = await Promise.all(resolvedDataPaths.map(isBundlePath));
          bundles.push(...resolvedDataPaths.filter((_, i) => isBundle[i]));
          plain = resolvedDataPaths.filter((_, i) => !isBundle[i]);
          if (plain.length > 0 && bundles.length > 0) {
            return err(
              'INVALID_INPUT',
              '`dataPaths` mixes bundles with plain policy or data paths, which opa cannot load together: the plain ones form a bundle whose root overlaps every other bundle.',
              {
                hint: 'Pass the bundles on their own, or add the plain files to a bundle with opa_bundle_build.',
                details: { bundles, plain },
              },
            );
          }
        }

        const warnings = (await archivesWithin(plain)).map(
          (archive) =>
            `${archive} was not loaded: it is a bundle archive inside a \`dataPaths\` directory, which \`opa eval --data\` would load and the bundle built from plain paths leaves out. Pass it as \`bundle\` on its own, or its unpacked files in \`dataPaths\`.`,
        );
        let workDir: string | undefined;
        const makeWorkDir = async (): Promise<string> =>
          (workDir ??= await mkdtemp(join(tmpdir(), 'orygn-opa-mcp-exec-')));
        try {
          if (plain.length > 0) {
            const built = join(await makeWorkDir(), 'policy.tar.gz');
            const build = await opa.build(
              { paths: plain, output: built, v0Compatible, v1Compatible },
              signal,
            );
            const buildFailure = mapSubprocessFailure(build, 'opa');
            if (buildFailure) return buildFailure;
            if (/load paths span more than one drive/.test(build.stderr)) {
              return err('INVALID_INPUT', build.stderr.trim(), {
                hint: 'Put every path in `dataPaths` on one drive.',
              });
            }
            if (build.exitCode !== 0) {
              const { reason, hint } = describeBuildFailure(build, v0Compatible);
              return err(
                'INVALID_REGO',
                `The policy and data in \`dataPaths\` did not load${reason ? `: ${reason}` : '.'}`,
                {
                  hint,
                  details: { stdout: build.stdout.trim(), stderr: build.stderr.trim() },
                },
              );
            }
            bundles.push(built);
          }

          const inputs = inputValidation.resolved;
          const extra = await writeExtraDocuments(inputs, makeWorkDir);
          const result = await opa.exec(
            {
              inputPaths: extra === undefined ? inputs : [...inputs, extra.dir],
              decision: segments.join('/'),
              bundles,
              fail,
              failDefined,
              failNonEmpty,
              timeout,
              v1Compatible,
              v0Compatible,
            },
            signal,
          );
          const policy =
            plain.length > 0 ? { paths: plain, bundle: false } : { paths: bundles, bundle: true };
          return await readExecResult(
            opa,
            result,
            { inputs, segments, gate, policy, v0Compatible, extra },
            warnings,
            signal,
          );
        } finally {
          // A scanner still holding the new archive must not turn a finished
          // evaluation into an error; the directory is in the temp root.
          if (workDir !== undefined) {
            await rm(workDir, { recursive: true, force: true }).catch(() => undefined);
          }
        }
      };
      return withToolEnvelope<OpaExecOutput>(config, body, { shrink: shrinkExec(gate) });
    },
  );
}
