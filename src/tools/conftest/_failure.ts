/**
 * A conftest run that printed no results failed before evaluating anything.
 * When the reason is in the policy (OPA's `rego_*_error` codes), that is the
 * caller's Rego to fix, not an unknown failure of the tool.
 */
import { refusedByCompiler } from '../../lib/conftest-file-reads.js';
import { err } from '../../lib/errors.js';
import type { SpawnResult } from '../../lib/subprocess.js';
import type { ToolEnvelope, ToolErrorCode } from '../../types.js';
import { PRE_V1_ERRORS } from '../_rego-version.js';
import { extensionOf, isUtf16, likelyParser } from './_configs.js';

/** What the caller passed that decides which advice applies. */
export interface FailureContext {
  v0Compatible?: boolean | undefined;
  /** The parser named for the configs, if any. */
  parser?: string | undefined;
  /** An inline config read as YAML for want of a named parser. */
  assumedYaml?: string | undefined;
  ignore?: string | undefined;
}

/** `path: <file>` at the end of a config error. */
const fileOf = (detail: string): string | undefined => /, path: (.+?)\s*$/.exec(detail)?.[1];

export async function conftestFailure(
  command: 'test' | 'verify' | 'push',
  result: SpawnResult,
  context: FailureContext = {},
): Promise<ToolEnvelope<never>> {
  const { exitCode } = result;
  const detail = withoutGoroutines(result.stderr.trim() || result.stdout.trim());
  const refused = refusedByCompiler(detail);
  if (refused) return refused;

  const message = `conftest ${command} failed with exit code ${exitCode}: ${detail || 'no output'}`;
  const details = { exitCode, stderr: withoutGoroutines(result.stderr.trim()) };
  const fail = (code: ToolErrorCode, hint: string): ToolEnvelope<never> =>
    err(code, message, { hint, details });

  if (/used as reference, not called/.test(detail)) {
    return fail(
      'INVALID_REGO',
      'conftest runs every rule named deny, violation or warn, with or without a _suffix, so a function cannot have such a name. Rename it.',
    );
  }
  if (/rego_[a-z_]+_error/.test(detail)) {
    return fail(
      'INVALID_REGO',
      !context.v0Compatible && PRE_V1_ERRORS.test(detail)
        ? 'The policy looks like pre-1.0 Rego, which conftest reads as v1 by default. Set `v0Compatible`, or migrate it with rego_migrate_v1.'
        : 'Fix the policy at the file and line named; rego_check gives structured diagnostics.',
    );
  }
  if (/using 'if' keyword without 'contains' keyword/.test(detail)) {
    return fail(
      'INVALID_REGO',
      'Write the rule as a set: `deny contains msg if { ... }`, not `deny[msg] if { ... }`.',
    );
  }
  // The policy compiled and failed while evaluating, as rego_eval reports it.
  if (/eval_[a-z_]+_error/.test(detail)) {
    return fail(
      'EVAL_ERROR',
      'The policy failed while it ran; the message names the rule and line.',
    );
  }
  if (/"msg" field must be present/.test(detail)) {
    return fail(
      'INVALID_REGO',
      'A deny, violation or warn rule gave an object without a `msg` string. Give each object one: `deny contains {"msg": msg, "id": 1} if { ... }`.',
    );
  }
  const flag = /unknown flag: (--[\w-]+)/.exec(detail)?.[1];
  if (flag !== undefined) {
    return fail(
      'INVALID_INPUT',
      flag === '--rego-version'
        ? 'This conftest predates Rego v1 and reads every policy as v0: leave `v0Compatible` out, or update conftest to 0.57 or later.'
        : `This conftest is too old for ${flag}. Update it to 0.46 or later.`,
    );
  }
  const parser = /unknown parser: ([\w-]*)/.exec(detail)?.[1];
  if (parser !== undefined) return fail('INVALID_INPUT', parserHint(parser, detail, context));
  if (/no files found/.test(detail)) {
    return fail(
      'INVALID_INPUT',
      context.ignore !== undefined
        ? '`ignore` leaves no file to test. It is matched against the whole path of each file.'
        : 'The folder holds no file whose name tells conftest the format. Name the files themselves in `files`, with `parser` when the extension does not say what they are.',
    );
  }
  if (/regexp couldn't be parsed/.test(detail)) {
    return fail('INVALID_INPUT', "`ignore` is a regular expression in Go's syntax, not a glob.");
  }
  // A policy folder with no .rego files in it.
  if (/no policies found/.test(detail)) {
    return fail(
      'INVALID_INPUT',
      'The policy folder holds no .rego files. Point `policy` at the folder that does, or pass the policy inline.',
    );
  }
  // A file to test that conftest cannot parse as the format it was given
  // (conftest 0.71.1: "parse configurations: parser unmarshal: unmarshal json:
  // ..., path: bad.json").
  if (/parse configurations: parser unmarshal/.test(detail)) {
    return fail('INVALID_INPUT', await unmarshalHint(detail, context));
  }
  return err('UNKNOWN_ERROR', message, { details });
}

/** A Go panic without the stack that follows it. */
function withoutGoroutines(text: string): string {
  return text.startsWith('panic:') ? text.split(/\r?\n\r?\ngoroutine /, 1)[0]! : text;
}

/**
 * conftest names a parser by the file's extension unless it is given one, so
 * the same error means a file it does not know, or a conftest that predates
 * the parser asked for: the tools offer those of the conftest that CI and
 * the Docker image pin.
 */
function parserHint(parser: string, detail: string, context: FailureContext): string {
  if (parser !== '' && parser === context.parser) {
    return `This conftest has no ${parser} parser${parser === 'codeowners' ? '; it needs conftest 0.71 or later' : ''}. mcp_server_info shows which conftest the server runs.`;
  }
  const file = fileOf(detail) ?? '';
  if (/^(?:tfstate|tfplan)$/.test(parser) || file.includes('tfplan') || file.endsWith('.plan')) {
    return parser === 'tfstate'
      ? 'conftest goes by the extension and has no parser for .tfstate files. They are JSON: set `parser` to json.'
      : 'A saved Terraform plan is binary. Convert it with `terraform show -json tfplan > plan.json` and test that.';
  }
  return `conftest goes by the extension, and ${parser === '' ? 'this name has none' : `has no parser for .${parser}`}. Set \`parser\` to the format of the file, for example yaml or json.`;
}

async function unmarshalHint(detail: string, context: FailureContext): Promise<string> {
  const guess = context.assumedYaml === undefined ? undefined : likelyParser(context.assumedYaml);
  if (guess !== undefined) {
    return `The inline config was read as YAML and looks like ${guess}: set \`inlineConfigParser\` to ${guess}.`;
  }
  const file = fileOf(detail);
  if (file !== undefined && (await isUtf16(file).catch(() => false))) {
    return `${file} is UTF-16, which is what \`>\` writes in Windows PowerShell 5.1. Save it as UTF-8.`;
  }
  if (/evaluate anonymous snippet/.test(detail)) {
    return 'The jsonnet did not evaluate; the message says which file and where.';
  }
  const ext = file === undefined ? '' : extensionOf(file);
  return `conftest could not read a file as ${context.parser ?? 'the format its name gives'}; the message says which file and where. ${context.parser !== undefined ? 'Check `parser`' : 'Set `parser`'} if ${ext === '' ? 'that is not what it holds' : `.${ext} is not what it holds`}.`;
}
