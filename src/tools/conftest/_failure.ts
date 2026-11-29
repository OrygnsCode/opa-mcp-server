/**
 * A conftest run that printed no results failed before evaluating anything.
 * When the reason is in the policy (OPA's `rego_*_error` codes), that is the
 * caller's Rego to fix, not an unknown failure of the tool.
 */
import { err } from '../../lib/errors.js';
import type { ToolEnvelope } from '../../types.js';
import { PRE_V1_ERRORS } from '../_rego-version.js';

export function conftestFailure(
  command: 'test' | 'verify' | 'push',
  exitCode: number | null,
  stdout: string,
  stderr: string,
  v0Compatible: boolean | undefined,
): ToolEnvelope<never> {
  const detail = stderr.trim() || stdout.trim();
  const message = `conftest ${command} failed with exit code ${exitCode}: ${detail || 'no output'}`;
  const details = { exitCode, stderr: stderr.trim() };
  if (/rego_[a-z_]+_error/.test(detail)) {
    return err('INVALID_REGO', message, {
      hint:
        !v0Compatible && PRE_V1_ERRORS.test(detail)
          ? 'The policy looks like pre-1.0 Rego, which conftest reads as v1 by default. Set `v0Compatible`, or migrate it with rego_migrate_v1.'
          : 'Fix the policy at the file and line named; rego_check gives structured diagnostics.',
      details,
    });
  }
  // The policy compiled and failed while evaluating, as rego_eval reports it.
  if (/eval_[a-z_]+_error/.test(detail)) {
    return err('EVAL_ERROR', message, {
      hint: 'The policy failed while it ran; the message names the rule and line.',
      details,
    });
  }
  // A parser this conftest predates: the tools offer every parser of the
  // conftest that CI and the Docker image pin.
  const parser = /unknown parser: ([\w-]+)/.exec(detail)?.[1];
  if (parser !== undefined) {
    return err('INVALID_INPUT', message, {
      hint: `This conftest has no ${parser} parser${parser === 'codeowners' ? '; it needs conftest 0.71 or later' : ''}. mcp_server_info shows which conftest the server runs.`,
      details,
    });
  }
  // A policy folder with no .rego files in it.
  if (/no policies found/.test(detail)) {
    return err('INVALID_INPUT', message, {
      hint: 'The policy folder holds no .rego files. Point `policy` at the folder that does, or pass the policy inline.',
      details,
    });
  }
  // A file to test that conftest cannot parse as the format it was given
  // (conftest 0.71.1: "parse configurations: parser unmarshal: unmarshal json:
  // ..., path: bad.json").
  if (/parse configurations: parser unmarshal/.test(detail)) {
    return err('INVALID_INPUT', message, {
      hint: 'conftest could not read a file as the format its extension names; the message says which file and where. Set `parser` if the extension does not match the content.',
      details,
    });
  }
  return err('UNKNOWN_ERROR', message, { details });
}
