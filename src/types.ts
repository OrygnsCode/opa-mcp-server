/**
 * Shared types used across tools, prompts, and resources.
 */

/** Standard error codes returned by tools. */
/**
 * Codes a tool can return.
 *
 * Four names are reserved and currently unused: REGAL_VERSION_TOO_OLD (no
 * minimum-version check exists), DEPENDENCY_CONFLICT, VERIFY_INCONCLUSIVE
 * (rego_verify reports an inconclusive result as a verdict, not an error) and
 * Z3_INIT_ERROR. They are kept so the union stays stable for consumers, and
 * are not listed in docs/configuration.md as codes a caller can expect.
 */
export const TOOL_ERROR_CODES = [
  'INVALID_INPUT',
  'OPA_BINARY_NOT_FOUND',
  'REGAL_NOT_FOUND',
  'REGAL_VERSION_TOO_OLD',
  'CONFTEST_NOT_FOUND',
  'INVALID_REGO',
  'INVALID_BUNDLE',
  'EVAL_ERROR',
  'PATH_NOT_ALLOWED',
  'PATH_NOT_FOUND',
  'PATH_NOT_WRITABLE',
  'OPA_UNREACHABLE',
  'OPA_AUTH_FAILED',
  'POLICY_NOT_FOUND',
  'DATA_NOT_FOUND',
  'DEPENDENCY_CONFLICT',
  'NO_TESTS_FOUND',
  'COVERAGE_BELOW_THRESHOLD',
  'OUTPUT_TOO_LARGE',
  'SUBPROCESS_KILLED',
  'OPA_URL_INVALID',
  'TIMEOUT',
  'CANCELLED',
  'VERIFY_INCONCLUSIVE',
  'Z3_INIT_ERROR',
  'OPA_VERSION_UNSUPPORTED',
  'GITHUB_TOKEN_MISSING',
  'GIST_CREATE_FAILED',
  'UNKNOWN_ERROR',
] as const;

export type ToolErrorCode = (typeof TOOL_ERROR_CODES)[number];

/** Structured error payload. */
export interface ToolError {
  code: ToolErrorCode;
  message: string;
  hint?: string;
  details?: unknown;
}

/**
 * Standard envelope returned by every tool. The MCP SDK wraps this as
 * `{ content: [{ type: 'text', text: JSON.stringify(envelope) }] }`.
 */
export interface ToolEnvelope<T = unknown> {
  ok: boolean;
  data?: T;
  error?: ToolError;
  warnings?: string[];
  truncated?: boolean;
  /** Where relative paths led, when more than one folder is allowed. */
  resolvedPaths?: Record<string, string>;
}
