/**
 * What the server tells a client about itself when it connects. It names only
 * tools that are on (OPA_MCP_TOOLSETS), so a model is not sent to one it
 * cannot call.
 */
import type { Toolset } from './toolsets.js';

export function serverInstructions(toolsets: readonly Toolset[] | undefined): string {
  const on = (name: Toolset): boolean => toolsets === undefined || toolsets.includes(name);
  return [
    'Tools for writing, testing and debugging Open Policy Agent (OPA) Rego policies, run by the real opa, regal and conftest.',
    ...(on('core')
      ? [
          'A policy is not done until it has been probed: call rego_eval with an `inputs` batch in which each field the policy reads is absent, null or of the wrong type, check that nothing that should be denied is allowed, and keep those inputs as rego_test cases. rego_check, rego_lint and rego_security_audit find compile errors and likely bugs, not every rule that lets a request through.',
          'For "why was this denied (or not)?" call rego_explain_undefined: it names the condition that stopped each definition of a rule, with the values. To see whether a change alters any decision, rego_policy_diff.',
        ]
      : []),
    ...(on('core') || on('analysis') ? ['rego_* tools need no OPA server.'] : []),
    ...(on('server')
      ? [
          `opa_* tools${on('bundle') ? ' without `bundle` or `exec` in the name' : ''} talk to a running OPA at OPA_URL.`,
        ]
      : []),
    ...(on('conftest')
      ? ['conftest_* tools check Kubernetes, Terraform, Helm and Dockerfile configs.']
      : []),
    'Paths must be inside the allowed folders, which mcp_server_info lists; a relative path is looked up there, and policy text in `source` works without any.',
    ...(on('core') ? ['Pre-1.0 Rego needs `v0Compatible`, or rego_migrate_v1.'] : []),
    'If a tool answers OPA_BINARY_NOT_FOUND, REGAL_NOT_FOUND or CONFTEST_NOT_FOUND, tell the user which binary is missing. `notices` on a result are facts about this installation, such as an update or an opa with security advisories, for the user to know.',
  ].join(' ');
}
