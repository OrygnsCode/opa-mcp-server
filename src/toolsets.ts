/**
 * The tools in groups, for OPA_MCP_TOOLSETS.
 *
 * Most clients now look tools up when they need them, so everything is on
 * unless the user narrows it: for a client that loads every definition into
 * the model's context, or for an agent that should only have some of them.
 */
export const TOOLSETS = {
  /** Writing, checking, testing and explaining policies. */
  core: [
    'rego_eval',
    'rego_check',
    'rego_lint',
    'rego_test',
    'rego_explain_undefined',
    'rego_explain_decision',
    'rego_format',
    'rego_format_write',
    'rego_fix',
    'rego_suggest_fix',
    'rego_security_audit',
    'rego_coverage_gaps',
    'rego_generate_test_skeleton',
    'rego_policy_diff',
    'rego_migrate_v1',
    'rego_migrate_v2',
  ],
  /** Checking configuration files with Conftest. */
  conftest: ['conftest_test', 'conftest_verify', 'conftest_pull', 'conftest_push'],
  /** Looking into a policy more closely. */
  analysis: [
    'rego_parse_ast',
    'rego_inspect',
    'rego_capabilities',
    'rego_deps',
    'rego_check_schema',
    'rego_infer_input_schema',
    'rego_describe_policy',
    'rego_verify',
    'rego_eval_with_explain',
    'rego_eval_with_profile',
    'rego_eval_with_coverage',
    'rego_bench',
    'rego_compile_query',
    'rego_test_multiroot',
    'rego_playground_share',
  ],
  /** Building, signing and running bundles. */
  bundle: ['opa_bundle_build', 'opa_bundle_sign', 'opa_bundle_verify', 'opa_exec'],
  /** A running OPA, over its REST API. */
  server: [
    'opa_query_decision',
    'opa_compile_query',
    'opa_list_policies',
    'opa_get_policy',
    'opa_put_policy',
    'opa_delete_policy',
    'opa_get_data',
    'opa_put_data',
    'opa_patch_data',
    'opa_delete_data',
    'opa_health',
    'opa_status',
    'opa_config',
  ],
} as const satisfies Record<string, readonly string[]>;

export type Toolset = keyof typeof TOOLSETS;

export const TOOLSET_NAMES = Object.keys(TOOLSETS) as Toolset[];

/** The groups OPA_MCP_TOOLSETS names, or undefined for all of them. */
export function parseToolsets(raw: string | undefined): string[] | undefined {
  const names = (raw ?? '')
    .split(/[,;\s]+/)
    .map((name) => name.toLowerCase())
    .filter((name) => name !== '');
  return names.length === 0 || names.includes('all') ? undefined : [...new Set(names)];
}

/** The groups that are off. */
export function toolsetsOff(on: readonly Toolset[] | undefined): Toolset[] {
  return on === undefined ? [] : TOOLSET_NAMES.filter((name) => !on.includes(name));
}

/** Is a tool on? One in no group (mcp_server_info) always is. */
export function toolIsOn(tool: string, on: readonly Toolset[] | undefined): boolean {
  return !toolsetsOff(on).some((name) => (TOOLSETS[name] as readonly string[]).includes(tool));
}
