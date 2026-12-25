/**
 * Tool registration entry point.
 *
 * Each category module exports a `register*` function. They're called
 * here in order; ordering doesn't affect behavior but keeps the
 * declaration site tidy.
 *
 * Which tools there are, and in which group, is in src/toolsets.ts; a tool that
 * another one replaced is in ./retired.ts.
 */
import type { McpServer } from '@modelcontextprotocol/server';
import { z } from 'zod';

import type { Config } from '../config.js';
import { takeNotices } from '../lib/notices.js';
import { CRASH_SITE, recordCrashSite } from '../lib/usage-stats.js';
import { toolIsOn } from '../toolsets.js';
import { registerAuthoringTools } from './authoring/index.js';
import { registerBundleTools } from './bundles/index.js';
import { registerConftestTools } from './conftest/index.js';
import { registerEvaluationTools } from './evaluation/index.js';
import { registerHelperTools } from './helpers/index.js';
import { registerMetaTools } from './meta/index.js';
import { announceRetired, hideRetired } from './retired.js';
import { registerServerManagementTools } from './server-management/index.js';

/**
 * Make every tool refuse arguments it does not declare. A plain object schema,
 * or a raw shape, which the SDK wraps in one, drops unknown keys before the
 * handler runs: an `input_path` meant as rego_eval's `inputPath` was dropped
 * and the query evaluated with no input at all, and a misspelled `stirct` on
 * rego_check was ignored. The tools declare strict objects themselves; this
 * holds any that does not to the same rule.
 */
export function strictArguments(server: McpServer): void {
  const register = server.registerTool.bind(server) as (...args: unknown[]) => unknown;
  (server as unknown as { registerTool: (...args: unknown[]) => unknown }).registerTool = (
    ...args: unknown[]
  ) => {
    const [name, toolConfig, callback] = args as [unknown, { inputSchema?: unknown }, unknown];
    const schema = toolConfig.inputSchema;
    let strict = schema;
    if (schema instanceof z.ZodObject) strict = schema.strict();
    else if (schema !== undefined && schema !== null && !(schema instanceof z.ZodType)) {
      strict = z.strictObject(schema as z.ZodRawShape);
    }
    return register(name, { ...toolConfig, inputSchema: strict }, callback);
  };
}

const registeredNames = new WeakMap<McpServer, Set<string>>();

/** The names of the tools registered on `server`. */
export function toolNames(server: McpServer): ReadonlySet<string> {
  return registeredNames.get(server) ?? new Set();
}

/**
 * Note each tool's name for usage stats, and hand on where an unexpected
 * error was thrown. The SDK sends a validated copy of a result, which drops
 * the CRASH_SITE marker, so it is recorded here under the request's id.
 */
export function trackTools(server: McpServer): void {
  const names = new Set<string>();
  registeredNames.set(server, names);
  const register = server.registerTool.bind(server) as (...args: unknown[]) => unknown;
  (server as unknown as { registerTool: (...args: unknown[]) => unknown }).registerTool = (
    ...args: unknown[]
  ) => {
    const [name, toolConfig, callback] = args;
    if (typeof name === 'string') names.add(name);
    if (typeof callback !== 'function') return register(...args);
    const handler = callback as (...a: unknown[]) => unknown;
    const watched = async (...cbArgs: unknown[]): Promise<unknown> => {
      const result = await handler(...cbArgs);
      const site = (result as Record<symbol, unknown> | undefined)?.[CRASH_SITE];
      const ctx = cbArgs[cbArgs.length - 1] as { mcpReq?: { id?: unknown } } | undefined;
      const id = ctx?.mcpReq?.id;
      if (typeof site === 'string' && (typeof id === 'string' || typeof id === 'number')) {
        recordCrashSite(id, site);
      }
      return result;
    };
    return register(name, toolConfig, watched);
  };
}

/**
 * Tools that change nothing by themselves and are marked otherwise only for
 * what a policy they evaluate can do with `http.send`.
 */
const EVALUATES: ReadonlySet<string> = new Set([
  'rego_eval',
  'rego_eval_with_explain',
  'rego_eval_with_profile',
  'rego_eval_with_coverage',
  'rego_compile_query',
  'rego_test',
  'rego_test_multiroot',
  'rego_explain_undefined',
  'rego_explain_decision',
  'rego_policy_diff',
  'rego_coverage_gaps',
  'rego_lint',
  'rego_security_audit',
  'conftest_test',
  'conftest_verify',
]);

/** With OPA_MCP_ISOLATE_POLICIES, mark those tools read-only, which they then are. */
function annotateIsolated(server: McpServer, config: Config): void {
  if (!config.isolatePolicies) return;
  const register = server.registerTool.bind(server) as (...args: unknown[]) => unknown;
  (server as unknown as { registerTool: (...args: unknown[]) => unknown }).registerTool = (
    ...args: unknown[]
  ) => {
    const [name, toolConfig, callback] = args as [string, { annotations?: object }, unknown];
    if (!EVALUATES.has(name)) return register(...args);
    const annotations = {
      ...toolConfig.annotations,
      readOnlyHint: true,
      destructiveHint: false,
      openWorldHint: false,
    };
    return register(name, { ...toolConfig, annotations }, callback);
  };
}

/**
 * Turn off the tools whose group OPA_MCP_TOOLSETS leaves out. They stay
 * registered, so a call to one is answered as disabled, not as unknown.
 */
function limitToolsets(server: McpServer, config: Config): void {
  if (config.toolsets === undefined) return;
  const register = server.registerTool.bind(server) as (
    ...args: unknown[]
  ) => ReturnType<McpServer['registerTool']>;
  (server as unknown as { registerTool: (...args: unknown[]) => unknown }).registerTool = (
    ...args: unknown[]
  ) => {
    const tool = register(...args);
    if (!toolIsOn(String(args[0]), config.toolsets)) tool.disable();
    return tool;
  };
}

interface TextResult {
  content?: Array<{ type?: unknown; text?: unknown }>;
}

/**
 * Add the notices that are due (see lib/notices.ts) to a tool's result, under
 * `notices` in its envelope. Only when the result still fits the response cap
 * with them; otherwise they wait for a later result. mcp_server_info lists the
 * notices in its own data, so its result is left as it is.
 */
export function withNotices(result: unknown, config: Config, now?: Date): unknown {
  const first = (result as TextResult | undefined)?.content?.[0];
  if (first?.type !== 'text' || typeof first.text !== 'string' || !first.text.startsWith('{')) {
    return result;
  }
  const text = first.text;
  let added: string | undefined;
  takeNotices(
    config,
    (notices) => {
      let envelope: unknown;
      try {
        envelope = JSON.parse(text);
      } catch {
        return false;
      }
      if (typeof envelope !== 'object' || envelope === null || !('ok' in envelope)) return false;
      // Added to the text, not to the parsed envelope: writing that out again
      // would round the numbers a double cannot hold.
      const candidate = `${text.slice(0, text.lastIndexOf('}'))},"notices":${JSON.stringify(notices)}}`;
      if (Buffer.byteLength(candidate, 'utf8') > config.maxResponseBytes) return false;
      added = candidate;
      return true;
    },
    now,
  );
  // In place, so markers the result carries (CRASH_SITE) stay with it.
  if (added !== undefined) first.text = added;
  return result;
}

/** Let each tool's result carry the notices that are due. */
export function attachNotices(server: McpServer, config: Config): void {
  const register = server.registerTool.bind(server) as (...args: unknown[]) => unknown;
  (server as unknown as { registerTool: (...args: unknown[]) => unknown }).registerTool = (
    ...args: unknown[]
  ) => {
    const [name, toolConfig, callback] = args;
    if (name === 'mcp_server_info' || typeof callback !== 'function') return register(...args);
    const handler = callback as (...a: unknown[]) => unknown;
    const noticed = async (...cbArgs: unknown[]): Promise<unknown> => {
      const result = await handler(...cbArgs);
      // The SDK sends nothing back for a cancelled call, so notices added to
      // its result would be marked shown without being seen.
      const ctx = cbArgs[cbArgs.length - 1] as { mcpReq?: { signal?: AbortSignal } } | undefined;
      return ctx?.mcpReq?.signal?.aborted === true ? result : withNotices(result, config);
    };
    return register(name, toolConfig, noticed);
  };
}

export function registerTools(server: McpServer, config: Config): void {
  hideRetired(server);
  strictArguments(server);
  trackTools(server);
  attachNotices(server, config);
  limitToolsets(server, config);
  annotateIsolated(server, config);
  announceRetired(server);
  registerAuthoringTools(server, config);
  registerEvaluationTools(server, config);
  registerBundleTools(server, config);
  registerServerManagementTools(server, config);
  registerHelperTools(server, config);
  registerConftestTools(server, config);
  registerMetaTools(server, config);
}
