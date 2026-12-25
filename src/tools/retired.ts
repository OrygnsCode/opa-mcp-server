/**
 * Tools that another one took over. They are left out of the list a client
 * gets, so nobody picks them up, and still answer whoever calls them, with a
 * word on what to call instead.
 */
import type { McpServer } from '@modelcontextprotocol/server';

export const RETIRED: ReadonlyMap<string, string> = new Map([
  ['rego_eval_with_profile', 'rego_eval with `profile: true`'],
  ['rego_eval_with_coverage', 'rego_eval with `coverage: true`'],
  ['rego_eval_with_explain', 'rego_explain_decision, or rego_explain_undefined for "why"'],
]);

type Handler = (...args: unknown[]) => unknown;

/** Leave the retired tools out of tools/list. To be called before any tool is registered. */
export function hideRetired(server: McpServer): void {
  const low = server.server as unknown as {
    setRequestHandler: (method: string, handler: Handler) => void;
  };
  const set = low.setRequestHandler.bind(low);
  low.setRequestHandler = (method, handler) => {
    if (method !== 'tools/list') return set(method, handler);
    return set(method, async (...args) => {
      const result = (await handler(...args)) as { tools: Array<{ name: string }> };
      return { ...result, tools: result.tools.filter(({ name }) => !RETIRED.has(name)) };
    });
  };
}

/** Have each retired tool say in its result what replaced it. */
export function announceRetired(server: McpServer): void {
  const register = server.registerTool.bind(server) as (...args: unknown[]) => unknown;
  (server as unknown as { registerTool: Handler }).registerTool = (...args: unknown[]) => {
    const [name, toolConfig, callback] = args as [string, unknown, Handler];
    const instead = RETIRED.get(name);
    if (instead === undefined) return register(...args);
    return register(name, toolConfig, async (...callArgs: unknown[]) => {
      const result = (await callback(...callArgs)) as { content: Array<{ text: string }> };
      const first = result.content[0]!;
      const { text } = first;
      // Added to the text, which may hold numbers that parsing would round.
      const warning = `${name} is now ${instead}, and will be removed.`;
      first.text = text.includes('"warnings":[')
        ? text
        : `${text.slice(0, text.lastIndexOf('}'))},"warnings":[${JSON.stringify(warning)}]}`;
      return result;
    });
  };
}
