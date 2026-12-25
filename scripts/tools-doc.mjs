/**
 * docs/tools.md, written from what the server itself tells clients, so the
 * reference cannot drift from the tools. `npm run docs:tools` rewrites it from
 * dist/; tests/unit/tools-doc.test.ts fails while it is out of date.
 */
import { writeFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const HEADINGS = {
  core: 'Write, check, test and explain policies',
  conftest: 'Conftest: configuration files',
  analysis: 'Look into a policy',
  bundle: 'Bundles',
  server: 'A running OPA server',
};

const oneLine = (text) => text.replace(/\s*\n\s*/g, ' ');

/** A schema's type in a few words: `string`, `string[]`, `"a" or "b"`. */
function typeOf(schema) {
  if (schema.const !== undefined) return JSON.stringify(schema.const);
  if (schema.enum) return schema.enum.map((v) => JSON.stringify(v)).join(' or ');
  const options = schema.anyOf ?? schema.oneOf;
  if (options) return [...new Set(options.map(typeOf))].join(' or ');
  if (schema.type === 'array') {
    const item = schema.items ? typeOf(schema.items) : 'any';
    return item.includes(' ') ? `(${item})[]` : `${item}[]`;
  }
  return typeof schema.type === 'string' ? schema.type : 'any';
}

function toolSection(tool) {
  const { properties = {}, required = [] } = tool.inputSchema;
  const names = Object.keys(properties);
  const kind = tool.annotations?.readOnlyHint
    ? 'Read-only.'
    : tool.annotations?.destructiveHint
      ? 'Can change or delete what is there.'
      : '';
  const lines = [`### \`${tool.name}\``, '', tool.description.trim()];
  if (kind) lines.push('', `_${kind}_`);
  if (names.length > 0) {
    lines.push('');
    for (const name of [
      ...names.filter((n) => required.includes(n)),
      ...names.filter((n) => !required.includes(n)),
    ]) {
      const schema = properties[name];
      const must = required.includes(name) ? ', required' : '';
      const about = schema.description === undefined ? '' : `: ${oneLine(schema.description)}`;
      lines.push(`- \`${name}\` (${typeOf(schema)}${must})${about}`);
    }
  }
  return lines.join('\n');
}

/** The page, from the `tools` of a tools/list result and the groups they are in. */
export function toolsDoc(tools, toolsets) {
  const byName = new Map(tools.map((t) => [t.name, t]));
  // A tool that is in a group but not listed was replaced by another.
  toolsets = Object.fromEntries(
    Object.entries(toolsets).map(([group, names]) => [group, names.filter((n) => byName.has(n))]),
  );
  const grouped = new Set(Object.values(toolsets).flat());
  const parts = [
    '# Tool reference',
    '',
    `The ${tools.length} tools, in the groups \`OPA_MCP_TOOLSETS\` takes. This page is generated from`,
    'the definitions the server sends to clients.',
    '',
    ...Object.entries(toolsets).map(
      ([group, names]) =>
        `- **\`${group}\`** ([${HEADINGS[group]}](#${HEADINGS[group]
          .toLowerCase()
          .replace(/[^a-z ]/g, '')
          .replace(/ /g, '-')})): ${names.map((n) => `[\`${n}\`](#${n})`).join(', ')}`,
    ),
    '- Always on: [`mcp_server_info`](#mcp_server_info)',
  ];
  for (const [group, names] of Object.entries(toolsets)) {
    parts.push('', `## ${HEADINGS[group]}`);
    for (const name of names) parts.push('', toolSection(byName.get(name)));
  }
  parts.push('', '## This server');
  for (const tool of tools) if (!grouped.has(tool.name)) parts.push('', toolSection(tool));
  return parts.join('\n') + '\n';
}

/** Every tool `buildServer` registers, as a client receives them. */
export async function listTools(buildServer) {
  const { Client, InMemoryTransport } = await import('@modelcontextprotocol/client');
  const server = buildServer({
    opaUrl: 'http://localhost:8181',
    opaBinary: 'opa',
    regalBinary: 'regal',
    conftestBinary: 'conftest',
    subprocessTimeoutMs: 30_000,
    httpTimeoutMs: 15_000,
    allowedPaths: [],
    noNotices: true,
    logFile: process.platform === 'win32' ? '\\\\.\\NUL' : '/dev/null',
    logLevel: 'error',
    maxResponseBytes: 100_000,
    maxSubprocessBytes: 1 << 25,
  });
  const client = new Client({ name: 'tools-doc', version: '1' });
  const [a, b] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(a), client.connect(b)]);
  const { tools } = await client.listTools();
  await client.close();
  return tools;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const root = new URL('../', import.meta.url);
  const { buildServer } = await import(new URL('dist/server.js', root).href);
  const { TOOLSETS } = await import(new URL('dist/toolsets.js', root).href);
  const { format, resolveConfig } = await import('prettier');
  const file = new URL('docs/tools.md', root);
  const options = await resolveConfig(file);
  const page = toolsDoc(await listTools(buildServer), TOOLSETS);
  writeFileSync(file, await format(page, { ...options, parser: 'markdown' }));
}
