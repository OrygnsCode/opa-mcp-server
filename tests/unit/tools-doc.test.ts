import { readFileSync } from 'node:fs';
import { format, resolveConfig } from 'prettier';
import { expect, it } from 'vitest';

import { buildServer } from '../../src/server.js';
import { TOOLSETS } from '../../src/toolsets.js';

it('docs/tools.md says what the tools say (npm run docs:tools rewrites it)', async () => {
  const doc = (await import(new URL('../../scripts/tools-doc.mjs', import.meta.url).href)) as {
    listTools: (build: typeof buildServer) => Promise<unknown[]>;
    toolsDoc: (tools: unknown[], toolsets: object) => string;
  };
  const file = new URL('../../docs/tools.md', import.meta.url);
  const page = doc.toolsDoc(await doc.listTools(buildServer), TOOLSETS);
  const options = await resolveConfig(file);
  expect(await format(page, { ...options, parser: 'markdown' })).toBe(
    readFileSync(file, 'utf8').replace(/\r\n/g, '\n'),
  );
});
