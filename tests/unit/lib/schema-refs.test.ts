import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import type { OpaCli } from '../../../src/lib/opa-cli.js';
import {
  checkSchemaRefs,
  fileRefPath,
  mayAnnotateRef,
  schemaRefHint,
} from '../../../src/lib/schema-refs.js';
import { baseConfig } from '../tools/_helpers.js';

/** Any call to opa is a mistake in these tests: they give schemas as values. */
const opa = {} as OpaCli;

let root: string;
let allowed: string;

beforeAll(async () => {
  root = await mkdtemp(join(tmpdir(), 'schema-refs-'));
  allowed = join(root, 'in');
  await mkdir(allowed);
  await writeFile(join(root, 'out.json'), '{}');
});
afterAll(() => rm(root, { recursive: true, force: true }));

const check = (schema: unknown) =>
  checkSchemaRefs(opa, { ...baseConfig, allowedPaths: [allowed] }, { schema });
const url = (...parts: string[]) => pathToFileURL(join(...parts)).href;

describe('fileRefPath', () => {
  const file = join(tmpdir(), 'a b', 'é.json');
  it('reads a plain file URL, with or without a fragment', () => {
    const expected = process.platform === 'win32' ? file.replaceAll('\\', '/') : file;
    expect(fileRefPath(pathToFileURL(file).href)).toBe(expected);
    expect(fileRefPath(`${pathToFileURL(file).href}#/definitions/x`)).toBe(expected);
  });

  it.each([
    'file://host/share/x.json',
    'file:////host/share/x.json',
    'file:x.json',
    'file:///C:/a/../x.json',
    'file:///C:/a/%2e%2e/x.json',
    'file:///C:/a/..%5cx.json',
    'file:///C:/a%252e/x.json',
    'file:///C:/a+b/x.json',
    'file:///C:/a/x.json?q',
    'file:///C:/a/%zz',
    ' file:///C:/x.json',
  ])('refuses %s, which opa could read as another path', (ref) => {
    expect(fileRefPath(ref)).toBeNull();
  });
});

describe('checkSchemaRefs', () => {
  it('reports remote refs and passes over local ones', async () => {
    const result = await check({
      properties: {
        a: { $ref: '#/definitions/a' },
        b: { $ref: 'https://example.com/b.json' },
        c: { anyOf: [{ $ref: 'ftp://example.com/c.json' }] },
      },
      definitions: { a: { type: 'string' } },
    });
    expect(result).toEqual({
      remote: expect.arrayContaining(['https://example.com/b.json', 'ftp://example.com/c.json']),
      modules: 0,
    });
  });

  it('resolves a relative ref against every $id above it', async () => {
    for (const key of ['$id', 'id']) {
      const result = await check({
        [key]: url(allowed, 'a', 'root.json'),
        properties: { x: { [key]: '../b/', items: { $ref: '../../out.json' } } },
      });
      expect(result, key).toMatchObject({ ok: false, error: { code: 'PATH_NOT_ALLOWED' } });
    }
  });

  it('does not take a relative $id under an https one for a file', async () => {
    await writeFile(
      join(allowed, 'web.json'),
      JSON.stringify({
        $id: 'https://example.com/schemas/web.json',
        definitions: { a: { $id: 'a.json', items: { $ref: 'b.json' } } },
      }),
    );
    const result = await check({ $ref: url(allowed, 'web.json') });
    expect(result).toMatchObject({ remote: [] });
  });

  it('follows a chain of files in the allowed folders, loops included', async () => {
    await writeFile(join(allowed, 'a.json'), JSON.stringify({ $ref: 'b.json#/x' }));
    await writeFile(join(allowed, 'b.json'), JSON.stringify({ x: { $ref: 'a.json' } }));
    expect(await check({ $ref: url(allowed, 'a.json') })).toEqual({ remote: [], modules: 0 });
    await writeFile(join(allowed, 'b.json'), JSON.stringify({ x: { $ref: '../out.json' } }));
    expect(await check({ $ref: url(allowed, 'a.json') })).toMatchObject({
      error: { code: 'PATH_NOT_ALLOWED', message: expect.stringContaining('b.json') },
    });
  });

  it('refuses a file opa would read only the start of', async () => {
    // opa decodes the first JSON value and ignores what follows it.
    await writeFile(join(allowed, 'tail.json'), `{"$ref": "${url(root, 'out.json')}"} tail`);
    expect(await check({ $ref: url(allowed, 'tail.json') })).toMatchObject({ ok: false });
  });

  it('answers the same for a file outside whether or not it exists', async () => {
    const present = await check({ $ref: url(root, 'out.json') });
    const absent = await check({ $ref: url(root, 'none.json') });
    expect(JSON.stringify(present).replaceAll('out.json', 'X')).toBe(
      JSON.stringify(absent).replaceAll('none.json', 'X'),
    );
  });
});

describe('mayAnnotateRef', () => {
  const module = (yaml: string) => `package p\n\n# METADATA\n${yaml}\nallow := true\n`;
  it.each([
    module('# schemas:\n#   - input: {"$ref": "x"}'),
    module('# schemas:\n#   - input: {"\\u0024ref": "x"}'),
    module('# !!binary c2NoZW1hcw==: []'),
    module('# schemas:\r\n#   - input: {$ref: x}'),
  ])('sees one that is there', (source) => {
    expect(mayAnnotateRef(source)).toBe(true);
  });

  it.each([
    module('# title: Hosts allowed'),
    module('# schemas:\n#   - input: schema.input'),
    'package p\n\n# a $ref in schemas, no metadata\nallow := true\n',
    'package p\n\nMETADATA := regex.match(`\\d`, "!")\n',
    'package p\n\n# METADATA\n# title: x\n\n# schemas: see $ref \\d!\nallow := true\n',
  ])('is certain when there is none', (source) => {
    expect(mayAnnotateRef(source)).toBe(false);
  });
});

describe('schemaRefHint', () => {
  it('is empty for other errors', () => {
    expect(schemaRefHint([{ message: 'undefined ref: input.x' }])).toEqual({});
  });
});
