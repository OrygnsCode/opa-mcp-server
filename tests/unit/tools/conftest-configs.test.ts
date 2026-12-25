import { mkdir, mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import {
  likelyParser,
  listConfigs,
  readConfig,
  readConfigFile,
} from '../../../src/tools/conftest/_configs.js';
import { parserFor } from '../../../src/lib/conftest-parsers.js';
import { normalizeYaml, readYaml } from '../../../src/tools/conftest/_yaml-documents.js';

const A = 'kind: A\n';
const B = 'kind: B\n';
const counts = (text: string, utf16 = false) => {
  const { total, read } = readYaml(text, utf16);
  return [read, total];
};

describe('readYaml', () => {
  it.each([
    ['one document', A, 1],
    ['two', `${A}---\n${B}`, 2],
    ['two in CRLF', `${A}---\n${B}`.replaceAll('\n', '\r\n'), 2],
    ['a leading marker', `---\n${A}---\n${B}`, 2],
    ['a comment above the first marker', `# Source: a\n---\n${A}---\n# Source: b\n${B}`, 2],
    ['a directive', `%YAML 1.1\n---\n${A}---\n${B}`, 2],
    ['an end marker before the next', `${A}...\n---\n${B}...\n`, 2],
    ['empty documents between', `---\n---\n${A}---\n---\n# none\n---\n${B}---\n`, 2],
    ['a marker with a comment right after a bare one', `${A}---\n--- # b\n${B}`, 2],
    ['dashes in a block scalar', 'data:\n  s.sh: |\n    a\n    ---\n    b\n    ...\n', 1],
    ['a marker with more dashes', `${A}----\n`, 1],
    ['no line break at the end', `${A}---\nkind: B`, 2],
  ])('has conftest read everything in %s', (_what, text, total) => {
    expect(counts(text)).toEqual([total, total]);
    expect(readYaml(text).fix).toBeUndefined();
  });

  it.each([
    ['a comment on the marker', `${A}--- # b\n${B}`, /line 2 is `--- # b`/],
    ['a space after it', `${A}--- \n${B}`, /line 2 is `--- `/],
    ['content on its line', `${A}--- {kind: B}\n`, /line 2 is `--- \{kind: B\}`/],
    ['mixed line endings', `${A}---\n${B}x: 1\r\n`, /mixes LF and CRLF.*line 2/],
    ['only an end marker', `${A}...\n${B}`, /before the document at line 3/],
  ])('sees the second document lost to %s', (_what, text, fix) => {
    expect(counts(text)).toEqual([1, 2]);
    expect(readYaml(text).fix).toMatch(fix);
    expect(counts(normalizeYaml(text))).toEqual([2, 2]);
  });

  it('counts a document lost behind an empty one', () => {
    expect(counts(`--- \n--- \n${A}`)).toEqual([0, 1]);
  });

  it('sees that conftest does not split UTF-16', () => {
    expect(counts(`${A}---\n${B}`, true)).toEqual([1, 2]);
    expect(readYaml(`${A}---\n${B}`, true).fix).toMatch(/UTF-8/);
    expect(counts(A, true)).toEqual([1, 1]);
  });

  it.each(['', '---\n# Source: a\n---\n# Source: b\n', 'null\n', '[] # none', '~'])(
    'finds nothing in %j',
    (text) => {
      expect(counts(text)).toEqual([0, 0]);
    },
  );

  it('tells plain text from a mapping or a list', () => {
    expect(readYaml('FROM alpine:latest\nRUN apk add curl\n').plainText).toBe(true);
    expect(readYaml('DEBUG=true').plainText).toBe(true);
    for (const text of [A, '- a\n- b', '{a: 1}', '["a"]', '? a\n: b', '&x\na: 1', '"a": 1']) {
      expect(readYaml(text).plainText, text).toBe(false);
    }
  });

  it('keeps directives with the documents that need them', () => {
    const text = `%YAML 1.1\r\n---\r\n${A}...\r\n%TAG ! !x\r\n---\r\n${B}`;
    expect(normalizeYaml(text)).toBe(text.replaceAll('\r\n', '\n'));
  });
});

describe('readConfig', () => {
  it('takes an empty list, null and blank text for nothing', () => {
    expect(readConfig(' [ ]\n', 'json').empty).toBe(true);
    expect(readConfig('null', 'jsonc').empty).toBe(true);
    expect(readConfig('\n\n', 'hcl2').empty).toBe(true);
    expect(readConfig('{}', 'json').empty).toBe(false);
    expect(readConfig('[1]', 'json').empty).toBe(false);
  });
});

describe('parserFor', () => {
  it.each([
    ['a/Dockerfile', 'dockerfile'],
    ['Dockerfile.dev', 'dockerfile'],
    ['web.dockerfile', 'dockerfile'],
    ['x.YML', 'yaml'],
    ['main.tf', 'hcl2'],
    ['.gitignore', 'ignore'],
    ['.env.prod', 'dotenv'],
    ['nginx.conf', 'nginx'],
    ['Jenkinsfile', 'groovy'],
    ['m.textpb', 'textproto'],
    ['a.jsonnet', 'jsonnet'],
  ])('goes by the name as conftest does: %s', (name, parser) => {
    expect(parserFor(name)).toBe(parser);
  });

  it.each([
    'terraform.tfstate',
    'a.yaml.tpl',
    'tfplan',
    'README.md',
    'k.libsonnet',
    'a.constructor',
  ])('has none for %s', (name) => {
    expect(parserFor(name)).toBeUndefined();
  });
});

describe('likelyParser', () => {
  it.each([
    ['# syntax=x\nFROM alpine\n', 'dockerfile'],
    ['resource "a" "b" {\n}', 'hcl2'],
    ['terraform { }', 'hcl2'],
    ['# c\nA=1\nexport B=2', 'dotenv'],
    ['<a/>', 'xml'],
    ['[a]\nb = "c"', 'toml'],
    ['[a]\nb = c', 'ini'],
    ['hello there', undefined],
  ])('%j', (text, parser) => {
    expect(likelyParser(text)).toBe(parser);
  });
});

describe('files on disk', () => {
  let dir: string;
  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'orygn-configs-'));
  });
  afterEach(() => rm(dir, { recursive: true, force: true }));

  it('lists what conftest reads in a folder, and the configs it does not', async () => {
    await mkdir(join(dir, 'sub'));
    for (const name of [
      'a.yaml',
      'deploy.yaml.tpl',
      'terraform.tfstate',
      'README.md',
      'main.go',
      'sub/b.json',
      'sub/Dockerfile-dev',
    ]) {
      await writeFile(join(dir, name), '');
    }
    await symlink(dir, join(dir, 'sub', 'loop'), process.platform === 'win32' ? 'junction' : 'dir');
    const { files, skipped } = await listConfigs([dir]);
    expect(files).toEqual([join(dir, 'a.yaml'), join(dir, 'sub', 'b.json')]);
    expect(skipped).toEqual([
      join(dir, 'deploy.yaml.tpl'),
      join(dir, 'sub', 'Dockerfile-dev'),
      join(dir, 'terraform.tfstate'),
    ]);
    // A file named outright is conftest's to accept or refuse.
    expect(await listConfigs([join(dir, 'README.md')])).toEqual({
      files: [join(dir, 'README.md')],
      skipped: [],
    });
  });

  it('decodes a file by its byte order mark', async () => {
    const text = `${A}---\n${B}`;
    const file = join(dir, 'a.yaml');
    await writeFile(file, Buffer.from(`\uFEFF${text}`, 'utf16le'));
    expect((await readConfigFile(file, 'yaml'))?.unread).toMatch(/1 of 2 documents.*UTF-16/);
    await writeFile(file, Buffer.from(`\uFEFF${text}`, 'utf16le').swap16());
    expect((await readConfigFile(file, 'yaml'))?.unread).toMatch(/1 of 2 documents.*UTF-16/);
    await writeFile(file, `\uFEFF${text}`);
    expect(await readConfigFile(file, 'yaml')).toEqual({ empty: false });
    expect(await readConfigFile(join(dir, 'none.yaml'), 'yaml')).toBeUndefined();
  });
});
