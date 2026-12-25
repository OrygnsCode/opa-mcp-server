import { mkdir, mkdtemp, realpath, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import {
  hoconIncludes,
  importRefusal,
  inlineImportRefusal,
  jsonnetImports,
  type ImportingParser,
} from '../../../src/lib/conftest-imports.js';
import { baseConfig } from '../tools/_helpers.js';

const paths = (source: string) => jsonnetImports(source)?.map((i) => i.path);

describe('jsonnetImports', () => {
  it('finds each kind of import, and says which file is parsed too', () => {
    expect(
      jsonnetImports(
        `local a = import "a.libsonnet"; {b: importstr 'b.txt', c: importbin @"c\\d.bin"}`,
      )?.map(({ path, parsed }) => [path, parsed]),
    ).toEqual([
      ['a.libsonnet', true],
      ['b.txt', false],
      ['c\\d.bin', false],
    ]);
  });

  it.each([
    ['a // comment', '// import "x"\n1'],
    ['a # comment', '# import "x"\n1'],
    ['a /* comment', '/* import "x"\n */ 1'],
    ['a string', '"import \\"x\\""'],
    ['a single-quoted string', `'import "x"'`],
    ['a verbatim string', `@'it''s import "x"'`],
    ['a text block', '|||\n  import "x"\n\n   more\n|||'],
    ['a text block that drops its last newline', '|||-\n\n\timport "x"\n|||'],
    ['a longer name', '{importer: 1, my_import: 2, "import": 3}'],
  ])('is not taken in by %s', (_what, source) => {
    expect(jsonnetImports(source)).toEqual([]);
  });

  it.each([
    ['after a string with escapes', `{a: "\\\\", b: import "x"}`],
    ['after a verbatim string', `{a: @"\\", b: import "x"}`],
    ['after a text block', '{a: |||\n  "\n|||, b: import "x"}'],
    ['after a number', '[1import "x"]'],
    ['with a comment before the name', 'import /* " */ // "\n # "\n "x"'],
    ['with nothing before the name', 'import"x"'],
  ])('finds one %s', (_what, source) => {
    expect(paths(source)).toEqual(['x']);
  });

  it.each([
    ['an escape', 'import "\\u0078"'],
    ['parentheses', 'import ("x")'],
    ['a variable', 'import x'],
    ['a text block', 'import |||\n  x\n|||'],
    ['a doubled quote', 'import @"a""b"'],
    ['the end of the file', 'import'],
  ])('gives no path for %s', (_what, source) => {
    expect(paths(source)).toEqual([undefined]);
  });

  it.each(['"import', '/* import "x"', '|||\nimport "x"\n|||', '|||\n  a\n b', '@x'])(
    'gives up where go-jsonnet reports an error: %j',
    (source) => {
      expect(jsonnetImports(source)).toBeUndefined();
    },
  );
});

describe('hoconIncludes', () => {
  const found = (source: string) => hoconIncludes(source).map((i) => i.path);

  it('finds an include, also past comments', () => {
    expect(found('a { include "x.conf" }')).toEqual(['x.conf']);
    expect(found('include // "no"\n # "no"\n "x.conf"')).toEqual(['x.conf']);
    expect(found('include\u00a0"x.conf"')).toEqual(['x.conf']);
  });

  it.each([
    'include url("file:///x")',
    'include file("x")',
    'include  required( file("x"))',
    'include classpath("x")',
    'include "\\u0078"',
  ])('gives no path for %s', (source) => {
    expect(found(source)).toEqual([undefined]);
  });

  it.each(['include = "x"', 'includes: ["x"]', '"include": "x"', 'include.dirs = ["x"]'])(
    'leaves an ordinary key alone: %s',
    (source) => {
      expect(found(source)).toEqual([]);
    },
  );
});

describe('hoconIncludes on a hostile file', () => {
  it.each([
    ['include#', 0],
    ['include//', 0],
    ['# include\n', 0],
    ['include # x\n', 0],
    ['include "a" ', 200_000],
  ])('reads 200,000 times %j in one pass', (piece, count) => {
    const started = Date.now();
    expect(hoconIncludes(piece.repeat(200_000))).toHaveLength(count);
    expect(Date.now() - started).toBeLessThan(3000);
  });

  it('finds the same includes behind shared comment lines', () => {
    const text = 'include # one\n# include # two\n  // three\n "x.conf"\n';
    expect(hoconIncludes(text).map((i) => i.path)).toEqual(['x.conf', 'x.conf']);
  });
});

describe('inlineImportRefusal', () => {
  it('refuses any import, and says what to do instead', () => {
    const env = inlineImportRefusal('{a: importstr "b.txt"}', 'jsonnet');
    expect(env?.error?.message).toMatch(/cannot read other files: importstr "b.txt"/);
    expect(env?.error?.hint).toMatch(/pass it in `files`.*OPA_MCP_CONFTEST_FILE_READS=1/);
    expect(inlineImportRefusal('{a: 1 + 1}', 'jsonnet')).toBeUndefined();
  });

  it('refuses an import in text it cannot read to the end', () => {
    expect(inlineImportRefusal('import "x"; "open', 'jsonnet')).toBeDefined();
    expect(inlineImportRefusal('"open', 'jsonnet')).toBeUndefined();
  });
});

describe('importRefusal', () => {
  let root: string;
  let project: string;

  beforeEach(async () => {
    root = await realpath(await mkdtemp(join(tmpdir(), 'orygn-imports-')));
    project = join(root, 'project');
    await mkdir(join(project, 'lib'), { recursive: true });
    await writeFile(join(root, 'secret.json'), '{"token": 1}');
  });
  afterEach(() => rm(root, { recursive: true, force: true }));

  const put = async (name: string, text: string): Promise<string> => {
    const path = join(project, name);
    await mkdir(dirname(path), { recursive: true });
    await writeFile(path, text);
    return path;
  };
  const refusal = async (path: string, parser: ImportingParser, cwd?: string) =>
    (await importRefusal([{ path, parser }], cwd, { ...baseConfig, allowedPaths: [project] }))
      ?.error;

  it('lets a project import its own libraries, nested ones included', async () => {
    await put('lib/k.libsonnet', '{name: import "deep.libsonnet", v: import "../vars.jsonnet"}');
    await put('lib/deep.libsonnet', '"deep"');
    await put('vars.jsonnet', '(import "lib/k.libsonnet").name');
    const main = await put('main.jsonnet', '(import "lib/k.libsonnet") + {t: importstr "a.txt"}');
    expect(await refusal(main, 'jsonnet')).toBeUndefined();
  });

  it('looks each path up once, and not for too many of them', async () => {
    await put('lib/a.libsonnet', '{}');
    const main = await put('main.jsonnet', '[' + 'import "lib/a.libsonnet",'.repeat(100_000) + ']');
    const started = Date.now();
    expect(await refusal(main, 'jsonnet')).toBeUndefined();
    expect(Date.now() - started).toBeLessThan(5000);
    const many = Array.from({ length: 5_002 }, (_, i) => `import "lib/${i}.libsonnet"`);
    await put('many.jsonnet', `[${many.join(',')}]`);
    const error = await refusal(join(project, 'many.jsonnet'), 'jsonnet');
    expect(error?.message).toContain('imports too many files to check');
  }, 30_000);

  it('refuses one that leaves the folders, wherever in the chain it is', async () => {
    const lib = await put('lib/k.libsonnet', '{t: importstr "../../secret.json"}');
    const main = await put('main.jsonnet', 'import "lib/k.libsonnet"');
    const error = await refusal(main, 'jsonnet');
    expect(error?.code).toBe('PATH_NOT_ALLOWED');
    expect(error?.message).toContain(lib);
    expect(error?.message).toMatch(/outside the allowed folders: importstr/);
    // The same whether or not the file is there.
    await put('lib/k.libsonnet', '{t: importstr "../../none.json"}');
    expect((await refusal(main, 'jsonnet'))?.message).toMatch(/outside the allowed folders/);
  });

  it('refuses an absolute path outside, and allows one inside', async () => {
    const outside = join(root, 'secret.json').replaceAll('\\', '/');
    const main = await put('main.jsonnet', `importstr "${outside}"`);
    expect((await refusal(main, 'jsonnet'))?.message).toMatch(/outside the allowed folders/);
    const inside = (await put('a.txt', '')).replaceAll('\\', '/');
    await put('main.jsonnet', `importstr "${inside}"`);
    expect(await refusal(main, 'jsonnet')).toBeUndefined();
  });

  it('refuses a link that leads outside', async () => {
    const other = join(root, 'other');
    await mkdir(other);
    await writeFile(join(other, 'x.libsonnet'), '1');
    await symlink(other, join(project, 'link'), process.platform === 'win32' ? 'junction' : 'dir');
    const main = await put('main.jsonnet', 'import "link/x.libsonnet"');
    expect((await refusal(main, 'jsonnet'))?.message).toMatch(/outside the allowed folders/);
    // An absolute path is opened as written, so `..` starts at the target.
    const climb = join(project, 'link').replaceAll('\\', '/') + '/../secret.json';
    await put('main.jsonnet', `importstr "${climb}"`);
    expect((await refusal(main, 'jsonnet'))?.message).toMatch(/form the server cannot check/);
  });

  it('checks the working directory, where conftest looks first', async () => {
    const main = await put('main.jsonnet', 'importstr "secret.json"');
    await put('secret.json', '{}');
    expect(await refusal(main, 'jsonnet', root)).toBeDefined();
    expect(await refusal(main, 'jsonnet', project)).toBeUndefined();
  });

  it('refuses what it cannot follow with certainty', async () => {
    const main = await put('main.jsonnet', 'import "li\\u0062/k.libsonnet"');
    expect((await refusal(main, 'jsonnet'))?.message).toMatch(/form the server cannot check/);
  });

  it('follows HOCON includes from the working directory', async () => {
    await put('mid.conf', 'include "last.conf"');
    await put('last.conf', 'a = 1');
    const main = await put('main.hocon', 'x { include "mid.conf" }');
    expect(await refusal(main, 'hocon', project)).toBeUndefined();
    expect((await refusal(main, 'hocon', root))?.message).toMatch(/outside|not there/);
    await put('last.conf', 'include "../secret.json"');
    expect((await refusal(main, 'hocon', project))?.message).toMatch(/last\.conf imports a file/);
    await put('mid.conf', 'include "gone.conf"');
    expect((await refusal(main, 'hocon', project))?.message).toMatch(/mid\.conf .*not there/);
  });
});
