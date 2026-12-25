/**
 * What `opa check` may read and answer, against the real binary: a schema
 * `$ref` that leads out of the allowed folders or onto the network, a check
 * against another OPA version, and the other authoring tools on a misspelled
 * name or on pre-1.0 Rego.
 */
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { mkdir, mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import type { Config } from '../../src/config.js';
import { registerAuthoringTools } from '../../src/tools/authoring/index.js';
import type { RegoCheckOutput } from '../../src/tools/authoring/check.js';
import { OpaCli } from '../../src/lib/opa-cli.js';
import { baseConfig, callTool, makeServer } from '../unit/tools/_helpers.js';

let root: string;
let allowed: string;
let secret: string;
let config: Config;

const call = <T>(name: string, input: Record<string, unknown>) => {
  const server = makeServer();
  registerAuthoringTools(server, config);
  return callTool<T>(server, name, input);
};

const write = async (name: string, content: unknown) => {
  const file = join(allowed, name);
  await mkdir(join(file, '..'), { recursive: true });
  await writeFile(file, typeof content === 'string' ? content : JSON.stringify(content));
  return file;
};

const url = (path: string) => pathToFileURL(path).href;
const READS_FIELD = 'package p\n\nimport rego.v1\n\nallow if input.no_such_field == 1\n';
const annotated = (schema: string) =>
  `package p\n\nimport rego.v1\n\n# METADATA\n# schemas:\n#   - input: ${schema}\nallow if input.no_such_field == 1\n`;

beforeAll(async () => {
  root = await mkdtemp(join(tmpdir(), 'opa mcp chéck-'));
  allowed = join(root, 'allowed');
  await mkdir(allowed);
  secret = join(root, 'secret.json');
  await writeFile(
    secret,
    JSON.stringify({
      type: 'object',
      properties: { secret_property: { type: 'string' } },
      additionalProperties: false,
    }),
  );
  config = {
    ...baseConfig,
    opaBinary: process.env['OPA_BINARY'] ?? 'opa',
    subprocessTimeoutMs: 60_000,
    allowedPaths: [allowed],
  };
});
afterAll(() => rm(root, { recursive: true, force: true }));

describe('a schema $ref out of the allowed folders', () => {
  const refused = (env: { ok: boolean; error?: { code: string } }) => {
    expect(env.error?.code, JSON.stringify(env)).toBe('PATH_NOT_ALLOWED');
    expect(JSON.stringify(env)).not.toContain('secret_property');
  };

  it('is one opa follows, or this suite proves nothing', async () => {
    const result = await new OpaCli(config).check({
      source: annotated(`{"$ref": "${url(secret)}"}`),
    });
    expect(result.stderr).toContain('secret_property');
  });

  it('is refused in an inline schema', async () => {
    refused(
      await call('rego_check_schema', { source: READS_FIELD, inlineSchema: { $ref: url(secret) } }),
    );
  });

  it('is refused in an annotation, inline and in a file', async () => {
    refused(await call('rego_check', { source: annotated(`{"$ref": "${url(secret)}"}`) }));
    await write('annotated/deep/p.rego', annotated(`{"$ref": "${url(secret)}"}`));
    refused(await call('rego_check', { paths: [join(allowed, 'annotated')] }));
    refused(
      await call('rego_check_schema', {
        paths: [join(allowed, 'annotated')],
        inlineSchema: { type: 'object' },
      }),
    );
  });

  it('is refused when the annotation spells it with an escape', async () => {
    refused(await call('rego_check', { source: annotated(`{"\\u0024ref": "${url(secret)}"}`) }));
  });

  it('is refused in the policy inside a bundle archive', async () => {
    const policy = await write('src/p.rego', annotated(`{"$ref": "${url(secret)}"}`));
    const archive = join(allowed, 'bundle.tar.gz');
    const built = await new OpaCli(config).build({ paths: [policy], output: archive });
    expect(built.exitCode, built.stdout).toBe(0);
    refused(await call('rego_check', { paths: [archive], bundle: true }));
  });

  it('is refused two files away, through a relative ref and an $id', async () => {
    const inner = await write('chain/inner.json', { $ref: '../../secret.json' });
    const outer = await write('chain/outer.json', { $ref: url(inner) });
    refused(await call('rego_check', { source: READS_FIELD, schemaDir: outer }));
    const id = await write('id.json', {
      $id: url(join(allowed, 'id.json')),
      $ref: '../secret.json',
    });
    refused(await call('rego_check', { source: READS_FIELD, schemaDir: id }));
  });

  it('is refused in a YAML schema and in a folder of schemas', async () => {
    const yaml = await write(
      'yaml/s.yaml',
      `type: object\nproperties:\n  a:\n    $ref: ${url(secret)}\n`,
    );
    refused(await call('rego_check', { source: READS_FIELD, schemaDir: yaml }));
    refused(
      await call('rego_check', {
        source: annotated('schema.s'),
        schemaDir: join(allowed, 'yaml'),
      }),
    );
  });

  it('is refused in a schema file opa reads as UTF-16', async () => {
    const file = await write('utf16.yaml', '');
    await writeFile(file, Buffer.from(`\ufeff$ref: ${url(secret)}\n`, 'utf16le'));
    const direct = await new OpaCli(config).check({ source: READS_FIELD, schemaDir: file });
    expect(direct.stderr).toContain('secret_property');
    const env = await call('rego_check', { source: READS_FIELD, schemaDir: file });
    expect(env.error?.code).toBe('INVALID_INPUT');
  });

  it('is refused for a link in a schema folder, whatever its name', async (ctx) => {
    await write('linked-schemas/a.json', { type: 'object' });
    const link = join(allowed, 'linked-schemas', 'schema');
    const made = await symlink(secret, link, 'file').then(
      () => true,
      () => false,
    );
    if (!made) return ctx.skip();
    refused(
      await call('rego_check', {
        source: annotated('schema["schema"]'),
        schemaDir: join(allowed, 'linked-schemas'),
      }),
    );
  });

  it('is refused when its path is written with encoded dots', async () => {
    const ref = `${url(allowed)}/%2e%2e/secret.json`;
    refused(await call('rego_check_schema', { source: READS_FIELD, inlineSchema: { $ref: ref } }));
  });

  it('is followed when the file is inside', async () => {
    const inside = await write('inside/shared.json', {
      type: 'object',
      properties: { shared_property: { type: 'string' } },
      additionalProperties: false,
    });
    const env = await call<RegoCheckOutput>('rego_check_schema', {
      source: READS_FIELD,
      inlineSchema: { $ref: url(inside) },
    });
    expect(env.data?.valid).toBe(false);
    expect(JSON.stringify(env.data?.errors)).toContain('shared_property');
  });

  it('is refused through a policy file that is a link inside the folder', async (ctx) => {
    await write('real/p.rego', annotated(`{"$ref": "${url(secret)}"}`));
    try {
      await symlink(join(allowed, 'real'), join(allowed, 'linked', 'sub'), 'junction');
    } catch {
      await mkdir(join(allowed, 'linked'), { recursive: true });
      await symlink(join(allowed, 'real'), join(allowed, 'linked', 'sub'), 'junction').catch(() =>
        ctx.skip(),
      );
    }
    refused(await call('rego_check', { paths: [join(allowed, 'linked')] }));
  });
});

describe('a remote schema $ref', () => {
  let server: Server;
  let origin: string;
  let requests: string[];

  beforeAll(async () => {
    server = createServer((req, res) => {
      requests.push(req.url ?? '');
      res.end('{"type":"object"}');
    });
    await new Promise<void>((done) => server.listen(0, '127.0.0.1', done));
    origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });
  beforeEach(() => {
    requests = [];
  });
  afterAll(() => new Promise((done) => server.close(done)));

  it('is not fetched, wherever it stands', async () => {
    const unguarded = await new OpaCli(config).check({
      source: annotated(`{"$ref": "${origin}/unguarded"}`),
    });
    expect(unguarded.exitCode).toBe(0);
    expect(requests).toEqual(['/unguarded']);

    const inline = await call<RegoCheckOutput>('rego_check_schema', {
      source: READS_FIELD,
      inlineSchema: { $ref: `${origin}/inline` },
    });
    expect(inline.data?.valid).toBe(false);
    expect(inline.data?.hint).toMatch(/definitions/);
    const annotation = await call<RegoCheckOutput>('rego_check', {
      source: annotated(`{"$ref": "${origin}/annotation"}`),
    });
    expect(annotation.data?.valid).toBe(false);
    expect(requests).toEqual(['/unguarded']);
  });

  it("is not fetched under a capabilities file that allows the host, and the file's limits hold", async () => {
    const opa = new OpaCli(config);
    const current = JSON.parse((await opa.capabilities({ current: true })).stdout) as {
      builtins: Array<{ name: string }>;
    };
    const capabilities = await write('caps.json', {
      ...current,
      builtins: current.builtins.filter((b) => b.name !== 'count'),
      allow_net: ['127.0.0.1', new URL(origin).host],
    });
    const source = annotated(`{"$ref": "${origin}/caps"}`);
    expect((await opa.check({ source, capabilities })).exitCode).toBe(0);
    expect(requests).toEqual(['/caps']);

    const net = await call<RegoCheckOutput>('rego_check', { source, capabilities });
    expect(net.data?.valid).toBe(false);
    expect(requests).toEqual(['/caps']);
    const builtins = await call<RegoCheckOutput>('rego_check', {
      source: `${source}\nn := count([1])\n`,
      capabilities,
    });
    expect(JSON.stringify(builtins.data?.errors)).toMatch(/undefined function count/);
  });

  it('leaves alone a schema whose https $id is in the schema itself', async () => {
    const env = await call<RegoCheckOutput>('rego_check_schema', {
      source: 'package p\n\nimport rego.v1\n\nallow if input.address.street == "x"\n',
      inlineSchema: {
        $id: 'https://example.com/root.json',
        type: 'object',
        properties: { address: { $ref: 'https://example.com/address.json' } },
        definitions: {
          address: {
            $id: 'address.json',
            type: 'object',
            properties: { street: { type: 'string' } },
          },
        },
      },
    });
    expect(env.data, JSON.stringify(env)).toMatchObject({ valid: true });
  });
});

describe('rego_check against another OPA version', () => {
  const NEWER = `package p

greeting := $"hello {input.name}"

n := strings.count("aXbX", "X")

flat := array.flatten([[1], [2]])
`;

  it('says what the version lacks, syntax and built-ins together', async () => {
    const env = await call<RegoCheckOutput>('rego_check', {
      source: NEWER,
      capabilities: 'v1.0.0',
    });
    expect(env.data).toMatchObject({ valid: false, version: 'v1.0.0' });
    expect(env.data?.missing).toEqual(['template strings', 'array.flatten']);
  });

  it('takes the version without a v, and without a patch number', async () => {
    for (const capabilities of ['1.0.0', '1.0']) {
      const env = await call<RegoCheckOutput>('rego_check', {
        source: 'package p\n\nallow if input.a\n',
        capabilities,
      });
      expect(env.data).toEqual({ valid: true, version: 'v1.0.0', errors: [] });
    }
  });

  it('reads the policy as v0 for a version before 1.0, as that OPA would', async () => {
    const legacy = await call<RegoCheckOutput>('rego_check', {
      source: 'package p\n\ndeny[msg] { msg := "x" }\n',
      capabilities: 'v0.61.0',
    });
    expect(legacy.data?.valid).toBe(true);
    const imported = await call<RegoCheckOutput>('rego_check', {
      source: 'package p\n\nimport rego.v1\n\nallow if strings.count("a", "a") == 1\n',
      capabilities: 'v0.58.0',
    });
    expect(imported.data?.missing).toEqual(['import rego.v1', 'strings.count']);
    const v1 = await call<RegoCheckOutput>('rego_check', {
      source: 'package p\n\nallow if { some x in input.xs; x == 1 }\n',
      capabilities: 'v0.61.0',
    });
    expect(v1.data?.valid).toBe(false);
    expect(v1.data?.hint).toMatch(/import rego\.v1/);
  });

  it('does not call an ordinary error a gap in the version', async () => {
    const env = await call<RegoCheckOutput>('rego_check', {
      source: 'package p\n\nallow if no_such_function(1)\n',
      capabilities: 'v1.0.0',
    });
    expect(env.data?.valid).toBe(false);
    expect(env.data?.missing).toBeUndefined();
  });

  it('names the newest version known for one it does not know', async () => {
    const env = await call('rego_check', { source: 'package p\n', capabilities: 'v99.0.0' });
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(env.error?.hint).toMatch(/up to v1\.\d+\.\d+/);
    const listed = await call('rego_capabilities', { version: '99.0.0' });
    expect(listed.error?.hint).toMatch(/up to v1\.\d+\.\d+/);
  });
});

describe('rego_check with nothing to check', () => {
  it('refuses a folder without Rego, and an archive not read as a bundle', async () => {
    await write('data-only/data.json', {});
    const folder = await call('rego_check', { paths: [join(allowed, 'data-only')] });
    expect(folder.error?.message).toMatch(/Nothing was checked/);
    await write('archive/x.tar.gz', 'x');
    const archive = await call('rego_check', { paths: [join(allowed, 'archive', 'x.tar.gz')] });
    expect(archive.error?.hint).toMatch(/bundle: true/);
    const asBundle = await call('rego_check', {
      paths: [join(allowed, 'data-only')],
      bundle: true,
    });
    expect(asBundle.warnings).toEqual([expect.stringMatching(/only data was loaded/)]);
    const broken = await call('rego_check', {
      paths: [join(allowed, 'archive', 'x.tar.gz')],
      bundle: true,
    });
    expect(broken.error?.code).toBe('INVALID_BUNDLE');
  });
});

describe('rego_deps', () => {
  it('refuses a name nothing has, and says what it may have been', async () => {
    const policy = await write(
      'deps/p.rego',
      'package authz\n\nimport rego.v1\n\nallow if input.role == "admin"\n',
    );
    const misspelled = await call('rego_deps', { paths: [policy], ref: 'data.authz.alow' });
    expect(misspelled.error?.message).toBe(
      'No rule is defined at data.authz.alow. Did you mean data.authz.allow?',
    );
    const unprefixed = await call('rego_deps', { paths: [policy], ref: 'authz.allow' });
    expect(unprefixed.error?.message).toMatch(/try data\.authz\.allow/);
    const known = await call<{ base?: unknown[] }>('rego_deps', {
      paths: [policy],
      ref: 'data.authz.allow',
    });
    expect(known.data?.base).toHaveLength(1);
  });

  it('reads a pre-1.0 policy with v0Compatible', async () => {
    const policy = await write('deps0/p.rego', 'package legacy\n\ndeny[msg] { msg := input.x }\n');
    const env = await call<{ virtual?: unknown[] }>('rego_deps', {
      paths: [policy],
      ref: 'data.legacy.deny',
      v0Compatible: true,
    });
    expect(env.data?.virtual).toHaveLength(1);
    const v1 = await call('rego_deps', { paths: [policy], ref: 'data.legacy.deny' });
    expect(v1.error?.hint).toMatch(/v0Compatible/);
    expect(v1.error?.message).toMatch(/`if` keyword is required/);
  });
});

describe('pre-1.0 Rego read as v1', () => {
  const V0 = 'package p\n\ndeny[msg] { msg := "x" }\n';

  it.each([
    ['rego_format', { source: V0 }],
    ['rego_parse_ast', { source: V0 }],
  ])('%s says so, with what opa said', async (tool, input) => {
    const env = await call(tool, input);
    expect(env.error?.code).toBe('INVALID_REGO');
    expect(env.error?.message).toMatch(/`if` keyword is required/);
    expect(env.error?.hint).toMatch(/v0Compatible: true/);
    expect((await call(tool, { ...input, v0Compatible: true })).ok).toBe(true);
  });

  it('rego_inspect and rego_check_schema say so too', async () => {
    const target = await write('v0/p.rego', V0);
    const inspected = await call('rego_inspect', { target });
    expect(inspected.error?.code).toBe('INVALID_REGO');
    expect(inspected.error?.hint).toMatch(/v0Compatible: true/);
    const checked = await call<RegoCheckOutput>('rego_check_schema', {
      source: V0,
      inlineSchema: { type: 'object' },
    });
    expect(checked.data?.hint).toMatch(/v0Compatible: true/);
  });
});

describe('import rego.v2', () => {
  const V2 = 'package p\n\nimport rego.v2\n\nallow if not input.blocked\n';

  it('goes through every authoring tool', async () => {
    const target = await write('v2/p.rego', V2);
    expect((await call('rego_check', { source: V2, strict: true })).data).toMatchObject({
      valid: true,
    });
    expect((await call('rego_format', { source: V2 })).data).toMatchObject({ changed: false });
    expect((await call('rego_parse_ast', { source: V2 })).ok).toBe(true);
    expect((await call('rego_inspect', { target })).ok).toBe(true);
    expect((await call('rego_deps', { paths: [target], ref: 'data.p.allow' })).ok).toBe(true);
  });
});

describe('temp files', () => {
  it('are not named in an AST or in a message', async () => {
    const ast = await call('rego_parse_ast', { source: '# a comment\npackage p\n' });
    const dup = await call('rego_check', {
      source: 'package p\n\ndefault x := 1\n\ndefault x := 2\n',
    });
    for (const env of [ast, dup]) {
      expect(JSON.stringify(env)).not.toMatch(/orygn-/);
    }
  });
});
