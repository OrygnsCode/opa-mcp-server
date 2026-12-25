import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import {
  baseConfig,
  callTool,
  fixturePath,
  makeServer,
  spawnFailure,
  spawnSuccess,
  spawnTimedOut,
  spawnUnreachable,
} from './_helpers.js';

import { registerRegoCheckSchema } from '../../../src/tools/authoring/check-schema.js';
import type { RegoCheckSchemaOutput } from '../../../src/tools/authoring/check-schema.js';

vi.mock('../../../src/lib/subprocess.js', () => ({
  runBinary: vi.fn(),
}));

import { runBinary } from '../../../src/lib/subprocess.js';

import { registerAuthoringTools } from '../../../src/tools/authoring/index.js';

const mockRun = vi.mocked(runBinary);

beforeEach(() => {
  mockRun.mockReset();
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe('rego_format', () => {
  it('returns formatted source and changed=false on idempotent input', async () => {
    const source = 'package x\n\nallow := true\n';
    mockRun.mockResolvedValueOnce(spawnSuccess(source));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool<{ formatted: string; changed: boolean }>(server, 'rego_format', {
      source,
    });
    expect(env.ok).toBe(true);
    expect(env.data?.formatted).toBe(source);
    expect(env.data?.changed).toBe(false);
  });

  it('reports changed=true when output differs from input', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess('package x\n\nallow := true\n'));
    // The text is parsed before and after, to see that it says the same.
    mockRun.mockResolvedValue(spawnSuccess('{}'));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool<{ changed: boolean }>(server, 'rego_format', {
      source: 'package x\nallow{true}',
    });
    expect(env.data?.changed).toBe(true);
  });

  it('maps a parse failure to INVALID_REGO', async () => {
    mockRun.mockResolvedValueOnce(
      spawnFailure(1, JSON.stringify({ errors: [{ code: 'rego_parse_error' }] })),
    );
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_format', { source: 'broken' });
    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('INVALID_REGO');
  });

  it('hides the inline temp path in the error details', async () => {
    // opa names the temp file the inline source was written to; the caller
    // never asked for a path and must not see the operator's temp directory.
    const tempFile = 'C:\\Users\\op\\AppData\\Local\\Temp\\orygn-opa-mcp-abc123\\input.rego';
    mockRun.mockResolvedValueOnce(
      spawnFailure(
        1,
        JSON.stringify({
          errors: [{ code: 'rego_parse_error', location: { file: tempFile, row: 1, col: 1 } }],
        }),
      ),
    );
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_format', { source: 'broken' });
    expect(env.ok).toBe(false);
    const text = JSON.stringify(env.error?.details);
    expect(text).not.toContain('orygn-opa-mcp-');
    expect(text).toContain('<inline>');
  });

  it('maps a missing binary to OPA_BINARY_NOT_FOUND', async () => {
    mockRun.mockResolvedValueOnce(spawnUnreachable());
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_format', { source: 'package x' });
    expect(env.error?.code).toBe('OPA_BINARY_NOT_FOUND');
    expect(env.error?.hint).toMatch(/OPA_BINARY/);
  });

  it('maps a timeout to TIMEOUT', async () => {
    mockRun.mockResolvedValueOnce(spawnTimedOut());
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_format', { source: 'package x' });
    expect(env.error?.code).toBe('TIMEOUT');
  });
});

describe('rego_format -- string interpolation version guard', () => {
  const versionOutput = (v: string) =>
    spawnSuccess(
      `Version: ${v}\nBuild Commit: abc123\nGo Version: go1.22\nPlatform: linux/amd64\n`,
    );

  // Source with $"..." interpolation but no \{ -- warning-only case
  const interpNoEscape = 'package x\n\ngreeting := $"Hello {input.name}!"\n';
  // Source with $"..." interpolation AND \{ -- blocking case
  const interpWithEscape = 'package x\n\ngreeting := $"A literal \\{brace} here"\n';

  it('does not call opa version when source has no string interpolation', async () => {
    mockRun.mockResolvedValue(spawnSuccess('{}'));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    await callTool(server, 'rego_format', { source: 'package x\nallow{true}' });
    expect(mockRun.mock.calls.map(([, { args }]) => args[0])).not.toContain('version');
  });

  it('calls opa version before fmt when source contains $"..." interpolation', async () => {
    mockRun.mockResolvedValueOnce(versionOutput('1.12.2'));
    mockRun.mockResolvedValueOnce(spawnSuccess(interpNoEscape));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    await callTool(server, 'rego_format', { source: interpNoEscape });
    expect(mockRun).toHaveBeenCalledTimes(2);
  });

  it('returns OPA_VERSION_UNSUPPORTED for OPA 1.12.0 with \\{ in interpolation', async () => {
    mockRun.mockResolvedValueOnce(versionOutput('1.12.0'));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_format', { source: interpWithEscape });
    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('OPA_VERSION_UNSUPPORTED');
    expect(env.error?.message).toMatch(/1\.12\.0/);
    expect(env.error?.hint).toMatch(/1\.12\.2/);
    // fmt must not be called -- blocked before reaching it
    expect(mockRun).toHaveBeenCalledTimes(1);
  });

  it('returns OPA_VERSION_UNSUPPORTED for OPA 1.12.1 with \\{ in interpolation', async () => {
    mockRun.mockResolvedValueOnce(versionOutput('1.12.1'));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_format', { source: interpWithEscape });
    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('OPA_VERSION_UNSUPPORTED');
    expect(mockRun).toHaveBeenCalledTimes(1);
  });

  it('adds warning but still formats when OPA 1.12.0 is used without \\{ in interpolation', async () => {
    mockRun.mockResolvedValueOnce(versionOutput('1.12.0'));
    mockRun.mockResolvedValueOnce(spawnSuccess(interpNoEscape));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool<{ formatted: string; changed: boolean }>(server, 'rego_format', {
      source: interpNoEscape,
    });
    expect(env.ok).toBe(true);
    expect(env.warnings).toBeDefined();
    expect(env.warnings!.length).toBeGreaterThan(0);
    expect(env.warnings![0]).toMatch(/1\.12\.0/);
    expect(env.warnings![0]).toMatch(/1\.12\.2/);
  });

  it('formats without warning on OPA 1.12.2 (bug fixed)', async () => {
    mockRun.mockResolvedValueOnce(versionOutput('1.12.2'));
    mockRun.mockResolvedValueOnce(spawnSuccess(interpNoEscape));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_format', { source: interpNoEscape });
    expect(env.ok).toBe(true);
    expect(env.warnings).toBeUndefined();
  });

  it('formats without warning on OPA 2.0.0 (not in affected range)', async () => {
    mockRun.mockResolvedValueOnce(versionOutput('2.0.0'));
    mockRun.mockResolvedValueOnce(spawnSuccess(interpNoEscape));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_format', { source: interpNoEscape });
    expect(env.ok).toBe(true);
    expect(env.warnings).toBeUndefined();
  });

  it('formats without warning when OPA version string cannot be parsed', async () => {
    // Version returns 0 exit but unrecognized output -- version() returns null
    mockRun.mockResolvedValueOnce(spawnSuccess('no version info here\n'));
    mockRun.mockResolvedValueOnce(spawnSuccess(interpNoEscape));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_format', { source: interpNoEscape });
    expect(env.ok).toBe(true);
    expect(env.warnings).toBeUndefined();
  });
});

describe('rego_check', () => {
  it('reports valid: true with empty errors on success', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(''));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool<{ valid: boolean; errors: unknown[] }>(server, 'rego_check', {
      source: 'package x',
    });
    expect(env.ok).toBe(true);
    expect(env.data?.valid).toBe(true);
    expect(env.data?.errors).toEqual([]);
  });

  it('parses diagnostics from stderr (where opa puts them)', async () => {
    mockRun.mockResolvedValueOnce(
      spawnFailure(
        1,
        JSON.stringify({
          errors: [
            {
              code: 'rego_unsafe_var_error',
              message: 'var x is unsafe',
              location: { file: 'a.rego', row: 2, col: 1 },
            },
          ],
        }),
      ),
    );
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool<{ valid: boolean; errors: Array<{ code?: string }> }>(
      server,
      'rego_check',
      { source: 'package x\nallow if y' },
    );
    expect(env.ok).toBe(true);
    expect(env.data?.valid).toBe(false);
    expect(env.data?.errors[0]?.code).toBe('rego_unsafe_var_error');
  });

  it('rejects calls without source or paths', async () => {
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_check', {});
    expect(env.error?.code).toBe('INVALID_INPUT');
  });

  it('rejects calls with both source and paths', async () => {
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_check', {
      source: 'package x',
      paths: ['/abs/p'],
    });
    expect(env.error?.code).toBe('INVALID_INPUT');
  });

  it('rejects paths outside allowed roots', async () => {
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_check', { paths: ['/outside/p.rego'] });
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
  });

  it('accepts a fixture path that exists', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(''));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool<{ valid: boolean }>(server, 'rego_check', {
      paths: [fixturePath('policies', 'valid', 'rbac.rego')],
    });
    expect(env.ok).toBe(true);
    expect(env.data?.valid).toBe(true);
  });

  it('passes --max-errors when maxErrors is set', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(''));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    await callTool(server, 'rego_check', { source: 'package x', maxErrors: 50 });
    const args = mockRun.mock.calls[0]![1].args;
    expect(args).toContain('--max-errors');
    expect(args[args.indexOf('--max-errors') + 1]).toBe('50');
  });

  it('passes --bundle when bundle: true with paths', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(''));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    await callTool(server, 'rego_check', {
      paths: [fixturePath('policies', 'valid')],
      bundle: true,
    });
    expect(mockRun.mock.calls[0]![1].args).toContain('--bundle');
  });

  it('rejects bundle with inline source', async () => {
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_check', { source: 'package x', bundle: true });
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(mockRun).not.toHaveBeenCalled();
  });
});

describe('rego_lint', () => {
  it('returns violations from the regal JSON output', async () => {
    const violations = [
      { title: 'directory-package-mismatch', category: 'idiomatic', level: 'error' },
    ];
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify({ violations })));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool<{ violations: typeof violations }>(server, 'rego_lint', {
      source: 'package x',
    });
    expect(env.ok).toBe(true);
    expect(env.data?.violations).toEqual(violations);
  });

  it('maps a module regal cannot parse to INVALID_REGO with its file and row', async () => {
    mockRun.mockResolvedValueOnce(
      spawnFailure(
        1,
        JSON.stringify({
          errors: [
            'error(s) encountered while linting: errors encountered when reading files to lint: failed to parse 2 module(s) - first error: 1 error occurred: <inline>:4: rego_parse_error: unexpected eof token\n\tallow if {',
          ],
        }),
      ),
    );
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_lint', { source: 'package p\n\nallow if {\n' });
    expect(env.error?.code).toBe('INVALID_REGO');
    expect(env.error?.message).toBe(
      'Regal could not parse <inline> at row 4: unexpected eof token. 1 more module(s) also failed to parse.',
    );
    expect(env.error?.details).toMatchObject({
      file: '<inline>',
      row: 4,
      code: 'rego_parse_error',
    });
  });

  it('maps missing regal binary to REGAL_NOT_FOUND', async () => {
    mockRun.mockResolvedValueOnce(spawnUnreachable());
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_lint', { source: 'package x' });
    expect(env.error?.code).toBe('REGAL_NOT_FOUND');
    expect(env.error?.hint).toMatch(/Regal/);
  });

  it('rejects calls without source or paths', async () => {
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_lint', {});
    expect(env.error?.code).toBe('INVALID_INPUT');
  });

  it('rejects calls with both source and paths', async () => {
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_lint', {
      source: 'package x',
      paths: [fixturePath('policies', 'valid', 'rbac.rego')],
    });
    expect(env.error?.code).toBe('INVALID_INPUT');
  });

  it('rejects paths outside allowed roots', async () => {
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_lint', { paths: ['/outside/x.rego'] });
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
  });

  it('accepts a fixture path that exists', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify({ violations: [] })));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool<{ violations: unknown[] }>(server, 'rego_lint', {
      paths: [fixturePath('policies', 'valid', 'rbac.rego')],
    });
    expect(env.ok).toBe(true);
    expect(env.data?.violations).toEqual([]);
  });

  it('returns UNKNOWN_ERROR when regal stdout is not parseable JSON', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess('not json from regal'));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_lint', { source: 'package x' });
    expect(env.error?.code).toBe('UNKNOWN_ERROR');
  });

  it('forwards every rule-level enable/disable flag and config-file path', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify({ violations: [] })));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    // configFile must exist and be inside an allowed root -- use any real fixture file.
    await callTool(server, 'rego_lint', {
      paths: [fixturePath('policies', 'valid', 'rbac.rego')],
      configFile: fixturePath('inputs', 'rbac.json'),
      disable: ['print-or-trace-call'],
      enable: ['no-defined-rule'],
      disableCategory: ['style'],
      enableCategory: ['bugs'],
      failLevel: 'warning',
      ignoreFiles: ['vendor/**'],
    });
    const args = mockRun.mock.calls.find(([bin]) => bin === 'regal')![1].args;
    expect(args).toContain('--config-file');
    expect(args).toContain('--disable');
    expect(args).toContain('--enable');
    expect(args).toContain('--disable-category');
    expect(args).toContain('--enable-category');
    expect(args).toContain('--fail-level');
    expect(args).toContain('warning');
    expect(args).toContain('--ignore-files');
  });

  it('rewrites temp-file paths in violation locations to <inline> for inline source', async () => {
    const violations = [
      {
        title: 'use-rego-v1',
        category: 'imports',
        level: 'error',
        location: {
          file: '/tmp/orygn-regal-mcp-abc123/input.rego',
          row: 1,
          col: 1,
        },
      },
    ];
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify({ violations })));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool<{
      violations: Array<{ location?: { file?: string; row?: number } }>;
    }>(server, 'rego_lint', { source: 'package x' });
    expect(env.ok).toBe(true);
    expect(env.data?.violations[0]?.location?.file).toBe('<inline>');
    expect(env.data?.violations[0]?.location?.row).toBe(1);
  });

  it('preserves on-disk paths in violation locations when paths are used', async () => {
    const violations = [
      {
        title: 'use-rego-v1',
        category: 'imports',
        level: 'error',
        location: { file: '/abs/policies/rbac.rego', row: 1, col: 1 },
      },
    ];
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify({ violations })));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool<{ violations: Array<{ location?: { file?: string } }> }>(
      server,
      'rego_lint',
      { paths: [fixturePath('policies', 'valid', 'rbac.rego')] },
    );
    expect(env.ok).toBe(true);
    expect(env.data?.violations[0]?.location?.file).toBe('/abs/policies/rbac.rego');
  });

  it('handles violations with no location field gracefully', async () => {
    const violations = [{ title: 'orphaned', category: 'bugs', level: 'error' }];
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify({ violations })));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool<{ violations: typeof violations }>(server, 'rego_lint', {
      source: 'package x',
    });
    expect(env.ok).toBe(true);
    expect(env.data?.violations[0]).toMatchObject({ title: 'orphaned' });
  });
});

describe('rego_parse_ast', () => {
  it('hides the inline temp path when opa parse prints something unparseable', async () => {
    const tempFile = 'C:\\Users\\op\\AppData\\Local\\Temp\\orygn-opa-mcp-abc123\\input.rego';
    mockRun.mockResolvedValueOnce(spawnSuccess(`panic while reading ${tempFile}`));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_parse_ast', { source: 'package x' });
    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('UNKNOWN_ERROR');
    const text = JSON.stringify(env.error?.details);
    expect(text).not.toContain('orygn-opa-mcp-');
    expect(text).toContain('<inline>');
  });

  it('returns the parsed AST on success', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify({ package: { path: [] } })));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool<{ ast: { package: unknown } }>(server, 'rego_parse_ast', {
      source: 'package x',
    });
    expect(env.ok).toBe(true);
    expect(env.data?.ast.package).toBeDefined();
  });

  it('maps non-zero exit to INVALID_REGO', async () => {
    mockRun.mockResolvedValueOnce(spawnFailure(1, 'parse error'));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_parse_ast', { source: 'broken' });
    expect(env.error?.code).toBe('INVALID_REGO');
  });
});

describe('rego_inspect', () => {
  it('returns inspect JSON for a valid target', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify({ namespaces: { 'data.x': [] } })));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool<{ namespaces?: unknown }>(server, 'rego_inspect', {
      target: fixturePath('policies', 'valid', 'rbac.rego'),
    });
    expect(env.ok).toBe(true);
    expect(env.data?.namespaces).toBeDefined();
  });

  it('rejects targets outside allowed roots', async () => {
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_inspect', { target: '/outside/x.tar.gz' });
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
  });

  it('maps non-zero exit to INVALID_BUNDLE', async () => {
    mockRun.mockResolvedValueOnce(spawnFailure(1, 'not a bundle'));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_inspect', {
      target: fixturePath('policies', 'valid', 'rbac.rego'),
    });
    expect(env.error?.code).toBe('INVALID_BUNDLE');
  });
});

describe('rego_capabilities', () => {
  it('returns full records for the named builtins only, and lists the ones it lacks', async () => {
    mockRun.mockResolvedValueOnce(
      spawnSuccess(
        JSON.stringify({
          builtins: [
            { name: 'http.send', decl: { type: 'function' }, description: 'sends' },
            { name: 'plus', decl: { type: 'function' } },
          ],
          future_keywords: ['every'],
        }),
      ),
    );
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool<{
      builtins?: Array<{ name: string }>;
      matched?: number;
      missing?: string[];
    }>(server, 'rego_capabilities', { current: true, builtins: ['http.send', 'nope'] });
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    expect(env.data?.builtins?.map((b) => b.name)).toEqual(['http.send']);
    expect(env.data?.matched).toBe(1);
    expect(env.data?.missing).toEqual(['nope']);
  });

  it('reads the installed OPA for `builtins` when no version is named', async () => {
    mockRun.mockResolvedValueOnce(
      spawnSuccess(
        JSON.stringify({ builtins: [{ name: 'http.send', decl: { type: 'function' } }] }),
      ),
    );
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool<{ builtins?: Array<{ name: string }>; versions?: string[] }>(
      server,
      'rego_capabilities',
      { builtins: ['http.send'] },
    );
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    expect(env.data?.builtins?.map((b) => b.name)).toEqual(['http.send']);
    expect(env.data?.versions).toBeUndefined();
    expect(mockRun.mock.calls[0]![1].args).toEqual(['capabilities', '--current']);
  });

  it('reads a named version for `builtins` when one is given', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify({ builtins: [{ name: 'plus' }] })));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    await callTool(server, 'rego_capabilities', { version: 'v1.23.0', builtins: ['plus'] });
    expect(mockRun.mock.calls[0]![1].args).toEqual(['capabilities', '--version', 'v1.23.0']);
  });

  it('reads an empty version as none, so `builtins` still gets records', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify({ builtins: [{ name: 'plus' }] })));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool<{ builtins?: Array<{ name: string }> }>(
      server,
      'rego_capabilities',
      { version: ' ', builtins: ['plus'] },
    );
    expect(env.data?.builtins?.map((b) => b.name)).toEqual(['plus']);
    expect(mockRun.mock.calls[0]![1].args).toEqual(['capabilities', '--current']);
  });

  it('still lists the versions when nothing else is asked', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess('v1.22.0\nv1.23.0\n'));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool<{ versions?: string[] }>(server, 'rego_capabilities', {});
    expect(env.data?.versions).toEqual(['v1.22.0', 'v1.23.0']);
    expect(mockRun.mock.calls[0]![1].args).toEqual(['capabilities']);
  });

  it('returns builtin names and count by default (names_only: true)', async () => {
    mockRun.mockResolvedValueOnce(
      spawnSuccess(
        JSON.stringify({
          builtins: [{ name: 'http.send' }, { name: 'plus' }],
          future_keywords: ['every'],
          features: ['rego_v1'],
        }),
      ),
    );
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool<{
      builtin_names?: string[];
      builtin_count?: number;
      future_keywords?: unknown[];
      features?: unknown[];
    }>(server, 'rego_capabilities', { current: true });
    expect(env.ok).toBe(true);
    expect(env.data?.builtin_names).toEqual(['http.send', 'plus']);
    expect(env.data?.builtin_count).toBe(2);
    expect(env.data?.future_keywords).toEqual(['every']);
    expect(env.data?.features).toEqual(['rego_v1']);
  });

  it('does not include full builtin specs in the default names_only response', async () => {
    mockRun.mockResolvedValueOnce(
      spawnSuccess(
        JSON.stringify({ builtins: [{ name: 'http.send', decl: { type: 'function' } }] }),
      ),
    );
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool<{ builtins?: unknown[]; builtin_names?: string[] }>(
      server,
      'rego_capabilities',
      { current: true },
    );
    expect(env.ok).toBe(true);
    expect(env.data?.builtins).toBeUndefined();
    expect(env.data?.builtin_names).toEqual(['http.send']);
  });

  it('returns full builtins when names_only: false', async () => {
    const builtins = [{ name: 'http.send', decl: { type: 'function' } }];
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify({ builtins })));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool<{ builtins?: unknown[] }>(server, 'rego_capabilities', {
      current: true,
      names_only: false,
    });
    expect(env.ok).toBe(true);
    expect(env.data?.builtins).toEqual(builtins);
  });

  it('handles builtins array with entries missing a name field gracefully', async () => {
    mockRun.mockResolvedValueOnce(
      spawnSuccess(JSON.stringify({ builtins: [{ name: 'valid' }, { decl: {} }] })),
    );
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool<{ builtin_names?: string[]; builtin_count?: number }>(
      server,
      'rego_capabilities',
      { current: true },
    );
    expect(env.ok).toBe(true);
    expect(env.data?.builtin_names).toEqual(['valid']);
    expect(env.data?.builtin_count).toBe(1);
  });

  it('parses newline-separated versions when neither flag is set', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess('v0.68.0\nv0.69.0\n'));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool<{ versions?: string[] }>(server, 'rego_capabilities', {});
    expect(env.data?.versions).toEqual(['v0.68.0', 'v0.69.0']);
  });

  it('rejects current and version together', async () => {
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_capabilities', {
      current: true,
      version: 'v0.69.0',
    });
    expect(env.error?.code).toBe('INVALID_INPUT');
  });

  it('refuses names_only: true together with builtins, which ask for opposite things', async () => {
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_capabilities', {
      current: true,
      names_only: true,
      builtins: ['http.send'],
    });
    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(mockRun).not.toHaveBeenCalled();
  });

  it('refuses to truncate when the matched records exceed the response cap', async () => {
    const big = (name: string) => ({ name, description: 'd'.repeat(2000) });
    mockRun.mockResolvedValueOnce(
      spawnSuccess(JSON.stringify({ builtins: [big('a'), big('b'), big('c')] })),
    );
    const server = makeServer();
    registerAuthoringTools(server, { ...baseConfig, maxResponseBytes: 4_000 });
    const env = await callTool(server, 'rego_capabilities', {
      current: true,
      builtins: ['a', 'b', 'c'],
    });
    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('OUTPUT_TOO_LARGE');
    expect(env.error?.hint).toMatch(/fewer names/);
  });

  it('refuses an empty filter and one past a hundred names', async () => {
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    for (const builtins of [[], Array.from({ length: 101 }, (_, i) => `b${i}`)]) {
      const env = await callTool(server, 'rego_capabilities', { current: true, builtins });
      expect(env.ok).toBe(false);
      expect(env.error?.code).toBe('INVALID_INPUT');
    }
  });
});

describe('authoring tools - common-error coverage', () => {
  it('rego_check returns INVALID_REGO with stderr fallback when stderr is not JSON', async () => {
    mockRun.mockResolvedValueOnce(spawnFailure(1, 'plain text error from check'));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_check', { source: 'broken' });
    expect(env.error?.code).toBe('INVALID_REGO');
  });

  it('rego_capabilities names the newest version known for one that is not', async () => {
    mockRun
      .mockResolvedValueOnce(spawnFailure(1))
      .mockResolvedValueOnce(spawnSuccess('v1.22.0\nv1.23.3\n'));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_capabilities', { version: '99.0' });
    expect(mockRun.mock.calls[0]![1].args).toEqual(['capabilities', '--version', 'v99.0.0']);
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(env.error?.hint).toContain('up to v1.23.3');
  });

  it('rego_capabilities returns UNKNOWN_ERROR when stdout is not parseable JSON', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess('garbage', ''));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_capabilities', { current: true });
    expect(env.error?.code).toBe('UNKNOWN_ERROR');
  });

  it('rego_parse_ast returns UNKNOWN_ERROR when opa parse stdout is unparseable', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess('also garbage'));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_parse_ast', { source: 'package x' });
    expect(env.error?.code).toBe('UNKNOWN_ERROR');
  });

  it('rego_inspect returns UNKNOWN_ERROR when opa inspect stdout is unparseable', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess('not json'));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_inspect', {
      target: fixturePath('policies', 'valid', 'rbac.rego'),
    });
    expect(env.error?.code).toBe('UNKNOWN_ERROR');
  });

  it('rego_deps returns UNKNOWN_ERROR when opa deps stdout is unparseable', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess('not json'));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_deps', {
      paths: [fixturePath('policies', 'valid', 'rbac.rego')],
      ref: 'data.x',
    });
    expect(env.error?.code).toBe('UNKNOWN_ERROR');
  });
});

describe('rego_deps', () => {
  it('returns base + virtual dep refs', async () => {
    mockRun.mockResolvedValueOnce(
      spawnSuccess(
        JSON.stringify({
          base: [
            [
              { type: 'var', value: 'input' },
              { type: 'string', value: 'user' },
            ],
            [
              { type: 'var', value: 'data' },
              { type: 'string', value: 'a-b' },
              { type: 'number', value: 0 },
            ],
          ],
          virtual: [
            [
              { type: 'var', value: 'data' },
              { type: 'string', value: 'rbac' },
            ],
          ],
        }),
      ),
    );
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool<{ base?: unknown[]; virtual?: unknown[] }>(server, 'rego_deps', {
      paths: [fixturePath('policies', 'valid', 'rbac.rego')],
      ref: 'data.rbac.allow',
    });
    expect(env.ok).toBe(true);
    expect(env.data?.base).toEqual(['input.user', 'data["a-b"][0]']);
    expect(env.data?.virtual).toEqual(['data.rbac']);
  });

  it('rejects paths outside allowed roots', async () => {
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_deps', {
      paths: ['/outside/x'],
      ref: 'data.x',
    });
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
  });

  it('maps non-zero exit to INVALID_REGO', async () => {
    mockRun.mockResolvedValueOnce(spawnFailure(1, 'compile error'));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_deps', {
      paths: [fixturePath('policies', 'valid', 'rbac.rego')],
      ref: 'data.rbac.allow',
    });
    expect(env.error?.code).toBe('INVALID_REGO');
    expect(env.error?.hint).toBeUndefined();
  });

  it('points a pre-1.0 policy at v0Compatible and rego_migrate_v1', async () => {
    mockRun.mockResolvedValueOnce(
      spawnFailure(1, 'legacy.rego:3: rego_parse_error: `if` keyword is required before rule body'),
    );
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_deps', {
      paths: [fixturePath('policies', 'valid', 'rbac.rego')],
      ref: 'data.rbac.allow',
    });
    expect(env.error?.code).toBe('INVALID_REGO');
    expect(env.error?.hint).toMatch(/rego_migrate_v1/);
  });
});

// ─── path-validation security tests ───────────────────────────────────────────
// These are adversarial: they verify that newly-validated parameters cannot be
// used to make tools read arbitrary files outside the allow-list.

describe('rego_check verdict', () => {
  it('keeps the verdict and counts what it drops when the errors exceed the response cap', async () => {
    const errors = Array.from({ length: 500 }, (_, i) => ({
      message: `undefined function lib.helper_${i}`,
      code: 'rego_type_error',
    }));
    mockRun.mockResolvedValueOnce(spawnFailure(1, JSON.stringify({ errors })));
    const server = makeServer();
    registerAuthoringTools(server, { ...baseConfig, maxResponseBytes: 5_000 });
    const env = await callTool<{ valid: boolean; errors: unknown[]; errorsOmitted?: number }>(
      server,
      'rego_check',
      { source: 'package x', maxErrors: 500 },
    );
    expect(env.data?.valid).toBe(false);
    expect(env.data!.errors.length).toBeGreaterThan(10);
    expect(env.data!.errors.length + env.data!.errorsOmitted!).toBe(500);
  });

  it('runs opa once when nothing in the policy can hold a schema ref', async () => {
    mockRun.mockResolvedValue(spawnSuccess(''));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    await callTool(server, 'rego_check', {
      source: '# METADATA\n# title: A policy\npackage x\n\nr := "a!\\d"\n',
    });
    expect(mockRun).toHaveBeenCalledTimes(1);
    expect(mockRun.mock.calls[0]![1].args).not.toContain('--capabilities');
  });
});

describe('rego_check -- capabilities and schemaDir path validation', () => {
  it('rejects capabilities outside allowed roots', async () => {
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_check', {
      source: 'package x',
      capabilities: '/etc/opa-capabilities.json',
    });
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
  });

  it('rejects schemaDir outside allowed roots', async () => {
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_check', {
      source: 'package x',
      schemaDir: '/etc/schemas',
    });
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
  });

  it('rejects a capabilities file that does not exist inside the allowed root', async () => {
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_check', {
      source: 'package x',
      capabilities: fixturePath('nonexistent-caps.json'),
    });
    expect(env.error?.code).toBe('PATH_NOT_FOUND');
  });

  it('accepts capabilities and schemaDir inside the allowed root and passes resolved paths to opa', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(''));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const capsFile = fixturePath('inputs', 'rbac.json');
    const schDir = fixturePath('inputs');
    const env = await callTool<{ valid: boolean }>(server, 'rego_check', {
      source: 'package x',
      capabilities: capsFile,
      schemaDir: schDir,
    });
    expect(env.ok).toBe(true);
    const args = mockRun.mock.calls[0]![1].args;
    expect(args).toContain('--capabilities');
    expect(args).toContain('--schema');
  });
});

describe('rego_lint -- configFile path validation', () => {
  it('rejects configFile outside allowed roots', async () => {
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_lint', {
      source: 'package x',
      configFile: '/etc/regal/config.yaml',
    });
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
  });

  it('rejects a configFile that does not exist inside the allowed root', async () => {
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_lint', {
      source: 'package x',
      configFile: fixturePath('nonexistent-config.yaml'),
    });
    expect(env.error?.code).toBe('PATH_NOT_FOUND');
  });
});

// ─── rego_check_schema ────────────────────────────────────────────────────────

describe('rego_check_schema', () => {
  // ── Happy path: inline schema + inline source ─────────────────────────────

  it('returns valid: true with empty errors when opa check exits 0', async () => {
    mockRun
      .mockResolvedValueOnce(spawnSuccess(''))
      .mockResolvedValueOnce(spawnFailure(1, 'undefined ref: input.q__no_such_field'));
    const server = makeServer();
    registerRegoCheckSchema(server, baseConfig);
    const env = await callTool<RegoCheckSchemaOutput>(server, 'rego_check_schema', {
      source: 'package x\nimport rego.v1\nallow if input.user == "admin"',
      inlineSchema: {
        $schema: 'http://json-schema.org/draft-07/schema#',
        type: 'object',
        properties: { user: { type: 'string' } },
      },
    });
    expect(env.ok).toBe(true);
    expect(env.data?.valid).toBe(true);
    expect(env.data?.errors).toEqual([]);
  });

  it('returns valid: false with errors when opa check reports schema violations', async () => {
    const schemaErrors = [
      {
        code: 'rego_type_error',
        message: 'undefined ref: input.foo',
        location: { file: 'policy.rego', row: 3, col: 5 },
      },
    ];
    mockRun.mockResolvedValueOnce(spawnFailure(1, JSON.stringify({ errors: schemaErrors })));
    const server = makeServer();
    registerRegoCheckSchema(server, baseConfig);
    const env = await callTool<RegoCheckSchemaOutput>(server, 'rego_check_schema', {
      source: 'package x\nimport rego.v1\nallow if input.foo == "bar"',
      inlineSchema: {
        type: 'object',
        properties: { user: { type: 'string' } },
      },
    });
    expect(env.ok).toBe(true);
    expect(env.data?.valid).toBe(false);
    expect(env.data?.errors).toHaveLength(1);
    expect(env.data?.errors[0]?.code).toBe('rego_type_error');
    expect(env.data?.errors[0]?.message).toContain('input.foo');
  });

  // ── Happy path: schema file path ──────────────────────────────────────────

  it('accepts a schemaPath inside allowed roots and passes --schema to opa', async () => {
    mockRun
      .mockResolvedValueOnce(spawnSuccess(''))
      .mockResolvedValueOnce(spawnFailure(1, 'undefined ref: input.q__no_such_field'));
    const server = makeServer();
    registerRegoCheckSchema(server, baseConfig);
    const schemaFile = fixturePath('inputs', 'rbac.json');
    const env = await callTool<RegoCheckSchemaOutput>(server, 'rego_check_schema', {
      source: 'package x',
      schemaPath: schemaFile,
    });
    expect(env.ok).toBe(true);
    expect(env.data?.valid).toBe(true);
    const args = mockRun.mock.calls[0]![1].args;
    expect(args).toContain('--schema');
  });

  // ── Happy path: file-based policy paths ───────────────────────────────────

  it('accepts policy paths instead of inline source', async () => {
    mockRun
      .mockResolvedValueOnce(spawnSuccess(''))
      .mockResolvedValueOnce(spawnFailure(1, 'undefined ref: input.q__no_such_field'));
    const server = makeServer();
    registerRegoCheckSchema(server, baseConfig);
    const env = await callTool<RegoCheckSchemaOutput>(server, 'rego_check_schema', {
      paths: [fixturePath('policies', 'valid', 'rbac.rego')],
      inlineSchema: { type: 'object', properties: { user: { type: 'string' } } },
    });
    expect(env.ok).toBe(true);
    expect(env.data?.valid).toBe(true);
  });

  // ── strict flag ───────────────────────────────────────────────────────────

  it('passes --strict to opa when strict: true', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(''));
    const server = makeServer();
    registerRegoCheckSchema(server, baseConfig);
    await callTool(server, 'rego_check_schema', {
      source: 'package x',
      inlineSchema: { type: 'object' },
      strict: true,
    });
    const args = mockRun.mock.calls[0]![1].args;
    expect(args).toContain('--strict');
  });

  it('does not pass --strict when strict is omitted', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(''));
    const server = makeServer();
    registerRegoCheckSchema(server, baseConfig);
    await callTool(server, 'rego_check_schema', {
      source: 'package x',
      inlineSchema: { type: 'object' },
    });
    const args = mockRun.mock.calls[0]![1].args;
    expect(args).not.toContain('--strict');
  });

  // ── Policy input validation ───────────────────────────────────────────────

  it('rejects calls without source or paths', async () => {
    const server = makeServer();
    registerRegoCheckSchema(server, baseConfig);
    const env = await callTool(server, 'rego_check_schema', {
      inlineSchema: { type: 'object' },
    });
    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(env.error?.message).toMatch(/source.*paths/i);
  });

  it('rejects calls with both source and paths', async () => {
    const server = makeServer();
    registerRegoCheckSchema(server, baseConfig);
    const env = await callTool(server, 'rego_check_schema', {
      source: 'package x',
      paths: [fixturePath('policies', 'valid', 'rbac.rego')],
      inlineSchema: { type: 'object' },
    });
    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('INVALID_INPUT');
  });

  // ── Schema input validation ───────────────────────────────────────────────

  it('rejects calls without inlineSchema or schemaPath', async () => {
    const server = makeServer();
    registerRegoCheckSchema(server, baseConfig);
    const env = await callTool(server, 'rego_check_schema', {
      source: 'package x',
    });
    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(env.error?.message).toMatch(/inlineSchema.*schemaPath/i);
  });

  it('rejects calls with both inlineSchema and schemaPath', async () => {
    const server = makeServer();
    registerRegoCheckSchema(server, baseConfig);
    const env = await callTool(server, 'rego_check_schema', {
      source: 'package x',
      inlineSchema: { type: 'object' },
      schemaPath: fixturePath('inputs', 'rbac.json'),
    });
    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('INVALID_INPUT');
  });

  // ── Path validation ───────────────────────────────────────────────────────

  it('rejects policy paths outside allowed roots', async () => {
    const server = makeServer();
    registerRegoCheckSchema(server, baseConfig);
    const env = await callTool(server, 'rego_check_schema', {
      paths: ['/outside/policy.rego'],
      inlineSchema: { type: 'object' },
    });
    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
  });

  it('rejects schemaPath outside allowed roots', async () => {
    const server = makeServer();
    registerRegoCheckSchema(server, baseConfig);
    const env = await callTool(server, 'rego_check_schema', {
      source: 'package x',
      schemaPath: '/etc/schemas/input.json',
    });
    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('PATH_NOT_ALLOWED');
  });

  it('rejects a schemaPath that does not exist inside the allowed root', async () => {
    const server = makeServer();
    registerRegoCheckSchema(server, baseConfig);
    const env = await callTool(server, 'rego_check_schema', {
      source: 'package x',
      schemaPath: fixturePath('nonexistent-schema.json'),
    });
    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('PATH_NOT_FOUND');
  });

  it('rejects a policy path that does not exist inside the allowed root', async () => {
    const server = makeServer();
    registerRegoCheckSchema(server, baseConfig);
    const env = await callTool(server, 'rego_check_schema', {
      paths: [fixturePath('policies', 'nonexistent.rego')],
      inlineSchema: { type: 'object' },
    });
    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('PATH_NOT_FOUND');
  });

  // ── Binary / subprocess error propagation ────────────────────────────────

  it('maps a missing opa binary to OPA_BINARY_NOT_FOUND', async () => {
    mockRun.mockResolvedValueOnce(spawnUnreachable());
    const server = makeServer();
    registerRegoCheckSchema(server, baseConfig);
    const env = await callTool(server, 'rego_check_schema', {
      source: 'package x',
      inlineSchema: { type: 'object' },
    });
    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('OPA_BINARY_NOT_FOUND');
    expect(env.error?.hint).toMatch(/OPA_BINARY/);
  });

  it('maps a subprocess timeout to TIMEOUT', async () => {
    mockRun.mockResolvedValueOnce(spawnTimedOut());
    const server = makeServer();
    registerRegoCheckSchema(server, baseConfig);
    const env = await callTool(server, 'rego_check_schema', {
      source: 'package x',
      inlineSchema: { type: 'object' },
    });
    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('TIMEOUT');
  });

  // ── Non-JSON stderr fallback ──────────────────────────────────────────────

  it('returns INVALID_REGO with details when opa exits non-zero but stderr is not JSON', async () => {
    mockRun.mockResolvedValueOnce(spawnFailure(1, 'opa: error: module compile failed'));
    const server = makeServer();
    registerRegoCheckSchema(server, baseConfig);
    const env = await callTool(server, 'rego_check_schema', {
      source: 'broken rego ###',
      inlineSchema: { type: 'object' },
    });
    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('INVALID_REGO');
    expect((env.error?.details as { stderr?: string } | undefined)?.stderr).toMatch(
      /module compile failed/,
    );
  });

  // ── Inline source: temp path sanitization ────────────────────────────────

  it('replaces temp file paths with <inline> in error locations when source is inline', async () => {
    const errors = [
      {
        code: 'rego_type_error',
        message: 'undefined ref: input.missing',
        location: {
          file: '/tmp/orygn-opa-mcp-abc123/input.rego',
          row: 3,
          col: 10,
        },
      },
    ];
    mockRun.mockResolvedValueOnce(spawnFailure(1, JSON.stringify({ errors })));
    const server = makeServer();
    registerRegoCheckSchema(server, baseConfig);
    const env = await callTool<RegoCheckSchemaOutput>(server, 'rego_check_schema', {
      source: 'package x\nimport rego.v1\nallow if input.missing == "x"',
      inlineSchema: { type: 'object', properties: { user: { type: 'string' } } },
    });
    expect(env.ok).toBe(true);
    expect(env.data?.valid).toBe(false);
    expect(env.data?.errors[0]?.location?.file).toBe('<inline>');
    expect(env.data?.errors[0]?.location?.row).toBe(3);
  });

  it('preserves on-disk file paths in error locations when paths are used', async () => {
    const errors = [
      {
        code: 'rego_type_error',
        message: 'undefined ref: input.missing',
        location: { file: '/abs/policies/policy.rego', row: 5, col: 3 },
      },
    ];
    mockRun.mockResolvedValueOnce(spawnFailure(1, JSON.stringify({ errors })));
    const server = makeServer();
    registerRegoCheckSchema(server, baseConfig);
    const env = await callTool<RegoCheckSchemaOutput>(server, 'rego_check_schema', {
      paths: [fixturePath('policies', 'valid', 'rbac.rego')],
      inlineSchema: { type: 'object', properties: { user: { type: 'string' } } },
    });
    expect(env.ok).toBe(true);
    expect(env.data?.valid).toBe(false);
    expect(env.data?.errors[0]?.location?.file).toBe('/abs/policies/policy.rego');
  });

  // ── Error records with no location field ─────────────────────────────────

  it('handles error records with no location field without throwing', async () => {
    const errors = [{ code: 'rego_type_error', message: 'undefined ref: input.x' }];
    mockRun.mockResolvedValueOnce(spawnFailure(1, JSON.stringify({ errors })));
    const server = makeServer();
    registerRegoCheckSchema(server, baseConfig);
    const env = await callTool<RegoCheckSchemaOutput>(server, 'rego_check_schema', {
      source: 'package x\nallow if input.x',
      inlineSchema: { type: 'object' },
    });
    expect(env.ok).toBe(true);
    expect(env.data?.valid).toBe(false);
    expect(env.data?.errors[0]?.code).toBe('rego_type_error');
  });

  // ── Inline schema is serialized and passed to OPA ─────────────────────────

  it('passes --schema flag to opa for inline schema', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(''));
    const server = makeServer();
    registerRegoCheckSchema(server, baseConfig);
    await callTool(server, 'rego_check_schema', {
      source: 'package x',
      inlineSchema: { type: 'object', properties: { action: { type: 'string' } } },
    });
    const args = mockRun.mock.calls[0]![1].args;
    expect(args).toContain('--schema');
    // The argument after --schema must be a path (the temp file), not the JSON itself
    const schemaIdx = args.indexOf('--schema');
    expect(schemaIdx).toBeGreaterThan(-1);
    const schemaArg = args[schemaIdx + 1];
    expect(typeof schemaArg).toBe('string');
    // It should be a file path containing our prefix, not raw JSON
    expect(schemaArg).toMatch(/orygn-schema-/);
    expect(schemaArg).toMatch(/schema\.json$/);
  });

  // ── Multiple errors in a single response ─────────────────────────────────

  it('surfaces all errors from opa output when multiple schema violations exist', async () => {
    const errors = [
      {
        code: 'rego_type_error',
        message: 'undefined ref: input.foo',
        location: { file: 'p.rego', row: 3, col: 5 },
      },
      {
        code: 'rego_type_error',
        message: 'undefined ref: input.bar',
        location: { file: 'p.rego', row: 4, col: 5 },
      },
    ];
    mockRun.mockResolvedValueOnce(spawnFailure(1, JSON.stringify({ errors })));
    const server = makeServer();
    registerRegoCheckSchema(server, baseConfig);
    const env = await callTool<RegoCheckSchemaOutput>(server, 'rego_check_schema', {
      source: 'package x\nallow if input.foo\nallow if input.bar',
      inlineSchema: { type: 'object', properties: { user: { type: 'string' } } },
    });
    expect(env.ok).toBe(true);
    expect(env.data?.valid).toBe(false);
    expect(env.data?.errors).toHaveLength(2);
    expect(env.data?.errors[1]?.message).toContain('input.bar');
  });

  // ── opa exits non-zero but errors array is empty ──────────────────────────

  it('returns valid: false with empty errors when opa stderr has empty errors array', async () => {
    mockRun.mockResolvedValueOnce(spawnFailure(1, JSON.stringify({ errors: [] })));
    const server = makeServer();
    registerRegoCheckSchema(server, baseConfig);
    const env = await callTool<RegoCheckSchemaOutput>(server, 'rego_check_schema', {
      source: 'package x',
      inlineSchema: { type: 'object' },
    });
    expect(env.ok).toBe(true);
    expect(env.data?.valid).toBe(false);
    expect(env.data?.errors).toEqual([]);
  });

  // ── opa exits non-zero but errors key is absent from stderr JSON ──────────

  it('returns valid: false with empty errors when opa stderr JSON has no errors key', async () => {
    // Defensive: OPA could theoretically emit a JSON object without an 'errors' key.
    // The handler must not crash and must default to empty errors array.
    mockRun.mockResolvedValueOnce(spawnFailure(1, JSON.stringify({ warnings: ['something'] })));
    const server = makeServer();
    registerRegoCheckSchema(server, baseConfig);
    const env = await callTool<RegoCheckSchemaOutput>(server, 'rego_check_schema', {
      source: 'package x',
      inlineSchema: { type: 'object' },
    });
    expect(env.ok).toBe(true);
    expect(env.data?.valid).toBe(false);
    expect(env.data?.errors).toEqual([]);
  });
});

describe('rego_check_schema with a schema that lets unknown fields through', () => {
  it('asks opa about a field no schema names, against the same schema, and warns when it passes', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess('')).mockResolvedValueOnce(spawnSuccess(''));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_check_schema', {
      source: 'package x\n\nimport rego.v1\n\nallow if input.a == 1\n',
      inlineSchema: { type: 'object' },
    });
    expect(env.ok).toBe(true);
    expect(env.warnings?.[0]).toMatch(/lets through `input` fields it does not name/);
    const [check, probe] = mockRun.mock.calls.map((c) => c[1].args);
    const schemaOf = (args: string[]) => args[args.indexOf('--schema') + 1];
    expect(schemaOf(probe!)).toBe(schemaOf(check!));
  });

  it('does not warn when opa rejects the unknown field', async () => {
    mockRun
      .mockResolvedValueOnce(spawnSuccess(''))
      .mockResolvedValueOnce(spawnFailure(1, 'undefined ref: input.q__no_such_field'));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_check_schema', {
      source: 'package x\n\nimport rego.v1\n\nallow if input.a == 1\n',
      inlineSchema: { type: 'object', properties: { a: { type: 'number' } } },
    });
    expect(env.warnings).toBeUndefined();
  });
});

describe('rego_check_schema with a directory as schemaPath', () => {
  it('accepts it when the policy carries schemas annotations, and passes it to opa', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(''));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool<{ valid?: boolean }>(server, 'rego_check_schema', {
      source:
        '# METADATA\n# schemas:\n#   - input: schema.input\npackage x\n\nimport rego.v1\n\nallow if input.a == 1\n',
      schemaPath: fixturePath('inputs'),
    });
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    expect(env.data?.valid).toBe(true);
    const args = mockRun.mock.calls[0]![1].args;
    expect(args).toContain('--schema');
    expect(args[args.indexOf('--schema') + 1]).toBe(fixturePath('inputs'));
  });

  it('refuses it when the policy carries none, before running opa, since nothing would be checked', async () => {
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_check_schema', {
      source: 'package x\n\nimport rego.v1\n\nallow if input.a == 1\n',
      schemaPath: fixturePath('inputs'),
    });
    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(env.error?.hint).toMatch(/inlineSchema/);
    expect(env.error?.hint).toMatch(/schemas:/);
    expect(mockRun).not.toHaveBeenCalled();
  });

  it('asks opa whether the policies under paths carry the annotation, and refuses when none does', async () => {
    // opa inspect --annotations reports none.
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify({ annotations: [] })));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_check_schema', {
      paths: [fixturePath('policies', 'valid')],
      schemaPath: fixturePath('inputs'),
    });
    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(mockRun).toHaveBeenCalledTimes(1);
    expect(mockRun.mock.calls[0]![1].args).toContain('inspect');
  });

  it('passes the directory to opa check when opa inspect finds the annotation under paths', async () => {
    const annotated = {
      annotations: [
        {
          path: [{ type: 'var', value: 'data' }],
          annotations: {
            scope: 'package',
            schemas: [
              {
                path: [{ type: 'var', value: 'input' }],
                schema: [{ type: 'var', value: 'schema' }],
              },
            ],
          },
        },
      ],
    };
    mockRun
      .mockResolvedValueOnce(spawnSuccess(JSON.stringify(annotated)))
      .mockResolvedValueOnce(spawnSuccess(''));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool<{ valid?: boolean }>(server, 'rego_check_schema', {
      paths: [fixturePath('policies', 'valid')],
      schemaPath: fixturePath('inputs'),
    });
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    expect(env.data?.valid).toBe(true);
    const args = mockRun.mock.calls[1]![1].args;
    expect(args).toContain('--schema');
  });

  it('leaves a policy opa cannot load for opa check to report, not as carrying no annotation', async () => {
    const parseError = JSON.stringify({
      errors: [
        {
          message: '`if` keyword is required before rule body',
          code: 'rego_parse_error',
          location: { file: 'legacy.rego', row: 5, col: 1 },
        },
      ],
    });
    mockRun
      .mockResolvedValueOnce(
        spawnFailure(
          1,
          'error: 1 error occurred: legacy.rego:5: rego_parse_error: `if` keyword is required before rule body',
        ),
      )
      .mockResolvedValueOnce(spawnFailure(1, parseError));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool<{ valid?: boolean; errors?: Array<{ code?: string }> }>(
      server,
      'rego_check_schema',
      { paths: [fixturePath('policies', 'valid')], schemaPath: fixturePath('inputs') },
    );
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    expect(env.data?.valid).toBe(false);
    expect(env.data?.errors?.[0]?.code).toBe('rego_parse_error');
    expect(mockRun.mock.calls[1]![1].args).toContain('check');
  });

  it('refuses when opa cannot read the annotations for another reason, since check would pass without them', async () => {
    mockRun.mockResolvedValueOnce(
      spawnFailure(1, "error: manifest roots [other] do not permit 'package p'"),
    );
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_check_schema', {
      paths: [fixturePath('policies', 'valid')],
      schemaPath: fixturePath('inputs'),
    });
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(env.error?.message).toMatch(/manifest roots/);
    expect(mockRun).toHaveBeenCalledTimes(1);
  });

  it('does not ask opa inspect about a data file, which carries no annotations', async () => {
    mockRun.mockResolvedValueOnce(spawnSuccess(JSON.stringify({ annotations: [] })));
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_check_schema', {
      paths: [fixturePath('policies', 'valid'), fixturePath('inputs', 'rbac.json')],
      schemaPath: fixturePath('inputs'),
    });
    expect(env.error?.code).toBe('INVALID_INPUT');
    expect(env.error?.message).toMatch(/carries none/);
    expect(mockRun).toHaveBeenCalledTimes(1);
  });

  it('reports a missing opa from the inspect step by its code', async () => {
    mockRun.mockResolvedValueOnce(spawnUnreachable());
    const server = makeServer();
    registerAuthoringTools(server, baseConfig);
    const env = await callTool(server, 'rego_check_schema', {
      paths: [fixturePath('policies', 'valid')],
      schemaPath: fixturePath('inputs'),
    });
    expect(env.ok).toBe(false);
    expect(env.error?.code).toBe('OPA_BINARY_NOT_FOUND');
  });
});
