import { parseExactJson } from '../../../src/lib/json-numbers.js';
import { tmpdir } from 'node:os';
import { describe, expect, it } from 'vitest';

import {
  inputParseFailure,
  lastJsonObject,
  mapSubprocessFailure,
  missingBinaryHint,
  notWritableFailure,
  sanitizeInlinePath,
  sanitizeInlinePathsDeep,
  sanitizeInlineText,
} from '../../../src/lib/tool-helpers.js';

describe('mapSubprocessFailure', () => {
  const base = { stdout: '', stderr: '', aborted: false, durationMs: 12 };

  it('reports a timed-out process as TIMEOUT, not a missing binary', () => {
    // A killed process reports a null exit code, so checking exitCode first
    // would misreport a slow command (e.g. `opa bench`) as OPA_BINARY_NOT_FOUND
    // and send the user chasing an install problem that does not exist.
    const env = mapSubprocessFailure({ ...base, exitCode: null, timedOut: true }, 'opa');
    expect(env?.error?.code).toBe('TIMEOUT');
  });

  it('still reports a genuine spawn failure as the binary-not-found code', () => {
    const env = mapSubprocessFailure(
      { ...base, exitCode: null, timedOut: false, stderr: 'spawn ENOENT' },
      'opa',
    );
    expect(env?.error?.code).toBe('OPA_BINARY_NOT_FOUND');
  });

  it('maps regal and conftest spawn failures to their own codes', () => {
    expect(
      mapSubprocessFailure({ ...base, exitCode: null, timedOut: false }, 'regal')?.error?.code,
    ).toBe('REGAL_NOT_FOUND');
    expect(
      mapSubprocessFailure({ ...base, exitCode: null, timedOut: false }, 'conftest')?.error?.code,
    ).toBe('CONFTEST_NOT_FOUND');
  });

  it('reports a child killed from outside as SUBPROCESS_KILLED, not a missing binary', () => {
    const env = mapSubprocessFailure(
      { ...base, exitCode: null, timedOut: false, signal: 'SIGKILL' },
      'opa',
    );
    expect(env?.error?.code).toBe('SUBPROCESS_KILLED');
    expect(env?.error?.message).toContain('SIGKILL');
    expect(env?.error?.details).toMatchObject({ signal: 'SIGKILL' });
  });

  it("keeps the server's own kills on their own codes although they carry a signal", () => {
    expect(
      mapSubprocessFailure({ ...base, exitCode: null, timedOut: true, signal: 'SIGTERM' }, 'opa')
        ?.error?.code,
    ).toBe('TIMEOUT');
    expect(
      mapSubprocessFailure(
        { ...base, exitCode: null, timedOut: false, outputTruncated: true, signal: 'SIGTERM' },
        'opa',
      )?.error?.code,
    ).toBe('OUTPUT_TOO_LARGE');
  });

  it('prefers CANCELLED over both when the client aborted', () => {
    const env = mapSubprocessFailure(
      { ...base, exitCode: null, timedOut: true, aborted: true },
      'opa',
    );
    expect(env?.error?.code).toBe('CANCELLED');
  });

  it('returns undefined for a normally-exited process', () => {
    expect(mapSubprocessFailure({ ...base, exitCode: 0, timedOut: false }, 'opa')).toBeUndefined();
    expect(mapSubprocessFailure({ ...base, exitCode: 1, timedOut: false }, 'opa')).toBeUndefined();
  });
});

describe('sanitizeInlinePath', () => {
  it('rewrites a temp inline-source path to <inline> (Windows and POSIX)', () => {
    expect(
      sanitizeInlinePath('C:\\Users\\x\\AppData\\Local\\Temp\\orygn-opa-mcp-AbC123\\input.rego'),
    ).toBe('<inline>');
    expect(sanitizeInlinePath('/tmp/orygn-opa-mcp-AbC123/input.rego')).toBe('<inline>');
    expect(sanitizeInlinePath('/tmp/orygn-regal-mcp-Z9/input.rego')).toBe('<inline>');
  });

  it('leaves a real user file path untouched', () => {
    expect(sanitizeInlinePath('/home/user/policies/authz.rego')).toBe(
      '/home/user/policies/authz.rego',
    );
  });
});

describe('sanitizeInlinePathsDeep', () => {
  const temp = '/tmp/orygn-opa-mcp-Xy9/input.rego';

  it('rewrites temp paths in nested string values (trace shape)', () => {
    const trace = [{ Op: 'Enter', Location: { file: temp, row: 3 } }];
    expect(sanitizeInlinePathsDeep(trace)).toEqual([
      { Op: 'Enter', Location: { file: '<inline>', row: 3 } },
    ]);
  });

  it('rewrites temp paths used as object keys (coverage shape)', () => {
    const coverage = { files: { [temp]: { covered: [{ start: { row: 1 } }] } } };
    expect(sanitizeInlinePathsDeep(coverage)).toEqual({
      files: { '<inline>': { covered: [{ start: { row: 1 } }] } },
    });
  });

  it('leaves real paths and non-string scalars untouched', () => {
    const input = { file: '/etc/policies/p.rego', n: 5, flag: true, nothing: null, list: ['a'] };
    expect(sanitizeInlinePathsDeep(input)).toEqual(input);
  });

  it('leaves a number kept as text whole', () => {
    const json = '{"ids":[9007199254740993]}';
    expect(JSON.stringify(sanitizeInlinePathsDeep(parseExactJson(json)))).toBe(json);
  });
});

describe('sanitizeInlineText', () => {
  const sep = String.fromCharCode(92);
  const win = (...parts: string[]): string => parts.join(sep);

  it('replaces the temp path inside a diagnostic line, on either separator', () => {
    expect(
      sanitizeInlineText('1 error occurred: /tmp/orygn-opa-mcp-xyz789/input.rego:3: bad'),
    ).toBe('1 error occurred: <inline>:3: bad');
    const p = win(
      'C:',
      'Users',
      'op',
      'AppData',
      'Local',
      'Temp',
      'orygn-regal-mcp-ab12',
      'input.rego',
    );
    expect(sanitizeInlineText(`${p}:1:1 x`)).toBe('<inline>:1:1 x');
  });

  it('replaces the whole path when a directory on it holds a space', () => {
    // A Windows temp directory sits under the user's profile.
    const p = win(
      'C:',
      'Users',
      'Daniel Okwor',
      'AppData',
      'Local',
      'Temp',
      'orygn-opa-mcp-ab12',
      'input.rego',
    );
    expect(sanitizeInlineText(`1 error occurred: ${p}:3:5: rego_parse_error`)).toBe(
      '1 error occurred: <inline>:3:5: rego_parse_error',
    );
    expect(sanitizeInlineText('at /Users/a b/Library/Caches/orygn-opa-mcp-q/input.rego:1')).toBe(
      'at <inline>:1',
    );
  });

  it('keeps the text around a path that is the whole of a string', () => {
    expect(sanitizeInlineText('error: could not open /tmp/orygn-opa-mcp-x1/input.rego')).toBe(
      'error: could not open <inline>',
    );
  });

  it('leaves other paths alone', () => {
    expect(sanitizeInlineText('/srv/policies/input.rego:3: bad')).toBe(
      '/srv/policies/input.rego:3: bad',
    );
  });
});

describe('sanitizeInlineText, the spellings a diagnostic can carry', () => {
  const sep = String.fromCharCode(92);
  const win = (...parts: string[]): string => parts.join(sep);
  const temp = win('C:', 'Users', 'Daniel Okwor', 'AppData', 'Local', 'Temp');

  it('replaces a JSON-encoded path, where every backslash is doubled', () => {
    const p = win(
      'C:',
      'Users',
      'op',
      'AppData',
      'Local',
      'Temp',
      'orygn-opa-mcp-ab12',
      'input.rego',
    );
    const encoded = JSON.stringify({ location: { file: p, row: 3 } });
    expect(sanitizeInlineText(encoded)).toBe('{"location":{"file":"<inline>","row":3}}');
  });

  it('replaces the schema and bundle-verify temp files as well', () => {
    expect(
      sanitizeInlineText(`schema error at ${win(temp, 'orygn-schema-x1', 'schema.json')}:1`),
    ).toBe('schema error at <inline>:1');
    expect(
      sanitizeInlineText('cannot open /tmp/orygn-opa-mcp-verify-q/verified.tar.gz for reading'),
    ).toBe('cannot open <inline> for reading');
  });

  it('replaces a UNC path whole and a relative spelling', () => {
    expect(
      sanitizeInlineText(win('', '', 'srv', 'tmp', 'orygn-opa-mcp-z', 'input.rego') + ':1'),
    ).toBe('<inline>:1');
    expect(sanitizeInlineText('in orygn-opa-mcp-z/input.rego:2')).toBe('in <inline>:2');
  });

  it('keeps distinct keys distinct in sanitizeInlinePathsDeep', () => {
    const p = '/tmp/orygn-opa-mcp-a/input.rego';
    const out = sanitizeInlinePathsDeep({
      [p]: 1,
      [`1 error occurred: ${p}`]: 2,
      [win(temp, 'orygn-opa-mcp-a', 'input.rego')]: 3,
    }) as Record<string, number>;
    expect(Object.keys(out).sort()).toEqual(['1 error occurred: <inline>', '<inline>'].sort());
    expect(out['1 error occurred: <inline>']).toBe(2);
  });

  it("keeps the prose and the caller's own path around a slash path", () => {
    expect(
      sanitizeInlineText('loading /policies/a.rego failed at /tmp/orygn-opa-mcp-a/input.rego:3'),
    ).toBe('loading /policies/a.rego failed at <inline>:3');
    // A profile directory with a space is still taken whole on a backslash
    // path, under a drive letter, and in its JSON-encoded form.
    const p = win(
      'C:',
      'Users',
      'Daniel Okwor',
      'AppData',
      'Local',
      'Temp',
      'orygn-opa-mcp-a',
      'input.rego',
    );
    expect(sanitizeInlineText(`x ${p}:1`)).toBe('x <inline>:1');
    expect(sanitizeInlineText(JSON.stringify({ file: p }))).toBe('{"file":"<inline>"}');
    expect(
      sanitizeInlineText('x C:/Users/Daniel Okwor/AppData/Local/Temp/orygn-opa-mcp-a/input.rego:1'),
    ).toBe('x <inline>:1');
  });

  it('does not take the last letter of a word for a drive', () => {
    expect(
      sanitizeInlineText(`see abc:${win('', 'Users', 'op', 'orygn-opa-mcp-a', 'input.rego')}:1`),
    ).toBe('see abc:<inline>:1');
    expect(sanitizeInlineText('at file:///tmp/orygn-opa-mcp-a/input.rego:1')).toBe(
      'at file:<inline>:1',
    );
  });

  it('is linear on a long line of markers that never complete', () => {
    const line = 'orygn-opa-mcp-aaaaaaaaaaaaaaaaaaaa '.repeat(30_000);
    const started = performance.now();
    expect(sanitizeInlineText(line)).toBe(line);
    expect(performance.now() - started).toBeLessThan(300);
  });

  it('is linear on a long line of separators', () => {
    const line = '/a'.repeat(200_000) + ' orygn-';
    const started = performance.now();
    expect(sanitizeInlineText(line)).toBe(line);
    expect(performance.now() - started).toBeLessThan(200);
    const withPath = '/a'.repeat(200_000) + '/orygn-opa-mcp-q/input.rego';
    const again = performance.now();
    expect(sanitizeInlineText(withPath)).toBe('<inline>');
    expect(performance.now() - again).toBeLessThan(200);
  });
});

describe('lastJsonObject', () => {
  it('returns the last accepted object and skips braces in trace text', () => {
    const text = 'with input as {"x": false}\n{"coverage": 60, "files": {}}\n{"other": 1}';
    expect(lastJsonObject(text)).toEqual({ other: 1 });
    expect(
      lastJsonObject(text, (v) => typeof (v as { coverage?: unknown }).coverage === 'number'),
    ).toEqual({ coverage: 60, files: {} });
  });

  it('is not put out of step by a stray closing brace', () => {
    expect(lastJsonObject('} junk {"a": 1}')).toEqual({ a: 1 });
  });
});

describe("sanitizeInlineText, the exact pass for the server's own temp root", () => {
  const sep = String.fromCharCode(92);
  const win = (...parts: string[]): string => parts.join(sep);

  it('replaces the whole path even where a root component starts or ends with whitespace', () => {
    // The walk has to read such a component as prose; the exact pass knows
    // the root and needs no guess.
    const root = win('C:', 'Users', 'Daniel Okwor ', 'AppData', 'Local', 'Temp');
    const path = win(root, 'orygn-opa-mcp-ab12', 'input.rego');
    expect(sanitizeInlineText(`1 error occurred: ${path}:3: bad`, [root])).toBe(
      '1 error occurred: <inline>:3: bad',
    );
    const nix = '/home/ dan/tmp';
    expect(sanitizeInlineText(`x ${nix}/orygn-regal-mcp-q/input.rego:1`, [nix])).toBe(
      'x <inline>:1',
    );
  });

  it('covers the JSON-encoded, forward-slash and drive-stripped spellings of the root', () => {
    const root = win('C:', 'Users', 'op', 'Temp');
    const tail = win('orygn-opa-mcp-ab12', 'input.rego');
    const raw = win(root, tail);
    expect(sanitizeInlineText(JSON.stringify({ file: raw }), [root])).toBe('{"file":"<inline>"}');
    expect(sanitizeInlineText('C:/Users/op/Temp/orygn-opa-mcp-ab12/input.rego:1', [root])).toBe(
      '<inline>:1',
    );
    expect(sanitizeInlineText(win('', 'Users', 'op', 'Temp', tail) + ':2', [root])).toBe(
      '<inline>:2',
    );
  });

  it('does not match the root inside a longer path, as a Linux /tmp would sit inside a UNC path', () => {
    const roots = ['/tmp'];
    expect(
      sanitizeInlineText(win('', '', 'srv', 'tmp', 'orygn-opa-mcp-z', 'input.rego') + ':1', roots),
    ).toBe('<inline>:1');
    expect(sanitizeInlineText('at file:///tmp/orygn-opa-mcp-a/input.rego:1', roots)).toBe(
      'at file:<inline>:1',
    );
    expect(sanitizeInlineText('see /tmp/orygn-opa-mcp-a/input.rego', roots)).toBe('see <inline>');
    expect(sanitizeInlineText('{"f":"/tmp/orygn-opa-mcp-a/input.rego"}', roots)).toBe(
      '{"f":"<inline>"}',
    );
  });

  it('still falls back to the walk for a path under some other root', () => {
    expect(
      sanitizeInlineText('at /var/folders/xx/T/orygn-opa-mcp-q/input.rego:1', ['/nowhere']),
    ).toBe('at <inline>:1');
  });

  it('uses the real temp root when none is given', () => {
    const path = `${tmpdir()}${sep}orygn-opa-mcp-zz${sep}input.rego`;
    expect(sanitizeInlineText(`opened ${path}`)).toBe('opened <inline>');
  });
});

describe('missingBinaryHint', () => {
  it('names the environment variable for a plain install', () => {
    expect(missingBinaryHint('opa', undefined)).toBe(
      'Install OPA (https://www.openpolicyagent.org/docs/latest/) or set OPA_BINARY to the absolute path of the binary.',
    );
    expect(missingBinaryHint('conftest', 'docker')).toContain('CONFTEST_BINARY');
  });

  it('names the extension setting, and says the extension has no OPA of its own', () => {
    const opa = missingBinaryHint('opa', 'mcpb');
    expect(opa).toContain('does not include OPA');
    expect(opa).toContain('OPA Binary Path');
    expect(opa).not.toContain('OPA_BINARY');
    expect(missingBinaryHint('regal', 'mcpb')).toContain('Regal Binary Path');
    expect(missingBinaryHint('conftest', 'mcpb')).toContain('Conftest Binary Path');
  });

  it('in the plugin, says which platforms bring OPA', () => {
    expect(missingBinaryHint('opa', 'plugin')).toContain('Windows x64, macOS and Linux');
    expect(missingBinaryHint('opa', 'plugin')).toContain('OPA_BINARY');
    expect(missingBinaryHint('regal', 'plugin')).toContain('REGAL_BINARY');
  });

  it('is what a missing binary reports', () => {
    const env = mapSubprocessFailure(
      { stdout: '', stderr: '', aborted: false, durationMs: 1, exitCode: null, timedOut: false },
      'opa',
    );
    expect(env?.error?.code).toBe('OPA_BINARY_NOT_FOUND');
    expect(env?.error?.hint).toBe(missingBinaryHint('opa'));
  });
});

describe('notWritableFailure', () => {
  // What opa fmt --write printed in a folder Docker's MCP gateway mounted read-only.
  const readOnly = 'failed to open file for writing: open /policies/a.rego: read-only file system';

  it('reports a read-only or unwritable target as PATH_NOT_WRITABLE', () => {
    for (const output of [readOnly, 'open out.tar.gz: permission denied', 'Error: EROFS: x']) {
      const env = notWritableFailure(`some line\n${output}\n`, undefined);
      expect(env?.error?.code, output).toBe('PATH_NOT_WRITABLE');
      expect((env?.error?.details as { error: string }).error, output).toBe(output);
    }
  });

  it("in the Docker image, names the gateway's writable-folder setting", () => {
    expect(notWritableFailure(readOnly, 'docker')?.error?.hint).toContain(
      'MCP_GATEWAY_DOCKER_BIND_ALLOW_WRITABLE_PATHS',
    );
    expect(notWritableFailure(readOnly, undefined)?.error?.hint).not.toContain('MCP_GATEWAY');
  });

  it('leaves any other failure to the caller', () => {
    expect(notWritableFailure('rego_parse_error: unexpected eof', 'docker')).toBeUndefined();
    expect(notWritableFailure('', undefined)).toBeUndefined();
  });
});

describe('inputParseFailure', () => {
  // OPA 1.23.0's words for an input file it cannot read, on stderr for
  // `opa eval` and inside the `errors` array for `opa bench`.
  it('turns OPA input parse errors into INVALID_INPUT, wherever OPA put them', () => {
    const text = "unable to parse input: yaml: line 1: did not find expected ',' or '}'";
    const fromStderr = inputParseFailure(text);
    expect(fromStderr?.error?.code).toBe('INVALID_INPUT');
    expect(fromStderr?.error?.message).toContain('line 1');
    const fromErrors = inputParseFailure('', [{ message: text }]);
    expect(fromErrors?.error?.code).toBe('INVALID_INPUT');
  });

  it('leaves any other failure alone', () => {
    expect(inputParseFailure('rego_parse_error: unexpected eof', '')).toBeUndefined();
    expect(inputParseFailure(undefined)).toBeUndefined();
  });
});
