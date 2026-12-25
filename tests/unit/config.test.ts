/**
 * Tests for the env-var loader.
 *
 * loadConfig() is the single entry point that turns operator-supplied
 * environment variables into a typed Config object. Bugs here are
 * silent - the server boots with subtly wrong settings - so this
 * surface deserves explicit coverage of every branch the parser walks.
 */
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { isBinarySpec, loadConfig } from '../../src/config.js';

// An absolute binary path for the platform the test runs on: a POSIX
// path is root-relative on Windows and refused there.
const absBin = (name: string): string =>
  process.platform === 'win32' ? `C:/tools/${name}` : `/usr/local/bin/${name}`;

// loadConfig() runs the configured binary name through resolve-binary, whose
// result depends on the environment (opa on PATH, a bundled package installed).
// These tests cover env-var parsing, so stub the resolver to an identity
// function; resolve-binary.test.ts exercises the resolution itself.
vi.mock('../../src/lib/resolve-binary.js', () => ({
  resolveBinary: (_bin: string, configured: string) => configured,
}));

// Every variable loadConfig reads. A name missing here stays set from the
// developer's own shell and changes the config under test: CONFTEST_BINARY
// was absent, so `npm test` failed for anyone who had it exported.
const ENV_KEYS = [
  'OPA_URL',
  'OPA_TOKEN',
  'OPA_BINARY',
  'REGAL_BINARY',
  'CONFTEST_BINARY',
  'OPA_MCP_TIMEOUT_MS',
  'OPA_MCP_HTTP_TIMEOUT_MS',
  'OPA_MCP_ALLOWED_PATHS',
  'OPA_MCP_LOG_FILE',
  'OPA_MCP_LOG_LEVEL',
  'OPA_MCP_MAX_RESPONSE_BYTES',
  'OPA_MCP_MAX_SUBPROCESS_BYTES',
  'OPA_MCP_NO_CLIENT_ROOTS',
  'OPA_MCP_NO_NOTICES',
  'OPA_MCP_ISOLATE_POLICIES',
  'OPA_MCP_TOOLSETS',
] as const;

let originalEnv: Record<string, string | undefined>;

beforeEach(() => {
  originalEnv = {};
  for (const key of ENV_KEYS) {
    originalEnv[key] = process.env[key];
    delete process.env[key];
  }
});

afterEach(() => {
  for (const key of ENV_KEYS) {
    if (originalEnv[key] === undefined) {
      delete process.env[key];
    } else {
      process.env[key] = originalEnv[key];
    }
  }
  vi.restoreAllMocks();
});

describe('loadConfig - defaults', () => {
  it('produces sensible defaults when no env vars are set', () => {
    const config = loadConfig();
    expect(config.opaUrl).toBe('http://localhost:8181');
    expect(config.opaBinary).toBe('opa');
    expect(config.regalBinary).toBe('regal');
    expect(config.subprocessTimeoutMs).toBe(30_000);
    expect(config.httpTimeoutMs).toBe(15_000);
    expect(config.maxResponseBytes).toBe(100_000);
    expect(config.logLevel).toBe('info');
    expect(config.logFile).toBe(join(tmpdir(), 'orygn-opa-mcp.log'));
  });

  it('defaults allowedPaths to an empty array (fail-secure)', () => {
    const config = loadConfig();
    expect(config.allowedPaths).toEqual([]);
  });

  it('defaults opaToken to undefined (no auth)', () => {
    const config = loadConfig();
    expect(config.opaToken).toBeUndefined();
  });
});

describe('loadConfig - env var overrides', () => {
  it('reads OPA_URL and validates it as a URL', () => {
    process.env['OPA_URL'] = 'https://opa.prod.example.com:443';
    expect(loadConfig().opaUrl).toBe('https://opa.prod.example.com:443');
  });

  it('reads OPA_BINARY and REGAL_BINARY paths verbatim', () => {
    process.env['OPA_BINARY'] = absBin('opa-custom');
    process.env['REGAL_BINARY'] = absBin('regal');
    const config = loadConfig();
    expect(config.opaBinary).toBe(absBin('opa-custom'));
    expect(config.regalBinary).toBe(absBin('regal'));
  });

  it('reads OPA_TOKEN and surfaces it on the config', () => {
    process.env['OPA_TOKEN'] = 'bearer-token-value';
    expect(loadConfig().opaToken).toBe('bearer-token-value');
  });

  it('coerces numeric env vars from strings', () => {
    process.env['OPA_MCP_TIMEOUT_MS'] = '5000';
    process.env['OPA_MCP_HTTP_TIMEOUT_MS'] = '2000';
    process.env['OPA_MCP_MAX_RESPONSE_BYTES'] = '256000';
    const config = loadConfig();
    expect(config.subprocessTimeoutMs).toBe(5000);
    expect(config.httpTimeoutMs).toBe(2000);
    expect(config.maxResponseBytes).toBe(256_000);
  });

  it('reads log level enum values', () => {
    for (const level of ['debug', 'info', 'warn', 'error'] as const) {
      process.env['OPA_MCP_LOG_LEVEL'] = level;
      expect(loadConfig().logLevel).toBe(level);
    }
  });

  it('reads OPA_MCP_LOG_FILE path verbatim', () => {
    process.env['OPA_MCP_LOG_FILE'] = '/var/log/orygn-opa-mcp.log';
    expect(loadConfig().logFile).toBe('/var/log/orygn-opa-mcp.log');
  });
});

describe('loadConfig - OPA_MCP_ALLOWED_PATHS parsing', () => {
  it('parses comma-separated paths', () => {
    process.env['OPA_MCP_ALLOWED_PATHS'] = '/a,/b,/c';
    expect(loadConfig().allowedPaths).toEqual(['/a', '/b', '/c']);
  });

  it('parses semicolon-separated paths', () => {
    process.env['OPA_MCP_ALLOWED_PATHS'] = '/a;/b;/c';
    expect(loadConfig().allowedPaths).toEqual(['/a', '/b', '/c']);
  });

  it('handles a mix of commas and semicolons', () => {
    process.env['OPA_MCP_ALLOWED_PATHS'] = '/a,/b;/c,/d';
    expect(loadConfig().allowedPaths).toEqual(['/a', '/b', '/c', '/d']);
  });

  it('trims whitespace around each entry', () => {
    process.env['OPA_MCP_ALLOWED_PATHS'] = ' /a , /b , /c ';
    expect(loadConfig().allowedPaths).toEqual(['/a', '/b', '/c']);
  });

  it('takes the quotes off an entry copied with them', () => {
    const spaced = process.platform === 'win32' ? 'C:\\My Policies' : '/my policies';
    process.env['OPA_MCP_ALLOWED_PATHS'] = `"${spaced}", '/b' ,"/c d"`;
    expect(loadConfig().allowedPaths).toEqual([spaced, '/b', '/c d']);
  });

  it('takes off quotes added twice over', () => {
    process.env['OPA_MCP_ALLOWED_PATHS'] = `"'/a'",'"/b"'`;
    expect(loadConfig().allowedPaths).toEqual(['/a', '/b']);
  });

  it('names an entry whose quotes do not pair up', () => {
    process.env['OPA_MCP_ALLOWED_PATHS'] = `"/a',/b`;
    vi.spyOn(process, 'exit').mockImplementation(((_code?: number) => {
      throw new Error('process.exit called');
    }) as never);
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    expect(() => loadConfig()).toThrow('process.exit called');
    expect(errorSpy).toHaveBeenCalledWith(expect.stringContaining('its quotes do not pair up'));
  });

  it('keeps a separator inside quotes as part of the path', () => {
    const named = process.platform === 'win32' ? 'C:\\Smith, John\\pol' : '/smith, john/pol';
    process.env['OPA_MCP_ALLOWED_PATHS'] = `"${named}";/b`;
    expect(loadConfig().allowedPaths).toEqual([named, '/b']);
  });

  it('reads an apostrophe inside a name as a letter', () => {
    process.env['OPA_MCP_ALLOWED_PATHS'] = "/home/o'brien/p,/b";
    expect(loadConfig().allowedPaths).toEqual(["/home/o'brien/p", '/b']);
  });

  it('does not blame quotes for a relative entry with an apostrophe inside', () => {
    process.env['OPA_MCP_ALLOWED_PATHS'] = "rel/o'b";
    vi.spyOn(process, 'exit').mockImplementation(((_code?: number) => {
      throw new Error('process.exit called');
    }) as never);
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    expect(() => loadConfig()).toThrow('process.exit called');
    const printed = errorSpy.mock.calls.map((c) => String(c[0])).join('\n');
    expect(printed).toContain(`"rel/o'b" must be an absolute path`);
    expect(printed).not.toContain('quotes');
  });

  it('names a relative entry in the list', () => {
    process.env['OPA_MCP_ALLOWED_PATHS'] = `${process.platform === 'win32' ? 'C:/a' : '/a'},rel/b`;
    vi.spyOn(process, 'exit').mockImplementation(((_code?: number) => {
      throw new Error('process.exit called');
    }) as never);
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    expect(() => loadConfig()).toThrow('process.exit called');
    expect(errorSpy).toHaveBeenCalledWith(
      expect.stringContaining('"rel/b" must be an absolute path'),
    );
  });

  it('drops an entry that is only a pair of quotes', () => {
    process.env['OPA_MCP_ALLOWED_PATHS'] = `"",/a`;
    expect(loadConfig().allowedPaths).toEqual(['/a']);
  });

  it('drops empty entries from trailing or doubled separators', () => {
    process.env['OPA_MCP_ALLOWED_PATHS'] = '/a,,/b,';
    expect(loadConfig().allowedPaths).toEqual(['/a', '/b']);
  });

  it('falls back to the default empty array when the variable is whitespace-only', () => {
    process.env['OPA_MCP_ALLOWED_PATHS'] = '   ';
    expect(loadConfig().allowedPaths).toEqual([]);
  });

  it('falls back to the default when the variable is set to empty string', () => {
    process.env['OPA_MCP_ALLOWED_PATHS'] = '';
    expect(loadConfig().allowedPaths).toEqual([]);
  });
});

describe('loadConfig - OPA_MCP_NO_CLIENT_ROOTS', () => {
  it('is off when unset', () => {
    expect(loadConfig().ignoreClientRoots).toBeUndefined();
  });

  it('turns on with 1', () => {
    process.env['OPA_MCP_NO_CLIENT_ROOTS'] = '1';
    expect(loadConfig().ignoreClientRoots).toBe(true);
  });

  it('is off for a value that says so', () => {
    for (const value of ['0', 'false', 'off', 'no', '']) {
      process.env['OPA_MCP_NO_CLIENT_ROOTS'] = value;
      expect(loadConfig().ignoreClientRoots, value).toBeUndefined();
    }
  });
});

describe.each([
  ['OPA_MCP_NO_CLIENT_ROOTS', 'ignoreClientRoots'],
  ['OPA_MCP_NO_NOTICES', 'noNotices'],
  ['OPA_MCP_ISOLATE_POLICIES', 'isolatePolicies'],
] as const)('loadConfig - %s', (name, field) => {
  it('is off when unset or blank', () => {
    expect(loadConfig()[field]).toBeUndefined();
    process.env[name] = ' ';
    expect(loadConfig()[field]).toBeUndefined();
  });

  it.each(['1', 'true', 'TRUE', 'yes', 'On'])('is on with %s', (value) => {
    process.env[name] = value;
    expect(loadConfig()[field]).toBe(true);
  });

  // `OPA_MCP_ISOLATE_POLICIES=enabled` left isolation off without a word.
  it('does not start on a value that says neither', () => {
    process.env[name] = 'enabled';
    const exit = vi.spyOn(process, 'exit').mockImplementation(() => {
      throw new Error('exit');
    });
    const said = vi.spyOn(console, 'error').mockImplementation(() => {});
    expect(() => loadConfig()).toThrow('exit');
    expect(exit).toHaveBeenCalledWith(2);
    expect(said.mock.calls.flat().join('\n')).toContain(
      `${name}: "enabled" is neither on nor off; use 1 or 0`,
    );
  });
});

describe('loadConfig - blank environment values mean unset', () => {
  it('falls back to the default binary when the variable is empty', () => {
    // A shell expanding an unset variable leaves an empty string. It is not
    // the literal default `opa`, so binary resolution skipped the bundled
    // build and every tool call tried to spawn nothing.
    process.env['OPA_BINARY'] = '';
    process.env['REGAL_BINARY'] = '   ';
    const config = loadConfig();
    expect(config.opaBinary).toBe('opa');
    expect(config.regalBinary).toBe('regal');
  });

  it('falls back to default timeouts and URL when the variables are blank', () => {
    process.env['OPA_MCP_TIMEOUT_MS'] = '';
    process.env['OPA_MCP_HTTP_TIMEOUT_MS'] = '  ';
    process.env['OPA_URL'] = '';
    const config = loadConfig();
    expect(config.subprocessTimeoutMs).toBe(30_000);
    expect(config.httpTimeoutMs).toBe(15_000);
    expect(config.opaUrl).toBe('http://localhost:8181');
  });

  it('trims a value that is otherwise real', () => {
    process.env['OPA_MCP_TIMEOUT_MS'] = '  5000  ';
    expect(loadConfig().subprocessTimeoutMs).toBe(5_000);
  });

  it("reads an app's placeholder for an unsaved setting as unset", () => {
    // Docker's MCP gateway sets a secret the user has not saved to <UNKNOWN>;
    // sent as a bearer token it would be refused by an OPA that checks one.
    process.env['OPA_TOKEN'] = '<UNKNOWN>';
    process.env['OPA_URL'] = '${user_config.opa_url}';
    const config = loadConfig();
    expect(config.opaToken).toBeUndefined();
    expect(config.opaUrl).toBe('http://localhost:8181');
  });
});

describe('loadConfig - binary paths', () => {
  const expectExitWith = (fragment: string): void => {
    const exitSpy = vi.spyOn(process, 'exit').mockImplementation(((_code?: number) => {
      throw new Error('process.exit called');
    }) as never);
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    expect(() => loadConfig()).toThrow('process.exit called');
    expect(exitSpy).toHaveBeenCalledWith(2);
    expect(errorSpy).toHaveBeenCalledWith(expect.stringContaining(fragment));
  };

  it('refuses a relative path with a separator, as the documentation says it does', () => {
    process.env['OPA_BINARY'] = './bin/opa';
    try {
      expectExitWith('absolute path');
    } finally {
      delete process.env['OPA_BINARY'];
    }
  });

  it("refuses a drive-relative name, which resolves against that drive's current directory", () => {
    process.env['OPA_BINARY'] = 'C:regal.exe';
    try {
      expectExitWith('absolute path');
    } finally {
      delete process.env['OPA_BINARY'];
    }
  });

  it('judges a value for the platform it is asked about', () => {
    const sep = String.fromCharCode(92);
    const cases: Array<[string, boolean, boolean]> = [
      // value, accepted on win32, accepted on posix
      ['regal', true, true],
      ['regal.exe', true, true],
      ['my regal.exe', true, true],
      ['C:regal.exe', false, false],
      [`C:${sep}Program Files${sep}regal${sep}regal.exe`, true, false],
      ['C:/tools/regal.exe', true, false],
      [`${sep}${sep}server${sep}share${sep}regal.exe`, true, false],
      ['//server/share/regal', true, true],
      ['/usr/local/bin/regal', false, true],
      [`${sep}regal.exe`, false, false],
      ['/regal', false, true],
      ['./bin/regal', false, false],
      ['bin/regal', false, false],
      [`..${sep}regal.exe`, false, false],
      ['~/bin/regal', false, false],
      ['.', false, false],
      ['..', false, false],
    ];
    for (const [value, win, nix] of cases) {
      expect(isBinarySpec(value, 'win32'), `${value} on win32`).toBe(win);
      expect(isBinarySpec(value, 'linux'), `${value} on linux`).toBe(nix);
    }
  });

  it('refuses the dot names, which are directories, not commands', () => {
    for (const value of ['.', '..']) {
      process.env['OPA_BINARY'] = value;
      try {
        expectExitWith('absolute path');
      } finally {
        delete process.env['OPA_BINARY'];
      }
    }
  });

  it('accepts a bare command name and an absolute path', () => {
    process.env['REGAL_BINARY'] = 'regal';
    process.env['CONFTEST_BINARY'] =
      process.platform === 'win32' ? 'C:\\tools\\conftest.exe' : '/usr/local/bin/conftest';
    try {
      const cfg = loadConfig();
      expect(cfg.regalBinary).toBe('regal');
      expect(cfg.conftestBinary).toMatch(/conftest/);
    } finally {
      delete process.env['REGAL_BINARY'];
      delete process.env['CONFTEST_BINARY'];
    }
  });
});

describe('loadConfig - a timeout Node cannot represent', () => {
  const expectExit = (): void => {
    const exitSpy = vi.spyOn(process, 'exit').mockImplementation(((_code?: number) => {
      throw new Error('process.exit called');
    }) as never);
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    expect(() => loadConfig()).toThrow('process.exit called');
    expect(exitSpy).toHaveBeenCalledWith(2);
    expect(errorSpy).toHaveBeenCalledWith(expect.stringContaining('2147483647'));
  };

  it('refuses a subprocess timeout of 2^31 ms or more', () => {
    // Node clamps such a timer to 1 ms with only a process warning, so a value
    // meant as `effectively no timeout` timed out every call immediately.
    process.env['OPA_MCP_TIMEOUT_MS'] = '2147483648';
    expectExit();
  });

  it('refuses an HTTP timeout of 2^31 ms or more', () => {
    process.env['OPA_MCP_HTTP_TIMEOUT_MS'] = '99999999999';
    expectExit();
  });

  it('accepts the largest timer Node can represent', () => {
    process.env['OPA_MCP_TIMEOUT_MS'] = '2147483647';
    expect(loadConfig().subprocessTimeoutMs).toBe(2_147_483_647);
  });
});
describe('loadConfig - validation failures', () => {
  it('exits with code 2 when OPA_URL is not a valid URL', () => {
    process.env['OPA_URL'] = 'not-a-url';
    const exitSpy = vi.spyOn(process, 'exit').mockImplementation(((_code?: number) => {
      throw new Error('process.exit called');
    }) as never);
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});

    expect(() => loadConfig()).toThrow('process.exit called');
    expect(exitSpy).toHaveBeenCalledWith(2);
    expect(errorSpy).toHaveBeenCalledWith('opa-mcp: invalid configuration');
    expect(errorSpy).toHaveBeenCalledWith(expect.stringContaining('OPA_URL'));
    expect(errorSpy).toHaveBeenCalledWith(expect.stringContaining('--help'));
  });

  it('exits with code 2 when OPA_URL uses a non-http scheme (file://)', () => {
    process.env['OPA_URL'] = 'file:///etc/passwd';
    vi.spyOn(process, 'exit').mockImplementation(((_code?: number) => {
      throw new Error('process.exit called');
    }) as never);
    vi.spyOn(console, 'error').mockImplementation(() => {});
    expect(() => loadConfig()).toThrow('process.exit called');
  });

  it('exits with code 2 when OPA_URL uses a non-http scheme (javascript:)', () => {
    process.env['OPA_URL'] = 'javascript:alert(1)';
    vi.spyOn(process, 'exit').mockImplementation(((_code?: number) => {
      throw new Error('process.exit called');
    }) as never);
    vi.spyOn(console, 'error').mockImplementation(() => {});
    expect(() => loadConfig()).toThrow('process.exit called');
  });

  it('exits with code 2 when OPA_MCP_TIMEOUT_MS is negative', () => {
    process.env['OPA_MCP_TIMEOUT_MS'] = '-100';
    vi.spyOn(process, 'exit').mockImplementation(((_c?: number) => {
      throw new Error('exit');
    }) as never);
    vi.spyOn(console, 'error').mockImplementation(() => {});
    expect(() => loadConfig()).toThrow('exit');
  });

  it('exits with code 2 when OPA_MCP_TIMEOUT_MS is non-numeric', () => {
    process.env['OPA_MCP_TIMEOUT_MS'] = 'forever';
    vi.spyOn(process, 'exit').mockImplementation(((_c?: number) => {
      throw new Error('exit');
    }) as never);
    vi.spyOn(console, 'error').mockImplementation(() => {});
    expect(() => loadConfig()).toThrow('exit');
  });

  it('exits with code 2 when OPA_MCP_LOG_LEVEL is unknown', () => {
    process.env['OPA_MCP_LOG_LEVEL'] = 'verbose';
    vi.spyOn(process, 'exit').mockImplementation(((_c?: number) => {
      throw new Error('exit');
    }) as never);
    vi.spyOn(console, 'error').mockImplementation(() => {});
    expect(() => loadConfig()).toThrow('exit');
  });

  it('exits with code 2 when OPA_MCP_MAX_RESPONSE_BYTES is zero', () => {
    process.env['OPA_MCP_MAX_RESPONSE_BYTES'] = '0';
    vi.spyOn(process, 'exit').mockImplementation(((_c?: number) => {
      throw new Error('exit');
    }) as never);
    vi.spyOn(console, 'error').mockImplementation(() => {});
    expect(() => loadConfig()).toThrow('exit');
  });
});

describe('loadConfig - combined real-world configurations', () => {
  it('handles a typical Claude Desktop config (URL + allowed paths)', () => {
    process.env['OPA_URL'] = 'http://127.0.0.1:8181';
    process.env['OPA_MCP_ALLOWED_PATHS'] = '/Users/alice/policies';
    const config = loadConfig();
    expect(config.opaUrl).toBe('http://127.0.0.1:8181');
    expect(config.allowedPaths).toEqual(['/Users/alice/policies']);
  });

  it('handles a fully-customized production config', () => {
    process.env['OPA_URL'] = 'https://opa.example.com';
    process.env['OPA_TOKEN'] = 'prod-token';
    process.env['OPA_BINARY'] = absBin('opa');
    process.env['REGAL_BINARY'] = absBin('regal');
    process.env['OPA_MCP_ALLOWED_PATHS'] = '/srv/policies;/srv/data';
    process.env['OPA_MCP_LOG_FILE'] = '/var/log/orygn-opa-mcp.log';
    process.env['OPA_MCP_LOG_LEVEL'] = 'warn';
    process.env['OPA_MCP_TIMEOUT_MS'] = '60000';
    process.env['OPA_MCP_HTTP_TIMEOUT_MS'] = '10000';
    process.env['OPA_MCP_MAX_RESPONSE_BYTES'] = '500000';

    const config = loadConfig();
    expect(config).toEqual({
      opaUrl: 'https://opa.example.com',
      opaToken: 'prod-token',
      opaBinary: absBin('opa'),
      regalBinary: absBin('regal'),
      conftestBinary: 'conftest',
      subprocessTimeoutMs: 60_000,
      httpTimeoutMs: 10_000,
      allowedPaths: ['/srv/policies', '/srv/data'],
      logFile: '/var/log/orygn-opa-mcp.log',
      logLevel: 'warn',
      maxResponseBytes: 500_000,
      maxSubprocessBytes: 32 * 1024 * 1024,
    });
  });
});

describe('loadConfig - response cap floor', () => {
  it('refuses a cap below the smallest complete envelope', () => {
    process.env['OPA_MCP_MAX_RESPONSE_BYTES'] = '100';
    const exitSpy = vi.spyOn(process, 'exit').mockImplementation(((_code?: number) => {
      throw new Error('process.exit called');
    }) as never);
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    try {
      expect(() => loadConfig()).toThrow('process.exit called');
      expect(exitSpy).toHaveBeenCalledWith(2);
      expect(errorSpy).toHaveBeenCalledWith(expect.stringContaining('at least 512'));
    } finally {
      exitSpy.mockRestore();
      errorSpy.mockRestore();
      delete process.env['OPA_MCP_MAX_RESPONSE_BYTES'];
    }
  });

  it('holds a cap meant as "no cap" at the largest exact integer', () => {
    for (const value of ['1e18', '9007199254740993']) {
      process.env['OPA_MCP_MAX_RESPONSE_BYTES'] = value;
      expect(loadConfig().maxResponseBytes, value).toBe(Number.MAX_SAFE_INTEGER);
    }
    process.env['OPA_MCP_MAX_RESPONSE_BYTES'] = '250000';
    expect(loadConfig().maxResponseBytes).toBe(250_000);
  });

  it('refuses a cap that is not a whole number', () => {
    process.env['OPA_MCP_MAX_RESPONSE_BYTES'] = '1500.5';
    const exitSpy = vi.spyOn(process, 'exit').mockImplementation(((_code?: number) => {
      throw new Error('process.exit called');
    }) as never);
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    try {
      expect(() => loadConfig()).toThrow('process.exit called');
      expect(errorSpy).toHaveBeenCalledWith(expect.stringContaining('must be a whole number'));
    } finally {
      exitSpy.mockRestore();
      errorSpy.mockRestore();
    }
  });
});
