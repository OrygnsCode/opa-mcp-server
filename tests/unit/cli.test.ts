/** The text the CLI prints: --help and the startup banner. */
import { describe, expect, it } from 'vitest';

import { formatHelp, formatStartupBanner } from '../../src/cli.js';
import type { Config } from '../../src/config.js';

const config: Config = {
  opaUrl: 'http://localhost:8181',
  opaBinary: '/bin/opa',
  regalBinary: '/bin/regal',
  conftestBinary: '/bin/conftest',
  subprocessTimeoutMs: 30_000,
  httpTimeoutMs: 15_000,
  allowedPaths: ['/work'],
  logFile: '/tmp/opa-mcp.log',
  logLevel: 'info',
  maxResponseBytes: 100_000,
  maxSubprocessBytes: 32 * 1024 * 1024,
};

describe('formatHelp', () => {
  it('draws the header box with rows of one width', () => {
    const [top, mid, bottom] = formatHelp(false).split('\n');
    expect(top!.length).toBe(mid!.length);
    expect(bottom!.length).toBe(mid!.length);
    expect(mid).toMatch(/^│ {2}opa-mcp {2}v\S+ {2}by Orygn │$/u);
  });

  it('names Conftest among the tools it exposes', () => {
    expect(formatHelp(false)).toContain('OPA, Regal and Conftest');
  });

  it('prints no escape codes when colour is off', () => {
    expect(formatHelp(false)).not.toContain('\x1b[');
  });
});

describe('formatStartupBanner', () => {
  it('names all three binaries', () => {
    const banner = formatStartupBanner(config, false);
    expect(banner).toContain('opa=/bin/opa');
    expect(banner).toContain('regal=/bin/regal');
    expect(banner).toContain('conftest=/bin/conftest');
    expect(banner).toContain('paths=/work');
  });
});
