import { describe, expect, it, vi } from 'vitest';

/** Links on a disk that is not there: `link` to its target, all else plain. */
const links: Record<string, string> = {
  'C:\\p\\net': '\\\\evil\\share',
  'C:\\p\\near': 'net',
  'C:\\p\\up': '..\\q\\inner',
  'C:\\p\\a': 'C:\\p\\b',
  'C:\\p\\b': 'C:\\p\\a',
};
const asked: string[] = [];

vi.mock('node:fs', async (original) => ({
  ...(await original<object>()),
  lstatSync: (p: string) => {
    asked.push(p);
    return { isSymbolicLink: () => p in links };
  },
  readlinkSync: (p: string) => links[p],
}));

// The setup file has loaded the module already, with the real disk.
vi.resetModules();
const { networkLinkOnTheWay } = await import('../../../src/lib/path-spelling.js');

describe.runIf(process.platform === 'win32')('networkLinkOnTheWay', () => {
  const none: ReadonlySet<string> = new Set();

  it('stops at the link that leads to a share, and never looks past it', () => {
    asked.length = 0;
    expect(networkLinkOnTheWay('C:\\p\\net\\x\\y.rego', none)).toBe('C:\\p\\net');
    expect(asked).toEqual(['C:\\p', 'C:\\p\\net']);
  });

  it('follows links to other links', () => {
    expect(networkLinkOnTheWay('C:\\p\\near\\y.rego', none)).toBe('C:\\p\\net');
  });

  it('is undefined for local links, a share that is allowed, and a loop', () => {
    expect(networkLinkOnTheWay('C:\\p\\up\\y.rego', none)).toBeUndefined();
    expect(networkLinkOnTheWay('C:\\p\\net\\y.rego', new Set(['evil\\share']))).toBeUndefined();
    expect(networkLinkOnTheWay('C:\\p\\a\\y.rego', none)).toBeUndefined();
  });

  it('asks about a folder once for many paths', () => {
    const plain = new Set<string>();
    networkLinkOnTheWay('C:\\p\\one.rego', none, plain);
    asked.length = 0;
    networkLinkOnTheWay('C:\\p\\two.rego', none, plain);
    expect(asked).toEqual(['C:\\p\\two.rego']);
  });
});
