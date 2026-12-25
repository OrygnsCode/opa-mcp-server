import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';

import { networkLinkOnTheWay, networkShare, plainPath } from '../../../src/lib/path-spelling.js';
import { validatePath } from '../../../src/lib/security.js';

const WINDOWS = process.platform === 'win32';

let work: string;
/** Two projects with a policy of the same name, and one more file in the second. */
let one: string;
let two: string;

beforeAll(() => {
  work = realpathSync.native(mkdtempSync(join(tmpdir(), 'opa-mcp-spelling-')));
  one = join(work, 'one');
  two = join(work, 'two');
  for (const project of [one, two]) {
    mkdirSync(join(project, 'policies'), { recursive: true });
    writeFileSync(join(project, 'policies', 'p.rego'), 'package p\n');
  }
  writeFileSync(join(two, 'only.rego'), 'package only\n');
  mkdirSync(join(work, 'outside'));
  writeFileSync(join(work, 'outside', 'secret.json'), '{}');
});

afterAll(() => {
  rmSync(work, { recursive: true, force: true });
});

afterEach(() => {
  vi.restoreAllMocks();
});

const startedIn = (dir: string): void => {
  vi.spyOn(process, 'cwd').mockReturnValue(dir);
};

describe('plainPath', () => {
  it('reads quotes, a home folder and a file: address as a shell or client means them', () => {
    expect(plainPath('"a b/c.rego"')).toEqual({ path: 'a b/c.rego' });
    expect(plainPath('~/policies')).toEqual({ path: join(homedir(), 'policies') });
    const file = join(work ?? tmpdir(), 'x y.rego');
    expect(plainPath(pathToFileURL(file).href)).toEqual({ path: file });
    expect(plainPath('it"s.rego')).toEqual({ path: 'it"s.rego' });
    expect(plainPath('~user/x')).toEqual({ path: '~user/x' });
  });

  it('says why a file: address cannot be used', () => {
    expect(plainPath('file:///%2Fetc')).toHaveProperty('problem');
  });

  it.runIf(WINDOWS)('refuses a path relative to a drive', () => {
    expect(plainPath('C:policies')).toHaveProperty('problem');
    expect(plainPath('C:\\policies')).toEqual({ path: 'C:\\policies' });
  });
});

describe('a relative path', () => {
  it('is found in the allowed folder when the server was started elsewhere', () => {
    startedIn(tmpdir());
    for (const spelling of ['policies/p.rego', './policies/p.rego', '"policies/p.rego"']) {
      const r = validatePath(spelling, [one], { mustExist: true });
      expect(r, spelling).toEqual({ ok: true, resolved: join(one, 'policies', 'p.rego') });
    }
    expect(validatePath('.', [one], { mustExist: true }).resolved).toBe(one);
  });

  it('is found when it starts with the name of the allowed folder', () => {
    startedIn(tmpdir());
    const r = validatePath('one/policies', [one, two], { mustExist: true });
    expect(r).toEqual({ ok: true, resolved: join(one, 'policies'), placed: true });
  });

  it('means the folder the server was started in when that is allowed', () => {
    startedIn(two);
    const r = validatePath('policies', [one, two], { mustExist: true });
    expect(r).toEqual({ ok: true, resolved: join(two, 'policies'), placed: true });
  });

  it('is reported, not guessed, when several allowed folders have it', () => {
    startedIn(tmpdir());
    const r = validatePath('policies', [one, two], { mustExist: true });
    expect(r.error?.error?.code).toBe('INVALID_INPUT');
    expect(r.error?.error?.hint).toContain(join(one, 'policies'));
    expect(r.error?.error?.hint).toContain(join(two, 'policies'));
    expect(validatePath('only.rego', [one, two], { mustExist: true }).resolved).toBe(
      join(two, 'only.rego'),
    );
  });

  it('counts one folder allowed under two spellings once', () => {
    startedIn(tmpdir());
    const link = join(work, 'link-to-one');
    symlinkSync(one, link, 'junction');
    const r = validatePath('policies', [one, link], { mustExist: true });
    expect(r).toEqual({ ok: true, resolved: join(one, 'policies') });
  });

  it('says where it looked when nothing is there', () => {
    startedIn(tmpdir());
    const r = validatePath('nope.rego', [one, two], { mustExist: true });
    expect(r.error?.error?.code).toBe('PATH_NOT_FOUND');
    expect(r.error?.error?.details).toEqual({
      lookedAt: [join(one, 'nope.rego'), join(two, 'nope.rego')],
    });
  });

  it('never leads outside, and does not say whether something is there', () => {
    startedIn(tmpdir());
    for (const p of ['../outside/secret.json', '../outside/missing.json', '../one-more']) {
      const r = validatePath(p, [one], { mustExist: true });
      expect(r.error?.error?.code, p).toBe('PATH_NOT_ALLOWED');
      expect(r.error?.error?.message, p).toContain('outside allowed roots');
    }
  });

  it('goes to the one allowed folder for a new file, and asks when there are several', () => {
    startedIn(tmpdir());
    expect(validatePath('out/b.tar.gz', [one], { write: true }).resolved).toBe(
      join(one, 'out', 'b.tar.gz'),
    );
    const several = validatePath('b.tar.gz', [one, two], { write: true });
    expect(several.error?.error?.code).toBe('INVALID_INPUT');
    expect(several.error?.error?.hint).toContain(join(two, 'b.tar.gz'));
    // Even when one of them has it: writing there would replace it.
    expect(validatePath('only.rego', [one, two], { write: true }).ok).toBe(false);
    startedIn(one);
    expect(validatePath('b.tar.gz', [one, two], { write: true }).resolved).toBe(
      join(one, 'b.tar.gz'),
    );
  });

  it('is still refused inside a protected folder', () => {
    startedIn(tmpdir());
    const r = validatePath('.claude/x.rego', [one], { write: true });
    expect(r.error?.error?.message).toContain('does not write inside .claude');
  });
});

describe('links inside a folder', () => {
  let project: string;
  beforeAll(() => {
    project = join(work, 'linked');
    mkdirSync(join(project, 'policies'), { recursive: true });
    mkdirSync(join(project, '.venv'));
    symlinkSync(join(work, 'outside'), join(project, '.venv', 'lib'), 'junction');
  });

  it('refuses a linked folder for a program that enters it', () => {
    expect(validatePath(project, [project], { mustExist: true }).error?.error?.code).toBe(
      'PATH_NOT_ALLOWED',
    );
    expect(validatePath(join(project, 'policies'), [project], { mustExist: true }).ok).toBe(true);
  });

  it('allows it for a program that does not, or that is told to skip it', () => {
    const allowed = (options: object): boolean =>
      validatePath(project, [project], { mustExist: true, ...options }).ok;
    expect(allowed({ follows: 'files' })).toBe(true);
    expect(allowed({ ignore: ['.venv'] })).toBe(true);
    expect(allowed({ ignore: ['lib'] })).toBe(true);
    // A pattern is the program's to read, so it does not count here.
    expect(allowed({ ignore: ['.v*'] })).toBe(false);
    expect(allowed({ ignore: ['node_modules'] })).toBe(false);
  });

  it.runIf(!WINDOWS)('ignores a linked interpreter or license, and refuses any other file', () => {
    const files = join(work, 'files');
    mkdirSync(files);
    for (const name of ['python3.12', 'LICENSE']) {
      writeFileSync(join(work, 'outside', name), '');
      symlinkSync(join(work, 'outside', name), join(files, name));
    }
    symlinkSync(join(files, 'python3.12'), join(files, 'python'));
    expect(validatePath(files, [files], { mustExist: true }).ok).toBe(true);
    symlinkSync(join(work, 'outside', 'secret.json'), join(files, 'data.json'));
    for (const follows of ['all', 'files'] as const) {
      expect(validatePath(files, [files], { mustExist: true, follows }).ok).toBe(false);
    }
  });

  // conftest picks a parser by the name of the file at the end of the links.
  it.runIf(!WINDOWS)('refuses one that leads to a policy file by another name', () => {
    const files = join(work, 'renamed');
    mkdirSync(join(files, 'deep'), { recursive: true });
    const secret = join(work, 'outside', 'secret.json');
    symlinkSync(secret, join(files, 'deep', 'README'));
    expect(validatePath(files, [files], { mustExist: true }).ok).toBe(false);
    for (const name of [
      '.env.production',
      'Jenkinsfile.prod',
      'CODEOWNERS',
      'a.groovy',
      'b.hcl1',
    ]) {
      const [dir, target] = [join(work, `to-${name}`), join(work, 'outside', name)];
      mkdirSync(dir);
      writeFileSync(target, 'SECRET=1');
      symlinkSync(target, join(dir, 'notes'));
      expect(validatePath(dir, [dir], { mustExist: true }).ok, name).toBe(false);
    }
    const chain = join(work, 'chain');
    mkdirSync(chain);
    writeFileSync(join(work, 'outside', 'plain'), '{}');
    symlinkSync(join(work, 'outside', 'plain'), join(work, 'middle.yaml'));
    symlinkSync(join(work, 'middle.yaml'), join(chain, 'NOTICE'));
    expect(validatePath(chain, [chain], { mustExist: true }).ok).toBe(false);
  });
});

describe.runIf(!WINDOWS)('a colon in a path', () => {
  it('is refused, since opa would open what comes after it', () => {
    mkdirSync(join(one, 'x:', 'etc'), { recursive: true });
    const r = validatePath(join(one, 'x:', 'etc'), [one], { mustExist: true });
    expect(r.error?.error?.message).toContain('contains a colon');
  });
});

describe.runIf(WINDOWS)('network paths', () => {
  it('names the share a path is on', () => {
    expect(networkShare('\\\\Host\\Share\\a')).toBe('host\\share');
    expect(networkShare('//host/share')).toBe('host\\share');
    expect(networkShare('\\\\?\\UNC\\host\\share\\a')).toBe('host\\share');
    expect(networkShare('C:\\a')).toBeUndefined();
    expect(networkShare('\\\\?\\C:\\a')).toBeUndefined();
  });

  it('are refused without contacting the host', () => {
    // An address that never answers: looking it up takes 20 seconds.
    for (const p of ['\\\\192.0.2.1\\share\\p.rego', 'file://192.0.2.1/share/p.rego']) {
      const started = Date.now();
      const r = validatePath(p, [one], { mustExist: true });
      expect(r.error?.error?.code, p).toBe('PATH_NOT_ALLOWED');
      expect(Date.now() - started, p).toBeLessThan(2000);
    }
  });

  // Creating such a link takes administrator rights or developer mode; see
  // path-spelling-links.test.ts for the same with a stubbed disk.
  it('are found behind a link by reading the link', (ctx) => {
    const link = join(one, 'net');
    try {
      symlinkSync('\\\\192.0.2.1\\share', link, 'dir');
    } catch {
      ctx.skip();
    }
    try {
      const started = Date.now();
      expect(networkLinkOnTheWay(join(link, 'p.rego'), new Set())).toBe(link);
      expect(validatePath(join(link, 'p.rego'), [one]).ok).toBe(false);
      expect(validatePath(one, [one], { mustExist: true }).ok).toBe(false);
      expect(validatePath('net/p.rego', [one, two], { mustExist: true }).ok).toBe(false);
      expect(Date.now() - started).toBeLessThan(4000);
    } finally {
      rmSync(link, { force: true });
    }
  });
});

describe('the start folder', () => {
  it('can be gone', () => {
    vi.spyOn(process, 'cwd').mockImplementation(() => {
      throw new Error('ENOENT');
    });
    expect(validatePath('policies', [one], { mustExist: true }).resolved).toBe(
      resolve(one, 'policies'),
    );
  });
});
