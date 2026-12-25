/**
 * How conftest_pull reads a `conftest pull` URL. The refusals guard a real
 * boundary: conftest (through go-getter) reads a local path, a file:// URL or
 * a git:: source on this machine, lets an HTTP server name another source in
 * an X-Terraform-Get header, and fetches `checksum=file:` sources with the
 * same rules. The fixture lists sources that conftest 0.71.1's own detection
 * code, run over generated URLs, sends to one of those.
 */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

import { readPullSource, sourceDirSubdir } from '../../../src/tools/conftest/_pull-source.js';
import { goPattern } from '../../../src/lib/go-pattern.js';
import { fixturePath } from './_helpers.js';

const fixture = JSON.parse(readFileSync(fixturePath('conftest', 'pull-sources.json'), 'utf8')) as {
  refuse: Array<{ url: string; why: string }>;
};

describe('readPullSource: sources conftest reads from this machine', () => {
  it('has a fixture covering every kind of source', () => {
    const kinds = new Set(fixture.refuse.map((r) => r.why));
    expect([...kinds].sort()).toEqual(['checksum-local', 'hg', 'local', 'x-terraform-get']);
  });

  it.each(fixture.refuse.map((r) => [r.why, r.url] as const))('refuses (%s) %j', (_why, url) => {
    expect(readPullSource(url).ok).toBe(false);
  });
});

describe('readPullSource: what conftest is given', () => {
  const read = (url: string) => {
    const r = readPullSource(url);
    if (!r.ok) throw new Error(`refused: ${r.message}`);
    return r.source;
  };

  it('passes an OCI URL through whole', () => {
    expect(read('oci://ghcr.io/org/policies:1')).toEqual({
      url: 'oci://ghcr.io/org/policies:1',
      subdir: '',
    });
  });

  it('takes an explicit //subfolder off, keeping the query on the URL', () => {
    expect(read('git::https://github.com/org/repo.git//policy/k8s?ref=v1')).toEqual({
      url: 'git::https://github.com/org/repo.git?ref=v1',
      subdir: 'policy/k8s',
    });
  });

  it('reads github.com/org/repo/a/b as the subfolder a/b', () => {
    expect(read('github.com/org/repo/a/b')).toEqual({
      url: 'git::https://github.com/org/repo.git',
      subdir: 'a/b',
    });
  });

  it('joins a GitHub implied subfolder with an explicit one, as go-getter does', () => {
    expect(read('github.com/org/repo/a//b?ref=v1')).toEqual({
      url: 'git::https://github.com/org/repo.git?ref=v1',
      subdir: 'a/b',
    });
  });

  it('hands conftest a Git URL, so a ref holding a slash stays a ref', () => {
    // conftest's own GitHub detector splits the whole string on /, query
    // included, and read ref=feature/policies as a subfolder.
    expect(read('github.com/org/repo//policy?ref=feature/policies')).toEqual({
      url: 'git::https://github.com/org/repo.git?ref=feature/policies',
      subdir: 'policy',
    });
    expect(read('github.com/org/repo.git?ref=a/b').url).toBe(
      'git::https://github.com/org/repo.git?ref=a/b',
    );
  });

  it('keeps a forced getter on the URL', () => {
    expect(read('git::github.com/org/repo/policy')).toEqual({
      url: 'git::https://github.com/org/repo.git',
      subdir: 'policy',
    });
  });

  it('cleans empty and . segments out of the subfolder', () => {
    expect(read('github.com/org/repo//./a//b/')).toEqual({
      url: 'git::https://github.com/org/repo.git',
      subdir: 'a/b',
    });
  });

  it('keeps a glob in the subfolder for the tool to match', () => {
    expect(read('https://example.com/a.tar.gz//repo-*/policy')).toEqual({
      url: 'https://example.com/a.tar.gz',
      subdir: 'repo-*/policy',
    });
  });

  it('replaces localhost with 127.0.0.1, as conftest does before detecting', () => {
    expect(read('localhost:5000/policies:1').url).toBe('127.0.0.1:5000/policies:1');
  });

  it.each([
    'git@github.com:org/repo.git',
    'ssh://git@example.com/org/repo.git',
    'git::https://example.com/org/repo.git',
    'git::http://example.com/org/repo.git',
    'git::git://example.com/org/repo.git',
    'bitbucket.org/org/repo',
    'https://example.com/policies.zip',
    'https://example.com/p.tar.gz?checksum=sha256:abcd',
    'https://example.com/p.tar.gz?checksum=file:https://example.com/SHA256SUMS',
    's3::https://s3.amazonaws.com/bucket/policies.zip',
    'mybucket.s3.amazonaws.com/policies.zip',
    'gcs::https://www.googleapis.com/storage/v1/bucket/policies.zip',
    'gcr.io/project/policies:1',
    '123456789012.dkr.ecr.us-east-1.amazonaws.com/policies:1',
    'quay.io/org/policies:1',
    'https://b\u00fccher.example/policies.zip',
  ])('accepts %s', (url) => {
    expect(readPullSource(url).ok).toBe(true);
  });
});

describe('readPullSource: refusals and their messages', () => {
  const refused = (url: string) => {
    const r = readPullSource(url);
    if (r.ok) throw new Error(`accepted: ${url}`);
    return r;
  };

  it.each([
    '/etc',
    './policies',
    'policies',
    '~/policies',
    'file:///etc/passwd',
    'FILE:///etc/passwd',
    'file::https://example.com/etc/passwd',
    'git::/home/someone/repo',
    'git::./repo',
    'git::file:///home/someone/repo',
    'C:\\Users\\someone',
    'C:/Users/someone',
    'c:relative',
    '\\\\server\\share\\policies',
    '//server/share/policies',
    'ghcr.io/org/policies:1',
    // Go's parser refuses the host, and go-getter then reads the whole string
    // as a path below the working folder.
    'git::https://[::1/repo',
    'https://example.com/%zz.zip',
    // The detectors match these exactly: S3 and GCS need the leading dot, and
    // quay.io must start the string. Anything else is a path.
    'amazonaws.com/policies',
    'policies/googleapis.com/x',
    '/quay.io/org/policies',
    'mirror/quay.io',
    'https://exa mple.com/p.zip',
  ])('calls %j a path on this machine', (url) => {
    expect(refused(url).message).toMatch(/path on this machine/);
  });

  it.each(['ghcr.io/org/policies:v1', 'registry.example.com/org/policies@sha256:0a1b'])(
    'suggests oci:// for %s, the form conftest push takes',
    (url) => {
      expect(refused(url).hint).toContain(`oci://${url}`);
      expect(readPullSource(`oci://${url}`).ok).toBe(true);
    },
  );

  it.each(['./policies', 'policies/v1', 'C:/policies.d/x', 'file://ghcr.io/x'])(
    'does not for %s',
    (url) => {
      expect(refused(url).hint).not.toContain('oci://' + url);
    },
  );

  it.each([
    'https://example.com/policies/',
    'https://example.com/a%2F',
    'http::mybucket.s3.amazonaws.com/p/',
  ])('refuses %j, where the server would choose the source', (url) => {
    const r = refused(url);
    expect(r.message).toMatch(/ending in \//);
    expect(r.hint).toMatch(/X-Terraform-Get/);
  });

  it.each([
    'https://example.com/p.zip?checksum=file:/etc/shadow',
    'https://example.com/p.zip?checksum=file:SHA256SUMS',
    'https://example.com/p.zip?a=1&checksum=sha256:00&checksum=file:/etc/x',
    'oci://ghcr.io/org/p:1?checksum=file:git::/home/someone/repo',
  ])('refuses a checksum file on this machine in %j', (url) => {
    expect(refused(url).message).toMatch(/checksum file/);
  });

  it.each(['git::ext::sh -c touch', 'git::ftp://example.com/repo.git', 'git::fd::17'])(
    'refuses the git transport in %j',
    (url) => {
      expect(refused(url).message).toMatch(/Git source must be/);
    },
  );

  it('refuses Mercurial', () => {
    expect(refused('hg::https://example.com/repo').message).toMatch(/Mercurial/);
  });

  it.each(['github.com/org/repo//../x', 'github.com/org/repo/a/..//..', 'oci://h/x//a/../..'])(
    'refuses a subfolder that climbs in %j',
    (url) => {
      expect(refused(url).message).toMatch(/leaves the downloaded source/);
    },
  );

  it.each([
    'oci://ghcr.io/org/p:1\n',
    'oci://ghcr.io/org/p:1\r',
    'git::\thttps://x/r.git',
    'oci://h/x\u007f',
  ])('refuses a control character in %j', (url) => {
    expect(refused(url).message).toMatch(/control character/);
  });
});

describe('sourceDirSubdir', () => {
  // go-getter's own TestSourceDirSubdir table.
  it.each([
    ['hashicorp.com', 'hashicorp.com', ''],
    ['hashicorp.com//foo', 'hashicorp.com', 'foo'],
    ['hashicorp.com//foo?bar=baz', 'hashicorp.com?bar=baz', 'foo'],
    ['https://hashicorp.com/path//*?archive=foo', 'https://hashicorp.com/path?archive=foo', '*'],
    [
      'https://hashicorp.com/path?checksum=file:http://url.com/....iso.sha256',
      'https://hashicorp.com/path?checksum=file:http://url.com/....iso.sha256',
      '',
    ],
    [
      'https://hashicorp.com/path//*?checksum=file:http://url.com/....iso.sha256',
      'https://hashicorp.com/path?checksum=file:http://url.com/....iso.sha256',
      '*',
    ],
    ['file://foo//bar', 'file://foo', 'bar'],
  ])('%s', (input, dir, sub) => {
    expect(sourceDirSubdir(input)).toEqual([dir, sub]);
  });
});

describe('goPattern', () => {
  // Go's path/filepath TestMatch table, the single-segment cases without
  // backslash escapes (a backslash is a separator on Windows).
  it.each([
    ['abc', 'abc', true],
    ['*', 'abc', true],
    ['*c', 'abc', true],
    ['a*', 'a', true],
    ['a*', 'abc', true],
    ['a*b?c*x', 'abxbbxdbxebxczzx', true],
    ['a*b?c*x', 'abxbbxdbxebxczzy', false],
    ['ab[c]', 'abc', true],
    ['ab[b-d]', 'abc', true],
    ['ab[e-g]', 'abc', false],
    ['ab[^c]', 'abc', false],
    ['ab[^b-d]', 'abc', false],
    ['ab[^e-g]', 'abc', true],
    ['a?b', 'a\u263Ab', true],
    ['a[^a]b', 'a\u263Ab', true],
    ['a???b', 'a\u263Ab', false],
    ['a[^a][^a][^a]b', 'a\u263Ab', false],
    ['[a-\u03B6]*', '\u03B1', true],
    ['*[a-\u03B6]', 'A', false],
    ['*x', 'xxx', true],
    // Reversed range: matches nothing, negated matches anything.
    ['[z-a]', 'm', false],
    ['[^z-a]', 'm', true],
    ['[z-ab]', 'b', true],
    // Characters that mean something to RegExp are literal.
    ['a.b', 'axb', false],
    ['a.b', 'a.b', true],
    ['(x)+', '(x)+', true],
    ['$-^', '$-^', true],
  ])('%s against %s', (pattern, name, want) => {
    const re = goPattern(pattern);
    expect(re).toBeDefined();
    expect(re!.test(name)).toBe(want);
  });

  it.each(['[]a]', '[-]', '[x-]', '[-x]', '[a-b-c]', '[', '[^', '[^bc', 'a[', '[a--]'])(
    'refuses the malformed pattern %s',
    (pattern) => {
      expect(goPattern(pattern)).toBeUndefined();
    },
  );
});
