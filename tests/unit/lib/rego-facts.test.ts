import { describe, expect, it } from 'vitest';

import { answers, needsOf, regoFacts } from '../../../src/lib/rego-facts.js';

describe('regoFacts', () => {
  it('reads the package, its references into data, and whether it holds tests', () => {
    const facts = regoFacts(
      [
        '# package wrong',
        'package authz.api_test',
        '',
        'import data.authz.api',
        'import rego.v1',
        '',
        'test_ok if {',
        '\tapi.allow with input as {"x": "data.not.a_ref"} # nor data.this',
        '\tdata.lib["my-util"].f(1)',
        '}',
      ].join('\r\n'),
    );
    expect(facts.package).toEqual(['authz', 'api_test']);
    expect(facts.refs).toEqual([
      ['authz', 'api'],
      ['lib', 'my-util', 'f'],
    ]);
    expect(facts.tests).toBe(true);
    expect(facts.rules).toBe(false);
  });

  it('reads a package with a quoted segment', () => {
    expect(regoFacts('package foo["bar-baz"].x\n').package).toEqual(['foo', 'bar-baz', 'x']);
  });

  it.each([
    ['test_a if true', true],
    ['todo_test_a if true', true],
    ['a.test_b if true', true],
    ['test_a.b if true', true],
    ['default test_a := false', true],
    ['test_a[name] if some name in ["x"]', true],
    ['test if true', false],
    ['contest_a if true', false],
    ['x := `\ntest_a if true`', false],
    ['# test_a if true', false],
  ])('%j holds a test: %s', (rule, expected) => {
    expect(regoFacts(`package p\n\n${rule}\n`).tests).toBe(expected);
  });

  it('has no package for text that declares none', () => {
    expect(regoFacts('').package).toBeUndefined();
    expect(regoFacts('packages := 1').package).toBeUndefined();
  });
});

describe('answers', () => {
  const need = (path: string[]) => ({ path, ownPackage: false });

  it('prefers the longest package that starts the reference', () => {
    const authz = regoFacts('package authz\nallow := 1');
    const rbac = regoFacts('package authz.rbac\nallow := 1');
    const ref = need(['authz', 'rbac', 'allow']);
    expect(answers(ref, rbac)).toBeGreaterThan(answers(ref, authz));
    expect(answers(ref, authz)).toBeGreaterThan(0);
    expect(answers(need(['authz']), rbac)).toBeGreaterThan(0);
    expect(answers(need(['other']), rbac)).toBe(0);
  });

  it("wants the rest of a test file's own package from a module without tests", () => {
    const test = regoFacts('package authz\ntest_a if allow\nhelper := 1');
    const [own] = needsOf(test, 'authz_test.rego');
    expect(own).toEqual({ path: ['authz'], ownPackage: true });
    expect(answers(own!, test)).toBe(0);
    expect(answers(own!, regoFacts('package authz\nallow := 1'))).toBeGreaterThan(0);
    expect(answers(own!, regoFacts('package authz.x\nallow := 1'))).toBe(0);
    // A policy that carries its own tests needs nothing else of its package.
    expect(needsOf(test, 'authz.rego')).toEqual([]);
  });
});
