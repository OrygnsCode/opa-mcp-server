import { describe, expect, it } from 'vitest';

import {
  fieldReadOnly,
  ignoredRules,
  inNamespaces,
  missingData,
  moduleFrom,
  namespacesWithChecks,
  namespacesWithTests,
  type PolicyModule,
} from '../../../src/tools/conftest/_policy-rules.js';

const module = (source: string, file = 'p.rego'): PolicyModule =>
  moduleFrom(file, source.startsWith('package') ? source : `package main\n\n${source}`)!;

const ignored = (source: string, file?: string) =>
  ignoredRules([module(source, file)], ['main']).ignored.map((r) => `${r.rule} ${r.why}`);

describe('ignoredRules', () => {
  it.each([
    ['deny := input.kind == "Service"', 'deny (p.rego:3) gives a boolean'],
    ['deny if input.kind == "Service"', 'deny (p.rego:3) gives a boolean'],
    ['deny if {\n  input.a\n}', 'deny (p.rego:3) gives a boolean'],
    ['default deny := false\n\ndeny := true if input.a', 'deny (p.rego:3) gives a boolean'],
    ['deny := count(input.a) > 3', 'deny (p.rego:3) gives a boolean'],
    ['deny := "a" in input.b', 'deny (p.rego:3) gives a boolean'],
    ['deny := "always wrong" if input.a', 'deny (p.rego:3) gives a string'],
    ['deny := {"msg": "x"} if input.a', 'deny (p.rego:3) gives an object'],
    ['deny := {k: v | some k, v in input}', 'deny (p.rego:3) gives an object'],
    ['deny["x"] := true if input.a', 'deny["x"] (p.rego:3) builds an object'],
    ['deny.s3 contains "x" if input.a', 'deny.s3 (p.rego:3) builds an object'],
    ['deny contains ["a", input.b]', 'deny (p.rego:3) holds arrays'],
    ['deny contains msg if {\n  msg := ["a", 1]\n}', 'deny (p.rego:3) holds arrays'],
    ['deny contains 1 if input.a', 'deny (p.rego:3) holds numbers'],
    ['deny_a := true if input.a', 'deny_a (p.rego:3) gives a boolean'],
    ['deny { input.a }', 'deny (p.rego:3) gives a boolean'],
    ['deny = "x" { input.a }', 'deny (p.rego:3) gives a string'],
    ['deny["x"] = true { input.a }', 'deny["x"] (p.rego:3) builds an object'],
  ])('reports %j', (source, expected) => {
    expect(ignored(source)).toEqual([expected]);
  });

  it.each([
    'deny contains "x" if input.a',
    'deny contains msg if {\n  msg := sprintf("%v == 1", [input.a])\n}',
    'deny contains {"msg": "x", "id": 1}',
    'deny contains $"{input.a == 1}"',
    'deny contains msg if { msg := ["a", "b"][_] }',
    'deny contains sprintf(\n  "x %v",\n  [input.a],\n) if input.b',
    'deny contains msg if\n  msg := "a"',
    'deny := ["a"] if input.a',
    'deny := {m | some m in input.a}',
    'deny := set()',
    'deny := violations',
    'deny := {"a"} | {"b"}',
    'deny[msg] { msg := "a" }',
    'deny[{"msg": msg}] { msg := "a" }',
    'deny["x"] { input.a }',
    // Helpers that share the prefix.
    'deny_ports := [22]\ndeny_max := 5\ndeny_all := true\ndeny contains "x" if input.p in deny_ports',
    'deny_reason := "x" if input.a\ndeny contains deny_reason',
    'deny_msg(x) := x\ndeny contains deny_msg("a")',
    'violations contains "x"\ndeny contains v if some v in violations',
    '# deny := true\nnote := "\\ndeny := true"',
  ])('does not report %j', (source) => {
    expect(ignored(source)).toEqual([]);
  });

  it('keeps helpers in test files out of it', () => {
    const source = 'deny_input := {"a": 1} if true\ntest_a if { x with input as deny_input }';
    expect(ignored(source, 'p_test.rego')).toEqual([]);
  });

  it('marks a name conftest does not run as unsure, since it may be a helper', () => {
    const { ignored: found, working } = ignoredRules(
      [module('denyAll contains "x" if input.a\nwarnings contains "y"\ndeny contains "z"')],
      ['main'],
    );
    expect(found.map((r) => [r.rule, r.unsure, r.denies])).toEqual([
      ['denyAll (p.rego:3)', true, true],
      ['warnings (p.rego:4)', true, false],
    ]);
    expect(working).toBe(1);
  });

  it('reports a rule conftest takes for another whose name differs in case', () => {
    expect(ignored('deny_a contains "x"\ndeny_A contains "y"')).toEqual([
      'deny_A (p.rego:4) differs from deny_a only in case, and conftest runs one of the two',
    ]);
  });

  it('looks at the tested packages only', () => {
    const modules = [module('deny contains "x"'), module('package other\n\ndeny := true')];
    expect(ignoredRules(modules, ['main'])).toEqual({ ignored: [], working: 1 });
    expect(ignoredRules(modules, ['oth*']).ignored).toHaveLength(1);
  });
});

describe('packages', () => {
  const modules = [
    module('package main\n\nwarn contains "x"'),
    module('package terraform.s3\n\ndeny contains "x"'),
    module('package lib["k8s"]\n\nis_pod if input.kind == "Pod"'),
    module('package main_test\n\ntest_a if true'),
    module('package other_test\n\ntodo_test_a if true'),
  ];

  it('lists those with checks and those with tests', () => {
    expect(namespacesWithChecks(modules)).toEqual(['main', 'terraform.s3']);
    expect(namespacesWithTests(modules)).toEqual(['main_test', 'other_test']);
    expect(modules[2]!.package).toBe('lib.k8s');
  });

  it("matches a namespace the way Go's path.Match does", () => {
    expect(inNamespaces('terraform.s3', ['terraform.*'])).toBe(true);
    expect(inNamespaces('terraform.s3', ['*'])).toBe(true);
    expect(inNamespaces('terraform.s3', ['terraform?s[0-9]'])).toBe(true);
    expect(inNamespaces('terraform.s3', ['terraform', 's3'])).toBe(false);
    expect(inNamespaces('terraformXs3', ['terraform.s3'])).toBe(false);
    expect(inNamespaces('a', ['[', 'b'])).toBe(false);
  });
});

describe('missingData', () => {
  it('names what the tested rules read and nothing provides', () => {
    const modules = [
      module(
        'import data.allowed\nimport data.lib.k8s\nimport data.lib.gone\n\ndeny contains "x" if {\n  data.denylist["types"][_] == input.t\n  data.conftest.file.name\n  k8s.f\n}\ntest_a if data.fixtures.a',
      ),
      module('package lib.k8s\n\nf := data.labels'),
      module('package unrelated\n\ndeny contains "x" if data.elsewhere'),
    ];
    expect(missingData(modules, ['main'])).toEqual([
      'data.allowed',
      'data.denylist',
      'data.labels',
      'data.lib.gone',
    ]);
  });
});

describe('fieldReadOnly', () => {
  const field = (...sources: string[]) =>
    fieldReadOnly(
      sources.map((s) => module(s)),
      ['main'],
    );

  it('gives a field when the policy reads input as one file', () => {
    expect(field('deny contains "x" if input.kind == "Pod"')).toBe('kind');
    expect(field('deny contains $"{input["my-key"]}"')).toBe('my-key');
  });

  it.each([
    'deny contains "x" if input[_].contents.kind == "Pod"',
    'deny contains "x" if {\n  some f in input\n  f.contents.kind == "Pod"\n}',
    'import input as files\n\ndeny contains "x" if files[_].path',
    'deny contains "x" if { count(input) > 1; input.kind }',
    'deny contains "x" if data.a.b',
  ])('gives none for %j', (source) => {
    expect(field(source)).toBeUndefined();
  });

  it('follows the packages the rules use', () => {
    expect(
      field(
        'deny contains "x" if { input.kind; data.lib.pods[_] }',
        'package lib\n\npods contains p if some p in input',
      ),
    ).toBeUndefined();
  });
});
