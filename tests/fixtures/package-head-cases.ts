/**
 * Package declarations and the first package segment OPA reads from each.
 *
 * Every case was read with `opa parse` (OPA 1.23.3): the expected value is the
 * first segment of the package path OPA reports after `data`, or undefined
 * where OPA rejects the module. tests/integration/opa-cli.test.ts checks the
 * same table against the real opa.
 */
export const PACKAGE_HEAD_CASES: Array<[string, string, string | undefined]> = [
  ['a dotted package', 'package system.authz\nx := 1\n', 'system'],
  ['a bare package', 'package system\nx := 1\n', 'system'],
  ['a ref', 'package system["authz"]\nx := 1\n', 'system'],
  ['a byte order mark first', '\uFEFFpackage system.authz\nx := 1\n', 'system'],
  ['comments first', '# comment\n  # another\npackage system.authz\nx := 1\n', 'system'],
  ['CRLF line ends', '\r\n# c\r\npackage system.authz\r\nx := 1\r\n', 'system'],
  ['a line break after package', 'package\nsystem.authz\nx := 1\n', 'system'],
  ['several spaces', 'package   system\nx := 1\n', 'system'],
  ['a comment right after the name', 'package system#c\nx := 1\n', 'system'],
  ['a longer name', 'package systemd\nx := 1\n', 'systemd'],
  ['a data root', 'package data.system.authz\nx := 1\n', 'data'],
  ['another case', 'package Data.system\nx := 1\n', 'Data'],
  ['a quoted name', 'package "system"\nx := 1\n', undefined],
  ['no package', 'x := 1\n', undefined],
  ['a package after an import', 'import rego.v1\npackage system\n', undefined],
  ['packages, not package', 'packages system\nx := 1\n', undefined],
  ['a Unicode digit in the name', 'package system\u0661\nx := 1\n', 'system\u0661'],
  ['a letter from another script first', 'package \u0455ystem\nx := 1\n', undefined],
  ['a letter outside ASCII later', 'package syst\u00E9m\nx := 1\n', undefined],
  ['a fullwidth digit in the name', 'package system\uFF11\nx := 1\n', 'system\uFF11'],
  ['an underscore first', 'package _system\nx := 1\n', '_system'],
  ['a no-break space first', '\u00A0package system\nx := 1\n', undefined],
  ['a vertical tab after package', 'package\vsystem\nx := 1\n', undefined],
  ['a comment between package and the name', 'package # c\nsystem.authz\nx := 1\n', 'system'],
];
