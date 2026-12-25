import { describe, expect, it } from 'vitest';

import { compactDiff } from '../../../src/lib/text-diff.js';

describe('compactDiff()', () => {
  it('has nothing to say about equal texts', () => {
    expect(compactDiff('a\nb\n', 'a\nb\n')).toBeUndefined();
  });

  it('shows changed, added and removed lines with their line numbers', () => {
    expect(compactDiff('a\nb\nc\nd\ne\n', 'a\nB\nc\nd\ne\nf\n')).toBe(
      '@@ -2 +2 @@\n-b\n+B\n@@ -5,0 +6 @@\n+f',
    );
    expect(compactDiff('a\nb\nc\n', 'a\nc\n')).toBe('@@ -2 +1,0 @@\n-b');
    expect(compactDiff('', 'a\n')).toBe('@@ -0,0 +1 @@\n+a');
  });

  it('reports a change of line endings instead of every line', () => {
    expect(compactDiff('a\r\nb\r\n', 'a\nc\n')).toBe(
      'line endings: CRLF to LF\n@@ -2 +2 @@\n-b\n+c',
    );
  });

  it('says so when only the final newline changes', () => {
    expect(compactDiff('a', 'a\n')).toMatch(/newline at the end/);
  });

  it('is cut short for a large change, and stays fast', () => {
    const many = (tag: string) => Array.from({ length: 6000 }, (_, i) => `${tag}${i}`).join('\n');
    const lines = compactDiff(many('a'), many('b'))!.split('\n');
    expect(lines).toHaveLength(81);
    expect(lines.at(-1)).toMatch(/^\.\.\. \d+ more lines$/);
  });
});

describe('compactDiff ignoring whitespace', () => {
  const diff = (before: string, after: string) =>
    compactDiff(before, after, { ignoreWhitespace: true });

  it('shows what a formatter changes besides the indentation, at its line', () => {
    const before = 'package p\n\ndeny[msg] {\n  input.x\n  msg := "a"\n}\n\nallow = true\n';
    const after =
      'package p\n\nimport rego.v1\n\ndeny contains msg if {\n\tinput.x\n\tmsg := "a"\n}\n\nallow := true\n';
    expect(diff(before, after)).toBe(
      [
        '@@ -3 +3,2 @@',
        '-deny[msg] {',
        '+import rego.v1',
        '+deny contains msg if {',
        '@@ -8 +10 @@',
        '-allow = true',
        '+allow := true',
      ].join('\n'),
    );
  });

  it('is undefined when only whitespace and line endings differ', () => {
    expect(diff('a {\r\n    b == 1\r\n}\r\n', 'a {\n\tb == 1\n\n}\n')).toBeUndefined();
  });

  it('names the line before an insertion, blank lines counted', () => {
    expect(diff('a\n\nb\n', 'a\n\nb\n\nc\n')).toBe('@@ -3,0 +5 @@\n+c');
    expect(diff('', 'a\n')).toBe('@@ -0,0 +1 @@\n+a');
  });
});
