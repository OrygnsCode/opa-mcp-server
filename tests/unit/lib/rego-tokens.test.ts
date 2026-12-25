import { describe, expect, it } from 'vitest';

import { allTokens, regoTokens } from '../../../src/lib/rego-tokens.js';

const names = (source: string): string[] =>
  [...allTokens(regoTokens(source) ?? [])].filter((t) => t.kind === 'name').map((t) => t.text);

describe('regoTokens', () => {
  it('leaves out comments, and only what is one', () => {
    expect(names('a # b "\nc')).toEqual(['a', 'c']);
    expect(names('x := "#"; y')).toEqual(['x', 'y']);
    expect(names('x := `#\n"`; y')).toEqual(['x', 'y']);
    expect(names('x := "\\"#"; y')).toEqual(['x', 'y']);
  });

  it.each([
    ['a nested string holding a #', '$"{count("#")}"'],
    ['a nested string holding the closing quote', '$"{count("\\"")}"'],
    ['an object in the expression', '$"{object.get({"}": "#"}, "a", "}")}"'],
    ['an escaped brace', '$"\\{ # {count("#")}"'],
    ['a template inside a template', '$"{concat("", [$"{count("#")}"])}"'],
    ['a raw template over two lines', '$`a "\n# {count("#")}`'],
  ])('reads on after a template string with %s', (_what, template) => {
    const found = names(`x := ${template}; after(1)`);
    expect(found.at(-1)).toBe('after');
    expect(found.length).toBeGreaterThan(2);
  });

  it('gives a string its value, and a template its code', () => {
    const [plain, raw, template] = regoTokens('"a\\u0062" `c\\d` $"{x}"')!;
    expect([plain!.text, raw!.text]).toEqual(['ab', 'c\\d']);
    expect(template!.inner?.map((t) => t.text)).toEqual(['x']);
  });

  it('numbers lines, and marks the first token on each', () => {
    const tokens = regoTokens('\uFEFFa b\r\n\n  $`x\n` c\nd')!;
    expect(tokens.map((t) => [t.text, t.line, t.first])).toEqual([
      ['a', 1, true],
      ['b', 1, false],
      ['', 3, true],
      ['c', 4, false],
      ['d', 5, true],
    ]);
  });

  it.each(['x := "a\ny"', 'x := `a', 'x := $"{a', 'x := $"{a}\n"', 'x := $"a'])(
    'gives nothing for a string that does not end: %j',
    (source) => {
      expect(regoTokens(source)).toBeUndefined();
    },
  );
});
