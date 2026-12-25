/** The patterns `--ignore` and go-getter take, matched as Go matches them. */

/**
 * Go's `path/filepath.Match` for one segment, as a RegExp, or undefined for
 * a malformed pattern: `*` is any run of characters, `?` one character,
 * `[...]` a class of characters and ranges, `[^...]` its negation. A range
 * whose ends are reversed matches nothing, as in Go. A backslash is a
 * separator on Windows and was split on already, so there are no escapes.
 */
export function goPattern(segment: string): RegExp | undefined {
  const chars = Array.from(segment);
  const lit = (c: string) => `\\u{${c.codePointAt(0)!.toString(16)}}`;
  let re = '';
  for (let i = 0; i < chars.length; i++) {
    const c = chars[i]!;
    if (c === '*') re += '.*';
    else if (c === '?') re += '.';
    else if (c !== '[') re += lit(c);
    else {
      let j = i + 1;
      let negated = false;
      if (chars[j] === '^') {
        negated = true;
        j++;
      }
      const parts: string[] = [];
      let ranges = 0;
      for (;;) {
        if (j >= chars.length) return undefined;
        if (chars[j] === ']' && ranges > 0) break;
        const lo = chars[j]!;
        if (lo === '-' || lo === ']') return undefined;
        j++;
        if (j >= chars.length) return undefined;
        let hi = lo;
        if (chars[j] === '-') {
          const h = chars[j + 1];
          if (h === undefined || h === '-' || h === ']') return undefined;
          hi = h;
          j += 2;
          if (j >= chars.length) return undefined;
        }
        if (lo.codePointAt(0)! <= hi.codePointAt(0)!) parts.push(`${lit(lo)}-${lit(hi)}`);
        ranges++;
      }
      if (parts.length === 0) re += negated ? '.' : '(?!)';
      else re += `[${negated ? '^' : ''}${parts.join('')}]`;
      i = j;
    }
  }
  return new RegExp(`^${re}$`, 'su');
}

/**
 * Does `opa --ignore` leave out an entry of this name? With a backslash, which
 * escapes on one system and separates on another, the answer is no.
 */
export const isIgnored = (name: string, patterns: readonly string[]): boolean =>
  patterns.some((p) => !p.includes('\\') && goPattern(p)?.test(name) === true);
