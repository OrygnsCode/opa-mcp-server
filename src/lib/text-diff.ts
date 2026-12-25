/**
 * A compact line diff: the changed lines only, under `@@ -line,count +line,count @@`
 * headers as `diff -U0` writes them.
 */

/** Cells of the comparison table above which the changed region is shown whole. */
const MAX_CELLS = 4_000_000;

/** Lines of diff shown for one file. */
const MAX_LINES = 80;

interface Line {
  /** Line number, from 1. */
  n: number;
  text: string;
  /** What the line is compared by. */
  key: string;
}

interface Hunk {
  /** The lines before the change on either side, 0 at the start of the file. */
  oldBefore: number;
  newBefore: number;
  removed: Line[];
  added: Line[];
}

function toLines(text: string, ignoreWhitespace: boolean): Line[] {
  const texts = text.split(/\r?\n/);
  // The newline that ends the file does not start another line.
  if (texts.at(-1) === '') texts.pop();
  const lines = texts.map((t, i) => ({ n: i + 1, text: t, key: t }));
  if (!ignoreWhitespace) return lines;
  return lines
    .map((line) => ({ ...line, key: line.text.replace(/\s+/g, '') }))
    .filter((line) => line.key !== '');
}

function hunksOf(before: Line[], after: Line[]): Hunk[] {
  const same = (i: number, j: number): boolean => before[i]!.key === after[j]!.key;
  let start = 0;
  while (start < before.length && start < after.length && same(start, start)) start++;
  let endOld = before.length;
  let endNew = after.length;
  while (endOld > start && endNew > start && same(endOld - 1, endNew - 1)) {
    endOld--;
    endNew--;
  }
  const a = before.slice(start, endOld);
  const b = after.slice(start, endNew);
  if (a.length === 0 && b.length === 0) return [];
  const at = (i: number, j: number) => ({
    oldBefore: before[i - 1]?.n ?? 0,
    newBefore: after[j - 1]?.n ?? 0,
  });
  if (a.length * b.length > MAX_CELLS) {
    return [{ ...at(start, start), removed: a, added: b }];
  }

  // common[i][j]: the longest common subsequence of a[i..] and b[j..].
  const width = b.length + 1;
  const common = new Uint32Array((a.length + 1) * width);
  for (let i = a.length - 1; i >= 0; i--) {
    for (let j = b.length - 1; j >= 0; j--) {
      common[i * width + j] =
        a[i]!.key === b[j]!.key
          ? common[(i + 1) * width + j + 1]! + 1
          : Math.max(common[(i + 1) * width + j]!, common[i * width + j + 1]!);
    }
  }
  const hunks: Hunk[] = [];
  let open: Hunk | undefined;
  let i = 0;
  let j = 0;
  while (i < a.length || j < b.length) {
    if (i < a.length && j < b.length && a[i]!.key === b[j]!.key) {
      open = undefined;
      i++;
      j++;
      continue;
    }
    if (open === undefined) {
      open = { ...at(start + i, start + j), removed: [], added: [] };
      hunks.push(open);
    }
    const down = i < a.length ? common[(i + 1) * width + j]! : -1;
    const right = j < b.length ? common[i * width + j + 1]! : -1;
    if (down >= right) open.removed.push(a[i++]!);
    else open.added.push(b[j++]!);
  }
  return hunks;
}

const range = (before: number, lines: Line[]): string =>
  // An empty side names the line before it, as diff does.
  `${lines[0]?.n ?? before}${lines.length === 1 ? '' : `,${lines.length}`}`;

/**
 * The changed lines between two versions of a file, or undefined when there
 * are none. With `ignoreWhitespace`, blank lines and lines that differ in
 * whitespace alone are no change, for a formatter that re-indents everything.
 */
export function compactDiff(
  before: string,
  after: string,
  { ignoreWhitespace = false }: { ignoreWhitespace?: boolean } = {},
): string | undefined {
  if (before === after) return undefined;
  const out: string[] = [];
  const crlf = (s: string) => s.includes('\r\n');
  if (!ignoreWhitespace && crlf(before) !== crlf(after)) {
    out.push(crlf(before) ? 'line endings: CRLF to LF' : 'line endings: LF to CRLF');
  }
  const hunks = hunksOf(toLines(before, ignoreWhitespace), toLines(after, ignoreWhitespace));
  for (const h of hunks) {
    out.push(
      `@@ -${range(h.oldBefore, h.removed)} +${range(h.newBefore, h.added)} @@`,
      ...h.removed.map((l) => `-${l.text}`),
      ...h.added.map((l) => `+${l.text}`),
    );
  }
  if (out.length === 0 && ignoreWhitespace) return undefined;
  if (out.length === 0) return 'only the newline at the end of the file changes';
  if (out.length > MAX_LINES) {
    const rest = out.length - MAX_LINES;
    return [...out.slice(0, MAX_LINES), `... ${rest} more lines`].join('\n');
  }
  return out.join('\n');
}
