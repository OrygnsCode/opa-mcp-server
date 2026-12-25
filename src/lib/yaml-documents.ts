/**
 * Finding the documents of a multi-document YAML file.
 *
 * `opa eval --input`, `opa bench` and `opa exec` read the first document of an
 * input file and say nothing about the rest, so a Kubernetes manifest whose
 * second document breaks the policy comes back clean.
 *
 * No parser is needed to split one: YAML does not allow a line that starts
 * with `---` or `...` and a space or line end inside any content, a block
 * scalar included, so such a line always is a document marker.
 */

export interface YamlDocument {
  text: string;
  /** Holds nothing but blank lines and comments, which YAML reads as null. */
  empty: boolean;
}

/** A line that starts a document, or ends one; both at the start of a line. */
const MARKER = /(?<=^|[\r\n])(?:---|\.\.\.)(?=\s|$)/g;
/** A line with something on it other than a comment. */
const CONTENT = /(?<=^|[\r\n])[^\S\r\n]*[^\s#]/;
/** The same, `%YAML` and `%TAG` lines aside. */
const BEYOND_DIRECTIVES = /(?<=^|[\r\n])(?!%)[^\S\r\n]*[^\s#]/;

/** The documents of `text` in order, the first being the one opa reads. */
export function yamlDocuments(text: string): YamlDocument[] {
  const whole = text.replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n');
  const documents: YamlDocument[] = [];
  /** `%YAML` and `%TAG` lines, which apply to the document after them. */
  let directives = '';

  // Searched rather than split into lines: a file of 130 million blank ones
  // took more memory than there is.
  const close = (start: number, end: number, marked: boolean): void => {
    const own = whole.slice(start, end);
    const content = marked ? own.slice(3) : own;
    if (!marked && !BEYOND_DIRECTIVES.test(content)) {
      for (const [line] of content.matchAll(/(?<=^|\n)%[^\n]*/g)) directives += `${line}\n`;
      return;
    }
    documents.push({ text: directives + own, empty: !CONTENT.test(content) });
    directives = '';
  };

  let start = 0;
  let marked = false;
  for (const { index, 0: marker } of whole.matchAll(MARKER)) {
    close(start, index, marked);
    marked = marker === '---';
    const lineEnd = whole.indexOf('\n', index);
    start = marked ? index : lineEnd === -1 ? whole.length : lineEnd + 1;
  }
  close(start, whole.length, marked);
  return documents;
}

/** How many documents after the first hold something. */
export const documentsUnread = (documents: readonly YamlDocument[]): number =>
  documents.slice(1).filter((d) => !d.empty).length;
