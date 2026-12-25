/**
 * How many of a YAML text's documents conftest reads.
 *
 * conftest splits YAML at the exact bytes `\n---\n`, or `\r\n---\r\n` when
 * the text holds any CRLF at all, and takes the first document of each piece.
 * `--- # deployment`, `--- `, a file that mixes line endings and UTF-16 are
 * all valid YAML that it splits too little, and every document after the
 * first is then dropped without a word while the run passes.
 */

interface YamlDocument {
  /** 1-based line of its `---`, or of its first content without one. */
  line: number;
  /** The text of its marker line, when it has one. */
  marker?: string;
  /** Offset just past the marker line, or of the first content line. */
  start: number;
  /** Its first line of content, without a trailing comment; '' for none. */
  first: string;
  lines: number;
  /** Something in it reads as a mapping, a list, or a form not told apart. */
  structured: boolean;
}

/** What YAML takes as a line break: more than conftest does. */
const LINE_BREAK = /\r\n|[\n\r\u0085\u2028\u2029]/g;

/** Every document in the text, by YAML's own rules. */
function documents(text: string): YamlDocument[] {
  const found: YamlDocument[] = [];
  let current: YamlDocument | undefined;
  const begin = (doc: Pick<YamlDocument, 'line' | 'start' | 'marker'>): YamlDocument => {
    current = { first: '', lines: 0, structured: false, ...doc };
    found.push(current);
    return current;
  };
  const content = (doc: YamlDocument, raw: string): void => {
    const body = raw.trim();
    if (doc.lines === 0) {
      doc.first = body.replace(/\s+#.*$/, '');
      doc.structured = /^[[{?&*!]/.test(body);
    }
    doc.lines++;
    doc.structured ||= /:(?:\s|$)/.test(body) || /^-(?:\s|$)/.test(body);
  };

  let line = 1;
  let at = text.startsWith('\uFEFF') ? 1 : 0;
  LINE_BREAK.lastIndex = at;
  for (;;) {
    const br = LINE_BREAK.exec(text);
    const end = br?.index ?? text.length;
    const next = br === null ? text.length : end + br[0].length;
    const raw = text.slice(at, end);
    if (/^---(?:[ \t]|$)/.test(raw)) {
      const doc = begin({ line, start: next, marker: raw });
      if (/^---[ \t]+[^ \t#]/.test(raw)) content(doc, raw.slice(3));
    } else if (/^\.\.\.(?:[ \t]|$)/.test(raw)) {
      current = undefined;
    } else if (!/^[ \t]*(?:#|$)/.test(raw) && !(current === undefined && raw.startsWith('%'))) {
      content(current ?? begin({ line, start: at }), raw);
    }
    if (br === null) return found;
    at = next;
    line++;
  }
}

/** Offsets at which conftest starts a new piece. */
function pieceStarts(text: string): number[] {
  const br = text.includes('\r\n') ? '\r\n' : '\n';
  const separator = `${br}---${br}`;
  const starts: number[] = [];
  for (let i = text.indexOf(separator); i !== -1;) {
    i += separator.length;
    starts.push(i);
    i = text.indexOf(separator, i);
  }
  // A text that opens with a directive keeps it with its first document.
  return text.startsWith('%') ? starts.slice(1) : starts;
}

export interface YamlReading {
  /** Documents that hold something. */
  total: number;
  /** Those conftest hands to the policy. */
  read: number;
  /** Why the rest are lost and what to change, when some are. */
  fix?: string;
  /** Every document is a plain string or number: probably not YAML at all. */
  plainText: boolean;
}

const HOLDS_NOTHING = /^(?:|null|Null|NULL|~|\[\s*\])$/;

/** Read `text` as conftest does. `utf16` when the file was in that encoding. */
export function readYaml(text: string, utf16 = false): YamlReading {
  const all = documents(text);
  const starts = utf16 ? [] : pieceStarts(text);
  const taken = new Set<number>();
  let total = 0;
  let read = 0;
  let plain = 0;
  let lost: YamlDocument | undefined;
  let piece = 0;
  for (const doc of all) {
    while (piece < starts.length && starts[piece]! <= doc.start) piece++;
    // conftest cut its `---` away, so with nothing under it there is no
    // document here for the piece to begin with.
    if (doc.lines === 0 && piece > 0 && starts[piece - 1] === doc.start) continue;
    const seen = !taken.has(piece);
    taken.add(piece);
    if (doc.lines <= 1 && HOLDS_NOTHING.test(doc.first)) continue;
    total++;
    if (seen) read++;
    else lost ??= doc;
    if (!doc.structured) plain++;
  }
  return {
    total,
    read,
    plainText: total > 0 && plain === total,
    ...(lost !== undefined ? { fix: whyLost(lost, utf16) } : {}),
  };
}

function whyLost(doc: YamlDocument, utf16: boolean): string {
  if (utf16) return 'The file is UTF-16; save it as UTF-8.';
  if (doc.marker === undefined) {
    return `Put a line that is only \`---\` before the document at line ${doc.line}.`;
  }
  if (doc.marker !== '---') {
    return `conftest splits only at a line that is exactly \`---\`; line ${doc.line} is \`${doc.marker.slice(0, 40)}\`.`;
  }
  return `The file mixes LF and CRLF line endings, so the \`---\` at line ${doc.line} is not seen; use one kind.`;
}

/**
 * The same documents, spelled so that conftest reads each of them: LF line
 * endings and a bare `---` between documents. Text with a directive past its
 * start keeps its document marks, which the directive depends on.
 */
export function normalizeYaml(text: string): string {
  const lines = text.replace(/^\uFEFF/, '').split(LINE_BREAK);
  if (lines.slice(1).some((l) => l.startsWith('%'))) return lines.join('\n');
  const out: string[] = [];
  let ended = false;
  for (const line of lines) {
    if (/^---(?:[ \t]|$)/.test(line)) {
      ended = false;
      out.push('---');
      const rest = line.slice(3).trim();
      if (rest !== '' && !rest.startsWith('#')) out.push(rest);
    } else if (/^\.\.\.(?:[ \t]|$)/.test(line)) {
      ended = true;
    } else {
      if (ended && !/^[ \t]*(?:#|$)/.test(line)) {
        ended = false;
        out.push('---');
      }
      out.push(line);
    }
  }
  return out.join('\n');
}
