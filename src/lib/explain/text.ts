/**
 * Reading the expression text OPA prints in a trace.
 *
 * `opa eval --format pretty --explain` prints each compiled expression as
 * Rego: refs in full (`data.rbac.allow`), one call per expression with its
 * result in a generated variable (`count(__local3__, __local4__)`), strings
 * JSON-quoted. That text is regular enough to split without a parser, and
 * can be handed back to OPA as a query. Nothing here reads a policy's own
 * source, which `opa parse` does.
 */

const IDENT_START = /[A-Za-z_]/;
const IDENT_CHAR = /[A-Za-z0-9_]/;
const RESERVED = new Set([
  'and',
  'as',
  'every',
  'false',
  'in',
  'not',
  'null',
  'or',
  'some',
  'true',
  'with',
]);
const CLOSER: Record<string, string> = { '(': ')', '[': ']', '{': '}' };

/** The index just after the quoted string that starts at `i`. */
function skipString(text: string, i: number): number {
  let j = i + 1;
  while (j < text.length && text[j] !== '"') j += text[j] === '\\' ? 2 : 1;
  return Math.min(j + 1, text.length);
}

/** The index just after the bracket that closes the one at `i`. */
function skipBracket(text: string, i: number): number {
  const stack = [CLOSER[text[i]!]!];
  let j = i + 1;
  while (j < text.length && stack.length > 0) {
    const ch = text[j]!;
    if (ch === '"') {
      j = skipString(text, j);
      continue;
    }
    if (CLOSER[ch] !== undefined) stack.push(CLOSER[ch]);
    else if (ch === stack.at(-1)) stack.pop();
    j++;
  }
  return j;
}

/** Split on `separator` where it is not inside a string or a bracket. */
export function splitTop(text: string, separator: string): string[] {
  const parts: string[] = [];
  let from = 0;
  let i = 0;
  while (i < text.length) {
    const ch = text[i]!;
    if (ch === '"') i = skipString(text, i);
    else if (CLOSER[ch] !== undefined) i = skipBracket(text, i);
    else if (text.startsWith(separator, i)) {
      parts.push(text.slice(from, i));
      i += separator.length;
      from = i;
    } else i++;
  }
  parts.push(text.slice(from));
  return parts;
}

export interface TextRef {
  start: number;
  end: number;
  /** The variable it starts from: `input`, `data`, or a local. */
  root: string;
  /** The segments after the root, as written: `.name`, `["my-name"]`, `[i]`. */
  path: string[];
  /** Followed by `(`: the name of a function, not a value. */
  call: boolean;
}

/** Every variable and ref in the text, outermost first, those inside brackets included. */
export function refsIn(text: string, base = 0): TextRef[] {
  const found: TextRef[] = [];
  let i = 0;
  while (i < text.length) {
    const ch = text[i]!;
    if (ch === '"') {
      i = skipString(text, i);
      continue;
    }
    if (/[0-9]/.test(ch)) {
      // A number such as 1e10 holds a letter that starts no name.
      while (i < text.length && /[0-9A-Za-z_.+-]/.test(text[i]!)) {
        if (/[+-]/.test(text[i]!) && !/[eE]/.test(text[i - 1]!)) break;
        i++;
      }
      continue;
    }
    if (!IDENT_START.test(ch)) {
      i++;
      continue;
    }
    const start = i;
    while (i < text.length && IDENT_CHAR.test(text[i]!)) i++;
    const root = text.slice(start, i);
    if (RESERVED.has(root)) continue;
    const path: string[] = [];
    const inner: TextRef[] = [];
    while (i < text.length) {
      if (text[i] === '.' && IDENT_START.test(text[i + 1] ?? '')) {
        const from = i++;
        while (i < text.length && IDENT_CHAR.test(text[i]!)) i++;
        path.push(text.slice(from, i));
      } else if (text[i] === '[') {
        const from = i;
        i = skipBracket(text, i);
        path.push(text.slice(from, i));
        inner.push(...refsIn(text.slice(from + 1, i - 1), base + from + 1));
      } else break;
    }
    found.push({ start: base + start, end: base + i, root, path, call: text[i] === '(' }, ...inner);
  }
  return found;
}

/** Rewrite each variable (the first name of a ref), leaving function names and `input`/`data`. */
export function renameVars(text: string, rename: (name: string) => string): string {
  let out = '';
  let last = 0;
  for (const ref of refsIn(text).sort((a, b) => a.start - b.start)) {
    if (ref.call || ref.root === 'input' || ref.root === 'data') continue;
    out += text.slice(last, ref.start) + rename(ref.root);
    last = ref.start + ref.root.length;
  }
  return out + text.slice(last);
}

/** Is the whole text one ref or variable, and nothing else? */
export function wholeRef(text: string): TextRef | undefined {
  const [ref] = refsIn(text);
  return ref && ref.start === 0 && ref.end === text.length && !ref.call ? ref : undefined;
}

/** A name the compiler made up, for a nested call or a wildcard. */
export function isGenerated(name: string): boolean {
  return /^__local[a-z]?\d+__$/.test(name) || name === '_';
}

/** One compiled expression, taken apart. */
export interface Piece {
  text: string;
  /** What `not` applies to, when the expression is negated. */
  negated?: string;
  /** The operator or function: `=`, `lt`, `count`, `data.lib.ok`; undefined for a bare term. */
  op?: string;
  args: string[];
  /** The modifiers, as ` with input as {...}`; empty when there are none. */
  with: string;
  /** `every`, or an `and` / `or` / `not {...}` holding bodies of its own. */
  block: boolean;
}

export function readPiece(text: string): Piece {
  const [body = '', ...modifiers] = splitTop(text, ' with ');
  const suffix = modifiers.map((m) => ` with ${m}`).join('');
  if (body.startsWith('every ')) return { text, args: [], with: suffix, block: true };
  if (splitTop(body, ' or ').length > 1 || splitTop(body, ' and ').length > 1) {
    return { text, args: [], with: suffix, block: true };
  }
  if (body.startsWith('not ')) {
    const negated = body.slice(4);
    return { text, negated, args: [], with: suffix, block: negated.startsWith('{') };
  }
  const sides = splitTop(body, ' = ');
  if (sides.length === 2) return { text, op: '=', args: sides, with: suffix, block: false };
  const [name] = refsIn(body);
  if (name?.call && name.start === 0 && skipBracket(body, name.end) === body.length) {
    const inside = body.slice(name.end + 1, -1);
    return {
      text,
      op: body.slice(0, name.end),
      args: inside === '' ? [] : splitTop(inside, ', '),
      with: suffix,
      block: false,
    };
  }
  return { text, args: [body], with: suffix, block: false };
}

const INFIX: Record<string, string> = {
  equal: '==',
  neq: '!=',
  gt: '>',
  gte: '>=',
  lt: '<',
  lte: '<=',
  plus: '+',
  minus: '-',
  mul: '*',
  div: '/',
  rem: '%',
  and: '&',
  or: '|',
  'internal.member_2': 'in',
};

/** `[{_ | _ = input.name}, "-x"]`, the parts of a template string, as `$"{input.name}-x"`. */
function templateText(parts: string): string {
  const inside = splitTop(parts.slice(1, -1), ', ').map((part) => {
    const value = /^\{\S+ \| \S+ = (.*)\}$/s.exec(part)?.[1];
    return value === undefined ? part.replace(/^"|"$/g, '') : `{${value}}`;
  });
  return `$"${inside.join('')}"`;
}

/** A call as a person writes it: `count(x) > 3`, not `gt(count(x), 3)`. */
export function callText(op: string, args: readonly string[]): string {
  if (op === 'internal.template_string') return templateText(args[0] ?? '');
  const infix = INFIX[op];
  if (infix !== undefined && args.length === 2) return `${args[0]} ${infix} ${args[1]}`;
  if (op === 'internal.member_3' && args.length === 3)
    return `${args[0]}, ${args[1]} in ${args[2]}`;
  return `${op}(${args.join(', ')})`;
}

/** Shorter than this, `...` is part of a value: OPA's cut leaves 29 bytes and three dots. */
const SHORTEST_CUT = 20;

/**
 * The variable values a trace line ends with, `{x: 1, data.a.b: {"c"}}`, as
 * text. OPA cuts a value short, often inside a string or an object, so a value ends
 * at a balanced `, ` or at the cut, whichever is first.
 */
export function readVars(block: string): Map<string, string> {
  const vars = new Map<string, string>();
  const text = block.startsWith('{') && block.endsWith('}') ? block.slice(1, -1) : block;
  const key = /^(?:data(?:\.\w+|\["(?:[^"\\]|\\.)*"\])+|[A-Za-z_]\w*)(?:\.\w+|\[[^\]]*\])*: /;
  let i = 0;
  while (i < text.length) {
    const m = key.exec(text.slice(i, i + 400));
    if (m === null) break;
    i += m[0].length;
    const from = i;
    let end = -1;
    while (i < text.length && end < 0) {
      const cut = text.indexOf('...', i);
      const ch = text[i]!;
      const next =
        ch === '"' ? skipString(text, i) : CLOSER[ch] !== undefined ? skipBracket(text, i) : i + 1;
      // A cut inside what looks like a string or bracket ended the value there.
      if (cut >= i && cut < next && cut - from >= SHORTEST_CUT) {
        const after = text.slice(cut + 3);
        if (after === '' || (after.startsWith(', ') && key.test(after.slice(2, 402)))) {
          end = cut + 3;
          break;
        }
      }
      if (text.startsWith(', ', i)) end = i;
      else i = next;
    }
    if (end < 0) end = text.length;
    vars.set(m[0].slice(0, -2), text.slice(from, end));
    i = end + 2;
  }
  return vars;
}

/** `data.a["b"].c` spelled one way, whether OPA or a module's head wrote it. */
export const pathKey = (path: string): string => path.replace(/\["([A-Za-z_]\w*)"\]/g, '.$1');

export const oneLine = (text: string): string => text.replace(/\s+/g, ' ').trim();

export const cut = (text: string, max: number): string =>
  text.length > max ? `${text.slice(0, max)}...` : text;

/** Where the outermost comprehensions of a text are. */
function comprehensions(text: string): Array<[start: number, end: number]> {
  const found: Array<[number, number]> = [];
  let i = 0;
  while (i < text.length) {
    const ch = text[i]!;
    if (ch === '"') i = skipString(text, i);
    else if (CLOSER[ch] === undefined) i++;
    else {
      const end = skipBracket(text, i);
      if (ch !== '(' && splitTop(text.slice(i + 1, end - 1), ' | ').length > 1) {
        found.push([i, end]);
        i = end;
      } else i++;
    }
  }
  return found;
}

/**
 * The variables an expression gives a value to outside itself: not those of
 * a comprehension or a nested body, which are gone when it is done.
 */
export function bindingsIn(text: string): string[] {
  if (readPiece(text).block) return [];
  const inner = comprehensions(text);
  return refsIn(text)
    .filter((r) => !r.call && r.root !== 'input' && r.root !== 'data' && r.root !== '_')
    .filter((r) => !inner.some(([start, end]) => r.start >= start && r.start < end))
    .map((r) => r.root);
}

/** The local variables a text names, in order. */
export const variablesIn = (text: string): string[] =>
  refsIn(text)
    .filter((r) => !r.call && r.root !== 'input' && r.root !== 'data' && r.root !== '_')
    .map((r) => r.root);

/**
 * Note what the compiler's variables stand for: after `count(xs, __local1__)`,
 * `__local1__` is `count(xs)`.
 */
export function defineNames(
  piece: Piece,
  names: Map<string, string>,
  display: (text: string) => string,
): void {
  const free = (text: string | undefined): text is string =>
    text !== undefined && isGenerated(text) && text !== '_' && !names.has(text);
  if (piece.op === '=') {
    const [left, right] = piece.args;
    if (free(left)) names.set(left, display(right!));
    else if (free(right)) names.set(right, display(left!));
  } else if (piece.op !== undefined && free(piece.args.at(-1))) {
    names.set(
      piece.args.at(-1)!,
      callText(display(piece.op), piece.args.slice(0, -1).map(display)),
    );
  }
}

/**
 * The rules and functions a text refers to, by path, and whether it takes the
 * rule's value whole (`deny`) or a part of it (`pod_spec.hostNetwork`).
 */
export function ruleRefsIn(text: string, isRule: (path: string) => boolean): Map<string, boolean> {
  const found = new Map<string, boolean>();
  for (const ref of refsIn(text)) {
    if (ref.root !== 'data') continue;
    let path = 'data';
    for (const [i, part] of ref.path.entries()) {
      if (part.startsWith('[') && !part.startsWith('["')) break;
      path += part;
      if (isRule(path)) {
        found.set(path, found.get(path) === true || i === ref.path.length - 1);
        break;
      }
    }
  }
  return found;
}

export const rulesIn = (text: string, isRule: (path: string) => boolean): string[] => [
  ...ruleRefsIn(text, isRule).keys(),
];
