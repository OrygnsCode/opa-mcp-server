/**
 * A scanner for Rego source, following OPA's own (v1/ast/internal/scanner):
 * enough to tell a name in code from the same letters in a comment or a
 * string, for Rego v0 and v1 alike and without running `opa`.
 */

export interface RegoToken {
  kind: 'name' | 'string' | 'number' | 'symbol';
  /** The name, the number, the symbol, or a string's value. */
  text: string;
  /** 1-based. */
  line: number;
  /** The first token on its line. */
  first: boolean;
  /** The code inside a template string's `{...}` parts. */
  inner?: RegoToken[];
}

const NAME = /[A-Za-z_\p{L}][\p{L}\p{Nd}_]*/uy;
const NUMBER = /\d+(?:\.\d+)?(?:[eE][+-]?\d+)?\w*/y;
const SYMBOL = /:=|==|!=|<=|>=|[^\s]/uy;

/**
 * The tokens of `source`, or undefined where OPA's scanner would stop with
 * an error (a string that does not end): such a module does not load.
 */
export function regoTokens(source: string): RegoToken[] | undefined {
  let i = source.startsWith('\uFEFF') ? 1 : 0;
  let line = 1;
  let first = true;

  const match = (re: RegExp): string | undefined => {
    re.lastIndex = i;
    return re.exec(source)?.[0];
  };

  /** Past a plain string that opens at `i`; its value. */
  const string = (): string | undefined => {
    const quote = source[i]!;
    const start = i++;
    for (; i < source.length; i++) {
      const c = source[i]!;
      if (c === '\n') {
        if (quote === '"') return undefined;
        line++;
      } else if (c === '\\' && quote === '"') {
        i++;
      } else if (c === quote) {
        i++;
        const raw = source.slice(start, i);
        if (quote === '`' || !raw.includes('\\')) return raw.slice(1, -1);
        try {
          return JSON.parse(raw) as string;
        } catch {
          return raw.slice(1, -1);
        }
      }
    }
    return undefined;
  };

  /** Past the rest of a template string whose quote is before `i`; its code. */
  const template = (quote: string): RegoToken[] | undefined => {
    const inner: RegoToken[] = [];
    while (i < source.length) {
      const c = source[i++]!;
      if (c === quote) return inner;
      if (c === '\n') {
        if (quote === '"') return undefined;
        line++;
      } else if (c === '\\' && (quote === '"' || source[i] === '{')) {
        i++;
      } else if (c === '{') {
        const part = scan(true);
        if (part === undefined) return undefined;
        for (const token of part) inner.push(token);
      }
    }
    return undefined;
  };

  /** Tokens up to the end, or up to the `}` that closes a template's `{`. */
  const scan = (nested: boolean): RegoToken[] | undefined => {
    const out: RegoToken[] = [];
    let braces = 0;
    const push = (kind: RegoToken['kind'], text: string, at: number, inner?: RegoToken[]) => {
      out.push({ kind, text, line: at, first, ...(inner?.length ? { inner } : {}) });
      first = false;
    };
    while (i < source.length) {
      const c = source[i]!;
      const at = line;
      if (c === '\n') {
        line++;
        first = true;
        i++;
      } else if (c === ' ' || c === '\t' || c === '\r') {
        i++;
      } else if (c === '#') {
        while (i < source.length && source[i] !== '\n') i++;
      } else if (c === '"' || c === '`') {
        const text = string();
        if (text === undefined) return undefined;
        push('string', text, at);
      } else if (c === '$' && (source[i + 1] === '"' || source[i + 1] === '`')) {
        const quote = source[i + 1]!;
        const opened = first;
        i += 2;
        first = false;
        const inner = template(quote);
        if (inner === undefined) return undefined;
        first = opened;
        push('string', '', at, inner);
      } else {
        const name = match(NAME);
        const text = name ?? match(NUMBER) ?? match(SYMBOL);
        if (text === undefined) return undefined;
        const kind = name !== undefined ? 'name' : /^\d/.test(text) ? 'number' : 'symbol';
        i += text.length;
        if (nested && text === '}' && braces-- === 0) return out;
        if (text === '{') braces++;
        push(kind, text, at);
      }
    }
    return nested ? undefined : out;
  };

  return scan(false);
}

/** Every token, those inside template strings included, in source order. */
export function* allTokens(tokens: readonly RegoToken[]): Generator<RegoToken> {
  for (const token of tokens) {
    yield token;
    if (token.inner) yield* allTokens(token.inner);
  }
}
