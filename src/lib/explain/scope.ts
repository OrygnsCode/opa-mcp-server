/**
 * The expressions evaluated before a condition, as one conjunction OPA can
 * run again. Each function on the way gets its variables renamed, so that two
 * bodies with a variable `x` do not meet in one query.
 */
import {
  bindingsIn,
  defineNames,
  isGenerated,
  readPiece,
  refsIn,
  renameVars,
  wholeRef,
  type Piece,
} from './text.js';

export class Scope {
  /** What each compiler-made variable stands for, as shown. */
  readonly names = new Map<string, string>();
  /** Variables that have a value by now. */
  readonly bound = new Set<string>();
  lines: string[] = [];
  /** Variables taking the elements of a collection in turn. */
  loops: string[] = [];
  /** The `with` modifiers in force, as they follow an expression. */
  modifiers = '';
  /** False when a step could not be reproduced, a function's parameters for one. */
  complete = true;

  constructor(
    private readonly level: number,
    /** The package whose rules are shown by their bare names, as `data.app`. */
    private readonly pkg: string,
    private readonly isRule: (path: string) => boolean,
  ) {}

  private renamed = 0;

  /**
   * The text as it goes into the query. The variables of a comprehension get
   * names of their own: its body, and that of another with the same variable,
   * may be spelled out further on in the same query.
   */
  rename = (text: string): string => {
    const outer = new Set([...this.bound, ...bindingsIn(text)]);
    const suffix = `_${this.renamed++}`;
    return renameVars(text, (name) => {
      if (name === '_') return name;
      return `v${this.level}_${name}${outer.has(name) ? '' : suffix}`;
    });
  };

  /** The text as it is shown. */
  display = (text: string): string => {
    let out = renameVars(text, (name) => this.names.get(name) ?? (isGenerated(name) ? '_' : name));
    for (const ref of refsIn(out).sort((a, b) => b.start - a.start)) {
      const whole = out.slice(ref.start, ref.end);
      if (ref.root === 'data') {
        out = out.slice(0, ref.start) + this.shortName(whole) + out.slice(ref.end);
      }
    }
    return out;
  };

  /** `allow` for `data.app.allow` read inside `data.app`. */
  shortName(path: string): string {
    if (!path.startsWith(`${this.pkg}.`)) return path;
    const rest = path.slice(this.pkg.length + 1);
    return this.isRule(`${this.pkg}.${rest.split(/[.[(]/)[0]}`) ? rest : path;
  }

  add(text: string): void {
    // print() and trace() write; they decide nothing.
    if (/^(?:internal\.print|trace)\(/.test(text)) return;
    const piece = readPiece(text);
    this.noteLoop(piece);
    this.lines.push(this.rename(text) + this.modifiers);
    defineNames(piece, this.names, this.display);
    for (const name of bindingsIn(text)) this.bound.add(name);
  }

  /** `x = xs[i]` or, inside `every`, `xs[i] = x`, with `x` and `i` new. */
  private noteLoop(piece: Piece): void {
    if (piece.op !== '=') return;
    const [a = '', b = ''] = piece.args;
    for (const [variable, collection] of [
      [a, b],
      [b, a],
    ] as const) {
      const index = /^\[([A-Za-z_]\w*)\]$/.exec(wholeRef(collection)?.path.at(-1) ?? '')?.[1];
      if (index === undefined || this.bound.has(index)) continue;
      if (/^[A-Za-z_]\w*$/.test(variable) && !this.bound.has(variable)) {
        this.loops.push(this.rename(variable));
        return;
      }
    }
  }
}
