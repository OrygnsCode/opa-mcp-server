/**
 * The modules behind a trace: which file a name in it stands for, and the
 * definitions and source text in that file.
 */
import { readFile } from 'node:fs/promises';
import { basename } from 'node:path';

import type { ToolEnvelope } from '../../types.js';
import type { OpaCli } from '../opa-cli.js';
import { INLINE_TEMP_PATH_PATTERN, mapSubprocessFailure, tryParseJson } from '../tool-helpers.js';
import { clausesOf, type Clause, type RegoModule, type SourceExpr } from './clauses.js';
import { defineNames, pathKey, readPiece, renameVars } from './text.js';
import type { Frame, Step } from './trace.js';

/** Most modules parsed for one explanation; each is an `opa` process. */
const MAX_MODULES = 12;
const PARSE_CONCURRENCY = 4;

const slashed = (file: string): string => {
  const s = file.replace(/\\/g, '/');
  return process.platform === 'win32' ? s.toLowerCase() : s;
};

export class Sources {
  private readonly byName = new Map<string, string | undefined>();
  private readonly clauses = new Map<string, Clause[]>();
  private readonly labels = new Map<string, string>();

  constructor(
    /** Absolute paths of the modules on disk. */
    readonly files: readonly string[],
    private readonly inline: string | undefined,
  ) {}

  /**
   * The module a trace name stands for; undefined for inline source and for a
   * module that is not a file here. OPA shortens long paths by replacing a
   * part they share with `...`, and prints them relative to where it ran.
   */
  fileOf(name: string): string | undefined {
    if (name === '') return undefined;
    if (this.byName.has(name)) return this.byName.get(name);
    const wanted = slashed(name);
    const gap = wanted.indexOf('...');
    const tail = gap < 0 ? wanted : wanted.slice(gap + 3);
    let matches = this.files.filter((f) => {
      const file = slashed(f);
      if (!file.endsWith(tail)) return false;
      return gap >= 0 || file.length === tail.length || file[file.length - tail.length - 1] === '/';
    });
    if (matches.length > 1 && gap > 0) {
      const head = wanted.slice(0, gap);
      const closer = matches.filter((f) => slashed(f).includes(head));
      if (closer.length > 0) matches = closer;
    }
    // A file at the root of a bundle archive matches nothing on disk.
    const file = matches.sort((a, b) => a.length - b.length)[0];
    this.byName.set(name, file);
    return file;
  }

  /** The file a definition is in, as reported: `<inline>` for the module given as source. */
  fileName(clause: Clause | undefined, frame?: Frame): string {
    if (clause !== undefined) return clause.file ?? '<inline>';
    const name = frame?.file ?? '';
    return this.fileOf(name) ?? (this.inline === undefined ? name : '<inline>');
  }

  private key(name: string): string {
    return this.fileOf(name) ?? (this.inline === undefined ? `?${name}` : '');
  }

  /** Read the modules these trace names stand for, those not read yet. */
  async load(
    names: Iterable<string>,
    opa: OpaCli,
    { v0Compatible }: { v0Compatible?: boolean },
    signal: AbortSignal | undefined,
  ): Promise<ToolEnvelope<never> | undefined> {
    const wanted = [...new Set([...names].map((n) => this.key(n)))].filter(
      (k) => !k.startsWith('?') && !this.clauses.has(k),
    );
    const queue = wanted.slice(0, Math.max(0, MAX_MODULES - this.clauses.size));
    let failure: ToolEnvelope<never> | undefined;
    const worker = async (): Promise<void> => {
      for (let key = queue.shift(); key !== undefined && !failure; key = queue.shift()) {
        const file = key === '' ? undefined : key;
        let source = this.inline;
        if (file !== undefined) source = await readFile(file, 'utf8').catch(() => undefined);
        if (source === undefined) continue;
        const parse = (v0: boolean): ReturnType<OpaCli['parse']> =>
          opa.parse(
            { source, includeLocations: true, ...(v0 ? { v0Compatible: true } : {}) },
            signal,
          );
        let parsed = await parse(v0Compatible === true);
        if (v0Compatible && parsed.stderr.includes('unknown flag')) {
          // `opa parse` before 1.0 reads v0 and has no flag to ask for it.
          parsed = await parse(false);
        }
        failure ??= mapSubprocessFailure(parsed, 'opa');
        const module = tryParseJson<RegoModule>(parsed.stdout);
        if (module !== undefined) this.clauses.set(key, clausesOf(module, file));
      }
    };
    await Promise.all(Array.from({ length: PARSE_CONCURRENCY }, worker));
    return failure;
  }

  /** The definitions of a rule, across the modules read. */
  definitions(path: string): Clause[] {
    const key = pathKey(path);
    return [...this.clauses.values()].flat().filter((c) => pathKey(c.path) === key);
  }

  /** The definition a frame of the trace evaluates. */
  clauseOf(frame: Frame): Clause | undefined {
    const key = pathKey(frame.text);
    const [first, ...others] = (this.clauses.get(this.key(frame.file)) ?? []).filter(
      (c) => c.row === frame.row && pathKey(c.path) === key,
    );
    if (others.length === 0) return first;
    // `p := 1 if input.a else := 2`: told apart by what was evaluated.
    let clause = this.sameRow.get(frame);
    if (clause === undefined) {
      const have = wordsOf(frame.steps.map((s) => (s.text === 'true' ? '' : s.text)).join(' '));
      const score = (c: Clause): number => {
        const own = wordsOf([...c.body, ...c.computed].map((e) => e.text).join(' '));
        if (have.size === 0 || own.size === 0) return have.size === own.size ? 1 : 0;
        const shared = [...have].filter((w) => own.has(w)).length;
        return shared / have.size + shared / own.size / 100;
      };
      clause = [first!, ...others].reduce((best, c) => (score(c) > score(best) ? c : best));
      this.sameRow.set(frame, clause);
    }
    return clause;
  }

  private readonly sameRow = new WeakMap<Frame, Clause>();

  /** The package of the rule a frame evaluates, as `data.app`. */
  packageOf(frame: Frame): string | undefined {
    return this.clauseOf(frame)?.pkg;
  }

  /** `rbac.rego:9`, with as much of the folder as tells two files apart; `line 9` inline. */
  at(name: string, row: number): string {
    const file = this.fileOf(name);
    return this.place(file ?? (this.inline === undefined ? name : undefined), row);
  }

  place(file: string | undefined, row: number): string {
    if (file === undefined || INLINE_TEMP_PATH_PATTERN.test(file)) return `line ${row}`;
    let label = this.labels.get(file);
    if (label === undefined) {
      const parts = file.split(/[\\/]/);
      const same = this.files.filter((f) => f !== file && basename(f) === basename(file));
      let n = 1;
      while (
        n < parts.length &&
        same.some((f) => f.split(/[\\/]/).slice(-n).join('/') === parts.slice(-n).join('/'))
      ) {
        n++;
      }
      label = parts.slice(-n).join('/');
      this.labels.set(file, label);
    }
    return `${label}:${row}`;
  }

  /** The author's text of an expression, or undefined when its module was not read. */
  textOf(step: Step): SourceExpr | undefined {
    const known = this.texts.get(step);
    if (known !== undefined) return known;
    this.matchBody(step.frame);
    return this.texts.get(step);
  }

  private readonly texts = new Map<Step, SourceExpr>();

  /**
   * Match the compiled expressions of a body to the conditions they came
   * from. The compiler splits a condition into one expression per call, all
   * on the condition's rows; where one row holds several conditions, the one
   * that shares the most words is it.
   */
  private matchBody(frame: Frame): void {
    let within: SourceExpr[] | undefined;
    let head: SourceExpr[] = [];
    if (frame.kind === 'rule') {
      const clause = this.clauseOf(frame);
      within = clause?.body;
      head = clause?.computed ?? [];
    } else if (frame.caller !== undefined) {
      const outer = this.textOf(frame.caller.step);
      if (outer !== undefined) within = outer.nested.length > 0 ? outer.nested : [inner(outer)];
    }
    if (within === undefined) return;
    const names = new Map<string, string>();
    for (const step of frame.steps) {
      const text = renameVars(step.text, (name) => names.get(name) ?? name);
      defineNames(readPiece(step.text), names, (t) => renameVars(t, (n) => names.get(n) ?? n));
      const covers = (e: SourceExpr): boolean => e.row <= step.row && step.row <= e.endRow;
      // Those of the body first, which a tie goes to.
      let candidates = [...within.filter(covers), ...head.filter(covers)];
      // The body of `every` or a comprehension is a level of its own in the
      // trace, but the text of one with a single expression is the whole.
      if (candidates.length === 0 && frame.kind === 'body') candidates = within.slice(0, 1);
      if (candidates.length > 1) {
        const have = wordsOf(text);
        const score = (e: SourceExpr): number => {
          const own = wordsOf(e.text);
          const shared = [...own].filter((w) => have.has(w)).length;
          return shared / Math.max(1, own.size) + shared;
        };
        candidates = [...candidates].sort((a, b) => score(b) - score(a));
      }
      if (candidates[0] !== undefined) this.texts.set(step, candidates[0]);
    }
  }
}

const wordsOf = (text: string): Set<string> => new Set(text.match(/\w+/g) ?? []);

const inners = new WeakMap<SourceExpr, SourceExpr>();

/** What a condition holds one level down when that has no text of its own: `x` for `not x`. */
function inner(outer: SourceExpr): SourceExpr {
  const text = outer.text.replace(/^not\s+/, '');
  if (text === outer.text) return outer;
  const known = inners.get(outer) ?? { ...outer, text };
  inners.set(outer, known);
  return known;
}
