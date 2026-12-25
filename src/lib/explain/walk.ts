/**
 * The trace as readable lines, one per place in the policy.
 *
 * The lines keep the shape of `opa eval --explain full --format pretty`: the
 * location, a bar per level, the operation, the expression and its variables.
 * What differs is that a body evaluated for 20 containers is written once,
 * with counts, so the length follows the policy and not the input; that an
 * expression is the author's, not the parts the compiler made of it; and that
 * `Redo` and `Index` are left out.
 */
import type { Analyzer } from './causes.js';
import { isGenerated, pathKey, readVars } from './text.js';
import type { Frame, Run, Step } from './trace.js';
import { maskSecrets } from './values.js';

/** One condition of a body, over every time the body was evaluated. */
interface Entry {
  text: string;
  row: number;
  held: number;
  failed: number;
  /** The evaluation whose variables are shown: a failed one if there is any. */
  run?: Run;
  frames: Frame[];
}

function entriesOf(frames: readonly Frame[], analyzer: Analyzer): Entry[] {
  const entries = new Map<string, Entry>();
  for (const frame of frames) {
    const last = new Map<Entry, Step>();
    for (const step of frame.steps) {
      if (step.text === 'true' || step.text.startsWith('internal.print(')) continue;
      const own = analyzer.source.textOf(step);
      const key = own ? `${own.row}:${own.col}` : `${step.row} ${step.text}`;
      let entry = entries.get(key);
      if (entry === undefined) {
        const text = analyzer.conditionText(step);
        entry = { text, row: own?.row ?? step.row, held: 0, failed: 0, frames: [] };
        entries.set(key, entry);
      }
      entry.failed += step.fails;
      const failing = step.runs.find((r) => r.failed);
      if (failing !== undefined && !entry.run?.failed) entry.run = failing;
      entry.run ??= step.runs[0];
      for (const run of step.runs) entry.frames.push(...run.frames);
      last.set(entry, step);
    }
    // Only the last of its compiled parts says whether a condition held.
    for (const [entry, step] of last) entry.held += step.runs.length - step.fails;
  }
  return [...entries.values()];
}

const MAX_VALUES = 4;

/** The variables of an evaluation, without the compiler's and what is not for showing. */
export function shownVars(run: Run | undefined, analyzer: Analyzer): string {
  if (run === undefined || run.vars === '') return '';
  const shown = [...readVars(run.vars)].flatMap(([name, value]) => {
    if (isGenerated(name)) return [];
    // The start of a long object says nothing, least of all the field that matters.
    if (/^[{[].*\.\.\.$/s.test(value)) return [];
    const hidden = analyzer.hiddenReason(name, run.step.frame) !== undefined;
    return [`${name}: ${hidden ? '"***"' : maskSecrets(value)}`];
  });
  return shown.length === 0 ? '' : `  {${shown.slice(0, MAX_VALUES).join(', ')}}`;
}

/** A rule such as `kinds := {"Pod", "Job"}`: a name for a value, with nothing to decide. */
const isConstant = (frame: Frame): boolean =>
  frame.kind === 'rule' && frame.exits > 0 && frame.steps.every((s) => s.text === 'true');

const times = (n: number): string => (n > 1 ? ` (x${n})` : '');

export function walk(analyzer: Analyzer): string[] {
  const { source, trace } = analyzer;
  const rows: Array<{ at: string; text: string }> = [];
  const visit = (frames: readonly Frame[], depth: number): void => {
    const [frame] = frames;
    if (frame === undefined || (isConstant(frame) && !analyzer.isDefault(frame))) return;
    const bars = '| '.repeat(depth);
    const at = (row: number): string =>
      frame.file === '' ? `query:${row}` : source.at(frame.file, row);
    const isRule = frame.kind === 'rule';
    if (isRule) {
      const kind = analyzer.isDefault(frame) ? ' (default)' : '';
      rows.push({
        at: at(frame.row),
        text: `${bars}Enter ${frame.text}${kind}${times(frames.length)}`,
      });
    }
    const inner = isRule ? `${bars}| ` : bars;
    for (const entry of entriesOf(frames, analyzer)) {
      const total = entry.held + entry.failed;
      const op = entry.held > 0 ? 'Eval' : 'Fail';
      const count =
        entry.held > 0 && entry.failed > 0
          ? ` (x${total}, failed ${entry.failed})`
          : times(Math.max(entry.held, entry.failed));
      rows.push({
        at: at(entry.row),
        text: `${inner}${op} ${entry.text}${count}${shownVars(entry.run, analyzer)}`,
      });
      const groups = new Map<string, Frame[]>();
      for (const f of entry.frames) {
        const key = `${f.file}:${f.row} ${f.text}`;
        const group = groups.get(key);
        if (group === undefined) groups.set(key, [f]);
        else group.push(f);
      }
      for (const group of groups.values()) visit(group, depth + (isRule ? 2 : 1));
    }
    const exits = frames.reduce((sum, f) => sum + f.exits, 0);
    if (isRule && exits > 0) {
      rows.push({ at: at(frame.row), text: `${inner}Exit ${frame.text}${times(exits)}` });
    }
  };
  visit([trace.query], 0);
  const width = rows.reduce((w, r) => Math.max(w, r.at.length), 0);
  return rows.map((r) => `${r.at.padEnd(width)} ${r.text}`);
}

/** The lines as OPA gave them, repeated ones folded: for a partial evaluation. */
export function foldedLines(analyzer: Analyzer): string[] {
  const { source, trace } = analyzer;
  const counts = new Map<string, number>();
  for (const { file, row, depth, op, text } of trace.lines) {
    const at = file === '' ? `query:${row}` : source.at(file, row);
    const line = `${at} ${'| '.repeat(depth)}${op} ${text}`;
    counts.set(line, (counts.get(line) ?? 0) + 1);
  }
  return [...counts].map(([line, n]) => line + times(n));
}

export interface FiredRules {
  /** Each definition that gave a value: those of the queried rule first. */
  fired: string[];
  /** Rules whose value came from their default. */
  defaults: string[];
  /** Every rule entered. */
  evaluated: string[];
}

export function firedRules(analyzer: Analyzer, targets: readonly string[]): FiredRules {
  const { source, trace } = analyzer;
  const wanted = new Set(targets.map(pathKey));
  const fired = new Map<string, boolean>();
  const defaults = new Set<string>();
  const evaluated = new Set<string>();
  for (const frame of trace.ruleFrames) {
    evaluated.add(frame.text);
    if (frame.exits === 0) continue;
    const name = `${frame.text} (${source.at(frame.file, frame.row)})`;
    const own = wanted.has(pathKey(frame.text));
    if (analyzer.isDefault(frame)) defaults.add(name);
    else if (own || !isConstant(frame)) fired.set(name, own);
  }
  const names = [...fired];
  return {
    fired: [...names.filter(([, own]) => own), ...names.filter(([, own]) => !own)].map(([n]) => n),
    defaults: [...defaults],
    evaluated: [...evaluated],
  };
}
