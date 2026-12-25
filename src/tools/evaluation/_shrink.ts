/**
 * Fitting a result under the response cap by giving up what the reader needs
 * least, one kind of content at a time, so that counts and verdicts stay.
 */
import { fitPrefix, type Shrink } from '../../lib/output.js';

/** Something a result can give up: `count` items, of which `keep` retains the first few. */
export interface Cut<T> {
  count: number;
  keep: (kept: number) => T;
}

/** What one step can take out of the data as the steps before it left it. */
export type CutStep<T> = (data: T) => Cut<T>;

/**
 * Take the steps in order. A step whose content is worth giving up entirely
 * before the next one is touched does so; the last one needed keeps as much
 * as fits. Undefined when nothing is left to give up and it still does not fit.
 */
export function shrinkInSteps<T>(steps: ReadonlyArray<CutStep<T>>): Shrink<T> {
  return (data, fits) => {
    let current = data;
    for (const step of steps) {
      const cut = step(current);
      if (cut.count === 0) continue;
      const items = Array.from({ length: cut.count }, (_, i) => i);
      const fitted = fitPrefix(items, (kept) => cut.keep(kept.length), fits);
      if (fitted !== undefined) return fitted;
      current = cut.keep(0);
    }
    return undefined;
  };
}

/** A step whose items say little by themselves, so that filling the cap with some is waste. */
export function allOrNone<T>(step: CutStep<T>): CutStep<T> {
  return (data) => {
    const cut = step(data);
    return { count: Math.min(1, cut.count), keep: (kept) => cut.keep(kept === 0 ? 0 : cut.count) };
  };
}

/** Bytes `value` takes in the response. */
export const jsonBytes = (value: unknown): number =>
  Buffer.byteLength(JSON.stringify(value) ?? '', 'utf8');
