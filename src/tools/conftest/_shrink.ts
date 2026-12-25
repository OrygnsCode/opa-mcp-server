/**
 * Fitting conftest results into the response cap.
 *
 * What a caller needs from a large run is the verdict, the counts and the
 * failures. The entries with nothing to report go first, then messages from
 * the end: exceptions and skipped rules, warnings, and failures last.
 */
import type { ConftestFileResult } from '../../lib/conftest-cli.js';
import { fitPrefix, type Shrink } from '../../lib/output.js';

export interface Omitted {
  /** Entries with nothing to report that were left out of `results`. */
  cleanResults?: number;
  /** Messages left out of `results`; `summary` counts them all. */
  messages?: number;
}

interface WithResults {
  results: ConftestFileResult[];
  /** What the response cap left out of `results`. */
  omitted?: Omitted;
}

const LISTS = ['failures', 'warnings', 'exceptions', 'skipped'] as const;

export function shrinkResults<T extends WithResults>(): Shrink<T> {
  return (data, fits) => {
    const reporting = data.results.filter((r) => LISTS.some((list) => r[list].length > 0));
    const clean = data.results.length - reporting.length;
    const messages = LISTS.flatMap((list) =>
      reporting.flatMap((r, entry) => r[list].map((_, index) => ({ entry, list, index }))),
    );
    const candidate = (kept: typeof messages): T => {
      const results = new Map<number, ConftestFileResult>();
      for (const { entry, list, index } of kept) {
        const from = reporting[entry]!;
        let to = results.get(entry);
        if (to === undefined) {
          to = { ...from, failures: [], warnings: [], exceptions: [], skipped: [] };
          results.set(entry, to);
        }
        to[list].push(from[list][index]!);
      }
      return {
        ...data,
        results: [...results.entries()].sort(([a], [b]) => a - b).map(([, r]) => r),
        omitted: {
          ...(clean > 0 && { cleanResults: clean }),
          ...(kept.length < messages.length && { messages: messages.length - kept.length }),
        },
      };
    };
    return fitPrefix(messages, candidate, fits);
  };
}
