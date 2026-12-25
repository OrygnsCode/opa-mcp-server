/**
 * Whether a comparison of a policy as Rego v1 and v2 says anything about a
 * `not` that reads differently in v2.
 *
 * That the two gave the same answers for every input tried means little when
 * none of the inputs got as far as the `not`, or past what follows it: claims
 * come from a token no made-up input holds, and a rule beside it gives answers
 * enough to look well tried.
 */
import type { FileCoverage } from './coverage.js';
import { coverageOf, type EvalSide } from './eval-inputs.js';
import { mapLimit } from './map-limit.js';
import type { OpaCli } from './opa-cli.js';
import type { FoundNegation } from './rego-v2.js';
import { INLINE_TEMP_PATH_PATTERN } from './tool-helpers.js';

/** Inputs of the caller's looked at one by one. */
const MAX_ALONE = 20;

/** What takes a value apart, so that leaving out a field of the input does not leave out the value. */
const DECODES =
  /\b(?:io\.jwt\.|json\.unmarshal|yaml\.unmarshal|base64\.|base64url\.|hex\.decode|urlquery\.|graphql\.)/;

type Coverage = ReadonlyArray<Record<string, FileCoverage>>;

const slashed = (path: string): string => path.replace(/\\/g, '/').toLowerCase();

function covers(
  coverage: Coverage,
  path: string | undefined,
  { row, col }: { row: number; col: number },
): boolean {
  const isFile = (name: string): boolean =>
    path === undefined
      ? INLINE_TEMP_PATH_PATTERN.test(name)
      : slashed(name) === slashed(path) || slashed(path).endsWith(slashed(name));
  return coverage.some((files) =>
    Object.entries(files).some(
      ([name, file]) =>
        isFile(name) &&
        file.covered?.some(({ start }) => start.row === row && start.col === col) === true,
    ),
  );
}

export interface Unsettled {
  negation: FoundNegation;
  /** Its rule held with it, but never while a value inside it was missing. */
  isReached: boolean;
}

/** Those of the negations the inputs tried say nothing about. */
export async function unsettled(
  opa: OpaCli,
  policy: Omit<EvalSide, 'compatible'>,
  {
    query,
    negations,
    inputs,
    textOf,
  }: {
    query: string;
    negations: readonly FoundNegation[];
    inputs: ReadonlyArray<{ doc: unknown; isGiven: boolean }>;
    /** The text of the module a negation is in. */
    textOf: (negation: FoundNegation) => string;
  },
  signal?: AbortSignal,
): Promise<Unsettled[]> {
  const cover = (docs: readonly unknown[], v2: boolean): Promise<Coverage> =>
    coverageOf(
      opa,
      { ...policy, ...(v2 ? { compatible: 'v2' as const } : {}) },
      { term: query, inputs: docs },
      signal,
    );
  // As v2 the `not` itself is covered whenever it is evaluated, and as v1 only
  // when every value inside it was there.
  const all = await cover(
    inputs.map(({ doc }) => doc),
    true,
  );
  const isReached = ({ path, place, definition }: FoundNegation): boolean =>
    covers(all, path, place) && covers(all, path, definition);
  const open = negations.filter((n) => !isReached(n));
  let untested = negations.filter((n) => isReached(n) && DECODES.test(textOf(n)));
  if (untested.length > 0) {
    const given = inputs.filter((i) => i.isGiven).slice(0, MAX_ALONE);
    const alone = await mapLimit(given, async ({ doc }) => ({
      v1: await cover([doc], false),
      v2: await cover([doc], true),
    }));
    untested = untested.filter(
      ({ path, place, definition }) =>
        !alone.some(
          ({ v1, v2 }) =>
            covers(v2, path, place) && covers(v2, path, definition) && !covers(v1, path, place),
        ),
    );
  }
  return [
    ...open.map((negation) => ({ negation, isReached: false })),
    ...untested.map((negation) => ({ negation, isReached: true })),
  ];
}
