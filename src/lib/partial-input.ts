/**
 * What partial evaluation does with an input document and a set of unknowns.
 *
 * OPA treats every reference that is an unknown, lies under one, or is a
 * prefix of one as unknown, whatever the input says there. With `input`
 * itself unknown, which is what the tools default to, the whole input is
 * ignored: given `{"role": "admin"}`, the residual still asks for
 * `input.role == "admin"`. Checked against OPA 1.23.0, `opa eval --partial`
 * and `/v1/compile` alike.
 */

/** Where an unknown overlaps a value the input gives. */
export interface IgnoredInput {
  /** The unknown, as given. */
  unknown: string;
  /** The input path whose value OPA does not use, e.g. `input.region`. */
  given: string;
}

export interface PartialInputCheck {
  /** `input` itself is unknown, so OPA uses none of the input. */
  wholeInputIgnored: boolean;
  /** Unknowns below `input` that cover a value the input gives. */
  overlaps: IgnoredInput[];
}

type Segment = string | number;

/**
 * The path below `input` of an unknown such as `input.a["b-c"][0]`, or
 * undefined when it is not an input reference or not one this reads.
 */
export function inputRefPath(ref: string): Segment[] | undefined {
  const head = /^\s*input(?![A-Za-z0-9_])/.exec(ref);
  if (!head) return undefined;
  let rest = ref.slice(head[0].length).trimEnd();
  const path: Segment[] = [];
  while (rest.length > 0) {
    let m: RegExpExecArray | null;
    if ((m = /^\.([A-Za-z_][A-Za-z0-9_]*)/.exec(rest))) {
      path.push(m[1]!);
    } else if ((m = /^\[\s*("(?:[^"\\]|\\.)*")\s*\]/.exec(rest))) {
      path.push(JSON.parse(m[1]!) as string);
    } else if ((m = /^\[\s*(-?\d+)\s*\]/.exec(rest))) {
      path.push(Number(m[1]));
    } else {
      return undefined;
    }
    rest = rest.slice(m[0].length);
  }
  return path;
}

function spell(path: Segment[]): string {
  return (
    'input' +
    path
      .map((s) =>
        typeof s === 'number'
          ? `[${s}]`
          : /^[A-Za-z_][A-Za-z0-9_]*$/.test(s)
            ? `.${s}`
            : `[${JSON.stringify(s)}]`,
      )
      .join('')
  );
}

/**
 * The deepest path, at least one segment down, at which `input` gives a
 * value on the way to `path`, or undefined when it gives none. Any value
 * there is unknown to OPA: a scalar or a container on the way, or the value
 * at `path` itself.
 */
function givenAlong(input: unknown, path: Segment[]): Segment[] | undefined {
  let current = input;
  for (let i = 0; i < path.length; i++) {
    if (current === null || typeof current !== 'object')
      return i > 0 ? path.slice(0, i) : undefined;
    const segment = path[i]!;
    const next = Array.isArray(current)
      ? typeof segment === 'number'
        ? (current[segment] as unknown)
        : undefined
      : typeof segment === 'string'
        ? (current as Record<string, unknown>)[segment]
        : undefined;
    if (next === undefined) return i > 0 ? path.slice(0, i) : undefined;
    current = next;
  }
  return path;
}

/** Which parts of `input` partial evaluation with `unknowns` will not use. */
export function checkPartialInput(input: unknown, unknowns: readonly string[]): PartialInputCheck {
  const check: PartialInputCheck = { wholeInputIgnored: false, overlaps: [] };
  if (input === undefined) return check;
  // An empty object gives nothing to ignore.
  const empty =
    typeof input === 'object' &&
    input !== null &&
    !Array.isArray(input) &&
    Object.keys(input).length === 0;
  for (const unknown of unknowns) {
    const path = inputRefPath(unknown);
    if (path === undefined) continue;
    if (path.length === 0) {
      if (!empty) check.wholeInputIgnored = true;
      continue;
    }
    const given = givenAlong(input, path);
    if (given !== undefined) check.overlaps.push({ unknown, given: spell(given) });
  }
  return check;
}

export const WHOLE_INPUT_IGNORED =
  'With `input` unknown, which is also what no `unknowns` means, OPA ignores the input given: the residual still asks for every input field, as if none had been passed.';

export const WHOLE_INPUT_IGNORED_HINT =
  'Name only the parts that stay unknown, for example `unknowns: ["input.region"]`; the rest of the input is then substituted.';

/** One warning per overlap, naming the value OPA does not use. */
export function overlapWarnings(overlaps: readonly IgnoredInput[]): string[] {
  return overlaps.map(
    ({ unknown, given }) =>
      `The input gives a value at ${given}, which overlaps the unknown ${unknown}: OPA treats ${given} as unknown and does not use that value.`,
  );
}
