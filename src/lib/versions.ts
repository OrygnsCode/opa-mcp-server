/**
 * Comparing release versions such as `1.23.3`, `v0.69.0` or `1.24.0-rc.1`.
 */

interface Parsed {
  parts: [number, number, number];
  pre: string | undefined;
}

function parse(version: string): Parsed | undefined {
  const m = /^v?(\d{1,6})\.(\d{1,6})\.(\d{1,6})(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/.exec(
    version.trim(),
  );
  if (!m) return undefined;
  return { parts: [Number(m[1]), Number(m[2]), Number(m[3])], pre: m[4] };
}

/** Whether `version` reads as a release version. */
export function isVersion(version: string): boolean {
  return parse(version) !== undefined;
}

/**
 * Negative when `a` comes before `b`, positive when after, 0 when equal; a
 * pre-release comes before its release. Undefined when either is not a
 * version, so no answer is guessed from a string that is not one.
 */
export function compareVersions(a: string, b: string): number | undefined {
  const x = parse(a);
  const y = parse(b);
  if (!x || !y) return undefined;
  for (let i = 0; i < 3; i += 1) {
    const d = x.parts[i]! - y.parts[i]!;
    if (d !== 0) return d;
  }
  if (x.pre === y.pre) return 0;
  if (x.pre === undefined) return 1;
  if (y.pre === undefined) return -1;
  return x.pre < y.pre ? -1 : 1;
}

/** Whether `a` is a version before `b`; false when either is not a version. */
export function isBefore(a: string, b: string): boolean {
  const d = compareVersions(a, b);
  return d !== undefined && d < 0;
}
