/**
 * The coverage `opa eval` reports, by file.
 *
 * For a module loaded by its absolute path OPA lists, except on Windows, what
 * was covered under `/work/p.rego` and what was not under `work/p.rego`, so the
 * file looks fully covered and another one untouched.
 */

export interface CoverageRange {
  start: { row: number; col?: number };
  end: { row: number; col?: number };
}

export interface FileCoverage {
  covered?: CoverageRange[];
  not_covered?: CoverageRange[];
  covered_lines?: number;
  not_covered_lines?: number;
  coverage?: number;
}

/** The files with the two halves of each put together, for modules loaded by absolute paths. */
export function wholeFiles<T extends FileCoverage>(
  files: Record<string, T>,
  platform: NodeJS.Platform = process.platform,
): Record<string, T> {
  if (platform === 'win32') return files;
  const whole: Record<string, T> = {};
  for (const [name, half] of Object.entries(files)) {
    const path = name.startsWith('/') ? name : `/${name}`;
    const other = whole[path];
    if (other === undefined) {
      whole[path] = half;
      continue;
    }
    const covered = (other.covered_lines ?? 0) + (half.covered_lines ?? 0);
    const missed = (other.not_covered_lines ?? 0) + (half.not_covered_lines ?? 0);
    whole[path] = {
      ...other,
      ...half,
      covered: [...(other.covered ?? []), ...(half.covered ?? [])],
      not_covered: [...(other.not_covered ?? []), ...(half.not_covered ?? [])],
      covered_lines: covered,
      not_covered_lines: missed,
      ...(covered + missed > 0
        ? { coverage: Math.round((covered / (covered + missed)) * 10_000) / 100 }
        : {}),
    };
  }
  return whole;
}
