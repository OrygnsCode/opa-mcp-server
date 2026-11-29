/**
 * The warnings `opa build` and `opa sign` print when they succeed, each with
 * the indented lines that follow it.
 *
 * OPA 1.23 and later root a bundle at the directory holding its `.manifest`,
 * even one below the path given, and warn about the policy and data files
 * that leaves out. Every version warns when it finds a `.manifest` outside
 * bundle mode, which it then ignores. Both change what the archive holds, so
 * a success that drops them would hide that.
 */
export function opaWarnings(...streams: string[]): string[] {
  const warnings: string[] = [];
  let open = false;
  for (const line of streams.join('\n').split(/\r?\n/)) {
    const head = /^Warning:\s*(.*)$/.exec(line);
    if (head) {
      warnings.push(head[1]!.trim());
      open = true;
    } else if (open && /^\s+\S/.test(line)) {
      warnings[warnings.length - 1] += `\n${line.trim()}`;
    } else {
      open = false;
    }
  }
  return warnings;
}

/**
 * The directory OPA 1.23 and later rooted a bundle at, from the warning it
 * prints when that is below the path it was given. OPA quotes it as a Go
 * string, so backslashes come doubled.
 */
export function rerootedAt(warnings: readonly string[]): string | undefined {
  for (const warning of warnings) {
    const quoted = /is rooted at "((?:[^"\\]|\\.)*)"/.exec(warning)?.[1];
    if (quoted !== undefined) return quoted.replace(/\\(.)/g, '$1');
  }
  return undefined;
}
