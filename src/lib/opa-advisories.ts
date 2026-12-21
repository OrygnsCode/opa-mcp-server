/**
 * Published OPA security advisories that reach the way this server runs the
 * `opa` CLI: evaluation, partial evaluation, formatting, compiling and
 * building or verifying bundles. Advisories for the OPA server's REST API
 * alone are left out, since the server runs `opa` as a CLI. Taken from
 * https://github.com/open-policy-agent/opa/security/advisories and the
 * GitHub advisory database, which also holds older ones filed against the Go
 * module; checked at each release, so a notice names what was known when
 * this version was released.
 */
import { compareVersions, isBefore } from './versions.js';

export type Severity = 'critical' | 'high' | 'medium' | 'low';

export interface OpaAdvisory {
  id: string;
  severity: Severity;
  /** First affected version, inclusive; affected from the start when absent. */
  from?: string;
  /** The first version with the fix. */
  fixed: string;
  /** What goes wrong, in a few words. */
  summary: string;
}

export const OPA_ADVISORIES: readonly OpaAdvisory[] = [
  {
    id: 'GHSA-3286-9922-cjp3',
    severity: 'critical',
    from: '0.56.0',
    fixed: '1.23.2',
    summary: 'an empty set changed in place leaks into other policies',
  },
  {
    id: 'GHSA-9fg8-2894-vcxm',
    severity: 'high',
    fixed: '1.23.3',
    summary:
      'partial evaluation and optimized builds drop a defined-check used only under negation',
  },
  {
    id: 'GHSA-23v7-jj5x-3vqm',
    severity: 'high',
    from: '0.22.1',
    fixed: '1.23.3',
    summary: 'an optimized bundle with several entrypoints can evaluate the wrong negation',
  },
  {
    id: 'GHSA-7f3v-xhx9-r8wj',
    severity: 'high',
    from: '0.37.0',
    fixed: '1.23.3',
    summary: 'a Wasm policy calling json.is_valid can corrupt the Wasm heap',
  },
  {
    id: 'GHSA-g2pf-6v5v-qcc8',
    severity: 'high',
    from: '0.22.0',
    fixed: '1.21.3',
    summary: 'unsigned bundles are accepted when verification is configured without a key ID',
  },
  {
    id: 'GHSA-pf4h-74fx-87r6',
    severity: 'high',
    from: '1.10.0',
    fixed: '1.20.1',
    summary: 'decimals with trailing zeros compare wrongly',
  },
  {
    id: 'GHSA-f524-rf33-2jjr',
    severity: 'high',
    from: '0.40.0',
    fixed: '0.43.1',
    summary: 'the `with` keyword can mock a built-in the compiler marks unsafe',
  },
  {
    id: 'GHSA-j899-53v3-qr3r',
    severity: 'medium',
    from: '0.43.0',
    fixed: '1.23.3',
    summary: 'object.subset lets repeated array elements stand in for missing set elements',
  },
  {
    id: 'GHSA-5g9p-48c5-fv9h',
    severity: 'medium',
    fixed: '1.23.3',
    summary: 'glob.match rule indexing can skip rule bodies',
  },
  {
    id: 'GHSA-3vxw-p2w9-mgrj',
    severity: 'medium',
    from: '1.8.0',
    fixed: '1.23.3',
    summary: 'object lookups can miss keys when an object comprehension repeats a key',
  },
  {
    id: 'GHSA-2m4x-4q9j-w97g',
    severity: 'high',
    fixed: '0.42.0',
    summary: 'a crafted policy can crash the compiler',
  },
  {
    id: 'GHSA-x7f3-62pm-9p38',
    severity: 'high',
    fixed: '0.40.0',
    summary: 'a crafted policy can make the parser read out of bounds and crash',
  },
  {
    id: 'GHSA-c77r-fh37-x2px',
    severity: 'medium',
    fixed: '0.68.0',
    summary: "on Windows, a UNC path makes opa send the user's NTLM hash to a remote SMB server",
  },
  {
    id: 'GHSA-hcw3-j74m-qc58',
    severity: 'medium',
    from: '0.33.1',
    fixed: '0.37.2',
    summary: 'opa fmt can reorder array literals',
  },
];

const RANK: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 };

/**
 * The advisories that affect `version`, most severe first. Empty for a
 * version that cannot be read, since nothing can be said about it.
 */
export function opaAdvisoriesFor(
  version: string,
  advisories: readonly OpaAdvisory[] = OPA_ADVISORIES,
): OpaAdvisory[] {
  if (compareVersions(version, version) === undefined) return [];
  return advisories
    .filter(
      (a) => isBefore(version, a.fixed) && (a.from === undefined || !isBefore(version, a.from)),
    )
    .sort((a, b) => RANK[a.severity] - RANK[b.severity]);
}
