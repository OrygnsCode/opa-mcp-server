import { describe, expect, it } from 'vitest';

import { OPA_ADVISORIES, opaAdvisoriesFor } from '../../../src/lib/opa-advisories.js';
import { compareVersions, isBefore, isVersion } from '../../../src/lib/versions.js';

describe('compareVersions()', () => {
  it('orders by major, minor and patch, as numbers', () => {
    expect(compareVersions('1.23.3', '1.23.3')).toBe(0);
    expect(compareVersions('1.9.0', '1.10.0')).toBeLessThan(0);
    expect(compareVersions('0.69.0', '1.0.0')).toBeLessThan(0);
    expect(compareVersions('2.0.0', '1.99.99')).toBeGreaterThan(0);
    expect(compareVersions('v1.23.3', '1.23.3')).toBe(0);
  });

  it('puts a pre-release before its release, and ignores build metadata', () => {
    expect(compareVersions('1.24.0-rc.1', '1.24.0')).toBeLessThan(0);
    expect(compareVersions('1.24.0', '1.24.0-rc.1')).toBeGreaterThan(0);
    expect(compareVersions('1.24.0-rc.1', '1.24.0-rc.2')).toBeLessThan(0);
    expect(compareVersions('1.24.0+build.5', '1.24.0')).toBe(0);
  });

  it('gives no answer for something that is not a version', () => {
    expect(compareVersions('dev', '1.0.0')).toBeUndefined();
    expect(compareVersions('1.0', '1.0.0')).toBeUndefined();
    expect(isBefore('dev', '1.0.0')).toBe(false);
    expect(isBefore('1.0.0', 'dev')).toBe(false);
    expect(isVersion('1.23.3')).toBe(true);
    expect(isVersion('1.23')).toBe(false);
  });
});

describe('opaAdvisoriesFor()', () => {
  it('finds nothing for the OPA the package bundles', () => {
    expect(opaAdvisoriesFor('1.23.3')).toEqual([]);
    expect(opaAdvisoriesFor('1.24.0')).toEqual([]);
  });

  it('lists what affects an older OPA, most severe first', () => {
    const ids = opaAdvisoriesFor('1.21.1').map((a) => a.id);
    expect(ids[0]).toBe('GHSA-3286-9922-cjp3');
    expect(ids).toContain('GHSA-g2pf-6v5v-qcc8'); // fixed in 1.21.3
    expect(ids).not.toContain('GHSA-pf4h-74fx-87r6'); // fixed in 1.20.1
    const ranks = opaAdvisoriesFor('1.21.1').map((a) =>
      ['critical', 'high', 'medium', 'low'].indexOf(a.severity),
    );
    expect([...ranks].sort((a, b) => a - b)).toEqual(ranks);
  });

  it('holds to where each range starts and ends', () => {
    // Fixed in 1.23.2, everything else in 1.23.3.
    expect(opaAdvisoriesFor('1.23.2').map((a) => a.id)).not.toContain('GHSA-3286-9922-cjp3');
    expect(opaAdvisoriesFor('1.23.1').map((a) => a.id)).toContain('GHSA-3286-9922-cjp3');
    // Affected from 0.56.0: 0.55.0 is not.
    expect(opaAdvisoriesFor('0.55.0').map((a) => a.id)).not.toContain('GHSA-3286-9922-cjp3');
    // Published as "> 0.22.0".
    expect(opaAdvisoriesFor('0.22.0').map((a) => a.id)).not.toContain('GHSA-23v7-jj5x-3vqm');
    expect(opaAdvisoriesFor('0.22.1').map((a) => a.id)).toContain('GHSA-23v7-jj5x-3vqm');
    // 0.43.1 carries the fix that 0.44.0 also has.
    expect(opaAdvisoriesFor('0.43.0').map((a) => a.id)).toContain('GHSA-f524-rf33-2jjr');
    expect(opaAdvisoriesFor('0.43.1').map((a) => a.id)).not.toContain('GHSA-f524-rf33-2jjr');
    // Only from 1.8.0.
    expect(opaAdvisoriesFor('1.7.0').map((a) => a.id)).not.toContain('GHSA-3vxw-p2w9-mgrj');
  });

  it('says nothing about a version it cannot read', () => {
    expect(opaAdvisoriesFor('edge')).toEqual([]);
  });

  it('has only well-formed entries', () => {
    for (const a of OPA_ADVISORIES) {
      expect(a.id).toMatch(/^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$/);
      if (a.from !== undefined) expect(isBefore(a.from, a.fixed), a.id).toBe(true);
      expect(a.summary.length).toBeLessThan(100);
    }
  });
});
