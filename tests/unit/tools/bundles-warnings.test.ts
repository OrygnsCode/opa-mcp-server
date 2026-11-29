import { describe, expect, it } from 'vitest';

import { opaWarnings, rerootedAt } from '../../../src/tools/bundles/_warnings.js';

// What OPA 1.23.0 prints on Windows, with its Go-quoted paths.
const REROOTED =
  'Warning: bundle "b5" is rooted at "b5\\\\inner", which contains its manifest. These files are not included in the bundle:\r\n  b5\\data.json\r\n  b5\\policy.rego\r\n';
const IGNORED_MANIFEST =
  'Warning: .manifest file found in "policies" but -b flag not specified. Manifest will be ignored.\n';

describe('opaWarnings', () => {
  it('keeps the indented lines that follow a warning with it', () => {
    expect(opaWarnings(REROOTED)).toEqual([
      'bundle "b5" is rooted at "b5\\\\inner", which contains its manifest. These files are not included in the bundle:\nb5\\data.json\nb5\\policy.rego',
    ]);
  });

  it('collects warnings from both streams and skips other lines', () => {
    expect(
      opaWarnings(`some output\n${IGNORED_MANIFEST}`, `  indented, not a warning\n${REROOTED}`),
    ).toHaveLength(2);
  });

  it('finds nothing in output without warnings', () => {
    expect(opaWarnings('', '')).toEqual([]);
    expect(opaWarnings('error: load error: bundle b: something')).toEqual([]);
  });
});

describe('rerootedAt', () => {
  it('reads the folder opa rooted the bundle at, unquoting it', () => {
    expect(rerootedAt(opaWarnings(REROOTED))).toBe('b5\\inner');
    expect(rerootedAt(['bundle "b" is rooted at "b/inner", which contains its manifest.'])).toBe(
      'b/inner',
    );
  });

  it('is undefined when no warning says the bundle was re-rooted', () => {
    expect(rerootedAt(opaWarnings(IGNORED_MANIFEST))).toBeUndefined();
    expect(rerootedAt([])).toBeUndefined();
  });
});
