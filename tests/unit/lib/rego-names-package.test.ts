import { describe, expect, it } from 'vitest';

import { packageHead } from '../../../src/lib/rego-names.js';
import { PACKAGE_HEAD_CASES } from '../../fixtures/package-head-cases.js';

describe('packageHead', () => {
  it.each(PACKAGE_HEAD_CASES)('reads %s', (_name, source, head) => {
    expect(packageHead(source)).toBe(head);
  });

  it('reads input of any size without running out of stack', () => {
    const spaces = ' '.repeat(9_000_000);
    expect(packageHead(`${spaces}package system\n`)).toBe('system');
    const comments = '# c\n'.repeat(2_500_000);
    expect(packageHead(`${comments}package app\n`)).toBe('app');
  });

  it('is undefined for empty source', () => {
    expect(packageHead('')).toBeUndefined();
    expect(packageHead('   \n# only a comment\n')).toBeUndefined();
  });
});
