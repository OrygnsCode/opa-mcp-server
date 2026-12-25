import { describe, expect, it } from 'vitest';

import { opaErrorLine } from '../../../src/lib/opa-message.js';

describe('opaErrorLine', () => {
  it.each([
    [
      'failed to format Rego source file: 2 errors occurred:\na.rego:5: rego_parse_error: x\na.rego:6: y',
      'a.rego:5: rego_parse_error: x (and 1 more)',
    ],
    [
      'error: load error: 1 error occurred during loading: a.rego:5: rego_parse_error: x\n\tdeny',
      'a.rego:5: rego_parse_error: x',
    ],
    ['error: 2 errors occurred during loading:\r\n\r\na:1: x\r\nb:2: y\r\n', 'a:1: x (and 1 more)'],
    ['Warning: something\nerror: entrypoint not found', 'entrypoint not found'],
    ['', undefined],
    ['\n \n', undefined],
  ])('%j', (output, line) => {
    expect(opaErrorLine(output)).toBe(line);
  });

  it('looks through every stream given', () => {
    expect(opaErrorLine('', 'error: on stdout')).toBe('on stdout');
  });
});
