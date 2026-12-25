import { expect, it } from 'vitest';

import { wholeFiles } from '../../../src/lib/coverage.js';

// What `opa eval -d /tmp/q/t.rego --coverage` prints on Linux with OPA 1.23.
const at = (row: number) => ({ start: { row, col: 1 }, end: { row, col: 9 } });
const halves = {
  '/tmp/q/t.rego': { covered: [at(10)], covered_lines: 1, coverage: 100 },
  'tmp/q/t.rego': { not_covered: [at(5), at(6), at(7), at(12)], not_covered_lines: 4 },
  'tmp/q/u.rego': { not_covered: [at(3)], not_covered_lines: 1 },
};

it('puts the two halves of a file together', () => {
  expect(wholeFiles(halves, 'linux')).toEqual({
    '/tmp/q/t.rego': {
      covered: [at(10)],
      not_covered: [at(5), at(6), at(7), at(12)],
      covered_lines: 1,
      not_covered_lines: 4,
      coverage: 20,
    },
    '/tmp/q/u.rego': { not_covered: [at(3)], not_covered_lines: 1 },
  });
  expect(wholeFiles(halves, 'win32')).toBe(halves);
});
