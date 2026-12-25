import { describe, expect, it } from 'vitest';

import { edgesOf, isInside } from '../../../src/lib/cidr.js';

describe('edgesOf', () => {
  it.each([
    ['10.0.0.0/8', ['10.0.0.1', '10.255.255.255', '11.0.0.0', '9.255.255.255']],
    ['10.1.2.3/16', ['10.1.0.1', '10.1.255.255', '10.2.0.0', '10.0.255.255']],
    ['192.168.1.7/32', ['192.168.1.7', '192.168.1.8', '192.168.1.6']],
    ['0.0.0.0/0', ['0.0.0.1', '255.255.255.255']],
    ['fd00::/8', ['fd00:0:0:0:0:0:0:1', 'fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff']],
  ])('of %s', (cidr, edges) => {
    expect(edgesOf(cidr).slice(0, edges.length)).toEqual(edges);
  });

  it.each(['10.0.0.1', '10.0.0.0/33', 'x/8', '', 7, null, '::ffff:1.2.3.4/96'])(
    'of %j are none',
    (value) => {
      expect(edgesOf(value)).toEqual([]);
    },
  );
});

it('isInside agrees with the edges, and does not guess', () => {
  for (const cidr of ['10.0.0.0/8', '172.16.0.0/12', '2001:db8::/32']) {
    const [inside, last, after, before] = edgesOf(cidr);
    expect([inside, last, after, before].map((a) => isInside(a, cidr))).toEqual([
      true,
      true,
      false,
      false,
    ]);
  }
  expect(isInside('::1', '10.0.0.0/8')).toBe(false);
  expect(isInside('some-ip', '10.0.0.0/8')).toBeUndefined();
});
