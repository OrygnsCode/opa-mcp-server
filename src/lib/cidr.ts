/**
 * The addresses at the edges of a network, which are the ones that tell
 * `10.0.0.0/8` from `10.0.0.0/16` in a policy.
 */
import { isIPv4, isIPv6 } from 'node:net';

interface Address {
  bits: 32 | 128;
  n: bigint;
}

function parseAddress(text: string): Address | undefined {
  if (isIPv4(text)) {
    return { bits: 32, n: text.split('.').reduce((n, part) => (n << 8n) | BigInt(part), 0n) };
  }
  if (!isIPv6(text) || /[.%]/.test(text)) return undefined;
  const [head = '', tail] = text.split('::');
  const groups = (part: string): string[] => (part === '' ? [] : part.split(':'));
  const [first, last] = [groups(head), groups(tail ?? '')];
  const zeros = Array.from({ length: 8 - first.length - last.length }, () => '0');
  const n = [...first, ...zeros, ...last].reduce((sum, g) => (sum << 16n) | BigInt(`0x${g}`), 0n);
  return { bits: 128, n };
}

function format({ bits, n }: Address): string {
  const [count, size] = bits === 32 ? [4, 8n] : [8, 16n];
  const parts = Array.from({ length: count }, (_, i) =>
    BigInt.asUintN(Number(size), n >> (BigInt(count - 1 - i) * size)),
  );
  return bits === 32 ? parts.join('.') : parts.map((p) => p.toString(16)).join(':');
}

interface Network {
  bits: 32 | 128;
  first: bigint;
  last: bigint;
}

function parseNetwork(cidr: unknown): Network | undefined {
  const [text, prefix] = typeof cidr === 'string' ? cidr.split('/') : [];
  const address = text === undefined ? undefined : parseAddress(text);
  if (address === undefined || prefix === undefined || !/^\d{1,3}$/.test(prefix)) return undefined;
  const host = address.bits - Number(prefix);
  if (host < 0) return undefined;
  const size = 1n << BigInt(host);
  const first = (address.n / size) * size;
  return { bits: address.bits, first, last: first + size - 1n };
}

/** Is the address in the network? Undefined when either is not one. */
export function isInside(address: unknown, cidr: unknown): boolean | undefined {
  const network = parseNetwork(cidr);
  const found = typeof address === 'string' ? parseAddress(address) : undefined;
  if (network === undefined || found === undefined) return undefined;
  return found.bits === network.bits && found.n >= network.first && found.n <= network.last;
}

/** An address in the network, its last one, and the ones just after and before it. */
export function edgesOf(cidr: unknown): string[] {
  const network = parseNetwork(cidr);
  if (network === undefined) return [];
  const { bits, first, last } = network;
  const inside = last - first > 1n ? first + 1n : first;
  const all = [inside, last, last + 1n, first - 1n].filter(
    (n) => n >= 0n && n < 1n << BigInt(bits),
  );
  return [...new Set(all)].map((n) => format({ bits, n }));
}
