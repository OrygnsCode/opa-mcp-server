import { describe, expect, it } from 'vitest';

import {
  AUDIT_REMEDIATION,
  AUDIT_TRIGGER,
  openEnds,
  verifiesSignatures,
} from '../../../src/lib/rego-audit.js';

/** Does the pattern accept this value? Go's `\z` is JavaScript's end of input. */
const accepts = (pattern: string, value: string) =>
  new RegExp(pattern.replace(/\\A/g, '^').replace(/\\z/g, '$')).test(value);

describe('openEnds()', () => {
  it.each([
    ['corp.com', { start: true, end: true, example: 'evilcorp.com' }],
    ['corp\\.com$', { start: true, end: false, example: 'evilcorp.com' }],
    [
      '^https://app\\.corp\\.com',
      { start: false, end: true, example: 'https://app.corp.com.evil.example' },
    ],
    ['.*@acme.com', { start: false, end: true, example: 'me@acme.com.evil.example' }],
    ['^/api/v1', { start: false, end: true, example: '/api/v1-other' }],
    ['admin', { start: true, end: true, example: 'other-admin' }],
    ['(?:admin)', { start: true, end: true, example: 'other-admin' }],
  ])('shows a longer value that %s accepts', (pattern, expected) => {
    expect(openEnds(pattern, true)).toEqual(expected);
    expect(accepts(pattern, expected.example)).toBe(true);
  });

  it.each([
    ['^read|write$', { start: true, end: true }],
    ['^[a-z]+', { start: false, end: true }],
    ['^/users/[^/]+', { start: false, end: true }],
    ['[0-9]{3,}$', { start: true, end: false }],
    ['(corp|acme)\\.com$', { start: true, end: false }],
    ['^v\\d{2}', { start: false, end: true }],
  ])('finds the open end of %s', (pattern, expected) => {
    expect(openEnds(pattern)).toMatchObject(expected);
  });

  it.each([
    '^https://app\\.corp\\.com$',
    '\\Aadmin\\z',
    '^(read|write)$',
    '(^read$|^write$)',
    '(?i)^admin$',
    '^/public/',
    '^/public/.*',
    '\\.corp\\.com$',
    '@corp\\.com$',
    '(^|\\.)corp\\.com$',
    '^app\\.corp\\.com(:\\d+)?$',
    '^[^@]+@corp\\.com$',
    '.*\\.corp\\.com$',
    '[.]corp[.]com$',
    '\\badmin\\b',
    // Matches per line, or cannot be read: not judged.
    '(?m)^admin$',
    '[unclosed',
    '',
  ])('has nothing to say about %j', (pattern) => {
    expect(openEnds(pattern)).toBeUndefined();
  });
});

describe('what the audit reads', () => {
  it('knows a verification from a comment about one', () => {
    expect(verifiesSignatures('x := io.jwt.decode_verify(t, {})')).toBe(true);
    expect(verifiesSignatures('ok if io.jwt.verify_rs256(t, k) # done')).toBe(true);
    expect(verifiesSignatures('# TODO: io.jwt.verify_rs256\nx := io.jwt.decode(t)')).toBe(false);
  });

  it('skips modules that have nothing to check', () => {
    expect(AUDIT_TRIGGER.test('package a\n\nallow if input.user.role == "admin"\n')).toBe(false);
    expect(AUDIT_TRIGGER.test('default allow := true')).toBe(true);
    expect(AUDIT_TRIGGER.test('ok if re_match("a", input.x)')).toBe(true);
  });

  it('has a fix for each check in one line', () => {
    for (const text of Object.values(AUDIT_REMEDIATION)) expect(text).not.toMatch(/\n/);
  });
});
