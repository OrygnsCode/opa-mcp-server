import { describe, expect, it } from 'vitest';

import {
  closeNames,
  dataQuerySegments,
  dataRef,
  describeRules,
  missingDataPrefix,
  noSuchRule,
  ruleAt,
} from '../../../src/lib/loaded-rules.js';
import type { DepsInput, OpaCli } from '../../../src/lib/opa-cli.js';

const RULES = [
  ['app', 'allow'],
  ['app', 'cfg', 'a', 'b'],
  ['app', 'my-pkg', 'allow'],
  ['rbac', 'allow'],
];

/** An OpaCli whose `opa deps` lists `rules`, or fails. */
function opaWith(rules: string[][] | undefined): { opa: OpaCli; calls: DepsInput[] } {
  const calls: DepsInput[] = [];
  const opa = {
    deps: (input: DepsInput) => {
      calls.push(input);
      return Promise.resolve({
        exitCode: rules === undefined ? 1 : 0,
        stdout: JSON.stringify({
          virtual: (rules ?? []).map((r) => [
            { type: 'var', value: 'data' },
            ...r.map((value) => ({ type: 'string', value })),
          ]),
        }),
        stderr: '',
      });
    },
  } as unknown as OpaCli;
  return { opa, calls };
}

describe('dataQuerySegments', () => {
  it.each([
    ['data.app.allow', ['app', 'allow']],
    ['  data.app["my-pkg"].allow ', ['app', 'my-pkg', 'allow']],
    ['data["a.b"][`c d`]', ['a.b', 'c d']],
    ['data.app.deny[_]', ['app', 'deny']],
    ['data.app.deny[msg].code', ['app', 'deny']],
    ['data.list[0].x', ['list']],
    ['data', []],
  ])('%s', (query, segments) => {
    expect(dataQuerySegments(query)).toEqual(segments);
  });

  it.each([
    'input.x',
    'x := data.app.allow',
    'data.app.allow == true',
    'database.x',
    'count(data.a)',
  ])('is undefined for %s', (query) => {
    expect(dataQuerySegments(query)).toBeUndefined();
  });
});

describe('ruleAt', () => {
  it('counts the rule, a value inside it and a package above it', () => {
    expect(ruleAt(['app', 'allow'], RULES)).toBe(true);
    expect(ruleAt(['app', 'cfg', 'a', 'b', 'c'], RULES)).toBe(true);
    expect(ruleAt(['app', 'cfg'], RULES)).toBe(true);
    expect(ruleAt(['app', 'alow'], RULES)).toBe(false);
    expect(ruleAt(['app', 'allowed'], RULES)).toBe(false);
  });
});

describe('noSuchRule', () => {
  it('does not offer the other short names of a long package', async () => {
    const pkg = ['kubernetes', 'admission', 'controller'];
    const { opa } = opaWith(['allow', 'deny', 'cfg'].map((name) => [...pkg, name]));
    const at = `data.${pkg.join('.')}`;
    expect(await noSuchRule(opa, `${at}.alow`, { paths: ['p'] })).toBe(
      `Nothing is defined at ${at}.alow. Did you mean ${at}.allow?`,
    );
  });

  it('names the likely rule for a slip', async () => {
    const { opa, calls } = opaWith(RULES);
    const note = await noSuchRule(opa, 'data.app.alow', { paths: ['p'], v0Compatible: true });
    expect(note).toBe('Nothing is defined at data.app.alow. Did you mean data.app.allow?');
    expect(calls).toEqual([{ paths: ['p'], v0Compatible: true, ref: 'data' }]);
  });

  it('lists what is loaded when nothing is close', async () => {
    const { opa } = opaWith(RULES);
    expect(await noSuchRule(opa, 'data.main.verdict', { source: 'x' })).toBe(
      'Nothing is defined at data.main.verdict. Loaded: data.app (allow); data.app.cfg.a (b); data.app["my-pkg"] (allow); data.rbac (allow).',
    );
  });

  it('says nothing about a rule that exists, another kind of query, or a failed listing', async () => {
    const { opa } = opaWith(RULES);
    expect(await noSuchRule(opa, 'data.app.allow', { source: 'x' })).toBeUndefined();
    expect(await noSuchRule(opa, 'data.app', { source: 'x' })).toBeUndefined();
    expect(await noSuchRule(opa, 'input.x == 1', { source: 'x' })).toBeUndefined();
    expect(await noSuchRule(opaWith(undefined).opa, 'data.x.y', { source: 'x' })).toBeUndefined();
  });

  it('starts no process with nothing loaded', async () => {
    const { opa, calls } = opaWith(RULES);
    expect(await noSuchRule(opa, 'data.x.y', {})).toBeUndefined();
    expect(calls).toHaveLength(0);
  });
});

describe('missingDataPrefix', () => {
  it('gives the full name of a rule asked for without data.', async () => {
    const { opa } = opaWith(RULES);
    expect(await missingDataPrefix(opa, 'rbac.allow', { source: 'x' })).toBe(
      'A rule is addressed as data.<package>.<rule>: try data.rbac.allow.',
    );
    expect(await missingDataPrefix(opa, 'allow', { source: 'x' })).toContain(
      'try data.app.allow or data.app["my-pkg"].allow or data.rbac.allow',
    );
    expect(await missingDataPrefix(opa, 'nothing.here', { source: 'x' })).toBe(
      'A rule is addressed as data.<package>.<rule>.',
    );
  });

  it('is undefined for a query that has the prefix or is not a name', async () => {
    const { opa } = opaWith(RULES);
    expect(await missingDataPrefix(opa, 'data.app.allow', { source: 'x' })).toBeUndefined();
    expect(await missingDataPrefix(opa, 'input.x', { source: 'x' })).toBeUndefined();
    expect(await missingDataPrefix(opa, 'x > 1', { source: 'x' })).toBeUndefined();
  });
});

describe('names in messages', () => {
  it('renders segments that are not identifiers in brackets', () => {
    expect(dataRef(['app', 'my-pkg', 'allow'])).toBe('data.app["my-pkg"].allow');
  });

  it('counts the rules it does not list', () => {
    const many = Array.from({ length: 15 }, (_, i) => ['p', `r${i}`]);
    expect(describeRules(many)).toMatch(/^data\.p \(r0, .*r11\); and 3 more$/);
  });

  it('offers only close names, nearest first', () => {
    expect(closeNames('kubernetes.admision', ['kubernetes.admission', 'x'])).toEqual([
      'kubernetes.admission',
    ]);
    expect(closeNames('alwol', ['allow', 'deny'])).toEqual([]);
    // Compared in full, two such names took gigabytes.
    const long = 'a'.repeat(5_000_000);
    expect(closeNames(`${long}b`, [`${long}c`, 'x'])).toEqual([]);
    expect(closeNames('allw', [long, 'allow'])).toEqual(['allow']);
    expect(closeNames('allwo', ['allow', 'deny'])).toEqual(['allow']);
  });
});
