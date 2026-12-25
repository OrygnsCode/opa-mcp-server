/**
 * Decisions and data filters from a running OPA: values that are not there, and
 * answers that are true and still mislead.
 */
import { beforeEach, describe, expect, it } from 'vitest';

import { call, fakeOpa, POLICIES, policy, reply, type Sent } from './_fake-opa.js';

const { routes, sent, calls } = fakeOpa();

describe('a decision without a value', () => {
  beforeEach(() => {
    routes['GET /v1/policies'] = POLICIES;
    routes['*'] = {};
  });

  it.each([
    ['rbca/allow', 'No policy the server lists defines data.rbca. Top-level packages: rbac, app.'],
    [
      'rbac.alow',
      'No policy the server lists defines data.rbac.alow. data.rbac has: allow, deny, users.',
    ],
    ['app/api/ok', 'No policy the server lists defines data.app.api. data.app has: web.'],
  ])('says where %s stops existing', async (path, reason) => {
    const env = await call('opa_query_decision', { path, input: {} });
    expect(env.data).toEqual({ defined: false, reason });
    expect(sent).toHaveLength(2);
  });

  it('lists the likeliest names of many, and says when there are no policies', async () => {
    const names = Array.from({ length: 30 }, (_, i) => [`rule_${i}`]);
    routes['GET /v1/policies'] = { result: [policy(['big'], [...names, ['allow_read']])] };
    const many = await call('opa_query_decision', { path: 'big/allow_reed', input: {} });
    expect(many.data?.['reason']).toMatch(/ data\.big has: allow_read, .* and 21 more\.$/);
    routes['GET /v1/policies'] = { result: [] };
    const none = await call('opa_query_decision', { path: 'big/allow', input: {} });
    expect(none.data?.['reason']).toBe('The server lists no policies.');
  });

  it('says when the rule is there and has no value, and how to see why', async () => {
    const env = await call('opa_query_decision', { path: 'rbac.allow', input: {} });
    expect(env.data?.['reason']).toMatch(
      /^data\.rbac\.allow is a rule on the server, but it has no value for this input\. .*explain: "full"/,
    );
    const below = await call('opa_query_decision', {
      path: 'rbac.users.bob.role',
      explain: 'full',
    });
    expect(below.data?.['reason']).toBe(
      'data.rbac.users is a rule on the server, but it has no value at data.rbac.users.bob.role without an input.',
    );
  });

  it('asks nothing more about a decision that has a value', async () => {
    routes['POST /v1/data/rbac/allow'] = { result: false };
    expect((await call('opa_query_decision', { path: 'rbac.allow', input: {} })).data).toEqual({
      defined: true,
      result: false,
    });
    expect(sent).toHaveLength(1);
  });

  it.each([
    ['refused', reply(401, { code: 'unauthorized', message: 'no' })],
    ['turned off', reply(403, { code: 'invalid_operation', message: 'Policy API is disabled' })],
    ['broken', new TypeError('fetch failed')],
    ['not what OPA lists', { result: [{ id: 'x', raw: 'package x' }] }],
  ])('answers without a reason when the list of policies is %s', async (_name, answer) => {
    routes['GET /v1/policies'] = answer;
    const env = await call('opa_query_decision', { path: 'rbca/allow', input: {} });
    expect(env).toEqual({ ok: true, data: { defined: false } });
  });

  it('claims nothing about system, which OPA leaves out of the list', async () => {
    const env = await call('opa_query_decision', { path: 'system/authz/allow', input: {} });
    expect(env.data).toEqual({ defined: false });
  });

  it('says when a trace was asked for at a level OPA does not send here', async () => {
    const env = await call('opa_query_decision', {
      path: 'rbac.allow',
      input: {},
      explain: 'fails',
    });
    expect(env.warnings?.[0]).toMatch(/only with `explain: "full"`/);
  });
});

describe('opa_query_decision options', () => {
  it('asks for them by the names OPA has and returns what matters of the answers', async () => {
    routes['POST /v1/data/rbac/allow'] = {
      result: true,
      decision_id: 'b7fb',
      warning: { code: 'api_usage_warning', message: "'input' key missing from the request" },
      provenance: {
        version: '1.23.3',
        build_commit: '709b',
        build_hostname: 'h',
        bundles: { good: { revision: 'rev-42' } },
      },
      rule_labels: [{ id: 'R1' }],
      explanation: ['query:1 Enter data.rbac.allow = _', ''],
    };
    const env = await call('opa_query_decision', {
      path: 'rbac.allow',
      strictBuiltinErrors: true,
      provenance: true,
      ruleLabels: true,
      explain: 'full',
    });
    expect(env).toEqual({
      ok: true,
      data: {
        defined: true,
        result: true,
        decisionId: 'b7fb',
        provenance: { version: '1.23.3', bundles: { good: 'rev-42' } },
        ruleLabels: [{ id: 'R1' }],
        explanation: ['query:1 Enter data.rbac.allow = _'],
      },
      warnings: ["OPA: 'input' key missing from the request"],
    });
    expect(Object.fromEntries(new URLSearchParams(sent[0]!.query))).toEqual({
      explain: 'full',
      pretty: 'true',
      'strict-builtin-errors': 'true',
      provenance: 'true',
      rule_labels: 'true',
    });
  });

  it('says when no rule labels came back, as from an OPA that has none', async () => {
    routes['POST /v1/data/rbac/allow'] = { result: true };
    const env = await call('opa_query_decision', {
      path: 'rbac.allow',
      input: {},
      ruleLabels: true,
    });
    expect(env.warnings).toEqual([expect.stringMatching(/older than OPA 1\.21/)]);
  });

  it('cuts the trace and never the decision', async () => {
    const lines = Array.from({ length: 500 }, (_, i) => `rbac.rego:${i} | Eval input.user`);
    routes['POST /v1/data/rbac/allow'] = { result: { allow: true }, explanation: lines };
    const env = await call<{ result: unknown; explanation: string[] }>(
      'opa_query_decision',
      { path: 'rbac.allow', input: {}, explain: 'full' },
      { maxResponseBytes: 2_000 },
    );
    expect(env.truncated).toBe(true);
    expect(env.data?.result).toEqual({ allow: true });
    expect(env.data?.explanation[0]).toBe(lines[0]);
    expect(env.data).toMatchObject({
      explanationTruncated: { shown: env.data!.explanation.length, total: 500 },
    });
  });
});

describe('data filters that let every row through', () => {
  const FILTER = 'POST /v1/compile/filters/include';
  const VALUE = 'POST /v1/data/filters/include';
  const args = { path: 'filters/include', input: { role: 'admin' }, unknowns: ['input.fruits'] };

  it.each([
    ['sql.postgresql', { query: '' }],
    ['ucast.all', { query: {} }],
    ['lucene.solr', { query: '*:*' }],
  ])('returns one for %s when the rule is true', async (target, result) => {
    routes[FILTER] = { result };
    routes[VALUE] = { result: true };
    const env = await call('opa_compile_query', { ...args, target });
    expect(env).toEqual({ ok: true, data: { target, result } });
    expect(sent[1]).toMatchObject({ call: VALUE, body: { input: { role: 'admin' } } });
  });

  it.each([
    [{ allow: false }, '{"allow":false}'],
    ['denied', '"denied"'],
    [0, '0'],
    [[], '[]'],
    [undefined, 'undefined'],
  ])('refuses one for a rule that is %j', async (value, shown) => {
    routes[FILTER] = { result: { query: '' } };
    routes[VALUE] = value === undefined ? {} : { result: value };
    const env = await call('opa_compile_query', { ...args, target: 'sql.mysql' });
    expect(env.error?.code).toBe('EVAL_ERROR');
    expect(env.error?.message).toContain(`data.filters.include is ${shown} for this input`);
  });

  it('looks at each dialect of a multitarget answer', async () => {
    routes[FILTER] = { result: { ucast: { query: {} }, mysql: { query: '' } } };
    routes[VALUE] = { result: 'denied' };
    const env = await call('opa_compile_query', {
      ...args,
      target: 'multitarget',
      dialects: ['ucast+all', 'sql+mysql'],
    });
    expect(env.error?.code).toBe('EVAL_ERROR');
  });

  it('returns the filter unconfirmed when the value may not be read', async () => {
    routes[FILTER] = { result: { query: '' } };
    routes[VALUE] = reply(401, { code: 'unauthorized', message: 'compile only' });
    const env = await call('opa_compile_query', { ...args, target: 'sql.mysql' });
    expect(env.ok).toBe(true);
    expect(env.warnings?.[0]).toMatch(/could not be checked: .*compile only/);
  });

  it('checks nothing for a filter with conditions', async () => {
    routes[FILTER] = { result: { query: 'WHERE a = 1' } };
    await call('opa_compile_query', { ...args, target: 'sql.mysql' });
    expect(calls()).toEqual([FILTER]);
  });
});

describe('data filters that match nothing or mask nothing', () => {
  const FILTER = 'POST /v1/compile/rbac/allow';
  const policiesWith = (annotations?: unknown[]) => ({
    result: [policy(['rbac'], [['allow'], ['masks']], annotations)],
  });

  it('says when there is no such rule', async () => {
    routes['POST /v1/compile/rbac/alow'] = {};
    routes['GET /v1/policies'] = POLICIES;
    const env = await call('opa_compile_query', { target: 'sql.mysql', path: 'rbac/alow' });
    expect(env.data).toEqual({ target: 'sql.mysql', matchesNothing: true });
    expect(env.warnings).toEqual([expect.stringMatching(/defines data\.rbac\.alow\./)]);
  });

  it('says when no unknowns were given and the policy declares none', async () => {
    routes[FILTER] = {};
    routes['GET /v1/policies'] = policiesWith();
    const args = { target: 'sql.mysql', path: 'rbac/allow' };
    expect((await call('opa_compile_query', args)).warnings).toEqual([
      expect.stringMatching(/No `unknowns` were given and the policy declares none/),
    ]);
    routes['GET /v1/policies'] = policiesWith([{ scope: 'package', compile: { unknowns: [[]] } }]);
    expect((await call('opa_compile_query', args)).warnings).toBeUndefined();
    expect(
      (await call('opa_compile_query', { ...args, unknowns: ['input.fruits'] })).warnings,
    ).toBeUndefined();
  });

  const MASKED = { result: { query: 'WHERE a = 1', masks: { fruits: {} } } };
  const maskRule = (s: Sent) => (s.body as { options: { maskRule: string } }).options.maskRule;

  it.each([
    ['data.rbac.masks', ['data.rbac.masks']],
    ['data["rbac"]["masks"]', ['data.rbac.masks']],
    ['data/rbac/masks', ['data.rbac.masks']],
    // A name in the package of the filter rule.
    ['masks', ['masks']],
    ['masks.fruits', ['masks.fruits']],
    ['rbac.masks', ['rbac.masks', 'data.rbac.masks']],
  ])('sends the mask rule %s as OPA reads it', async (given, spelled) => {
    routes[FILTER] = (s: Sent) =>
      maskRule(s) === spelled.at(-1) ? MASKED : { result: { query: 'WHERE a = 1' } };
    const env = await call('opa_compile_query', {
      target: 'sql.mysql',
      path: 'rbac/allow',
      maskRule: given,
    });
    expect(env).toEqual({ ok: true, data: { target: 'sql.mysql', ...MASKED } });
    expect(sent.map(maskRule)).toEqual(spelled);
  });

  it.each([
    ['data.rbac.mask', 'data.rbac.mask is in no policy the server lists.'],
    ['data.rbac.masks', 'data.rbac.masks has no value for this input.'],
    ['masks', 'masks has no value for this input, or there is no such rule.'],
  ])('warns when %s gives no masks', async (given, why) => {
    routes[FILTER] = { result: { query: 'WHERE a = 1' } };
    routes['GET /v1/policies'] = policiesWith();
    const env = await call('opa_compile_query', {
      target: 'sql.mysql',
      path: 'rbac/allow',
      maskRule: given,
    });
    expect(env.data?.['result']).toEqual({ query: 'WHERE a = 1' });
    expect(env.warnings).toEqual([`No masks came back, so no column is masked: ${why}`]);
  });

  it('names the version an OPA without the endpoint lacks', async () => {
    const env = await call('opa_compile_query', { target: 'sql.mysql', path: 'rbac/allow' });
    expect(env.error?.code).toBe('OPA_VERSION_UNSUPPORTED');
    expect(env.error?.hint).toMatch(/OPA 1\.9/);
  });
});

describe('opa_compile_query with a query', () => {
  it('refuses an unknown that names nothing', async () => {
    for (const unknowns of [['user.roles'], ['input.x', 'inputs.y'], ['']]) {
      const env = await call('opa_compile_query', { query: 'data.a.b', unknowns });
      expect(env.error?.code).toBe('INVALID_INPUT');
    }
    const env = await call('opa_compile_query', { query: 'data.a.b', unknowns: ['user.roles'] });
    expect(env.error?.hint).toContain('"input.user.roles"');
    expect(sent).toHaveLength(0);
  });

  it('says how a rule is addressed when `data.` is missing', async () => {
    routes['POST /v1/compile'] = (s: Sent) =>
      reply(400, {
        code: 'invalid_parameter',
        message: 'error(s) occurred while compiling module(s)',
        errors: [
          {
            code: 'rego_unsafe_var_error',
            message: `var ${(s.body as { query: string }).query.split('.')[0]} is unsafe`,
            location: { file: '', row: 1, col: 1 },
          },
        ],
      });
    const dotted = await call('opa_compile_query', { query: 'rbac.allow == true' });
    expect(dotted.error?.code).toBe('INVALID_REGO');
    expect(dotted.error?.message).toContain('var rbac is unsafe (line 1)');
    expect(dotted.error?.hint).toContain('try data.rbac.allow.');
    const bare = await call('opa_compile_query', { query: 'allow' });
    expect(bare.error?.hint).toContain('try data.<package>.allow.');
  });

  it('says when a query that can never hold names no rule', async () => {
    routes['POST /v1/compile'] = { result: {} };
    routes['GET /v1/policies'] = POLICIES;
    const typo = await call('opa_compile_query', { query: 'data["rbca"].allow == true' });
    expect(typo.warnings).toEqual([expect.stringMatching(/defines data\.rbca\. Top-level/)]);
    const never = await call('opa_compile_query', { query: 'data.rbac.allow == 3' });
    expect(never).toEqual({ ok: true, data: { result: {} } });
  });
});
