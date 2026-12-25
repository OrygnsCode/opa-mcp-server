/**
 * rego_security_audit against the real Regal and OPA: each of our own checks
 * on a policy it must report and on correct ones it must leave alone, with
 * the value it says gets through evaluated to show that it does.
 */
import { spawnSync } from 'node:child_process';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, relative } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import {
  registerRegoSecurityAudit,
  type RegoSecurityAuditOutput,
  type SecurityFinding,
} from '../../src/tools/helpers/security-audit.js';
import type { ToolEnvelope } from '../../src/types.js';
import { baseConfig, callTool, makeServer } from '../unit/tools/_helpers.js';

const REGAL = process.env['REGAL_BINARY'] ?? 'regal';
const OPA = process.env['OPA_BINARY'] ?? 'opa';
const opaVersion = /Version:\s*(\d+)\.(\d+)/.exec(
  spawnSync(OPA, ['version'], { encoding: 'utf8', windowsHide: true }).stdout ?? '',
);
const [major, minor] = [Number(opaVersion?.[1] ?? 0), Number(opaVersion?.[2] ?? 0)];
const available = spawnSync(REGAL, ['version'], { windowsHide: true }).status === 0 && major >= 1;
/** `import rego.v2`, with `and` and `or`. */
const hasV2 = major > 1 || minor >= 22;

let work: string;
beforeAll(async () => {
  work = await mkdtemp(join(tmpdir(), 'orygn-audit-'));
});
afterAll(async () => {
  await rm(work, { recursive: true, force: true });
});

async function layOut(name: string, files: Record<string, string>): Promise<string> {
  const root = join(work, name);
  for (const [file, text] of Object.entries(files)) {
    await mkdir(dirname(join(root, file)), { recursive: true });
    await writeFile(join(root, file), text);
  }
  return root;
}

function audit(paths: string[] | undefined, extra: Record<string, unknown> = {}, opaBinary = OPA) {
  const server = makeServer();
  registerRegoSecurityAudit(server, {
    ...baseConfig,
    regalBinary: REGAL,
    opaBinary,
    allowedPaths: [work],
    maxResponseBytes: 1_000_000,
  });
  return callTool<RegoSecurityAuditOutput>(server, 'rego_security_audit', { paths, ...extra });
}

/** Is `data.<pkg>.allow` true for this input? */
function allows(dir: string, pkg: string, input: unknown): boolean {
  const run = spawnSync(OPA, ['eval', '-f', 'raw', '-I', '-d', dir, `data.${pkg}.allow`], {
    input: JSON.stringify(input),
    encoding: 'utf8',
    windowsHide: true,
  });
  return run.stdout.trim() === 'true';
}

/** The input a finding names: a JSON document, or `input.a.b: "value"`. */
function inputOf(getsThrough: string): unknown {
  const field = /^input\.([\w.]+): (".*")$/.exec(getsThrough);
  if (!field) return JSON.parse(getsThrough);
  return field[1]!
    .split('.')
    .reduceRight<unknown>((value, key) => ({ [key]: value }), JSON.parse(field[2]!));
}

const ours = (env: ToolEnvelope<RegoSecurityAuditOutput>): SecurityFinding[] =>
  (env.data?.findings ?? []).filter((f) => f.category === 'opa-mcp');

/** A policy each check must report, by name: the check, the line, the body. */
const HITS: Record<string, [rule: string, row: number, body: string]> = {
  default_true: [
    'default-allow',
    3,
    'default allow := true\n\nallow := false if input.user.role == "guest"',
  ],
  default_object: ['default-allow', 3, 'default authz := {"allowed": true, "why": "none"}'],
  jwt: [
    'unverified-jwt',
    5,
    'default allow := false\n\nclaims := payload if [_, payload, _] := io.jwt.decode(input.token)\n\nallow if claims.role == "admin"',
  ],
  // One rule verifies its token; the other decides on claims nobody checked.
  jwt_beside_verified: [
    'unverified-jwt',
    3,
    'claims := io.jwt.decode(input.token)[1]\n\nallow if claims.role == "admin"\n\nallow if {\n\t[ok, _, payload] := io.jwt.decode_verify(input.token, {"secret": data.secret})\n\tok\n\tpayload.sub == input.sub\n}',
  ],
  tls_off: [
    'tls-verification-off',
    4,
    'users := response.body if {\n\tresponse := http.send({"method": "GET", "url": data.users_url, "tls_insecure_skip_verify": true})\n}',
  ],
  tls_off_in_variable: [
    'tls-verification-off',
    5,
    'users := response.body if {\n\trequest := {"method": "GET", "url": data.users_url, "tls_insecure_skip_verify": true}\n\tresponse := http.send(request)\n}',
  ],
  url_from_input: [
    'request-to-input-url',
    4,
    'allow if {\n\tresponse := http.send({"method": "GET", "url": input.callback})\n\tresponse.body.ok\n}',
  ],
  url_host_from_input: [
    'request-to-input-url',
    5,
    'allow if {\n\thost := input.tenant.host\n\tresponse := http.send({"method": "GET", "url": sprintf("https://%s/check", [host])})\n\tresponse.body.ok\n}',
  ],
  regex_open: ['unanchored-regex', 3, 'allow if regex.match(`corp\\.com$`, input.host)'],
  regex_open_url: [
    'unanchored-regex',
    3,
    'allow if regex.match(`^https://app\\.corp\\.com`, input.redirect)',
  ],
  // The condition is in a helper that is given the field.
  regex_in_helper: [
    'unanchored-regex',
    5,
    'allow if is_corp(input.request.host)\n\nis_corp(name) if regex.match(`corp\\.com$`, name)',
  ],
  regex_beside_else: [
    'unanchored-regex',
    6,
    'host := input.host\n\nallow if {\n\tregex.match(`corp\\.com$`, host)\n} else := false',
  ],
  email_suffix: ['open-domain-match', 3, 'allow if endswith(input.user.email, "corp.com")'],
  host_suffix: ['open-domain-match', 3, 'allow if endswith(lower(input.host), "corp.com")'],
  email_in_list: ['open-domain-match', 3, 'allow if endswith(input.users[_].email, "corp.com")'],
  // Neither says what the address may be.
  email_suffix_and_type: [
    'open-domain-match',
    5,
    'allow if {\n\tis_string(input.email)\n\tendswith(input.email, "corp.com")\n}',
  ],
  url_prefix: [
    'open-domain-match',
    3,
    'allow if startswith(input.redirect, "https://app.corp.com")',
  ],
  registry_prefix: ['open-domain-match', 3, 'allow if startswith(input.image, "registry.corp")'],
  glob_null: ['glob-crosses-separator', 3, 'allow if glob.match("/public/*", null, input.path)'],
  glob_empty: [
    'glob-crosses-separator',
    3,
    'allow if glob.match("/users/*/profile", [], input.path)',
  ],
  only_every: [
    'empty-list-passes',
    3,
    'allow if {\n\tevery c in input.spec.containers {\n\t\tc.image == "ok"\n\t}\n}',
  ],
  only_every_in_helper: [
    'empty-list-passes',
    3,
    'allow if images_ok\n\nimages_ok if {\n\timages := input.images\n\tevery image in images {\n\t\tstartswith(image, "registry.corp/")\n\t}\n}',
  ],
};

if (hasV2) {
  HITS['regex_under_or'] = [
    'unanchored-regex',
    5,
    'import rego.v2\n\nallow if input.admin or regex.match(`corp\\.com$`, input.host)',
  ];
}

/** Correct or merely different policies that look alike, by the check they must not trip. */
const NEAR: Record<string, string> = {
  // default-allow
  default_false: 'default allow := false\n\nallow if input.user.role == "admin"',
  default_deny_true: 'default deny := true\n\ndeny := false if input.user.role == "admin"',
  default_other: 'default enabled := true\n\nenabled := false if input.off',
  // unverified-jwt
  jwt_verified:
    'default allow := false\n\nvalid if io.jwt.verify_rs256(input.token, data.jwks)\n\nclaims := io.jwt.decode(input.token)[1]\n\nallow if {\n\tvalid\n\tclaims.role == "admin"\n}',
  jwt_verified_by_deny:
    'claims := io.jwt.decode(input.token)[1]\n\ndeny contains "bad token" if not io.jwt.verify_rs256(input.token, data.jwks)\n\nallow if {\n\tcount(deny) == 0\n\tclaims.role == "admin"\n}',
  jwt_header_only:
    'key := data.keys[header.kid] if [header, _, _] := io.jwt.decode(input.token)\n\nallow if io.jwt.verify_rs256(input.token, key)',
  jwt_header_no_claims: 'kid := header.kid if [header, _, _] := io.jwt.decode(input.token)',
  jwt_verified_in_library:
    'import data.near.tokens\n\nclaims := io.jwt.decode(input.token)[1]\n\nallow if {\n\ttokens.valid(input.token)\n\tclaims.role == "admin"\n}',
  // http.send
  tls_on: 'r := http.send({"method": "GET", "url": data.url, "tls_insecure_skip_verify": false})',
  url_fixed_host:
    'r := http.send({"method": "GET", "url": sprintf("https://api.corp/users/%s", [input.user])})',
  url_from_data: 'r := http.send({"method": "GET", "url": data.tenants[input.tenant].url})',
  // unanchored-regex
  regex_anchored: 'allow if regex.match(`^https://app\\.corp\\.com$`, input.redirect)',
  regex_in_deny: 'deny contains "bad" if regex.match(`evil`, input.host)',
  regex_negated: 'allow if not regex.match(`evil`, input.host)',
  regex_false: 'allow := false if regex.match(`evil`, input.host)',
  regex_on_data: 'allow if regex.match(`corp`, data.host)',
  regex_prefix: 'allow if regex.match(`^/public/`, input.path)',
  regex_in_comprehension:
    'allow if count([h | some h in input.hosts; regex.match(`evil`, h)]) == 0',
  // open-domain-match
  suffix_with_dot: 'allow if endswith(input.host, ".corp.com")',
  suffix_with_at: 'allow if endswith(input.user.email, "@corp.com")',
  suffix_of_file: 'allow if endswith(input.file, "policy.rego")',
  suffix_in_deny: 'deny contains "bad" if endswith(input.host, "evil.com")',
  prefix_with_slash: 'allow if startswith(input.redirect, "https://app.corp.com/")',
  prefix_of_registry: 'allow if startswith(input.image, "registry.corp/")',
  prefix_of_path: 'allow if startswith(input.path, "/public")',
  suffix_and_whole_domain:
    'allow if {\n\tendswith(input.email, "corp.com")\n\tsplit(input.email, "@")[1] == "corp.com"\n}',
  suffix_in_list: 'allow if {\n\tendswith(input.host, "corp.com")\n\tinput.host in data.hosts\n}',
  // glob-crosses-separator
  glob_separated: 'allow if glob.match("/public/*", ["/"], input.path)',
  glob_any_depth: 'allow if glob.match("/public/**", null, input.path)',
  glob_host: 'allow if glob.match("*.corp.com", [], input.host)',
  glob_prefix: 'allow if glob.match("/people*", [], input.path)',
  glob_arn: 'allow if glob.match("arn:aws:s3:::bucket/*", null, input.resource)',
  // empty-list-passes
  every_and_count:
    'allow if {\n\tcount(input.containers) > 0\n\tevery c in input.containers {\n\t\tc.ok\n\t}\n}',
  every_and_more:
    'allow if {\n\tinput.user.admin\n\tevery c in input.containers {\n\t\tc.ok\n\t}\n}',
  every_over_data: 'allow if {\n\tevery r in data.required {\n\t\tr in input.roles\n\t}\n}',
  every_in_deny: 'deny if {\n\tevery c in input.containers {\n\t\tc.bad\n\t}\n}',
};

if (hasV2) {
  NEAR['v2_negated'] =
    'import rego.v2\n\nallow if input.admin and not regex.match(`evil`, input.host)';
  NEAR['v2_every_and_more'] = 'import rego.v2\n\nallow if input.admin and count(input.xs) > 0';
}

describe.runIf(available)('the checks opa-mcp adds to the audit', () => {
  let env: ToolEnvelope<RegoSecurityAuditOutput>;
  let root: string;

  beforeAll(async () => {
    const files: Record<string, string> = {
      'near/tokens/p.rego':
        'package near.tokens\n\nvalid(token) if io.jwt.verify_rs256(token, data.jwks)\n',
      // Tests are not policy.
      'hit/default_true/p_test.rego': 'package hit.default_true_test\n\ndefault allow := true\n',
    };
    for (const [name, [, , body]] of Object.entries(HITS)) {
      files[`hit/${name}/p.rego`] = `package hit.${name}\n\n${body}\n`;
    }
    for (const [name, body] of Object.entries(NEAR)) {
      files[`near/${name}/p.rego`] = `package near.${name}\n\n${body}\n`;
    }
    root = await layOut('checks', files);
    env = await audit([root]);
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    // Every module was read: only the caveat is left to say.
    expect(env.warnings).toHaveLength(1);
  }, 120_000);

  const at = (kind: string, name: string) =>
    ours(env).filter((f) => relative(root, f.file) === join(kind, name, 'p.rego'));

  it.each(Object.entries(HITS))('reports %s', (name, [rule, row]) => {
    const found = at('hit', name);
    expect(found.map((f) => [f.title, f.row])).toEqual([[rule, row]]);
  });

  it.each(Object.keys(NEAR))('stays silent on %s', (name) => {
    expect(at('near', name)).toEqual([]);
  });

  it('shows values that do get through', () => {
    // One about an element of a list names the field only, not a whole input.
    const shown = ours(env).filter((f) => /^(?:input\.|\{)/.test(f.getsThrough ?? ''));
    expect(shown.length).toBeGreaterThanOrEqual(11);
    for (const f of shown) {
      const name = relative(join(root, 'hit'), dirname(f.file));
      expect(allows(dirname(f.file), `hit.${name}`, inputOf(f.getsThrough!)), f.getsThrough).toBe(
        true,
      );
    }
  });
});

describe.runIf(available)('rego_security_audit on a project', () => {
  const BROKEN = 'package broken\n\nallow if {\n';
  const OPEN = (name: string) => `package ${name}\n\ndefault allow := true\n`;

  it.each(['.regal/config.yaml', '.regal.yaml', undefined])(
    'audits the rest when a module does not parse (%s)',
    async (config) => {
      const root = await layOut(`broken-${config?.replace(/\W/g, '') ?? 'none'}`, {
        ...(config ? { [config]: 'rules: {}\n' } : {}),
        'broken.rego': BROKEN,
        'policy/broken.rego': BROKEN,
        // The same name in another folder is a module like any other.
        'policy/[a] b/broken.rego': OPEN('fine'),
        'policy/p.rego': OPEN('p'),
      });
      const env = await audit([root]);
      expect(env.ok, JSON.stringify(env.error)).toBe(true);
      expect(env.data!.unparseable!.map((u) => relative(root, u.file)).sort()).toEqual([
        'broken.rego',
        join('policy', 'broken.rego'),
      ]);
      expect(env.data!.filesScanned).toBe(2);
      expect(
        ours(env)
          .map((f) => relative(root, f.file))
          .sort(),
      ).toEqual([join('policy', '[a] b', 'broken.rego'), join('policy', 'p.rego')]);
    },
  );

  it('keeps to the levels and the ignore list of the project, and counts what it turns off', async () => {
    const LOOP = 'allow if input.user.roles[_] != "guest"\n';
    const root = await layOut('levels', {
      '.regal/config.yaml':
        'rules:\n  bugs:\n    not-equals-in-loop:\n      level: ignore\n    impossible-not:\n      level: warning\nignore:\n  files:\n    - policy/vendor/**\n',
      'policy/a.rego': `package a\n\n${LOOP}\nallow if not deny\n\ndeny contains "x" if input.x\n`,
      'policy/vendor/v.rego': OPEN('v'),
      'policy/skipped/s.rego': OPEN('s'),
    });
    const env = await audit([join(root, 'policy')], { ignoreFiles: ['policy/skipped/*.rego'] });
    expect(env.ok, JSON.stringify(env.error)).toBe(true);
    expect(env.data!.findings.map((f) => [f.title, f.severity])).toEqual([
      ['impossible-not', 'medium'],
    ]);
    expect(env.data!.disabledByProject).toEqual({ 'not-equals-in-loop': 1 });
    expect(env.data!.filesScanned).toBe(1);
  });

  it('finds a helper in another module, and accepts an inline directive', async () => {
    const root = await layOut('inline', {
      'allow.rego': 'package app\n\nallow if is_corp(input.host)\n',
      'lib.rego': 'package app\n\nis_corp(h) if endswith(h, "corp.com")\n',
      'accepted.rego': 'package accepted\n\n# regal ignore:default-allow\ndefault allow := true\n',
      'v0.rego': 'package old\n\ndefault allow = true\n\nallow = false { input.x }\n',
    });
    const env = await audit([root]);
    expect(
      ours(env)
        .map((f) => [relative(root, f.file), f.title])
        .sort(),
    ).toEqual([
      ['lib.rego', 'open-domain-match'],
      ['v0.rego', 'default-allow'],
    ]);
  });

  it('ends with what it cannot see, findings or not', async () => {
    const root = await layOut('caveat', {
      'clean/p.rego': 'package clean\n\nallow if input.user.role == "admin"\n',
      'open/p.rego': OPEN('open'),
    });
    for (const dir of ['clean', 'open']) {
      const env = await audit([join(root, dir)]);
      expect(env.warnings?.at(-1)).toMatch(/does not run it.*rego_eval with `inputs`/);
    }
  });

  it('still gives what Regal found when opa cannot be run', async () => {
    const root = await layOut('no-opa', {
      'p.rego':
        'package p\n\nallow if input.user.roles[_] != "guest"\n\nallow if endswith(input.host, "corp.com")\n',
    });
    const env = await audit([root], {}, join(work, 'no-such-opa'));
    expect(env.data?.findings.map((f) => f.title)).toEqual(['not-equals-in-loop']);
    expect(env.warnings?.[0]).toMatch(/Only Regal ran/);
  });

  it('audits a policy given as text', async () => {
    const env = await audit(undefined, {
      source: 'package p\n\ndefault allow := true\n\nallow if input.user.roles[_] != "guest"\n',
    });
    expect(env.data?.findings.map((f) => [f.title, f.file, f.row])).toEqual([
      ['default-allow', '<inline>', 3],
      ['not-equals-in-loop', '<inline>', 5],
    ]);
    const broken = await audit(undefined, { source: 'package p\n\nallow if {' });
    expect(broken.error?.code).toBe('INVALID_REGO');
    expect(JSON.stringify(broken)).not.toContain('orygn-');
    expect((await audit(undefined, { source: 'x/p.rego' })).error?.code).toBe('INVALID_INPUT');
    expect((await audit([work], { source: 'package p' })).error?.code).toBe('INVALID_INPUT');
    expect((await audit(undefined)).error?.code).toBe('INVALID_INPUT');
  });

  it('does not call a folder without policies audited', async () => {
    const root = await layOut('no-rego', { 'data.json': '{}' });
    const env = await audit([root]);
    expect(env.error?.message).toMatch(/Nothing was audited/);
  });

  it('gives advice that leaves a deny-based policy closed', async () => {
    // The text of the impossible-not hint, followed to the letter.
    const root = await layOut('advice', {
      'before/p.rego':
        'package before\n\ndefault allow := false\n\nallow if not deny\n\ndeny contains "admins only" if input.user.role != "admin"\n',
      'after/p.rego':
        'package after\n\ndefault allow := false\n\nallow if count(deny) == 0\n\ndeny contains "admins only" if input.user.role != "admin"\n\ndeny contains "no role" if not input.user.role\n',
    });
    const [finding] = (await audit([join(root, 'before')])).data!.findings;
    expect(finding!.title).toBe('impossible-not');
    expect(finding!.remediation).toContain('deny contains "no role" if not input.user.role');
    const after = join(root, 'after');
    for (const input of [{}, { user: {} }, { user: { role: null } }, { user: { role: 7 } }]) {
      expect(allows(after, 'after', input), JSON.stringify(input)).toBe(false);
    }
    expect(allows(after, 'after', { user: { role: 'admin' } })).toBe(true);
  });
});
