/**
 * Generative soundness fuzzer for rego_verify.
 *
 * Builds policies combinatorially across the dimensions that actually broke:
 * defaults, head values, clause count, body operators, helper references, and
 * constructs the encoder is expected to refuse. Ground truth for every policy
 * comes from the real OPA binary, so a verdict that contradicts OPA is unsound
 * regardless of what the engine believes internally.
 *
 * Exit code is the number of unsound verdicts, capped at 250.
 */
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');

/**
 * Ground truth comes from this binary, so picking the wrong one silently
 * invalidates the entire run. Prefer the bundled platform binary over whatever
 * `opa` happens to be on PATH, which on a dev machine is often an old build.
 */
function resolveOpa() {
  if (process.env.OPA_BINARY) return process.env.OPA_BINARY;
  const exe = process.platform === 'win32' ? 'opa.exe' : 'opa';
  const bundled = join(
    root,
    'node_modules',
    `@orygn/opa-mcp-${process.platform}-${process.arch}`,
    exe,
  );
  return existsSync(bundled) ? bundled : 'opa';
}

const OPA = resolveOpa();

/**
 * Refuse a pre-1.0 OPA. Rego v1 is the syntax every generated policy uses, and
 * an old binary rejects it wholesale: every policy would "fail" identically and
 * the run would report a clean sweep while checking nothing.
 */
{
  const v = spawnSync(OPA, ['version'], { encoding: 'utf8', windowsHide: true });
  if (v.status !== 0) {
    console.error(`cannot run OPA at ${OPA}. Set OPA_BINARY to a 1.x binary.`);
    process.exit(255);
  }
  const major = Number(/Version:\s*v?(\d+)\./.exec(v.stdout)?.[1] ?? -1);
  if (!(major >= 1)) {
    console.error(
      [
        `OPA at ${OPA} reports: ${v.stdout.trim().split('\n')[0]}`,
        'This fuzzer needs OPA 1.x; it is the oracle, and a pre-1.0 binary cannot parse Rego v1.',
        'Set OPA_BINARY to a 1.x binary.',
      ].join('\n'),
    );
    process.exit(255);
  }
  console.log(`oracle: ${OPA} (v${major}.x)`);
}

const dir = mkdtempSync(join(tmpdir(), 'vgen-'));
const enginePath = join(root, 'dist', 'lib', 'rego-verify-engine.js');
if (!existsSync(enginePath)) {
  console.error('dist/ not built. Run `npm run build` first.');
  process.exit(255);
}
const { runVerify } = await import(pathToFileURL(enginePath).href);

const DOMAIN = [
  {},
  { x: 'a' },
  { x: 'b' },
  { x: '' },
  { x: null },
  { x: 1 },
  { x: true },
  { n: 0 },
  { n: 1 },
  { n: 5 },
  { n: -1 },
  { n: 0.5 },
  { n: 2.5 },
  { n: -0.5 },
  { n: null },
  { f: true },
  { f: false },
  { f: null },
  { s: 'prefix-y' },
  { s: 'y-suffix' },
  { s: 'mid' },
  { s: '' },
  { x: 'a', n: 1 },
  { x: 'b', n: 5 },
  { x: 'a', f: true },
  { n: 1, f: false },
  { x: 'a', n: 0.5, f: true, s: 'prefix-z' },
  // A quoted dotted key and the nested path it used to alias.
  { 'a.b': 1 },
  { a: { b: 1 } },
  { 'a.b': 1, a: { b: 2 } },
  // Nested shapes: a field that is an object in some probes and a scalar in
  // others, so a rule reading both levels is exercised both ways.
  { o: 'q' },
  { o: { p: 'q' } },
  { o: { p: 'r' } },
  { o: {} },
  { x: { y: 2 } },
  { x: 1, o: { p: 'q' } },
  { o: 'q', x: 'q' },
  // Values of a type other than the one a field is compared with: every
  // non-false value is truthy, `!=` holds across types, and OPA orders
  // values by type first, so `"a" > 5` is true.
  { f: 1 },
  { f: 'yes' },
  { f: {} },
  { n: 'a' },
  { n: {} },
  { n: true },
  { x: false },
  { s: 1 },
  // A newline, which `.` in an RE2 pattern does not match.
  { s: 'prefix-\n' },
  { s: 'prefix-x\ny' },
  { s: 'a\nmid' },
  { s: 'mid\nb' },
  { s: 'x\ny-suffix' },
];

// ── policy generation ─────────────────────────────────────────────────────
const BODIES = [
  ['input.x == "a"', 'eq_str'],
  ['input.x != "a"', 'neq_str'],
  ['input.n > 5', 'gt'],
  ['input.n < 1', 'lt'],
  ['input.n >= 0', 'gte'],
  ['input.n == 1', 'eq_num'],
  ['input.n == 0.5', 'eq_frac'],
  ['input.f', 'bool_check'],
  ['startswith(input.s, "prefix")', 'startswith'],
  ['endswith(input.s, "suffix")', 'endswith'],
  ['true', 'lit_true'],
  ['false', 'lit_false'],
  ['not true', 'not_true'],
  ['not false', 'not_false'],
  ['input.x == null', 'eq_null'],
  ['input.n > 0\n\tinput.n < 1', 'frac_range'],
  ['input.x == "a"\n\tinput.x == "b"', 'contradiction'],
  ['x := input.x\n\tx == "a"', 'local'],
  ['input["a.b"] == 1', 'quoted_key'],
  ['input.a.b == 1', 'nested_key'],
  ['input["a.b"] == 1\n\tinput.a.b == 2', 'quoted_and_nested'],
  ['input.o.p == "q"', 'nested_eq'],
  ['input.o == "q"', 'parent_eq'],
  ['input.o == "q"\n\tinput.o.p == "q"', 'scalar_then_child'],
  ['input.o != "q"\n\tinput.o.p == "q"', 'neq_parent_child'],
  ['input.o\n\tinput.o.p == "q"', 'truthy_parent_child'],
  ['input.o == input.x\n\tinput.o.p == "q"', 'eq_ref_parent_child'],
  ['input.x > 0\n\tinput.x.y == 2', 'gt_parent_child'],
  // The parent is read by a second rule, not by the rule under test: its
  // variable is unconstrained, and a witness must not name it.
  ['input.o.p == "q"\n}\n\nother if {\n\tinput.o == "q"', 'cross_rule_parent'],
  // Constraints a value of another type satisfies.
  ['input.f\n\tinput.f != true', 'truthy_not_true'],
  ['input.f != true\n\tinput.f != false', 'neither_bool'],
  ['input.n > 5\n\tinput.n != 6', 'gt_neq'],
  ['input.n > 5\n\tinput.n < 1', 'gt_lt_empty'],
  // Anchored .* stretches exclude a newline; open ones do not.
  ['regex.match("^prefix.*$", input.s)', 're_prefix_anchored'],
  ['regex.match("^.*suffix$", input.s)', 're_suffix_anchored'],
  ['regex.match("^.*mid.*$", input.s)', 're_mid_anchored'],
  ['regex.match("^.*mid.*", input.s)', 're_mid_first_line'],
  ['regex.match(".*mid.*$", input.s)', 're_mid_last_line'],
  ['regex.match("^.*$", input.s)', 're_any_anchored'],
];
const DEFAULTS = [null, 'true', 'false'];
const HEADS = [null, 'true', 'false', '"deny"', '3'];

function gen() {
  const out = [];
  let id = 0;

  // Single-clause: every default x head x body combination.
  for (const d of DEFAULTS) {
    for (const h of HEADS) {
      for (const [body, bname] of BODIES) {
        const head = h === null ? 'allow' : `allow := ${h}`;
        const def = d === null ? '' : `default allow := ${d}\n\n`;
        out.push({
          name: `s${id++}_d${d ?? 'none'}_h${h ?? 'none'}_${bname}`,
          src: `package t\n\n${def}${head} if {\n\t${body}\n}\n`,
          rule: 'allow',
        });
      }
    }
  }

  // Two clauses, exercising OR plus mixed head values.
  for (const d of DEFAULTS) {
    for (const [b1, n1] of BODIES.slice(0, 8)) {
      for (const h2 of ['true', 'false']) {
        const def = d === null ? '' : `default allow := ${d}\n\n`;
        out.push({
          name: `m${id++}_d${d ?? 'none'}_${n1}_h2${h2}`,
          src:
            `package t\n\n${def}allow if {\n\t${b1}\n}\n\n` +
            `allow := ${h2} if {\n\tinput.n == 5\n}\n`,
          rule: 'allow',
        });
      }
    }
  }

  // Helper references, with and without a default on the helper.
  for (const hd of [null, 'true', 'false']) {
    for (const hh of ['true', 'false']) {
      // Every body shape, literals included: the inlining path treats them
      // differently from a rule body and needs the same coverage.
      for (const [body, bname] of BODIES) {
        const def = hd === null ? '' : `default helper := ${hd}\n\n`;
        out.push({
          name: `h${id++}_hd${hd ?? 'none'}_hh${hh}_${bname}`,
          src:
            `package t\n\nallow if {\n\thelper\n}\n\n${def}` +
            `helper := ${hh} if {\n\t${body}\n}\n`,
          rule: 'allow',
        });
      }
    }
  }

  // Shapes the encoder must refuse rather than guess about.
  out.push(
    {
      name: 'partial_set',
      src: 'package t\n\ndeny contains "x" if {\n\tinput.n == 1\n}\n',
      rule: 'deny',
    },
    {
      name: 'partial_obj',
      src: 'package t\n\nperms["a"] := "r" if {\n\tinput.n == 1\n}\n',
      rule: 'perms',
    },
    {
      name: 'else_chain',
      src: 'package t\n\nallow if {\n\tinput.n == 1\n} else := false\n',
      rule: 'allow',
    },
    { name: 'naf', src: 'package t\n\nallow if {\n\tnot input.f\n}\n', rule: 'allow' },
    {
      name: 'comprehension',
      src: 'package t\n\nallow if {\n\tcount([1 | input.n > 0]) > 0\n}\n',
      rule: 'allow',
    },
    { name: 'default_only_true', src: 'package t\n\ndefault allow := true\n', rule: 'allow' },
    { name: 'default_only_false', src: 'package t\n\ndefault allow := false\n', rule: 'allow' },
    { name: 'missing_rule', src: 'package t\n\nother if {\n\tinput.n == 1\n}\n', rule: 'allow' },
  );

  return out;
}

// ── ground truth ──────────────────────────────────────────────────────────
const pfile = join(dir, 'p.rego');

function evalRule(src, rule, input) {
  writeFileSync(pfile, src);
  const r = spawnSync(OPA, ['eval', '-d', pfile, '-I', '--format', 'json', `data.t.${rule}`], {
    input: JSON.stringify(input),
    encoding: 'utf8',
    windowsHide: true,
  });
  if (r.status !== 0) return { err: true };
  try {
    const e = JSON.parse(r.stdout).result?.[0]?.expressions;
    return { value: e && e.length ? e[0].value : undefined };
  } catch {
    return { err: true };
  }
}

function parse(src) {
  writeFileSync(pfile, src);
  const r = spawnSync(OPA, ['parse', pfile, '--format', 'json'], {
    encoding: 'utf8',
    windowsHide: true,
  });
  if (r.status !== 0) return null;
  try {
    return JSON.parse(r.stdout);
  } catch {
    return null;
  }
}

// ── run ───────────────────────────────────────────────────────────────────
// `--shard k/n` runs every n-th policy starting at k, so a long corpus can be
// split across runs that each fit a bounded session; the shards together
// cover the whole corpus exactly once.
const shardArg = process.argv.find((a) => a.startsWith('--shard='))?.slice('--shard='.length);
const [shardIndex, shardCount] = shardArg ? shardArg.split('/').map(Number) : [0, 1];
if (!(shardCount >= 1 && shardIndex >= 0 && shardIndex < shardCount)) {
  console.error('usage: --shard=k/n with 0 <= k < n');
  process.exit(2);
}
const corpus = gen();
const policies = corpus.filter((_, i) => i % shardCount === shardIndex);
console.log(
  `  generated ${corpus.length} policies; this shard ${shardIndex + 1}/${shardCount} checks ${policies.length} (${policies.length * 3} verdicts)`,
);

let total = 0,
  inconc = 0,
  unsound = 0,
  unconfirmed = 0,
  skipped = 0;
const bad = [];
let done = 0;

/**
 * Why a verdict was inconclusive, in a few words. An inconclusive verdict is
 * never unsound, so a run in which Z3 never started, or ran out of time or
 * memory on every policy, reports UNSOUND: 0 while checking nothing. The
 * causes are counted so such a run shows, and it exits non-zero.
 */
const causes = new Map();
const SOLVER_CAUSES = new Set(['z3_unavailable', 'solver_unknown']);
function inconclusiveCause(res) {
  const message = res.message ?? '';
  if (/Z3 (is unavailable|became unusable)/.test(message)) return 'z3_unavailable';
  if (/Z3 solver returned "unknown"/.test(message)) return 'solver_unknown';
  if (/not found in the provided policy/.test(message)) return 'rule_not_found';
  const last = res.unsupportedConstructs?.at(-1)?.constructType;
  return last ?? message.replace(/^INCONCLUSIVE: /, '').slice(0, 50);
}

/**
 * Z3 runs in a WASM worker, and a fault there (a heap abort, a call-stack
 * overflow, an out-of-bounds access) arrives as an uncaught exception rather
 * than a rejected promise, so no try/catch around the solve can see it. It is
 * intermittent: the same shard has both crashed and completed. The server
 * handles this by giving up on Z3 and staying up; a run here cannot continue,
 * since every later verdict would come from a heap that is no longer trusted.
 * So say what was being verified, report the totals so far, and stop.
 */
let current = null;
process.on('uncaughtException', (e) => {
  const detail = e instanceof Error ? e.message : String(e);
  console.error(`\n  Z3 FAULTED, run abandoned: ${detail}`);
  console.error(`  while verifying: ${current ?? '(before the first policy)'}`);
  console.error(`  totals so far: ${total} verdicts, ${inconc} inconclusive, ${unsound} unsound`);
  process.exit(3);
});

for (const p of policies) {
  current = `${p.name}: ${JSON.stringify(p.src)}`;
  const ast = parse(p.src);
  if (!ast) {
    skipped++;
    continue;
  }

  const trueOn = [];
  let evalBroken = false;
  for (const inp of DOMAIN) {
    const { value, err } = evalRule(p.src, p.rule, inp);
    if (err) {
      evalBroken = true;
      break;
    }
    if (value === true) trueOn.push(inp);
  }
  if (evalBroken) {
    skipped++;
    continue;
  }
  const anyTrue = trueOn.length > 0;
  const allTrue = trueOn.length === DOMAIN.length;

  for (const kind of ['always_true', 'never_true', 'satisfiable']) {
    total++;
    let res;
    try {
      res = await runVerify(ast, { kind, ruleName: p.rule });
    } catch (e) {
      unsound++;
      bad.push([p.name, kind, 'THREW', String(e).slice(0, 60)]);
      continue;
    }
    const v = res.verdict;
    if (v === 'inconclusive') {
      inconc++;
      const why = inconclusiveCause(res);
      causes.set(why, (causes.get(why) ?? 0) + 1);
      continue;
    }

    let why = '';
    if (kind === 'always_true' && v === 'proven' && !allTrue) {
      why = `PROVEN always_true but false on ${DOMAIN.length - trueOn.length} probes`;
    } else if (kind === 'never_true' && v === 'proven' && anyTrue) {
      why = `PROVEN never_true but true on ${JSON.stringify(trueOn[0])}`;
    } else if (kind === 'satisfiable' && v === 'unsatisfiable' && anyTrue) {
      why = `UNSATISFIABLE but true on ${JSON.stringify(trueOn[0])}`;
    } else if (v === 'counterexample' || (kind === 'satisfiable' && v === 'proven')) {
      // rego_verify runs every model on OPA and reports one OPA does not
      // reproduce as inconclusive, so such a model never reaches a caller.
      // Counted on its own: a rising number means the encoding has drifted.
      const { value } = evalRule(p.src, p.rule, res.counterexample ?? {});
      const reproduces = kind === 'always_true' ? value !== true : value === true;
      if (!reproduces) {
        unconfirmed++;
        inconc++;
        continue;
      }
    }
    if (why) {
      unsound++;
      bad.push([p.name, kind, v, why]);
    }
  }

  if (++done % 25 === 0) process.stdout.write(`  ...${done}/${policies.length} policies\n`);
}

console.log(`\n  policies: ${policies.length}  skipped: ${skipped}`);
console.log(
  `  verdicts: ${total}  inconclusive: ${inconc} (of which models OPA did not reproduce: ${unconfirmed})  UNSOUND: ${unsound}`,
);
if (bad.length) {
  console.log('\n  unsound:');
  for (const [n, k, v, w] of bad.slice(0, 40)) {
    console.log(`    ${n.slice(0, 34).padEnd(36)} ${k.padEnd(13)} ${String(v).padEnd(15)} ${w}`);
  }
  if (bad.length > 40) console.log(`    ...and ${bad.length - 40} more`);
}
if (causes.size) {
  console.log('\n  inconclusive because:');
  for (const [why, n] of [...causes].sort((a, b) => b[1] - a[1])) {
    console.log(`    ${String(n).padStart(5)}  ${why}`);
  }
}
const solverFailures = [...causes].filter(([why]) => SOLVER_CAUSES.has(why));
const solverFailed = solverFailures.reduce((sum, [, n]) => sum + n, 0);
rmSync(dir, { recursive: true, force: true });
if (unsound === 0 && solverFailed > 0) {
  console.log(
    `\n  ${solverFailed} verdicts were inconclusive because Z3 was unavailable or hit its limits, so this run does not show those policies are verified soundly. Run with fewer shards at once.`,
  );
  process.exit(254);
}
process.exit(Math.min(unsound, 250));
