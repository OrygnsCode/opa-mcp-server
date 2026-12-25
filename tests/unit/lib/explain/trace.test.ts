/**
 * Tests for the reader of OPA's pretty trace, on output captured from OPA
 * 1.23.3 (`tests/fixtures/traces/explain-authz.json`) and on short traces
 * written out here for what that policy does not do.
 */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

import { parsePrettyTrace, type Frame } from '../../../../src/lib/explain/trace.js';
import { fixturePath } from '../../tools/_helpers.js';

const captured = JSON.parse(
  readFileSync(fixturePath('traces', 'explain-authz.json'), 'utf8'),
) as Record<'allow' | 'deny', { trace: string }>;

/** Lay lines out in columns as OPA does. */
function layOut(rows: Array<[place: string, event: string, vars?: string]>): string {
  const width = (i: 0 | 1) => Math.max(...rows.map((r) => r[i].length)) + 4;
  return rows
    .map(([p, e, v = '{}']) => `${p.padEnd(width(0))} ${e.padEnd(width(1))} ${v}`)
    .join('\n');
}

const steps = (frame: Frame | undefined) =>
  frame?.steps.map((s) => [s.text, s.runs.length, s.fails]);

describe('parsePrettyTrace', () => {
  it('reads each definition entered, its expressions and how often they failed', () => {
    const trace = parsePrettyTrace(captured.allow.trace)!;
    expect(trace.ruleFrames.map((f) => [f.text, f.row, f.exits])).toEqual([
      ['data.authz.allow', 5, 0],
      ['data.authz.is_editor', 13, 0],
      ['data.authz.allow', 11, 0],
      ['data.authz.allow', 3, 1],
    ]);
    expect(steps(trace.ruleFrames[1])).toEqual([
      ['role = input.user.roles[__local0__]', 1, 0],
      ['role = "editor"', 2, 2],
    ]);
    expect(trace.ruleFrames[1]!.caller?.step.text).toBe('data.authz.is_editor');
    expect(trace.ruleFrames[1]!.steps[1]!.runs.map((r) => r.vars)).toEqual([
      '{role: "viewer"}',
      '{role: "Editor"}',
    ]);
  });

  it('gives a body that is one rule reference and the rule itself separate frames', () => {
    const trace = parsePrettyTrace(
      layOut([
        ['query:1', 'Enter data.a.p = _'],
        ['query:1', '| Eval data.a.p = _'],
        ['a.rego:3', '| Enter data.a.p'],
        ['a.rego:3', '| | Eval not data.a.q'],
        ['a.rego:3', '| | Enter data.a.q'],
        ['a.rego:3', '| | | Eval data.a.q'],
        ['a.rego:5', '| | | Enter data.a.q'],
        ['a.rego:5', '| | | | Eval input.x'],
        ['a.rego:5', '| | | | Exit data.a.q early'],
        ['a.rego:3', '| | | Exit data.a.q'],
        ['a.rego:3', '| | Fail not data.a.q'],
      ]),
    )!;
    expect(trace.ruleFrames.map((f) => f.row)).toEqual([3, 5]);
    const body = trace.ruleFrames[1]!.caller!.step.frame;
    expect([body.kind, body.row, body.exits]).toEqual(['body', 3, 1]);
    expect(trace.ruleFrames[1]!.exits).toBe(1);
  });

  it('returns to the frame a Redo resumes, and enters the next definition from its call', () => {
    const trace = parsePrettyTrace(
      layOut([
        ['query:1', 'Enter data.a.p = _'],
        ['query:1', '| Eval data.a.p = _'],
        ['a.rego:3', '| Enter data.a.p'],
        ['a.rego:4', '| | Eval data.a.f(__local1__, x)'],
        ['a.rego:9', '| | Enter data.a.f'],
        ['a.rego:9', '| | | Eval v = input.xs[i]'],
        ['a.rego:9', '| | | Exit data.a.f'],
        ['a.rego:5', '| | Eval gt(x, 3)'],
        ['a.rego:5', '| | Fail gt(x, 3)'],
        ['a.rego:9', '| | Redo data.a.f'],
        ['a.rego:9', '| | | Redo v = input.xs[i]'],
        ['a.rego:9', '| | | Exit data.a.f'],
        ['a.rego:5', '| | Eval gt(x, 3)'],
        ['a.rego:9', '| | Redo data.a.f'],
        ['a.rego:12', '| | Enter data.a.f'],
        ['a.rego:12', '| | | Eval lt(v, 0)'],
        ['a.rego:12', '| | | Fail lt(v, 0)'],
      ]),
    )!;
    const [p, first, second] = trace.ruleFrames;
    expect(first!.exits).toBe(2);
    expect(steps(p)).toEqual([
      ['data.a.f(__local1__, x)', 1, 0],
      ['gt(x, 3)', 2, 1],
    ]);
    expect(second!.caller?.step.text).toBe('data.a.f(__local1__, x)');
  });

  it('is not misled by line breaks in a trace() message, or by names with spaces', () => {
    const note = 'x\nq.rego:1 | Enter data.a.fake';
    const text = layOut([
      ['query:1', 'Enter data.a.p = _'],
      ['query:1', '| Eval data.a.p = _'],
      ['my pol\u00efcies/a.rego:3', '| Enter data.a.p'],
      ['my pol\u00efcies/a.rego:4', '| | Eval input.x'],
      ['my pol\u00efcies/a.rego:4', '| | Fail input.x'],
    ]);
    const lines = text.split('\n');
    lines.splice(4, 0, `${'my pol\u00efcies/a.rego:4'.padEnd(28)} | | Note "${note}"   {}`);
    const trace = parsePrettyTrace(lines.join('\r\n'))!;
    expect(trace.ruleFrames.map((f) => [f.text, f.file])).toEqual([
      ['data.a.p', 'my pol\u00efcies/a.rego'],
    ]);
    expect(trace.ruleFrames[0]!.steps[0]!.fails).toBe(1);
  });

  it('reads a trace without the values column (OPA before 0.66)', () => {
    const plain = captured.deny.trace
      .split('\n')
      .map((l) => l.replace(/ +\{.*\}$/, ''))
      .join('\n');
    const trace = parsePrettyTrace(plain)!;
    expect(steps(trace.ruleFrames[0])).toEqual([
      ['p = input.ports[__local3__]', 1, 0],
      ['to_number(p, __local8__)', 2, 1],
      ['n = __local8__', 1, 0],
      ['lt(n, 1024)', 1, 1],
    ]);
  });

  it('returns undefined for output that holds no trace', () => {
    expect(parsePrettyTrace('undefined\n')).toBeUndefined();
    expect(parsePrettyTrace('')).toBeUndefined();
  });
});
