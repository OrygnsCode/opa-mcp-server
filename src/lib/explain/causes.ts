/**
 * From "this condition failed" to why: which definition of which rule was
 * behind it, followed until a condition on plain values is reached.
 */
import { Scope } from './scope.js';
import type { Sources } from './sources.js';
import { findTaint, type Taint } from './taint.js';
import {
  bindingsIn,
  callText,
  cut,
  isGenerated,
  oneLine,
  pathKey,
  readPiece,
  readVars,
  refsIn,
  ruleRefsIn,
  rulesIn,
  splitTop,
  variablesIn,
  wholeRef,
  type Piece,
} from './text.js';
import type { Frame, PrettyTrace, Run, Step } from './trace.js';
import type { BuiltinError, Cause } from './types.js';
import type { Operand, ValueRequest } from './values.js';

/** A place where evaluations of one definition stopped. */
export interface Point {
  step: Step;
  /** The evaluations that failed there, the first few. */
  runs: Run[];
  failed: number;
  /** Evaluations that got to the condition. */
  of: number;
  error?: string;
}

/** Values asked for on behalf of a cause. */
export interface Pending {
  cause: Cause;
  piece: Piece;
  request: ValueRequest;
  /** An evaluation of it, whose variables stand in for values that could not be fetched. */
  run: Run | undefined;
  /** The operands as they are in the trace, for looking them up there. */
  args: string[];
}

/** How far a failure is followed into the rules it reads. */
const MAX_DEPTH = 8;
/** Definitions of one rule, and conditions of one definition, listed under a cause. */
const MAX_DEFINITIONS = 6;
export const MAX_POINTS = 3;
/** Evaluations of one condition looked at for the frames they opened. */
const MAX_RUNS = 200;
/** Causes in one explanation: helpers calling helpers can multiply. */
const MAX_CAUSES = 120;
/** Conditions whose values are asked for. */
const MAX_REQUESTS = 40;

/** What a computed operand was computed from, listed beside it. */
const MAX_SOURCES = 2;

const EMPTY_VALUE = /^(?:\[\]|\{\}|set\(\))$/;

export class Analyzer {
  readonly pending: Pending[] = [];
  private readonly frames = new Map<string, Frame[]>();
  /** Rules explained already, so that seven definitions stopped by one helper explain it once. */
  private readonly explained = new Map<string, Cause[]>();
  private readonly tainted: Taint;
  private causes = 0;

  constructor(
    readonly trace: PrettyTrace,
    readonly source: Sources,
    private readonly errors: readonly BuiltinError[],
  ) {
    for (const frame of trace.ruleFrames) {
      const key = pathKey(frame.text);
      const list = this.frames.get(key);
      if (list === undefined) this.frames.set(key, [frame]);
      else list.push(frame);
    }
    this.tainted = findTaint(trace, source, this.isRule);
  }

  isRule = (path: string): boolean => this.frames.has(pathKey(path));

  framesOf(path: string): Frame[] {
    return this.frames.get(pathKey(path)) ?? [];
  }

  /** The package of the rule a frame is in, as `data.app`. */
  private packageOf(frame: Frame): string {
    let f: Frame | undefined = frame;
    while (f !== undefined && f.kind !== 'rule') f = f.caller?.step.frame;
    if (f === undefined) return '';
    return this.source.packageOf(f) ?? f.text.replace(/(?:\.\w+|\["(?:[^"\\]|\\.)*"\])$/, '');
  }

  isDefault(frame: Frame): boolean {
    return this.source.clauseOf(frame)?.isDefault === true;
  }

  /** Why the value of a text in a frame is not for showing, if it is not. */
  hiddenReason(text: string, frame: Frame): string | undefined {
    return this.tainted.reason(text, frame);
  }

  /** A cause for a definition of `rule`, named as the rule reading it would. */
  private newCause(rule: string | undefined, at: string, reader?: Frame): Cause {
    this.causes++;
    const cause: Cause = { at, weight: 0, because: [] };
    if (rule !== undefined) {
      cause.rule = rule;
      cause.name = reader
        ? new Scope(0, this.packageOf(reader), this.isRule).shortName(rule)
        : rule;
    }
    return cause;
  }

  // ── The way to a condition ───────────────────────────────────────────────

  private scopeAt(frame: Frame, upto: number, level = 0): Scope {
    let scope: Scope;
    const caller = frame.caller?.step;
    if (frame.kind === 'body' && caller !== undefined) {
      // The body of `every` is entered from the expression that takes the next
      // element, which it needs; any other from the one it is a part of.
      const takesElement = caller.frame.kind === 'body' && caller.frame.text.startsWith('every ');
      scope = this.scopeAt(caller.frame, caller.index + (takesElement ? 1 : 0), level);
    } else {
      scope = new Scope(level, this.packageOf(frame), this.isRule);
      if (frame.kind === 'rule' && caller !== undefined) this.enterRule(scope, frame, level);
    }
    for (const step of frame.steps) {
      if (step.index < upto) scope.add(step.text);
    }
    return scope;
  }

  /** Bind a function's parameters, and carry over the `with` it is called under. */
  private enterRule(scope: Scope, frame: Frame, level: number): void {
    const caller = frame.caller!.step;
    const params = this.source.clauseOf(frame)?.args;
    const call = readPiece(caller.text);
    const isCall = call.op !== undefined && pathKey(call.op) === pathKey(frame.text);
    if (!isCall && !underWith(frame)) return;
    if (level >= MAX_DEPTH || (isCall && params === undefined)) {
      scope.complete = false;
      return;
    }
    const outer = this.scopeAt(caller.frame, caller.index, level + 1);
    scope.complete = outer.complete;
    scope.lines = [...outer.lines];
    scope.loops = [...outer.loops];
    scope.modifiers = outer.modifiers + outer.rename(call.with);
    if (!isCall) return;
    for (const [i, param] of params!.entries()) {
      const arg = call.args[i];
      if (arg === undefined) {
        scope.complete = false;
        return;
      }
      for (const name of variablesIn(param)) scope.bound.add(name);
      if (param !== '_') {
        scope.lines.push(`${scope.rename(param)} = ${outer.rename(arg)}${outer.modifiers}`);
      }
    }
  }

  // ── Values ───────────────────────────────────────────────────────────────

  /** Ask for the operands of an expression, to be filled into the cause later. */
  private ask(cause: Cause, step: Step, piece: Piece, runs: readonly Run[], holds: boolean): void {
    if (piece.block || this.pending.length >= MAX_REQUESTS) return;
    const scope = this.scopeAt(step.frame, step.index);
    const pins = pinned(runs, step);
    for (const [name] of pins) scope.bound.add(name);
    const { operands, args } = this.operandsOf(piece, scope, step);
    operands.push(
      ...this.sourceOperands(step, piece, scope, operands),
      ...this.keyOperands(args, step, scope, operands),
    );
    if (operands.every((o) => o.text === undefined)) return;
    const context = [
      ...scope.lines,
      ...pins.map(([name, value]) => `${scope.rename(name)} = ${value}`),
    ];
    this.pending.push({
      cause,
      piece,
      args,
      run: runs[0],
      request: {
        context,
        text: scope.complete ? scope.rename(piece.text) + scope.modifiers : '',
        holds,
        operands,
        loops: scope.loops.slice(-2),
        v2: /\bnot \{| or | and /.test([...context, piece.text].join(';')),
      },
    });
  }

  private operandsOf(
    piece: Piece,
    scope: Scope,
    step: Step,
  ): { operands: Operand[]; args: string[] } {
    const isNew = (text: string): boolean =>
      /^[A-Za-z_]\w*$/.test(text) && variablesIn(text).length === 1 && !scope.bound.has(text);
    let args = piece.args;
    // An assignment fails for want of the value, a call for its arguments.
    if (piece.op === '=') args = args.filter((a) => a !== '_' && !isNew(a));
    else if (piece.op !== undefined && isNew(args.at(-1) ?? '')) args = args.slice(0, -1);
    // `data.tenants[input.tenant].allow`: a rule only once it is evaluated.
    const dispatches =
      rulesIn(piece.text, this.isRule).length === 0 &&
      step.runs.some((r) => r.frames.some((f) => f.kind === 'rule'));
    const operands = args.map((arg): Operand => {
      const label = scope.display(arg);
      const refs = refsIn(arg).filter((r) => !r.call);
      const own = splitTop(arg, ' ').length > 1 ? undefined : wholeRef(arg);
      const unbound = bindingsIn(arg).some((v) => !scope.bound.has(v));
      // A constant, or a pattern such as `["orders", owner]`.
      if (refs.length === 0 || (unbound && own === undefined)) return { label };
      const hidden = this.hiddenReason(arg, step.frame);
      return {
        label,
        text: scope.rename(arg),
        with: scope.rename(piece.with) + scope.modifiers,
        ...(own === undefined ? {} : { path: this.pathOf(own.root, own.path, scope) }),
        ...(this.isRule(arg) || (dispatches && own !== undefined) ? { rule: true } : {}),
        ...(hidden === undefined ? {} : { hidden }),
      };
    });
    return { operands, args };
  }

  /** For `data.users[input.user]`, which user that was. */
  private keyOperands(
    args: readonly string[],
    step: Step,
    scope: Scope,
    operands: readonly Operand[],
  ): Operand[] {
    const keys = args.flatMap((arg) => wholeRef(arg)?.path ?? []);
    return keys.flatMap((segment): Operand[] => {
      const key = /^\[([^"].*)\]$/.exec(segment)?.[1] ?? '';
      const own = wholeRef(key);
      if (own === undefined || variablesIn(key).some((v) => !scope.bound.has(v))) return [];
      const label = scope.display(key);
      if (label === '_' || operands.some((o) => o.label === label)) return [];
      const hidden = this.hiddenReason(key, step.frame);
      return [
        {
          label,
          text: scope.rename(key),
          with: scope.modifiers,
          extra: 'key',
          ...(hidden === undefined ? {} : { hidden }),
        },
      ];
    });
  }

  /**
   * What a computed operand was computed from, when the condition itself does
   * the computing: for `count(deny) == 0` what `deny` holds, for
   * `object.get(input, c.path, "") == "x"` which path that was.
   */
  private sourceOperands(
    step: Step,
    piece: Piece,
    scope: Scope,
    operands: readonly Operand[],
  ): Operand[] {
    const own = this.source.textOf(step);
    if (own === undefined) return [];
    const seen = new Set(operands.map((o) => o.label));
    const found: Operand[] = [];
    for (const origin of originsOf(step, piece.text)) {
      if (this.source.textOf(origin) !== own) continue;
      const { op, args, with: modifiers } = readPiece(origin.text);
      if (op === undefined) continue;
      for (const arg of args) {
        const ref = wholeRef(arg);
        const label = scope.display(arg);
        if (ref === undefined || seen.has(label) || found.length >= MAX_SOURCES) continue;
        if (isGenerated(arg) || arg === 'input') continue;
        seen.add(label);
        const hidden = this.hiddenReason(arg, origin.frame);
        found.push({
          label,
          text: scope.rename(arg),
          with: scope.rename(modifiers) + scope.modifiers,
          extra: 'source',
          ...(hidden === undefined ? {} : { hidden }),
        });
      }
    }
    return found;
  }

  /** The parts of a ref that can be asked for one by one, without evaluating a whole package. */
  private pathOf(
    root: string,
    path: readonly string[],
    scope: Scope,
  ): Array<{ label: string; text: string }> {
    const parts: Array<{ label: string; text: string }> = [];
    let text = root;
    if (root !== 'data') parts.push({ label: scope.display(text), text: scope.rename(text) });
    for (const [i, segment] of path.entries()) {
      text += segment;
      const key = pathKey(text);
      const isPackage = [...this.frames.keys()].some((k) => k.startsWith(`${key}.`));
      if (isPackage && i < path.length - 1) continue;
      parts.push({ label: scope.display(text), text: scope.rename(text) });
    }
    return parts;
  }

  // ── Where a body stopped ─────────────────────────────────────────────────

  /** The places evaluations of these frames stopped at, the most telling first. */
  pointsOf(frames: readonly Frame[]): Point[] {
    const place = (step: Step): string => {
      const own = this.source.textOf(step);
      return own ? `${own.row}:${own.col}` : `${step.row} ${step.text}`;
    };
    const points = new Map<string, Point>();
    const reached = new Map<string, number>();
    for (const frame of frames) {
      const counted = new Set<string>();
      for (const step of frame.steps) {
        const at = place(step);
        // A condition is reached each time its first compiled part is evaluated.
        if (!counted.has(at)) reached.set(at, (reached.get(at) ?? 0) + step.runs.length);
        counted.add(at);
        if (step.fails === 0) continue;
        const key = `${step.row} ${step.text}`;
        let point = points.get(key);
        if (point === undefined) {
          const error = this.errorAt(step);
          point = { step, runs: [], failed: 0, of: 0, ...(error ? { error } : {}) };
          points.set(key, point);
        }
        point.failed += step.fails;
        for (const run of step.runs) {
          if (run.failed && point.runs.length < MAX_RUNS) point.runs.push(run);
        }
      }
    }
    for (const point of points.values()) {
      point.of = Math.max(point.failed, reached.get(place(point.step)) ?? 0);
    }
    return [...points.values()].sort(
      (a, b) =>
        Number(b.error !== undefined) - Number(a.error !== undefined) ||
        b.step.index - a.step.index,
    );
  }

  /** The built-in error that made a step fail: on its row, naming its function. */
  private errorAt(step: Step): string | undefined {
    const { op } = readPiece(step.text);
    if (op === undefined || op === '=') return undefined;
    const at = this.source.at(step.frame.file, step.row);
    return this.errors.find(
      (e) =>
        e.row === step.row &&
        e.message.startsWith(`${op}:`) &&
        this.source.at(e.file, e.row) === at,
    )?.message;
  }

  conditionText(step: Step): string {
    const own = this.source.textOf(step);
    if (own !== undefined) return cut(oneLine(own.text), 160);
    // The value in a head, or a module that was not read: the compiled text.
    const piece = readPiece(step.text);
    let text = step.text;
    if (piece.op === '=' && piece.args.some(isGenerated)) {
      text = piece.args.find((a) => !isGenerated(a)) ?? text;
    } else if (piece.op !== undefined && piece.op !== '=') {
      const args = isGenerated(piece.args.at(-1) ?? '') ? piece.args.slice(0, -1) : piece.args;
      text = callText(piece.op, args) + piece.with;
    }
    return cut(this.scopeAt(step.frame, step.index).display(text), 160);
  }

  // ── Why ──────────────────────────────────────────────────────────────────

  causeOf(point: Point, depth: number, rule?: string, reader?: Frame): Cause {
    const { step, runs } = point;
    const cause = this.newCause(rule, this.source.at(step.frame.file, step.row), reader);
    cause.condition = this.conditionText(step);
    if (point.of > 1) cause.iterations = { failed: point.failed, of: point.of };
    if (point.error !== undefined) cause.error = point.error;
    // The further a definition got, the closer it was to matching.
    cause.weight = point.error === undefined ? 10 + Math.min(step.index, 9) : 100;

    if (this.causes > MAX_CAUSES) return cause;
    const piece = readPiece(step.text);
    if (piece.negated === undefined && /^not\b/.test(cause.condition)) {
      // In Rego v1 the operands of a negated call are evaluated before the
      // `not`; under `import rego.v2` they are part of what it negates, and
      // one without a value makes the `not` hold instead of failing here.
      cause.consequence = `so \`${cut(cause.condition.replace(/^not\s+/, ''), 80)}\` is undefined, and so is the \`not\``;
    }
    if (piece.negated !== undefined) {
      cause.because = this.whyHeld(cause, point, piece, depth);
    } else if (piece.block) {
      cause.because = this.insideBlock(runs, depth);
    } else {
      this.ask(cause, step, piece, point.failed > runs.length ? [] : runs, false);
      cause.because = this.whyValue(runs, piece.text, depth);
    }
    return cause;
  }

  /** Why the query has no value though the rule it reads does: a part that is not there. */
  queryCause(): Cause | undefined {
    const [point] = this.pointsOf([this.trace.query]);
    if (point === undefined) return undefined;
    const cause = this.newCause(undefined, 'query');
    this.ask(cause, point.step, readPiece(point.step.text), point.runs, false);
    return cause;
  }

  /** `not x` failed, so `x` held: which definition made it so. */
  private whyHeld(cause: Cause, { step, runs }: Point, piece: Piece, depth: number): Cause[] {
    const bodies = runs.flatMap((r) => r.frames).filter((f) => f.kind === 'body' && f.exits > 0);
    const [body] = bodies;
    if (body === undefined) return [];
    const rules = new Set(body.steps.flatMap((s) => rulesIn(s.text, this.isRule)));
    const last = body.steps.at(-1);
    if (last !== undefined && (rules.size === 0 || piece.block)) {
      const inner = readPiece(last.text);
      if (inner.negated === undefined) {
        const held = bodies.flatMap((b) => b.steps.at(-1)?.runs ?? []).filter((r) => !r.failed);
        this.ask(cause, last, inner, held.length > MAX_RUNS ? [] : held, true);
      }
    }
    const under = bodies.flatMap((b) => b.steps.flatMap((s) => s.runs.flatMap((r) => r.frames)));
    return [...rules].flatMap((rule) => this.whoFired(rule, under, step.frame, depth));
  }

  /** The definitions that gave a rule its value, each with the last condition it checked. */
  private whoFired(rule: string, under: Frame[], reader: Frame, depth: number): Cause[] {
    const own = under.filter((f) => pathKey(f.text) === pathKey(rule));
    const isFunction = this.isFunction(rule);
    const key = `fired ${pathKey(rule)}`;
    const before = isFunction ? undefined : this.explained.get(key);
    const fired = byPlace(
      (own.length > 0 ? own : this.framesOf(rule)).filter((f) => f.exits > 0),
      this.source,
    );
    if (before !== undefined && fired[0]?.[0] !== undefined) {
      const [first] = fired[0];
      const cause = this.newCause(rule, this.source.at(first.file, first.row), reader);
      return [{ ...cause, why: 'holds, as above', above: before }];
    }
    const causes = fired.slice(0, MAX_DEFINITIONS).flatMap((frames): Cause[] => {
      const frame = frames[0]!;
      const cause = this.newCause(rule, this.source.at(frame.file, frame.row), reader);
      if (this.isDefault(frame)) return [{ ...cause, why: 'holds by default' }];
      const steps = frame.steps.filter((s) => s.text !== 'true');
      const decisive = steps.filter((s) => this.isCheck(s)).at(-1);
      if (decisive === undefined) return steps.length > 0 ? [{ ...cause, why: 'holds' }] : [];
      cause.condition = this.conditionText(decisive);
      cause.at = this.source.at(decisive.frame.file, decisive.row);
      const piece = readPiece(decisive.text);
      if (piece.negated !== undefined || piece.block) return [{ ...cause, why: 'holds' }];
      const all = frames.flatMap((f) => f.steps.filter((s) => s.text === decisive.text));
      const held = all.flatMap((s) => s.runs.filter((r) => !r.failed));
      this.ask(cause, decisive, piece, held.length > MAX_RUNS ? [] : held, true);
      const inner = held.flatMap((r) => r.frames);
      if (depth < MAX_DEPTH) {
        cause.because = rulesIn(piece.text, this.isRule).flatMap((r) =>
          this.whoFired(r, inner, frame, depth + 1),
        );
      }
      return [cause];
    });
    if (!isFunction) this.explained.set(key, causes);
    return causes;
  }

  /** `every`, `or`, `and`: the inner bodies that did not hold. */
  private insideBlock(runs: readonly Run[], depth: number): Cause[] {
    const bodies: Frame[] = [];
    const visit = (frame: Frame): void => {
      if (frame.kind !== 'body') return;
      // `every` opens a frame for the collection, which opens one per element.
      if (frame.text.startsWith('every ') && frame.caller?.step.text === frame.text) {
        for (const step of frame.steps) {
          for (const run of step.runs) run.frames.forEach(visit);
        }
      } else if (frame.exits === 0) bodies.push(frame);
    };
    for (const run of runs) run.frames.forEach(visit);
    return byPlace(bodies, this.source).flatMap((frames) => this.stops(frames, depth + 1));
  }

  private stops(frames: readonly Frame[], depth: number): Cause[] {
    if (depth > MAX_DEPTH) return [];
    return this.pointsOf(frames)
      .slice(0, MAX_POINTS)
      .map((p) => this.causeOf(p, depth));
  }

  /**
   * What the values in a failed expression come from: the rules it names, and
   * the rules and comprehensions its variables were computed from.
   */
  private whyValue(runs: readonly Run[], text: string, depth: number): Cause[] {
    const [run] = runs;
    if (run === undefined || depth >= MAX_DEPTH) return [];
    const causes: Cause[] = [];
    const seen = new Set<string>();
    // Looking for something that is not in a collection: then what was left
    // out of the collection is the question, even when it is not empty.
    const searching = readPiece(text).op === 'internal.member_2';
    const follow = (from: readonly Run[], source: string): void => {
      const frames = from.flatMap((r) => r.frames);
      const rules = ruleRefsIn(source, this.isRule);
      // `data.tenants[input.tenant].allow` names no rule until it is evaluated.
      for (const f of frames) if (f.kind === 'rule' && !rules.has(f.text)) rules.set(f.text, true);
      for (const [rule, whole] of rules) {
        if (seen.has(pathKey(rule))) continue;
        seen.add(pathKey(rule));
        const reader = run.step.frame;
        causes.push(...this.whyRule(rule, frames, from, { reader, depth, whole, searching }));
      }
      causes.push(...this.leftOut(frames, depth, searching));
    };
    follow(runs, text);
    for (const step of originsOf(run.step, text)) {
      const held = step.runs.filter((r) => !r.failed).slice(-MAX_RUNS);
      if (held.length > 0) follow(held, step.text);
    }
    return causes;
  }

  /**
   * Why a comprehension among these frames left elements out: when it left
   * out all of them, when one of them is being looked for, or when that was
   * an error.
   */
  private leftOut(frames: readonly Frame[], depth: number, searching: boolean): Cause[] {
    const bodies = frames.filter((f) => f.kind === 'body' && this.isComprehension(f));
    if (bodies.length === 0 || depth >= MAX_DEPTH) return [];
    const points = this.pointsOf(bodies);
    const all = searching || bodies.every((f) => f.exits === 0);
    return (all ? points : points.filter((p) => this.hasError(p.runs)))
      .slice(0, MAX_POINTS)
      .map((p) => this.causeOf(p, depth + 1));
  }

  /** Is this the body of a comprehension, and not of a `not`, `every`, `or` or a print()? */
  private isComprehension(frame: Frame): boolean {
    const step = frame.caller?.step;
    if (step === undefined) return false;
    const { negated, block } = readPiece(step.text);
    return (
      negated === undefined && !block && !/^print\b/.test(this.source.textOf(step)?.text ?? '')
    );
  }

  /** Did a built-in error end one of these evaluations, or one inside them? */
  private hasError(runs: readonly Run[]): boolean {
    if (this.errors.length === 0) return false;
    return runs.some(
      (run) =>
        (run.failed && this.errorAt(run.step) !== undefined) ||
        run.frames.some((f) => f.steps.some((s) => this.hasError(s.runs))),
    );
  }

  /** Why a rule has no value, or which definition gave it the one it has. */
  private whyRule(
    rule: string,
    under: readonly Frame[],
    runs: readonly Run[],
    {
      reader,
      depth,
      whole,
      searching,
    }: {
      reader: Frame;
      depth: number;
      /** The condition takes the rule's value itself, not a field that is or is not in it. */
      whole: boolean;
      /** It looks for something in that value. */
      searching: boolean;
    },
  ): Cause[] {
    const isFunction = this.isFunction(rule);
    let frames = under.filter((f) => pathKey(f.text) === pathKey(rule));
    if (frames.length === 0) frames = isFunction ? this.sameCall(rule, runs) : this.framesOf(rule);
    const own = frames.filter((f) => !this.isDefault(f));
    const fired = own.filter((f) => f.exits > 0);
    if (fired.length > 0) {
      return byPlace(searching ? own : fired, this.source)
        .filter(([f]) => f!.steps.some((s) => s.text !== 'true'))
        .slice(0, MAX_DEFINITIONS)
        .flatMap((group) => this.whyThisValue(rule, group, { reader, depth, whole, searching }));
    }
    if (own.length === 0) return [];
    if (isFunction) return this.blockedDefinitions(rule, own, reader, depth + 1);
    const before = this.explained.get(pathKey(rule));
    if (before !== undefined) {
      const first = byPlace(own, this.source)[0]![0]!;
      const cause = this.newCause(rule, this.source.at(first.file, first.row), reader);
      return [{ ...cause, why: 'did not match, as above', above: before }];
    }
    const causes: Cause[] = [];
    // Set first: a rule may be read again further down.
    this.explained.set(pathKey(rule), causes);
    causes.push(...this.blockedDefinitions(rule, own, reader, depth + 1));
    return causes;
  }

  /** What to say of a definition that gave the value a condition failed on. */
  private whyThisValue(
    rule: string,
    group: readonly Frame[],
    {
      reader,
      depth,
      whole,
      searching,
    }: { reader: Frame; depth: number; whole: boolean; searching: boolean },
  ): Cause[] {
    const frame = group[0]!;
    const cause = this.newCause(rule, this.source.at(frame.file, frame.row), reader);
    if (searching) {
      // The elements this definition did not add.
      const [point] = this.pointsOf(group);
      if (point) return [this.causeOf(point, depth + 1, rule, reader)];
    }
    const steps = group.flatMap((f) => f.steps);
    const inner = steps.flatMap((s) => s.runs.flatMap((r) => r.frames));
    const isEmpty = group.some((f) => f.exitVars.some(hasEmptyValue));
    // Without values in the trace, a comprehension that added nothing tells.
    const because = this.leftOut(
      isEmpty ? inner.filter((f) => f.kind === 'body' && f.exits === 0) : inner,
      depth,
      false,
    );
    if (because.length > 0) {
      return [{ ...cause, why: isEmpty ? 'matched, with an empty value' : 'matched', because }];
    }
    const last = frame.steps.at(-1);
    if (isEmpty && last !== undefined && !this.isRule(readPiece(last.text).op ?? '')) {
      cause.at = this.source.at(last.frame.file, last.row);
      cause.condition = this.conditionText(last);
      cause.consequence = 'so the value is empty';
      this.ask(cause, last, readPiece(last.text), last.runs.slice(0, MAX_RUNS), true);
      return [cause];
    }
    return whole ? [{ ...cause, why: 'matched' }] : [];
  }

  /** Each definition of a rule that gave no value, by the condition that stopped it. */
  private blockedDefinitions(
    rule: string,
    frames: readonly Frame[],
    reader: Frame,
    depth: number,
  ): Cause[] {
    const groups = byPlace(frames, this.source);
    const causes = groups.slice(0, MAX_DEFINITIONS).flatMap((group): Cause[] => {
      const frame = group[0]!;
      const points = this.pointsOf(group);
      const [first] = points;
      if (first === undefined) {
        const cause = this.newCause(rule, this.source.at(frame.file, frame.row), reader);
        if (group.some((f) => f.keyMismatch)) return [{ ...cause, why: 'defines another key' }];
        return group.every((f) => f.steps.length === 0)
          ? [{ ...cause, why: 'its parameters do not match the arguments' }]
          : [];
      }
      // One reason per definition, but every error: they are easily missed.
      const shown = points.filter((p) => p === first || p.error !== undefined);
      return shown.slice(0, MAX_POINTS).map((p) => this.causeOf(p, depth, rule, reader));
    });
    const last = causes.at(-1);
    if (groups.length > MAX_DEFINITIONS && last) last.more = groups.length - MAX_DEFINITIONS;
    return causes;
  }

  private isFunction(rule: string): boolean {
    return this.source.definitions(rule).some((c) => c.args !== undefined);
  }

  /**
   * OPA evaluates a function once per set of arguments, so a later call opens
   * no frame. The frames of an earlier call with the same arguments answer it.
   */
  private sameCall(rule: string, runs: readonly Run[]): Frame[] {
    const valuesOf = (run: Run | undefined): string | undefined => {
      if (run === undefined) return undefined;
      const vars = readVars(run.vars);
      return readPiece(run.step.text)
        .args.map((a) => vars.get(a) ?? (isGenerated(a) ? '' : a))
        .join('\n');
    };
    const wanted = new Set(runs.slice(0, 20).map(valuesOf));
    return this.framesOf(rule).filter((f) => wanted.has(valuesOf(f.caller)));
  }

  /** Does this expression decide something, rather than name a value? */
  private isCheck(step: Step): boolean {
    const piece = readPiece(step.text);
    if (piece.negated !== undefined || piece.block || piece.op === undefined) return true;
    const known = new Set(
      step.frame.steps.filter((s) => s.index < step.index).flatMap((s) => variablesIn(s.text)),
    );
    const params = this.source.clauseOf(step.frame)?.args ?? [];
    for (const name of params.flatMap(variablesIn)) known.add(name);
    return piece.args.every((a) => {
      const [name] = variablesIn(a);
      return name !== a || known.has(name);
    });
  }
}

function underWith(frame: Frame): boolean {
  for (let step = frame.caller?.step; step !== undefined; step = step.frame.caller?.step) {
    if (readPiece(step.text).with !== '') return true;
  }
  return false;
}

const hasEmptyValue = (vars: string): boolean =>
  [...readVars(vars).values()].some((value) => EMPTY_VALUE.test(value));

/** Frames grouped by the definition or body they evaluate, in source order. */
export function byPlace(frames: readonly Frame[], source: Sources): Frame[][] {
  // Two definitions may share a row: `p := 1 if input.a else := 2`.
  const col = (f: Frame): number => (f.kind === 'rule' ? (source.clauseOf(f)?.col ?? 0) : 0);
  const groups = new Map<string, Frame[]>();
  for (const frame of frames) {
    const key = `${frame.file}:${frame.row}:${col(frame)} ${frame.text}`;
    const group = groups.get(key);
    if (group === undefined) groups.set(key, [frame]);
    else group.push(frame);
  }
  // OPA versions differ in the order they try definitions in.
  return [...groups.values()].sort(([a], [b]) =>
    a!.file === b!.file ? a!.row - b!.row || col(a!) - col(b!) : 0,
  );
}

/**
 * Hold a variable to the value it had, when all these evaluations agree on
 * one. The query replays a body from its start, so it would go through values
 * the evaluations in question never had: a rule asked for one key, or a
 * comprehension that came out empty for one type of several.
 */
function pinned(runs: readonly Run[], step: Step): Array<[string, string]> {
  const names = variablesIn(step.text).filter((v) => !isGenerated(v));
  if (runs.length === 0 || names.length === 0) return [];
  const all = runs.map((r) => readVars(r.vars));
  return [...new Set(names)].flatMap((name): Array<[string, string]> => {
    const values = new Set(all.map((vars) => vars.get(name)));
    const [value] = values;
    return values.size === 1 && value !== undefined && isWholeScalar(value) ? [[name, value]] : [];
  });
}

/** A string, number, boolean or null that OPA did not cut short. */
function isWholeScalar(text: string): boolean {
  if (/^(?:true|false|null|-?\d+(?:\.\d+)?)$/.test(text)) return true;
  return /^"(?:[^"\\]|\\.)*"$/.test(text);
}

/**
 * The expressions that gave a failed one its variables, nearest first. An
 * element taken from a collection is not followed: which collection it came
 * from does not explain why it failed the test.
 */
function originsOf(step: Step, text: string): Step[] {
  const found: Step[] = [];
  const seen = new Set<string>();
  const queue = bindingsIn(text);
  for (let name = queue.shift(); name !== undefined; name = queue.shift()) {
    if (seen.has(name)) continue;
    seen.add(name);
    for (let at: Step | undefined = step; at !== undefined;) {
      const frame: Frame = at.frame;
      const upto: number = at.index;
      const origin = frame.steps.find((s) => s.index < upto && bindingsIn(s.text).includes(name));
      if (origin !== undefined) {
        const piece = readPiece(origin.text);
        const other = piece.args.find((a) => a !== name) ?? '';
        const looping = piece.op === '=' && /\[[A-Za-z_]\w*\]$/.test(other);
        if (!looping && !found.includes(origin)) {
          found.push(origin);
          queue.push(...bindingsIn(origin.text));
        }
        break;
      }
      at = frame.kind === 'body' ? frame.caller?.step : undefined;
    }
  }
  return found;
}
