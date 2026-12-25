/**
 * Reading `opa eval --format pretty --explain full --var-values`.
 *
 * The same trace as JSON repeats every variable as an AST on every event: the
 * admission check of a pod with 20 containers is 235 MB of JSON and 2.6 MB
 * here, and 60 services compared pairwise are 841 MB against 3.4 MB. So the
 * explain tools read the text. What the text leaves out is the column of an
 * expression and any value past 32 bytes; the source locations from
 * `opa parse` and one query for the values make up for those.
 *
 * The lines are read back into the evaluation they describe: a frame for each
 * rule definition or nested body OPA entered, holding the expressions it
 * evaluated there, each with every run it had and the frames that run opened.
 */

/** One evaluation of an expression. */
export interface Run {
  step: Step;
  /** The variable values OPA printed, unread: see `readVars`. */
  vars: string;
  failed: boolean;
  frames: Frame[];
}

/** One compiled expression of a body, with its evaluations. */
export interface Step {
  frame: Frame;
  text: string;
  row: number;
  /** Position in the body, in evaluation order. */
  index: number;
  runs: Run[];
  fails: number;
}

/** A rule definition or a nested body (of `not`, `every`, a comprehension) being evaluated. */
export interface Frame {
  kind: 'query' | 'rule' | 'body';
  /** The rule's path for a rule, else the body's text. */
  text: string;
  file: string;
  row: number;
  /** The evaluation that opened it; undefined for the query. */
  caller?: Run;
  steps: Step[];
  /** Times it produced a value. */
  exits: number;
  /** The head variables at each exit, the first few. */
  exitVars: string[];
  /** Entered with a key its head cannot produce. */
  keyMismatch: boolean;
}

export interface TraceLine {
  file: string;
  row: number;
  depth: number;
  op: string;
  text: string;
  vars: string;
  /** The frame it happened in, for `Enter` the one entered. */
  frame?: Frame;
}

export interface PrettyTrace {
  query: Frame;
  /** Every rule definition entered, in order. */
  ruleFrames: Frame[];
  /** The trace's lines, `Redo` and `Index` left out. */
  lines: TraceLine[];
  /** Lines OPA printed, those left out included. */
  events: number;
  /** Lines about backtracking. */
  redos: number;
}

const OPS = new Set(['Enter', 'Eval', 'Fail', 'Exit', 'Redo', 'Index', 'Note', 'Save', 'Unify']);
/** A rule's path, and nothing else. */
const RULE_PATH = /^data(?:\.[A-Za-z_]\w*|\["(?:[^"\\]|\\.)*"\])+$/;
const KEPT_EXITS = 50;

/** Slice by code point, as OPA pads the columns. */
function columns(line: string): { slice(from: number, to?: number): string } {
  return /[\uD800-\uDFFF]/.test(line)
    ? {
        slice: (from, to) => Array.from(line).slice(from, to).join(''),
      }
    : line;
}

function* readLines(output: string): Generator<TraceLine> {
  let eventsAt = -1;
  let varsAt = -1;
  let from = 0;
  let inNote = false;
  while (from < output.length) {
    let to = output.indexOf('\n', from);
    if (to < 0) to = output.length;
    const raw = output.slice(from, output[to - 1] === '\r' ? to - 1 : to);
    from = to + 1;
    // A trace() message is printed as it is, line breaks included.
    if (inNote) {
      inNote = !raw.endsWith('}');
      continue;
    }
    if (eventsAt < 0) {
      const m = /^(query:\d+\s+)Enter /.exec(raw);
      if (m === null) continue;
      eventsAt = m[1]!.length;
      // The first line enters the query, before any variable has a value.
      varsAt = /\s\{\}$/.test(raw) ? Array.from(raw).length - 2 : -1;
    }
    const line = columns(raw);
    const place = /^(.*):(\d+)\s*$/.exec(line.slice(0, eventsAt));
    if (place === null) continue;
    const event = (varsAt < 0 ? line.slice(eventsAt) : line.slice(eventsAt, varsAt)).trimEnd();
    let depth = 0;
    while (event.startsWith('| ', depth * 2)) depth++;
    const rest = event.slice(depth * 2);
    const space = rest.indexOf(' ');
    const op = space < 0 ? rest : rest.slice(0, space);
    if (!OPS.has(op)) continue;
    const vars = varsAt < 0 ? '' : line.slice(varsAt);
    if (op === 'Note') inNote = varsAt >= 0 && !raw.endsWith('}');
    yield {
      file: place[1] === 'query' ? '' : place[1]!,
      row: Number(place[2]),
      depth,
      op,
      // An exit or index line may end in a remark, such as `early`.
      text: op === 'Exit' ? rest.slice(space + 1).replace(/ early$/, '') : rest.slice(space + 1),
      vars: vars === '{}' ? '' : vars,
    };
  }
}

function newFrame(line: TraceLine, kind: Frame['kind'], caller: Run | undefined): Frame {
  return {
    kind,
    text: line.text,
    file: line.file,
    row: line.row,
    ...(caller ? { caller } : {}),
    steps: [],
    exits: 0,
    exitVars: [],
    keyMismatch: false,
  };
}

/** The trace in OPA's pretty output, or undefined when it holds none. */
export function parsePrettyTrace(output: string): PrettyTrace | undefined {
  const active: Frame[] = [];
  const steps = new Map<Frame, Map<string, Step>>();
  /** The run each frame is at: the one that opens its next frame. */
  const current = new Map<Frame, Run>();
  /** Frames opened from each frame that produced a value and may be resumed, latest last. */
  const resumable = new Map<Frame, Frame[]>();
  const ruleFrames: Frame[] = [];
  const lines: TraceLine[] = [];
  let query: Frame | undefined;
  let events = 0;
  let redos = 0;
  // A frame just entered whose kind the next line decides: a nested body that
  // is a single rule reference prints like the rule itself, but goes on to
  // evaluate that reference.
  let undecided: Frame | undefined;

  const stepOf = (frame: Frame, line: TraceLine): Step | undefined =>
    steps.get(frame)?.get(`${line.row} ${line.text}`);

  for (const line of readLines(output)) {
    events++;
    if (line.op === 'Redo') redos++;
    if (undecided !== undefined) {
      if (line.op === 'Eval' && line.text === undecided.text) undecided.kind = 'body';
      else ruleFrames.push(undecided);
      undecided = undefined;
    }
    if (line.op !== 'Redo' && line.op !== 'Index') lines.push(line);
    const { depth } = line;

    if (line.op === 'Enter') {
      const parent = depth === 0 ? undefined : active[depth];
      if (depth > 0 && parent === undefined) continue;
      const run = parent === undefined ? undefined : current.get(parent);
      const frame = newFrame(line, parent === undefined ? 'query' : 'body', run);
      run?.frames.push(frame);
      active[depth + 1] = frame;
      line.frame = frame;
      steps.set(frame, new Map());
      if (parent === undefined) query ??= frame;
      else if (RULE_PATH.test(line.text)) {
        frame.kind = 'rule';
        undecided = frame;
      }
      continue;
    }

    const frame = active[depth];
    if (line.op === 'Redo') {
      // Backtracking into an expression of the frame at this depth, or into a
      // frame that one opened, the last to exit first. Either way what is
      // entered next belongs to that expression.
      if (frame === undefined) continue;
      const step = stepOf(frame, line);
      if (step !== undefined) {
        current.set(frame, step.runs.at(-1)!);
        continue;
      }
      const waiting = resumable.get(frame) ?? [];
      let at = waiting.length - 1;
      while (at >= 0 && (waiting[at]!.row !== line.row || waiting[at]!.text !== line.text)) at--;
      if (at < 0) continue;
      const [resumed] = waiting.splice(at, 1) as [Frame];
      active[depth + 1] = resumed;
      if (resumed.caller) current.set(frame, resumed.caller);
      continue;
    }
    if (frame === undefined) continue;
    line.frame = frame;

    if (line.op === 'Eval') {
      let step = stepOf(frame, line);
      if (step === undefined) {
        step = {
          frame,
          text: line.text,
          row: line.row,
          index: frame.steps.length,
          runs: [],
          fails: 0,
        };
        frame.steps.push(step);
        steps.get(frame)!.set(`${line.row} ${line.text}`, step);
      }
      const run: Run = { step, vars: line.vars, failed: false, frames: [] };
      step.runs.push(run);
      current.set(frame, run);
    } else if (line.op === 'Fail') {
      const step = stepOf(frame, line);
      if (step !== undefined) {
        step.fails++;
        step.runs.at(-1)!.failed = true;
      } else if (frame.kind === 'rule' && line.text === frame.text) frame.keyMismatch = true;
    } else if (line.op === 'Exit') {
      frame.exits++;
      const opener = frame.caller?.step.frame;
      if (opener !== undefined) {
        const waiting = resumable.get(opener);
        if (waiting === undefined) resumable.set(opener, [frame]);
        else waiting.push(frame);
      }
      if (frame.exitVars.length < KEPT_EXITS) frame.exitVars.push(line.vars);
    }
  }
  if (undecided !== undefined) ruleFrames.push(undecided);
  return query === undefined ? undefined : { query, ruleFrames, lines, events, redos };
}
