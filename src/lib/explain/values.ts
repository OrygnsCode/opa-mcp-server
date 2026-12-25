/**
 * The values behind a condition that failed.
 *
 * A trace shows the variables of an expression, cut at 32 bytes, and not the
 * fields read from `input` or from an object: `c.image = "x" {c: {"env": [...}`.
 * But the trace also gives every expression evaluated on the way there, in a
 * form OPA reads back. So one more query replays that way for all the
 * failures at once and returns the operands of each: the value, or for one
 * that is undefined how far its path does exist.
 */
import type { EvalInput, OpaCli } from '../opa-cli.js';
import { isContainer } from '../json-paths.js';
import { closeNames, dataRef } from '../loaded-rules.js';
import type { Piece } from './text.js';
import { tryParseJson } from '../tool-helpers.js';

export interface Operand {
  /** As shown: `count(deny)`, `c.image`. */
  label: string;
  /** As OPA reads it in the query; undefined for a constant, whose label is its text. */
  text?: string;
  /** For a ref, each part of its path as shown and as OPA reads it, the root first. */
  path?: Array<{ label: string; text: string }>;
  /** The rule itself, whose definitions say why it has no value. */
  rule?: boolean;
  /**
   * Shown beside the operands of the condition, and not one of them: what one
   * of them was computed from, or the key an object was asked for.
   */
  extra?: 'source' | 'key';
  /** The modifiers it is evaluated under, as ` with input as {...}`. */
  with?: string;
  /** Set when the value must not be shown: why, in a few words. */
  hidden?: string;
}

export interface ValueRequest {
  /** The expressions that held before this one, in order. */
  context: string[];
  /** The expression itself. */
  text: string;
  /** Look at the evaluations where it held rather than those where it failed. */
  holds: boolean;
  operands: Operand[];
  /** The variables being iterated over, to say which element a value belongs to. */
  loops: string[];
  /** Uses `not {...}`, `and` or `or` (`import rego.v2`). */
  v2: boolean;
}

export interface OperandValue {
  type: string;
  /** JSON, cut at `VALUE_CHARS`. */
  json: string;
}

export interface OperandResult {
  value?: OperandValue;
  /** The parts of the path that exist, from the root, with an object's keys. */
  parts: Array<{ type: string; keys: string[]; size?: number }>;
  /** For `data.x` that does not exist: names under `data` that have an `x`. */
  under?: string[];
}

export interface ValueRow {
  operands: OperandResult[];
  /** What identifies the element, such as its `name`. */
  element?: string;
}

export interface ValueRows {
  rows: ValueRow[];
  /** False when there were more evaluations than are here. */
  all: boolean;
  /** Evaluations in all. */
  total: number;
}

/** An empty set, list or object. */
export const isEmpty = (v: unknown): boolean => isContainer(v) && Object.keys(v).length === 0;

const VALUE_CHARS = 200;
const MAX_ROWS = 200;
const MAX_KEYS = 40;
/** Windows takes 32,767 characters of command line, paths included. */
const MAX_QUERY_CHARS = 20_000;
const ID_FIELDS = ['name', 'id', 'address', 'key', 'title'];
/** A call that reaches out: asking again could answer, or act, differently. */
const OUTSIDE_CALL = /\b(?:http\.send|net\.lookup_ip_addr)\(/;

/**
 * The value without its static type: OPA refuses a query that looks for the
 * keys of what it can tell is a string.
 */
const untyped = (text: string): string => `object.get({}, "", ${text})`;

function operandQuery(operand: Operand): string {
  if (operand.text === undefined || operand.hidden !== undefined) return '{"v": [], "p": []}';
  const suffix = operand.with ?? '';
  const value = `[[type_name(q_v), substring(json.marshal(q_v), 0, ${VALUE_CHARS + 1})] | q_v = ${operand.text}${suffix}]`;
  const parts = (operand.path ?? []).map(
    ({ text }) =>
      `[[type_name(q_o), array.slice([q_k | is_object(q_o); _ = q_o[q_k]], 0, ${MAX_KEYS}), [q_n | q_n = count(q_o)]] | q_o = ${untyped(text)}${suffix}]`,
  );
  const name = /^data\.(\w+)$/.exec(operand.path?.[0]?.text ?? '')?.[1];
  const under = name === undefined ? '' : `, "u": [q_u | _ = data[q_u]["${name}"]]`;
  return `{"v": ${value}, "p": [${parts.join(', ')}]${under}}`;
}

/** The query for one request. Its own variables start with `q_`, the policy's do not. */
function requestQuery(request: ValueRequest): string {
  const operands = request.operands.map(operandQuery).join(', ');
  const ids = JSON.stringify(ID_FIELDS);
  const loops = request.loops
    .map((name) => `[q_s | q_f = ${ids}[_]; q_s = ${untyped(name)}[q_f]; is_string(q_s)]`)
    .join(', ');
  const reached = request.holds ? request.text : `count([true | ${request.text}]) = 0`;
  const rows = `[[[${operands}], [${loops}]] | ${[...request.context, reached].join('; ')}]`;
  // The first evaluations with their elements, and every distinct set of
  // values, so that one odd element far down a long list is still seen.
  return `[[count(q_rows), array.slice(q_rows, 0, ${MAX_ROWS}), array.slice([q_d | q_d = {q_r[0] | q_r = q_rows[_]}[_]], 0, 12)] | q_rows = ${rows}]`;
}

/** Names whose value is not for showing, whatever the policy does with it. */
const SECRET_NAME =
  /^(?:(?:client|shared|signing|webhook)?_?secret|password|passwd|passphrase|private_?key|api_?key|credentials?)$/i;

export const isSecretName = (name: string): boolean => SECRET_NAME.test(name);

/** Blank the value of each field with such a name, in JSON text that may be cut short. */
export function maskSecrets(json: string): string {
  return json.replace(
    /"((?:[^"\\]|\\.)*)"(: ?)(?:"(?:[^"\\]|\\.)*(?:"|$)|[^,}\]\s"[{]+)/g,
    (field, name: string, colon: string) => (isSecretName(name) ? `"${name}"${colon}"***"` : field),
  );
}

interface RawOperand {
  v: Array<[string, string]>;
  p: Array<Array<[type: string, keys: string[], size: number[]]>>;
  u?: string[];
}

function readOperand(raw: RawOperand): OperandResult {
  const [value] = raw.v.map(([type, json]): [string, string] => [type, maskSecrets(json)]);
  const parts: OperandResult['parts'] = [];
  for (const [part] of raw.p) {
    if (part === undefined) break;
    const [type, keys, [size]] = part;
    parts.push({ type, keys, ...(size === undefined ? {} : { size }) });
  }
  return {
    ...(value ? { value: { type: value[0], json: value[1] } } : {}),
    parts,
    ...(parts.length === 0 && raw.u?.length ? { under: raw.u } : {}),
  };
}

/**
 * Evaluate the requests in one process and return the rows of each, or
 * undefined for one that could not be evaluated. A request OPA refuses is
 * dropped and the others are asked again, once.
 */
export async function fetchValues(
  opa: OpaCli,
  evalInput: EvalInput,
  requests: readonly ValueRequest[],
  signal?: AbortSignal,
): Promise<Array<ValueRows | undefined>> {
  const results: Array<ValueRows | undefined> = requests.map(() => undefined);
  let wanted: Array<{ index: number; text: string; v2: boolean }> = [];
  let size = 0;
  for (const [index, request] of requests.entries()) {
    if (OUTSIDE_CALL.test([...request.context, request.text].join(';'))) continue;
    const text = `"${index}": ${requestQuery(request)}`;
    if (size + text.length > MAX_QUERY_CHARS) continue;
    size += text.length;
    wanted.push({ index, text, v2: request.v2 });
  }
  for (let attempt = 0; attempt < 2 && wanted.length > 0; attempt++) {
    const rego = wanted.some((w) => w.v2) ? 'rego.v2' : 'rego.v1';
    const result = await opa.eval(
      {
        ...evalInput,
        // One request a line, so that an error names the one it is in.
        query: `{\n${wanted.map((w) => w.text).join(',\n')}\n}`,
        // Read as v0, the query gets the keywords from the flag's own import.
        ...(evalInput.v0Compatible ? {} : { imports: [...(evalInput.imports ?? []), rego] }),
        timeout: '8s',
      },
      signal,
    );
    const output = tryParseJson<{
      errors?: Array<{ location?: { file?: string; row?: number } }>;
      result?: Array<{ expressions?: Array<{ value?: unknown }> }>;
    }>(result.stdout);
    if (result.exitCode === 0) {
      const value = output?.result?.[0]?.expressions?.[0]?.value as
        | Record<string, Array<[number, Array<[RawOperand[], string[][]]>, RawOperand[][]]>>
        | undefined;
      for (const { index } of wanted) {
        const [answer] = value?.[index] ?? [];
        if (answer === undefined) continue;
        const [total, rows, distinct] = answer;
        const seen = new Set(rows.map(([operands]) => JSON.stringify(operands)));
        const found: ValueRow[] = [
          ...rows.map(([operands, elements]) => {
            const element = elements.flatMap((e) => e.slice(0, 1)).at(-1);
            return {
              operands: operands.map(readOperand),
              ...(element === undefined ? {} : { element }),
            };
          }),
          ...distinct
            .filter((operands) => !seen.has(JSON.stringify(operands)))
            .map((operands) => ({ operands: operands.map(readOperand) })),
        ];
        results[index] = { rows: found, all: total <= rows.length, total };
      }
      return results;
    }
    const refused = new Set(
      (output?.errors ?? [])
        .filter((e) => !e.location?.file && e.location?.row !== undefined)
        .map((e) => e.location!.row! - 2),
    );
    if (refused.size === 0) return results;
    wanted = wanted.filter((_, line) => !refused.has(line));
  }
  return results;
}

// ─── Saying what the values mean ────────────────────────────────────────────

export interface Finding {
  /** One sentence or two. */
  text: string;
  /** How likely this is the mistake rather than an ordinary "does not apply": 0 to 100. */
  weight: number;
  /** Only the values, with nothing odd about them. */
  plain?: boolean;
}

const SHOWN_VALUE = 80;

/** OPA's JSON escapes `<`, `>` and `&`; a cut value cannot be parsed to undo it. */
const unescapeHtml = (json: string): string =>
  json
    .replace(/\\u003c/g, '<')
    .replace(/\\u003e/g, '>')
    .replace(/\\u0026/g, '&');

export function showValue(value: OperandValue, max = SHOWN_VALUE): string {
  let json = unescapeHtml(value.json);
  if (value.type === 'set') {
    json = json === '[]' ? 'an empty set' : json.replace(/^\[/, '{').replace(/\]$/, '}');
  }
  return json.length > max ? `${json.slice(0, max)}...` : json;
}

const isScalar = (type: string): boolean => ['string', 'number', 'boolean', 'null'].includes(type);
const withArticle = (type: string): string =>
  type === 'null' ? 'null' : `${/^[aeiou]/.test(type) ? 'an' : 'a'} ${type}`;

/** The type of a constant as written in the policy. */
export function constantType(text: string): string | undefined {
  if (text.startsWith('"')) return 'string';
  if (text === 'true' || text === 'false') return 'boolean';
  if (text === 'null') return 'null';
  if (/^-?\d/.test(text)) return 'number';
  if (text.startsWith('[')) return 'array';
  if (text.startsWith('{') || text === 'set()')
    return /^\{\}$|^\{"[^"]*": /.test(text) ? 'object' : 'set';
  return undefined;
}

/** The names close enough to one that is missing to be what was meant. */
const nearNames = (name: string, keys: readonly string[]): string[] =>
  name.length < 3
    ? keys.filter((k) => k.toLowerCase() === name.toLowerCase())
    : closeNames(name, keys);

/** Why an operand has no value, from how much of its path does. */
function missing(
  operand: Operand,
  { parts, under }: Omit<OperandResult, 'value'>,
  /** The values of the variables and refs used as keys, by label. */
  keyValues: ReadonlyMap<string, string>,
): Finding {
  const path = operand.path ?? [];
  const last = parts.at(-1);
  if (operand.rule) return { text: `${operand.label} has no value`, weight: 0 };
  if (path.length === 0) return { text: `${operand.label} is undefined`, weight: 20 };
  if (last === undefined) {
    const root = path[0]!.label;
    if (root === 'input') return { text: 'there is no input document', weight: 60 };
    if (!root.startsWith('data.')) return { text: `${root} is undefined`, weight: 40 };
    if (under !== undefined) {
      // `opa` puts a data file under the names of its folders: `data/users.json`
      // in a loaded folder is `data.data`.
      const found = under.slice(0, 2).map((name) => `${dataRef([name])}${root.slice(4)}`);
      return {
        text: `${root} is not defined, but ${found.join(' and ')} ${found.length > 1 ? 'are' : 'is'}: a data file in a loaded folder goes under the names of the folders it is in`,
        weight: 80,
      };
    }
    return {
      text: `${root} is not defined: no rule or data document provides it`,
      weight: 40,
    };
  }
  const parent = path[parts.length - 1]!.label;
  const next = path[parts.length];
  if (next === undefined) return { text: `${operand.label} is undefined`, weight: 20 };
  const key = next.label.slice(parent.length);
  const named = /^\.(\w+)$|^\["(.*)"\]$/.exec(key);
  if (key === '[_]') {
    return { text: `${parent} is empty`, weight: 15 };
  }
  if (last.type !== 'object') {
    if (last.type === 'array' && named === null)
      return {
        text: `${next.label} does not exist: ${parent} has ${last.size === 1 ? 'one element' : `${last.size ?? 0} elements`}`,
        weight: 15,
      };
    const what = last.type === 'null' ? 'null' : `${withArticle(last.type)}, not an object`;
    return { text: `${parent} is ${what}, so ${operand.label} is undefined`, weight: 60 };
  }
  const name = named?.[1] ?? named?.[2];
  const close = name === undefined ? [] : nearNames(name, last.keys);
  if (close.length > 0) {
    return {
      text: `${next.label} is missing; ${parent} has ${close.map((c) => JSON.stringify(c)).join(' and ')}`,
      weight: 80,
    };
  }
  const variable = key.slice(1, -1);
  const asked = keyValues.get(variable);
  if (asked !== undefined) {
    const which = `${parent} has no ${asked}${/\W/.test(variable) ? ` (${variable})` : ''}`;
    const others = last.keys.length <= 8 ? `; it has ${last.keys.join(', ')}` : '';
    return { text: last.keys.length === 0 ? `${parent} is empty` : which + others, weight: 30 };
  }
  const has =
    last.keys.length === 0
      ? `${parent} is empty`
      : last.keys.length <= 8
        ? `${parent} has ${last.keys.join(', ')}`
        : '';
  return { text: `${next.label} is missing${has ? ` (${has})` : ''}`, weight: 30 };
}

/** The type a value should have had, from the other side of the comparison. */
function mismatch(
  operand: Operand,
  value: OperandValue,
  other: string,
  otherLabel: string,
): Finding | undefined {
  if (value.type === other || (!isScalar(value.type) && !isScalar(other))) return undefined;
  if (value.type === 'null') return { text: `${operand.label} is null`, weight: 60 };
  if (other === 'null') return undefined;
  return {
    text: `${operand.label} is the ${value.type} ${showValue(value)}, compared with ${isScalar(other) && otherLabel !== '' ? `the ${other} ${otherLabel}` : withArticle(other)}`,
    weight: 75,
  };
}

const COMPARES = new Set(['=', 'equal', 'neq', 'lt', 'lte', 'gt', 'gte']);

/** The value itself, when it was not cut. */
const parsed = (value: OperandValue): unknown =>
  value.json.length <= VALUE_CHARS ? tryParseJson(value.json) : undefined;

/** What is odd about the two sides of a comparison, or a value and what it is looked for in. */
function oddity(
  op: string,
  [left, right]: [Operand, Operand],
  [a, b]: [OperandValue | undefined, OperandValue | undefined],
): Finding | undefined {
  const ta = a?.type ?? constantType(left.label);
  const tb = b?.type ?? constantType(right.label);
  if (ta === undefined || tb === undefined) return undefined;
  if (COMPARES.has(op)) {
    const wrong =
      (a && mismatch(left, a, tb, b ? '' : right.label)) ??
      (b && mismatch(right, b, ta, a ? '' : left.label));
    if (wrong) return wrong;
    if (op !== '=' || a === undefined || ta !== 'string' || tb !== 'string') return undefined;
    const x = parsed(a);
    const y = b ? parsed(b) : tryParseJson(right.label);
    if (typeof x !== 'string' || typeof y !== 'string') return undefined;
    return x !== y && x.trim().toLowerCase() === y.trim().toLowerCase()
      ? {
          text: `${left.label} is ${showValue(a)}, which differs from ${b ? showValue(b) : right.label} only in case or spaces`,
          weight: 70,
        }
      : undefined;
  }
  if (op !== 'internal.member_2' || !isScalar(ta)) return undefined;
  if (isScalar(tb)) {
    return { text: `${right.label} is ${withArticle(tb)}, not a collection`, weight: 70 };
  }
  const items = b ? parsed(b) : tryParseJson(right.label.replace(/^\{(.*)\}$/s, '[$1]'));
  if (!Array.isArray(items) || items.length === 0) return undefined;
  const kinds = new Set(items.map((x) => (x === null ? 'null' : typeof x)));
  const [kind] = kinds;
  const what = a && ta !== 'null' ? `the ${ta} ${showValue(a)}` : withArticle(ta);
  return kinds.size === 1 && kind !== ta
    ? {
        text: `${left.label} is ${what}, and ${right.label} holds ${kind}s`,
        weight: 75,
      }
    : undefined;
}

/** What one set of values says about the condition. */
function describeRow(piece: Piece, operands: Operand[], row: ValueRow, holds: boolean): Finding {
  const keyValues = new Map(
    operands.flatMap((o, i): Array<[string, string]> => {
      const value = row.operands[i]?.value;
      return o.extra === 'key' && value ? [[o.label, showValue(value)]] : [];
    }),
  );
  const absent = operands.flatMap((operand, i) => {
    const result = row.operands[i];
    const asked = operand.text !== undefined && operand.hidden === undefined;
    return asked && result?.value === undefined
      ? [missing(operand, result ?? { parts: [] }, keyValues)]
      : [];
  });
  if (absent.length > 0) {
    return {
      text: [...new Set(absent.map((a) => a.text))].join('; '),
      weight: Math.max(...absent.map((a) => a.weight)),
    };
  }
  const own = operands.flatMap((o, i) =>
    o.extra
      ? []
      : [{ operand: o, value: o.hidden === undefined ? row.operands[i]?.value : undefined }],
  );
  if (!holds && own.length === 2 && piece.op !== undefined) {
    const [left, right] = own as [(typeof own)[0], (typeof own)[0]];
    const odd =
      left.operand.hidden === undefined && right.operand.hidden === undefined
        ? oddity(piece.op, [left.operand, right.operand], [left.value, right.value])
        : undefined;
    if (odd) {
      const sources = operands.flatMap((o, i) => {
        const value = row.operands[i]?.value;
        return o.extra === 'source' && !o.hidden && value
          ? [`${o.label} is ${showValue(value)}`]
          : [];
      });
      return { ...odd, text: [odd.text, ...sources].join('; ') };
    }
  }
  const texts = operands.flatMap((operand, i): string[] => {
    if (operand.hidden !== undefined) return [`${operand.label} is not shown (${operand.hidden})`];
    const value = row.operands[i]?.value;
    return value === undefined || operand.extra === 'key'
      ? []
      : [`${operand.label} is ${showValue(value, operand.extra ? VALUE_CHARS : undefined)}`];
  });
  return { text: texts.join(', '), weight: 0, plain: true };
}

/** Values of one operand listed when nothing is odd about them. */
const LISTED_VALUES = 3;

/**
 * What the rows of one condition say together: what is odd first, with the
 * elements it is odd for, then the values the others had.
 */
export function describeRows(
  piece: Piece,
  operands: Operand[],
  { rows, all }: Pick<ValueRows, 'rows' | 'all'>,
  holds: boolean,
): Finding | undefined {
  const odd = new Map<string, { finding: Finding; elements: string[]; count: number }>();
  const ordinary: ValueRow[] = [];
  for (const row of rows) {
    const finding = describeRow(piece, operands, row, holds);
    if (finding.text === '') continue;
    if (finding.plain) {
      ordinary.push(row);
      continue;
    }
    const group = odd.get(finding.text) ?? { finding, elements: [], count: 0 };
    group.count++;
    if (row.element !== undefined) group.elements.push(row.element);
    odd.set(finding.text, group);
  }
  const groups = [...odd.values()].sort((x, y) => y.finding.weight - x.finding.weight);
  const texts = groups.slice(0, 3).map(({ finding, elements, count }) => {
    const names = [...new Set(elements)].filter((n) => !finding.text.includes(JSON.stringify(n)));
    if (names.length === 0 || rows.length === 1) return finding.text;
    const listed = names.slice(0, 2).map((n) => JSON.stringify(n));
    const more = Math.max(count, names.length) - listed.length;
    const others = !all ? ' and others' : more > 0 ? ` and ${more} more` : '';
    return `${finding.text} (for ${listed.join(', ')}${others})`;
  });
  if (groups.length > 3) texts.push(`and ${groups.length - 3} more such`);
  if (ordinary.length === 1) {
    texts.push(describeRow(piece, operands, ordinary[0]!, holds).text);
  } else if (ordinary.length > 1) {
    const lists = operands.flatMap((operand, i): string[] => {
      if (operand.text === undefined || operand.extra === 'key') return [];
      if (operand.hidden !== undefined)
        return [`${operand.label} is not shown (${operand.hidden})`];
      const values = new Set(ordinary.map((r) => showValue(r.operands[i]!.value!)));
      const listed = [...values].slice(0, LISTED_VALUES);
      const more = values.size - listed.length;
      // Counted in a sample, "3 more" would be a number that is not true.
      const last =
        !all && values.size > 1
          ? 'others'
          : more > 0
            ? `${more} more`
            : listed.length > 1
              ? listed.pop()!
              : undefined;
      return [`${operand.label} is ${listed.join(', ')}${last === undefined ? '' : ` or ${last}`}`];
    });
    texts.push(lists.join('; '));
  }
  if (texts.length === 0) return undefined;
  return { text: texts.join('; '), weight: groups[0]?.finding.weight ?? 0 };
}
