/**
 * `rego_suggest_fix` -- say what common Rego compile errors and Regal
 * findings mean and what to change.
 *
 * A table, not a model: each entry is a message OPA prints. What the table
 * does not know is answered with `low` confidence rather than a guess.
 */
import { z } from 'zod';

import type { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../../config.js';
import { ok } from '../../lib/errors.js';
import { closeNames } from '../../lib/loaded-rules.js';
import { OpaCli } from '../../lib/opa-cli.js';
import { tryParseJson, withToolEnvelope } from '../../lib/tool-helpers.js';
import { REMEDIATION_HINTS } from './security-audit.js';

// rego_check errors carry `code` and `message`; Regal violations, as
// rego_lint returns them, carry `title` and `description` instead. Both are
// taken as they come: requiring `code` and `message` refused rego_lint's own
// output.
const RegoSuggestFixInput = {
  diagnostics: z
    .array(
      z
        .object({
          code: z.string().optional().describe('From rego_check, e.g. "rego_unsafe_var_error".'),
          message: z.string().optional(),
          title: z.string().optional().describe('From rego_lint, e.g. "not-equals-in-loop".'),
          description: z.string().optional(),
          category: z.string().optional(),
          level: z.string().optional(),
          location: z
            .object({
              file: z.string().optional(),
              row: z.number().optional(),
              col: z.number().optional(),
              text: z.string().optional(),
            })
            .optional(),
          related_resources: z
            .array(z.object({ description: z.string().optional(), ref: z.string().optional() }))
            .optional(),
        })
        .refine((d) => d.code !== undefined || d.title !== undefined, {
          message:
            'Each diagnostic needs a `code` (from rego_check) or a `title` (from rego_lint).',
        }),
    )
    .min(1)
    .describe('`errors` from rego_check or `violations` from rego_lint, unchanged.'),
};

interface FixSuggestion {
  code: string;
  message: string;
  suggestion: string;
  confidence: 'high' | 'medium' | 'low';
  /** The Regal rule's documentation, for a lint violation. */
  docs?: string;
}

type Advice = Pick<FixSuggestion, 'suggestion' | 'confidence'>;

interface KnownFix {
  code?: string;
  /** Matched against OPA's message; the match is passed to `advise`. */
  message?: RegExp;
  confidence: FixSuggestion['confidence'];
  advise: (match: RegExpExecArray | null, message: string) => string;
}

const STRAY_WORD = /var cannot be used for rule name/;

const V0_SYNTAX =
  'This is Rego from before OPA 1.0. Convert it with rego_migrate_v1, or pass `v0Compatible: true` to read it as it is.';

/**
 * What OPA's messages mean and what to change, most specific first. The
 * messages are those of OPA 1.23 and 0.69; a code alone says very little, as
 * `rego_type_error` covers a misspelt function and a comparison of a string
 * with a number alike.
 */
const KNOWN_FIXES: KnownFix[] = [
  {
    code: 'rego_unsafe_var_error',
    message: /var (\S+) is unsafe/,
    confidence: 'high',
    advise: (m) =>
      `The variable \`${m![1]}\` never gets a value. Give it one before it is used (\`${m![1]} := ...\`, \`some ${m![1]} in xs\`), or correct the name if a rule or \`input.\` field was meant. Inside \`not\` a variable cannot get its value: bind it in an expression before that.`,
  },
  {
    code: 'rego_unsafe_var_error',
    confidence: 'high',
    advise: () =>
      'A variable never gets a value. Give it one, by assignment or `some x in xs`, before it is used.',
  },
  {
    message: /`(?:if|contains)` keyword is required/,
    confidence: 'high',
    advise: () =>
      `${V0_SYNTAX} In new code write \`allow if { ... }\` and \`deny contains msg if { ... }\`.`,
  },
  {
    message: /deprecated built-in function calls in expression: (\S+)/,
    confidence: 'high',
    advise: (m) =>
      `OPA 1.0 removed \`${m![1]}\`. rego_migrate_v1 replaces it without changing what the policy decides.`,
  },
  {
    message: STRAY_WORD,
    confidence: 'medium',
    advise: () =>
      'OPA read a word on this line as the start of a new rule. Usual causes: `and` or `or` without `import rego.v2` (OPA 1.22 and later); `if` without `import rego.v1` on an OPA before 1.0; two expressions on one line without `;`.',
  },
  {
    message: /invalid import `?(rego\.v\d+)/,
    confidence: 'high',
    advise: (m) =>
      `This OPA is too old for \`import ${m![1]}\`${m![1] === 'rego.v2' ? ', which needs OPA 1.22 or later. Update it (mcp_server_info shows the version), or remove the import and write `or` as a second rule and `and` as separate lines' : ''}.`,
  },
  {
    message: /unexpected import path.*got: (\S+)/,
    confidence: 'high',
    advise: (m) =>
      `An import starts with \`data\`, \`input\`, \`rego\` or \`future\`. For a package named \`${m![1]}\` write \`import data.${m![1]}\` with the rest of its path.`,
  },
  {
    message: /^import (?:must not shadow import )?(\S+)( unused)?$/,
    confidence: 'high',
    advise: (m) =>
      m![2]
        ? `Nothing uses \`import ${m![1]}\`. Remove it.`
        : `\`${m![1]}\` ends in the same name as another import, or is imported twice. Remove one, or give it an alias: \`import ${m![1]} as other\`.`,
  },
  {
    message: /assigned var (\S+) unused/,
    confidence: 'high',
    advise: (m) =>
      `\`${m![1]}\` is assigned and never used, an error in strict mode. Often the check on it was forgotten: add it, or remove the line.`,
  },
  {
    message: /unused argument (\w+)/,
    confidence: 'high',
    advise: (m) =>
      `The function does not use \`${m![1]}\`, an error in strict mode. Use it if a check was meant; otherwise write \`_\` in its place.`,
  },
  {
    message: /var (\S+) (?:assigned|declared|referenced) above/,
    confidence: 'high',
    advise: (m) =>
      `\`${m![1]}\` already has a value in this rule, and a variable gets only one. Use another name, or \`==\` to compare.`,
  },
  {
    message: /illegal token|illegal . character/,
    confidence: 'medium',
    advise: () =>
      'A character here is not Rego. Strings take double quotes or backticks, not single quotes; negation is `not`, not `!`.',
  },
  {
    message: /unexpected and token/,
    confidence: 'medium',
    advise: () => 'Rego has no `&&`. Write each condition on its own line: all of them must hold.',
  },
  {
    message: /unexpected or token/,
    confidence: 'medium',
    advise: () => 'Rego has no `||`. Write one rule per alternative.',
  },
  {
    message: /unexpected eof token|non-terminated/,
    confidence: 'high',
    advise: () =>
      'Something is not closed: a `{`, `[`, `(` or a string. Look at this line and the rule above it.',
  },
  {
    message: /unexpected ; token/,
    confidence: 'medium',
    advise: () =>
      '`if` without braces takes one expression. Put several in braces: `allow if { a; b }`.',
  },
  {
    message: /package expected/,
    confidence: 'high',
    advise: () =>
      'The first statement of a module is its package. Add `package <name>` at the top.',
  },
  {
    message: /multiple default rules (\S+)/,
    confidence: 'high',
    advise: (m) => `\`${m![1]}\` has more than one \`default\`, in this file or another. Keep one.`,
  },
  {
    message: /conflicting rules (\S+)/,
    confidence: 'high',
    advise: (m) =>
      `\`${m![1]}\` is defined as different kinds of rule: with one value, as a set (\`contains\`) or as a function. Every definition must be of one kind; rename the others.`,
  },
  {
    message: /undefined ref: (\S+)/,
    confidence: 'medium',
    advise: (m) =>
      `Nothing is ever at \`${m![1]}\`, by the type of the value it reads from. Check the spelling of the last part.`,
  },
  {
    message: /cannot assign to (?:ref|(\w+))/,
    confidence: 'high',
    advise: () => '`:=` gives a new variable its value. To compare, write `==`.',
  },
  {
    code: 'rego_type_error',
    message: /match error/,
    confidence: 'medium',
    advise: () =>
      'Type mismatch: the two sides are of different types, such as a string and a number, so they are never equal. Convert one (`to_number`, `format_int`) or correct the literal.',
  },
  {
    code: 'rego_recursion_error',
    confidence: 'high',
    advise: () =>
      'A rule depends on itself, directly or through others. Break the cycle: move what both need into a rule that refers to neither. To walk nested data, use `walk` or `graph.reachable`.',
  },
  {
    code: 'rego_parse_error',
    confidence: 'low',
    advise: () =>
      'The source did not parse at this place, or just before it. rego_format cannot repair it; correct the text and run rego_check again.',
  },
  {
    code: 'rego_type_error',
    confidence: 'low',
    advise: (_, message) =>
      `Type mismatch: ${message.replace(/^rego_type_error:\s*/, '')}. Compare what each side can be, such as a string and a number.`,
  },
  {
    code: 'rego_compile_error',
    confidence: 'low',
    advise: () => 'The module parsed but does not compile. The message names what is wrong.',
  },
  // Regal rules outside the bugs category.
  {
    code: 'print-or-trace-call',
    confidence: 'high',
    advise: () =>
      'Remove the `print(...)` or `trace(...)` call before shipping: it slows evaluation and is rarely intended in production policy.',
  },
  {
    code: 'directory-package-mismatch',
    confidence: 'high',
    advise: () =>
      'The file is not in the folder its `package` names (`package foo.bar` belongs in `foo/bar/`). rego_fix moves it. If the layout is intentional, disable the rule in the Regal configuration.',
  },
];

function knownAdvice(code: string, message: string): Advice | undefined {
  for (const fix of KNOWN_FIXES) {
    if (fix.code !== undefined && fix.code !== code) continue;
    const match = fix.message?.exec(message) ?? null;
    if (fix.message && !match) continue;
    return { suggestion: fix.advise(match, message), confidence: fix.confidence };
  }
  return undefined;
}

interface Builtin {
  name: string;
  decl?: { args?: Array<{ name?: string; type?: string }>; result?: { type?: string } };
}

/** A message about one function: OPA does not know it, or it was called the wrong way. */
const FUNCTION_ERROR =
  /undefined function (?<unknown>\S+)|^(?<misused>\S+): (?:arity mismatch|invalid argument)/;

/** `startswith(search: string, base: string) -> boolean` */
function signature({ name, decl }: Builtin): string {
  const args = (decl?.args ?? []).map((a) => `${a.name ?? '_'}: ${a.type ?? 'any'}`);
  return `${name}(${args.join(', ')}) -> ${decl?.result?.type ?? 'any'}`;
}

function misuseAdvice(name: string, builtins: readonly Builtin[]): Advice {
  const known = builtins.find((b) => b.name === name);
  return {
    suggestion: known
      ? `The call does not fit \`${signature(known)}\`. Check the number, order and types of its arguments.`
      : `\`${name}\` was called with the wrong number or types of arguments. Compare the call with its definition.`,
    confidence: 'high',
  };
}

/** Is there a built-in it was meant to be, or where should it come from? */
function unknownAdvice(name: string, builtins: readonly string[]): Advice {
  if (builtins.includes(name)) {
    return {
      suggestion: `\`${name}\` is a built-in of the installed OPA, but not of the version or capabilities this was checked against. Write the rule without it, or have that OPA upgraded; rego_capabilities with \`version\` lists what a version has.`,
      confidence: 'high',
    };
  }
  const last = name.split('.').at(-1)!;
  // The right function under another language's name: `strings.split`.
  const sameName = builtins
    .filter((b) => b.split('.').at(-1) === last)
    .sort((x, y) => x.length - y.length);
  const names = [...new Set([...sameName, ...closeNames(name, builtins)])].slice(0, 3);
  if (names.length > 0) {
    return {
      suggestion: `OPA has no built-in \`${name}\`. Did you mean ${names.map((n) => `\`${n}\``).join(' or ')}?`,
      confidence: sameName.length > 0 ? 'medium' : 'high',
    };
  }
  const where = name.startsWith('data.')
    ? 'The module that defines it was not among the files checked: pass its folder in `paths`. Or the name is misspelt.'
    : 'Define it, correct the name, or, if it is in another package, import that package and call it as `package.name(...)`. A built-in newer than this OPA is reported this way too; rego_capabilities lists the ones it has.';
  return { suggestion: `Nothing defines a function \`${name}\`. ${where}`, confidence: 'medium' };
}

export interface RegoSuggestFixOutput {
  suggestions: FixSuggestion[];
}

export function registerRegoSuggestFix(server: McpServer, config: Config): void {
  const opa = new OpaCli(config);

  /** The built-ins of the installed OPA; none when it cannot be asked. */
  const builtinsOf = async (signal: AbortSignal): Promise<Builtin[]> => {
    const result = await opa.capabilities({ current: true }, signal);
    // The rest are operators, named by a symbol or `internal.`.
    return (tryParseJson<{ builtins?: Builtin[] }>(result.stdout)?.builtins ?? []).filter((b) =>
      /^(?!internal\.)[a-z]/.test(b.name),
    );
  };

  server.registerTool(
    'rego_suggest_fix',
    {
      title: 'Suggest fix for Rego diagnostics',
      description:
        "Explain compile errors from rego_check and findings from rego_lint, and say what to change: a misspelt built-in, syntax from before OPA 1.0, an unsafe variable, a recursive rule. Pass `errors` or `violations` unchanged. One suggestion per diagnostic, with `confidence` (`low` means the message says as much) and a link to the rule's documentation.",
      inputSchema: z.strictObject(RegoSuggestFixInput),
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    ({ diagnostics }, { mcpReq: { signal } }) => {
      return withToolEnvelope<RegoSuggestFixOutput>(config, async () => {
        const texts = diagnostics.map((d) => ({
          code: d.code || d.title || '',
          message: d.message || d.description || '',
          docs: d.related_resources?.find((r) => r.ref)?.ref,
          row: d.location?.row,
        }));
        // For `a or b` without its import OPA also asks for `contains` on the
        // same line, which is not the pre-1.0 syntax that message means alone.
        const strayWord = new Map(
          texts.filter((t) => STRAY_WORD.test(t.message)).map((t) => [t.row, t.message]),
        );
        const builtins = texts.some((t) => FUNCTION_ERROR.test(t.message))
          ? await builtinsOf(signal)
          : [];
        const suggestions = texts.map(({ code, message, docs, row }): FixSuggestion => {
          const { unknown, misused } = FUNCTION_ERROR.exec(message)?.groups ?? {};
          const cause = /`contains` keyword/.test(message) ? strayWord.get(row) : undefined;
          const hint = REMEDIATION_HINTS[code];
          const advice: Advice =
            (unknown === undefined
              ? undefined
              : unknownAdvice(
                  unknown,
                  builtins.map((b) => b.name),
                )) ??
            (misused === undefined ? undefined : misuseAdvice(misused, builtins)) ??
            knownAdvice(code, cause ?? message) ??
            (hint === undefined ? undefined : { suggestion: hint, confidence: 'high' }) ??
            (docs === undefined
              ? {
                  suggestion:
                    'No automated suggestion for this diagnostic. The message and the location say what OPA or Regal found.',
                  confidence: 'low',
                }
              : {
                  suggestion: `Regal's documentation for \`${code}\` shows the problem and the fix: ${docs}. rego_fix corrects some rules by itself; \`dryRun: true\` shows which.`,
                  confidence: 'medium',
                });
          return { code, message, ...advice, ...(docs === undefined ? {} : { docs }) };
        });
        return ok<RegoSuggestFixOutput>({ suggestions });
      });
    },
  );
}
