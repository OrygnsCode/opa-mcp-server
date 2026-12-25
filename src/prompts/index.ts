/**
 * MCP Prompts -- slash-command-like workflow templates.
 *
 * Each prompt is a stateless instruction set the agent receives when
 * the user invokes it. They orient the agent toward a specific
 * workflow (write a policy, review one, debug a decision) and tell it
 * which of our tools to call in what order.
 */
import { z } from 'zod';

import type { McpServer } from '@modelcontextprotocol/server';

import type { Config } from '../config.js';

/**
 * Some clients split what follows a slash command at each space and hand one
 * word to each declared argument, so a sentence arrives as its first word and
 * a second argument swallows the next one. Free text is therefore the only
 * argument of its prompt, and the prompt says it may have been cut.
 */
const MAY_BE_CUT = '(If this is a single word, the client cut it: ask the user for the rest.)';

const policyAuthoringAssistantPrompt = (args: { description?: string }): string => {
  const description = args.description?.trim() || '<not provided: ask the user>';
  return `You are writing an Open Policy Agent (OPA) Rego policy.

Goal: a policy that allows what it should and denies everything else,
including input its author did not expect.

User's description:
${description}
${MAY_BE_CUT}

Workflow:
1. Pin down the input and the decision.
   - What does \`input\` look like? Ask the user, or find an example.
   - Where will it run? OPA 1.x and conftest take Rego v1. Gatekeeper reads
     a ConstraintTemplate's \`rego:\` field as Rego v0, and takes v1 only
     under \`code[].source\` with \`version: "v1"\` (Gatekeeper 3.19 and later).
   - Is the decision a boolean (\`allow\`) or a set (\`deny\`)?
2. For every field a rule reads, decide what a missing, null or
   wrong-typed value must do, and write the rule so that happens: start
   from \`default allow := false\`, require the safe value (\`== true\`, an
   allow-list) rather than testing for the bad one, and negate only rules
   or functions of bound values, never an expression on a raw input field.
3. \`rego_format\`, then \`rego_check\` with \`strict: true\` until it is
   clean. For errors you do not recognise, \`rego_suggest_fix\` with the
   diagnostics.
4. \`rego_lint\`; fix the error and warning findings.
5. Probe: one \`rego_eval\` call with an \`inputs\` batch: each field the
   policy reads absent, null and of the wrong type, the other places the
   same data can live, \`{}\`, one good input and one bad one. Anything
   that should be denied and is not is a fail-open: fix it, probe again.
6. Keep the probes as tests: a must-deny table and a must-allow table.
   \`rego_generate_test_skeleton\` writes a first version from the policy;
   its tests are skipped until you have read them and renamed them from
   \`todo_test_\` to \`test_\`. Run \`rego_test\` until \`allPassed\` is true.
7. Return the policy and the tests, and say which probes you ran.`;
};

const policyReviewChecklistPrompt = (args: { source?: string }): string => {
  const given = args.source?.trim() ?? '';
  let subject: string;
  if (given === '' || given === 'package') {
    subject = 'You are reviewing a Rego policy: the one the user points to or pastes next.';
  } else if (/\s/.test(given)) {
    // Collapse any run of 3+ backticks to 2 so user-supplied source cannot
    // close the enclosing ```rego fence and inject arbitrary prompt content.
    subject = `You are reviewing the following Rego policy:

\`\`\`rego
${given.replace(/`{3,}/g, '``')}
\`\`\``;
  } else {
    subject = `You are reviewing the Rego policy at ${given.replace(/`/g, '')}.`;
  }
  return `${subject}

Apply this checklist, calling tools as needed:

1. **Compiles.** \`rego_check\` with \`strict: true\`.
2. **Lints.** \`rego_lint\`, and \`rego_security_audit\` for likely bugs.
   Address error and warning findings.
3. **Defaults.** The main decision has \`default allow := false\` or is a
   deny set, and there is no \`default allow := true\`.
4. **Fail-open probe, the decisive step.** One \`rego_eval\` call with an
   \`inputs\` batch: every field the policy reads absent, null and of the
   wrong type (\`"true"\`, \`"false"\`, \`0\`, a string where a list
   belongs, \`[]\`, \`{}\`), case variants, the other places the same data
   can live (init containers, controller templates, module resources), and
   \`{}\` as the whole input. Report every input that is allowed but
   should be denied, with the input itself.
5. **Negation.** A \`not\` applied to an expression on a raw input field,
   such as \`not startswith(input.image, "registry/")\`, is true when the
   field is a number or null, and undefined when it is missing (true with
   \`import rego.v2\`). Flag it and rewrite it to negate a helper rule.
6. **Tests.** Tests exist, include must-deny cases for the probes above
   and not only the happy path, and \`rego_test\` reports
   \`allPassed: true\`.
7. **http.send.** If present: is it needed, does it set a timeout, and
   what does the decision do when the call fails?

Return a concise review: pass or fail per item, each fail-open with the
input that gets through, and recommended diffs.`;
};

const decisionDebuggingWorkflowPrompt = (args: {
  query?: string;
  expectation?: string;
}): string => {
  return `You are debugging an unexpected Rego decision.

Query: ${args.query ?? '<not provided -- ask the user>'}
User's expectation: ${args.expectation ?? '<ask the user what they expected>'}
${MAY_BE_CUT}

Workflow:
1. Gather inputs.
   - The exact input document the agent saw at decision time.
   - The policy and any data files involved.
   - The actual returned decision (vs. the expected one).
2. Reproduce the decision with \`rego_eval\` (no flags). Confirm it
   matches the reported outcome.
3. \`rego_explain_undefined\` with the same query and input. For every
   definition of the rule it says whether it fired, and if not, which
   condition stopped it and with what values. \`rego_explain_decision\`
   gives the whole evaluation as a trace when that is not enough.
4. The cause is one of:
   a. **Input mismatch** -- the policy expected a different input shape.
      Use \`rego_infer_input_schema\` to list the refs the policy reads
      and confirm each is present in the input.
   b. **Rule logic** -- a guard fired or didn't fire when it should
      have. Read the trace and explain which rule's body evaluated to
      true/false and why.
   c. **Default decision** -- no rule produced a value, so the default
      kicked in.
5. Propose the smallest fix: either an input correction or a policy
   change. If a policy change, run \`rego_check\` and \`rego_test\` on the
   patched policy before declaring it fixed.

Be specific in the explanation: cite rule names, line numbers, and the
exact input value that flipped each guard.`;
};

export function registerPrompts(server: McpServer, _config: Config): void {
  server.registerPrompt(
    'policy_authoring_assistant',
    {
      title: 'Policy authoring assistant',
      description:
        'Write a new Rego policy: settle the input and the decision, draft, check, lint, probe for ways past it, keep the probes as tests.',
      argsSchema: z.object({
        description: z.string().optional().describe('What the policy needs to enforce.'),
      }),
    },
    (args) => ({
      messages: [
        {
          role: 'user',
          content: { type: 'text', text: policyAuthoringAssistantPrompt(args) },
        },
      ],
    }),
  );

  server.registerPrompt(
    'policy_review_checklist',
    {
      title: 'Policy review checklist',
      description:
        'Review a Rego policy: compile, lint, default deny, a probe for inputs that get past it, negation, tests, http.send.',
      argsSchema: z.object({
        source: z.string().optional().describe('Path of the policy to review, or its text.'),
      }),
    },
    (args) => ({
      messages: [
        {
          role: 'user',
          content: { type: 'text', text: policyReviewChecklistPrompt(args) },
        },
      ],
    }),
  );

  server.registerPrompt(
    'decision_debugging_workflow',
    {
      title: 'Decision debugging workflow',
      description:
        'Find out why a Rego decision came out as it did: reproduce it, name the condition that decided it, propose the smallest fix.',
      argsSchema: z.object({
        query: z.string().optional().describe('The query, such as data.authz.allow.'),
        expectation: z.string().optional().describe('What the user expected to happen.'),
      }),
    },
    (args) => ({
      messages: [
        {
          role: 'user',
          content: { type: 'text', text: decisionDebuggingWorkflowPrompt(args) },
        },
      ],
    }),
  );
}
