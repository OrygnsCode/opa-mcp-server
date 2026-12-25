# OPA / Rego policy repo

This repository contains OPA (Open Policy Agent) policies written in Rego.
The `opa-mcp` MCP server is registered for this project.

## Tools to use

The `opa` MCP server runs `opa`, `regal` and `conftest`. Use it for policy work;
plain `opa` and `regal` commands in the shell are fine too where they are
installed.

| Task                                          | Tool                                           |
| --------------------------------------------- | ---------------------------------------------- |
| Evaluate a rule on one input, or on many      | `rego_eval` (`inputs`)                         |
| Find out why a rule gave the result it did    | `rego_explain_undefined`                       |
| Run the tests, with or without coverage       | `rego_test`                                    |
| Type-check, lint, format                      | `rego_check`, `rego_lint`, `rego_format_write` |
| Compare two versions of a policy              | `rego_policy_diff`                             |
| Check manifests, plans and other config files | `conftest_test`                                |
| Ask a running OPA for a decision              | `opa_query_decision`                           |
| See which folders and binaries are in use     | `mcp_server_info`                              |

## When you write or change a policy

1. Look at `opa://patterns` for a pattern to start from (RBAC, ABAC, Kubernetes
   admission, Terraform, API authorization, rate limits, agent tool calls).
2. Write Rego v1: `if` before each rule body, `contains` for sets.
3. `rego_check` with `strict: true`, then `rego_lint`.
4. Probe it: `rego_eval` with an `inputs` batch in which each field the policy
   reads is missing, null or of the wrong type. Nothing that should be denied may
   be allowed. Neither check nor lint finds a rule that lets a request through.
5. Keep those inputs as tests and run `rego_test` until `allPassed` is true. It
   is false when a test failed, errored or was skipped. A run that found no test
   at all is an error, `NO_TESTS_FOUND`, and not a pass.

When a decision is not what you expected, ask `rego_explain_undefined` before
changing the policy.

## Constraints

- Test files are named `*_test.rego` and sit next to the policy they test.
- Never write `OPA_TOKEN` into a policy, a test or a log.

## Conventions

<!-- Add your project-specific conventions below, e.g.: -->
<!-- Package naming: data.myorg.<domain>.<resource>     -->
<!-- Input schema:   schemas/input.json                 -->
<!-- Bundle entry:   policies/main.rego                 -->
<!-- Test runner:    npm test / make test                -->
