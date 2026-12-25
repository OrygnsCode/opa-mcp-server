# Security Policy

We take security seriously. This document describes the supported versions,
how to report a vulnerability, and the threat model the project assumes.

## Supported versions

`@orygn/opa-mcp` is in early release. Until `1.0.0` ships, only the latest
minor release is supported with security fixes.

| Version        | Status                        |
| -------------- | ----------------------------- |
| `0.x` (latest) | Supported                     |
| Older `0.x`    | Not supported, please upgrade |

After `1.0.0`, the most recent two minor versions will receive security fixes.

## Reporting a vulnerability

**Please do not open a public issue for security problems.**

Use GitHub's private vulnerability reporting form:

> <https://github.com/OrygnsCode/opa-mcp-server/security/advisories/new>

If you cannot use GitHub Security Advisories, email
**security@orygn.tech** with:

- A description of the issue and the impact you observed.
- Steps to reproduce, ideally a minimal proof of concept.
- The version of `@orygn/opa-mcp` you tested against
  (`opa-mcp --version` or the npm / Docker tag).
- Your platform, Node.js version, and OPA version, if relevant.

You should expect:

- An acknowledgement within **3 business days**.
- A triage decision (accepted, needs more info, or out of scope) within
  **7 business days**.
- A fix and coordinated disclosure timeline appropriate to severity.
  Critical issues are typically resolved within 30 days.

We follow [coordinated disclosure](https://www.cisa.gov/coordinated-vulnerability-disclosure-process).
Please give us reasonable time to ship a fix before publishing details.
We are happy to credit reporters in the advisory.

## Threat model

This server is designed to run **locally**, started by an MCP client on the
user's own machine, communicating over stdio. It is not designed to be exposed
on the network.

### In scope

- Path traversal or sandbox escape via tool inputs.
- Command injection via tool inputs that reach a subprocess.
- Leakage of `OPA_TOKEN` or other secrets in tool responses, logs, or error
  messages.
- Denial of service via unbounded subprocess execution, unbounded HTTP
  responses, or unbounded recursion.
- Vulnerabilities in our handling of OPA bundle signatures or verification.
- Supply-chain integrity of our published artifacts (npm, Docker, MCPB).

### Out of scope

- Vulnerabilities in OPA itself: please report those upstream at
  <https://github.com/open-policy-agent/opa/security>.
- Vulnerabilities in Regal: report at
  <https://github.com/open-policy-agent/regal/security>.
- Vulnerabilities in the MCP SDK or transports: report at
  <https://github.com/modelcontextprotocol>.
- Issues that require an attacker to already have full write access to the
  user's machine, the policy directory, or the OPA server.
- Running the server as `root` against untrusted input (do not do this).

## What the server does about it

### Files

- Tools read and write only inside the allowed folders: those in
  `OPA_MCP_ALLOWED_PATHS`, else the ones the client shares, else for Codex the
  repository it was started in ([details](docs/install.md#which-folders-it-can-read)).
  With none, paths are refused. If the client's list cannot be read, nothing is
  allowed rather than the previous list.
- The check follows links. A folder is refused when a link inside it leads out
  of the allowed folders and the program given the folder would follow it.
- A path on a network share is judged from its text on Windows, since looking it
  up would connect to the host it names. Paths that Windows would open as
  another file (a trailing dot or space, a data stream, a `\\?\` prefix) are
  refused, and on Linux and macOS so are paths with a colon, which `opa` splits.
- Tools that write (`rego_format_write`, `rego_fix`, `rego_migrate_v1`,
  `rego_migrate_v2`, `opa_bundle_build`, `opa_bundle_sign`, `conftest_pull`) stay
  out of version-control folders, git hook folders, including the one `core.hooksPath` names, and the settings of AI
  agents and editors (`.git`, `.husky`, `.claude`, `.codex`, `.cursor`,
  `.vscode`, `.mcp.json` and similar). Git, agents and editors run what they find
  there. Reading them is allowed.
- Checks look at the disk when the call is made. A link swapped in between the
  check and the moment a program opens the path is not caught.

### Policies that run

- `opa`, `regal` and `conftest` are started without a shell, with a time limit
  and a limit on their output.
- They get a short list of environment variables rather than the server's own,
  because Rego can read its environment with `opa.runtime().env`. No token is on
  the list. Proxy variables are, and their URL can hold a password;
  `OPA_MCP_BLOCK_ENV` withholds them.
- A policy can call `http.send`, and `json.match_schema` or a `schemas:` annotation
  can name a file for `opa` to open, as they can on the command line.
  `OPA_MCP_ISOLATE_POLICIES=1` closes both, for `opa` and `conftest`. What cannot
  be closed is refused then: `opa_exec`, `rego_bench`, and the Regal tools on a
  project that has custom rules, which Regal runs with network access, or that
  fetches its capabilities. A policy put on a running OPA with `opa_put_policy`
  has the access that server has.
- Because of that, tools that evaluate Rego are marked open-world and not
  read-only, and clients that go by those hints ask before running one. With
  `OPA_MCP_ISOLATE_POLICIES=1` they are marked read-only.
- The tools that try a policy on inputs they make up (`rego_generate_test_skeleton`,
  `rego_migrate_v2`, `rego_verify`, and `rego_policy_diff` without an input or with
  `explore`) give it no network in any case.
- `rego_check` and `rego_check_schema` fetch nothing: a schema reference to a
  URL, or to a file outside the allowed folders, is refused wherever it is
  written.

### Conftest

- Policies and configs cannot read files by name (`parse_config_file`,
  `parse_config`, Jsonnet imports and HOCON includes that lead outside the
  allowed folders) unless `OPA_MCP_CONFTEST_FILE_READS=1`.
- `conftest_pull` fetches from the network only. Local sources are refused, git
  runs with its network transports only, and what arrives is staged and checked
  for links, settings folders and git folders before it replaces the target.
- A `conftest.toml` in the project does not change what runs.

### A running OPA

- `OPA_TOKEN` is sent to `OPA_URL` and nowhere else. It is never written to a
  result, a log or a policy's environment. Redirects are not followed.
- The tools that write refuse the `system` document and the package of the
  server's own authorization policy unless `allowSystemPackage` or
  `allowSystemData` is set. A policy that is evaluated can still reach the server
  with `http.send`.
- Header values, and passwords and queries in URLs, are left out of the
  configuration `opa_config` and `opa_status` show.

### Releases

- npm packages carry
  [provenance](https://docs.npmjs.com/generating-provenance-statements). The
  bundled `opa` and `regal` are the official release binaries, checked against
  their published digests.
- The Docker image is built in GitHub Actions from the committed `Dockerfile`:
  `opa` is the release binary, checked against its digest, and `regal` and
  `conftest` are built from their release tags with every module checked against
  the Go checksum database.

## Hardening recommendations for operators

- Set `OPA_MCP_ALLOWED_PATHS` to the folders that hold policies, not to your home
  folder.
- Set `OPA_MCP_ISOLATE_POLICIES=1` when an agent may evaluate Rego from places you
  do not control, such as a repository it was asked to look at.
- Run the server as a non-root user. The Docker image already does.
- If you set `OPA_TOKEN`, store it in your client's secret storage rather
  than in plaintext config files.
- Keep the package and the underlying `opa` / `regal` binaries up to date.

Thank you for helping keep `@orygn/opa-mcp` and its users safe.
