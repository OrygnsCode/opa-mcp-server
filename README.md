# OPA MCP Server

[![CI](https://github.com/OrygnsCode/opa-mcp-server/actions/workflows/ci.yml/badge.svg)](https://github.com/OrygnsCode/opa-mcp-server/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/@orygn/opa-mcp.svg)](https://www.npmjs.com/package/@orygn/opa-mcp)
[![npm downloads](https://img.shields.io/npm/d18m/@orygn/opa-mcp.svg)](https://www.npmjs.com/package/@orygn/opa-mcp)
[![Docker pulls](https://img.shields.io/docker/pulls/orygn/opa-mcp.svg)](https://hub.docker.com/r/orygn/opa-mcp)
[![OPA Ecosystem](https://img.shields.io/badge/OPA-ecosystem-blue.svg)](https://www.openpolicyagent.org/ecosystem/entry/opa-mcp)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](./LICENSE)

An [MCP](https://modelcontextprotocol.io) server that lets Claude Code, Claude
Desktop, Codex, Cursor, VS Code and other AI apps run your
[Open Policy Agent](https://www.openpolicyagent.org/) policies through the real
`opa`, `regal` and `conftest`, instead of guessing what Rego does.

Ask _"why was this denied?"_ and the answer comes from the evaluation, down to
the rule behind the rule and the values that did not match:

```
data.authz.allow is false, its default: none of its 2 definitions matched.
- authz.rego:5 stopped at line 7, `reader`: reader has no value
  - reader: authz.rego:15 `input.org == input.doc.org`: input.org is "acme", input.doc.org is "globex"
- authz.rego:10 stopped at `"admin" in input.roles`: input.roles is ["viewer"]
```

On its own, `opa eval` prints `false`.

<a href="https://youtu.be/trr0vwYJtjw"><img src="https://img.youtube.com/vi/trr0vwYJtjw/maxresdefault.jpg" alt="Video: Claude Code testing a Kubernetes policy with OPA MCP" width="480"></a>

_Claude Code finds the pods a Kubernetes policy lets through, and fixes it
([1 min](https://youtu.be/trr0vwYJtjw))._

## Start

With Node.js 22 or later, from your project folder:

```bash
claude mcp add opa --scope project -- npx -y @orygn/opa-mcp
```

Restart Claude Code, approve the server, and ask:

> Which OPA are you using, and which folders can you read?

> Evaluate `policy.rego` with each field it reads missing, null and of the wrong
> type, and show me anything that is allowed and should not be.

OPA and Regal come with the package. [Conftest](https://www.conftest.dev/) is
separate, and only the `conftest_*` tools need it. Setup for
[Claude Desktop, Codex, Cursor, VS Code, Docker and others](docs/install.md).

## What it does

- **Tries a policy on many inputs at once**, up to 50 in one call, which is how
  you find the request with a missing field that slips through.
- **Explains a decision.** For each definition of a rule: whether it fired and,
  if not, the condition that stopped it, with the values it compared.
- **Compares two versions of a policy** on your inputs, and on inputs it makes
  up from them, and shows the smallest one they decide differently.
- **Shows what `import rego.v2` changes.** Under Rego v2 a `not` can hold where it
  did not before, which can turn a refusal into an allow. `rego_migrate_v2` finds
  the decisions concerned and the smallest input that shows each.
- **Runs tests, coverage, lint, format and type checks**, and converts pre-1.0
  Rego, comparing old and new on the inputs you give it.
- **Checks Kubernetes, Terraform, Helm and Dockerfile configs** with Conftest.
- **Works with a running OPA**: decisions, policies, data, bundle status, and
  SQL filters from Rego rules.
- **Says when nothing was checked.** A test run that found no tests, a mistyped
  rule name, a Conftest run whose namespace has no rules: the command line exits
  0 for each, and here none of them reads as a pass.

[Every tool and argument](docs/tools.md).

## Next to the official tools

The OPA project has its own
[plugin for coding agents](https://github.com/open-policy-agent/opa-agent-plugin):
Rego style guidance, `opa fmt` on every edit, and Regal in the editor. It is
about how Rego is written; this server is about what it decides. They work side
by side.

An agent with a shell can run `opa` itself. This server adds what takes more
than one command, and gives all of it to apps that have no shell, such as Claude
Desktop.

opa-mcp is an independent project, not affiliated with the OPA project.

## What it can reach

It runs on your machine and speaks MCP over stdio.

- **Files:** only the folders your client shares, or the ones you set in
  `OPA_MCP_ALLOWED_PATHS`.
- **Secrets:** `opa` gets a short list of environment variables, so a policy
  cannot read your tokens through `opa.runtime()`.
- **Network:** a policy can call `http.send`, as it can anywhere else.
  `OPA_MCP_ISOLATE_POLICIES=1` keeps evaluated policies from the network and from
  files, for Rego you did not write.
- **Usage stats:** an anonymous daily report of the tools used, their error
  codes and versions. Never policies, inputs or paths.
  `OPA_MCP_TELEMETRY=off` or `DO_NOT_TRACK=1` turns it off.
  [Every field](docs/privacy.md).

[SECURITY.md](SECURITY.md) has the details, and how to report a problem.

## Settings

All optional, as environment variables. The ones people need:

| Variable                | For                                                                             |
| ----------------------- | ------------------------------------------------------------------------------- |
| `OPA_MCP_ALLOWED_PATHS` | The folders tools may use, in an app that does not share its own.               |
| `OPA_URL`, `OPA_TOKEN`  | The running OPA the `opa_*` tools talk to.                                      |
| `OPA_BINARY`            | Another `opa` than the one on `PATH` or in the package.                         |
| `CONFTEST_BINARY`       | The path to `conftest`, when it is installed but not found.                     |
| `OPA_MCP_TOOLSETS`      | Fewer tools, for an app that loads every definition: `core` or `core,conftest`. |

[All of them](docs/configuration.md).

## When something is wrong

- **The first start fails or times out.** The package is about 60 MB. Run
  `npx -y @orygn/opa-mcp --version` once, then reconnect.
- **`PATH_NOT_ALLOWED`.** Ask for `mcp_server_info`: it lists the folders
  in use and where the list comes from.
- **`CONFTEST_NOT_FOUND` for a binary you have.** Desktop apps start servers
  with a shorter `PATH` than your terminal. Set `CONFTEST_BINARY` to its full
  path. The same goes for `OPA_BINARY` and `REGAL_BINARY`.
- **`OPA_UNREACHABLE`.** Only the `opa_*` tools need a server. Check `OPA_URL`
  with `curl $OPA_URL/health`.
- **Anything else** is in the log, `orygn-opa-mcp.log` in your temp folder.

## Development

```bash
npm install
npm test
npm run test:integration   # needs regal and conftest
npm run build
```

[CONTRIBUTING.md](CONTRIBUTING.md) has the layout and conventions. Until 1.0, a
minor release can change a tool's results or arguments; the
[changelog](CHANGELOG.md) says what to act on.

## License

[MIT](./LICENSE) © [Orygn LLC](https://orygn.tech). "Open Policy Agent" and
"Rego" are trademarks of their respective owners.
