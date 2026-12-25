# OPA MCP Server

**Model Context Protocol (MCP) server for Open Policy Agent (OPA) and the Rego policy language.**

Lets Claude Code, Claude Desktop, Codex, Cursor, VS Code and other AI apps run Rego policies
through the real `opa`, `regal` and `conftest`: evaluate a policy on many inputs at once, explain
why a request was denied, compare two versions of a policy, test, lint and migrate, check
Kubernetes and Terraform configs, and work with a running OPA.

- **Product page:** https://orygn.tech/products/opa-mcp
- **OPA Ecosystem:** https://www.openpolicyagent.org/ecosystem/entry/opa-mcp
- **Source:** https://github.com/OrygnsCode/opa-mcp-server
- **npm:** https://www.npmjs.com/package/@orygn/opa-mcp
- **Releases (incl. the .mcpb bundle and its sha256):** https://github.com/OrygnsCode/opa-mcp-server/releases

---

## Why use this image

This image is multi-arch (`linux/amd64`, `linux/arm64`), runs as a non-root user, and bundles
pinned versions of `opa`, `regal` and `conftest` inside the container. No host install of OPA,
Regal or Conftest is required.

That is the main reason to use this image over `npm install -g @orygn/opa-mcp` -- you get a
self-contained runtime with pinned, verified binaries and no
version-skew risk.

---

## Quick start

```bash
docker pull orygn/opa-mcp:latest

docker run --rm -i \
  -v /path/to/your/policies:/policies:ro \
  -e OPA_MCP_ALLOWED_PATHS=/policies \
  orygn/opa-mcp
```

The container speaks MCP over stdio. Wire it into your client by pointing it at
`docker run --rm -i ... orygn/opa-mcp` as the launch command.

---

## Tags

| Tag         | Meaning                           |
| ----------- | --------------------------------- |
| `latest`    | Latest stable release.            |
| `0.15.0`    | An exact, immutable release.      |
| `0.15`, `0` | Track the newest patch and minor. |

Versioned tags follow Semantic Versioning. The public surface for SemVer purposes is the set of
registered tools, prompts, and resources, their input/output schemas, and the recognized
environment variables.

---

## Configuration

All configuration is via environment variables. Every variable is optional.

| Variable                       | Default                      | Purpose                                                                                                                                                                                                                                                                                                |
| ------------------------------ | ---------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `OPA_URL`                      | `http://localhost:8181`      | Base URL of an OPA REST endpoint, used by `opa_*` tools. Inside a container `localhost` is the container itself, so to reach an OPA on the host set this explicitly (`http://host.docker.internal:8181` on Docker Desktop; on Linux add `--add-host=host.docker.internal:host-gateway`).               |
| `OPA_TOKEN`                    | (unset)                      | Bearer token for OPA, if required. Treated as a secret.                                                                                                                                                                                                                                                |
| `OPA_MCP_ALLOWED_PATHS`        | (unset)                      | Comma-separated folders, as seen inside the container, that tools may read and write. When unset, tools that take paths refuse them; `source` and `input` as text still work.                                                                                                                          |
| `OPA_MCP_LOG_LEVEL`            | `info`                       | One of `debug`, `info`, `warn`, `error`.                                                                                                                                                                                                                                                               |
| `OPA_MCP_MAX_RESPONSE_BYTES`   | `100000`                     | Cap on a single tool response.                                                                                                                                                                                                                                                                         |
| `OPA_MCP_TIMEOUT_MS`           | `30000`                      | Hard timeout for any spawned subprocess.                                                                                                                                                                                                                                                               |
| `CONFTEST_BINARY`              | `conftest`                   | Path to the conftest binary. The image ships one on `PATH`.                                                                                                                                                                                                                                            |
| `OPA_MCP_HTTP_TIMEOUT_MS`      | `15000`                      | Timeout for HTTP requests to the OPA REST API.                                                                                                                                                                                                                                                         |
| `OPA_MCP_LOG_FILE`             | `<tmpdir>/orygn-opa-mcp.log` | Path the server appends logs to. The server never writes to stdout; that channel is reserved for the MCP protocol.                                                                                                                                                                                     |
| `OPA_MCP_TELEMETRY`            | `on`                         | `off` turns off the anonymous daily usage report: tool names, error codes and versions, never policies, inputs or paths. `log` writes it to stderr instead of sending it. `DO_NOT_TRACK=1` also turns it off. [What it holds](https://github.com/OrygnsCode/opa-mcp-server/blob/main/docs/privacy.md). |
| `OPA_MCP_MAX_SUBPROCESS_BYTES` | `33554432`                   | Cap on bytes captured from a subprocess's stdout and stderr. On overflow the child is stopped and the tool returns `OUTPUT_TOO_LARGE`.                                                                                                                                                                 |
| `OPA_MCP_PASSTHROUGH_ENV`      | (unset)                      | Comma-separated variable names to pass through to the OPA binary. Everything else is withheld. Anything named here is readable by evaluated policy.                                                                                                                                                    |
| `OPA_MCP_BLOCK_ENV`            | (unset)                      | Comma-separated variable names withheld from `opa`, `regal` and `conftest` even when the built-in allow-list would pass them. Applied last, so it also overrides `OPA_MCP_PASSTHROUGH_ENV`; use it to drop the proxy variables, at the cost of proxy support.                                          |
| `OPA_MCP_CONFTEST_FILE_READS`  | (unset)                      | Set to `1` to let conftest policies and configs read files by name (`parse_config_file`, `parse_config`, Jsonnet imports, HOCON includes), which can reach outside the allowed folders. Refused otherwise.                                                                                             |
| `OPA_MCP_ISOLATE_POLICIES`     | (unset)                      | Set to `1` to evaluate Rego without network or file access.                                                                                                                                                                                                                                            |
| `OPA_MCP_TOOLSETS`             | `all`                        | Tool groups to offer: `core`, `conftest`, `analysis`, `bundle`, `server`.                                                                                                                                                                                                                              |
| `OPA_MCP_NO_NOTICES`           | (unset)                      | Set to `1` to leave notices about the installation out of results.                                                                                                                                                                                                                                     |
| `OPA_MCP_NO_CLIENT_ROOTS`      | (unset)                      | Set to `1` to ignore the folders the client shares.                                                                                                                                                                                                                                                    |
| `GITHUB_TOKEN`                 | (unset)                      | Personal access token with the `gist` scope. Only `rego_playground_share` reads it.                                                                                                                                                                                                                    |

`OPA_BINARY` and `REGAL_BINARY` are not used in this image -- both binaries ship at known paths
inside the container.

---

## What's inside

50 tools, listed with their arguments in the
[tool reference](https://github.com/OrygnsCode/opa-mcp-server/blob/main/docs/tools.md), three
prompts, and three resources: OPA's built-in functions, a Rego style guide and a library of tested
policy patterns.

---

## Security

- Subprocesses run with `shell: false` and a hard timeout.
- File tools refuse paths outside `OPA_MCP_ALLOWED_PATHS`.
- `OPA_MCP_ISOLATE_POLICIES=1` evaluates Rego without network or file access.
- `OPA_TOKEN` is never echoed in tool responses or log output.
- Image is built from the committed Dockerfile. `opa` is the released binary, checked
  against its published digest; `regal` and `conftest` are built from their release tags
  with every Go module checked against the Go checksum database.

---

## License

MIT © [Orygn LLC](https://orygn.tech)

`@orygn/opa-mcp` is an independent project. It is not affiliated with, endorsed by, or sponsored
by the Open Policy Agent project, the Cloud Native Computing Foundation, Styra, or Anthropic.
"Open Policy Agent" and "Rego" are trademarks of their respective owners.
"Model Context Protocol" is a trademark of Anthropic, PBC.
