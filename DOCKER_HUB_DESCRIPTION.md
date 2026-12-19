# OPA MCP Server

**Model Context Protocol (MCP) server for Open Policy Agent (OPA) and the Rego policy language.**

Wraps the OPA CLI, the OPA REST API, and the Regal linter behind 52 schema-validated tools so
any MCP-compatible client (Claude Desktop, Claude Code, Cursor, VS Code, Zed, Windsurf) can
author, evaluate, and debug Rego policies through a structured tool surface instead of free-form
CLI text.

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
| `0.13.0`    | An exact, immutable release.      |
| `0.13`, `0` | Track the newest patch and minor. |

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
| `OPA_MCP_ALLOWED_PATHS`        | (unset)                      | Comma-separated list of directories the server is allowed to read policies from. When unset, file-based tools refuse to read from disk.                                                                                                                                                                |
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
| `OPA_MCP_CONFTEST_FILE_READS`  | (unset)                      | Set to `1` to let conftest policies call `parse_config_file` and `parse_combined_config_files`, which read files relative to the policy and can reach outside the allowed folders. Refused otherwise.                                                                                                  |
| `GITHUB_TOKEN`                 | (unset)                      | Personal access token with the `gist` scope. Only `rego_playground_share` reads it.                                                                                                                                                                                                                    |

`OPA_BINARY` and `REGAL_BINARY` are not used in this image -- both binaries ship at known paths
inside the container.

---

## What's inside

**52 tools across seven categories:**

- **Authoring** -- `rego_format`, `rego_lint`, `rego_check`, `rego_check_schema`, `rego_parse_ast`,
  `rego_deps`, `rego_inspect`, `rego_capabilities`, `rego_migrate_v1`
- **Evaluation** -- `rego_eval`, `rego_test`, `rego_test_multiroot`, `rego_bench`,
  `rego_eval_with_profile`, `rego_eval_with_explain`, `rego_eval_with_coverage`,
  `rego_compile_query`, `opa_exec`
- **Bundles** -- `opa_bundle_build`, `opa_bundle_sign`, `opa_bundle_verify`
- **OPA REST** -- `opa_list_policies`, `opa_get_policy`, `opa_put_policy`, `opa_delete_policy`,
  `opa_get_data`, `opa_put_data`, `opa_patch_data`, `opa_delete_data`, `opa_query_decision`,
  `opa_compile_query`, `opa_health`, `opa_status`, `opa_config`
- **Helpers** -- `rego_explain_decision`, `rego_explain_undefined`, `rego_describe_policy`,
  `rego_generate_test_skeleton`, `rego_suggest_fix`, `rego_fix`, `rego_format_write`,
  `rego_security_audit`, `rego_coverage_gaps`, `rego_infer_input_schema`, `rego_policy_diff`,
  `rego_verify`, `rego_playground_share`
- **Meta** -- `mcp_server_info`
- **Conftest** -- `conftest_test`, `conftest_verify`, `conftest_pull`, `conftest_push`

**Three MCP prompts** and **three resources** (built-in function catalog, Rego style guide,
curated pattern library).

**Stable error codes** (`INVALID_REGO`, `OPA_UNREACHABLE`, `PATH_NOT_ALLOWED`, `TIMEOUT`,
`CANCELLED`, etc.) and a structured `{ ok, data | error }` envelope on every response.

---

## Security

- Subprocesses run with `shell: false` and a hard timeout.
- File tools refuse paths outside `OPA_MCP_ALLOWED_PATHS`.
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
