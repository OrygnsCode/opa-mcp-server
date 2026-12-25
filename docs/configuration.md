# Configuration

Every setting is an environment variable, and every one is optional. Put them
in the `env` block of the client's MCP configuration.

## Where things are

| Variable                | Default                 |                                                                                                                                                              |
| ----------------------- | ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `OPA_MCP_ALLOWED_PATHS` | the client's folders    | Folders the tools may read and write, separated by commas or semicolons, as absolute paths. [What applies without it](install.md#which-folders-it-can-read). |
| `OPA_BINARY`            | `opa` on `PATH`         | The `opa` to run: an absolute path, or a name to look up. Unset, the bundled copy is used when there is none on `PATH`.                                      |
| `REGAL_BINARY`          | `regal` on `PATH`       | The same for Regal.                                                                                                                                          |
| `CONFTEST_BINARY`       | `conftest` on `PATH`    | The same for Conftest, which is never bundled outside the Docker image.                                                                                      |
| `OPA_URL`               | `http://localhost:8181` | The running OPA the `opa_*` tools talk to.                                                                                                                   |
| `OPA_TOKEN`             |                         | Bearer token for it. Never written to a log, a result, or a policy's environment.                                                                            |
| `GITHUB_TOKEN`          |                         | A token with the `gist` scope, read only by `rego_playground_share`.                                                                                         |

Desktop apps often start servers with a shorter `PATH` than your terminal's. If
a tool answers `CONFTEST_NOT_FOUND` for a binary you have, set its full path
(`which conftest`, or `Get-Command conftest` in PowerShell).

## What is offered and sent

| Variable                  | Default |                                                                                                                                                                                         |
| ------------------------- | ------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `OPA_MCP_TOOLSETS`        | `all`   | [Groups of tools](tools.md) to offer, for a client that loads every definition into the model's context: `core`, `conftest`, `analysis`, `bundle`, `server`.                            |
| `OPA_MCP_TELEMETRY`       | `on`    | `off` turns off the anonymous daily usage report: tool names, error codes and versions, never policies, inputs or paths. `log` writes it to the log instead. [Every field](privacy.md). |
| `DO_NOT_TRACK`            |         | `1` also turns it off.                                                                                                                                                                  |
| `OPA_MCP_NO_NOTICES`      |         | `1` leaves [notices](#notices) out of results.                                                                                                                                          |
| `OPA_MCP_NO_CLIENT_ROOTS` |         | `1` ignores the folders the client shares, so file tools stay off until `OPA_MCP_ALLOWED_PATHS` is set.                                                                                 |

## Limits and logs

| Variable                       | Default                      |                                                                                                    |
| ------------------------------ | ---------------------------- | -------------------------------------------------------------------------------------------------- |
| `OPA_MCP_TIMEOUT_MS`           | `30000`                      | How long one run of `opa`, `regal` or `conftest` may take.                                         |
| `OPA_MCP_HTTP_TIMEOUT_MS`      | `15000`                      | How long one request to OPA's REST API may take.                                                   |
| `OPA_MCP_MAX_RESPONSE_BYTES`   | `100000`                     | Largest result. A larger one is cut, least useful part first, and marked `truncated`.              |
| `OPA_MCP_MAX_SUBPROCESS_BYTES` | `33554432`                   | Most output read from one run, or from one answer of a running OPA. Beyond it: `OUTPUT_TOO_LARGE`. |
| `OPA_MCP_LOG_FILE`             | `<tmpdir>/orygn-opa-mcp.log` | The log. Nothing but MCP goes to stdout.                                                           |
| `OPA_MCP_LOG_LEVEL`            | `info`                       | `debug`, `info`, `warn` or `error`.                                                                |

A setting that is on or off takes `1` or `0`, or `true`, `yes`, `on` and their
opposites. The server does not start on anything else.

## What policies may see

- **`OPA_MCP_ISOLATE_POLICIES=1`** evaluates Rego without network or file access:
  `http.send` reaches no host, and the JSON Schema built-ins, which can open
  files, do not exist. Tests can still replace `http.send`. `opa_exec` and
  `rego_bench` are refused, since `opa` cannot restrict them, and so are the Regal
  tools on a project with custom rules or one that fetches its capabilities. The
  `opa_*` tools that talk to a running OPA are not covered: a policy put there runs
  with the access that server has.
- **`OPA_MCP_PASSTHROUGH_ENV`** names variables to hand to `opa`, `regal` and
  `conftest`. Any policy they run can read them through `opa.runtime().env`.
- **`OPA_MCP_BLOCK_ENV`** names variables to withhold from them even though the
  short built-in list includes them, such as `HTTPS_PROXY`, whose URL can hold a
  password. Applied last.
- **`OPA_MCP_CONFTEST_FILE_READS=1`** lets Conftest policies and configs read files
  by name (`parse_config_file`, `parse_config`, Jsonnet imports, HOCON includes).
  Such a name can lead outside the allowed folders.

## Results

Every tool answers with one JSON envelope:

```json
{ "ok": true, "data": { ... }, "warnings": [ ... ] }
{ "ok": false, "error": { "code": "INVALID_REGO", "message": "...", "hint": "...", "details": { ... } } }
```

`code` is one of `INVALID_INPUT`, `INVALID_REGO`, `INVALID_BUNDLE`,
`EVAL_ERROR`, `NO_TESTS_FOUND`, `COVERAGE_BELOW_THRESHOLD`,
`PATH_NOT_ALLOWED`, `PATH_NOT_FOUND`, `PATH_NOT_WRITABLE`,
`OPA_BINARY_NOT_FOUND`, `REGAL_NOT_FOUND`, `CONFTEST_NOT_FOUND`,
`OPA_VERSION_UNSUPPORTED`, `OPA_URL_INVALID`, `OPA_UNREACHABLE`,
`OPA_AUTH_FAILED`, `POLICY_NOT_FOUND`, `DATA_NOT_FOUND`, `TIMEOUT`,
`CANCELLED`, `OUTPUT_TOO_LARGE`, `SUBPROCESS_KILLED`,
`GITHUB_TOKEN_MISSING`, `GIST_CREATE_FAILED` or `UNKNOWN_ERROR`. An entry of a
`rego_eval` batch can also have `NOT_EVALUATED`: the call stopped before
reaching it.

An argument that does not fit a tool's schema gets a result with `isError` and
a text that starts `Input validation error:`; an unknown tool name gets a
JSON-RPC error (-32602).

### Notices

A result can carry `notices`, facts about the installation rather than the
call: a newer opa-mcp, an `opa` with published security advisories or from
before OPA 1.0, a missing Regal or Conftest, or file tools that are off. Each
comes along once a day (security, and the `opa` in use) or once a week, and
again when what it says changes. `mcp_server_info` lists the current ones. News
of a release comes back from the usage report, so with that off there is none.
