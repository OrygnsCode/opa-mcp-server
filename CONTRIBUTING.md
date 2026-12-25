# Contributing

Thanks for your interest in `@orygn/opa-mcp`. This document covers how the
project is laid out, the workflow we expect for changes, and the conventions
that keep the codebase consistent.

If you only want to report a bug or request a feature, the
[issue templates](https://github.com/OrygnsCode/opa-mcp-server/issues/new/choose)
are the fastest path. For security problems, please follow
[SECURITY.md](./SECURITY.md) instead of opening a public issue.

## Code of Conduct

This project follows the [Contributor Covenant](./CODE_OF_CONDUCT.md). By
participating, you agree to uphold it.

## Prerequisites

- Node.js **22** or later (the CI matrix runs on 22, 24 and 26).
- A recent `npm` (ships with Node 22+).
- For integration tests: `opa` and `regal` come with the package, unless one on
  your `PATH` or `OPA_BINARY`, `REGAL_BINARY` takes their place; `conftest` must
  be on `PATH` or named by `CONFTEST_BINARY`. CI pins their versions in
  `.github/workflows/ci.yml`.

## Getting started

```bash
git clone https://github.com/OrygnsCode/opa-mcp-server.git
cd opa-mcp-server
npm install
npm run build
```

To iterate on the server locally:

```bash
npm run dev
```

`tsx watch` rebuilds on every change. The server speaks MCP over stdio, so
the easiest way to drive it during development is to point a real client at
the watched build - see [`examples/`](./examples) for client configs.

## Repository layout

```
src/
  server.ts                 # MCP server entry point (registers everything)
  config.ts                 # Env-var parsing (zod-validated)
  toolsets.ts               # The groups OPA_MCP_TOOLSETS takes
  types.ts                  # Shared types: ToolErrorCode, ToolEnvelope
  lib/
    logger.ts               # File-only logger (stdout is reserved)
    errors.ts               # ok() / err() / fromException() helpers
    output.ts               # MCP response formatter with size cap
    security.ts             # Path allow-list enforcement
    path-spelling.ts        # What a path means: relative, quoted, file:, network
    subprocess.ts           # Safe subprocess runner (no shell, hard timeout)
    opa-cli.ts              # Wrapper around the `opa` binary
    regal-cli.ts            # Wrapper around the `regal` binary
    conftest-cli.ts         # Wrapper around the `conftest` binary
    opa-client.ts           # HTTP client for the OPA REST API
  tools/
    authoring/              # rego_format, rego_parse_ast, rego_check, ...
    evaluation/             # rego_eval, rego_test, rego_bench, ...
    bundles/                # opa_bundle_build, opa_bundle_sign, opa_bundle_verify
    server-management/      # opa_status, opa_health, opa_query_decision, ...
    helpers/                # rego_explain_decision, rego_verify, ...
    conftest/               # conftest_test, conftest_verify, ...
    meta/                   # mcp_server_info
  prompts/                  # MCP prompts (workflow templates)
  resources/                # MCP resources (read-only references)
tests/
  unit/                     # Vitest unit tests, mock subprocesses + HTTP
  integration/              # End-to-end tests against real opa / regal
  fixtures/                 # Sample policies and inputs
```

## How it works

Each tool in `src/tools/` checks its arguments, runs `opa`, `regal` or `conftest`
through its wrapper in `src/lib/`, or calls OPA's REST API, and returns one JSON
envelope.

What to keep true when you change something:

1. **stdout is the protocol channel.** The server logs to a file via
   `lib/logger.ts` and never writes to stdout. If you see stray stdout
   bytes, the client disconnects; the MCP transport layer is strict.
2. **No tool handler throws.** Every handler catches its own exceptions and
   returns a structured `{ ok: false, error: ... }` envelope, so the agent
   sees a stable error vocabulary, not a stack trace. An argument that fails
   the tool's input schema never reaches the handler: the MCP layer rejects
   it and returns a tool result with `isError: true` whose text begins
   `Input validation error:` and names each field at fault, rather than the
   envelope. An unknown tool name gets a JSON-RPC error (-32602) instead of
   a result.
   Decoding subprocess output happens inside an async callback, where a throw
   would bypass those handlers entirely, so that path is bounded by bytes
   rather than left to a `try`/`catch` that could not see it.

3. **Subprocesses are bounded in time, size, and environment.**
   `lib/subprocess.ts` runs the binaries with `shell: false`, a hard
   timeout with `SIGTERM`-then-`SIGKILL` escalation, and a per-stream byte
   cap. There is no path through the server where an agent can construct a
   shell command. The timeout alone is not enough: `opa` buffers a result
   in memory and writes it in one burst at exit, so a command that finishes
   well inside the timeout can still deliver hundreds of megabytes.
4. **Children do not inherit the server's environment.** `lib/child-env.ts`
   builds an explicit allow-list instead. Rego can read its interpreter's
   environment through `opa.runtime().env`, so anything passed down is
   readable by any policy the server evaluates, the proxy variables on the
   list included.

## The development loop

Before opening a pull request, run the same checks CI runs:

```bash
npm run lint
npm run typecheck
npm test
npm run build
```

Or run them all in one shot:

```bash
npm run prepublishOnly
```

Integration tests are slower and gated separately:

```bash
npm run test:integration
```

## Adding a new tool

The seven tool categories under `src/tools/` mirror the public taxonomy:

- **`authoring/`** - operates on Rego source code (parse, format, lint).
- **`evaluation/`** - runs a policy against an input.
- **`bundles/`** - builds, signs, and verifies bundles.
- **`server-management/`** - talks to a running OPA over its REST API.
- **`helpers/`** - agent-friendly aggregations on top of the others.
- **`conftest/`** - runs `conftest` against configuration files.
- **`meta/`** - reports on the server itself.

To add a tool:

1. Create a new file in the right category, e.g.
   `src/tools/authoring/rego-format.ts`.
2. Define the input schema with `zod`. Keep field names `camelCase` (`names_only`
   on `rego_capabilities` predates that and stays for compatibility). Every
   client pays for the description and each argument's text, so keep them short.
3. Implement the handler. Return `ok(data)` or `err(code, message)` from
   `src/lib/errors.ts` - never throw across the MCP boundary.
4. Register the tool in the category's `index.ts`, and name it in one group in
   `src/toolsets.ts`.
5. Add unit tests under `tests/unit/tools/<category>/` and, where it makes
   sense, an integration test that exercises the real binary.
6. Run `npm run docs:tools`, which rewrites `docs/tools.md` from the tools.

## Naming conventions

- **Tools that wrap the OPA _binary_** are prefixed `rego_` (e.g.
  `rego_eval`, `rego_format`).
- **Tools that talk to an OPA _server_** are prefixed `opa_` (e.g.
  `opa_query_decision`, `opa_status`).
- **Bundle operations** are prefixed `opa_bundle_` (e.g.
  `opa_bundle_build`).
- Input fields are `camelCase`. Type names and exported symbols are
  `PascalCase` / `camelCase` per standard TypeScript conventions.

## Logging discipline

**Never write to stdout.** The MCP protocol owns that channel - anything else
on stdout corrupts the JSON-RPC stream and breaks the client connection.

Use the file logger from `src/lib/logger.ts`:

```ts
import { logger } from '../lib/logger.js';

logger.info('about to run opa', { args });
```

`stderr` is acceptable for genuinely fatal startup failures, but prefer the
file logger.

## Commit messages

We do not enforce conventional-commits, but we do prefer:

- A short, imperative subject line (≤ 72 characters).
- A blank line.
- A body that explains _why_ the change is needed, not _what_ the diff
  already shows.

Reference issues with `Fixes #123` or `Refs #123` so they auto-close on merge
where appropriate.

## Pull requests

- Keep PRs focused. One logical change per PR.
- Make sure the checklist in the
  [pull request template](./.github/PULL_REQUEST_TEMPLATE.md) is honest.
- If a change is user-visible, update the page it concerns (`README.md`, `docs/`)
  and add an entry under
  `[Unreleased]` in `CHANGELOG.md`.
- All checks must pass before review.

## Releases

Releases are tag-driven. Pushing a `v*.*.*` tag triggers
`.github/workflows/release.yml`, which:

1. Checks that the tag names the version in `package.json`, then re-runs
   lint, typecheck, tests and build.
2. Publishes the five platform binary packages to npm, skipping any whose
   version is already there: they carry the bundled OPA and Regal and move only
   when those do.
3. Publishes `@orygn/opa-mcp` to npm with provenance.
4. Builds and pushes a multi-arch Docker image to `orygn/opa-mcp`.
5. Builds the `opa-mcp.mcpb` bundle and attaches it to the GitHub release
   with its sha256.
6. Publishes `server.json` to the MCP Registry.

Maintainers cut releases: bump the version in `package.json`,
`manifest.json` and `server.json`, add the changelog section, merge, then
push the tag.

## Questions

Open a [discussion](https://github.com/OrygnsCode/opa-mcp-server/discussions)
or an issue. We are happy to help.
