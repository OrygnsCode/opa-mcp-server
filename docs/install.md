# Install

The server runs on your machine and speaks MCP over stdio. It needs
**Node.js 22 or later**. OPA and Regal come with the npm package for Windows
x64, macOS and Linux (x64 and arm64; no Regal on Intel Macs, for which it
publishes no build). An `opa` or `regal` already on your `PATH` is used first.
[Conftest](https://www.conftest.dev/) is optional and installed separately, for
the `conftest_*` tools.

Check Node and download the package, about 60 MB, before your client does:

```bash
npx -y @orygn/opa-mcp --version
```

After setting up a client, ask it: _"Which OPA are you using, and which folders
can you read?"_ `mcp_server_info` answers.

- [Claude Code](#claude-code)
- [Claude Desktop](#claude-desktop)
- [Codex](#codex)
- [Cursor](#cursor)
- [VS Code (GitHub Copilot)](#vs-code-github-copilot)
- [Zed, Devin Desktop and others](#zed-devin-desktop-and-others)
- [Docker](#docker)
- [Installed globally, pinned or offline](#installed-globally-pinned-or-offline)
- [Which folders it can read](#which-folders-it-can-read)

## Claude Code

From your project folder:

```bash
claude mcp add opa --scope project -- npx -y @orygn/opa-mcp
```

Restart Claude Code, approve the server when it asks, and check it with `/mcp`.
If it is listed as failed after the very first start, the download took too
long: reconnect it there.

`--scope project` writes `.mcp.json` in the project. It holds no path, so it
works for anyone who clones the repository, and VS Code reads the same file.
`--scope user` gives you the server in every project instead.

In Windows PowerShell quote the dashes (`'--'`), or npm's `claude` shim drops
them and `claude` rejects `-y`.

**As a plugin**, in every project and in Claude Desktop's Cowork too:

```
/plugin install opa-mcp --marketplace OrygnsCode/opa-mcp-server
```

The plugin pins one release; `claude plugin update opa-mcp@orygn` moves it to
the newest. [plugin/README.md](../plugin/README.md) has the details.

**In a policy repository**, two more files help:
[`examples/CLAUDE.md`](../examples/CLAUDE.md), instructions to copy to the
repository's root, and
[`examples/claude-code-hook.json`](../examples/claude-code-hook.json), which
runs `opa check` on every `.rego` file Claude writes. The OPA project's
[opa-agent-plugin](https://github.com/open-policy-agent/opa-agent-plugin) has a
hook that formats them, and can be installed next to this server.

A [2 min video](https://youtu.be/GhuMid9tNl0) shows the setup.

## Claude Desktop

Add this to `claude_desktop_config.json`, in `%APPDATA%\Claude\` on Windows and
`~/Library/Application Support/Claude/` on macOS, and restart the app:

```json
{
  "mcpServers": {
    "opa": {
      "command": "npx",
      "args": ["-y", "@orygn/opa-mcp"],
      "env": {
        "OPA_MCP_ALLOWED_PATHS": "/path/to/your/policies"
      }
    }
  }
}
```

`OPA_MCP_ALLOWED_PATHS` is the folder that holds your policies, or several
separated by commas. On Windows write it as `C:\\path\\to\\policies`. Without
it Claude can still work on policy text you paste.

Or download `opa-mcp.mcpb` from the
[latest release](https://github.com/OrygnsCode/opa-mcp-server/releases/latest)
and install it: **Settings > Desktop app > Extensions > Manage > Advanced
settings > Install extension**. The extension does not include OPA: set **OPA
Binary Path** in its settings, or have `opa` on `PATH`.

## Codex

In `~/.codex/config.toml`:

```toml
[mcp_servers.opa]
command = "npx"
args = ["-y", "@orygn/opa-mcp"]
startup_timeout_sec = 60
```

`codex mcp add opa -- npx -y @orygn/opa-mcp` writes the same without the
timeout; Codex's default of 10 seconds can be too short for the first start,
which downloads the package.

Codex shares no folders with MCP servers, so the file tools use the folder you
opened, when it is inside a git repository. [More on
that](#which-folders-it-can-read).

Codex asks before every call to a tool that is not marked read-only, and tools
that evaluate Rego are not: a policy can call `http.send`.
`default_tools_approval_mode = "approve"` under the server turns that off for
this server. Or set `OPA_MCP_ISOLATE_POLICIES = "1"` in its `env`: policies then
cannot reach the network or files, and those tools are marked read-only.

## Cursor

Copy [`examples/cursor.json`](../examples/cursor.json) to `.cursor/mcp.json` in
the project, or to `~/.cursor/mcp.json` for every project. If file tools answer
that no folder is allowed, add `OPA_MCP_ALLOWED_PATHS` as for Claude Desktop.

## VS Code (GitHub Copilot)

Copy [`examples/vscode.json`](../examples/vscode.json) to `.vscode/mcp.json`.
Newer versions also read a `.mcp.json` at the workspace root, in the format
Claude Code writes ([`examples/claude-code.json`](../examples/claude-code.json)).

## Zed, Devin Desktop and others

[`examples/`](../examples) has a file for each client. Any MCP client can run

```
command:  npx
args:     ["-y", "@orygn/opa-mcp"]
```

with `OPA_MCP_ALLOWED_PATHS` in its environment.

## Docker

The image holds pinned versions of `opa`, `regal` and `conftest`, for
`linux/amd64` and `linux/arm64`, and runs as a non-root user.

```bash
claude mcp add opa -- docker run --rm -i \
  -v /path/to/your/policies:/policies:ro \
  -e OPA_MCP_ALLOWED_PATHS=/policies \
  orygn/opa-mcp
```

[`examples/docker.json`](../examples/docker.json) is the same as a config file.
Leave out `:ro` to let the tools that write (`rego_format_write`, `rego_fix`,
`rego_migrate_v1`, `rego_migrate_v2`, `opa_bundle_build`) change your files.

## Installed globally, pinned or offline

`npx` asks the npm registry for the newest version at each start. To avoid
that, install the package and use the command `opa-mcp`:

```bash
npm install -g @orygn/opa-mcp
```

or name a version: `@orygn/opa-mcp@0.15.0`.

## Which folders it can read

File tools use the first of these that applies:

1. **`OPA_MCP_ALLOWED_PATHS`**, when set.
2. **The folders the client shares** as MCP roots. Claude Code shares the
   folder it started in and any added with `/add-dir`, and the list follows
   the session.
3. **For Codex, the folder it started the server in**, when that is inside a
   git repository. A home folder or one above it, the top of a drive or volume,
   a system or program folder, a plugin's or this server's own folder, the
   inside of `.git` or of an agent's settings, and a container are not used,
   by any spelling of the path. A repository whose top is a home folder or a
   drive does not count.

With none of them, tools take policy text as `source` and refuse paths.
A relative path is looked up in the allowed folders.
