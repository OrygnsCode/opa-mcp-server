# Client configuration examples

One file per client for `@orygn/opa-mcp`. Copy the entry into your client's
configuration. [docs/install.md](../docs/install.md) walks through each client,
and [docs/configuration.md](../docs/configuration.md) lists every setting.

Where a file holds `/path/to/your/policies`, put the folder with your policies
there, as an absolute path (`C:\\path\\to\\policies` on Windows). The files
for Claude Code, Cursor and VS Code hold none, since those share the folders you
have open.

| File                                           | Client                            | Where it goes                                                                                                                          |
| ---------------------------------------------- | --------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| [`claude-code.json`](./claude-code.json)       | Claude Code                       | `.mcp.json` in the project, or `~/.claude.json`                                                                                        |
| [`claude-desktop.json`](./claude-desktop.json) | Claude Desktop                    | macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`<br>Windows: `%APPDATA%\Claude\claude_desktop_config.json`     |
| [`codex.toml`](./codex.toml)                   | Codex                             | `~/.codex/config.toml`                                                                                                                 |
| [`cursor.json`](./cursor.json)                 | Cursor                            | `.cursor/mcp.json` in the project, or `~/.cursor/mcp.json`                                                                             |
| [`vscode.json`](./vscode.json)                 | VS Code                           | `.vscode/mcp.json` in the project                                                                                                      |
| [`windsurf.json`](./windsurf.json)             | Devin Desktop (formerly Windsurf) | `.devin/mcp_config.json` in the project, or `~/.config/devin/mcp_config.json`; before the rename `~/.codeium/windsurf/mcp_config.json` |
| [`zed.json`](./zed.json)                       | Zed                               | `~/.config/zed/settings.json`, under `context_servers`                                                                                 |
| [`docker.json`](./docker.json)                 | Any, in Docker                    | In place of `command` and `args` in any of the above                                                                                   |

## For a policy repository in Claude Code

- [`CLAUDE.md`](./CLAUDE.md): instructions to copy to the repository's root.
  Fill in the conventions at the end.
- [`claude-code-hook.json`](./claude-code-hook.json): merge its `hooks` into
  `.claude/settings.json`, and `opa check` runs on every `.rego` file Claude
  writes, with any error handed back to it. It needs `node` and `opa` on `PATH`,
  or the full path to `opa` in the command.
