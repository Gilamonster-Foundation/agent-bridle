# agent-bridle-config

`agent-bridle-config` is Agent Bridle's layered configuration loader. It
combines built-in defaults, a TOML file, environment variables, and a
programmatic overlay in that precedence order, deep-merging individual fields
without replacing unrelated settings.

This crate loads the `[bridle]` settings into types from `agent-bridle-core`.
The loader, core policy files and the MCP `[caveats]` table use the same TOML
parser. Changing a setting cannot grant a permission.

The MCP server depends on this internal crate. Its API follows the server
release and has no independent support commitment.

Part of [Agent Bridle](https://github.com/Gilamonster-Foundation/agent-bridle).

## License

Apache-2.0

Model: gpt-6.3-astra | Harness: Codex CLI | Operator: Shawn Hartsock | Time: 11:53 EST | Date: 2026-12-27
