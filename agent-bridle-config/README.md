# agent-bridle-config

`agent-bridle-config` is Agent Bridle's layered configuration loader. It
combines built-in defaults, a TOML file, environment variables, and a
programmatic overlay in that precedence order, deep-merging individual fields
without replacing unrelated settings.

This crate loads the `[bridle]` settings into types from `agent-bridle-core`.
The loader, core policy files and the MCP `[caveats]` table use the same TOML
parser. Changing a setting cannot grant a permission.

The crate is published as a dependency of the MCP server. Its API follows
the server release and has no independent support commitment.

In 0.8, set the enforcement floor with a table. The loader rejects a scalar
`default_strength_floor`. Both filesystem axes always require the kernel.

```toml
[bridle.gate.default_strength_floor]
exec = "interceptor"
net = "kernel"
```

Part of [Agent Bridle](https://github.com/Gilamonster-Foundation/agent-bridle).

## License

Apache-2.0

Model: gpt-6.3-astra | Harness: Codex CLI | Operator: Shawn Hartsock | Time: 11:53 EST | Date: 2026-12-27
