# agent-bridle

**The capability leash for agent tools.** `agent-bridle` is the shared tool +
capability-enforcement layer for the Gilamonster agent line (newt, gilamonster,
Monty, hermes-thoon). It turns each host's hand-wired, ambient-authority tool
surface into an extensible, **capability-governed registry**.

> **the toolchain** (`git`, `cargo`, `python`, …) = the hands. **`Caveats`** =
> the leash. **bridle** = the enforcer that binds them.

> Governed by the [Steward's Charter](https://github.com/Gilamonster-Foundation/steward-charter).
> agent-bridle realizes the **`writ`** invariant (authority is borrowed, scoped,
> revocable — the `Caveats`/`Gate`). A leash *denial* is a Charter **`refusal`**:
> the draft edge in [`integrations/charter-bridle`](integrations/charter-bridle)
> records each denial into the **`scar`**, so a refusal becomes metabolized memory
> rather than an ephemeral error.

Every tool declares the authority it needs as an
[`agent_mesh_protocol::Caveats`] requirement. The registry refuses to dispatch
unless `required ⊑ granted` under the meet-semilattice, and hands the tool only
the **meet** of granted-and-required — least authority by construction. The
confused-deputy gap (an LLM picking tool arguments while holding full ambient
authority) is closed **structurally**, not by prompt hygiene:

- A `ToolContext` is a **mint-token**: its fields are private and it is
  constructible *only* inside the `Gate`: by `Gate::authorize`, `Gate::evaluate`
  or `Gate::authorize_with_discharge`. A `Tool` cannot run without one, so the
  only path to running a tool runs through the leash.
- Effective authority is `granted.meet(tool.required())` — provably
  non-amplifying (the lattice law is property-tested upstream).

## Thesis

A tool harness is a [confused deputy](https://en.wikipedia.org/wiki/Confused_deputy_problem):
it holds full ambient authority while taking instructions from an untrusted
source. Hardening the prompt does not fix this; it is an *architecture* problem.
`agent-bridle` makes the fix structural — attenuated capabilities, delegated
attenuation-only, with enforcement minted at a single choke point and
backstopped by an available native L3 backend. Every result discloses the
boundary and per-axis strength actually achieved, so weaker enforcement is
visible rather than overclaimed.

## Usage

```rust
use agent_bridle::{registry, Caveats, CountBound, Scope};

fn main() -> anyhow::Result<()> {
    // Must run before constructing an async runtime. This handles both the
    // private sandboxed worker and its carried-command re-exec entrypoint.
    if let Some(code) = agent_bridle::maybe_dispatch() {
        std::process::exit(code);
    }
    tokio::runtime::Runtime::new()?.block_on(async_main())
}

async fn async_main() -> anyhow::Result<()> {
    // Linux/macOS select Brush + bundled coreutils. Targets without its
    // authenticated private transport select the safe-subset shell.
    let reg = registry();

    // No external executable authority; shell builtins can still run.
    let grant = reg.mint_grant(Caveats {
        exec: Scope::only([]),
        max_calls: CountBound::AtMost(2),
        ..Caveats::top()
    });

    // ALLOWED: `echo` is Brush's native builtin, carried with the engine, so it
    // spawns nothing.
    let out = reg
        .dispatch(
            "shell",
            serde_json::json!({ "cmd": "echo hello" }),
            &grant,
        )
        .await?;
    println!("{out}"); // -> { "exit_code": 0, "stdout": "hello\n", ... }

    // DENIED in-band: an external executable has not been granted.
    let denied = reg
        .dispatch(
            "shell",
            serde_json::json!({ "cmd": "./not-granted" }),
            &grant,
        )
        .await?;
    assert_eq!(denied["denied"], true);

    Ok(())
}
```

Reuse the same grant across calls to share its call budget. For independent
calls, `dispatch_oneshot` takes `&Caveats`. See the [0.8 migration guide](docs/releases/0.8.0.md).

On Linux and macOS, the default engine is the carried bash-in-Rust
`BrushShellTool`. Each invocation runs in a fresh worker created through the
L3-aware spawn funnel. Its private socket authenticates the parent using
kernel credentials. The worker compares executable images when visible.
Access restrictions or a Linux PID namespace can hide the parent image.
Core supplies the effective caveats in a take-once envelope.
The hidden argv, nonce, and readable challenge are not
authority, and direct worker or `--invoke-bundled` invocation is refused.
`brush_private_control_supported()` lets an embedder make the same
construction-time selection. It is a capability probe, not a security override.
On unsupported targets (currently including Windows), Brush fails closed and
the facade registry advertises the safe-subset `ShellTool` instead.

In Brush, `bash script.sh` and `bash -c 'commands'` run inside the same
confined worker. The script and its commands use the existing file and
execution grants. Unsupported options return status 2 without starting host
Bash. An explicit path such as `/bin/bash` still requires permission to run
that executable. See [Running scripts in Brush](agent-bridle-tool-shell/README.md#running-scripts-in-brush)
for argument handling and limits.

On Linux a worker without extra read resources starts from the running image.
Installing an update while a session is open leaves that session on the same
version. Restart the host to use the new binary.

A host can configure `BrushShellTool::with_build_profile` to reserve build
access for selected programs. Both Brush and the safe-subset engine support
`with_git_commit_guard` for hosts that route commits through a broker. See the
[shell configuration](agent-bridle-tool-shell/README.md#builds-and-commits).

If a host approves a command based on a prospective enforcement check, it
should use `Registry::dispatch_with_strength_floor(...)` for the actual call.
That stamps the approved minimum into the minted context and its trusted-worker
envelope, so a backend downgrade at execution time is refused.

When the effective caveats engage an available native backend, the worker and
every descendant inherit that boundary; otherwise the result honestly reports
`sandbox_kind: none`. Its L2 command interceptor checks every external spawn
and file open initiated through Brush against the effective `exec`/`fs` leash;
children delegated by an admitted external program (for example, `find -exec`)
do not re-enter that interceptor and rely on any inherited L3 boundary. A
restricted filesystem grant is refused when the platform cannot provide the
required L3 boundary. The `carried-coreutils` feature supplies
bundled `ls`/`cat`/`echo`/`head`/`sort`/`wc` implementations without depending
on host utilities. Brush's native builtins win name conflicts, so `echo`
normally remains Brush's in-process builtin; non-conflicting bundled utilities
use the embedding binary's private `--invoke-bundled <name>` re-exec path. This
is why `maybe_dispatch()` must run before the async runtime is constructed.

For the smaller argv + safe-subset `ShellTool`, disable default features and
enable `shell`; that engine accepts `program` + `args` as well as its restricted
`cmd` grammar.

## Crates

| Crate | Purpose | Heavy deps |
|---|---|---|
| `agent-bridle-core` | Tools, grants, policy files and sandbox selection | TOML for policy files. Tokio is optional. |
| `agent-bridle-config` | Load settings from files, the environment and the host API | Shares the TOML parser with core and MCP |
| `agent-bridle-fdguard` | Native descriptor handling and Linux process supervision | Platform bindings |
| `agent-bridle-tool-shell` | carried Brush shell + coreutils by default; optional argv + safe-subset and host-shell engines | brush (default facade), tokio |
| `agent-bridle-tool-web` | confined `web_fetch` (the `net` enforcer), `web` feature | reqwest+rustls, dom_smoothie, htmd, hickory-resolver, url, tokio |
| `agent-bridle` | facade re-exporting a ready-to-use registry | — |
| `agent-bridle-mcp` | MCP (Model Context Protocol) stdio server frontend over the registry (binary) | tokio, toml |

## MCP server frontend (`agent-bridle-mcp`)

MCP is the lingua franca of the agent line (DESIGN §4): any MCP client can drive
`agent-bridle-mcp` over stdio and call the **Caveats-confined** Rust tools. It
speaks newline-delimited JSON-RPC 2.0 and handles `initialize`, `tools/list`,
`tools/call`, and `shutdown`/`exit`.

```bash
# Build the release binary: carried Brush/coreutils plus the native Landlock,
# Seatbelt, or AppContainer backend selected for the target OS (the default
# feature set).
cargo build -p agent-bridle-mcp --release
# Binary: target/release/agent-bridle-mcp  (reads/writes JSON-RPC on stdio)
```

The default build carries the worker-local L2 shell interceptor and compiles
the native L3 backends (`os-sandbox`). A build without a backend refuses every
fs-restricted grant. The shell engine and the confinement floor are set in the
`[bridle]` table of the config file; see the `agent-bridle-mcp` README.

### Wiring it into an MCP client

**hermes-thoon** (`mcp_servers:` config):

```yaml
mcp_servers:
  agent-bridle:
    command: /path/to/agent-bridle-mcp
    # The leash for this server's whole session (see "Confinement" below):
    env:
      AGENT_BRIDLE_CAVEATS: '{"fs_read":"all","fs_write":"all","exec":{"only":["git","cargo"]},"net":"all","max_calls":{"at_most":50},"valid_for_generation":"all"}'
```

**Claude Code / `claude mcp add`:**

```bash
claude mcp add agent-bridle \
  --env AGENT_BRIDLE_CAVEATS='{"fs_read":"all","fs_write":"all","exec":{"only":["git"]},"net":"all","max_calls":"unlimited","valid_for_generation":"all"}' \
  -- /path/to/agent-bridle-mcp
```

### The leash: granting Caveats

The session's granted `Caveats` are sourced in this order (first hit wins):

1. **`$AGENT_BRIDLE_CAVEATS`** — a JSON document using the `agent-mesh-protocol`
   `Caveats` serde shape.
2. **`~/.agent-bridle/config.toml`**, a `[caveats]` table (same field/enum shape
   in TOML).
3. **Default: DENY-ALL (fail-closed)** — no grant configured means no authority
   on any axis. Set (1) or (2) to grant authority; an absent grant never becomes
   `Caveats::top()`.

The serde shape matches the Rust type exactly — each string axis is either
`"all"` or `{ "only": [...] }`; `max_calls` is `"unlimited"` or
`{ "at_most": N }`:

```jsonc
// $AGENT_BRIDLE_CAVEATS — JSON
{
  "fs_read": "all",
  "fs_write": "all",
  "exec": { "only": ["echo", "git"] },   // may exec ONLY echo and git
  "net": "all",
  "max_calls": { "at_most": 20 },
  "valid_for_generation": "all"
}
```

```toml
# ~/.agent-bridle/config.toml — TOML
[caveats]
fs_read = "all"
fs_write = "all"
exec = { only = ["echo", "git"] }
net = "all"
max_calls = { at_most = 20 }
valid_for_generation = "all"
```

### Confinement example (restricting `exec`)

Grant no external executable authority. The carried Brush `echo` builtin still
works because it spawns nothing, while an attempted external is refused:

```bash
export AGENT_BRIDLE_CAVEATS='{"fs_read":"all","fs_write":"all","exec":{"only":[]},"net":"all","max_calls":"unlimited","valid_for_generation":"all"}'

printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"shell","arguments":{"cmd":"echo hi"}}}' \
  '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"shell","arguments":{"cmd":"./not-granted"}}}' \
  | agent-bridle-mcp
```

`echo` runs (`isError: false`, stdout `hi`). The external is **denied** — the
leash refuses it and the reason comes back as an MCP *tool error*, not a
transport fault:

```json
{"id":3,"jsonrpc":"2.0","result":{"content":[{"text":"exec of \"./not-granted\" is not within the granted authority","type":"text"}],"isError":true}}
```

## The `net` enforcer: `web_fetch` (`agent-bridle-tool-web`)

`web_fetch` is the tool that exercises the **`net`** axis of the leash — the
axis no other tool touches (DESIGN §7). It fetches an http(s) URL and returns
the page's main content as markdown, with the `net` Caveat enforced *before the
first request and on every redirect hop*:

1. **Host allowlist, default-deny.** The URL's host must satisfy the effective
   `net` scope (`ToolContext::check_net`).
2. **SSRF block.** The host is DNS-resolved and any private / loopback /
   link-local / unique-local address is **rejected** — `127.0.0.0/8`,
   `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`,
   `100.64.0.0/10` (CGNAT), `::1`, `fc00::/7`, `fe80::/10`, IPv4-mapped forms,
   and more. The default registry blocks private addresses even for a host
   in the `net` allowlist. A custom `WebFetchTool::with_private_hosts` must
   also name the host to allow private addresses.
3. **Per-redirect re-check.** Redirects are followed *manually*: every hop's
   host is re-screened by (1) and (2). A 302 to a disallowed or private host is
   denied, never blindly followed.
4. **DNS-rebinding pin.** The connection is pinned to the exact IP that passed
   screening, so a rebind between the check and the connect cannot smuggle
   traffic elsewhere.

The TLS stack is **rustls, not OpenSSL**, so the tool is portable and builds on
Windows with no system OpenSSL. The result `{ url, final_url, status, title,
markdown }` is **untrusted data** — never spliced into a system prompt.

### Usage

```rust
use agent_bridle::{registry, Caveats, CountBound, Scope}; // enable the web feature

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let reg = registry();

    // Confine the net axis to a single host. example.com may be reached;
    // nothing else, and no private/loopback address (it is not opted in).
    let grant = reg.mint_grant(Caveats {
        net: Scope::only(["example.com".to_string()]),
        max_calls: CountBound::AtMost(5),
        ..Caveats::top()
    });

    let out = reg
        .dispatch(
            "web_fetch",
            serde_json::json!({ "url": "https://example.com/" }),
            &grant,
        )
        .await?;
    println!("{}", out["markdown"]); // extracted page content as markdown

    // DENIED: a different host is not in the `net` allowlist.
    let denied = reg
        .dispatch(
            "web_fetch",
            serde_json::json!({ "url": "https://not-allowed.test/" }),
            &grant,
        )
        .await;
    assert!(denied.is_err());

    Ok(())
}
```

### Confinement example (the `net` allowlist, through MCP)

Build the server with the web tool and grant a `net` allowlist of exactly one
host:

```bash
cargo build -p agent-bridle-mcp --features web --release

# Allow only example.com. The default tool also blocks private addresses.
export AGENT_BRIDLE_CAVEATS='{"fs_read":"all","fs_write":"all","exec":"all","net":{"only":["example.com"]},"max_calls":"unlimited","valid_for_generation":"all"}'

printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"web_fetch","arguments":{"url":"https://example.com/"}}}' \
  '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"web_fetch","arguments":{"url":"http://169.254.169.254/latest/meta-data/"}}}' \
  | agent-bridle-mcp
```

The fetch to `example.com` returns markdown; the cloud-metadata SSRF probe to
`169.254.169.254` is **denied** by the host allowlist (and would be SSRF-blocked
even under `net: "all"`).

## Documents

| | |
|---|---|
| [`docs/DESIGN.md`](docs/DESIGN.md) | the design blueprint — thesis, invariants, crate layout, phase plan |
| [`docs/status.md`](docs/status.md) | what has landed on each platform, and what remains |
| [`AGENTS.md`](AGENTS.md) | operating rules for agents and contributors working in this repo |
| [`SECURITY.md`](SECURITY.md) | security policy, vulnerability reporting, L3 host hardening |
| [`docs/security/`](docs/security) | per-platform enforcement evidence and the OCAP deviation register |
| [`docs/adr/`](docs/adr) | architecture decision records |

## License

Apache-2.0 (see [`LICENSE`](LICENSE)). The carried Brush dependencies are MIT;
their notices are carried in [`NOTICE`](NOTICE).

[`agent_mesh_protocol::Caveats`]: https://crates.io/crates/agent-mesh-protocol

Model: gpt-6.3-astra | Harness: Codex CLI | Operator: Shawn Hartsock | Time: 11:53 EST | Date: 2026-12-27
