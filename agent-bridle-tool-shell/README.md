# agent-bridle-tool-shell

A capability-confined family of shell engines for agent-bridle:

- `BrushShellTool` (`brush`): a carried bash-in-Rust engine running in a fresh
  worker whose static command and file-open filters gate Brush-originated
  external spawns and opens.
- `carried-coreutils`: adds bundled `ls`, `cat`, `echo`, `head`, `sort`, and
  `wc` to Brush. The top-level facade selects it by default on supported
  targets and falls back to `ShellTool` elsewhere.
- `ShellTool` (`shell`): the lean **argv + safe-subset engine** (ADR 0005).
- `HostShellTool` (`host-shell`): full host-shell semantics when the OS sandbox
  can carry the confinement guarantee.

### Running scripts in Brush

The Brush worker registers a `bash` builtin for two noninteractive forms.
It resolves before an external command search and leaves the host PATH alone.

- `bash [--] script [args...]` reads a file through the worker's file filter.
- `bash -c 'commands' [name [args...]]` uses `name` as `$0` (default `bash`).

Each invocation creates fresh Brush language state in the same worker. It
inherits the current directory, exported variables, redirections and the
existing command and file filters. Its exit status becomes the command's
status. Unsupported options, interactive use and nesting beyond eight calls
return status 2. Brush syntax and builtins apply throughout. There is no
automatic fallback to host Bash. An explicitly named executable path still
goes through ordinary external command authorization.

### Command broker

The `brush` feature exports the command broker callback contracts. On Linux and
macOS it also exports `BrokerClient`. A helper can open a client from an
explicitly delegated Unix socket and exchange up to 512 KiB of request bytes
for a reply linked to its request's canonical MerkleNode CID. One 30-second
deadline bounds the public call, including socket delegation and receipt.

On Linux and macOS, `BrushShellTool::with_command_broker` starts a broker after the
worker authenticates. Its declared read-only resources enter worker admission.
It receives the invocation's effective context and can prepare a native command
and delegate a scoped helper socket. The final Brush filter checks the prepared
launch. The invocation owns the broker through worker reaping and joins its
services before releasing resources. The host supplies callback policy.

Linux checks the writer's kernel PID, UID and GID on each request fragment and
optional pidfd marker. On macOS the client copies a Mach send right over XPC
and sends its locally computed request CID directly to the supervisor. The
broker verifies the kernel audit trailer for that CID, including the live
process incarnation, before dispatch. An unavailable service or missing
proof fails closed. See
[ADR 0015 E10 and E11](../docs/adr/0015-macos-seatbelt-net-loopback-and-remote-host-frontier.md)
for the sandbox boundary. Other platforms refuse brokered invocations.

On macOS a brokered command starts suspended. Its program is loaded but runs
nothing until `on_spawn` has succeeded. The command is only stopped, as by
`SIGSTOP`: another process that may signal it can continue it early, so the
broker still answers no request from a command it has not registered.

On Linux a command can exit before its registration is handled. The broker then
acknowledges it without calling `on_spawn` and still reports its exit code. The
same applies on macOS to a command that is killed or continued early.

On macOS an embedder also needs to know that:

- `/bin/sh` re-executes another shell, normally `/bin/bash`. Set
  `expected_process_image` to that shell, or the command's helpers are refused.
- On macOS 11 or later, call `maybe_dispatch()` before normal startup and
  allow the supervisor to run `/bin/launchctl` in its user domain. Bridle
  starts a single-use job from the current executable. Each invocation
  gets one exact service name. The job leaves when the invocation ends.
  No login item or separate install is needed. After upgrading, restart
  the host so the supervisor and listener use the same build.
- If the user domain is unavailable or the host cannot bootstrap its job,
  the worker receives no command. Ordinary Brush needs no launchd job.

The `brush` feature consumes the `brush-ocap-*` prereleases based on the
upstream static-filter API. Its final command policy checks the transformed
program and working directory, requires an explicit environment, and preserves
original spelling separately from executable identity and `argv[0]`. Carried
utilities pass the same final authorization before their private authenticated
spawn. The `exec` builtin remains unavailable inside the private worker because
process replacement would discard its response protocol. External descendants
still require the inherited native sandbox for filesystem confinement.

On Unix, Brush and Host provide `which` as a shell function backed by
`command -v`, using the selected shell's current PATH and lookup semantics.
Lookup grants no execution permission: under a kernel exec fence such as
Seatbelt, discovery of an ungranted program may report nothing.

Use one name per call. Brush and dash inspect only the first operand; external
`which` options such as `-a` and `--version` are not supported. A missing name
returns 1 in Brush and 127 in dash. Brush does not report user functions, while
dash does; dash can also report an absolute path that exists but is not executable.
Other host shells retain their own `command -v` behavior. The helper takes
precedence over an external `which`; user definitions of `which` or `command`
follow ordinary shell function precedence.

Embedders using `with_posix_command_discovery` apply it only at a POSIX interpreter
boundary, after inspecting the original user source. The function definition is
joined with `; ` on the first source line, adding no lines even with leading
comments and here-documents. Each shell retains its own `$LINENO` and diagnostic
conventions. Where first-line diagnostic columns are reported, they include the
33-byte prelude; subtract `with_posix_command_discovery("").len()` to map them to
user columns. Later columns are unchanged. Shell tracing and function inspection
can expose the helper definition; it is not exported to child shells.

The safe-subset engine makes agent-bridle the exec funnel: it parses the request
itself, checks the `exec`/`fs` leash, spawns programs directly, and refuses
dynamic constructs by design. It accepts two input shapes:

- argv form (`program` + `args`), and
- free-form `cmd` — a safe subset: pipelines (`|`), redirections
  (`>`/`>>`/`<`/`2>`/`2>&1`), `&&`/`||`/`;` sequencing, filename globbing
  (`*`/`?`/`[…]`), and allowlisted `$VAR` expansion.

Because agent-bridle performs each redirect's open and each glob's directory
listing itself, those filesystem touches are leash-checked (`fs_read`/`fs_write`)
**before any stage spawns**; out-of-scope `exec` is denied at the funnel.

An owning harness may call `ShellTool::with_private_hosts` with exact,
operator-approved hostnames for RFC1918/ULA destinations. The safe-subset
engine's existing managed proxy requires both that approval and the invocation's
ordinary network scope. Approvals are empty by default; the shared core validator
rejects patterns, URLs and endpoint paths. Address screening, pinned dialing,
kernel confinement and proxy lifetime follow the existing core implementation.
This option applies to the safe-subset engine's managed proxy only.

The Brush engine creates its worker through the shared confined-spawn funnel.
Linux and macOS authenticate that private transition over a fresh kernel socket.
Linux checks the parent PID and user ID on the authority frame. macOS checks
the peer PID, effective user ID and full audit token across the handshake.
The worker also compares executable images when it can inspect them. Access
denied during inspection, or an ancestor outside the worker's Linux PID
namespace, leaves the image unknown. The credential checks still apply.
Core freezes the launch nonce, effective caveats and strength floor into
a take-once envelope. Knowing the private argv, nonce, or
child-generated challenge is not authority; direct invocation exits 126 before
Brush runs. The worker replaces its control fd 0 with `/dev/null` after the
handshake.

`brush_private_control_supported()` is the construction-time selection probe. It
is true only on Linux and macOS in this release. Other targets deliberately fail
closed rather than treating full access as authentication; a host must select
`ShellTool` there. The top-level facade's default registry performs that
fallback automatically, and its advertised input schema therefore changes from
Brush's full `cmd` grammar to the safe-subset `program`/`args` schema.

When the effective caveats engage an available native L3 backend, the worker,
carried utilities, and all other descendants inherit it; otherwise the result
honestly reports `SandboxKind::None`. It receives only explicit environment
values: the seeded `PATH` and the embedder's `env`-seam variables, which are
exported to the external programs a command runs (nothing ambient is
inherited). Timeout supervision terminates the worker's whole process group.
Restricted filesystem authority fails closed when no kernel backend is
available; `unbridled` is the explicit policy opt-out, not a private-control
bypass.

Each bundled provider is offered as a Brush shim, but Brush's native builtins
win name conflicts, so `echo` normally remains Brush's in-process builtin.
Invoking a non-conflicting utility such as `wc` re-executes the
dispatch-capable embedding binary as
`<current-exe> --invoke-bundled wc ...`; `maybe_dispatch()` recognizes that
private entrypoint before an async runtime is constructed and calls the bundled
uutils implementation. The carried child repeats a PID/image/peer-credential
handshake that binds the exact utility name and raw argv; a direct
`--invoke-bundled` is refused. After acknowledging its argv, the child waits for
an explicit parent confirmation before dispatch. The parent sends it only after
the final live-image check; EOF or an invalid confirmation refuses execution.
This keeps fast utilities alive through authentication without ignoring a failed
identity check. Any L3 policy engaged for the worker therefore
covers the carried child too. A host embedding Agent Bridle must call
`maybe_dispatch()` at the very top of `main`.

When the safe-subset parser refuses dynamic grammar and the `brush` feature is
present, its denial envelope includes a versioned, non-executing
`shell_inspection`. Embedders may also call `inspect_shell` before dispatching
to Brush; the top-level `agent-bridle` facade re-exports that function and its
schema types under the `brush` feature. It preserves the exact source and
provides a flattened inventory of direct command stages, command substitutions,
arithmetic expansions, redirections, quote context, and recognized delegated
descendants. Pipeline and control-flow relationships remain visible in the
exact source but are not encoded as graph edges; warnings call out those
flattened relationships. Arithmetic is projected only when Brush's arithmetic
AST proves it is state-free: integer literals and operators are accepted, while
variables, array references, assignments, and nested shell expansions fail
closed. This matters because bash-like arithmetic recursively interprets shell
state and array indices. The same state-free check covers parameter array
subscripts, substring offsets/lengths, and the index of an assigned array
element, in a prefix assignment or an argument of `declare`, `typeset`,
`local`, `readonly` or `export`. That index must also hold no `~`: Brush
expands a prefix assignment's index twice, and the first expansion turns `~0`
into the working directory, so the second runs any `$(…)` in the path.
Indirect parameter expansion and the
prompt-expanding `@P` transformation also fail closed because they can
reinterpret a runtime value as expansion syntax. It cannot show a
substitution's value: that value exists only after the inner command runs.
Known dispatch wrappers and interpreters fail closed when their runtime command
cannot be projected. `find -exec` is explicitly marked as delegated because the
external `find` process—not Brush—spawns that child. This projection is approval
metadata, not enforcement or a complete process graph.

A here-document with a quoted delimiter (`<<'EOF'`) is reported as
`literal_here_document`, and its body is opaque inline data. An unquoted
delimiter's body is reported as `here_document` and inspected like a
double-quoted word, except that quotes inside it stay literal characters. An
expanding body that contains a backslash-newline fails closed. The
inspector checks the source before the parser folds continuations.

A here-document delimiter must be a plain word of letters, digits, `_`, `.`
and `-`. Use it bare, wholly in single or double quotes, or after one
backslash. The same rule applies even when the selected shell accepts more
forms. A tag inside another token also fails closed.

While a here-document is pending, Brush reads a later `$(…)` or `${…}` on the
operator's line apart: it moves the tokens inside out to the outer command, and
at a newline inside a `$(…)` it starts the body there. POSIX shells read each
construct whole, so source that Brush's tokens do not tile fails closed: a
token inside another, or anything but blanks, a comment or a line continuation
outside every token. Each `$(…)` body is checked again as written. A `$(` that
Brush's word parser reads as text, because its tokenizer cannot find the end,
fails closed too.

Static executable and literal-argument classification models Brush's runtime.
Unquoted extended-glob patterns, later expanding brace groups, and
array-assignment words are dynamic. Quoted or escaped parentheses remain literal.

A direct, literal `timeout` wrapper is also projected. The reference is GNU
coreutils `timeout` 9.4, with this deliberately bounded subset of its grammar:

- Before the duration: `--foreground`, `--preserve-status`, `-v`/`--verbose`;
  `-s SIGNAL`/`--signal SIGNAL`/`--signal=SIGNAL`; and
  `-k DURATION`/`--kill-after DURATION`/`--kill-after=DURATION`.
  Signals must be nonempty ASCII alphanumeric tokens; platform-specific signal
  validity is not checked.
- Durations must parse as finite, nonnegative decimal floating-point values,
  optionally followed by lowercase `s`, `m`, `h` or `d`. Decimal fractions,
  signs and decimal exponents are accepted (for example `0`, `.5s`, `1.d`,
  `+1` and `1e2s`). Zero disables the associated native timeout. Hexadecimal,
  infinite, NaN, negative and compound durations such as `1d2h` are refused.
- `--` ends options only before the duration, as in `timeout -- 5 git status`.
  GNU 9.4 treats `--` after the duration as the command name, not a separator.
  Inspection refuses every descendant program beginning with `-`, including
  `--`, even when quoted or escaped.

All wrapper options and duration forms outside this subset are refused,
including bundled/attached short options, abbreviated long options, `--help`
and `--version`. GNU 9.4 rejects `-f` and `-p` with exit status 125; inspection
also refuses them. Options, duration and the descendant program must be static
under Brush's literal-word rules. The remaining child arguments retain their
source spelling and may still contain expansions.

The original source and native timeout command are retained. `timeout find`
includes the existing `find` descendant inventory; nested timeout wrappers and
`find -exec timeout` are refused, including dynamically spelled programs.
The wrapper grammar set is closed at `{find, timeout}` pending command packs
(ADR 0010). Recognition uses the executable basename and does not authenticate
the utility. Other implementations, including BusyBox, uutils and Windows
`timeout.exe`, are not compatibility targets and may reject accepted forms or
interpret them differently.

Without `--foreground`, GNU `timeout` puts the wrapped command in its own
process group; it can outlive the tool's own timeout or cancellation. Inspection
emits that warning for non-foreground wrappers. Projecting a descendant says
nothing about its lifetime, grants no execution or broker authority, and does
not imply that Brush can intercept the native child. `--foreground` removes
this particular process-group escape, not all possible descendant escapes.

With `brush` enabled, `literal_shell_word` resolves exactly one source-bound
literal argument under Brush's rules, without treating it as an executable or
reserved word. It removes supported quoting and escapes and accepts values such
as `owner/r` and `done`. Extra source, redirections, globbing (including extglob),
brace expansion, array-assignment words and runtime expansions are refused
conservatively. It parses without executing source and does not authorize the
resulting value; it does not model other shells' expansion rules.

The safe-subset path is the **L2 convenience** layer; the subprocess boundary is
L3 (ADR 0005). Coverage is backend- and scope-shaped:

- Landlock confines both filesystem axes, narrows direct exec (reported
  `Interceptor` because the loader trampoline remains), and can deny all TCP on
  ABI-v4 kernels.
- Seatbelt confines both filesystem axes and restricted exec. On the network
  axis, with an unprivileged caller and audited stdio, zero-grant `net:none`
  reports kernel strength and `unix:`/`mach:` grants project exactly but report
  `Advisory` (only a kernel net floor rejects them). Loopback and remote-host
  scopes, and any root or unaudited-stdio launch, resolve `Unknown` and are
  refused at admission whatever the floor.
- AppContainer confines filesystem paths, empty or loopback-only network
  scopes, and exec deny-all for supported subprocess engines; the Brush private
  transport is currently unavailable on Windows, so hosts select `ShellTool`.

The result's `sandbox_kind` and per-axis enforcement report are authoritative.
When no backend engages, the kind is `None`; a restricted filesystem scope
fails closed rather than running without its required boundary. The cross-OS L3
strategy is ADR 0009.

- Every engine registers under the same `shell` identity; the embedder selects
  one at registry construction.
- Compiles with the `shell` feature off (exposing only the lightweight observer
  contract), so workspaces build under `--no-default-features`
- Brush remains isolated behind leaf-crate features; `agent-bridle-core` stays
  free of heavy shell dependencies.

## Builds and commits

Use `BrushShellTool::with_build_profile` when build commands need more
filesystem access than other stages of the same shell request. Pass
`BuildProfile::new` the ordinary limits, resolved build programs, pinned
environment and reserved names. The host sets these before the worker
starts. The request cannot add programs or change the pins.

Brush checks each external command after expansion. Redirections and
ordinary stages keep the ordinary file limits. On Linux a separate launch
thread applies the narrower Landlock rules to ordinary children. A request
that requires narrowing fails if the backend cannot enforce it. A build
program and the children it starts still share the outer worker limits.

For a host that mediates Git commits, enable `with_git_commit_guard()` on
`BrushShellTool` or `ShellTool`. Brush requires a prepared broker for a
direct commit. The safe-subset engine declines it. Operations that can
create a commit while integrating history also need a separate workflow.
The guard covers commands the engine dispatches directly. The OS sandbox
still governs descendants of external programs.


## Choosing an engine

`ShellEngine` names the three engines (`safe-subset`, `host`, `brush`, with
their aliases) and `ShellEngine::build(ShellOptions)` builds one. `ShellOptions`
carries the limits, the sandbox policy, an optional output observer, an optional
`ExecutionLease` (caller resources held until the child is reaped) and
`held_read_roots` (read roots the caller holds as descriptors; the fence anchors
on them instead of re-opening each by path, and each must be in the grant's
`fs_read` scope). `build` refuses an engine whose feature or transport is
missing and never substitutes another. `ShellEngine::coverage` is a static
table of what each engine checks before the fence.

All three engines parse one request: the environment drops the denied loader and
hook names, and `timeout_secs` is clamped to the limits ceiling, falling back to
the engine's configured timeout. The Host and Brush builders have
`with_timeout`, all three have `with_execution_lease`, and Brush adds
`with_max_output_bytes`.

## Live output observation

`ShellTool`, `HostShellTool`, and `BrushShellTool` each provide a
`with_output_observer` construction-time builder. The shared
`ShellOutputObserver` receives bounded raw-byte chunks tagged with a process-local
`ShellInvocationId` and `ShellOutputStream::Stdout` or
`ShellOutputStream::Stderr`. Distinct IDs keep concurrent dispatches separate.
The top-level `agent-bridle` facade re-exports all three observer types whenever
any shell-engine feature is enabled.
The ordinary `Registry::dispatch` and `Tool::invoke` paths are unchanged, so
observation adds no authority and cannot bypass the gate.

Chunks may split UTF-8 code points. Callbacks run on a dedicated presentation
thread, so slow observer code cannot stall child pipes, timeout, or cancellation.
Callbacks for one ID are serialized, but different IDs use different presentation
threads and may enter the same observer concurrently. On ordinary completion,
`on_finish(id)` follows every queued `on_output` call for that ID; dispatch does
not wait for it. Cancellation stops accepting new chunks, though a callback
already dequeued may finish afterward. Callback panics are contained.

At most the configured output cap is delivered per stream. For `ShellTool` and
`HostShellTool` this is a live view. The Brush worker's single-response protocol
delivers its bounded captured chunks after the worker completes; it is
observation, not streaming. In every engine the completed envelope is
authoritative. Separate safe-shell pipeline stderr readers follow live reader
scheduling, while that envelope assembles stderr in pipeline-stage order and
then applies its cap, so the two can differ. Excess host/Brush output is drained
and discarded to preserve child behavior without unbounded capture.

Part of [agent-bridle](https://github.com/Gilamonster-Foundation/agent-bridle),
the capability leash for agent tools — a shared, capability-governed tool
registry for the Gilamonster agent line.

## License

Apache-2.0

Model: gpt-6.3-astra | Harness: Codex CLI | Operator: Shawn Hartsock | Time: 10:30 EST | Date: 2026-12-27
