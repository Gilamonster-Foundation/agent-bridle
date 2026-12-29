# agent-bridle-fdguard

Close *ambient* file descriptors on a confined spawn (agent-bridle#319).

An already-open descriptor is an object capability. A confined child must obtain
resources only by inheriting the descriptors it was *delegated* (its stdio),
never by inheriting descriptors the parent happened to leave open with `CLOEXEC`
cleared. `std::process::Command` relies on the platform CLOEXEC convention alone,
which does not close such ambient descriptors.

This crate is the single `unsafe`-permitting seam that lets
[`agent-bridle-core`](https://crates.io/crates/agent-bridle-core) keep
`#![forbid(unsafe_code)]`. It installs an async-signal-safe `pre_exec` hook that
marks every descriptor `>= 3` in the forked child close-on-exec
(`CLOSE_RANGE_CLOEXEC`), so the kernel closes them atomically at `exec` while
preserving stdio — and, crucially, without closing std's own exec-status pipe
early, so a failed `exec` is still reported as an `io::Error` rather than a bogus
`Ok`.

```rust
let mut cmd = std::process::Command::new("some-tool");
// … configure stdio / args / env …
agent_bridle_fdguard::deny_inherited_fds(&mut cmd);
let child = cmd.spawn()?;
```

## Single-process Linux profile

For a native broker client, core first requests `deny_inherited_fds` and then
`confine_single_process`. The second hook disables core dumps and installs a
precompiled syscall allowlist before exec. It admits native startup, memory
management and pipe I/O. It denies subprocesses and sockets. This profile
depends on core's Landlock file grants and private stdio. A hook failure
prevents launch.

## Scope

- **Linux**: `close_range(2)` with `CLOSE_RANGE_CLOEXEC` (kernel ≥ 5.11) — one
  race-free syscall marks the whole range.
- **macOS**: no `close_range` exists, so the pre-exec hook sweeps
  `fcntl(F_SETFD, FD_CLOEXEC)` over `[3, bound)`. The bound is derived in the
  parent from the kernel's own ceilings — `max(min(RLIMIT_NOFILE.rlim_cur,
  kern.maxfilesperproc), highest open descriptor + 1)` — and when it cannot be
  established, or exceeds what the sweep can inspect, **the confined spawn is
  refused** rather than swept short (agent-bridle#352). Apple's
  `POSIX_SPAWN_CLOEXEC_DEFAULT` is the better primitive for this property but is
  unreachable through `std::process::Command`; see the crate docs for the
  measured comparison and the concurrency argument.
- On other platforms `deny_inherited_fds` is a no-op and the CLOEXEC-convention
  residual remains (on Windows the confined path spawns via
  `agent-bridle-aclaunch`'s explicit handle allowlist instead).
- **Fail-closed**: if the marking step fails at spawn time — or, on macOS, if
  the descriptor universe cannot be proven sweepable — the pre-exec hook returns
  an error, so `spawn` fails and the child never runs.

## macOS broker receipts

`mach_receipt` keeps the Mach port and audit-token calls behind a safe Rust API.
Each receiver accepts one fixed message shape carrying the broker's existing
request CID. The kernel supplies the sender's audit token. The receiver drops
its port at teardown. The host checks the live sender and applies its own
policy before acting on any request. These calls run outside the pre-exec hook.

On macOS 11 and later, the supervisor publishes one send right through a
temporary, on-demand launchd job in the current user's background domain.
The XPC listener is part of the same executable. Call
`mach_receipt::maybe_serve()` before normal startup if you use `Inbox`
directly. Brush's `maybe_dispatch()` already does this. A worker or helper
copies the send right and sends the CID directly to the supervisor.
Dropping the inbox removes the job and releases the rights. If the supervisor
exits unexpectedly, the listener exits when the kernel reports the lost
receive right. Building this crate on macOS requires Clang and the macOS SDK.

## Linux private build startup

The relay uses raw `clone3` to create namespace init and the payload with a
pidfd for each. Init and the relay both retain the harness image and never
exec. They use libc calls such as `waitpid` alongside raw syscalls. Each
disables dumpability and core dumps, installs the fallback network and
filesystem fences, and clears the effective, permitted and inheritable
capability sets. The capability bounding set is retained. Init zero-fills
its inherited argument bytes. Their original length can remain visible in
`/proc/1/cmdline`.

The relay completes its descriptor sweep before sending the startup report
and releasing the payload. The launcher validates the member handles before
acknowledging the release on the control socket. Release grants permission
to proceed toward exec. Entry into the intended image needs its own
witness. On failure the relay signals the payload through its pidfd and
reaps both members before confirming collection. If it cannot complete a
wait through either waitpid or the member pidfd, it withholds that proof. A hard error signaling a stopped payload starts namespace teardown
before the next wait. A private launch requires a waitable relay, so
preparation refuses a launcher with SIGCHLD ignored or SA_NOCLDWAIT set.

## Delegated control sockets

On Linux and macOS, `duplicate_control_socket(raw_fd)` duplicates an explicitly
delegated, connected Unix stream with `FD_CLOEXEC`, preserving the caller's
ownership of the original descriptor. It rejects standard streams, invalid
file descriptors, non-stream sockets, disconnected sockets and non-Unix sockets.
The standard-stream guard checks descriptor numbers, not identity: a descriptor
`>= 3` that aliases a standard stream is accepted if it otherwise passes
validation. The caller asserts that the number names a descriptor delegated to
it; a stale number duplicates whichever connected Unix stream currently holds
that number when duplication occurs.

Validation uses the owned duplicate to avoid descriptor reuse between validation
and ownership. The duplicate shares the original's open file description, so
shutdown, `set_nonblocking`, and socket-option changes through either descriptor
affect the other. Closing the duplicate alone does not close the original
descriptor. The caller must authenticate the peer and protocol and establish
the endpoint's authority; duplication does not confer authority or exempt a
socket from the confined-spawn descriptor guard.

## Bounded opens (`GrantedRoot`, agent-bridle#351/#354)

The crate also hosts the race-free bounded-open seam. Its invariant:

> **INV-BENEATH** — once authority over a directory has been resolved into a
> `GrantedRoot`, no later filesystem-namespace mutation (ancestor rename,
> ancestor replacement, a symlink planted anywhere on the old pathname, root
> deletion and recreation) can redirect an open performed through that handle
> to an object outside the subtree rooted at the directory object it holds.

The handle **is** the authority. A pathname becomes authority exactly once, at
`GrantedRoot::acquire`, and never again:

```rust
use agent_bridle_fdguard::GrantedRoot;

// Once, at authority-resolution time — hold this for the grant's lifetime.
let root = GrantedRoot::acquire(std::path::Path::new("/work/grant"))?;
// Record the OBJECT identity in the authority-bearing record, not the path.
let anchor = root.identity().to_bytes(); // (st_dev, st_ino), 16 bytes LE

// Every bounded open goes through the descriptor.
let f = root.open_read(std::path::Path::new("sub/in.txt"))?;
let mut out = root.open_write(std::path::Path::new("sub/out.txt"), false)?;
```

Also available: `GrantedRoot::from_owned_fd` (adopt an already-authoritative
directory descriptor — delegated, or received over a socket — with no pathname
involved at all), `as_fd`, `try_clone`, and `provenance` (the acquisition path,
kept as audit text only).

- **Acquisition** refuses every symlink component of the root path, ancestors
  included: `openat2(RESOLVE_NO_SYMLINKS)` on Linux, a per-component
  `O_NOFOLLOW | O_DIRECTORY` walk from `/` elsewhere. Plain `open(path,
  O_NOFOLLOW)` would guard only the final component and follow a swapped
  ancestor into the wrong root. Relative roots are refused (they resolve
  through the CWD — ambient authority).
- **Each open** is relative to the held descriptor:
  `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` on Linux, an `O_NOFOLLOW`
  component walk on other Unix. `..`, absolute, and NUL components are refused
  before any syscall.
- `is_resolution_refusal` classifies a kernel refusal (`ELOOP`, `EXDEV`,
  `EMLINK`, `ENOTDIR`) so callers report an authority denial rather than an
  I/O error.
- **Mount transitions**: a grant means the pathname subtree *including* nested
  mounts, so `RESOLVE_NO_XDEV` is deliberately not set — see the module docs
  for the theorem and its residual.

Part of the [agent-bridle](https://github.com/Gilamonster-Foundation/agent-bridle)
capability-enforcement line. License: Apache-2.0.
