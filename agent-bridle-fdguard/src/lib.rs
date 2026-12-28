//! Close *ambient* file descriptors on a confined spawn (agent-bridle#319).
//!
//! An already-open descriptor is itself an object capability. A confined child
//! must obtain resources only by inheriting the descriptors it was *delegated*
//! (its stdio), never by inheriting descriptors the parent happened to leave
//! open. `std::process::Command` relies on the platform CLOEXEC convention, but a
//! descriptor the parent opened with `CLOEXEC` cleared **is inherited** across
//! `exec` — a real capability leak (proven by
//! `agent-bridle-tool-shell/tests/real_spawn.rs::real_ambient_fd_is_not_inherited`).
//!
//! This crate is the single `unsafe`-permitting seam that lets
//! `agent-bridle-core` keep `#![forbid(unsafe_code)]` (ADR 0026, slice-1
//! decision): it installs an async-signal-safe `pre_exec` hook that marks every
//! descriptor `>= 3` **close-on-exec**, so the kernel closes them atomically at
//! `exec`, preserving stdio (`0`/`1`/`2`).
//!
//! Marking-then-exec — rather than closing the descriptors *immediately* in the
//! child — is deliberate: `std::process::Command` keeps its own `CLOEXEC` pipe
//! (also a descriptor `>= 3`) open across the `pre_exec → exec` window to report
//! an `exec` failure back to the parent. Closing that pipe early makes a failed
//! spawn (a missing or non-executable program) surface as a bogus `Ok` — the
//! child dies by `SIGABRT` and the parent reads the early EOF as success —
//! instead of the correct `io::Error`. Close-on-exec marking leaves the pipe to
//! close itself at `exec`, so exec failures are reported faithfully while
//! ambient descriptors still never reach the confined child. The `unsafe`
//! blocks are documented and encapsulated here, so callers invoke a **safe**
//! function.
//!
//! ## Platform scope
//!
//! - **Linux**: `close_range(2)` with `CLOSE_RANGE_CLOEXEC` (kernel >= 5.11) —
//!   one race-free syscall marks the whole range `[3, u32::MAX]`. No bound is
//!   involved, so nothing here is range-dependent.
//! - **macOS**: no `close_range` exists, so the pre-exec hook sweeps
//!   `fcntl(fd, F_SETFD, FD_CLOEXEC)` over `[3, bound)`. `fcntl` is
//!   async-signal-safe; the sweep allocates nothing. The exclusive `bound` is
//!   computed **in the parent** (where ordinary calls are allowed) and must
//!   provably cover every descriptor the forked child could inherit — the
//!   derivation and its proof obligations live on `sweep::plan_sweep_bound`.
//!   When no trustworthy bound within the sweepable cap can be established, the
//!   guard **refuses the confined spawn** instead of sweeping a truncated
//!   range: a cost cap is never silently promoted to a security boundary
//!   (agent-bridle#352).
//! - **Everywhere else** [`deny_inherited_fds`] is a no-op and the
//!   CLOEXEC-convention residual remains. On Windows the *confined* path does
//!   not go through `std::process::Command` at all: `agent-bridle-aclaunch`
//!   spawns with an explicit `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` of only the
//!   delegated handles, which is the Windows equivalent of this guard.
//!
//! ## Fail-closed
//!
//! For any confined spawn, every ambient descriptor that could survive `exec`
//! is either delegated stdio (fds `0`/`1`/`2`, intentionally inherited), marked
//! `FD_CLOEXEC` by the guard (closed atomically at `exec`), or the spawn is
//! refused. Concretely:
//!
//! - If the marking step fails at spawn time (`close_range` on Linux, any
//!   non-`EBADF` `fcntl` failure on macOS), the pre-exec hook returns an error,
//!   so `Command::spawn` fails and the child never runs.
//! - On macOS, if the parent cannot establish a trustworthy sweep bound, the
//!   installed hook refuses the spawn outright, reporting a distinct `errno`
//!   per reason: `ENOTSUP` (no trustworthy allocation ceiling — `getrlimit`
//!   failed or is `RLIM_INFINITY` *and* `kern.maxfilesperproc` is unreadable),
//!   `EIO` (the `/dev/fd` table could not be enumerated completely), `EMFILE`
//!   (the required range exceeds the sweepable cap `SWEEP_CAP` = 2^20). There
//!   is no silent-clamp path: an unsweepable descriptor universe means no
//!   confined child runs.
//!
//! ## Concurrency (macOS sweep)
//!
//! `fork` snapshots the descriptor table and the forked child is
//! single-threaded, so nothing races the sweep itself; the only question is
//! whether the bound captured in the parent still covers the child's table at
//! `fork` time.
//!
//! - Descriptors already open at capture time are covered by the `/dev/fd`
//!   enumeration leg (enumeration failure => refuse).
//! - Descriptors any thread creates between capture and `fork` — via `open`,
//!   `socket`, `pipe`, `dup`, `fcntl(F_DUPFD)`, `accept`, … — are allocated
//!   strictly below `min(RLIMIT_NOFILE.rlim_cur, kern.maxfilesperproc)` as it
//!   stands at creation time, and `dup2`/`F_DUPFD` reject a target at or above
//!   it (`EBADF`). That is exactly the captured `alloc_limit`, so every such
//!   descriptor is below the bound and gets swept. Concurrent creation is
//!   therefore **covered**, not merely narrow — proven natively by
//!   `tests/hostile_fds.rs::{concurrent_descriptor_creation_never_reaches_the_confined_child,
//!   the_kernel_refuses_a_descriptor_at_or_above_the_derived_ceiling}`.
//! - A thread *clearing* `FD_CLOEXEC` on an existing descriptor concurrently
//!   changes nothing: the sweep marks every in-range descriptor unconditionally
//!   after `fork`, when no other thread exists in the child.
//! - **Named residual (macos-rlimit-raise-race).** A thread that *raises*
//!   `rlim_cur` after the bound is captured and then places a descriptor above
//!   the captured bound, all before `fork`, escapes the sweep. It has two
//!   regimes: when `rlim_cur >= kern.maxfilesperproc` the bound *is*
//!   `maxfilesperproc`, a system-wide ceiling unprivileged code cannot raise,
//!   so the race is **closed** (the reference machine, macOS 26.5.2/arm64, is
//!   in this regime: `rlim_cur` = 1048576, `maxfilesperproc` = 61440). When
//!   `rlim_cur < maxfilesperproc` (the stock macOS `ulimit -n 256`) the race is
//!   open in principle. Deliberately not bought off by sweeping to
//!   `maxfilesperproc` unconditionally: that costs ~240x more `fcntl` calls per
//!   spawn on the stock configuration to defend against a thread *inside the
//!   trusted parent*, which could equally spawn its own unguarded child.
//!   agent-bridle itself never calls `setrlimit` (grep-verified) and every
//!   in-repo call site installs the guard immediately before `spawn`.
//!
//! ## Why a sweep and not `POSIX_SPAWN_CLOEXEC_DEFAULT`
//!
//! Apple's `POSIX_SPAWN_CLOEXEC_DEFAULT` (`<spawn.h>`, 0x4000) closes every
//! descriptor not named by an explicit file action, in the kernel, as part of
//! the spawn. It was measured on the reference machine to work as documented:
//! range-independent (a descriptor at 61439 is closed), immune to a concurrent
//! thread opening descriptors during the spawn, and it closes stdio too unless
//! explicit `dup2` file actions name it. It is strictly the better primitive
//! for this property, and it is **not adopted here** for a structural reason,
//! not a doubt about the mechanism:
//!
//! - `std::process::Command` exposes no `posix_spawnattr` seam, so the flag
//!   cannot be requested through std at all; and installing anything via
//!   `pre_exec` forces std onto its `fork`/`exec` path regardless. Adopting the
//!   primitive means calling `posix_spawn` directly and giving up
//!   `std::process::Child`, i.e. replacing the macOS spawn path used by
//!   `ConfinedCommand`, `OsSpawner` and the carried-coreutils dispatch —
//!   including a separate exec-failure reporting path (`posix_spawn` returns
//!   the error itself rather than through std's `CLOEXEC` status pipe) and
//!   explicit stdio file actions, or the child silently loses stdout/stderr.
//! - The blast radius is wider than the three spawn sites: `std::process` also
//!   carries the timeout/reap semantics the confined path depends on (the
//!   kill-the-process-group behaviour covered by agent-bridle#269 / AB-006) and
//!   the trusted-worker control channel that rides in as the child's stdin.
//!   Those come back into scope the moment `Child` is hand-rolled.
//! - That is an architectural slice, not a mechanism swap, and it is tracked as
//!   **agent-bridle#358**. This crate's contract (a safe function that takes a
//!   `&mut Command`) is what the three confined-spawn sites are built on today.
//!
//! The sweep is what ships, so the concurrency answer above is the one this
//! crate stands behind; the primitive would replace it with a kernel-side
//! guarantee and delete the bound question entirely — dissolving the
//! `macos-rlimit-raise-race` residual rather than mitigating it, since it
//! consults no bound at all (agent-bridle#358).

/// Install a pre-exec step that marks every inherited descriptor `>= 3`
/// close-on-exec, so the kernel closes them at `exec` in the child while
/// preserving stdio.
///
/// Safe to call: the installed closure invokes only `close_range`, which is
/// async-signal-safe, so this satisfies [`CommandExt::pre_exec`]'s contract on
/// the caller's behalf. See the crate docs for platform scope and fail-closed
/// behavior.
///
/// [`CommandExt::pre_exec`]: std::os::unix::process::CommandExt::pre_exec
#[cfg(target_os = "linux")]
pub fn deny_inherited_fds(cmd: &mut std::process::Command) {
    use std::os::unix::process::CommandExt;

    // SAFETY: the closure runs in the forked child after `fork` and before
    // `exec`. It calls only `close_range` — an async-signal-safe syscall — and
    // `io::Error::last_os_error` (a `read` of `errno`, itself async-signal-safe);
    // it allocates nothing, takes no locks, and returns promptly, satisfying
    // `pre_exec`'s async-signal-safety contract. Rust's `Command` performs its
    // stdio `dup2` onto fds 0/1/2 *before* running pre-exec hooks, so the range
    // `[3, U32::MAX]` covers only ambient descriptors and never the child's
    // delegated stdio. `CLOSE_RANGE_CLOEXEC` marks that range close-on-exec rather
    // than closing it immediately, so std's own `CLOEXEC` exec-status pipe (also a
    // descriptor `>= 3`) survives to report an `exec` failure; every marked fd
    // still closes atomically at `exec`, so the confined child never inherits one.
    unsafe {
        cmd.pre_exec(|| {
            // close_range(first=3, last=U32::MAX, CLOSE_RANGE_CLOEXEC): mark every
            // fd >= 3 close-on-exec; the kernel closes them atomically at `exec`.
            // Raw syscall, not `libc::close_range`: the libc crate has no wrapper
            // on musl, and `syscall(2)` is identical everywhere else. On a kernel
            // < 5.11 it returns -1/ENOSYS (or EINVAL for the flag) and the spawn
            // is refused — fail-closed, unchanged.
            const CLOSE_RANGE_CLOEXEC: libc::c_uint = 1 << 2;
            let rc = libc::syscall(
                libc::SYS_close_range,
                3 as libc::c_uint,
                libc::c_uint::MAX,
                CLOSE_RANGE_CLOEXEC,
            );
            if rc != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

/// Install a pre-exec step that marks every inherited descriptor `>= 3`
/// close-on-exec, so the kernel closes them at `exec` in the child while
/// preserving stdio — **or**, when the descriptor universe cannot be proven
/// sweepable, a step that refuses the spawn.
///
/// Safe to call: the installed closure invokes only `fcntl` (or, for a refusal,
/// nothing but an `errno` copy), which is async-signal-safe, so this satisfies
/// [`CommandExt::pre_exec`]'s contract on the caller's behalf.
///
/// The sweep bound is planned in the parent by `sweep::plan_sweep_bound`; see
/// the crate docs for the derivation, the concurrency argument, and the
/// refusal `errno`s (`ENOTSUP` / `EIO` / `EMFILE`).
///
/// [`CommandExt::pre_exec`]: std::os::unix::process::CommandExt::pre_exec
#[cfg(target_os = "macos")]
pub fn deny_inherited_fds(cmd: &mut std::process::Command) {
    // Planned in the PARENT: the child-side sweep must not call anything that
    // is not async-signal-safe (`getrlimit`, `sysctlbyname` and `readdir` are
    // not on that list). A bound that cannot be justified refuses the spawn
    // rather than sweeping a truncated range (agent-bridle#352).
    sweep::install(cmd, sweep::plan());
}

/// Parent-side sweep planning (macOS enforcement leg; also compiled under
/// `cfg(test)` on Linux so its fail-closed decision table is exercised there).
#[cfg(any(target_os = "macos", all(test, target_os = "linux")))]
mod sweep;

#[cfg(unix)]
mod beneath;
#[cfg(unix)]
pub use beneath::{is_resolution_refusal, GrantedRoot, RootIdentity};

#[cfg(target_os = "macos")]
pub mod mach_receipt;
#[cfg(target_os = "macos")]
mod socket_info;
#[cfg(target_os = "macos")]
pub use socket_info::{socket_send_capacity, SocketSendCapacity};

/// No-op on platforms without an enforcement leg: the CLOEXEC-convention
/// residual remains there (see the crate docs — on Windows the confined path
/// spawns via `agent-bridle-aclaunch`'s explicit handle allowlist instead).
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn deny_inherited_fds(_cmd: &mut std::process::Command) {}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use std::process::{Command, Stdio};

    // Ambient-descriptor closure is proven in `tests/hostile_fds.rs` (file,
    // socket, pipe, `dup`, a descriptor at the top of the table, concurrent
    // creation, delegated stdio) and, for the sweep bound itself, in
    // `sweep::tests`. Those probes ask the CHILD'S OWN descriptor table via
    // `fcntl`; the shell-redirection probes that used to live here were unsound
    // on Darwin — see the module docs of `tests/hostile_fds.rs`.

    /// A confined spawn of a MISSING program must still report the failure as
    /// `io::ErrorKind::NotFound`, never a bogus `Ok`. Regression for the
    /// mark-don't-close choice on BOTH legs: closing fds `>= 3` *immediately*
    /// also closes std's own `CLOEXEC` exec-status pipe, so a failed `exec`
    /// cannot be reported — `spawn` returns `Ok` with a child killed by
    /// `SIGABRT`. Close-on-exec marking leaves that pipe to close at `exec`, so
    /// the error surfaces correctly. This test FAILS on an immediate-close
    /// variant and PASSES with close-on-exec marking.
    #[test]
    fn deny_inherited_fds_reports_a_missing_program_as_not_found() {
        let mut cmd = Command::new("/nonexistent/agent-bridle-fdguard-missing-xyzzy");
        cmd.stdout(Stdio::null()).stderr(Stdio::null());
        super::deny_inherited_fds(&mut cmd);
        let err = cmd
            .spawn()
            .expect_err("spawning a missing program must fail, not succeed");
        assert_eq!(
            err.kind(),
            std::io::ErrorKind::NotFound,
            "a missing confined program must surface as NotFound, not a bogus spawn success"
        );
    }
}

/// Duplicate an explicitly delegated Unix stream descriptor with close-on-exec.
///
/// This does not take ownership of `source`, open a path, or authenticate its
/// peer. The caller must authenticate its protocol and scope before using it.
/// The caller asserts that `source` names a descriptor delegated to it: a stale
/// number duplicates whichever connected Unix stream holds that number when
/// duplication occurs. The number check rejects negative descriptors and 0–2;
/// a descriptor >= 3 that aliases a standard stream is accepted if it otherwise
/// passes validation. This checks descriptor numbers, not stream identity.
///
/// Validation occurs on the duplicate so descriptor reuse cannot change the
/// resource between validation and ownership. The duplicate shares the original's
/// open file description: shutdown, `set_nonblocking`, and socket-option changes
/// through either descriptor affect the other. Closing the duplicate alone does
/// not close the original descriptor.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn duplicate_control_socket(
    source: std::os::fd::RawFd,
) -> std::io::Result<std::os::unix::net::UnixStream> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    if source < 3 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "a delegated control endpoint must not replace standard streams",
        ));
    }
    // SAFETY: fcntl accepts any integer descriptor and returns either a new,
    // exclusively owned descriptor or -1. We do not dereference caller memory
    // or assume that source remains open across the call.
    let duplicated = unsafe { libc::fcntl(source, libc::F_DUPFD_CLOEXEC, 3) };
    if duplicated < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: successful F_DUPFD_CLOEXEC returned this new owned descriptor.
    let owned = unsafe { OwnedFd::from_raw_fd(duplicated) };
    let mut kind: libc::c_int = 0;
    let mut size = std::mem::size_of_val(&kind) as libc::socklen_t;
    // SAFETY: both pointers refer to valid writable locals of the stated sizes;
    // owned remains live for the complete call.
    let result = unsafe {
        libc::getsockopt(
            owned.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&mut kind as *mut libc::c_int).cast(),
            &mut size,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if kind != libc::SOCK_STREAM || size as usize != std::mem::size_of_val(&kind) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "delegated control endpoint is not a stream socket",
        ));
    }
    let socket = std::os::unix::net::UnixStream::from(owned);
    // std validates the socket address family and requires a connected peer.
    socket.peer_addr()?;
    Ok(socket)
}

/// One message from [`receive_message`].
///
/// ```
/// use agent_bridle_fdguard::ReceivedMessage;
///
/// let empty = ReceivedMessage { len: 0, rights: Vec::new(), credentials: None };
/// assert_eq!(empty.len, 0);
/// ```
#[cfg(target_os = "linux")]
pub type ReceivedMessage = ReceivedMessageWithCredentials<(i32, u32)>;

/// Received bytes and owned rights, with the credentials decoded for this API.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct ReceivedMessageWithCredentials<C> {
    /// The bytes received: 0 at end of stream.
    pub len: usize,
    /// Every right that came with the message, owned and close-on-exec.
    pub rights: Vec<std::os::fd::OwnedFd>,
    /// Kernel sender credentials, present only when the
    /// socket has `SO_PASSCRED` on. The pid is 0 for a sender outside the
    /// receiver's PID namespace, and at end of stream. The uid is as the
    /// receiver's user namespace sees it.
    pub credentials: Option<C>,
}

/// `SCM_PIDFD` from the kernel's `include/linux/socket.h`, which libc lacks.
#[cfg(target_os = "linux")]
const SCM_PIDFD: libc::c_int = 0x04;

/// Receive one message on a Unix socket, with its rights and the kernel's
/// record of its sender.
///
/// The kernel attaches the sender only when the socket has `SO_PASSCRED` on;
/// this function changes no socket option. The pid stays a raw `pid_t` because
/// the kernel reports 0 for a sender outside the receiver's PID namespace, and
/// at end of stream. rustix's `UCred` cannot hold 0 (rustix#1698), so it is
/// not used here.
///
/// Truncated, malformed or unknown ancillary data, and a second credentials
/// record, are refused with `InvalidData`, but only after every received
/// descriptor is owned, so a refused message leaks none. That includes the
/// pidfd a socket with `SO_PASSPIDFD` on receives, which is refused. `EINTR`
/// is retried. This does not authenticate the sender or decide what a right
/// is for: the caller's protocol does.
#[cfg(target_os = "linux")]
pub fn receive_message(
    channel: std::os::fd::BorrowedFd<'_>,
    bytes: &mut [u8],
) -> std::io::Result<ReceivedMessage> {
    let message = receive_message_with_credentials(channel, bytes, false)?;
    Ok(ReceivedMessage {
        len: message.len,
        rights: message.rights,
        credentials: message.credentials.map(|(pid, uid, _)| (pid, uid)),
    })
}

/// Receive one fragment with the full kernel (PID, UID, GID) credentials.
/// With `nonblocking` the call uses MSG_DONTWAIT and returns EINTR and
/// EAGAIN to its caller, leaving all shared socket options intact.
#[cfg(target_os = "linux")]
pub fn receive_message_with_credentials(
    channel: std::os::fd::BorrowedFd<'_>,
    bytes: &mut [u8],
    nonblocking: bool,
) -> std::io::Result<ReceivedMessageWithCredentials<(i32, u32, u32)>> {
    let flags = if nonblocking { libc::MSG_DONTWAIT } else { 0 };
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    // Linux allows at most 253 rights per message. This aligned buffer exceeds
    // the full rights record plus credentials on both 32- and 64-bit ABIs.
    let mut control = [0usize; 512];
    let mut vector = libc::iovec {
        iov_base: bytes.as_mut_ptr().cast(),
        iov_len: bytes.len(),
    };
    // SAFETY: msghdr is a plain kernel ABI record; every pointer/length below
    // refers to live writable storage for the complete recvmsg call.
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut vector;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    let received = loop {
        message.msg_controllen = std::mem::size_of_val(&control) as _;
        // SAFETY: the borrowed socket stays live and both buffers have their
        // stated lengths. The kernel creates fresh owned descriptors, atomically
        // CLOEXEC. A call that fails receives nothing, so it can be repeated.
        let received = unsafe {
            libc::recvmsg(
                channel.as_raw_fd(),
                &mut message,
                libc::MSG_CMSG_CLOEXEC | flags,
            )
        };
        if received >= 0 {
            break received as usize;
        }
        let error = std::io::Error::last_os_error();
        if flags != 0 || error.kind() != std::io::ErrorKind::Interrupted {
            return Err(error);
        }
    };
    let mut rights = Vec::new();
    let mut sender = None;
    let mut invalid = message.msg_flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC) != 0;
    // SAFETY: libc's cursor helpers operate on the kernel-filled control area.
    // Before reading any payload, validate the complete header's byte extent.
    let mut header = unsafe { libc::CMSG_FIRSTHDR(&message) };
    while !header.is_null() {
        let item = unsafe { &*header };
        let prefix = unsafe { libc::CMSG_LEN(0) } as usize;
        let start = header as usize - control.as_ptr() as usize;
        let length = item.cmsg_len as usize;
        if length < prefix
            || start
                .checked_add(length)
                .is_none_or(|end| end > message.msg_controllen as usize)
        {
            invalid = true;
            break;
        }
        let payload_len = length - prefix;
        match (item.cmsg_level, item.cmsg_type) {
            // A pidfd is owned like a right, so the refusal closes it.
            (libc::SOL_SOCKET, libc::SCM_RIGHTS | SCM_PIDFD) => {
                let width = std::mem::size_of::<libc::c_int>();
                invalid |= item.cmsg_type == SCM_PIDFD || !payload_len.is_multiple_of(width);
                for index in 0..payload_len / width {
                    // SAFETY: extent checked above. Kernel SCM_RIGHTS and
                    // SCM_PIDFD payloads hold fresh descriptor numbers, each
                    // installed once (a negative one is an error, not a fd).
                    let fd = unsafe {
                        libc::CMSG_DATA(header)
                            .cast::<libc::c_int>()
                            .add(index)
                            .read_unaligned()
                    };
                    if fd < 0 {
                        invalid = true;
                    } else {
                        rights.push(unsafe { OwnedFd::from_raw_fd(fd) });
                    }
                }
            }
            (libc::SOL_SOCKET, libc::SCM_CREDENTIALS) => {
                if sender.is_some() || payload_len != std::mem::size_of::<libc::ucred>() {
                    invalid = true;
                } else {
                    // SAFETY: extent checked above. ucred is plain integers, so
                    // an unaligned read of any value, pid 0 included, is sound.
                    let ucred = unsafe {
                        libc::CMSG_DATA(header)
                            .cast::<libc::ucred>()
                            .read_unaligned()
                    };
                    sender = Some((ucred.pid, ucred.uid, ucred.gid));
                }
            }
            _ => invalid = true,
        }
        // Keep draining even after refusal so every installed right is owned.
        header = unsafe { libc::CMSG_NXTHDR(&message, header) };
    }
    if invalid {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid socket ancillary data",
        ));
    }
    Ok(ReceivedMessageWithCredentials {
        len: received,
        rights,
        credentials: sender,
    })
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod delegated_control_tests {
    use super::duplicate_control_socket;
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;

    #[test]
    fn duplicate_control_preserves_original_and_sets_cloexec() {
        let (original, mut peer) = UnixStream::pair().unwrap();
        let mut duplicate = duplicate_control_socket(original.as_raw_fd()).unwrap();
        // SAFETY: duplicate remains live, F_GETFD has no pointer arguments.
        let flags = unsafe { libc::fcntl(duplicate.as_raw_fd(), libc::F_GETFD) };
        assert!(flags >= 0 && flags & libc::FD_CLOEXEC != 0);
        duplicate.write_all(b"a").unwrap();
        let mut byte = [0];
        peer.read_exact(&mut byte).unwrap();
        assert_eq!(byte, *b"a");
        drop(duplicate);
        (&original).write_all(b"b").unwrap();
        peer.read_exact(&mut byte).unwrap();
        assert_eq!(byte, *b"b");
    }

    #[test]
    fn duplicate_control_shutdown_affects_original() {
        let (mut original, mut peer) = UnixStream::pair().unwrap();
        let duplicate = duplicate_control_socket(original.as_raw_fd()).unwrap();
        duplicate.shutdown(std::net::Shutdown::Both).unwrap();

        let error = original.write_all(b"x").unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
        peer.set_read_timeout(Some(std::time::Duration::from_secs(1)))
            .unwrap();
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);
    }

    #[test]
    fn duplicate_control_rejects_files_and_standard_streams() {
        let file = std::fs::File::open("/dev/null").unwrap();
        assert!(duplicate_control_socket(file.as_raw_fd()).is_err());
        for fd in [-1, 0, 1, 2] {
            let error = duplicate_control_socket(fd).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput, "fd {fd}");
            assert_eq!(
                error.to_string(),
                "a delegated control endpoint must not replace standard streams",
                "fd {fd}"
            );
        }
        assert!(duplicate_control_socket(i32::MAX).is_err());
        // Validation failed after duplication; the original remains owned.
        assert!(file.metadata().is_ok());
    }

    #[test]
    fn duplicate_control_rejects_disconnected_and_non_unix_streams() {
        use std::net::{TcpListener, TcpStream};
        use std::os::fd::{FromRawFd, OwnedFd};
        use std::os::unix::net::UnixDatagram;

        // SAFETY: socket has no pointer arguments and returns a new descriptor.
        let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
        assert!(fd >= 0);
        // SAFETY: the successful socket call returned this owned descriptor.
        let disconnected = unsafe { OwnedFd::from_raw_fd(fd) };
        assert!(duplicate_control_socket(disconnected.as_raw_fd()).is_err());

        let (datagram, _peer) = UnixDatagram::pair().unwrap();
        assert!(duplicate_control_socket(datagram.as_raw_fd()).is_err());
        assert!(datagram.peer_addr().is_ok());

        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (_peer, _) = listener.accept().unwrap();
        assert!(duplicate_control_socket(stream.as_raw_fd()).is_err());
        assert!(stream.peer_addr().is_ok());
    }
}

/// `receive_message` on kernel-made messages: rights arrive owned and
/// close-on-exec, the sender's credentials come back raw, and truncated or
/// unknown ancillary data is refused after every received descriptor is owned,
/// so none leaks.
#[cfg(all(test, target_os = "linux"))]
mod receive_message_tests {
    use super::receive_message;
    use std::io::{ErrorKind, Write};
    use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::net::{UnixDatagram, UnixStream};

    /// Send `bytes` with `fds` as one SCM_RIGHTS message.
    fn send_rights(socket: &impl AsRawFd, bytes: &[u8], fds: &[RawFd]) {
        let mut control = [0usize; 64];
        let payload = std::mem::size_of_val(fds) as u32;
        let mut vector = libc::iovec {
            iov_base: bytes.as_ptr().cast_mut().cast(),
            iov_len: bytes.len(),
        };
        // SAFETY: msghdr is a plain kernel ABI record; it points at live
        // buffers, and sendmsg only reads through them.
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        message.msg_iov = &mut vector;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        // SAFETY: CMSG_SPACE and CMSG_LEN are pure size computations, and the
        // control buffer holds one header with `payload` bytes of data.
        unsafe {
            message.msg_controllen = libc::CMSG_SPACE(payload) as _;
            let header = libc::CMSG_FIRSTHDR(&message);
            (*header).cmsg_level = libc::SOL_SOCKET;
            (*header).cmsg_type = libc::SCM_RIGHTS;
            (*header).cmsg_len = libc::CMSG_LEN(payload) as _;
            std::ptr::copy_nonoverlapping(fds.as_ptr(), libc::CMSG_DATA(header).cast(), fds.len());
        }
        // SAFETY: the socket is live for the call.
        let sent = unsafe { libc::sendmsg(socket.as_raw_fd(), &message, 0) };
        assert_eq!(
            sent,
            bytes.len() as isize,
            "{}",
            std::io::Error::last_os_error()
        );
    }

    fn enable(socket: &impl AsRawFd, option: libc::c_int) -> std::io::Result<()> {
        let on: libc::c_int = 1;
        // SAFETY: the option value is a live c_int of the stated size.
        let result = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                option,
                (&on as *const libc::c_int).cast(),
                std::mem::size_of_val(&on) as libc::socklen_t,
            )
        };
        if result == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }

    #[test]
    fn rights_arrive_owned_and_close_on_exec() {
        let (sender, receiver) = UnixStream::pair().unwrap();
        let (first, _first_writer) = std::io::pipe().unwrap();
        let (second, _second_writer) = std::io::pipe().unwrap();
        send_rights(&sender, b"x", &[first.as_raw_fd(), second.as_raw_fd()]);
        let mut bytes = [0u8; 4];
        let message = receive_message(receiver.as_fd(), &mut bytes).unwrap();
        assert_eq!((message.len, bytes[0]), (1, b'x'));
        assert_eq!((message.rights.len(), message.credentials), (2, None));
        for fd in &message.rights {
            // SAFETY: F_GETFD on a live descriptor has no pointer arguments.
            let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
            assert!(flags >= 0 && flags & libc::FD_CLOEXEC != 0);
        }
    }

    #[test]
    fn credentials_name_the_sender() {
        let (sender, receiver) = UnixStream::pair().unwrap();
        enable(&receiver, libc::SO_PASSCRED).unwrap();
        let (reader, _writer) = std::io::pipe().unwrap();
        send_rights(&sender, b"x", &[reader.as_raw_fd()]);
        let mut bytes = [0u8; 4];
        let message = receive_message(receiver.as_fd(), &mut bytes).unwrap();
        // SAFETY: getuid takes no arguments and cannot fail.
        let uid = unsafe { libc::getuid() };
        let own = (std::process::id() as i32, uid);
        assert_eq!(
            (message.len, message.rights.len(), message.credentials),
            (1, 1, Some(own))
        );
        // At end of stream the kernel attaches credentials with pid 0.
        drop(sender);
        let message = receive_message(receiver.as_fd(), &mut bytes).unwrap();
        assert_eq!((message.len, message.rights.len()), (0, 0));
        assert_eq!(message.credentials.map(|(pid, _)| pid), Some(0));
    }

    /// The descriptors in this process that are pidfds for process `pid`.
    fn pidfds_for(pid: u32) -> Vec<RawFd> {
        let line = format!("Pid:\t{pid}");
        let mut fds: Vec<RawFd> = std::fs::read_dir("/proc/self/fdinfo")
            .unwrap()
            .filter_map(|entry| {
                let entry = entry.ok()?;
                let fd = entry.file_name().to_str()?.parse().ok()?;
                let info = std::fs::read_to_string(entry.path()).ok()?;
                info.lines().any(|field| field == line).then_some(fd)
            })
            .collect();
        fds.sort_unstable();
        fds
    }

    /// With `SO_PASSPIDFD` on, the kernel attaches to each message a pidfd for
    /// its sender (`SCM_PIDFD`). The message is refused and the pidfd closed.
    /// A kernel before 6.5 rejects the option, and the test skips.
    #[test]
    fn a_pidfd_is_refused_and_closed() {
        let (sender, receiver) = UnixStream::pair().unwrap();
        if let Err(error) = enable(&receiver, libc::SO_PASSPIDFD) {
            assert_eq!(error.raw_os_error(), Some(libc::ENOPROTOOPT), "{error}");
            eprintln!("skipping: this kernel has no SO_PASSPIDFD");
            return;
        }
        let own = std::process::id();
        // Positive control: the probe finds a pidfd for this process.
        // SAFETY: pidfd_open takes a pid and flags and returns a new descriptor.
        let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, own as libc::pid_t, 0) };
        assert!(pidfd >= 0, "{}", std::io::Error::last_os_error());
        // SAFETY: pidfd_open just returned this descriptor, owned only here.
        let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd as RawFd) };
        assert_eq!(pidfds_for(own), [pidfd.as_raw_fd()]);
        drop(pidfd);
        (&sender).write_all(b"x").unwrap();
        let error = receive_message(receiver.as_fd(), &mut [0u8; 4]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData, "{error}");
        assert_eq!(pidfds_for(own), Vec::<RawFd>::new(), "the pidfd leaked");
    }

    /// Sends a pipe's only read end, refuses the message, and shows the right
    /// was closed: the writer is then the only descriptor in this process
    /// that refers to the pipe. (A write's EPIPE cannot show this: another
    /// test's fork holds a copy of every descriptor until its child execs.)
    fn assert_refused_and_closed(sender: &UnixDatagram, receiver: &UnixDatagram, buffer: usize) {
        let (reader, writer) = std::io::pipe().unwrap();
        send_rights(sender, b"12345678", &[reader.as_raw_fd()]);
        drop(reader);
        let mut bytes = vec![0u8; buffer];
        let error = receive_message(receiver.as_fd(), &mut bytes).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData, "{error}");
        assert_eq!(pipe_holders(&writer), [writer.as_raw_fd()]);
    }

    /// The descriptors in this process that refer to the pipe `end` is part of.
    fn pipe_holders(end: &impl AsRawFd) -> Vec<RawFd> {
        let pipe = std::fs::read_link(format!("/proc/self/fd/{}", end.as_raw_fd())).unwrap();
        let mut holders: Vec<RawFd> = std::fs::read_dir("/proc/self/fd")
            .unwrap()
            .filter_map(|entry| {
                let entry = entry.ok()?;
                let fd = entry.file_name().to_str()?.parse().ok()?;
                (std::fs::read_link(entry.path()).ok()? == pipe).then_some(fd)
            })
            .collect();
        holders.sort_unstable();
        holders
    }

    #[test]
    fn truncated_data_is_refused_and_its_rights_closed() {
        let (sender, receiver) = UnixDatagram::pair().unwrap();
        assert_refused_and_closed(&sender, &receiver, 4);
    }

    #[test]
    fn unknown_ancillary_data_is_refused_and_its_rights_closed() {
        let (sender, receiver) = UnixDatagram::pair().unwrap();
        enable(&receiver, libc::SO_TIMESTAMP).unwrap();
        assert_refused_and_closed(&sender, &receiver, 16);
    }

    /// At its descriptor limit a receiver installs fewer rights than were
    /// sent, and the kernel sets MSG_CTRUNC: the message is refused and the
    /// right it did install is closed. The limit is the whole process's, so
    /// this runs in a re-executed child.
    #[test]
    fn rights_cut_short_by_the_descriptor_limit_are_refused_and_closed() {
        const CHILD: &str = "BRIDLE_FDGUARD_CTRUNC_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "receive_message_tests::rights_cut_short_by_the_descriptor_limit_are_refused_and_closed",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("test result: ok. 1 passed;"),
                "the child check failed or did not run:\n{stdout}{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let (sender, receiver) = UnixDatagram::pair().unwrap();
        let (reader, writer) = std::io::pipe().unwrap();
        send_rights(&sender, b"x", &[reader.as_raw_fd(), reader.as_raw_fd()]);
        drop(reader);
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: getrlimit and setrlimit only read and write this local.
        unsafe {
            assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit), 0);
            limit.rlim_cur = limit.rlim_max.min(64);
            assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &limit), 0);
        }
        // Fill every descriptor slot under the limit, then free exactly one.
        let mut fillers = Vec::new();
        while let Ok(file) = std::fs::File::open("/dev/null") {
            fillers.push(file);
        }
        fillers.pop();
        let error = receive_message(receiver.as_fd(), &mut [0u8; 4]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData, "{error}");
        assert_eq!(pipe_holders(&writer), [writer.as_raw_fd()]);
    }
}
// Build-only namespace setup must precede Landlock, in the single-threaded
// fork child. Keep its raw syscalls in the existing unsafe boundary.
#[cfg(target_os = "linux")]
pub mod build_isolation;

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod isolated;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub use isolated::confine_single_process;
