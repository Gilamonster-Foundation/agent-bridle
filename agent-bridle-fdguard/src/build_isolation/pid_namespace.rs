//! The private PID namespace's relay, init and payload, and its `/proc`: the
//! last private-mode steps of the pre-exec hook.
//!
//! After fork everything here uses raw syscalls, stack storage and values
//! prepared before fork: no allocation, locks or Rust stdio.

use super::{check, grant_private_mount, restrict, Fences};
use std::ffi::CStr;
use std::io;
use std::ops::Range;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

/// The first 8 bytes of the startup report. The init and payload pids follow
/// as native-endian `u32`s, and the record carries a pidfd for each.
pub const STARTUP_REPORT_TAG: &[u8; 8] = b"ABPID1\0\0";

const PROC_OPTIONS: &CStr = c"subset=pid";
const PROC_FLAGS: libc::c_ulong =
    libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;

/// A close-on-exec SEQPACKET pair for the startup report, `(receiver,
/// sender)`. The receiver asks for each sender's kernel credentials here,
/// before any child exists.
pub(super) fn report_channel() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut pair = [-1; 2];
    // SAFETY: valid storage for the two descriptors.
    check(unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            pair.as_mut_ptr(),
        )
    })?;
    // SAFETY: the kernel just returned both descriptors; nothing else owns them.
    let (receiver, sender) =
        unsafe { (OwnedFd::from_raw_fd(pair[0]), OwnedFd::from_raw_fd(pair[1])) };
    let enabled: libc::c_int = 1;
    // SAFETY: a live int of the size passed.
    check(unsafe {
        libc::setsockopt(
            receiver.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PASSCRED,
            (&enabled as *const libc::c_int).cast(),
            std::mem::size_of_val(&enabled) as libc::socklen_t,
        )
    })?;
    Ok((receiver, sender))
}

/// The kernel's addresses of this process's argv, from its `/proc/self/stat`.
/// `comm` (field 2) can contain spaces and ')': the numeric fields follow its
/// last ')'. arg_start and arg_end are fields 48 and 49.
pub(super) fn argv_range(stat: &str) -> Option<Range<usize>> {
    let mut fields = stat.rsplit_once(')')?.1.split_ascii_whitespace();
    let start = fields.nth(45)?.parse::<usize>().ok()?;
    let end = fields.next()?.parse::<usize>().ok()?;
    (start != 0 && end > start && end - start <= isize::MAX as usize).then_some(start..end)
}

fn proc_access(access: u64) -> u64 {
    use linux_raw_sys::landlock::{LANDLOCK_ACCESS_FS_READ_DIR, LANDLOCK_ACCESS_FS_READ_FILE};
    access & u64::from(LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR)
}

/// Mount a read-only procfs of this PID namespace over `/proc`, and grant the
/// ruleset read access to it alone.
pub(super) fn private_proc(ruleset: i32, access: u64) -> io::Result<()> {
    // SAFETY: only the payload calls this, in its own mount and PID namespaces,
    // before either fence. Static C strings; no allocation or host mount change.
    check(unsafe {
        libc::mount(
            c"proc".as_ptr(),
            c"/proc".as_ptr(),
            c"proc".as_ptr(),
            PROC_FLAGS,
            PROC_OPTIONS.as_ptr().cast(),
        )
    })?;
    let read = proc_access(access);
    if read != 0 {
        // Opened after the mount: this rule binds only the new procfs.
        grant_private_mount(ruleset, read, c"/proc")?;
    }
    Ok(())
}

/// `struct clone_args` for `clone3(2)`. `SYS_clone` orders its arguments
/// differently per architecture, and `libc::fork` runs atfork handlers.
#[repr(C)]
#[derive(Default)]
struct CloneArgs {
    flags: u64,
    pidfd: u64,
    child_tid: u64,
    parent_tid: u64,
    exit_signal: u64,
    stack: u64,
    stack_size: u64,
    tls: u64,
    set_tid: u64,
    set_tid_size: u64,
    cgroup: u64,
}

impl CloneArgs {
    /// A plain fork: a copy-on-write child on the same stack, reaped by SIGCHLD.
    fn fork() -> Self {
        Self {
            exit_signal: libc::SIGCHLD as u64,
            ..Self::default()
        }
    }
}

/// What the relay does with the payload's wait status.
#[derive(Debug, PartialEq, Eq)]
enum Mirror {
    Exit(i32),
    Signal(i32),
    /// The payload stopped. Without `WUNTRACED` only a ptrace stop is reported,
    /// which means the payload made the relay its tracer: end it.
    KillTraced,
}

fn mirror(status: i32) -> Mirror {
    if libc::WIFEXITED(status) {
        Mirror::Exit(libc::WEXITSTATUS(status))
    } else if libc::WIFSIGNALED(status) {
        Mirror::Signal(libc::WTERMSIG(status))
    } else {
        Mirror::KillTraced
    }
}

/// Both sides continue from here, the child with a pidfd of -1 and the
/// parent with the child's. Only for the single-threaded fork child: the new
/// process must keep to raw syscalls until it execs or exits.
unsafe fn fork_raw(pidfd: &mut i32) -> io::Result<libc::pid_t> {
    let mut args = CloneArgs::fork();
    args.flags = libc::CLONE_PIDFD as u64;
    args.pidfd = (pidfd as *mut i32) as u64;
    // SAFETY: a live, correctly sized argument block. No CLONE_VM: the child
    // has its own copy of this stack.
    let pid = unsafe { libc::syscall(libc::SYS_clone3, &args, std::mem::size_of::<CloneArgs>()) };
    check(pid as i32)?;
    Ok(pid as libc::pid_t)
}

/// Enter the private PID namespace. Returns `Ok` only in the payload, PID 2
/// with no visible parent; the calling process becomes the relay and never
/// returns. An `Err` before the payload exists returns in the calling process
/// with no init left; one in the payload ends the build through the relay.
/// `fallback` hardens the relay and init; `report` is the startup report's
/// sender and `argv` the bytes init clears in its copy of this image.
pub(super) fn private_pids(
    fallback: &Fences,
    report: i32,
    argv: &Range<usize>,
    shutdown: Option<i32>,
) -> io::Result<()> {
    // SAFETY: raw syscalls on this fork child only. Every descriptor created
    // here is CLOEXEC and is closed explicitly in the processes that must not
    // hold it. No allocation, locks or Rust stdio.
    unsafe {
        // A separate call from the combined unshare, so a kernel or filter
        // that refuses only PID namespaces fails here and nowhere else.
        check(libc::unshare(libc::CLONE_NEWPID))?;
        let mut lifeline = [0; 2];
        let mut ready = [0; 2];
        check(libc::pipe2(lifeline.as_mut_ptr(), libc::O_CLOEXEC))?;
        check(libc::pipe2(ready.as_mut_ptr(), libc::O_CLOEXEC))?;
        let mut initfd = -1;
        let init = fork_raw(&mut initfd)?;
        if init == 0 {
            libc::close(report); // First syscall after clone: init can never report.
            init_main(lifeline[0], ready[1], shutdown, fallback, argv);
        }
        libc::close(lifeline[0]);
        libc::close(ready[1]);
        // One byte: init is hardened and waiting. EOF: init died in setup.
        let mut byte = 0u8;
        let started = loop {
            let count = libc::read(ready[0], (&mut byte as *mut u8).cast(), 1);
            if count < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break count == 1;
        };
        libc::close(ready[0]);
        let mut payloadfd = -1;
        let payload = if started {
            fork_raw(&mut payloadfd)
        } else {
            Err(io::Error::from_raw_os_error(libc::EIO))
        };
        match payload {
            Ok(0) => {
                libc::close(report); // First syscall after clone, before payload setup.
                libc::close(initfd);
            }
            Ok(payload) => {
                // One credentialed record, before relay_main installs either
                // fence. The payload may already have exec'd or exited: the
                // pidfds were made with each process and stay valid.
                let sent = send_startup(report, [init, payload], [initfd, payloadfd]);
                libc::close(report);
                libc::close(initfd);
                libc::close(payloadfd);
                if sent.is_err() {
                    libc::close(lifeline[1]);
                    libc::kill(init, libc::SIGKILL);
                    reap(init);
                    libc::_exit(1);
                }
                relay_main(init, payload, lifeline[1], fallback)
            }
            Err(error) => {
                libc::close(initfd);
                // No payload exists. Leave no namespace behind the error.
                libc::close(lifeline[1]);
                libc::kill(init, libc::SIGKILL);
                reap(init);
                return Err(error);
            }
        }
        // The payload. The only lifeline writer must be the relay.
        libc::close(lifeline[1]);
        // `kill(0, ...)` reaches every member of the caller's process group in
        // any PID namespace, so the payload shares a group with nothing
        // outside its own: not the relay, nor a group the caller joined.
        check(libc::setpgid(0, 0))?;
        Ok(())
    }
}

/// Fixed native kernel coordinates and two handles made with the processes.
/// Only the never-exec'd relay calls this; stack storage and raw syscalls only.
unsafe fn send_startup(channel: i32, pids: [i32; 2], descriptors: [i32; 2]) -> io::Result<()> {
    // SAFETY: every pointer below refers to live stack storage of the stated
    // size for the whole call.
    unsafe {
        let mut bytes = [0u8; 16];
        bytes[..8].copy_from_slice(STARTUP_REPORT_TAG);
        bytes[8..12].copy_from_slice(&(pids[0] as u32).to_ne_bytes());
        bytes[12..].copy_from_slice(&(pids[1] as u32).to_ne_bytes());
        let mut iov = libc::iovec {
            iov_base: bytes.as_mut_ptr().cast(),
            iov_len: bytes.len(),
        };
        // usize alignment suffices for cmsghdr on supported Linux ABIs.
        let mut control = [0usize; 6];
        let mut message: libc::msghdr = std::mem::zeroed();
        message.msg_iov = &mut iov;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        // musl uses socklen_t where glibc uses size_t for these lengths.
        message.msg_controllen = libc::CMSG_SPACE(std::mem::size_of_val(&descriptors) as u32) as _;
        let header = libc::CMSG_FIRSTHDR(&message);
        (*header).cmsg_level = libc::SOL_SOCKET;
        (*header).cmsg_type = libc::SCM_RIGHTS;
        (*header).cmsg_len = libc::CMSG_LEN(std::mem::size_of_val(&descriptors) as u32) as _;
        std::ptr::copy_nonoverlapping(
            descriptors.as_ptr(),
            libc::CMSG_DATA(header).cast::<i32>(),
            2,
        );
        loop {
            let count = libc::syscall(libc::SYS_sendmsg, channel, &message, libc::MSG_NOSIGNAL);
            if count == bytes.len() as libc::c_long {
                return Ok(());
            }
            let error = io::Error::last_os_error();
            if count < 0 && error.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(if count < 0 {
                error
            } else {
                io::Error::from_raw_os_error(libc::EIO)
            });
        }
    }
}

/// PID 1 of the build's namespace: a sibling of the payload with no duties.
/// It holds the namespace open until the relay is gone, then exits, and the
/// kernel kills every remaining member. Never returns, never execs.
unsafe fn init_main(
    lifeline: i32,
    ready: i32,
    shutdown: Option<i32>,
    fallback: &Fences,
    argv: &Range<usize>,
) -> ! {
    // SAFETY: raw syscalls only; the fences were prepared before fork.
    unsafe {
        let hardened = (|| {
            // A second, independent trigger beside lifeline EOF. prctl is
            // variadic: pass full-width arguments, as the kernel reads them.
            check(libc::prctl(
                libc::PR_SET_PDEATHSIG,
                libc::SIGKILL as libc::c_ulong,
            ))?;
            check(libc::prctl(libc::PR_SET_NAME, c"build-init".as_ptr()))?;
            harden(fallback)?;
            // SAFETY: the kernel's own arg_start/arg_end, read before fork.
            // Fork keeps that writable mapping in init's private copy of the
            // image; only these inherited bytes are zeroed.
            std::ptr::write_bytes(argv.start as *mut u8, 0, argv.end - argv.start);
            // The kernel reaps init's children, adopted orphans included.
            check(disposition(libc::SIGCHLD, libc::SIG_IGN))?;
            close_all_except([lifeline, ready, shutdown.unwrap_or(ready)])
        })();
        if hardened.is_err() || libc::write(ready, b"R".as_ptr().cast(), 1) != 1 {
            libc::_exit(1);
        }
        libc::close(ready);
        libc::_exit(if wait_for_teardown(lifeline, shutdown).is_ok() {
            0
        } else {
            1
        });
    }
}

/// Only the relay holds a writer for the original lifeline. A concurrent
/// fork of the harness cannot keep init alive after the relay dies. The
/// optional second endpoint lets the parent independently request teardown.
fn wait_for_teardown(lifeline: i32, shutdown: Option<i32>) -> io::Result<()> {
    let watch = |fd| libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let mut inputs = [watch(lifeline), watch(shutdown.unwrap_or(-1))];
    loop {
        // SAFETY: both entries live on the stack for the duration of poll.
        let rc = unsafe { libc::poll(inputs.as_mut_ptr(), inputs.len() as _, -1) };
        if rc > 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EINTR) {
            return Err(error);
        }
    }
}

/// The payload's real parent, outside the namespace: wait for the payload,
/// empty the namespace, then end exactly as the payload did. Never returns.
unsafe fn relay_main(
    init: libc::pid_t,
    payload: libc::pid_t,
    lifeline: i32,
    fallback: &Fences,
) -> ! {
    const UNCONFINED: &[u8] = b"Build supervisor could not be confined; build stopped.\n";
    // SAFETY: raw syscalls only; the fences were prepared before fork.
    unsafe {
        if harden(fallback).is_err() {
            // Exiting closes the lifeline: init exits and the payload with it.
            libc::write(2, UNCONFINED.as_ptr().cast(), UNCONFINED.len());
            libc::_exit(1);
        }
        // Drops std's exec-status pipe, so `spawn` returns at the payload's
        // exec, and this process's copies of the delegated stdio.
        if close_all_except([lifeline]).is_err() {
            libc::_exit(1);
        }
        let mut status = 0;
        let outcome = loop {
            if libc::waitpid(payload, &mut status, 0) < 0 {
                if io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break Mirror::Exit(1);
            }
            match mirror(status) {
                Mirror::KillTraced => {
                    libc::kill(payload, libc::SIGKILL);
                }
                outcome => break outcome,
            }
        };
        // Either trigger alone ends init. Reaping it returns only once the
        // kernel has killed and released every other member.
        libc::close(lifeline);
        libc::kill(init, libc::SIGKILL);
        reap(init);
        match outcome {
            Mirror::Signal(signal) => {
                // Not `raise`: libc's cached thread id is stale after clone3.
                libc::kill(libc::getpid(), signal);
                libc::_exit(128 + signal)
            }
            Mirror::Exit(code) => libc::_exit(code),
            Mirror::KillTraced => libc::_exit(1),
        }
    }
}

/// Shared by the two processes that keep the harness image: no core image,
/// no inherited handlers, both fallback fences, and no capabilities.
unsafe fn harden(fallback: &Fences) -> io::Result<()> {
    #[repr(C)]
    struct CapabilityHeader {
        version: u32,
        pid: i32,
    }
    const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
    // SAFETY: live local structs of the kernel's layouts; raw syscalls rather
    // than libc wrappers that synchronise threads or take locks on musl.
    unsafe {
        check(libc::prctl(libc::PR_SET_DUMPABLE, 0 as libc::c_ulong))?;
        let no_core = libc::rlimit64 {
            rlim_cur: 0,
            rlim_max: 0,
        };
        check(libc::syscall(
            libc::SYS_prlimit64,
            0,
            libc::RLIMIT_CORE,
            &no_core,
            std::ptr::null::<libc::rlimit64>(),
        ) as i32)?;
        // Handlers installed by the harness must not run in this image, and
        // an inherited SIGCHLD ignore would lose the payload's wait status.
        // SIGKILL and SIGSTOP refuse; that is their fixed disposition.
        for signal in 1..=64 {
            disposition(signal, libc::SIG_DFL);
        }
        seccompiler::apply_filter(&fallback.network)
            .map_err(|_| io::Error::from_raw_os_error(libc::EACCES))?;
        restrict(fallback.filesystem.as_raw_fd())?;
        let header = CapabilityHeader {
            version: LINUX_CAPABILITY_VERSION_3,
            pid: 0,
        };
        // Version 3 carries two 32-bit sets of effective, permitted, inheritable.
        let none = [0u32; 6];
        check(libc::syscall(libc::SYS_capset, &header, &none) as i32)
    }
}

/// Raw `rt_sigaction` with the kernel's layout and an empty mask. A kernel
/// with another layout rejects the size, which init treats as a setup failure.
unsafe fn disposition(signal: i32, handler: libc::sighandler_t) -> i32 {
    #[repr(C)]
    struct KernelSigaction {
        handler: libc::sighandler_t,
        flags: libc::c_ulong,
        restorer: usize,
        mask: u64,
    }
    let action = KernelSigaction {
        handler,
        flags: 0,
        restorer: 0,
        mask: 0,
    };
    // SAFETY: a live action block; no old action is requested.
    unsafe {
        libc::syscall(
            libc::SYS_rt_sigaction,
            signal,
            &action,
            std::ptr::null::<KernelSigaction>(),
            std::mem::size_of::<u64>(),
        ) as i32
    }
}

/// Close all descriptors except the supplied stack-held set.
unsafe fn close_all_except<const N: usize>(mut keep: [i32; N]) -> io::Result<()> {
    let close = |first: i64, last: i64| {
        if first > last {
            return Ok(());
        }
        // SAFETY: closing descriptors of this never-exec'd process only.
        check(
            unsafe { libc::syscall(libc::SYS_close_range, first as u32, last as u32, 0u32) } as i32,
        )
    };
    keep.sort_unstable();
    let mut first = 0;
    for fd in keep {
        close(first, i64::from(fd) - 1)?;
        first = i64::from(fd) + 1;
    }
    close(first, i64::from(u32::MAX))
}

unsafe fn reap(pid: libc::pid_t) {
    // SAFETY: waits for a child of this process; no status is read.
    unsafe {
        while libc::waitpid(pid, std::ptr::null_mut(), 0) < 0
            && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR)
        {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #574: either owner can end init even while the other lifeline is open.
    #[test]
    fn init_observes_parent_refusal_and_independent_relay_exit() {
        use std::net::Shutdown;
        use std::os::unix::net::UnixStream;
        use std::sync::mpsc;
        use std::time::Duration;

        for parent_stops in [true, false] {
            let (life, relay) = std::io::pipe().unwrap();
            let (request, parent) = UnixStream::pair().unwrap();
            let (done, completion) = mpsc::channel();
            std::thread::scope(|scope| {
                let worker = scope.spawn(|| {
                    done.send(wait_for_teardown(
                        life.as_raw_fd(),
                        Some(request.as_raw_fd()),
                    ))
                    .unwrap();
                });
                let mut relay = Some(relay);
                if parent_stops {
                    parent.shutdown(Shutdown::Write).unwrap();
                } else {
                    drop(relay.take());
                }
                let result = completion.recv_timeout(Duration::from_secs(3));
                drop(relay);
                parent.shutdown(Shutdown::Write).unwrap();
                worker.join().unwrap();
                assert!(
                    matches!(result, Ok(Ok(()))),
                    "init ignored a teardown endpoint while its peer stayed open"
                );
            });
        }
    }

    #[test]
    fn private_proc_options_and_grant_only_read_access() {
        use linux_raw_sys::landlock::{LANDLOCK_ACCESS_FS_READ_DIR, LANDLOCK_ACCESS_FS_READ_FILE};
        assert_eq!(PROC_OPTIONS.to_bytes(), b"subset=pid");
        assert_eq!(PROC_FLAGS, 15);
        let read = u64::from(LANDLOCK_ACCESS_FS_READ_DIR | LANDLOCK_ACCESS_FS_READ_FILE);
        assert_eq!(proc_access(u64::MAX), read);
        assert_eq!(proc_access(0), 0);
        assert_eq!(proc_access(!read), 0);
        for bit in [LANDLOCK_ACCESS_FS_READ_DIR, LANDLOCK_ACCESS_FS_READ_FILE] {
            assert_eq!(proc_access(u64::from(bit)), u64::from(bit));
        }
    }

    #[test]
    fn init_argv_range_uses_kernel_fields_and_refuses_invalid_ranges() {
        let stat = |start: &str, end: &str| {
            // Fields 3..47 follow comm; arg_start and arg_end are 48 and 49.
            format!(
                "7 (a tricky ) name) S {}{start} {end} 0 0 0",
                "0 ".repeat(44)
            )
        };
        assert_eq!(argv_range(&stat("4096", "8192")), Some(4096..8192));
        for (start, end) in [
            ("0", "1"),
            ("8", "7"),
            ("8", "8"),
            ("-1", "8"),
            ("x", "8"),
            ("8", "x"),
            ("1", "18446744073709551615"),
            ("8", "18446744073709551616"),
        ] {
            assert_eq!(argv_range(&stat(start, end)), None, "{start}..{end}");
        }
        for invalid in ["", "7 no comm", "7 (comm) S 0", "7 (comm"] {
            assert_eq!(argv_range(invalid), None);
        }
    }

    /// The relay's whole decision, without a process: an exit code and a fatal
    /// signal are mirrored; any other wait status is a ptrace stop to end.
    #[test]
    fn relay_mirrors_exit_and_signal_and_kills_a_traced_payload() {
        assert_eq!(mirror(0), Mirror::Exit(0));
        assert_eq!(mirror(7 << 8), Mirror::Exit(7));
        assert_eq!(mirror(255 << 8), Mirror::Exit(255));
        assert_eq!(mirror(libc::SIGKILL), Mirror::Signal(libc::SIGKILL));
        // A core-dump flag does not change which signal is mirrored.
        assert_eq!(mirror(libc::SIGSEGV | 0x80), Mirror::Signal(libc::SIGSEGV));
        // Stopped by SIGTRAP (exec under PTRACE_TRACEME) and by SIGSTOP.
        assert_eq!(mirror((libc::SIGTRAP << 8) | 0x7f), Mirror::KillTraced);
        assert_eq!(mirror((libc::SIGSTOP << 8) | 0x7f), Mirror::KillTraced);
        assert_eq!(mirror(0xffff), Mirror::KillTraced);
    }

    /// `clone3(2)` reads `struct clone_args` by size: 88 bytes is VER2. A
    /// plain fork is every field zero except the exit signal.
    #[test]
    fn clone_args_is_the_kernel_layout() {
        assert_eq!(std::mem::size_of::<CloneArgs>(), 88);
        assert_eq!(std::mem::offset_of!(CloneArgs, exit_signal), 32);
        let fork = CloneArgs::fork();
        assert_eq!(fork.exit_signal, libc::SIGCHLD as u64);
        // SAFETY: eleven u64 fields, repr(C), no padding.
        let words: [u64; 11] = unsafe { std::mem::transmute(fork) };
        assert_eq!(words.iter().filter(|word| **word != 0).count(), 1);
    }
}
