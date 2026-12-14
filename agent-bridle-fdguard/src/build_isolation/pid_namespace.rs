//! The private PID namespace's relay, init and payload, and its `/proc`: the
//! last private-mode steps of the pre-exec hook.
//!
//! After fork the supervisors use raw syscalls (including `clone3`) and libc
//! calls such as `waitpid`, with stack storage and values prepared before fork.

use super::{check, grant_private_mount, restrict, Fences};
use std::ffi::CStr;
use std::io;
use std::ops::Range;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};

/// The first 8 bytes of the startup report. The init and payload pids follow
/// as native-endian `u32`s, and the record carries a pidfd for each.
pub const STARTUP_REPORT_TAG: &[u8; 8] = b"ABPID1\0\0";

const PROC_OPTIONS: &CStr = c"subset=pid";
const PROC_FLAGS: libc::c_ulong =
    libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;

/// A close-on-exec SEQPACKET pair for the startup report, `(receiver,
/// sender)`. The receiver asks for each sender's kernel credentials here,
/// before any child exists.
fn credentialed_pair() -> io::Result<(OwnedFd, OwnedFd)> {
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

mod startup;
pub(super) use startup::report_channel;
use startup::RelayChannels;
pub use startup::StartupReport;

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
/// process must keep to fork-safe operations until it execs or exits.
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
/// sender and `argv` the bytes init zero-fills in its copy of this image.
/// Procfs can still expose the original argument range's byte length.
pub(super) fn private_pids(
    fallback: &Fences,
    report: RelayChannels<i32>,
    argv: &Range<usize>,
    shutdown: Option<i32>,
) -> io::Result<()> {
    // SAFETY: fork-safe operations on this child only. Every descriptor created
    // here is CLOEXEC and is closed explicitly in the processes that must not
    // hold it. No allocation, locks or Rust stdio.
    unsafe {
        // A separate call from the combined unshare, so a kernel or filter
        // that refuses only PID namespaces fails here and nowhere else.
        check(libc::unshare(libc::CLONE_NEWPID)).map_err(retry)?;
        spawn_members(
            report,
            |lifeline, ready| init_main(lifeline, ready, shutdown, fallback, argv),
            |keep| setup_relay(keep, fallback),
            |status| send_byte(status, startup::RELEASED),
            signal_pidfd,
            |pid, fd, teardown| wait_member(pid, fd, teardown),
        )
    }
}

unsafe fn setup_relay(keep: &mut [i32], fallback: &Fences) -> io::Result<()> {
    // SAFETY: only the relay hardens and sweeps its own descriptor table.
    unsafe {
        harden(fallback)?;
        close_all_except(keep)
    }
}

/// Start and supervise the two children. Only init runs `run_init`; only
/// the relay installs its own fences and sweeps its descriptor table.
unsafe fn spawn_members(
    report: RelayChannels<i32>,
    run_init: impl FnOnce(i32, i32),
    setup_relay: impl FnOnce(&mut [i32]) -> io::Result<()>,
    confirm: impl FnOnce(i32) -> io::Result<()>,
    signal: impl Fn(i32, i32) -> io::Result<()>,
    mut wait: impl FnMut(i32, i32, &mut dyn FnMut()) -> io::Result<Mirror>,
) -> io::Result<()> {
    // SAFETY: called in the single-threaded pre-exec child.
    unsafe {
        // The relay identifies itself while alive, before it owns children.
        // The launcher never opens a pidfd by a potentially recycled PID.
        let me = libc::syscall(libc::SYS_pidfd_open, libc::getpid(), 0u32) as i32;
        check(me)?;
        // Only this relay can publish. Concurrent launcher forks inherit
        // neither the publisher nor an endpoint that can impersonate it.
        let (decision, publisher) = credentialed_pair()?;
        send_rights(report.identity, b"I", &[me, decision.as_raw_fd()])?;
        let decision = decision.into_raw_fd();
        let publisher = publisher.into_raw_fd();
        libc::close(me);
        libc::close(report.identity);
        // An explicit ignore or SA_NOCLDWAIT can discard a child's status
        // before its parent gets another instruction. Save the entire action
        // for the payload and make both clones waitable from birth.
        let mut inherited = KernelSigaction::default();
        check(set_action(
            libc::SIGCHLD,
            &KernelSigaction::default(),
            &mut inherited,
        ))
        .map_err(retry)?;
        let mut gate = [0; 2];
        check(libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            gate.as_mut_ptr(),
        ))
        .map_err(retry)?;
        let mut lifeline = [0; 2];
        let mut ready = [0; 2];
        check(libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            lifeline.as_mut_ptr(),
        ))
        .map_err(retry)?;
        check(libc::pipe2(ready.as_mut_ptr(), libc::O_CLOEXEC)).map_err(retry)?;
        // Keep the member's handle until a terminal wait succeeds. An
        // inherited filter may permit waitid even when waitpid is denied.
        let mut collect_member = |pid, fd, teardown: &mut dyn FnMut()| {
            wait(pid, fd, teardown)
                .or_else(|_| wait_member_with(pid, fd, |_| status_by_handle(fd), &signal, teardown))
        };
        let mut initfd = -1;
        let init = fork_raw(&mut initfd).map_err(retry)?;
        if init == 0 {
            report.close_senders();
            libc::close(decision);
            libc::close(publisher);
            run_init(lifeline[0], ready[1]);
            libc::_exit(1);
        }
        libc::close(lifeline[0]);
        libc::close(ready[1]);
        // One byte: init is hardened and waiting. EOF: init died in setup.
        let started = matches!(read_byte(ready[0]), Ok(Some(b'R')));
        libc::close(ready[0]);
        let mut payloadfd = -1;
        let payload = if started {
            fork_raw(&mut payloadfd)
        } else {
            Err(io::Error::from_raw_os_error(libc::EIO))
        };
        match payload {
            Ok(0) => {
                report.close_senders();
                libc::close(publisher);
                libc::close(initfd);
                libc::close(lifeline[1]);
                libc::close(gate[1]);
                // The gate closes after publication or on relay death.
                let permitted = matches!(read_byte(gate[0]), Ok(Some(b'G')))
                    && matches!(read_byte(gate[0]), Ok(None))
                    && startup::payload_released(decision);
                libc::close(decision);
                libc::close(gate[0]);
                if !permitted {
                    return Err(io::Error::from_raw_os_error(libc::ECANCELED));
                }
                check(set_action(libc::SIGCHLD, &inherited, std::ptr::null_mut()))
                    .map_err(retry)?;
            }
            Ok(payload) => {
                libc::close(decision);
                libc::close(gate[0]);
                let mut startup = setup_relay(&mut [
                    report.handles,
                    initfd,
                    payloadfd,
                    gate[1],
                    lifeline[1],
                    report.control,
                    publisher,
                ])
                .map_err(|_| startup::SETUP_FAILED)
                .and_then(|()| {
                    send_startup(report.handles, [init, payload], [initfd, payloadfd])
                        .and_then(|()| send_byte(gate[1], b'G'))
                        .and_then(|()| confirm(publisher))
                        .map_err(|_| startup::CANCELED)
                });
                libc::close(report.handles);
                let mut life = Some(lifeline[1]);
                let mut teardown = || {
                    if let Some(fd) = life.take() {
                        end_namespace(initfd, fd, &signal);
                    }
                };
                let published = startup.is_ok();
                if published {
                    libc::close(gate[1]);
                    libc::close(publisher);
                    if !startup::await_acceptance(report.control, payloadfd) {
                        startup = Err(startup::CANCELED);
                    }
                }
                if startup.is_err() {
                    // Cancellation also works for a stopped payload.
                    if signal(payloadfd, libc::SIGKILL)
                        .as_ref()
                        .is_err_and(hard_signal_error)
                    {
                        teardown();
                    }
                }
                let outcome = collect_member(payload, payloadfd, &mut teardown);
                teardown();
                let init_status = collect_member(init, initfd, &mut || {});
                let (Ok(outcome), Ok(_)) = (outcome, init_status) else {
                    // Neither a setup refusal nor a collection receipt may
                    // stand in for a wait that both kernel interfaces denied.
                    libc::_exit(1);
                };
                libc::close(payloadfd);
                libc::close(initfd);
                let _ = send_byte(report.control, startup::COLLECTED);
                libc::close(report.control);
                if let Err(reason) = startup {
                    if !published {
                        libc::close(gate[1]);
                        let _ = send_byte(publisher, reason);
                        libc::close(publisher);
                    }
                    libc::_exit(1);
                }
                finish(outcome);
            }
            Err(error) => {
                end_namespace(initfd, lifeline[1], &signal);
                collect_member(init, initfd, &mut || {})?;
                libc::close(initfd);
                return Err(retry(error));
            }
        }
        // `kill(0, ...)` reaches every member of the caller's process group in
        // any PID namespace, so the payload shares a group with nothing
        // outside its own: not the relay, nor a group the caller joined.
        check(libc::setpgid(0, 0)).map_err(retry)?;
        Ok(())
    }
}

fn retry(_: io::Error) -> io::Error {
    io::Error::from_raw_os_error(super::RETRY_DENY_ALL)
}

unsafe fn read_byte(fd: i32) -> io::Result<Option<u8>> {
    let mut byte = 0u8;
    loop {
        // SAFETY: valid storage for the one byte read.
        match unsafe { libc::read(fd, (&mut byte as *mut u8).cast(), 1) } {
            1 => return Ok(Some(byte)),
            0 => return Ok(None),
            _ => {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error);
                }
            }
        }
    }
}

unsafe fn send_byte(fd: i32, byte: u8) -> io::Result<()> {
    loop {
        // SAFETY: one byte on the relay's private socket. A dead payload
        // must leave the relay able to reap both children even with SIGPIPE default.
        let sent = unsafe {
            libc::send(
                fd,
                (&byte as *const u8).cast(),
                1,
                libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
            )
        };
        if sent == 1 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if sent >= 0 {
            return Err(io::Error::from_raw_os_error(libc::EIO));
        }
        if error.raw_os_error() != Some(libc::EINTR) {
            return Err(error);
        }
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
        send_rights(channel, &bytes, &descriptors)
    }
}

/// Both report types fit the fixed ancillary buffer (at most two pidfds).
unsafe fn send_rights<const N: usize>(
    channel: i32,
    bytes: &[u8],
    descriptors: &[i32; N],
) -> io::Result<()> {
    const {
        assert!(N <= 2);
    }
    unsafe {
        let mut iov = libc::iovec {
            iov_base: bytes.as_ptr().cast_mut().cast(),
            iov_len: bytes.len(),
        };
        // usize alignment suffices for cmsghdr on supported Linux ABIs.
        let mut control = [0usize; 6];
        let mut message: libc::msghdr = std::mem::zeroed();
        message.msg_iov = &mut iov;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        // musl uses socklen_t where glibc uses size_t for these lengths.
        message.msg_controllen = libc::CMSG_SPACE(std::mem::size_of_val(descriptors) as u32) as _;
        let header = libc::CMSG_FIRSTHDR(&message);
        (*header).cmsg_level = libc::SOL_SOCKET;
        (*header).cmsg_type = libc::SCM_RIGHTS;
        (*header).cmsg_len = libc::CMSG_LEN(std::mem::size_of_val(descriptors) as u32) as _;
        std::ptr::copy_nonoverlapping(
            descriptors.as_ptr(),
            libc::CMSG_DATA(header).cast::<i32>(),
            N,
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
    // SAFETY: fork-safe operations using fences prepared before fork.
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
            close_all_except(&mut [lifeline, ready, shutdown.unwrap_or(ready)])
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

fn hard_signal_error(error: &io::Error) -> bool {
    error.raw_os_error() != Some(libc::ESRCH)
}

fn dispatch_status(
    status: i32,
    pidfd: i32,
    kill: impl FnOnce(i32, i32) -> io::Result<()>,
) -> io::Result<Option<Mirror>> {
    match mirror(status) {
        Mirror::KillTraced => {
            kill(pidfd, libc::SIGKILL)?;
            Ok(None)
        }
        outcome => Ok(Some(outcome)),
    }
}

fn signal_pidfd(fd: i32, signal: i32) -> io::Result<()> {
    // SAFETY: a null siginfo asks the kernel to construct the signal.
    check(unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            fd,
            signal,
            std::ptr::null::<libc::siginfo_t>(),
            0u32,
        ) as i32
    })
}

fn wait_member_with(
    pid: i32,
    pidfd: i32,
    mut status: impl FnMut(i32) -> io::Result<i32>,
    mut signal: impl FnMut(i32, i32) -> io::Result<()>,
    mut teardown: impl FnMut(),
) -> io::Result<Mirror> {
    loop {
        match status(pid) {
            Ok(status) => match dispatch_status(status, pidfd, &mut signal) {
                Ok(Some(outcome)) => return Ok(outcome),
                Err(error) if hard_signal_error(&error) => teardown(),
                _ => (),
            },
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
}

/// Return waitpid's status encoding so ptrace stops take the same dispatch
/// path through either wait interface. WEXITED requests terminal events.
fn status_by_handle(pidfd: i32) -> io::Result<i32> {
    let mut info = std::mem::MaybeUninit::uninit();
    // SAFETY: waitid initializes siginfo for this blocking wait.
    let info = unsafe {
        check(libc::waitid(
            libc::P_PIDFD,
            pidfd as u32,
            info.as_mut_ptr(),
            libc::WEXITED,
        ))?;
        info.assume_init()
    };
    let status = unsafe { info.si_status() };
    match info.si_code {
        libc::CLD_EXITED => Ok(status << 8),
        libc::CLD_KILLED | libc::CLD_DUMPED => Ok(status),
        libc::CLD_STOPPED | libc::CLD_TRAPPED => Ok((status << 8) | 0x7f),
        _ => Err(io::Error::from_raw_os_error(libc::EIO)),
    }
}

unsafe fn wait_member(pid: i32, pidfd: i32, teardown: &mut dyn FnMut()) -> io::Result<Mirror> {
    wait_member_with(
        pid,
        pidfd,
        |pid| {
            let mut status = 0;
            check(unsafe { libc::waitpid(pid, &mut status, 0) })?;
            Ok(status)
        },
        signal_pidfd,
        teardown,
    )
}

/// Initiate namespace destruction without waiting for init. Even a filter
/// that denies pidfd signaling cannot keep the lifeline writer open.
unsafe fn end_namespace(
    initfd: i32,
    lifeline: i32,
    signal: impl FnOnce(i32, i32) -> io::Result<()>,
) {
    let _ = signal(initfd, libc::SIGKILL);
    // A stopped clone might still have its inherited writer. Shutdown
    // signals EOF to init even while another process holds that alias.
    unsafe { libc::shutdown(lifeline, libc::SHUT_WR) };
    // SAFETY: this is the relay's last copy of the lifeline writer.
    unsafe { libc::close(lifeline) };
}

unsafe fn finish(outcome: Mirror) -> ! {
    // SAFETY: only the single-threaded relay modifies its mask and exits.
    unsafe {
        match outcome {
            Mirror::Signal(signal) => {
                // Not `raise`: libc's cached thread id is stale after clone3.
                let bit = 1u64 << (signal - 1);
                if libc::syscall(
                    libc::SYS_rt_sigprocmask,
                    libc::SIG_UNBLOCK,
                    &bit,
                    std::ptr::null::<u64>(),
                    std::mem::size_of_val(&bit),
                ) == 0
                {
                    libc::kill(libc::getpid(), signal);
                }
                libc::_exit(128 + signal)
            }
            Mirror::Exit(code) => libc::_exit(code),
            Mirror::KillTraced => libc::_exit(1),
        }
    }
}

/// Shared by the two processes that keep the harness image: no core image,
/// no inherited handlers, both fallback fences, and zero effective, permitted
/// and inheritable capability sets. The bounding set is retained.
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

/// Linux rt_sigaction storage. A zeroed action is SIG_DFL with no flags and
/// an empty mask. Save and restore the kernel's original bytes for the payload.
#[repr(C)]
#[derive(Default)]
struct KernelSigaction {
    handler: libc::sighandler_t,
    flags: libc::c_ulong,
    restorer: usize,
    mask: u64,
}

unsafe fn disposition(signal: i32, handler: libc::sighandler_t) -> i32 {
    let action = KernelSigaction {
        handler,
        ..Default::default()
    };
    // SAFETY: the new action is live and no old action is requested.
    unsafe { set_action(signal, &action, std::ptr::null_mut()) }
}

unsafe fn set_action(signal: i32, action: &KernelSigaction, old: *mut KernelSigaction) -> i32 {
    // SAFETY: callers supply either null or writable storage for the old action.
    unsafe {
        libc::syscall(
            libc::SYS_rt_sigaction,
            signal,
            action,
            old,
            std::mem::size_of::<u64>(),
        ) as i32
    }
}

/// Close the gaps between the descriptors this supervisor still owns.
unsafe fn close_all_except(keep: &mut [i32]) -> io::Result<()> {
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
    for &mut fd in keep {
        close(first, i64::from(fd) - 1)?;
        first = i64::from(fd) + 1;
    }
    close(first, i64::from(u32::MAX))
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

#[cfg(test)]
mod startup_tests;
