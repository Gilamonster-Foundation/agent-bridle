//! Kernel proofs of `build_isolation::confine`'s pre-exec hook, through the
//! public API: the deny-all fallback, the deny-all retry after a failed private
//! setup, the stdio refusal, the refusal of a fallback fence that cannot be
//! installed and, where user namespaces work, private mode, its binds and its
//! PID namespace. The child is this test binary's `child` fixture, which
//! reports what it reached.
//!
//! A leg whose prerequisite is missing skips. It fails instead when
//! `BRIDLE_REQUIRE_LANDLOCK` is set (every leg) or `BRIDLE_REQUIRE_USERNS` is
//! set (the private leg).

#![cfg(target_os = "linux")]

use agent_bridle_fdguard::build_isolation::{
    confine, BuildFences, Fences, SameObjectBind, StartupReport, FALLBACK, PRIVATE, RETRY_DENY_ALL,
    STARTUP_REPORT_TAG,
};
use linux_raw_sys::landlock as ll;
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule,
};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

const PORT: &str = "BRIDLE_BUILD_ISOLATION_PORT";
/// The path the child reports as `alias`: a bind leg's target.
const ALIAS: &str = "BRIDLE_BUILD_ISOLATION_ALIAS";
/// This test process's pid, which the child tries to signal.
const HOST: &str = "BRIDLE_BUILD_ISOLATION_HOST";
/// What the child does after reporting: `exit` (status 7), `kill-group`
/// (SIGKILL to its process group), `hold` (wait for its stdin to close) or
/// `linger` (exit, leaving a sleeping grandchild in its own process group
/// that holds a lock on `LOCK`).
const THEN: &str = "BRIDLE_BUILD_ISOLATION_THEN";
const LOCK: &str = "BRIDLE_BUILD_ISOLATION_LOCK";
const PROBE_STDERR_TO_STDOUT: &str = "BRIDLE_BUILD_ISOLATION_PROBE_STDERR_TO_STDOUT";
const LANDLOCK: &str = "BRIDLE_REQUIRE_LANDLOCK";
const USERNS: &str = "BRIDLE_REQUIRE_USERNS";
/// The rights the private /tmp and /dev/shm are granted.
const SCRATCH: u64 = (ll::LANDLOCK_ACCESS_FS_READ_FILE
    | ll::LANDLOCK_ACCESS_FS_READ_DIR
    | ll::LANDLOCK_ACCESS_FS_WRITE_FILE
    | ll::LANDLOCK_ACCESS_FS_MAKE_REG
    | ll::LANDLOCK_ACCESS_FS_MAKE_DIR
    | ll::LANDLOCK_ACCESS_FS_REMOVE_FILE
    | ll::LANDLOCK_ACCESS_FS_REMOVE_DIR) as u64;

/// Not a test: the confined child. One `PROBE` line of errnos (0 for
/// success), device ids, its effective uid, account line counts, the entries
/// of /dev/pts, whether it could allocate a PTY, and the object at `ALIAS`
/// with its mount's read-only, nosuid and nodev flags. Then its process view:
/// its pid and parent pid, the pids /proc lists, /proc's mount flags, whether
/// it can remount or unmount /proc or read a system-wide file there, PID 1's
/// name, executable, environment and count of non-NUL argv bytes, and whether
/// it can signal `HOST`. Then `THEN`.
#[test]
#[ignore = "child-process entrypoint run by the legs below"]
fn child() {
    if std::env::var_os(PROBE_STDERR_TO_STDOUT).is_some() {
        // Loader and constructor writes before this redirect still reach the
        // delegated stderr. Later writes (including exit handlers) go to stdout.
        // SAFETY: dup2 copies the probe's live stdout onto its own stderr.
        assert_eq!(
            unsafe { libc::dup2(libc::STDOUT_FILENO, libc::STDERR_FILENO) },
            libc::STDERR_FILENO
        );
    }
    let (Ok(port), Some(alias), Ok(host)) = (
        std::env::var(PORT),
        std::env::var_os(ALIAS),
        std::env::var(HOST),
    ) else {
        return;
    };
    let alias_id = std::fs::metadata(&alias).map_or(String::new(), |meta| object(&meta));
    let alias_flags = std::ffi::CString::new(alias.as_bytes()).map_or(String::new(), |path| {
        // SAFETY: a NUL-terminated path and zeroed storage of the type statvfs fills.
        let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
        match unsafe { libc::statvfs(path.as_ptr(), &mut stat) } {
            0 => (stat.f_flag & (libc::ST_RDONLY | libc::ST_NOSUID | libc::ST_NODEV)).to_string(),
            _ => String::new(),
        }
    });
    fn errno<T>(result: io::Result<T>) -> i32 {
        result
            .err()
            .map_or(0, |error| error.raw_os_error().unwrap_or(-1))
    }
    let write = |dir: &str| {
        let path = format!("{dir}/agent-bridle-build-isolation-{}", std::process::id());
        let written = std::fs::write(&path, "probe");
        if written.is_ok() {
            let _ = std::fs::remove_file(&path);
        }
        errno(written)
    };
    // An id that cannot be read prints empty, which the private leg rejects.
    let dev = |path: &str| {
        std::fs::metadata(path)
            .map(|meta| meta.dev().to_string())
            .unwrap_or_default()
    };
    // SAFETY: no pointer arguments; a created socket stays open until exit.
    let packet = match unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, 0) } {
        -1 => io::Error::last_os_error().raw_os_error().unwrap_or(-1),
        _ => 0,
    };
    // SAFETY: no arguments, and it cannot fail.
    let euid = unsafe { libc::geteuid() };
    let lines = |path: &str| std::fs::read_to_string(path).map_or(0, |text| text.lines().count());
    let mut pts: Vec<_> = std::fs::read_dir("/dev/pts")
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    pts.sort();
    // Allocate a PTY as a terminal library does: open the controller through
    // /dev/ptmx, unlock it, then open its terminal by name. Both stay open
    // until exit.
    // SAFETY: each call gets the live descriptor just opened, and `open` the
    // NUL-terminated name `ptsname` just returned.
    let pty = errno(unsafe {
        let controller = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
        let name = if controller < 0
            || libc::grantpt(controller) != 0
            || libc::unlockpt(controller) != 0
        {
            std::ptr::null()
        } else {
            libc::ptsname(controller)
        };
        if name.is_null() || libc::open(name, libc::O_RDWR | libc::O_NOCTTY) < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    });
    let mut procs: Vec<u32> = std::fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
        .collect();
    procs.sort_unstable();
    let procs = procs.iter().map(u32::to_string).collect::<Vec<_>>();
    // SAFETY: NUL-terminated paths and zeroed storage of the type statvfs
    // fills; no data argument.
    let (proc_flags, remount, umount) = unsafe {
        let mut stat: libc::statvfs = std::mem::zeroed();
        let flags = libc::ST_RDONLY | libc::ST_NOSUID | libc::ST_NODEV | libc::ST_NOEXEC;
        let proc_flags = match libc::statvfs(c"/proc".as_ptr(), &mut stat) {
            0 => (stat.f_flag & flags).to_string(),
            _ => String::new(),
        };
        let result = |code: i32| match code {
            0 => 0,
            _ => io::Error::last_os_error().raw_os_error().unwrap_or(-1),
        };
        let remount = result(libc::mount(
            c"proc".as_ptr(),
            c"/proc".as_ptr(),
            c"proc".as_ptr(),
            libc::MS_REMOUNT,
            std::ptr::null(),
        ));
        (
            proc_flags,
            remount,
            result(libc::umount2(c"/proc".as_ptr(), libc::MNT_DETACH)),
        )
    };
    let init_comm = std::fs::read_to_string("/proc/1/comm")
        .map_or(String::new(), |comm| comm.trim().replace(' ', "_"));
    let init_cmdline = std::fs::read("/proc/1/cmdline").map_or(-1, |argv| {
        argv.iter().filter(|byte| **byte != 0).count() as i64
    });
    // SAFETY: signal 0 checks permission and existence only.
    let host = match unsafe { libc::kill(host.parse().unwrap(), 0) } {
        0 => 0,
        _ => io::Error::last_os_error().raw_os_error().unwrap_or(-1),
    };
    println!(
        "\nPROBE inet={} connect={} packet={packet} tmp={} var_tmp={} shm={} tmp_dev={} shm_dev={} pts_dev={} euid={euid} passwd={} group={} pts={} pty={pty} alias={alias_id} alias_flags={alias_flags} pid={} ppid={} procs={} proc_flags={proc_flags} remount={remount} umount={umount} meminfo={} init_comm={init_comm} init_exe={} init_environ={} init_cmdline={init_cmdline} host={host}",
        errno(UdpSocket::bind(("127.0.0.1", 0))),
        errno(TcpStream::connect((
            "127.0.0.1",
            port.parse::<u16>().unwrap()
        ))),
        write("/tmp"),
        write("/var/tmp"),
        write("/dev/shm"),
        dev("/tmp"),
        dev("/dev/shm"),
        dev("/dev/pts"),
        lines("/etc/passwd"),
        lines("/etc/group"),
        pts.join(","),
        std::process::id(),
        // SAFETY: no arguments, and it cannot fail.
        unsafe { libc::getppid() },
        procs.join(","),
        errno(std::fs::read("/proc/meminfo")),
        errno(std::fs::read_link("/proc/1/exe")),
        errno(File::open("/proc/1/environ")),
    );
    io::stdout().flush().unwrap();
    match std::env::var(THEN).as_deref() {
        Ok("exit") => std::process::exit(7),
        // SAFETY: no pointer arguments.
        Ok("kill-group") => unsafe {
            // Refuse to signal a group the fixture does not lead, including
            // when running against a broken group setup during mutation tests.
            assert_eq!(libc::getpgrp(), libc::getpid(), "payload process group");
            libc::kill(0, libc::SIGKILL);
        },
        // Until the test closes this child's stdin.
        Ok("hold") => {
            let _ = io::stdin().read(&mut [0]);
        }
        Ok("linger") => {
            // An open file description only this child's tree holds, inherited
            // by the grandchild: its lock lasts exactly as long as they do.
            let lock = std::ffi::CString::new(std::env::var(LOCK).unwrap()).unwrap();
            // SAFETY: a NUL-terminated path; the descriptor stays open to exit.
            let locked = unsafe {
                let fd = libc::open(lock.as_ptr(), libc::O_RDONLY);
                fd >= 0 && libc::flock(fd, libc::LOCK_EX) == 0
            };
            // Read-only /dev/null: this child may not open it for writing, and
            // the grandchild must not hold the pipes the test reads to the end.
            let null = || File::open("/dev/null").map(Stdio::from);
            let sleeper = (|| {
                Command::new("sleep")
                    .arg("600")
                    .process_group(0)
                    .stdin(null()?)
                    .stdout(null()?)
                    .stderr(null()?)
                    .spawn()
            })();
            std::process::exit(if locked && sleeper.is_ok() { 0 } else { 3 });
        }
        _ => {}
    }
}

/// A file's object identity, `device:inode`.
fn object(meta: &std::fs::Metadata) -> String {
    format!("{}:{}", meta.dev(), meta.ino())
}

/// A bind leg's target, outside the private /tmp: a file under this process's
/// own directory in Cargo's per-target scratch.
fn alias() -> PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("build-isolation-{}", std::process::id()))
        .join("target")
}

/// Whether to skip for a missing prerequisite. Fails instead when `required`
/// is set, so a lane that requires the proof cannot pass without it.
fn skip_unless(present: bool, required: &str, what: &str) -> bool {
    if present {
        return false;
    }
    assert!(
        std::env::var_os(required).is_none(),
        "{required} is set: {what}"
    );
    eprintln!("skipping: {what}");
    true
}

/// A ruleset handling only the ABI-1 rights (every bit below REFER), with `/`
/// executable and readable. `None` when the kernel has no Landlock.
fn ruleset() -> Option<OwnedFd> {
    let attr = ll::landlock_ruleset_attr {
        handled_access_fs: u64::from(ll::LANDLOCK_ACCESS_FS_REFER - 1),
        handled_access_net: 0,
        scoped: 0,
    };
    // SAFETY: a live attribute of the size passed, and no flags.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &attr,
            std::mem::size_of_val(&attr),
            0,
        )
    };
    if fd < 0 {
        return None;
    }
    // SAFETY: the kernel just returned this descriptor; nothing else owns it.
    let ruleset = unsafe { OwnedFd::from_raw_fd(fd as i32) };
    let root = std::fs::File::open("/").unwrap();
    let rule = ll::landlock_path_beneath_attr {
        allowed_access: u64::from(
            ll::LANDLOCK_ACCESS_FS_EXECUTE
                | ll::LANDLOCK_ACCESS_FS_READ_FILE
                | ll::LANDLOCK_ACCESS_FS_READ_DIR,
        ),
        parent_fd: root.as_raw_fd(),
    };
    // SAFETY: both descriptors are live and the rule outlives the call.
    let added = unsafe {
        libc::syscall(
            libc::SYS_landlock_add_rule,
            ruleset.as_raw_fd(),
            ll::landlock_rule_type::LANDLOCK_RULE_PATH_BENEATH,
            &rule,
            0,
        )
    };
    assert_eq!(added, 0, "{}", io::Error::last_os_error());
    Some(ruleset)
}

/// `socket()` fails with EACCES where its family `op` `family`.
fn sockets(op: SeccompCmpOp, family: i32) -> BpfProgram {
    let refused = SeccompCondition::new(0, SeccompCmpArgLen::Dword, op, family as u64).unwrap();
    SeccompFilter::new(
        [(
            libc::SYS_socket,
            vec![SeccompRule::new(vec![refused]).unwrap()],
        )]
        .into(),
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EACCES as u32),
        std::env::consts::ARCH.try_into().unwrap(),
    )
    .unwrap()
    .try_into()
    .unwrap()
}

/// The child command, confined, its fallback flag and its startup report's
/// receiver, which must stay open while a private child starts. `edit` may
/// break a fence first. `None` (skipped) without Landlock.
fn confined(
    port: u16,
    scratch: u64,
    roots: &[&Path],
    edit: impl FnOnce(&mut BuildFences),
) -> Option<(
    Command,
    Arc<AtomicBool>,
    Option<agent_bridle_fdguard::build_isolation::StartupReport>,
)> {
    let rulesets = ruleset().zip(ruleset());
    if skip_unless(rulesets.is_some(), LANDLOCK, "the kernel lacks Landlock") {
        return None;
    }
    let (private, fallback) = rulesets?;
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", "child", "--ignored", "--nocapture"])
        .env_clear()
        .env(PORT, port.to_string())
        .env(ALIAS, alias())
        .env(HOST, std::process::id().to_string())
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut fences = BuildFences {
        private: Fences {
            filesystem: private,
            network: sockets(SeccompCmpOp::Eq, libc::AF_PACKET),
        },
        private_binds: Vec::new(),
        fallback: Fences {
            filesystem: fallback,
            network: sockets(SeccompCmpOp::Ne, libc::AF_UNIX),
        },
    };
    edit(&mut fences);
    let (flag, report) =
        confine(&mut command, fences, (scratch, &[]), roots.iter().copied()).unwrap();
    Some((command, flag, report))
}

/// One finished child: its pid, how it ended, its stderr and its `PROBE`
/// fields.
struct Run {
    pid: u32,
    status: ExitStatus,
    stderr: String,
    fields: BTreeMap<String, String>,
}

/// Run the child to completion.
fn run(command: &mut Command) -> io::Result<Run> {
    finish(command.spawn()?)
}

/// Wait for a spawned child to finish.
fn finish(child: Child) -> io::Result<Run> {
    let pid = child.id();
    let output = child.wait_with_output()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let line = stdout
        .lines()
        .find_map(|line| line.strip_prefix("PROBE "))
        .unwrap_or_else(|| panic!("the child did not report:\n{stdout}\n{stderr}"));
    let fields = line
        .split(' ')
        .filter_map(|field| field.split_once('='))
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect();
    Ok(Run {
        pid,
        status: output.status,
        stderr,
        fields,
    })
}

/// Run the child to completion: its stderr and its `PROBE` fields.
fn probe(command: &mut Command) -> io::Result<(String, BTreeMap<String, String>)> {
    run(command).map(|run| (run.stderr, run.fields))
}

#[track_caller]
fn check(fields: &BTreeMap<String, String>, expected: &[(&str, &str)]) {
    for (key, value) in expected {
        let actual = fields.get(*key).map(String::as_str);
        assert_eq!(actual, Some(*value), "{key} in {fields:?}");
    }
}

/// A root under /tmp selects the fallback before fork. The child reaches no
/// IP socket, not even the parent's loopback listener, no writable scratch and
/// no PTY.
#[test]
fn a_covered_root_runs_the_child_under_deny_all() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let Some((mut command, fallback, _report)) =
        confined(port, SCRATCH, &[Path::new("/tmp")], |_| ())
    else {
        return;
    };
    assert!(
        fallback.load(Ordering::Relaxed),
        "a /tmp root selects the fallback"
    );
    let (stderr, fields) = probe(&mut command).unwrap();
    assert!(!stderr.contains(FALLBACK), "{stderr}");
    let eacces = libc::EACCES.to_string();
    let expected = ["inet", "connect", "tmp", "var_tmp", "pty"].map(|key| (key, eacces.as_str()));
    check(&fields, &expected);
}

/// REFER is outside the rulesets' handled rights, so the first private grant
/// fails in the child whether or not user namespaces work: the spawn returns
/// `RETRY_DENY_ALL` before exec, and the retry runs deny-all.
#[test]
fn a_failed_private_setup_retries_under_deny_all() {
    let scratch = SCRATCH | u64::from(ll::LANDLOCK_ACCESS_FS_REFER);
    let Some((mut command, fallback, _report)) = confined(0, scratch, &[], |_| ()) else {
        return;
    };
    let what = "the fallback is chosen before fork: a checkout under /tmp or /dev/shm, or no account entry";
    if skip_unless(!fallback.load(Ordering::Relaxed), LANDLOCK, what) {
        return;
    }
    let error = probe(&mut command).unwrap_err();
    assert_eq!(error.raw_os_error(), Some(RETRY_DENY_ALL), "{error}");
    fallback.store(true, Ordering::Relaxed);
    let (stderr, fields) = probe(&mut command).unwrap();
    assert!(!stderr.contains(FALLBACK), "{stderr}");
    check(&fields, &[("inet", &libc::EACCES.to_string())]);
}

/// Spawn the child with `stdio` attached in private mode, then in the
/// fallback: each spawn must refuse exec with EACCES.
#[track_caller]
fn refused_in_both_modes(stdio: impl FnOnce(&mut Command) -> &mut Command) {
    let Some((mut command, fallback, _report)) = confined(0, SCRATCH, &[], |_| ()) else {
        return;
    };
    stdio(&mut command);
    for mode in ["private", "fallback"] {
        let spawned = command.spawn().map(|mut child| child.wait());
        let error = spawned.expect_err(mode);
        assert_eq!(error.raw_os_error(), Some(libc::EACCES), "{mode}: {error}");
        fallback.store(true, Ordering::Relaxed);
    }
}

/// A network socket on stdin, stdout or stderr refuses exec in private mode
/// and in the fallback.
#[test]
fn a_network_socket_on_any_stdio_refuses_exec_in_both_modes() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let socket = || OwnedFd::from(TcpStream::connect(listener.local_addr().unwrap()).unwrap());
    refused_in_both_modes(|command| command.stdin(socket()));
    refused_in_both_modes(|command| command.stdout(socket()));
    refused_in_both_modes(|command| command.stderr(socket()));
}

/// A terminal on stdin refuses exec in private mode and in the fallback.
#[test]
fn a_terminal_on_stdin_refuses_exec_in_both_modes() {
    let (mut controller, mut terminal) = (-1, -1);
    // SAFETY: two live outputs; no name, termios or window size.
    let opened = unsafe {
        libc::openpty(
            &mut controller,
            &mut terminal,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    assert_eq!(opened, 0, "{}", io::Error::last_os_error());
    // SAFETY: openpty just returned both descriptors; nothing else owns them.
    let (_controller, terminal) = unsafe {
        (
            OwnedFd::from_raw_fd(controller),
            OwnedFd::from_raw_fd(terminal),
        )
    };
    refused_in_both_modes(|command| command.stdin(terminal));
}

/// Spawn the child in the fallback after `edit` breaks a fence: the spawn
/// must refuse exec with `errno`.
#[track_caller]
fn fallback_refused(errno: i32, edit: impl FnOnce(&mut BuildFences)) {
    let Some((mut command, fallback, _report)) = confined(0, SCRATCH, &[], edit) else {
        return;
    };
    fallback.store(true, Ordering::Relaxed);
    let spawned = command.spawn().map(|mut child| child.wait());
    let error = spawned.expect_err("the fallback ran");
    assert_eq!(error.raw_os_error(), Some(errno), "{error}");
}

/// A fallback fence that cannot be installed refuses exec. A descriptor that
/// is not a Landlock ruleset fails `landlock_restrict_self` with EBADFD. An
/// empty seccomp program fails with EACCES before it sets no_new_privs; were
/// that error ignored, Landlock would refuse with EPERM instead.
#[test]
fn a_fallback_fence_that_cannot_be_installed_refuses_exec() {
    fallback_refused(libc::EBADFD, |fences| {
        fences.fallback.filesystem = File::open("/").unwrap().into();
    });
    fallback_refused(libc::EACCES, |fences| {
        fences.fallback.network = BpfProgram::new();
    });
}

/// Spawn the child in private mode, or `None` (skipped) where private mode
/// cannot run here.
fn spawn_private(command: &mut Command, fallback: &AtomicBool) -> Option<Child> {
    // The private tmpfs mounts would hide a test binary under them, and a
    // checkout under them selects the fallback before fork.
    let exe = std::env::current_exe().unwrap();
    let hidden = ["/tmp", "/dev/shm"]
        .iter()
        .any(|root| exe.starts_with(root));
    let what = "a checkout or test binary under /tmp or /dev/shm, or no account entry";
    if skip_unless(!hidden && !fallback.load(Ordering::Relaxed), USERNS, what) {
        return None;
    }
    match command.spawn() {
        Err(error) if error.raw_os_error() == Some(RETRY_DENY_ALL) => {
            skip_unless(
                false,
                USERNS,
                "unprivileged user namespaces are unavailable",
            );
            None
        }
        result => Some(result.unwrap()),
    }
}

/// Run the confirmed private child and check its launcher diagnostic, or `None`
/// (skipped) where private mode cannot run here.
fn private(
    command: &mut Command,
    fallback: &AtomicBool,
    report: Option<StartupReport>,
) -> Option<Run> {
    let child = spawn_private(command, fallback)?;
    let report = report.unwrap();
    assert!(report.private_banner().starts_with(PRIVATE.as_bytes()));
    let (child, _, ()) = report.accept_release(child, |_, _| Ok(())).unwrap();
    let run = finish(child).unwrap();
    Some(run)
}

/// Private mode: its own network namespace with loopback only, so the parent's
/// listener is unreachable, under its own seccomp program; a private writable
/// /tmp and /dev/shm while /var/tmp stays fenced; a fresh devpts holding only
/// `ptmx`, in which it allocates a PTY; the caller's own uid; and one-line
/// account files.
#[test]
fn private_mode_isolates_loopback_scratch_accounts_and_ptys() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let Some((mut command, fallback, report)) = confined(port, SCRATCH, &[], |_| ()) else {
        return;
    };
    let Some(Run { fields, .. }) = private(&mut command, &fallback, report) else {
        return;
    };
    // A host mount granted in place of a fresh one keeps the host's device id,
    // however many PTYs the host has open.
    for (key, path) in [
        ("tmp_dev", "/tmp"),
        ("shm_dev", "/dev/shm"),
        ("pts_dev", "/dev/pts"),
    ] {
        let host = std::fs::metadata(path).unwrap().dev();
        let child = fields.get(key).and_then(|id| id.parse::<u64>().ok());
        assert!(
            child.is_some_and(|id| id != host),
            "{key}: the host's {path} is {host}, in {fields:?}"
        );
    }
    let (eacces, refused) = (libc::EACCES.to_string(), libc::ECONNREFUSED.to_string());
    // SAFETY: no arguments, and it cannot fail.
    let euid = unsafe { libc::geteuid() }.to_string();
    check(
        &fields,
        &[
            ("inet", "0"),
            ("connect", &refused),
            // The private program's EACCES. Without it the capability check
            // answers EPERM: exec drops the namespace's capabilities.
            ("packet", &eacces),
            ("tmp", "0"),
            ("var_tmp", &eacces),
            ("shm", "0"),
            ("euid", &euid),
            ("passwd", "1"),
            ("group", "1"),
            ("pts", "ptmx"),
            // Needs the /dev/ptmx bind and both terminal grants.
            ("pty", "0"),
        ],
    );
}

/// Private mode attaches a bind's held source over its target in the child's
/// own mount namespace: read-only, nosuid and nodev, so the child reaches the
/// source's object under the target's name. The host's target is untouched,
/// and the fallback child sees no binding. A source or target replaced after
/// it was held fails the private setup, so the funnel's retry runs deny-all.
#[test]
fn private_mode_binds_only_the_held_source_over_its_target() {
    let target = alias();
    let directory = target.parent().unwrap();
    let source = directory.join("source");
    std::fs::create_dir_all(directory).unwrap();
    std::fs::write(&source, "source").unwrap();
    std::fs::write(&target, "target").unwrap();
    let id = |path: &Path| object(&std::fs::metadata(path).unwrap());
    let bound = |fences: &mut BuildFences| {
        let held = |path: &Path| OwnedFd::from(File::open(path).unwrap());
        let bind = SameObjectBind::new(&source, held(&source), &target, held(&target));
        fences.private_binds.push(bind.unwrap());
    };
    let Some((mut command, fallback, report)) = confined(0, SCRATCH, &[], bound) else {
        return;
    };
    let host_target = id(&target);
    let bind_banner = report
        .as_ref()
        .map(|r| r.private_banner().to_vec())
        .unwrap_or_default();
    let Some(Run { fields, .. }) = private(&mut command, &fallback, report) else {
        return;
    };
    let banner = format!(
        "Build isolation: {} bound read-only over {}.\n",
        source.display(),
        target.display()
    );
    assert!(String::from_utf8_lossy(&bind_banner).contains(&banner));
    let attached = (libc::ST_RDONLY | libc::ST_NOSUID | libc::ST_NODEV).to_string();
    check(
        &fields,
        &[("alias", &id(&source)), ("alias_flags", &attached)],
    );
    assert_eq!(id(&target), host_target, "the bind reached the host");
    fallback.store(true, Ordering::Relaxed);
    let (stderr, fields) = probe(&mut command).unwrap();
    assert!(!stderr.contains(FALLBACK), "{stderr}");
    check(&fields, &[("alias", &host_target)]);
    for replaced in [&source, &target] {
        let (mut command, _, _report) = confined(0, SCRATCH, &[], bound).unwrap();
        let replacement = directory.join("replacement");
        std::fs::write(&replacement, "replacement").unwrap();
        std::fs::rename(&replacement, replaced).unwrap();
        let error = probe(&mut command).unwrap_err();
        assert_eq!(
            error.raw_os_error(),
            Some(RETRY_DENY_ALL),
            "{replaced:?} replaced after it was held: {error}"
        );
    }
    std::fs::remove_dir_all(directory).unwrap();
}

/// Private mode runs the child as PID 2 of its own PID namespace, with no
/// visible parent, beside a PID 1 that is the build's own init: named
/// `build-init`, its executable and environment refused, and this process's
/// argv cleared in its copy. Its /proc is read-only, nosuid, nodev and noexec, lists only those
/// two processes and no system-wide file, and can be neither remounted nor
/// unmounted. This process's pid names nothing there. Before the child could
/// run, the relay that spawned it sent one record, under its own kernel
/// credentials: the tag, two pids and a handle for each, both reaped by the
/// time the relay was.
#[test]
fn private_mode_runs_the_child_in_its_own_pid_namespace_and_proc() {
    let Some((mut command, fallback, report)) = confined(0, SCRATCH, &[], |_| ()) else {
        return;
    };
    let Some(child) = spawn_private(&mut command, &fallback) else {
        return;
    };
    let (child, _, report) = report
        .unwrap()
        .accept_release(child, |report, _| Ok(report))
        .unwrap();
    let run = finish(child).unwrap();
    assert!(!run.stderr.contains(PRIVATE), "{}", run.stderr);
    let (eperm, eacces) = (libc::EPERM.to_string(), libc::EACCES.to_string());
    let flags = libc::ST_RDONLY | libc::ST_NOSUID | libc::ST_NODEV | libc::ST_NOEXEC;
    check(
        &run.fields,
        &[
            ("pid", "2"),
            ("ppid", "0"),
            ("procs", "1,2"),
            ("proc_flags", &flags.to_string()),
            ("remount", &eperm),
            ("umount", &eperm),
            ("meminfo", &libc::ENOENT.to_string()),
            ("init_comm", "build-init"),
            ("init_exe", &eacces),
            ("init_environ", &eacces),
            ("init_cmdline", "0"),
            ("host", &libc::ESRCH.to_string()),
        ],
    );
    let mut bytes = [0; 17];
    let record = agent_bridle_fdguard::receive_message(report.as_fd(), &mut bytes).unwrap();
    // SAFETY: no arguments, and it cannot fail.
    let uid = unsafe { libc::getuid() };
    assert_eq!(record.credentials, Some((run.pid as i32, uid)));
    assert_eq!(record.len, 16);
    assert_eq!(&bytes[..8], STARTUP_REPORT_TAG);
    let pids =
        [&bytes[8..12], &bytes[12..16]].map(|pid| u32::from_ne_bytes(pid.try_into().unwrap()));
    assert!(
        pids[0] != pids[1] && !pids.contains(&0) && !pids.contains(&run.pid),
        "{pids:?}"
    );
    assert_eq!(record.rights.len(), 2);
    for handle in &record.rights {
        let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", handle.as_raw_fd()));
        let info = info.unwrap();
        assert!(info.lines().any(|line| line == "Pid:\t-1"), "{info}");
    }
    // One record only. This process's copy of the sender lives in `command`.
    // SAFETY: a live socket and one byte of storage.
    let next = unsafe {
        libc::recv(
            report.as_raw_fd(),
            bytes.as_mut_ptr().cast(),
            1,
            libc::MSG_DONTWAIT,
        )
    };
    let error = io::Error::last_os_error();
    assert!(
        next < 0 && error.kind() == io::ErrorKind::WouldBlock,
        "{next}: {error}"
    );
}

/// The relay and init keep a copy of this process's memory, so neither is
/// dumpable: while the build runs, not even an unconfined process with this
/// uid, outside the build, may read their environment.
#[test]
fn private_mode_relay_and_init_are_not_dumpable() {
    // SAFETY: no arguments, and it cannot fail.
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skipping: root may read any process's environment");
        return;
    }
    let Some((mut command, fallback, report)) = confined(0, SCRATCH, &[], |_| ()) else {
        return;
    };
    command.env(THEN, "hold").stdin(Stdio::piped());
    let Some(child) = spawn_private(&mut command, &fallback) else {
        return;
    };
    let (mut child, _, report) = report
        .unwrap()
        .accept_release(child, |report, _| Ok(report))
        .unwrap();
    let mut bytes = [0; 17];
    agent_bridle_fdguard::receive_message(report.as_fd(), &mut bytes).unwrap();
    let init = u32::from_ne_bytes(bytes[8..12].try_into().unwrap());
    // The spawn returned once both had closed the exec-status pipe, which each
    // does only after it hardened.
    for pid in [child.id(), init] {
        let environ = File::open(format!("/proc/{pid}/environ")).map(drop);
        assert!(
            environ
                .as_ref()
                .is_err_and(|error| error.kind() == io::ErrorKind::PermissionDenied),
            "{pid}: {environ:?}"
        );
    }
    drop(child.stdin.take());
    let run = finish(child).unwrap();
    assert!(!run.stderr.contains(PRIVATE), "{}", run.stderr);
    assert_eq!(run.status.code(), Some(0));
}

/// The relay ends as the child did: with its exit code, or killed by the same
/// signal. The child leads its own process group, so `kill(0, SIGKILL)` there
/// reaches nothing outside its namespace, not even the group the caller
/// spawned it into.
#[test]
fn private_mode_mirrors_the_child_and_signals_only_its_own_group() {
    let mut sleeper = Command::new("sleep")
        .arg("600")
        .process_group(0)
        .spawn()
        .unwrap();
    let group = sleeper.id() as i32;
    for (then, code, signal) in [
        ("exit", Some(7), None),
        ("kill-group", None, Some(libc::SIGKILL)),
    ] {
        let Some((mut command, fallback, report)) = confined(0, SCRATCH, &[], |_| ()) else {
            break;
        };
        command.env(THEN, then).process_group(group);
        let Some(run) = private(&mut command, &fallback, report) else {
            break;
        };
        assert_eq!(
            (run.status.code(), run.status.signal()),
            (code, signal),
            "{then}"
        );
        assert!(
            sleeper.try_wait().unwrap().is_none(),
            "{then}: the caller's process group was signalled"
        );
    }
    sleeper.kill().unwrap();
    sleeper.wait().unwrap();
}

/// A process the child leaves behind dies with the namespace before the relay
/// exits: once the relay is reaped, no grandchild, even one in its own process
/// group, still holds the lock it inherited.
#[test]
fn private_mode_ends_every_process_before_the_relay_exits() {
    let Some((mut command, fallback, report)) = confined(0, SCRATCH, &[], |_| ()) else {
        return;
    };
    let lock = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("build-isolation-lock-{}", std::process::id()));
    let file = File::create(&lock).unwrap();
    command.env(THEN, "linger").env(LOCK, &lock);
    let run = private(&mut command, &fallback, report);
    std::fs::remove_file(&lock).unwrap();
    let Some(run) = run else {
        return;
    };
    assert_eq!(run.status.code(), Some(0), "the grandchild took the lock");
    // SAFETY: a live descriptor.
    let free = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    assert_eq!(
        free,
        0,
        "a grandchild outlived the relay: {}",
        io::Error::last_os_error()
    );
}

#[path = "support/pressure.rs"]
mod pressure;

/// A child with pressured diagnostic output must reach the intended executable.
/// The exec'd probe's stdout and exit status witness the complete handoff.
fn private_exec_under_pressure(mode: &str) {
    let Some((mut command, fallback, report)) = confined(0, SCRATCH, &[], |_| ()) else {
        return;
    };
    let (stderr, rescue) = pressure::delegated_stderr(mode);
    command.env(PROBE_STDERR_TO_STDOUT, "1").stderr(stderr);
    let Some(child) = spawn_private(&mut command, &fallback) else {
        return;
    };
    let (child, _, ()) = report
        .unwrap()
        .accept_release(child, |_, _| Ok(()))
        .unwrap();
    let output = child.wait_with_output().unwrap();
    if let Some(rescue) = rescue {
        rescue.finish();
    }
    // The witness proves entry. Diagnostics after the redirect may accompany it.
    assert!(
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .any(|line| line.starts_with("PROBE ")),
        "intended command did not reach exec"
    );
    assert!(output.status.success(), "{:?}", output.status);
}

#[test]
fn private_command_execs_with_full_stderr() {
    private_exec_under_pressure("full");
}

#[test]
fn private_command_execs_with_disconnected_stderr() {
    private_exec_under_pressure("disconnected");
}
