//! Kernel proofs of `build_isolation::confine`'s pre-exec hook, through the
//! public API: the deny-all fallback, the deny-all retry after a failed private
//! setup, the stdio refusal, the refusal of a fallback fence that cannot be
//! installed and, where user namespaces work, private mode. The child is this
//! test binary's `child` fixture, which reports what it reached.
//!
//! A leg whose prerequisite is missing skips. It fails instead when
//! `BRIDLE_REQUIRE_LANDLOCK` is set (every leg) or `BRIDLE_REQUIRE_USERNS` is
//! set (the private leg).

#![cfg(target_os = "linux")]

use agent_bridle_fdguard::build_isolation::{
    confine, BuildFences, Fences, FALLBACK, PRIVATE, RETRY_DENY_ALL,
};
use linux_raw_sys::landlock as ll;
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule,
};
use std::collections::BTreeMap;
use std::fs::File;
use std::io;
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

const PORT: &str = "BRIDLE_BUILD_ISOLATION_PORT";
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
/// of /dev/pts and whether it could allocate a PTY.
#[test]
#[ignore = "child-process entrypoint run by the legs below"]
fn child() {
    let Ok(port) = std::env::var(PORT) else {
        return;
    };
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
    println!(
        "\nPROBE inet={} connect={} packet={packet} tmp={} var_tmp={} shm={} tmp_dev={} shm_dev={} pts_dev={} euid={euid} passwd={} group={} pts={} pty={pty}",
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
    );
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

/// The child command, confined, and its fallback flag. `edit` may break a
/// fence first. `None` (skipped) without Landlock.
fn confined(
    port: u16,
    scratch: u64,
    roots: &[&Path],
    edit: impl FnOnce(&mut BuildFences),
) -> Option<(Command, Arc<AtomicBool>)> {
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
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut fences = BuildFences {
        private: Fences {
            filesystem: private,
            network: sockets(SeccompCmpOp::Eq, libc::AF_PACKET),
        },
        fallback: Fences {
            filesystem: fallback,
            network: sockets(SeccompCmpOp::Ne, libc::AF_UNIX),
        },
    };
    edit(&mut fences);
    let flag = confine(&mut command, fences, (scratch, &[]), roots.iter().copied());
    Some((command, flag.unwrap()))
}

/// Run the child to completion: its stderr and its `PROBE` fields.
fn probe(command: &mut Command) -> io::Result<(String, BTreeMap<String, String>)> {
    let output = command.output()?;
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
    Ok((stderr, fields))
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
    let Some((mut command, fallback)) = confined(port, SCRATCH, &[Path::new("/tmp")], |_| ())
    else {
        return;
    };
    assert!(
        fallback.load(Ordering::Relaxed),
        "a /tmp root selects the fallback"
    );
    let (stderr, fields) = probe(&mut command).unwrap();
    assert!(stderr.starts_with(FALLBACK), "{stderr}");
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
    let Some((mut command, fallback)) = confined(0, scratch, &[], |_| ()) else {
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
    assert!(stderr.starts_with(FALLBACK), "{stderr}");
    check(&fields, &[("inet", &libc::EACCES.to_string())]);
}

/// Spawn the child with `stdio` attached in private mode, then in the
/// fallback: each spawn must refuse exec with EACCES.
#[track_caller]
fn refused_in_both_modes(stdio: impl FnOnce(&mut Command) -> &mut Command) {
    let Some((mut command, fallback)) = confined(0, SCRATCH, &[], |_| ()) else {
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
    let Some((mut command, fallback)) = confined(0, SCRATCH, &[], edit) else {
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

/// Private mode: its own network namespace with loopback only, so the parent's
/// listener is unreachable, under its own seccomp program; a private writable
/// /tmp and /dev/shm while /var/tmp stays fenced; a fresh devpts holding only
/// `ptmx`, in which it allocates a PTY; the caller's own uid; and one-line
/// account files.
#[test]
fn private_mode_isolates_loopback_scratch_accounts_and_ptys() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let Some((mut command, fallback)) = confined(port, SCRATCH, &[], |_| ()) else {
        return;
    };
    // The private tmpfs mounts would hide a test binary under them, and a
    // checkout under them selects the fallback before fork.
    let exe = std::env::current_exe().unwrap();
    let hidden = ["/tmp", "/dev/shm"]
        .iter()
        .any(|root| exe.starts_with(root));
    let what = "a checkout or test binary under /tmp or /dev/shm, or no account entry";
    if skip_unless(!hidden && !fallback.load(Ordering::Relaxed), USERNS, what) {
        return;
    }
    let (stderr, fields) = match probe(&mut command) {
        Err(error) if error.raw_os_error() == Some(RETRY_DENY_ALL) => {
            skip_unless(
                false,
                USERNS,
                "unprivileged user namespaces are unavailable",
            );
            return;
        }
        result => result.unwrap(),
    };
    assert!(stderr.starts_with(PRIVATE), "{stderr}");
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
