//! Exercise the pre-exec relay with two ordinary fixture children. Init has
//! no kernel namespace teardown dependency, so even reversed reaping order
//! can be tested without wedging the runner.

use super::*;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::Command;

const CASE: &str = "FDGUARD_STARTUP_CASE";

fn run_case(case: &str) {
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            concat!(module_path!(), "::fixture")
                .split_once("::")
                .unwrap()
                .1,
            "--ignored",
            "--nocapture",
        ])
        .env(CASE, case)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
}

#[test]
fn failed_startup_send_refuses_spawn_and_collects_both_children() {
    run_case("send");
}

#[test]
fn hardening_failure_withholds_report_and_payload() {
    run_case("harden");
}

#[test]
fn sweep_failure_withholds_report_and_payload() {
    run_case("sweep");
}

#[test]
fn children_are_waitable_from_clone_and_payload_inherits_ignore() {
    run_case("ignore");
}

#[test]
fn children_are_waitable_from_clone_and_payload_inherits_no_cldwait() {
    run_case("no-cldwait");
}

#[test]
fn relay_mirrors_a_signal_blocked_at_spawn() {
    run_case("mask");
}

/// A ptrace stop must deliver SIGKILL through the payload handle before
/// waiting again. Terminal statuses consume no signal authority.
#[test]
fn stopped_payload_dispatches_sigkill_to_its_handle() {
    use std::cell::RefCell;
    let sent = RefCell::new(Vec::new());
    let kill = |fd, signal| {
        sent.borrow_mut().push((fd, signal));
        Ok(())
    };
    let stopped = (libc::SIGSTOP << 8) | 0x7f;
    assert_eq!(dispatch_status(stopped, 23, kill).unwrap(), None);
    assert_eq!(*sent.borrow(), [(23, libc::SIGKILL)]);
    sent.borrow_mut().clear();
    assert_eq!(
        dispatch_status(7 << 8, 23, kill).unwrap(),
        Some(Mirror::Exit(7))
    );
    assert!(sent.borrow().is_empty());

    // Exercise the production wait loop with distinct pid and handle values.
    // A denied dispatch must start namespace teardown before the next wait.
    let teardown = std::cell::Cell::new(false);
    let mut statuses = [stopped, 7 << 8].into_iter();
    let outcome = wait_member_with(
        71,
        23,
        |pid| {
            assert_eq!(pid, 71);
            let status = statuses.next().unwrap();
            if status != stopped {
                assert!(teardown.get(), "wait resumed before namespace teardown");
            }
            Ok(status)
        },
        |fd, signal| {
            assert_eq!((fd, signal), (23, libc::SIGKILL));
            Err(io::Error::from_raw_os_error(libc::EACCES))
        },
        || teardown.set(true),
    );
    assert_eq!(outcome, Mirror::Exit(7));
    assert!(statuses.next().is_none());
}

#[test]
fn launcher_must_own_a_waitable_relay() {
    run_case("launcher");
}

/// A queued pair of pidfds cannot authorize a release to a vanished peer.
#[test]
fn lost_gate_peer_refuses_the_queued_report() {
    run_case("lost");
}

/// A stopped payload cannot cooperate in a startup failure.
#[test]
fn failed_startup_cancels_a_stopped_payload_by_handle() {
    run_case("stopped");
}

/// The caller must receive the hardening diagnostic after both waits even
/// with a full blocking pipe or with SIGPIPE at its default disposition.
#[test]
fn hardening_failure_survives_backpressured_stderr() {
    run_case("full-nonblocking");
    run_case("full");
}

#[test]
fn hardening_failure_survives_disconnected_stderr() {
    run_case("disconnected");
}

fn delegated_stderr(mode: &str) -> (std::process::Stdio, Option<std::fs::File>) {
    let mut pipe = [-1; 2];
    // SAFETY: both slots receive fresh owned descriptors.
    unsafe {
        check(libc::pipe2(
            pipe.as_mut_ptr(),
            libc::O_CLOEXEC | libc::O_NONBLOCK,
        ))
        .unwrap();
        let reader = std::fs::File::from_raw_fd(pipe[0]);
        let mut writer = std::fs::File::from_raw_fd(pipe[1]);
        if mode == "disconnected" {
            return (writer.into(), None);
        }
        // Fill down to the last byte, then optionally restore blocking writes.
        for bytes in [&[0; 4096][..], &[0][..]] {
            loop {
                match writer.write(bytes) {
                    Ok(_) => (),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => panic!("{e}"),
                }
            }
        }
        if mode == "full" {
            check(libc::fcntl(pipe[1], libc::F_SETFL, 0)).unwrap();
        }
        (writer.into(), Some(reader))
    }
}

unsafe fn sigchld() -> libc::sigaction {
    // SAFETY: live output storage; no new disposition.
    unsafe {
        let mut action = std::mem::zeroed();
        libc::sigaction(libc::SIGCHLD, std::ptr::null(), &mut action);
        action
    }
}

unsafe fn term_mask(how: i32) -> io::Result<()> {
    // SAFETY: initialize the set before applying it to the fork child.
    unsafe {
        let mut set = std::mem::zeroed();
        check(libc::sigemptyset(&mut set))?;
        check(libc::sigaddset(&mut set, libc::SIGTERM))?;
        check(libc::sigprocmask(how, &set, std::ptr::null_mut()))
    }
}

/// Writes are causally ordered by init readiness and the relay's wait loop.
unsafe fn record_pid(journal: i32, pid: i32) {
    let bytes = pid.to_ne_bytes();
    // SAFETY: four bytes of stack storage, one writer at a time.
    if unsafe { libc::write(journal, bytes.as_ptr().cast(), bytes.len()) } != bytes.len() as isize {
        unsafe { libc::_exit(3) };
    }
}

unsafe fn fixture_init(life: i32, ready: i32, journal: i32) {
    // SAFETY: the first clone owns its descriptor table and never returns.
    unsafe {
        record_pid(journal, libc::getpid());
        let inherited = sigchld();
        if inherited.sa_sigaction != libc::SIG_DFL || inherited.sa_flags & libc::SA_NOCLDWAIT != 0 {
            libc::_exit(2);
        }
        if close_all_except(&mut [life, ready]).is_err()
            || libc::write(ready, b"R".as_ptr().cast(), 1) != 1
        {
            libc::_exit(3);
        }
        libc::close(ready);
        let mut byte = 0u8;
        libc::read(life, (&mut byte as *mut u8).cast(), 1);
        libc::_exit(0);
    }
}

/// Only this subprocess owns/adopts the relay's children. WNOHANG detects
/// either an uncollected zombie or a live orphan at the spawn boundary.
#[test]
#[ignore = "subprocess fixture"]
fn fixture() {
    let case = std::env::var(CASE).unwrap();
    if case == "launcher" {
        // The test harness parent retains its own disposition.
        unsafe {
            let original = sigchld();
            for (handler, flags) in [(libc::SIG_IGN, 0), (libc::SIG_DFL, libc::SA_NOCLDWAIT)] {
                let mut action = original;
                action.sa_sigaction = handler;
                action.sa_flags = flags;
                check(libc::sigaction(
                    libc::SIGCHLD,
                    &action,
                    std::ptr::null_mut(),
                ))
                .unwrap();
                assert_eq!(
                    report_channel().err().and_then(|e| e.raw_os_error()),
                    Some(libc::ECHILD),
                    "auto-reaping launcher accepted"
                );
            }
            check(libc::sigaction(
                libc::SIGCHLD,
                &original,
                std::ptr::null_mut(),
            ))
            .unwrap();
        }
        return;
    }
    let (receiver, sender) = report_channel().unwrap();
    let (entered, witness) = UnixStream::pair().unwrap();
    let (mut journal, writer) = UnixStream::pair().unwrap();
    // SAFETY: this dedicated subprocess owns its subreaper setting. All of
    // the closure's mutations and forks below take place in the pre-exec child.
    unsafe {
        check(libc::prctl(
            libc::PR_SET_CHILD_SUBREAPER,
            1 as libc::c_ulong,
        ))
        .unwrap();
        if matches!(case.as_str(), "send" | "stopped") {
            check(libc::shutdown(receiver.handles.as_raw_fd(), libc::SHUT_RD)).unwrap();
        }
        let mut cmd = Command::new("true");
        let pressure = matches!(case.as_str(), "full" | "full-nonblocking" | "disconnected");
        let _stderr_reader = if pressure {
            let (stderr, reader) = delegated_stderr(&case);
            cmd.stderr(stderr);
            reader
        } else {
            None
        };
        let invalid_fences = Fences {
            filesystem: std::fs::File::open("/dev/null").unwrap().into(),
            network: Vec::new(),
        };
        let mode = case.clone();
        cmd.pre_exec(move || {
            let mode = mode.as_str();
            let mut action = sigchld();
            if mode == "ignore" {
                action.sa_sigaction = libc::SIG_IGN;
            } else if mode == "no-cldwait" {
                action.sa_flags |= libc::SA_NOCLDWAIT;
            }
            check(libc::sigaction(
                libc::SIGCHLD,
                &action,
                std::ptr::null_mut(),
            ))?;
            if mode == "mask" {
                term_mask(libc::SIG_BLOCK)?;
            }
            let killed = std::cell::Cell::new(false);
            let payload_handle = std::cell::Cell::new(-1);
            let init_handle = std::cell::Cell::new(-1);
            let init_killed = std::cell::Cell::new(false);
            spawn_members(
                sender.raw(),
                |life, ready| fixture_init(life, ready, writer.as_raw_fd()),
                |keep| {
                    init_handle.set(keep[1]);
                    payload_handle.set(keep[2]);
                    if pressure {
                        // Run the production hardening path with a non-ruleset fd.
                        return setup_relay(keep, &invalid_fences);
                    }
                    if matches!(mode, "stopped" | "lost") {
                        let (sig, flags) = if mode == "stopped" {
                            (libc::SIGSTOP, libc::WSTOPPED)
                        } else {
                            (libc::SIGKILL, libc::WEXITED | libc::WNOWAIT)
                        };
                        let payloadfd = keep[2];
                        signal_pidfd(payloadfd, sig)?;
                        let mut info = std::mem::zeroed();
                        check(libc::waitid(
                            libc::P_PIDFD,
                            payloadfd as u32,
                            &mut info,
                            flags,
                        ))?;
                    }
                    if mode == "harden" {
                        return Err(io::Error::from_raw_os_error(libc::EACCES));
                    }
                    check(disposition(libc::SIGCHLD, libc::SIG_DFL))?;
                    // Keep the fixture's wait journal alongside the relay handles.
                    let mut fds = [-1; 7];
                    fds[..keep.len()].copy_from_slice(keep);
                    fds[keep.len()] = writer.as_raw_fd();
                    close_all_except(&mut fds[..=keep.len()])?;
                    if mode == "sweep" {
                        // The relay has already lost its copy of std's status fd.
                        return Err(io::Error::from_raw_os_error(libc::EIO));
                    }
                    Ok(())
                },
                |fd, sig| {
                    if sig == libc::SIGKILL && fd == payload_handle.get() {
                        killed.set(true);
                    }
                    if sig == libc::SIGKILL && fd == init_handle.get() {
                        init_killed.set(true);
                    }
                    signal_pidfd(fd, sig)
                },
                |pid, fd, teardown| {
                    if fd == init_handle.get() && !init_killed.get() {
                        record_pid(writer.as_raw_fd(), -2);
                    }
                    if mode == "stopped" && fd == payload_handle.get() && !killed.get() {
                        // Rescue this fixture at the first wait on the old implementation.
                        record_pid(writer.as_raw_fd(), -1);
                        signal_pidfd(fd, libc::SIGKILL).unwrap();
                    }
                    record_pid(writer.as_raw_fd(), pid);
                    wait_member(pid, fd, teardown)
                },
            )?;
            check(libc::write(witness.as_raw_fd(), b"P".as_ptr().cast(), 1) as i32)?;
            let inherited = sigchld();
            if inherited.sa_sigaction != action.sa_sigaction
                || (inherited.sa_flags ^ action.sa_flags) & libc::SA_NOCLDWAIT != 0
            {
                libc::_exit(4);
            }
            if mode == "mask" {
                term_mask(libc::SIG_UNBLOCK)?;
                libc::kill(libc::getpid(), libc::SIGTERM);
            }
            libc::_exit(7);
        });
        let handles = receiver.handles.try_clone().unwrap();
        let result = cmd.spawn();
        drop(cmd);
        if matches!(case.as_str(), "ignore" | "no-cldwait" | "mask") {
            let mut child = result.unwrap();
            receiver.released(&mut child).unwrap();
            let status = child.wait().unwrap();
            if case == "mask" {
                assert_eq!(status.signal(), Some(libc::SIGTERM));
            } else {
                assert_eq!(status.code(), Some(7));
            }
            return;
        }
        let error = match result {
            Err(error) => Some(error),
            Ok(mut child) => match receiver.released(&mut child) {
                Err(error) => Some(error),
                Ok(_) => {
                    child.wait().unwrap();
                    None
                }
            },
        };
        let mut byte = 0u8;
        let dest = (&mut byte as *mut u8).cast();
        assert_eq!(
            libc::recv(handles.as_raw_fd(), dest, 1, libc::MSG_DONTWAIT),
            isize::from(case == "lost"),
            "unexpected startup report on {case}"
        );
        assert_eq!(
            libc::recv(entered.as_raw_fd(), dest, 1, libc::MSG_DONTWAIT),
            0,
            "payload released on {case}"
        );
        if pressure || matches!(case.as_str(), "harden" | "sweep") {
            assert_eq!(
                error.map(|e| e.to_string()).as_deref(),
                Some("Build supervisor could not be confined; build stopped."),
                "caller hardening diagnostic on {case}"
            );
        } else {
            assert_eq!(
                error.and_then(|e| e.raw_os_error()),
                Some(libc::ECANCELED),
                "spawn on {case}"
            );
        }
        assert_eq!(
            libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG),
            -1,
            "uncollected member on {case}"
        );
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::ECHILD)
        );
        let mut read_pid = || {
            let mut bytes = [0; 4];
            journal.read_exact(&mut bytes).unwrap();
            i32::from_ne_bytes(bytes)
        };
        let init = read_pid();
        let first_wait = read_pid();
        assert_ne!(first_wait, -1, "payload wait preceded cancellation");
        assert_ne!(first_wait, init, "namespace init waited on before payload");
        assert_eq!(read_pid(), init, "init must be the second wait");
    }
}
