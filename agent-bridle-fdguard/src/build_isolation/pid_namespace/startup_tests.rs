//! Exercise the pre-exec relay with two ordinary fixture children. Init has
//! no kernel namespace teardown dependency, so even reversed reaping order
//! can be tested without wedging the runner.

use super::*;
use std::io::Read;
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
    let mut sent = Vec::new();
    for status in [(libc::SIGSTOP << 8) | 0x7f, 7 << 8] {
        dispatch_status(status, 23, |fd, signal| sent.push((fd, signal)));
    }
    assert_eq!(sent, [(23, libc::SIGKILL)]);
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
        if case == "send" {
            check(libc::shutdown(receiver.as_raw_fd(), libc::SHUT_RD)).unwrap();
        }
        let mut cmd = Command::new("true");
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
            spawn_members(
                sender.as_raw_fd(),
                |life, ready| fixture_init(life, ready, writer.as_raw_fd()),
                |keep| {
                    if mode == "harden" {
                        return Err(io::Error::from_raw_os_error(libc::EACCES));
                    }
                    check(disposition(libc::SIGCHLD, libc::SIG_DFL))?;
                    // Keep the fixture's wait journal alongside the relay handles.
                    let mut fds = [-1; 6];
                    fds[..keep.len()].copy_from_slice(keep);
                    fds[keep.len()] = writer.as_raw_fd();
                    close_all_except(&mut fds[..=keep.len()])?;
                    if mode == "sweep" {
                        // The relay has already lost its copy of std's status fd.
                        return Err(io::Error::from_raw_os_error(libc::EIO));
                    }
                    Ok(())
                },
                |pid, fd| {
                    record_pid(writer.as_raw_fd(), pid);
                    wait_member(pid, fd)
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
        let result = cmd.spawn();
        drop(cmd);
        if matches!(case.as_str(), "ignore" | "no-cldwait" | "mask") {
            let status = result.unwrap().wait().unwrap();
            if case == "mask" {
                assert_eq!(status.signal(), Some(libc::SIGTERM));
            } else {
                assert_eq!(status.code(), Some(7));
            }
            return;
        }
        let error = match result {
            Err(error) => Some(error),
            Ok(mut child) => {
                child.wait().unwrap();
                None
            }
        };
        let mut byte = 0u8;
        let dest = (&mut byte as *mut u8).cast();
        assert_eq!(
            libc::recv(receiver.as_raw_fd(), dest, 1, libc::MSG_DONTWAIT),
            0,
            "unexpected startup report on {case}"
        );
        assert_eq!(
            libc::recv(entered.as_raw_fd(), dest, 1, libc::MSG_DONTWAIT),
            0,
            "payload released on {case}"
        );
        assert_eq!(
            error.and_then(|e| e.raw_os_error()),
            Some(libc::ECANCELED),
            "spawn on {case}"
        );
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
        assert_ne!(first_wait, init, "namespace init waited on before payload");
        assert_eq!(read_pid(), init, "init must be the second wait");
    }
}
