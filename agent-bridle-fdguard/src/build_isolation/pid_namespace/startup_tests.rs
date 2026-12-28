//! Exercise the pre-exec relay with two ordinary fixture children. Init has
//! no kernel namespace teardown dependency, so even reversed reaping order
//! can be tested without wedging the runner.

use super::*;
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule,
};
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

/// This thread's `call` fails with EACCES where it matches `rules`, or always
/// if there are none.
fn refuse(call: i64, rules: Vec<SeccompRule>) {
    let program: BpfProgram = SeccompFilter::new(
        [(call, rules)].into(),
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EACCES as u32),
        std::env::consts::ARCH.try_into().unwrap(),
    )
    .unwrap()
    .try_into()
    .unwrap();
    seccompiler::apply_filter(&program).unwrap();
}

/// This thread's `waitid` on a pidfd fails with EACCES; `waitpid` still works.
fn refuse_pidfd_waits() {
    let pidfd = SeccompCondition::new(
        0,
        SeccompCmpArgLen::Dword,
        SeccompCmpOp::Eq,
        libc::P_PIDFD as u64,
    )
    .unwrap();
    refuse(
        libc::SYS_waitid,
        vec![SeccompRule::new(vec![pidfd]).unwrap()],
    );
}

/// This thread's blocking `waitid` on a pidfd fails with EACCES; a `WNOHANG`
/// check and `waitpid` still work.
fn refuse_blocking_pidfd_waits() {
    let condition =
        |arg, op, value| SeccompCondition::new(arg, SeccompCmpArgLen::Dword, op, value).unwrap();
    let pidfd = condition(0, SeccompCmpOp::Eq, libc::P_PIDFD as u64);
    let blocking = condition(3, SeccompCmpOp::MaskedEq(libc::WNOHANG as u64), 0);
    refuse(
        libc::SYS_waitid,
        vec![SeccompRule::new(vec![pidfd, blocking]).unwrap()],
    );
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
    assert_eq!(outcome.unwrap(), Mirror::Exit(7));
    assert!(statuses.next().is_none());
}

#[test]
fn launcher_must_own_a_waitable_relay() {
    run_case("launcher");
}

/// A relay that dies before publishing its decision cannot release the payload.
#[test]
fn relay_loss_before_confirmation_withholds_payload_entry() {
    run_case("relay-loss");
}

/// A local observation failure must return with both live members collected.
#[test]
fn observer_error_cancels_and_collects_live_members() {
    run_case("observer");
}

/// Model a candidate pidfd naming another thread's child after ownership loss.
/// Record any use of its signal authority without delivering a signal.
#[test]
fn lost_wait_ownership_never_uses_the_candidate_handle() {
    let (send, recv) = std::sync::mpsc::channel();
    let (done, wait) = std::sync::mpsc::channel();
    let owner = std::thread::spawn(move || {
        let mut other = Command::new("true").spawn().unwrap();
        send.send(other.id()).unwrap();
        wait.recv().unwrap();
        other.wait().unwrap();
    });
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, recv.recv().unwrap(), 0u32) } as i32;
    check(fd).unwrap();
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut signals = Vec::new();
    let used = startup::with_waitable_relay(&fd, || {
        signals.push((fd.as_raw_fd(), libc::SIGKILL));
        Ok(())
    });
    done.send(()).unwrap();
    owner.join().unwrap();
    assert!(
        signals.is_empty(),
        "signal authority used after loss of wait ownership"
    );
    assert_eq!(used.unwrap_err().raw_os_error(), Some(libc::ECHILD));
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

/// Local member validation is part of startup, while a live payload can still be canceled.
#[test]
fn validation_refusal_collects_the_live_members() {
    run_case("validation");
}

/// A validator that panics still leaves the relay cancelled and collected.
#[test]
fn panicking_validator_still_collects_the_relay() {
    run_case("panic");
}

/// A relay that released and then exited without its receipt is refused,
/// even when a fork alias of its endpoint takes the acceptance byte.
#[test]
fn an_exited_relay_without_a_receipt_is_refused() {
    run_case("dead-after-release");
}

/// A refused pidfd wait in the launcher still collects the relay by number,
/// among this thread's children only, and the relay still collects both
/// members.
#[test]
fn a_refused_pidfd_wait_still_collects_the_relay() {
    run_case("pidfd-wait-refused");
}

/// A relay that stops the build is still collected when the launcher's
/// blocking pidfd wait is refused, and the caller gets the hardening
/// diagnostic.
#[test]
fn a_refused_pidfd_wait_still_collects_a_relay_that_stopped_the_build() {
    run_case("harden-wait-refused");
}

/// A launcher that may not shut down its endpoint still cancels the relay,
/// and the relay still collects both members.
#[test]
fn a_refused_shutdown_still_cancels_the_relay() {
    run_case("shutdown-refused");
}

/// A launcher that may neither shut down nor send ends the relay through its
/// pidfd, never by number, rather than wait on it.
#[test]
fn a_refused_cancellation_ends_the_relay() {
    run_case("cancel-refused");
}

/// A launcher that may not end the relay either returns the refusal at once
/// rather than wait on a relay that never heard it.
#[test]
fn a_refused_kill_returns_rather_than_waits() {
    run_case("kill-refused");
}

/// A launcher that cannot tell whether an accepted relay still runs ends it,
/// rather than wait out the build.
#[test]
fn an_unchecked_acceptance_ends_the_relay() {
    run_case("exit-check-refused");
}

/// A launcher refused the signal through the relay's pidfd returns that
/// refusal. It does not fall back to a signal by number, which a policy may
/// still allow.
#[test]
fn a_refused_pidfd_kill_never_falls_back_to_a_number() {
    run_case("kill-pidfd-only-refused");
}

/// A launcher that may not signal an accepted relay through its pidfd returns
/// at once rather than wait out the build, and never signals it by number.
#[test]
fn a_refused_kill_after_acceptance_returns_rather_than_waits() {
    run_case("exit-kill-refused");
}

/// An acceptance send refused while the relay still waits is cancelled, so
/// the relay collects its members and confirms that before the launcher
/// returns.
#[test]
fn a_refused_acceptance_send_still_cancels() {
    run_case("accept-send-refused");
}

/// Acceptance returns the relay's own pidfd. Once another waiter collects
/// the relay, a signal through it fails rather than following the number.
#[test]
fn the_returned_relay_handle_outlives_its_number() {
    run_case("lost-after-acceptance");
}

/// Neither fallback reaches by number a child of another thread, which a
/// number freed by a competing waiter can name.
#[test]
fn fallbacks_never_reach_a_sibling_threads_child() {
    let (sender, children) = std::sync::mpsc::channel();
    let (finish, finished) = std::sync::mpsc::channel::<()>();
    let sibling = std::thread::spawn(move || {
        let mut child = Command::new("cat")
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        sender.send((child.id(), child.stdin.take())).unwrap();
        finished.recv().unwrap();
        child.wait()
    });
    let (pid, input) = children.recv().unwrap();
    startup::kill_relay(libc::P_PID, pid).unwrap();
    drop(input);
    // SAFETY: a zeroed siginfo is valid; WNOWAIT leaves the child waitable.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    check(unsafe { libc::waitid(libc::P_PID, pid, &mut info, libc::WEXITED | libc::WNOWAIT) })
        .unwrap();
    let signaled = info.si_code != libc::CLD_EXITED;
    startup::collect_relay(pid, libc::P_PIDFD, u32::MAX).unwrap();
    let flags = libc::WEXITED | libc::WNOWAIT | libc::WNOHANG;
    // SAFETY: as above.
    let collected = unsafe { libc::waitid(libc::P_PID, pid, &mut info, flags) } != 0;
    finish.send(()).unwrap();
    let reaped = sibling.join().unwrap();
    assert!(!signaled, "a fallback signaled another thread's child");
    assert!(!collected, "a fallback collected another thread's child");
    // The owning thread still collects its child.
    reaped.unwrap();
}

/// Refusal relinquishes the caller's Child even when raw waitid collected the relay.
#[test]
fn public_refusal_returns_no_reaped_child() {
    let (report, senders) = report_channel().unwrap();
    drop(senders);
    let child = Command::new("true").spawn().unwrap();
    let pid = child.id();
    let returned = report.accept_release(child, |_, _| Ok(())).ok();
    assert!(returned.is_none(), "refusal left a signal-capable Child");
    assert_eq!(
        unsafe { libc::waitpid(pid as i32, std::ptr::null_mut(), libc::WNOHANG) },
        -1
    );
    assert_eq!(
        io::Error::last_os_error().raw_os_error(),
        Some(libc::ECHILD)
    );
}

#[test]
fn pre_exec_death_can_release_without_an_image_witness() {
    run_case("before-exec");
}

#[test]
fn fast_exec_releases_with_an_independent_image_witness() {
    run_case("fast-exec");
}

/// Reap during validation and record whether the now-unowned relay was accepted.
#[test]
fn wait_ownership_lost_during_validation_withholds_acceptance() {
    run_case("lost-during-validation");
}

/// A denied payload wait must recover the real status from the retained handle.
#[test]
fn member_wait_error_recovers_the_terminal_status() {
    run_case("wait-payload");
}

/// A failed init wait is still owed when reporting a setup refusal.
#[test]
fn init_wait_error_must_be_collected_before_refusal() {
    run_case("wait-init");
}

/// If neither wait interface can collect init, the launcher must withhold the
/// setup diagnostic reserved for a collected refusal.
#[test]
fn two_failed_waits_do_not_certify_collection() {
    run_case("unverified-init");
}

#[path = "../../../tests/support/pressure.rs"]
mod pressure;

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
        let control_probe = matches!(
            case.as_str(),
            "before-exec" | "fast-exec" | "lost-during-validation" | "dead-after-release"
        )
        .then(|| sender.control.try_clone().unwrap());
        let mut cmd = Command::new(match case.as_str() {
            "validation"
            | "observer"
            | "panic"
            | "pidfd-wait-refused"
            | "shutdown-refused"
            | "cancel-refused"
            | "kill-refused"
            | "exit-check-refused"
            | "kill-pidfd-only-refused"
            | "exit-kill-refused"
            | "accept-send-refused"
            | "lost-after-acceptance" => "cat",
            "fast-exec" | "before-exec" | "lost-during-validation" => "echo",
            _ => "true",
        });
        if matches!(
            case.as_str(),
            "fast-exec" | "before-exec" | "lost-during-validation"
        ) {
            cmd.arg("IMAGE");
        }
        cmd.stdout(std::process::Stdio::piped());
        cmd.stdin(std::process::Stdio::piped());
        let pressure = matches!(case.as_str(), "full" | "full-nonblocking" | "disconnected");
        let rescue = if pressure {
            let (stderr, reader) = pressure::delegated_stderr(&case);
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
                    if matches!(mode, "harden" | "harden-wait-refused") {
                        return Err(io::Error::from_raw_os_error(libc::EACCES));
                    }
                    check(disposition(libc::SIGCHLD, libc::SIG_DFL))?;
                    // Keep the fixture's wait journal alongside the relay handles.
                    let mut fds = [-1; 8];
                    fds[..keep.len()].copy_from_slice(keep);
                    fds[keep.len()] = writer.as_raw_fd();
                    close_all_except(&mut fds[..=keep.len()])?;
                    if matches!(mode, "sweep" | "wait-init" | "unverified-init") {
                        // The relay has already lost its copy of std's status fd.
                        return Err(io::Error::from_raw_os_error(libc::EIO));
                    }
                    Ok(())
                },
                |status| {
                    if mode == "relay-loss" {
                        libc::_exit(23);
                    }
                    send_byte(status, startup::RELEASED)?;
                    if mode == "dead-after-release" {
                        libc::_exit(24);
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
                        // Rescue an init-first wait while its lifeline is still open.
                        signal_pidfd(fd, libc::SIGKILL).unwrap();
                    }
                    if mode == "stopped" && fd == payload_handle.get() && !killed.get() {
                        // Rescue this fixture at the first wait on the old implementation.
                        record_pid(writer.as_raw_fd(), -1);
                        signal_pidfd(fd, libc::SIGKILL).unwrap();
                    }
                    record_pid(writer.as_raw_fd(), pid);
                    if mode == "unverified-init" && fd == init_handle.get() {
                        // Make the alternate wait fail with EBADF in this relay only.
                        libc::close(fd);
                    }
                    if (mode == "wait-payload" && fd == payload_handle.get())
                        || (matches!(mode, "wait-init" | "unverified-init")
                            && fd == init_handle.get())
                    {
                        return wait_member_with(
                            pid,
                            fd,
                            |_| Err(io::Error::from_raw_os_error(libc::EACCES)),
                            signal_pidfd,
                            teardown,
                        );
                    }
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
            if matches!(
                mode,
                "observer"
                    | "validation"
                    | "panic"
                    | "pidfd-wait-refused"
                    | "shutdown-refused"
                    | "cancel-refused"
                    | "kill-refused"
                    | "exit-check-refused"
                    | "kill-pidfd-only-refused"
                    | "exit-kill-refused"
                    | "accept-send-refused"
                    | "lost-after-acceptance"
                    | "fast-exec"
            ) {
                return Ok(()); // exec cat, held live by the launcher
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
        if case == "relay-loss" {
            let refused = match result {
                Ok(child) => receiver.accept_release(child, |_, _| Ok(())).is_err(),
                Err(_) => true,
            };
            // The subreaper owns both ordinary children after the injected exit.
            while libc::waitpid(-1, std::ptr::null_mut(), 0) > 0 {}
            let mut bytes = Vec::new();
            (&entered).read_to_end(&mut bytes).unwrap();
            assert!(refused, "launcher accepted an unconfirmed release");
            assert!(
                bytes.is_empty(),
                "payload entered after unconfirmed relay death"
            );
            return;
        }
        if matches!(
            case.as_str(),
            "fast-exec" | "before-exec" | "lost-during-validation"
        ) {
            let mut child = result.unwrap();
            let pid = child.id();
            let mut info = std::mem::zeroed();
            check(libc::waitid(
                libc::P_PID,
                pid,
                &mut info,
                libc::WEXITED | libc::WNOWAIT,
            ))
            .unwrap();
            let mut output = String::new();
            child
                .stdout
                .take()
                .unwrap()
                .read_to_string(&mut output)
                .unwrap();
            let exec = case == "fast-exec";
            assert_eq!(output, if exec { "IMAGE\n" } else { "" });
            assert_eq!(info.si_status(), if exec { 0 } else { 7 });
            let acknowledged = || {
                let mut b = 0u8;
                let n = libc::recv(
                    control_probe.as_ref().unwrap().as_raw_fd(),
                    (&mut b as *mut u8).cast(),
                    1,
                    libc::MSG_PEEK | libc::MSG_DONTWAIT,
                );
                n > 0
            };
            let validate = |_: OwnedFd, _: u32| {
                if case == "lost-during-validation" {
                    check(libc::waitpid(pid as i32, std::ptr::null_mut(), 0))?;
                } else {
                    assert!(
                        !acknowledged(),
                        "release acknowledged before validating the fast outcome"
                    );
                }
                Ok(())
            };
            let accepted = receiver.accept_release(child, validate);
            if case == "lost-during-validation" {
                assert!(
                    !acknowledged(),
                    "acknowledged after validation lost wait ownership"
                );
                assert_eq!(
                    accepted.unwrap_err().raw_os_error(),
                    Some(libc::ECHILD),
                    "accepted after losing wait ownership"
                );
            } else {
                accepted.unwrap().0.wait().unwrap();
            }
            return;
        }
        if case == "dead-after-release" {
            let child = result.unwrap();
            let mut info = std::mem::zeroed();
            check(libc::waitid(
                libc::P_PID,
                child.id(),
                &mut info,
                libc::WEXITED | libc::WNOWAIT,
            ))
            .unwrap();
            let accepted = receiver.accept_release(child, |_, _| Ok(()));
            while libc::waitpid(-1, std::ptr::null_mut(), 0) > 0 {}
            assert!(accepted.is_err(), "accepted a relay that left no receipt");
            return;
        }
        if case == "pidfd-wait-refused" {
            let mut child = result.unwrap();
            let input = child.stdin.take();
            let mut byte = [0];
            (&entered).read_exact(&mut byte).unwrap();
            refuse_pidfd_waits();
            let refused = receiver.accept_release(child, |_, _| Ok(()));
            let remaining = libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG);
            let errno = io::Error::last_os_error().raw_os_error();
            drop(input);
            while libc::waitpid(-1, std::ptr::null_mut(), 0) > 0 {}
            assert_eq!(refused.unwrap_err().raw_os_error(), Some(libc::EACCES));
            assert_eq!(
                (remaining, errno),
                (-1, Some(libc::ECHILD)),
                "a refused pidfd wait left the relay uncollected"
            );
            return;
        }
        if case == "harden-wait-refused" {
            let child = result.unwrap();
            refuse_blocking_pidfd_waits();
            let refused = receiver.accept_release(child, |_, _| Ok(()));
            let remaining = libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG);
            let errno = io::Error::last_os_error().raw_os_error();
            while libc::waitpid(-1, std::ptr::null_mut(), 0) > 0 {}
            assert_eq!(
                refused.err().map(|e| e.to_string()).as_deref(),
                Some("Build supervisor could not be confined; build stopped.")
            );
            assert_eq!(
                (remaining, errno),
                (-1, Some(libc::ECHILD)),
                "a refused pidfd wait left a relay that stopped the build uncollected"
            );
            return;
        }
        if matches!(
            case.as_str(),
            "shutdown-refused" | "cancel-refused" | "kill-refused"
        ) {
            let mut child = result.unwrap();
            let relay = child.id() as i32;
            let input = child.stdin.take();
            let mut byte = [0];
            (&entered).read_exact(&mut byte).unwrap();
            // Hang guard: an undelivered cancellation leaves the launcher
            // waiting on a relay whose payload's input stays open.
            libc::alarm(30);
            refuse(libc::SYS_shutdown, Vec::new());
            if case != "shutdown-refused" {
                refuse(libc::SYS_sendto, Vec::new());
                // The relay must be ended through its pidfd, never by number.
                refuse(libc::SYS_kill, Vec::new());
            }
            if case == "kill-refused" {
                refuse(libc::SYS_pidfd_send_signal, Vec::new());
            }
            let refused = receiver.accept_release(child, |_, _| {
                Err::<(), _>(io::Error::from_raw_os_error(libc::EMFILE))
            });
            let collected = libc::waitpid(relay, std::ptr::null_mut(), libc::WNOHANG) == -1;
            let remaining = libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG);
            drop(input);
            while libc::waitpid(-1, std::ptr::null_mut(), 0) > 0 {}
            libc::alarm(0);
            if case == "kill-refused" {
                // Nothing can end the relay, so the launcher returns at once.
                // The relay cancels itself once its control socket closes.
                assert_eq!(refused.unwrap_err().raw_os_error(), Some(libc::EACCES));
                return;
            }
            assert!(collected, "the launcher left its relay uncollected");
            if case == "shutdown-refused" {
                assert_eq!(refused.unwrap_err().raw_os_error(), Some(libc::EMFILE));
                assert_eq!(remaining, -1, "the relay left a member uncollected");
            } else {
                assert!(refused.is_err());
            }
            return;
        }
        if case == "exit-check-refused" {
            let mut child = result.unwrap();
            let relay = child.id() as i32;
            let input = child.stdin.take();
            let mut byte = [0];
            (&entered).read_exact(&mut byte).unwrap();
            // Hang guard: a relay that took the acceptance runs until the
            // payload's input closes.
            libc::alarm(30);
            let refused = receiver.accept_release(child, |_, _| {
                // From here on, only the exit check after acceptance polls.
                refuse(libc::SYS_ppoll, Vec::new());
                #[cfg(target_arch = "x86_64")]
                refuse(libc::SYS_poll, Vec::new());
                Ok(())
            });
            let collected = libc::waitpid(relay, std::ptr::null_mut(), libc::WNOHANG) == -1;
            drop(input);
            while libc::waitpid(-1, std::ptr::null_mut(), 0) > 0 {}
            libc::alarm(0);
            assert!(
                refused.is_err(),
                "accepted a relay whose exit went unchecked"
            );
            assert!(collected, "the launcher left its relay uncollected");
            return;
        }
        if case == "kill-pidfd-only-refused" {
            let mut child = result.unwrap();
            let relay = child.id() as i32;
            let input = child.stdin.take();
            let mut byte = [0];
            (&entered).read_exact(&mut byte).unwrap();
            // Hang guard: a relay nobody ended runs until the payload's input
            // closes.
            libc::alarm(30);
            // Nothing may cancel the relay or signal it through its pidfd; a
            // signal by number is still allowed.
            refuse(libc::SYS_shutdown, Vec::new());
            refuse(libc::SYS_sendto, Vec::new());
            refuse(libc::SYS_pidfd_send_signal, Vec::new());
            let refused = receiver.accept_release(child, |_, _| {
                Err::<(), _>(io::Error::from_raw_os_error(libc::EMFILE))
            });
            drop(input);
            let mut status = 0;
            let ended = libc::waitpid(relay, &mut status, 0);
            while libc::waitpid(-1, std::ptr::null_mut(), 0) > 0 {}
            libc::alarm(0);
            assert_eq!(refused.unwrap_err().raw_os_error(), Some(libc::EACCES));
            assert!(
                ended == relay && libc::WIFEXITED(status),
                "the relay was signalled by number"
            );
            return;
        }
        if case == "exit-kill-refused" {
            let mut child = result.unwrap();
            let relay = child.id() as i32;
            let input = child.stdin.take();
            let mut byte = [0];
            (&entered).read_exact(&mut byte).unwrap();
            // Hang guard: a relay that took the acceptance runs until the
            // payload's input closes.
            libc::alarm(30);
            let refused = receiver.accept_release(child, |_, _| {
                // From here on, only the exit check after acceptance polls,
                // and nothing may signal the relay through its pidfd.
                refuse(libc::SYS_ppoll, Vec::new());
                #[cfg(target_arch = "x86_64")]
                refuse(libc::SYS_poll, Vec::new());
                refuse(libc::SYS_pidfd_send_signal, Vec::new());
                Ok(())
            });
            drop(input);
            let mut status = 0;
            let ended = libc::waitpid(relay, &mut status, 0);
            while libc::waitpid(-1, std::ptr::null_mut(), 0) > 0 {}
            libc::alarm(0);
            assert_eq!(refused.unwrap_err().raw_os_error(), Some(libc::EACCES));
            assert!(
                ended == relay && libc::WIFEXITED(status),
                "the accepted relay was signalled by number"
            );
            return;
        }
        if case == "accept-send-refused" {
            let mut child = result.unwrap();
            let input = child.stdin.take();
            let mut byte = [0];
            (&entered).read_exact(&mut byte).unwrap();
            // Hang guard: an undelivered cancellation leaves the launcher
            // waiting on a relay whose payload's input stays open.
            libc::alarm(30);
            // The acceptance byte cannot be sent; a shutdown still cancels.
            let refused = receiver.accept_release(child, |_, _| {
                refuse(libc::SYS_sendto, Vec::new());
                Ok(())
            });
            let remaining = libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG);
            let errno = io::Error::last_os_error().raw_os_error();
            drop(input);
            while libc::waitpid(-1, std::ptr::null_mut(), 0) > 0 {}
            libc::alarm(0);
            assert_eq!(refused.unwrap_err().raw_os_error(), Some(libc::EACCES));
            assert_eq!(
                (remaining, errno),
                (-1, Some(libc::ECHILD)),
                "a refused acceptance send was not cancelled"
            );
            return;
        }
        if case == "lost-after-acceptance" {
            let mut child = result.unwrap();
            let pid = child.id() as i32;
            let input = child.stdin.take();
            let mut byte = [0];
            (&entered).read_exact(&mut byte).unwrap();
            let (_child, relay, ()) = receiver.accept_release(child, |_, _| Ok(())).unwrap();
            let signal = |signal: libc::c_int| {
                let sent = libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    relay.as_raw_fd(),
                    signal,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                );
                (sent, io::Error::last_os_error().raw_os_error())
            };
            assert_eq!(
                signal(0).0,
                0,
                "the returned handle does not name the relay"
            );
            // Another waiter collects the relay by number after acceptance.
            drop(input);
            assert_eq!(libc::waitpid(pid, std::ptr::null_mut(), 0), pid);
            assert_eq!(
                signal(libc::SIGKILL),
                (-1, Some(libc::ESRCH)),
                "the returned handle reached a process after its relay was collected"
            );
            while libc::waitpid(-1, std::ptr::null_mut(), 0) > 0 {}
            return;
        }
        if case == "panic" {
            let mut child = result.unwrap();
            let input = child.stdin.take();
            let mut byte = [0];
            (&entered).read_exact(&mut byte).unwrap();
            let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                receiver.accept_release(child, |_, _| -> io::Result<()> {
                    panic!("member validation panicked")
                })
            }));
            let remaining = libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG);
            let errno = io::Error::last_os_error().raw_os_error();
            drop(input);
            while libc::waitpid(-1, std::ptr::null_mut(), 0) > 0 {}
            assert!(unwound.is_err(), "the panic did not reach the caller");
            assert_eq!(
                (remaining, errno),
                (-1, Some(libc::ECHILD)),
                "a panicking validator left the relay uncollected"
            );
            return;
        }
        if matches!(case.as_str(), "validation" | "observer") {
            let mut child = result.unwrap();
            let input = child.stdin.take();
            let mut byte = [0];
            (&entered).read_exact(&mut byte).unwrap();
            let refused = if case == "validation" {
                receiver.accept_release(child, |_, _| {
                    Err::<(), _>(io::Error::from_raw_os_error(libc::EMFILE))
                })
            } else {
                receiver.released_with(
                    child,
                    |_, _| Ok(()),
                    |_, _| Err(io::Error::from_raw_os_error(libc::EMFILE)),
                )
            };
            let remaining = libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG);
            let errno = io::Error::last_os_error().raw_os_error();
            drop(input);
            while libc::waitpid(-1, std::ptr::null_mut(), 0) > 0 {}
            assert_eq!(refused.unwrap_err().raw_os_error(), Some(libc::EMFILE));
            assert_eq!(
                (remaining, errno),
                (-1, Some(libc::ECHILD)),
                "{case} failure left an uncollected member"
            );
            return;
        }
        if matches!(
            case.as_str(),
            "ignore" | "no-cldwait" | "mask" | "wait-payload"
        ) {
            let (mut child, _, ()) = receiver
                .accept_release(result.unwrap(), |_, _| Ok(()))
                .unwrap();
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
            Ok(child) => match receiver.accept_release(child, |_, _| Ok(())) {
                Err(error) => Some(error),
                Ok((mut child, _, ())) => {
                    child.wait().unwrap();
                    None
                }
            },
        };
        let mut byte = 0u8;
        if case == "unverified-init" {
            // The subreaper owns the wait that the relay could not complete.
            let adopted = libc::waitpid(-1, std::ptr::null_mut(), 0);
            assert!(adopted > 0);
            assert_eq!(
                error.unwrap().to_string(),
                "relay did not confirm member collection"
            );
            return;
        }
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
        if pressure || matches!(case.as_str(), "harden" | "sweep" | "wait-init") {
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
        assert_ne!(first_wait, -2, "init wait preceded namespace teardown");
        assert_ne!(first_wait, init, "namespace init waited on before payload");
        assert_eq!(read_pid(), init, "init must be the second wait");
        if let Some(rescue) = rescue {
            rescue.finish();
        }
    }
}
