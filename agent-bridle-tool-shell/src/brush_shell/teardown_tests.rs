use super::cancel_tests::ctx;
use super::*;
use agent_bridle_core::Caveats;

fn teardown_worker(lease: Option<crate::ExecutionLease>) -> OwnedWorker {
    OwnedWorker::new(
        SandboxedWorker::brush()
            .spawn(
                &ctx(Caveats::top()),
                "teardown-test",
                std::path::Path::new("/"),
            )
            .unwrap(),
        lease,
    )
}

/// #574: losing our child at the wait boundary must disarm every later
/// termination request. The recorder never delivers a signal.
#[test]
fn lost_child_wait_error_retires_brush_signaling() {
    let mut worker = teardown_worker(None);
    worker.confined.child.kill().unwrap();
    let pid = rustix::process::Pid::from_child(&worker.confined.child);
    rustix::process::waitpid(Some(pid), rustix::process::WaitOptions::empty()).unwrap();
    let observed = worker.try_reap_with(Instant::now(), wait_worker_namespace);
    let mut signals = Vec::new();
    let _ = worker.terminate_with(Some(Instant::now()), |w| {
        signals.push(w.confined.child.id())
    });

    worker.state = RelayState::Lost; // The recorder owns this failure-path fixture.
    assert!(
        signals.is_empty(),
        "wait error left numeric signaling armed"
    );
    assert!(
        matches!(observed, Err(ToolError::Exec(e)) if e.raw_os_error() == Some(rustix::io::Errno::CHILD.raw_os_error()))
    );
}

/// #574: a relay that has accepted a termination request but has not exited
/// cannot delay the caller beyond its observation budget.
#[test]
fn pending_relay_returns_teardown_timeout() {
    use agent_bridle_core::{ConfinedCommand, ConfinedStdio};
    let lease = Arc::new(());
    let mut worker = teardown_worker(Some(lease.clone()));
    worker.confined.child.kill().unwrap();
    worker.confined.child.wait().unwrap();
    worker.confined.child = ConfinedCommand::new("/bin/cat")
        .new_process_group()
        .stdin(ConfinedStdio::Piped)
        .spawn(&ctx(Caveats::top()))
        .unwrap()
        .child;
    let writer = worker.confined.child.stdin.take().unwrap();
    use rustix::process::{waitid, Pid, WaitId, WaitIdOptions};
    let pid = Pid::from_child(&worker.confined.child);
    #[cfg(target_os = "linux")]
    let fd = rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty()).unwrap();
    let observe = || {
        #[cfg(target_os = "linux")]
        let id = WaitId::PidFd(std::os::fd::AsFd::as_fd(&fd));
        #[cfg(not(target_os = "linux"))]
        let id = WaitId::Pid(pid);
        waitid(
            id,
            WaitIdOptions::EXITED | WaitIdOptions::NOWAIT | WaitIdOptions::NOHANG,
        )
    };
    let held = Arc::downgrade(&lease);
    drop(lease);
    let (tx, rx) = std::sync::mpsc::channel();
    let (release, resume) = std::sync::mpsc::channel::<()>();
    std::thread::scope(|scope| {
        scope.spawn(move || {
            report_supervision(
                worker,
                |worker| worker.terminate_with(Some(Instant::now()), |_| {}),
                |result| {
                    let _ = tx.send(result);
                    let _ = resume.recv();
                },
            )
        });
        let result = rx.recv_timeout(Duration::from_secs(3));
        let pending_with_lease = held.upgrade().is_some() && matches!(observe(), Ok(None));
        drop(release);
        drop(writer);
        assert!(
            matches!(result, Ok(Err(ToolError::Exec(e))) if e.kind() == std::io::ErrorKind::TimedOut),
            "pending relay blocked its expired observation budget"
        );
        assert!(
            pending_with_lease,
            "timeout lost ownership of the pending relay or lease"
        );
    });
    assert!(
        matches!(observe(), Err(rustix::io::Errno::CHILD)),
        "cleanup left a waitable child"
    );
    assert!(held.upgrade().is_none(), "collection retained the lease");
}

/// #574: a namespace timeout returns while both readers are blocked. Each
/// reader checks the caller's lease after its writer is explicitly released.
#[test]
fn namespace_timeout_retains_lease_through_both_readers() {
    let lease = Arc::new(());
    let mut worker = teardown_worker(Some(lease.clone()));
    worker.confined.child.kill().unwrap();
    let mut writers = Vec::new();
    let (finished, readers) = std::sync::mpsc::channel();
    let mut reader = || {
        let held = Arc::downgrade(&lease);
        let (mut pipe, writer) = std::io::pipe().unwrap();
        writers.push(writer);
        let finished = finished.clone();
        move || {
            pipe.read_to_end(&mut Vec::new()).unwrap();
            finished.send(held.upgrade().is_some()).unwrap();
        }
    };
    let mut stdout = reader();
    let mut stderr = reader();
    drop(lease);
    worker.state = RelayState::Reaped(worker.confined.child.wait().unwrap());
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        scope.spawn(move || {
            report_supervision(
                worker,
                |worker| {
                    supervise_readers(
                        worker,
                        Instant::now(),
                        &AtomicBool::new(false),
                        move || {
                            stdout();
                            Err(ToolError::denied("fixture stdout complete"))
                        },
                        move || {
                            stderr();
                            Ok(Vec::new())
                        },
                        |_, _| Err(std::io::Error::from(std::io::ErrorKind::TimedOut).into()),
                    )
                },
                |result| {
                    let _ = tx.send(result);
                },
            )
        });
        let result = rx.recv_timeout(Duration::from_secs(3));
        drop(writers);
        assert!(
            matches!(result, Ok(Err(ToolError::Exec(e))) if e.kind() == std::io::ErrorKind::TimedOut),
            "caller waited for a held writer after namespace timeout"
        );
        assert!(
            (0..2).all(|_| readers.recv_timeout(Duration::from_secs(3)) == Ok(true)),
            "namespace timeout detached a reader from its execution lease"
        );
    });
}
