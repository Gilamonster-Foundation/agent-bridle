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

/// A wait error that is not ECHILD leaves ownership uncertain, so numeric
/// signaling is disarmed: no later cleanup signals a PID whose ownership is
/// unknown.
#[test]
fn wait_error_disarms_numeric_signaling() {
    let mut worker = teardown_worker(None);
    worker.confined.child.kill().unwrap();
    // Inject one non-ECHILD wait failure at the relay boundary.
    worker.injected_wait_error = Some(std::io::Error::other("injected wait failure").into());
    let first = worker.try_reap_with(Instant::now(), wait_worker_namespace);
    assert!(
        matches!(first, Err(ToolError::Exec(_))),
        "injected wait error must surface"
    );
    assert!(
        !worker.signaling,
        "a wait error left numeric signaling armed"
    );
    // On the ordinary path a wait error is ownership uncertainty
    // with no descriptor to recover through, so a later poll never waits,
    // signals or collects by number again. The private path keeps recovering
    // through the relay's descriptor:
    // `a_failed_confirmation_ends_the_namespace_before_collecting` covers it
    // with a real private build. The disarm half below is what this path
    // proves.
    let before = tree_kill_count();
    let later = worker.poll_relay();
    assert!(
        matches!(later, Ok(None)) && tree_kill_count() == before,
        "an uncertain ordinary wait still polled by number: {later:?}"
    );
    let mut signals = Vec::new();
    let _ = worker.terminate_with(Some(Instant::now()), |w| {
        signals.push(w.confined.child.id())
    });
    assert!(
        signals.is_empty(),
        "signaling re-armed after an uncertain wait"
    );
}

/// Test-only counter of `kill_child_tree` calls, read by the tests below.
fn tree_kill_count() -> usize {
    crate::TREE_KILL_COUNT.with(|count| count.get())
}

/// After an injected wait error, the worker's number is no longer trusted:
/// kill the real process, let it become waitable without reaping it, and poll
/// the owner once. Then finish the collection and check whether the killed
/// process is still waitable: collection must never reap the number, which
/// may already name another child of this process. Returns the poll result,
/// the tree kills that one poll caused, and whether the process is still
/// waitable after collection.
fn poll_after_wait_error(
    error: std::io::Error,
) -> (ToolResult<Option<std::process::ExitStatus>>, usize, bool) {
    let mut worker = teardown_worker(None);
    worker.injected_wait_error = Some(error.into());
    assert!(worker
        .try_reap_with(Instant::now(), wait_worker_namespace)
        .is_err());
    assert!(!worker.signaling);
    let pid = rustix::process::Pid::from_raw(worker.confined.child.id() as i32).unwrap();
    rustix::process::kill_process(pid, rustix::process::Signal::KILL).unwrap();
    rustix::process::waitid(
        rustix::process::WaitId::Pid(pid),
        rustix::process::WaitIdOptions::EXITED | rustix::process::WaitIdOptions::NOWAIT,
    )
    .unwrap();
    let before = tree_kill_count();
    let after = worker.poll_relay();
    let kills = tree_kill_count() - before;
    // A settled or uncertain worker still reaches a blocking
    // numeric wait in `finish_collection`. Collection must not reap the
    // number; the test asserts the outcome and reaps here when collection
    // left the process waitable, so no zombie survives.
    worker.finish_collection(|_| Ok(()));
    let still_waitable = rustix::process::waitid(
        rustix::process::WaitId::Pid(pid),
        rustix::process::WaitIdOptions::EXITED | rustix::process::WaitIdOptions::NOWAIT,
    )
    .is_ok();
    if still_waitable {
        let _ = rustix::process::waitpid(Some(pid), rustix::process::WaitOptions::empty());
    }
    (after, kills, still_waitable)
}

/// After ECHILD the number can already name another child
/// of this process, so the owner's obligation ends for good. A later poll may
/// not wait, signal or collect whatever process now holds the number.
#[test]
fn echild_settlement_stops_numeric_collection() {
    let (after, kills, still_waitable) = poll_after_wait_error(std::io::Error::from_raw_os_error(
        rustix::io::Errno::CHILD.raw_os_error(),
    ));
    assert!(
        kills == 0 && !matches!(after, Ok(Some(_))),
        "after ECHILD the owner signalled by number {kills} time(s) and returned {after:?}"
    );
    assert!(
        still_waitable,
        "collection after ECHILD reaped the number, which may already name another child"
    );
}

/// After a non-ECHILD wait error ownership is uncertain
/// and there is no descriptor to recover through on the ordinary path, so the
/// owner never signals by number again.
#[test]
fn uncertain_wait_never_signals_by_number() {
    let (after, kills, still_waitable) = poll_after_wait_error(std::io::Error::other("injected"));
    assert_eq!(
        kills, 0,
        "after an uncertain wait the owner signalled by number; poll returned {after:?}"
    );
    assert!(
        still_waitable,
        "collection after an uncertain wait reaped the number, which may already name another child"
    );
}

/// A wait error at `finish_collection`'s own poll leaves an ordinary worker
/// uncertain, with no descriptor to recover through. Collection must not wait
/// for the number, which may already name another child of this process.
#[test]
fn a_poll_error_at_collection_never_collects_by_number() {
    let mut worker = teardown_worker(None);
    let pid = rustix::process::Pid::from_raw(worker.confined.child.id() as i32).unwrap();
    rustix::process::kill_process(pid, rustix::process::Signal::KILL).unwrap();
    rustix::process::waitid(
        rustix::process::WaitId::Pid(pid),
        rustix::process::WaitIdOptions::EXITED | rustix::process::WaitIdOptions::NOWAIT,
    )
    .unwrap();
    // One wait error, consumed by finish_collection's own poll.
    worker.injected_wait_error = Some(std::io::Error::other("injected").into());
    worker.finish_collection(|_| Ok(()));
    let still_waitable = rustix::process::waitid(
        rustix::process::WaitId::Pid(pid),
        rustix::process::WaitIdOptions::EXITED | rustix::process::WaitIdOptions::NOWAIT,
    )
    .is_ok();
    if still_waitable {
        let _ = rustix::process::waitpid(Some(pid), rustix::process::WaitOptions::empty());
    }
    assert!(
        still_waitable,
        "collection after a poll error reaped the number, which may already name another child"
    );
}

/// #574: losing our child at the wait boundary must disarm every later
/// termination request. The recorder never delivers a signal.
#[test]
fn lost_child_wait_error_retires_brush_signaling() {
    let mut worker = teardown_worker(None);
    worker.confined.child.kill().unwrap();
    let pid = rustix::process::Pid::from_raw(worker.confined.child.id() as i32).unwrap();
    rustix::process::waitpid(Some(pid), rustix::process::WaitOptions::empty()).unwrap();
    let observed = worker.try_reap_with(Instant::now(), wait_worker_namespace);
    // ECHILD settles the obligation for good: signaling retires and the
    // state becomes terminal, so no later poll waits, signals or collects.
    assert!(
        !worker.signaling,
        "an ECHILD wait error left numeric signaling armed"
    );
    assert!(
        matches!(worker.state, RelayState::Settled),
        "ECHILD must settle the obligation, not leave it Running"
    );
    let mut signals = Vec::new();
    let _ = worker.terminate_with(Some(Instant::now()), |w| {
        signals.push(w.confined.child.id())
    });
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
    let pid = Pid::from_raw(worker.confined.child.id() as i32).unwrap();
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

/// #574: reader EOF alone cannot release the execution lease. A collector
/// with an unknown init state keeps the readers until confirmation succeeds.
#[test]
fn collector_retries_confirmation_after_reader_eof() {
    let lease = Arc::new(());
    let held = Arc::downgrade(&lease);
    let mut worker = teardown_worker(Some(lease));
    worker.confined.child.kill().unwrap();
    worker.state = RelayState::Reaped(worker.confined.child.wait().unwrap());
    let (finished, eof) = std::sync::mpsc::channel();
    let read_eof = || {
        let (mut reader, writer) = std::io::pipe().unwrap();
        drop(writer);
        move || assert_eq!(reader.read(&mut [0]).unwrap(), 0)
    };
    let mut out = read_eof();
    let mut err = read_eof();
    let stdout = finished.clone();
    worker.stdout = Some(std::thread::spawn(move || {
        out();
        stdout.send(()).unwrap();
        Err(ToolError::denied("stdout EOF"))
    }));
    worker.stderr = Some(std::thread::spawn(move || {
        err();
        finished.send(()).unwrap();
        Ok(Vec::new())
    }));
    for _ in 0..2 {
        eof.recv().unwrap();
    }
    let mut observations = 0;
    worker.finish_collection(|owner| {
        assert!(held.upgrade().is_some());
        assert!(owner.stdout.is_some() && owner.stderr.is_some());
        observations += 1;
        if observations == 1 {
            Err(std::io::Error::other("injected poll error"))
        } else {
            Ok(())
        }
    });
    assert_eq!(
        observations, 2,
        "collector joined readers with init still unconfirmed"
    );
    assert!(worker.stdout.is_none() && worker.stderr.is_none());
    drop(worker);
    assert!(held.upgrade().is_none());
}

/// A confirmation failure that persists past the bounded
/// retries is returned to the caller, which reports it, instead of looping
/// forever. The owner releases its blocking-pool thread and the lease even
/// when init's state never confirms.
#[test]
fn persistent_confirmation_failure_is_returned_and_releases_owner() {
    let lease = Arc::new(());
    let held = Arc::downgrade(&lease);
    let mut worker = teardown_worker(Some(lease));
    worker.confined.child.kill().unwrap();
    worker.state = RelayState::Reaped(worker.confined.child.wait().unwrap());
    let mut observations = 0_u32;
    let outcome: Option<String> = worker.finish_collection(|_| {
        observations += 1;
        if observations >= 200 {
            return Ok(());
        }
        Err(std::io::Error::other(
            "injected permanent confirmation failure",
        ))
    });
    assert_eq!(
        observations, CONFIRMATION_RETRY_LIMIT as u32,
        "a persistent failure must retry a bounded number of times, not forever"
    );
    let failure = outcome.expect("a persistent confirmation failure must be returned");
    assert!(
        failure.contains("injected permanent confirmation failure"),
        "returned failure lost its cause: {failure}"
    );
    // The owner is released: the lease goes with it even though confirmation
    // never succeeded.
    drop(worker);
    assert!(
        held.upgrade().is_none(),
        "a permanent failure retained the lease"
    );
}

/// A completed build can be followed immediately by a scratch check.
/// The supervisor used to wake the caller before dropping its own lease.
/// Keep the bounded error path independent of final collection.
#[test]
fn successful_worker_releases_its_lease_before_replying() {
    for completed in [true, false] {
        let lease = Arc::new(());
        let held = Arc::downgrade(&lease);
        let mut worker = teardown_worker(Some(lease));
        worker.confined.child.kill().unwrap();
        let mut held_at_reply = None;
        report_supervision(
            worker,
            |worker| {
                if completed {
                    worker.terminate(None)
                } else {
                    Err(ToolError::denied("fixture teardown pending"))
                }
            },
            |outcome| {
                assert_eq!(outcome.is_ok(), completed);
                held_at_reply = Some(held.upgrade().is_some());
            },
        );
        assert_eq!(held_at_reply, Some(!completed), "completed: {completed}");
        assert!(held.upgrade().is_none());
    }
}

/// Merging #581: once the worker is reaped, its broker stops and joins its
/// service threads before the outcome is reported. A worker still running
/// keeps its broker until Drop has reaped it.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn broker_stops_before_the_reply_only_for_a_reaped_worker() {
    struct Unused;
    impl crate::CommandBroker for Unused {
        fn prepare(
            &self,
            _: &crate::BrokerCommand,
            _: &ToolContext,
            _: &crate::BrokerControl,
        ) -> ToolResult<Option<crate::PreparedBrokerCommand>> {
            unreachable!("no request reaches this broker")
        }
    }
    for reap in [true, false] {
        // The runtime's Drop sets the cancellation flag it was started with.
        let stopped = Arc::new(AtomicBool::new(false));
        let (runtime, _endpoint) = crate::broker_runtime::BrokerRuntime::start(
            Arc::new(Unused),
            ctx(Caveats::top()),
            std::process::id(),
            stopped.clone(),
            Instant::now() + Duration::from_secs(60),
        )
        .unwrap();
        let mut worker = teardown_worker(None);
        worker.broker_runtime = Some(runtime);
        // Make the worker waitable before the step that needs it
        // to have exited, instead of racing a wall-clock bound. Blocking on
        // `waitid(WEXITED | WNOWAIT)` leaves the number waitable-but-unreaped,
        // so the reap cannot be decided by a deadline.
        worker.confined.child.kill().unwrap();
        let pid = rustix::process::Pid::from_raw(worker.confined.child.id() as i32).unwrap();
        rustix::process::waitid(
            rustix::process::WaitId::Pid(pid),
            rustix::process::WaitIdOptions::EXITED | rustix::process::WaitIdOptions::NOWAIT,
        )
        .unwrap();
        let mut at_reply = None;
        report_supervision(
            worker,
            |worker| if reap { worker.terminate(None) } else { Ok(()) },
            |outcome| {
                outcome.unwrap();
                at_reply = Some(stopped.load(Ordering::Acquire));
            },
        );
        assert_eq!(at_reply, Some(reap), "reaped: {reap}");
        assert!(stopped.load(Ordering::Acquire), "reaped: {reap}");
    }
}

/// A persistent confirmation failure on a pending private relay whose numeric
/// signaling a wait error disarmed must end the namespace before the blocking
/// collection, so the owner is released within a 20 s hang guard. Recovery
/// through the relay's descriptor must still collect the relay.
#[cfg(all(target_os = "linux", feature = "linux-landlock"))]
#[test]
fn a_failed_confirmation_ends_the_namespace_before_collecting() {
    use agent_bridle_core::{ChildNetworkPolicy, ConfinedCommand, ConfinedStdio};
    use std::os::fd::AsFd;
    if !agent_bridle_core::landlock_is_supported() {
        assert!(std::env::var_os("BRIDLE_REQUIRE_LANDLOCK").is_none());
        return;
    }
    let grant = super::cancel_tests::ctx(Caveats {
        net: Scope::none(),
        ..Caveats::top()
    });
    let policy = Arc::new(SandboxPolicy {
        child_network: ChildNetworkPolicy::PrivateBuild,
        ..SandboxPolicy::default()
    });
    let mut build = ConfinedCommand::new("/bin/cat")
        .new_process_group()
        .stdin(ConfinedStdio::Piped)
        .stdout(ConfinedStdio::Piped)
        .sandbox_policy(policy)
        .spawn(&grant)
        .unwrap();
    let namespace = match build.build_namespace.take() {
        Some(namespace) => namespace,
        None => {
            drop(build.child.stdin.take());
            use rustix::event::{poll, PollFd, PollFlags};
            use rustix::process::{pidfd_open, Pid, PidfdFlags};
            let fd = pidfd_open(
                Pid::from_raw(build.child.id() as i32).unwrap(),
                PidfdFlags::empty(),
            )
            .unwrap();
            let mut fds = [PollFd::new(&fd, PollFlags::IN)];
            poll(&mut fds, Some(&Duration::from_secs(5).try_into().unwrap())).unwrap();
            build
                .child
                .try_wait()
                .unwrap()
                .expect("fallback child exited on EOF");
            assert!(std::env::var_os("BRIDLE_REQUIRE_USERNS").is_none());
            return;
        }
    };
    let stdin_marker = build.child.stdin.take();
    let stdin = stdin_marker.unwrap();
    let relay = namespace.relay().clone();
    // Opened while the relay is surely this test's child, so the check below
    // cannot reach a reused number.
    let relay_pidfd = rustix::process::pidfd_open(
        rustix::process::Pid::from_raw(build.child.id() as i32).unwrap(),
        rustix::process::PidfdFlags::empty(),
    )
    .unwrap();
    let mut worker = teardown_worker(None);
    worker.confined.child.kill().unwrap();
    worker.confined.child.wait().unwrap();
    worker.confined.child = build.child;
    worker.confined.build_namespace = Some(namespace);
    worker.injected_wait_error = Some(std::io::Error::other("injected").into());
    assert!(worker.poll_relay().is_err());
    assert!(!worker.signaling && matches!(worker.state, RelayState::Uncertain));
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let started = Instant::now();
    let collector = std::thread::spawn(move || {
        let failure = worker.finish_collection(|_| Err(std::io::Error::other("refused")));
        // Recovery through the relay's descriptor collects the relay before
        // finish_collection returns, so its pidfd has no child left to wait
        // for. Without recovery, the relay is still running or a zombie.
        let collected = matches!(
            rustix::process::waitid(
                rustix::process::WaitId::PidFd(relay_pidfd.as_fd()),
                rustix::process::WaitIdOptions::EXITED | rustix::process::WaitIdOptions::NOHANG,
            ),
            Err(rustix::io::Errno::CHILD)
        );
        let _ = done_tx.send((failure, collected));
        worker
    });
    // The 20 s receive is a hang guard: without the fix, finish_collection
    // blocks forever in child.wait().
    let returned = done_rx.recv_timeout(Duration::from_secs(20));
    let waited = started.elapsed();
    drop(stdin);
    let _ = relay.signal(rustix::process::Signal::KILL);
    drop(collector.join().unwrap());
    assert!(
        matches!(returned, Ok((Some(_), _))),
        "finish_collection must return with its failure within the hang guard: {returned:?} after {waited:?}"
    );
    assert!(
        matches!(returned, Ok((_, true))),
        "recovery through the relay's descriptor must collect the relay: {returned:?}"
    );
}

/// A wait error at `finish_collection`'s own poll leaves the relay uncertain,
/// and a private relay is still collected through its descriptor. With every
/// confirmation failing, the namespace must end before that collection and
/// the readers' join: the payload's reader otherwise waits on a member that
/// init's open shutdown endpoint keeps alive. The 20 s receive is a hang
/// guard: without the namespace's end, the join never returns.
#[cfg(all(target_os = "linux", feature = "linux-landlock"))]
#[test]
fn a_poll_error_at_collection_still_releases_the_readers() {
    use agent_bridle_core::{ChildNetworkPolicy, ConfinedCommand, ConfinedStdio};
    use std::os::fd::AsFd;
    if !agent_bridle_core::landlock_is_supported() {
        assert!(std::env::var_os("BRIDLE_REQUIRE_LANDLOCK").is_none());
        return;
    }
    let grant = super::cancel_tests::ctx(Caveats {
        net: Scope::none(),
        ..Caveats::top()
    });
    let policy = Arc::new(SandboxPolicy {
        child_network: ChildNetworkPolicy::PrivateBuild,
        ..SandboxPolicy::default()
    });
    let mut build = ConfinedCommand::new("/bin/cat")
        .new_process_group()
        .stdin(ConfinedStdio::Piped)
        .stdout(ConfinedStdio::Piped)
        .sandbox_policy(policy)
        .spawn(&grant)
        .unwrap();
    let namespace = match build.build_namespace.take() {
        Some(namespace) => namespace,
        None => {
            drop(build.child.stdin.take());
            use rustix::event::{poll, PollFd, PollFlags};
            use rustix::process::{pidfd_open, Pid, PidfdFlags};
            let fd = pidfd_open(
                Pid::from_raw(build.child.id() as i32).unwrap(),
                PidfdFlags::empty(),
            )
            .unwrap();
            let mut fds = [PollFd::new(&fd, PollFlags::IN)];
            poll(&mut fds, Some(&Duration::from_secs(5).try_into().unwrap())).unwrap();
            build
                .child
                .try_wait()
                .unwrap()
                .expect("fallback child exited on EOF");
            assert!(std::env::var_os("BRIDLE_REQUIRE_USERNS").is_none());
            return;
        }
    };
    let stdin = build.child.stdin.take().unwrap();
    let mut out = build.child.stdout.take().unwrap();
    let relay = namespace.relay().clone();
    // Opened while the relay is surely this test's child, so the check below
    // cannot reach a reused number.
    let relay_pidfd = rustix::process::pidfd_open(
        rustix::process::Pid::from_raw(build.child.id() as i32).unwrap(),
        rustix::process::PidfdFlags::empty(),
    )
    .unwrap();
    let mut worker = teardown_worker(None);
    worker.confined.child.kill().unwrap();
    worker.confined.child.wait().unwrap();
    worker.confined.child = build.child;
    worker.confined.build_namespace = Some(namespace);
    // The payload's stdout reader, as supervise_readers starts it.
    worker.stdout = Some(std::thread::spawn(move || {
        let _ = std::io::Read::read_to_end(&mut out, &mut Vec::new());
        Err(ToolError::denied("stdout closed"))
    }));
    // One wait error, consumed by finish_collection's own poll.
    worker.injected_wait_error = Some(std::io::Error::other("injected").into());
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let started = Instant::now();
    let collector = std::thread::spawn(move || {
        let failure = worker.finish_collection(|_| Err(std::io::Error::other("refused")));
        // The relay is collected through its descriptor before
        // finish_collection returns, so its pidfd has no child left to wait
        // for. Without that collection, the relay is still running or a
        // zombie.
        let collected = matches!(
            rustix::process::waitid(
                rustix::process::WaitId::PidFd(relay_pidfd.as_fd()),
                rustix::process::WaitIdOptions::EXITED | rustix::process::WaitIdOptions::NOHANG,
            ),
            Err(rustix::io::Errno::CHILD)
        );
        let _ = done_tx.send((failure, collected));
        worker
    });
    let returned = done_rx.recv_timeout(Duration::from_secs(20));
    let waited = started.elapsed();
    drop(stdin);
    let _ = relay.signal(rustix::process::Signal::KILL);
    drop(collector.join().unwrap());
    assert!(
        matches!(returned, Ok((Some(_), _))),
        "finish_collection must release the readers within the hang guard: {returned:?} after {waited:?}"
    );
    assert!(
        matches!(returned, Ok((_, true))),
        "the relay must be collected through its descriptor: {returned:?}"
    );
}

// Model: gpt-6.3-astra | Harness: Codex CLI | Operator: Shawn Hartsock | Time: 11:02 EST | Date: 2026-12-27
