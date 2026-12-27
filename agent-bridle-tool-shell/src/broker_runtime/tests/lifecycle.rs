use super::*;
use crate::{BrokerPeer, PreparedBrokerCommand};
use std::sync::mpsc;
#[cfg(target_os = "linux")]
use std::sync::{OnceLock, Weak};

fn start(broker: Arc<dyn CommandBroker>, context: ToolContext) -> (BrokerRuntime, UnixStream) {
    BrokerRuntime::start(
        broker,
        context,
        std::process::id(),
        Arc::new(AtomicBool::new(false)),
        Instant::now() + Duration::from_secs(60),
    )
    .unwrap()
}

fn command() -> BrokerCommand {
    BrokerCommand {
        program: std::env::current_exe().unwrap(),
        original_command: "fixture".into(),
        argv0: "fixture".into(),
        args: Vec::new(),
        env: Vec::new(),
        cwd: std::env::current_dir().unwrap(),
    }
}

fn prepare(client: &BrokerClient) -> ToolResult<RpcReply> {
    client.request_inner(
        &encode(&Request::Prepare(command()))?,
        Duration::from_secs(3),
    )
}

/// Runtime shutdown must reach a running policy while its caller still waits.
#[test]
fn shutdown_signals_running_prepare_before_join() {
    struct Running(mpsc::Sender<()>, mpsc::Sender<bool>);
    impl CommandBroker for Running {
        fn prepare(
            &self,
            _: &BrokerCommand,
            _: &ToolContext,
            control: &BrokerControl,
        ) -> ToolResult<Option<PreparedBrokerCommand>> {
            self.0.send(()).unwrap();
            let bound = Instant::now() + Duration::from_secs(2);
            while !control.is_cancelled() && Instant::now() < bound {
                std::thread::park_timeout(Duration::from_millis(2));
            }
            self.1
                .send(control.is_cancelled() && Instant::now() < control.deadline())
                .unwrap();
            Ok(None)
        }
    }
    let (_, context, _, _) = fixture();
    let (entered, ready) = mpsc::channel();
    let (observed, stopped) = mpsc::channel();
    let (runtime, endpoint) = start(Arc::new(Running(entered, observed)), context);
    let caller = std::thread::spawn(move || prepare(&BrokerClient::new(endpoint)));
    ready.recv_timeout(Duration::from_secs(5)).unwrap();
    drop(runtime);
    assert!(
        stopped.try_recv().unwrap(),
        "joined callback missed shutdown with time remaining"
    );
    let _ = caller.join().unwrap();
}

/// Pending helper admissions must leave room for their worker's registration.
#[test]
fn pending_helpers_leave_a_registration_slot() {
    let (broker, context, _, _) = fixture();
    let (runtime, _endpoint) = start(broker, context);
    // Model all but one of the helper admissions. One actual helper RPC
    // must then make progress once the reserved control slot registers its parent.
    let helpers: Vec<_> = (0..MAX_REQUESTS - 2)
        .map(|_| runtime.state.take_slot(true).unwrap())
        .collect();
    let peer = peer();
    let session = session(&peer);
    let (host, helper) = UnixStream::pair().unwrap();
    runtime.state.listen(host, Some(session.clone())).unwrap();
    let mut registered = session.registered.lock().unwrap();
    let caller = std::thread::spawn(move || BrokerClient::new(helper).request(b"waiting"));
    let bound = Instant::now() + Duration::from_secs(5);
    while *runtime.state.active.lock().unwrap() != MAX_REQUESTS - 1 {
        assert!(Instant::now() < bound, "listener never admitted the helper");
        std::thread::park_timeout(Duration::from_millis(1));
    }
    let extra_helper = runtime.state.take_slot(true);
    let registration = runtime.state.take_slot(false);
    assert!(
        registration.is_some(),
        "pending helpers consumed the registration slot"
    );
    assert!(extra_helper.is_none());
    assert!(
        runtime.state.take_slot(false).is_none(),
        "total request limit exceeded"
    );
    *registered = Some(registered_parent(&peer));
    session.ready.notify_all();
    drop(registered);
    assert_eq!(caller.join().unwrap().unwrap(), b"registered");
    drop(helpers);
}

struct Policy;
impl BrokerSession for Policy {
    fn on_spawn(&self, _: &BrokerProcess, _: &BrokerControl) -> ToolResult<()> {
        Ok(())
    }
    fn request(&self, _: &BrokerPeer, _: &[u8], _: &BrokerControl) -> ToolResult<Vec<u8>> {
        Ok(b"registered".to_vec())
    }
}

fn peer() -> BrokerPeer {
    let broker_transport::RequestPeer::Helper(peer) =
        broker_transport::request_identity(std::process::id(), false).unwrap()
    else {
        unreachable!()
    };
    peer
}

fn registered_parent(peer: &BrokerPeer) -> RegisteredProcess {
    #[cfg(target_os = "linux")]
    use rustix::process::{pidfd_open, Pid, PidfdFlags};
    RegisteredProcess {
        process: BrokerProcess {
            process_id: peer.parent_process_id,
            birth: peer.parent_birth,
            executable: peer.parent_executable.clone(),
        },
        #[cfg(target_os = "linux")]
        handle: pidfd_open(
            Pid::from_raw(peer.parent_process_id as i32).unwrap(),
            PidfdFlags::empty(),
        )
        .unwrap(),
    }
}

fn session(peer: &BrokerPeer) -> Arc<Session> {
    Arc::new(Session {
        policy: Arc::new(Policy),
        program: peer.parent_executable.clone(),
        expected_image: peer.parent_executable.clone(),
        registration: Mutex::new(()),
        registered: Mutex::new(None),
        used: AtomicBool::new(false),
        ready: Condvar::new(),
    })
}

/// Registration waits use the RPC clock even when the invocation can continue.
#[test]
fn registration_wait_ends_at_request_deadline() {
    let peer = peer();
    let session = session(&peer);
    let control = BrokerControl {
        cancelled: Arc::new(AtomicBool::new(false)),
        deadline: Instant::now() + Duration::from_millis(500),
    };
    let result =
        session.authorize_helper(&peer, &control, Instant::now() + Duration::from_millis(10));
    assert!(result.is_err());
    assert!(
        !control.is_cancelled(),
        "registration wait consumed the invocation budget"
    );
}

/// A failed offer must release both the policy and its map slot for a retry.
#[test]
fn failed_setup_releases_session_reservation() {
    let (broker, context, _, _) = fixture();
    let (runtime, endpoint) = start(broker, context);
    let id = Preparation {
        challenge: vec![0; 32],
        args: None,
        env: vec![],
        target_fd: 3,
    }
    .id()
    .unwrap();
    let peer = peer();
    let pending = session(&peer);
    let weak = Arc::downgrade(&pending);
    let failure = runtime
        .state
        .offer_session(id, pending, || Err(error("injected setup failure")));
    assert!(matches!(failure, Err(err) if err.to_string().contains("injected setup failure")));
    assert!(
        weak.upgrade().is_none(),
        "failed setup retained the session"
    );
    // Exercise listener allocation inside the transaction, including the
    // tracked endpoint's cleanup. The same id can subsequently be offered.
    let offer = || {
        let pending = session(&peer);
        runtime.state.offer_session(id, pending.clone(), || {
            let (host, worker) = UnixStream::pair()?;
            runtime.state.listen(host, Some(pending))?;
            Ok(RpcReply {
                payload: vec![],
                endpoint: Some(worker),
            })
        })
    };
    runtime
        .state
        .fail_next_thread
        .store(true, Ordering::Release);
    assert!(
        matches!(offer(), Err(err) if err.to_string().contains("injected thread creation failure"))
    );
    assert_eq!(runtime.state.sockets.lock().unwrap().len(), 1);
    let _offered = offer().unwrap();
    assert!(runtime.state.sessions.lock().unwrap().contains_key(&id));
    assert!(prepare(&BrokerClient::new(endpoint)).is_ok());
}

/// A refused thread allocation must return its slot and leave the listener usable.
#[test]
fn request_thread_failure_leaves_listener_available() {
    let (broker, context, _, _) = fixture();
    let (runtime, endpoint) = start(broker, context);
    let client = BrokerClient::new(endpoint);
    runtime
        .state
        .fail_next_thread
        .store(true, Ordering::Release);
    assert!(prepare(&client).is_err());
    assert!(
        prepare(&client).is_ok(),
        "listener lost after thread creation failure"
    );
    let state = runtime.state.clone();
    drop(runtime);
    assert_eq!(*state.active.lock().unwrap(), 0, "request slot leaked");
}

/// Consistent numeric observations alone cannot stand in for a retained handle.
#[cfg(target_os = "linux")]
#[test]
fn helper_authorization_requires_current_parent_handle() {
    use rustix::process::{pidfd_open, Pid, PidfdFlags};
    let (_, context, _, _) = fixture();
    let peer = peer();
    let session = session(&peer);
    let mut child = agent_bridle_core::ConfinedCommand::new("/bin/sh")
        .args(["-c", "exit 0"])
        .spawn(&context)
        .unwrap()
        .child;
    let stale = pidfd_open(
        Pid::from_raw(child.id() as i32).unwrap(),
        PidfdFlags::empty(),
    )
    .unwrap();
    child.wait().unwrap();
    assert!(agent_bridle_core::process_handle_pid(stale.as_fd()).is_err());
    *session.registered.lock().unwrap() = Some(registered_parent(&peer));
    let control = BrokerControl {
        cancelled: Arc::new(AtomicBool::new(false)),
        deadline: Instant::now() + Duration::from_secs(5),
    };
    session
        .authorize_helper(&peer, &control, control.deadline())
        .expect("live registered parent");
    session.registered.lock().unwrap().as_mut().unwrap().handle = stale;
    assert!(
        session
            .authorize_helper(&peer, &control, control.deadline())
            .is_err(),
        "authorization accepted an expired parent handle"
    );
}

/// Refresh the helper's own observations even when the parent still matches.
#[test]
fn helper_authorization_refreshes_transport_observations() {
    let mut peer = peer();
    let session = session(&peer);
    *session.registered.lock().unwrap() = Some(registered_parent(&peer));
    let control = BrokerControl {
        cancelled: Arc::new(AtomicBool::new(false)),
        deadline: Instant::now() + Duration::from_secs(5),
    };
    session
        .authorize_helper(&peer, &control, control.deadline())
        .expect("current parent and fresh helper");
    peer.process_birth = peer.process_birth.wrapping_add(1);
    assert!(
        session
            .authorize_helper(&peer, &control, control.deadline())
            .is_err(),
        "authorization reused the observation from before registration"
    );
}

/// The Spawn arm marks the invocation used when it registers a process. That
/// mark must not refuse the registered process's own helpers.
#[test]
fn registered_invocation_still_authorizes_helpers() {
    let peer = peer();
    let session = session(&peer);
    *session.registered.lock().unwrap() = Some(registered_parent(&peer));
    session.used.store(true, Ordering::Release);
    let control = BrokerControl {
        cancelled: Arc::new(AtomicBool::new(false)),
        deadline: Instant::now() + Duration::from_secs(5),
    };
    session
        .authorize_helper(&peer, &control, control.deadline())
        .expect("a registered process's helper is authorized");
}

/// An exited child acknowledged without registration never registers, so a
/// waiting helper is refused at once, not at its deadline.
#[test]
fn acknowledged_exit_refuses_helpers_at_once() {
    let peer = peer();
    let session = session(&peer);
    session.used.store(true, Ordering::Release);
    let control = BrokerControl {
        cancelled: Arc::new(AtomicBool::new(false)),
        deadline: Instant::now() + Duration::from_secs(5),
    };
    let error = session
        .authorize_helper(&peer, &control, control.deadline())
        .expect_err("no process registered");
    assert!(error.to_string().contains("already used"), "{error}");
}

/// A prepared command that exits before its registration request is handled.
#[cfg(target_os = "linux")]
struct Exits(Arc<OnceLock<Weak<Session>>>);
#[cfg(target_os = "linux")]
impl CommandBroker for Exits {
    fn prepare(
        &self,
        _: &BrokerCommand,
        _: &ToolContext,
        _: &BrokerControl,
    ) -> ToolResult<Option<PreparedBrokerCommand>> {
        Ok(Some(PreparedBrokerCommand {
            expected_process_image: None,
            args: None,
            env: Vec::new(),
            target_fd: 7,
            session: Arc::new(UnusedAtSpawn(self.0.clone())),
        }))
    }
}

/// Refuses on_spawn when the recorded session is already marked used: the
/// mark belongs to the registration, after on_spawn.
#[cfg(target_os = "linux")]
struct UnusedAtSpawn(Arc<OnceLock<Weak<Session>>>);
#[cfg(target_os = "linux")]
impl BrokerSession for UnusedAtSpawn {
    fn on_spawn(&self, _: &BrokerProcess, _: &BrokerControl) -> ToolResult<()> {
        let session = self
            .0
            .get()
            .and_then(Weak::upgrade)
            .ok_or_else(|| error("session not recorded"))?;
        if session.used.load(Ordering::Acquire) {
            return Err(error("invocation marked used before on_spawn"));
        }
        Ok(())
    }
    fn request(
        &self,
        peer: &BrokerPeer,
        payload: &[u8],
        control: &BrokerControl,
    ) -> ToolResult<Vec<u8>> {
        Policy.request(peer, payload, control)
    }
}

/// Report `declared` as the spawned child, with the real child's pidfd on Linux.
fn report_spawn(
    client: &BrokerClient,
    invocation: ContentId,
    child: u32,
    declared: u32,
) -> ToolResult<RpcReply> {
    #[cfg(target_os = "linux")]
    let handle = rustix::process::pidfd_open(
        rustix::process::Pid::from_raw(child as i32).unwrap(),
        rustix::process::PidfdFlags::empty(),
    )
    .unwrap();
    #[cfg(target_os = "macos")]
    let _ = child;
    client.request_with_process(
        &encode(&Request::Spawn {
            invocation,
            pid: declared,
        })
        .unwrap(),
        Duration::from_secs(3),
        #[cfg(target_os = "linux")]
        Some(handle.as_fd()),
        #[cfg(target_os = "macos")]
        None,
    )
}

/// An exited but unreaped child must still be acknowledged, not registered.
#[cfg(target_os = "linux")]
#[test]
fn exited_native_child_is_acknowledged_not_registered() {
    use rustix::process::{waitid, Pid, WaitId, WaitIdOptions};
    let (_, context, _, _) = fixture();
    let recorded = Arc::new(OnceLock::new());
    let (runtime, endpoint) = start(Arc::new(Exits(recorded.clone())), context);
    // Spawn directly: a restricted child on macOS starts as sandbox-exec.
    let context = Gate::new(0)
        .authorize(&ContextTool, &Caveats::top())
        .unwrap();
    let client = BrokerClient::new(endpoint);

    // First: a live child still registers.
    let reply = client
        .request_inner(
            &encode(&Request::Prepare(BrokerCommand {
                program: "/bin/sleep".into(),
                original_command: "live".into(),
                argv0: "live".into(),
                args: Vec::new(),
                env: Vec::new(),
                cwd: std::env::current_dir().unwrap(),
            }))
            .unwrap(),
            Duration::from_secs(3),
        )
        .unwrap();
    let Reply::Prepared(Some((id, _))) = decode(&reply.payload).unwrap() else {
        panic!("prepared reply expected for live child");
    };
    let session = runtime.state.sessions.lock().unwrap()[&id].clone();
    recorded.set(Arc::downgrade(&session)).unwrap();
    let mut live = agent_bridle_core::ConfinedCommand::new("/bin/sleep")
        .args(["5"])
        .spawn(&context)
        .unwrap()
        .child;
    let registered = report_spawn(&client, id, live.id(), live.id());
    assert!(
        registered.is_ok(),
        "live child registration failed: {:?}",
        registered.err()
    );
    // Registration uses the invocation, so the same child cannot register again.
    let again = report_spawn(&client, id, live.id(), live.id());
    assert!(
        again
            .as_ref()
            .is_err_and(|error| error.to_string().contains("already used")),
        "second Spawn after a registration should be refused: {:?}",
        again.map(|_| ())
    );
    let _ = live.kill();
    live.wait().unwrap();

    // Second: an exited but unreaped child is acknowledged, not terminated.
    let reply = client
        .request_inner(
            &encode(&Request::Prepare(BrokerCommand {
                program: "/bin/sh".into(),
                original_command: "exited".into(),
                argv0: "exited".into(),
                args: Vec::new(),
                env: Vec::new(),
                cwd: std::env::current_dir().unwrap(),
            }))
            .unwrap(),
            Duration::from_secs(3),
        )
        .unwrap();
    let Reply::Prepared(Some((id, _))) = decode(&reply.payload).unwrap() else {
        panic!("prepared reply expected for exited child");
    };
    let mut child = agent_bridle_core::ConfinedCommand::new("/bin/sh")
        .args(["-c", "exit 0"])
        .spawn(&context)
        .unwrap()
        .child;
    let pid = Pid::from_raw(child.id() as i32).unwrap();
    waitid(
        WaitId::Pid(pid),
        WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
    )
    .unwrap();
    // A wrong declared PID is refused before any acknowledgement, and the
    // refusal leaves the invocation unused.
    let mismatched = report_spawn(&client, id, child.id(), std::process::id());
    assert!(
        mismatched.as_ref().is_err_and(|error| error
            .to_string()
            .contains("does not match the admitted worker command")),
        "an exited child with a wrong PID was not refused: {:?}",
        mismatched.map(|_| ())
    );
    let acknowledged = report_spawn(&client, id, child.id(), child.id());
    assert!(
        acknowledged.is_ok(),
        "exited child should be acknowledged, not terminated: {:?}",
        acknowledged.err()
    );

    // The acknowledgement uses the invocation but registers no helper parent.
    {
        let session = runtime.state.sessions.lock().unwrap()[&id].clone();
        assert!(session.used.load(Ordering::Acquire));
        assert!(session.registered.lock().unwrap().is_none());
    }

    // Third: a second Spawn for the same invocation is refused.
    let second = report_spawn(&client, id, child.id(), child.id());
    assert!(
        second.is_err(),
        "second Spawn for same invocation should be refused"
    );
    let _ = child.kill();
    child.wait().unwrap();
    drop(runtime);
}

/// macOS has no pidfd, so an exit counts only for the same parent and birth,
/// and only until the child is reaped. A reaped child is refused.
#[cfg(target_os = "macos")]
#[test]
fn exit_evidence_requires_the_same_unreaped_child() {
    use rustix::process::{waitid, Pid, WaitId, WaitIdOptions};
    let (_, context, _, _) = fixture();
    let (runtime, endpoint) = start(Arc::new(Exits(Arc::new(OnceLock::new()))), context);
    let client = BrokerClient::new(endpoint);
    let reply = client
        .request_inner(
            &encode(&Request::Prepare(BrokerCommand {
                program: "/usr/bin/true".into(),
                original_command: "reaped".into(),
                argv0: "reaped".into(),
                args: Vec::new(),
                env: Vec::new(),
                cwd: std::env::current_dir().unwrap(),
            }))
            .unwrap(),
            Duration::from_secs(3),
        )
        .unwrap();
    let Reply::Prepared(Some((id, _))) = decode(&reply.payload).unwrap() else {
        panic!("prepared reply expected");
    };
    let session = runtime.state.sessions.lock().unwrap()[&id].clone();

    let context = Gate::new(0)
        .authorize(&ContextTool, &Caveats::top())
        .unwrap();
    let mut child = agent_bridle_core::ConfinedCommand::new("/usr/bin/true")
        .spawn(&context)
        .unwrap()
        .child;
    let pid = child.id();
    waitid(
        WaitId::Pid(Pid::from_raw(pid as i32).unwrap()),
        WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
    )
    .unwrap();
    let (parent, birth, exited) = broker_transport::child_parent_birth_and_exit(pid).unwrap();
    assert!(exited);
    let exits = |parent, birth| child_exits_within(pid, parent, birth, Duration::ZERO);
    assert!(exits(parent, birth));
    assert!(!exits(parent + 1, birth), "another parent's child");
    assert!(!exits(parent, birth + 1), "another incarnation of the PID");

    // `sleep` replaces the shell and never reaps the shell's exited child.
    let mut other = agent_bridle_core::ConfinedCommand::new("/bin/bash")
        .args(["-c", "/usr/bin/true & echo $!; exec /bin/sleep 30"])
        .stdout(std::process::Stdio::piped())
        .spawn(&context)
        .unwrap()
        .child;
    let mut line = String::new();
    std::io::BufRead::read_line(
        &mut std::io::BufReader::new(other.stdout.take().unwrap()),
        &mut line,
    )
    .unwrap();
    let grandchild = line.trim().parse().unwrap();
    let (parent_of, born, _) = broker_transport::child_parent_birth_and_exit(grandchild).unwrap();
    assert_eq!(parent_of, other.id());
    assert!(child_exits_within(
        grandchild,
        parent_of,
        born,
        Duration::from_secs(30)
    ));
    let foreign = report_spawn(&client, id, grandchild, grandchild).map(|_| ());
    let _ = other.kill();
    other.wait().unwrap();
    assert!(
        foreign
            .as_ref()
            .is_err_and(|error| error.to_string().contains("does not match")),
        "another process's exited child was acknowledged: {foreign:?}"
    );

    child.wait().unwrap();
    assert!(!exits(parent, birth), "a reaped child");
    assert!(report_spawn(&client, id, pid, pid).is_err());
    assert!(!session.used.load(Ordering::Acquire));
    drop(runtime);
}

/// This platform's bounded exit check, bound to a child that is still alive.
fn exit_watch(pid: u32) -> impl Fn(Duration) -> bool {
    #[cfg(target_os = "linux")]
    {
        let handle = rustix::process::pidfd_open(
            rustix::process::Pid::from_raw(pid as i32).unwrap(),
            rustix::process::PidfdFlags::empty(),
        )
        .unwrap();
        move |bound| handle_exits_within(&handle.as_fd(), bound)
    }
    #[cfg(target_os = "macos")]
    {
        let (parent, birth) = broker_transport::process_parent_and_birth(pid).unwrap();
        move |bound| child_exits_within(pid, parent, birth, bound)
    }
}

/// An exit that completes after the image read is still seen within the bound,
/// and a child that keeps running is never seen as exited.
#[cfg(target_os = "linux")]
#[test]
fn exit_wait_sees_a_late_exit_and_not_a_live_child() {
    use agent_bridle_core::ConfinedCommand;
    let (_, context, _, _) = fixture();

    // `cat` exits when its stdin closes, which the closer does after a delay.
    let mut late = ConfinedCommand::new("/bin/cat")
        .stdin(std::process::Stdio::piped())
        .spawn(&context)
        .unwrap()
        .child;
    let exits_within = exit_watch(late.id());
    let stdin = late.stdin.take().unwrap();
    let closer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        drop(stdin);
    });
    // The bound is a hang guard only: the exit is seen whenever it lands.
    assert!(
        exits_within(Duration::from_secs(30)),
        "an exit that completed within the bound was missed"
    );
    closer.join().unwrap();
    late.wait().unwrap();

    let mut live = ConfinedCommand::new("/bin/sleep")
        .args(["5"])
        .spawn(&context)
        .unwrap()
        .child;
    let exits_within = exit_watch(live.id());
    assert!(
        !exits_within(Duration::from_millis(100)),
        "a running child was seen as exited"
    );
    let _ = live.kill();
    live.wait().unwrap();
}
