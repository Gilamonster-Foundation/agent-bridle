use super::*;
use crate::{BrokerPeer, PreparedBrokerCommand};
use std::sync::mpsc;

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
    use rustix::process::{pidfd_open, Pid, PidfdFlags};
    RegisteredProcess {
        process: BrokerProcess {
            process_id: peer.parent_process_id,
            birth: peer.parent_birth,
            executable: peer.parent_executable.clone(),
        },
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
    let stale = pidfd_open(Pid::from_child(&child), PidfdFlags::empty()).unwrap();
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
