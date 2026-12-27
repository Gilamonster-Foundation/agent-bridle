//! Invocation-owned broker services and the worker's static-filter adapter.
//!
//! All messages use the separate authenticated channel. No shell output is
//! parsed as authority. The host retains every service/resource through worker
//! reaping; cancellation closes sockets and joins service threads.

use std::collections::{BTreeSet, HashMap};
use std::ffi::OsString;
use std::net::Shutdown;
#[cfg(target_os = "linux")]
use std::os::fd::AsFd;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use agent_bridle_core::{ToolContext, ToolError, ToolResult};
use brush_core::extensions::ShellExtensions;
use brush_core::filter::{DelegatedFd, ExternalCmdParams, ExternalCommand};
use content_addressable::{canonical, ContentId, MerkleNode};
use serde::{Deserialize, Serialize};

use crate::broker_transport::{self, BrokerClient, RpcReply};
use crate::command_broker::{
    BrokerCommand, BrokerControl, BrokerProcess, BrokerSession, CommandBroker,
};

const MAX_SESSIONS: usize = 64;
const MAX_REQUESTS: usize = 32;

#[derive(Serialize, Deserialize)]
enum Request {
    Prepare(BrokerCommand),
    Spawn { invocation: ContentId, pid: u32 },
}

#[derive(Clone, Serialize, Deserialize)]
struct Preparation {
    // Freshness locator; the actual identity covers the entire preparation.
    #[serde(with = "serde_bytes")]
    challenge: Vec<u8>,
    args: Option<Vec<OsString>>,
    env: Vec<(OsString, OsString)>,
    target_fd: i32,
}

impl Preparation {
    fn id(&self) -> ToolResult<ContentId> {
        MerkleNode::new(self.clone(), BTreeSet::new())
            .id()
            .map_err(error)
    }
}

#[derive(Serialize, Deserialize)]
enum Reply {
    Prepared(Option<(ContentId, Preparation)>),
    Spawned,
}

fn error(error: impl std::fmt::Display) -> ToolError {
    ToolError::denied(error.to_string())
}

fn encode(value: &impl Serialize) -> ToolResult<Vec<u8>> {
    canonical::to_canonical_dagcbor(value).map_err(error)
}

fn decode<T: serde::de::DeserializeOwned + Serialize>(bytes: &[u8]) -> ToolResult<T> {
    canonical::from_canonical_dagcbor_checked(bytes).map_err(error)
}

struct RegisteredProcess {
    process: BrokerProcess,
    #[cfg(target_os = "linux")]
    handle: OwnedFd,
}

struct Session {
    policy: Arc<dyn BrokerSession>,
    program: std::path::PathBuf,
    expected_image: std::path::PathBuf,
    // Serialize registrations without holding the helper wait lock across on_spawn.
    registration: Mutex<()>,
    registered: Mutex<Option<RegisteredProcess>>,
    // Single-use: set by the first Spawn outcome, a registration or an
    // exited-child acknowledgement, under the `registered` lock so a waiting
    // helper cannot miss it. A second Spawn is then refused.
    used: AtomicBool,
    ready: Condvar,
}

impl Session {
    fn authorize_helper(
        &self,
        peer: &crate::BrokerPeer,
        control: &BrokerControl,
        deadline: Instant,
    ) -> ToolResult<()> {
        let mut registered = self.registered.lock().unwrap();
        let registered = loop {
            control.check()?;
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(error(
                    "helper registration wait exceeded its request deadline",
                ));
            }
            if let Some(process) = registered.as_ref() {
                break process;
            }
            // Used but unregistered: an exited child was acknowledged and
            // will never register, so refuse now instead of at the deadline.
            if self.used.load(Ordering::Acquire) {
                return Err(error(
                    "broker invocation is already used and cannot authorize helpers",
                ));
            }
            registered = self
                .ready
                .wait_timeout(registered, remaining.min(Duration::from_millis(10)))
                .unwrap()
                .0;
        };
        if peer.parent_process_id != registered.process.process_id
            || peer.parent_birth != registered.process.birth
            || peer.parent_executable != self.expected_image
        {
            return Err(error(
                "helper does not belong to the registered native process",
            ));
        }
        // The transport authenticated this snapshot before the registration
        // wait. Sample again, then pin the observed parent to the retained pidfd.
        if !matches!(broker_transport::request_identity(peer.process_id, false)?,
            broker_transport::RequestPeer::Helper(current) if &current == peer)
        {
            return Err(error("helper changed before authorization"));
        }
        #[cfg(target_os = "linux")]
        if agent_bridle_core::process_handle_pid(registered.handle.as_fd())?
            != peer.parent_process_id
        {
            return Err(error(
                "registered handle does not identify the helper parent",
            ));
        }
        control.check()?;
        if Instant::now() >= deadline {
            return Err(error("helper authorization exceeded its request deadline"));
        }
        Ok(())
    }
}

struct State {
    broker: Arc<dyn CommandBroker>,
    #[cfg(target_os = "macos")]
    receipts: broker_transport::Receipts,
    context: ToolContext,
    control: BrokerControl,
    worker_pid: u32,
    sessions: Mutex<HashMap<ContentId, Arc<Session>>>,
    threads: Mutex<Vec<JoinHandle<()>>>,
    sockets: Mutex<HashMap<u64, UnixStream>>,
    next_socket: AtomicU64,
    active: Mutex<usize>,
    #[cfg(test)]
    fail_next_thread: AtomicBool,
}

struct RequestSlot(Arc<State>);

impl Drop for RequestSlot {
    fn drop(&mut self) {
        *self.0.active.lock().unwrap() -= 1;
    }
}

struct SocketLease {
    state: Arc<State>,
    key: u64,
}
impl Drop for SocketLease {
    fn drop(&mut self) {
        self.state.sockets.lock().unwrap().remove(&self.key);
    }
}

impl State {
    fn retain_thread(&self, thread: JoinHandle<()>) {
        let finished = {
            let mut threads = self.threads.lock().unwrap();
            let mut finished = Vec::new();
            let mut index = 0;
            while index < threads.len() {
                if threads[index].is_finished() {
                    finished.push(threads.swap_remove(index));
                } else {
                    index += 1;
                }
            }
            threads.push(thread);
            finished
        };
        for thread in finished {
            let _ = thread.join();
        }
    }

    fn track(self: &Arc<Self>, socket: &UnixStream) -> ToolResult<SocketLease> {
        let key = self.next_socket.fetch_add(1, Ordering::Relaxed);
        let mut sockets = self.sockets.lock().unwrap();
        self.control.check()?;
        sockets.insert(key, socket.try_clone()?);
        Ok(SocketLease {
            state: self.clone(),
            key,
        })
    }

    fn take_slot(self: &Arc<Self>, helper: bool) -> Option<RequestSlot> {
        // The worker endpoint carries registrations. Helpers can occupy at
        // most all but one slot, even when they arrive before their parent registers.
        let limit = MAX_REQUESTS - usize::from(helper);
        let mut active = self.active.lock().unwrap();
        if *active >= limit {
            return None;
        }
        *active += 1;
        Some(RequestSlot(self.clone()))
    }

    fn start_thread(&self, run: impl FnOnce() + Send + 'static) -> std::io::Result<JoinHandle<()>> {
        #[cfg(test)]
        if self.fail_next_thread.swap(false, Ordering::AcqRel) {
            return Err(std::io::Error::other("injected thread creation failure"));
        }
        std::thread::Builder::new().spawn(run)
    }

    fn listen(
        self: &Arc<Self>,
        endpoint: UnixStream,
        session: Option<Arc<Session>>,
    ) -> ToolResult<()> {
        endpoint.set_read_timeout(Some(Duration::from_millis(50)))?;
        let lease = self.track(&endpoint)?;
        let state = self.clone();
        let thread = self.start_thread(move || {
            let _lease = lease;
            while state.control.check().is_ok() {
                let stream = match agent_bridle_core::receive_control_endpoint(&endpoint) {
                    Ok(stream) => stream,
                    Err(ToolError::Exec(ref err))
                        if matches!(
                            err.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        continue
                    }
                    Err(_) => break,
                };
                let Some(slot) = state.take_slot(session.is_some()) else {
                    continue;
                };
                let Ok(request_lease) = state.track(&stream) else {
                    continue;
                };
                let request_state = state.clone();
                let request_session = session.clone();
                let request_thread = state.start_thread(move || {
                    let _slot = slot;
                    let _lease = request_lease;
                    let expected = request_session
                        .is_none()
                        .then_some(request_state.worker_pid);
                    if let Err(error) = broker_transport::serve_request(
                        stream,
                        &request_state.control,
                        #[cfg(target_os = "macos")]
                        &request_state.receipts,
                        expected,
                        |peer, payload, process_handle, deadline| {
                            request_state.control.check()?;
                            if let Some(session) = request_session {
                                let broker_transport::RequestPeer::Helper(peer) = peer else {
                                    return Err(error("helper request requires a helper identity"));
                                };
                                if process_handle.is_some() {
                                    return Err(error(
                                        "helper requests cannot attach a process handle",
                                    ));
                                }
                                session.authorize_helper(peer, &request_state.control, deadline)?;
                                let payload = session.policy.request(
                                    peer,
                                    payload,
                                    &request_state.control,
                                )?;
                                Ok(RpcReply {
                                    payload,
                                    endpoint: None,
                                })
                            } else {
                                request_state.worker_request(payload, process_handle)
                            }
                        },
                    ) {
                        // Report the service error to host stderr even if the peer has gone.
                        eprintln!("{error}");
                    }
                });
                match request_thread {
                    Ok(thread) => state.retain_thread(thread),
                    Err(err) => eprintln!("broker request thread creation failed: {err}"),
                }
            }
        })?;
        self.retain_thread(thread);
        Ok(())
    }

    fn offer_session(
        &self,
        id: ContentId,
        session: Arc<Session>,
        setup: impl FnOnce() -> ToolResult<RpcReply>,
    ) -> ToolResult<RpcReply> {
        let mut sessions = self.sessions.lock().unwrap();
        if sessions.len() >= MAX_SESSIONS {
            return Err(error("broker invocation session limit reached"));
        }
        let std::collections::hash_map::Entry::Vacant(entry) = sessions.entry(id) else {
            return Err(error("duplicate broker invocation identity"));
        };
        let reply = setup()?;
        entry.insert(session);
        Ok(reply)
    }

    fn worker_request(
        self: &Arc<Self>,
        bytes: &[u8],
        process_handle: Option<OwnedFd>,
    ) -> ToolResult<RpcReply> {
        match decode(bytes)? {
            Request::Prepare(command) => {
                if process_handle.is_some() {
                    return Err(error("prepare requests cannot attach a process handle"));
                }
                let prepared = self
                    .broker
                    .prepare(&command, &self.context, &self.control)?;
                let Some(prepared) = prepared else {
                    return Ok(RpcReply {
                        payload: encode(&Reply::Prepared(None))?,
                        endpoint: None,
                    });
                };
                if prepared.target_fd < 3 {
                    return Err(error("broker endpoint target must be above stdio"));
                }
                let program = std::fs::canonicalize(&command.program)?;
                let expected_image = match prepared.expected_process_image {
                    Some(image) => std::fs::canonicalize(image)?,
                    None => program.clone(),
                };
                let mut challenge = vec![0; 32];
                getrandom::getrandom(&mut challenge).map_err(error)?;
                let wire = Preparation {
                    challenge,
                    args: prepared.args,
                    env: prepared.env,
                    target_fd: prepared.target_fd,
                };
                let id = wire.id()?;
                let session = Arc::new(Session {
                    policy: prepared.session,
                    program,
                    expected_image,
                    registration: Mutex::new(()),
                    registered: Mutex::new(None),
                    used: AtomicBool::new(false),
                    ready: Condvar::new(),
                });
                self.offer_session(id, session.clone(), || {
                    let payload = encode(&Reply::Prepared(Some((id, wire))))?;
                    let (host, worker) = UnixStream::pair()?;
                    self.listen(host, Some(session))?;
                    Ok(RpcReply {
                        payload,
                        endpoint: Some(worker),
                    })
                })
            }
            Request::Spawn { invocation, pid } => {
                let session = self
                    .sessions
                    .lock()
                    .unwrap()
                    .get(&invocation)
                    .cloned()
                    .ok_or_else(|| error("unknown broker invocation"))?;
                let _registration = session.registration.lock().unwrap();
                if session.used.load(Ordering::Acquire) {
                    return Err(error("broker invocation already used"));
                }
                #[cfg(target_os = "linux")]
                let kernel_pid = agent_bridle_core::process_handle_pid(
                    process_handle
                        .as_ref()
                        .ok_or_else(|| error("native spawn requires a process handle"))?
                        .as_fd(),
                )?;
                #[cfg(target_os = "macos")]
                let kernel_pid = pid;
                // Linux translates from the pidfd. On macOS only the worker
                // authenticated for this exact request may report a child.
                // The host checks its live parent, birth and executable.
                #[cfg(target_os = "linux")]
                let (parent, birth) = broker_transport::process_parent_and_birth(kernel_pid)?;
                #[cfg(target_os = "macos")]
                let (parent, birth, _) = broker_transport::child_parent_birth_and_exit(kernel_pid)?;
                let translated = broker_transport::process_innermost_pid(kernel_pid)?;
                // An exiting child loses its image before its pidfd turns
                // readable, and a zombie keeps its stat, NSpid and pidfd Pid
                // but never its image. Judge exit from the received pidfd,
                // never the PID, and let a started exit finish first. macOS
                // has no pidfd: require the same parent and birth instead.
                let executable = match broker_transport::executable_path(kernel_pid) {
                    Ok(executable) => Some(executable),
                    #[cfg(target_os = "linux")]
                    Err(_)
                        if process_handle.as_ref().is_some_and(|handle| {
                            handle_exits_within(&handle.as_fd(), EXIT_SETTLE_BOUND)
                        }) =>
                    {
                        None
                    }
                    #[cfg(target_os = "macos")]
                    Err(_) if child_exits_within(kernel_pid, parent, birth, EXIT_SETTLE_BOUND) => {
                        None
                    }
                    Err(err) => return Err(err),
                };
                let pid = verify_spawn_identity(
                    self.worker_pid,
                    pid,
                    process_handle.as_ref().map(|_| kernel_pid),
                    parent,
                    translated,
                    // An exited child has no image left to compare.
                    executable.as_ref().is_none_or(|executable| {
                        *executable == session.program || *executable == session.expected_image
                    }),
                )?;
                #[cfg(target_os = "linux")]
                if agent_bridle_core::process_handle_pid(process_handle.as_ref().unwrap().as_fd())?
                    != pid
                {
                    return Err(error("native process changed during registration"));
                }
                let Some(executable) = executable else {
                    // Nothing remains to describe: acknowledge the exited child
                    // without registering it or calling on_spawn.
                    {
                        let _registered = session.registered.lock().unwrap();
                        session.used.store(true, Ordering::Release);
                    }
                    session.ready.notify_all();
                    return Ok(RpcReply {
                        payload: encode(&Reply::Spawned)?,
                        endpoint: None,
                    });
                };
                let process = BrokerProcess {
                    process_id: pid,
                    executable,
                    birth,
                };
                session.policy.on_spawn(&process, &self.control)?;
                self.control.check()?;
                {
                    let mut registered = session.registered.lock().unwrap();
                    *registered = Some(RegisteredProcess {
                        process,
                        #[cfg(target_os = "linux")]
                        handle: process_handle.expect("validated native process handle"),
                    });
                    session.used.store(true, Ordering::Release);
                }
                session.ready.notify_all();
                Ok(RpcReply {
                    payload: encode(&Reply::Spawned)?,
                    endpoint: None,
                })
            }
        }
    }
}

fn bound_worker_pid(pid: u32) -> ToolResult<u32> {
    if pid == 0 {
        return Err(error("broker worker is not authenticated"));
    }
    Ok(pid)
}

fn verify_spawn_identity(
    worker: u32,
    declared: u32,
    handle_pid: Option<u32>,
    parent: u32,
    translated: u32,
    image_matches: bool,
) -> ToolResult<u32> {
    bound_worker_pid(worker)?;
    #[cfg(target_os = "linux")]
    let pid = handle_pid
        .filter(|pid| *pid != 0)
        .ok_or_else(|| error("native spawn requires a live process handle"))?;
    #[cfg(target_os = "macos")]
    let pid = handle_pid.unwrap_or(declared);
    if parent != worker || !image_matches || declared == 0 || translated != declared {
        return Err(error(
            "native spawn does not match the admitted worker command",
        ));
    }
    Ok(pid)
}

/// How long a child whose image is already gone may take to finish exiting.
/// The gap is microseconds to a few milliseconds. A child still running, or
/// still exiting, when the bound ends fails closed with the image error.
const EXIT_SETTLE_BOUND: Duration = Duration::from_secs(1);
// Near zero, the bound would turn ordinary fast exits into image errors.
const _: () = assert!(EXIT_SETTLE_BOUND.as_millis() >= 100);

/// Whether this exact child, by parent and birth, becomes an unreaped exit
/// within `bound`. A reaped or replaced PID is not evidence of its exit.
#[cfg(target_os = "macos")]
fn child_exits_within(pid: u32, parent: u32, birth: u64, bound: Duration) -> bool {
    let deadline = Instant::now() + bound;
    loop {
        match broker_transport::child_parent_birth_and_exit(pid) {
            Ok((p, b, exited)) if (p, b) == (parent, birth) => {
                if exited {
                    return true;
                }
            }
            _ => return false,
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Whether the pidfd reports the process exited within `bound`.
#[cfg(target_os = "linux")]
fn handle_exits_within(fd: &std::os::fd::BorrowedFd, bound: Duration) -> bool {
    use rustix::event::{poll, PollFd, PollFlags};
    let deadline = Instant::now() + bound;
    loop {
        let mut fds = [PollFd::new(fd, PollFlags::IN)];
        let Ok(timeout) = deadline
            .saturating_duration_since(Instant::now())
            .try_into()
        else {
            return false;
        };
        match poll(&mut fds, Some(&timeout)) {
            Ok(_) => {
                return fds[0]
                    .revents()
                    .intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERR)
            }
            Err(rustix::io::Errno::INTR) => continue,
            Err(_) => return false,
        }
    }
}

/// Dropped only after the owning worker has stopped and been reaped.
pub(crate) struct BrokerRuntime {
    state: Arc<State>,
}

impl BrokerRuntime {
    #[cfg(any(test, target_os = "linux"))]
    pub(crate) fn start(
        broker: Arc<dyn CommandBroker>,
        context: ToolContext,
        worker_pid: u32,
        cancelled: Arc<AtomicBool>,
        deadline: Instant,
    ) -> ToolResult<(Self, UnixStream)> {
        let (host, worker) = UnixStream::pair()?;
        let runtime = Self::bind(
            broker,
            context,
            worker_pid,
            cancelled,
            deadline,
            host,
            #[cfg(target_os = "macos")]
            agent_bridle_fdguard::mach_receipt::Inbox::new()?,
        )?;
        Ok((runtime, worker))
    }

    pub(crate) fn bind(
        broker: Arc<dyn CommandBroker>,
        context: ToolContext,
        worker_pid: u32,
        cancelled: Arc<AtomicBool>,
        deadline: Instant,
        host: UnixStream,
        #[cfg(target_os = "macos")] inbox: agent_bridle_fdguard::mach_receipt::Inbox,
    ) -> ToolResult<Self> {
        let worker_pid = bound_worker_pid(worker_pid)?;
        let state = Arc::new(State {
            broker,
            #[cfg(target_os = "macos")]
            receipts: broker_transport::Receipts::new(inbox)?,
            context,
            control: BrokerControl {
                cancelled,
                deadline,
            },
            worker_pid,
            sessions: Mutex::new(HashMap::new()),
            threads: Mutex::new(Vec::new()),
            sockets: Mutex::new(HashMap::new()),
            next_socket: AtomicU64::new(0),
            active: Mutex::new(0),
            #[cfg(test)]
            fail_next_thread: AtomicBool::new(false),
        });
        state.listen(host, None)?;
        Ok(Self { state })
    }
}

impl Drop for BrokerRuntime {
    fn drop(&mut self) {
        self.state.control.cancelled.store(true, Ordering::Release);
        for socket in self.state.sockets.lock().unwrap().values() {
            let _ = socket.shutdown(Shutdown::Both);
        }
        loop {
            let threads = std::mem::take(&mut *self.state.threads.lock().unwrap());
            if threads.is_empty() {
                break;
            }
            for thread in threads {
                let _ = thread.join();
            }
        }
    }
}

/// Worker-side state is unforgeable from shell variables or output. The source
/// FD object itself correlates the prepared launch, including concurrent jobs.
pub(crate) struct WorkerBroker {
    client: BrokerClient,
    prepared: Mutex<HashMap<i32, (ContentId, DelegatedFd)>>,
}

impl std::fmt::Debug for WorkerBroker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkerBroker").finish_non_exhaustive()
    }
}

impl WorkerBroker {
    pub(crate) fn new(endpoint: UnixStream) -> Self {
        Self {
            client: BrokerClient::new(endpoint),
            prepared: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn prepare<SE: ShellExtensions>(
        &self,
        params: &mut ExternalCmdParams<'_, SE>,
    ) -> ToolResult<()> {
        let cwd = params
            .command
            .current_dir()
            .filter(|path| path.is_absolute())
            .ok_or_else(|| error("broker requires explicit absolute cwd"))?
            .to_path_buf();
        let program = std::path::PathBuf::from(params.command.program());
        let program = if program.is_absolute() {
            program
        } else {
            cwd.join(program)
        };
        let original = BrokerCommand {
            program,
            original_command: params.original_command().to_owned(),
            argv0: params.command.argv0().to_owned(),
            args: params.command.args().to_vec(),
            env: params.command.envs().to_vec(),
            cwd,
        };
        let reply = self.client.request_inner(
            &encode(&Request::Prepare(original))?,
            Duration::from_secs(30),
        )?;
        let Reply::Prepared(prepared) = decode(&reply.payload)? else {
            return Err(error("unexpected broker prepare reply"));
        };
        let Some((id, prepared)) = prepared else {
            if reply.endpoint.is_some() {
                return Err(error("unchanged command received an unexpected endpoint"));
            }
            return Ok(());
        };
        if prepared.id()? != id {
            return Err(error("broker preparation content identity mismatch"));
        }
        let endpoint = reply
            .endpoint
            .ok_or_else(|| error("broker preparation omitted its endpoint"))?;
        let fd = DelegatedFd::new(prepared.target_fd, OwnedFd::from(endpoint)).map_err(error)?;
        // Rebuild only when native argv was prepared. Preserve every original
        // property, including prior explicit delegations and env-clear intent.
        if let Some(args) = prepared.args {
            let command = rebuild_command(&params.command, params.command.program(), Some(args))?;
            params.command = command;
        }
        for (key, value) in prepared.env {
            params.command.env(key, value);
        }
        params.command.delegate_fd(fd.clone()).map_err(error)?;
        let source = fd.source().as_raw_fd();
        self.prepared.lock().unwrap().insert(source, (id, fd));
        Ok(())
    }

    pub(crate) fn check_delegations(&self, command: &ExternalCommand) -> ToolResult<()> {
        let prepared = self.prepared.lock().unwrap();
        for fd in command.delegated_fds() {
            if !prepared
                .get(&fd.source().as_raw_fd())
                .is_some_and(|(_, known)| known.target() == fd.target())
            {
                return Err(error("command carried an undeclared private descriptor"));
            }
        }
        Ok(())
    }

    pub(crate) fn spawned(&self, command: &ExternalCommand, pid: Option<u32>) -> ToolResult<()> {
        let prepared = self.prepared.lock().unwrap();
        for fd in command.delegated_fds() {
            let (id, _) = prepared
                .get(&fd.source().as_raw_fd())
                .ok_or_else(|| error("unknown broker descriptor at spawn"))?;
            let pid =
                pid.ok_or_else(|| error("platform cannot identify the spawned broker command"))?;
            #[cfg(target_os = "linux")]
            let process_handle = {
                let pid = i32::try_from(pid)
                    .ok()
                    .and_then(rustix::process::Pid::from_raw)
                    .ok_or_else(|| error("invalid spawned process ID"))?;
                rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty())
                    .map_err(std::io::Error::from)?
            };
            let reply = self.client.request_with_process(
                &encode(&Request::Spawn {
                    invocation: *id,
                    pid,
                })?,
                Duration::from_secs(30),
                #[cfg(target_os = "linux")]
                Some(process_handle.as_fd()),
                #[cfg(target_os = "macos")]
                None,
            )?;
            if !matches!(decode::<Reply>(&reply.payload)?, Reply::Spawned)
                || reply.endpoint.is_some()
            {
                return Err(error("unexpected broker spawn reply"));
            }
        }
        Ok(())
    }
}

/// `previous` with another program and, optionally, another argument vector.
/// Every other property survives: argv[0], the environment and its clear
/// intent, the working directory, and every explicit descriptor delegation.
pub(crate) fn rebuild_command(
    previous: &ExternalCommand,
    program: impl AsRef<std::ffi::OsStr>,
    args: Option<Vec<std::ffi::OsString>>,
) -> ToolResult<ExternalCommand> {
    let mut command = ExternalCommand::new(program);
    command
        .set_argv0(previous.argv0())
        .args_extend(args.unwrap_or_else(|| previous.args().to_vec()));
    if previous.env_clear() {
        command.clear_env();
    }
    for (key, value) in previous.envs() {
        command.env(key, value);
    }
    if let Some(cwd) = previous.current_dir() {
        command.set_current_dir(cwd);
    }
    for delegation in previous.delegated_fds() {
        command.delegate_fd(delegation.clone()).map_err(error)?;
    }
    Ok(command)
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_bridle_core::{Caveats, Gate, Tool};

    #[test]
    fn pidns_broker_cannot_start_before_worker_binding() {
        assert_eq!(bound_worker_pid(42).unwrap(), 42);
        assert!(bound_worker_pid(0).is_err());
        let (broker, context, _, _) = fixture();
        let result = BrokerRuntime::start(
            broker,
            context,
            0,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + Duration::from_secs(5),
        );
        assert!(
            matches!(result, Err(error) if error.to_string().contains("worker is not authenticated"))
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pidns_spawn_uses_only_a_matching_child_handle() {
        assert_eq!(
            verify_spawn_identity(42, 3, Some(43), 42, 3, true).unwrap(),
            43
        );
        for (handle, parent, inner, image) in [
            (None, 42, 3, true),
            (Some(0), 42, 3, true),
            (Some(43), 41, 3, true),
            (Some(43), 42, 4, true),
            (Some(43), 42, 3, false),
        ] {
            assert!(verify_spawn_identity(42, 3, handle, parent, inner, image).is_err());
        }
        assert!(verify_spawn_identity(0, 3, Some(43), 0, 3, true).is_err());
    }

    struct ContextTool;
    #[async_trait::async_trait]
    impl Tool for ContextTool {
        fn name(&self) -> &str {
            "broker-context-fixture"
        }
        fn schema(&self) -> serde_json::Value {
            serde_json::json!({})
        }
        async fn invoke(
            &self,
            _: serde_json::Value,
            _: &ToolContext,
        ) -> ToolResult<serde_json::Value> {
            unreachable!()
        }
    }

    struct InspectBroker {
        expected: Caveats,
        seen: Arc<AtomicBool>,
        dropped: Arc<AtomicBool>,
    }
    impl Drop for InspectBroker {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::Release);
        }
    }
    impl CommandBroker for InspectBroker {
        fn prepare(
            &self,
            _: &BrokerCommand,
            context: &ToolContext,
            _: &BrokerControl,
        ) -> ToolResult<Option<crate::PreparedBrokerCommand>> {
            assert_eq!(context.caveats(), &self.expected);
            self.seen.store(true, Ordering::Release);
            Ok(None)
        }
    }

    fn fixture() -> (
        Arc<InspectBroker>,
        ToolContext,
        Arc<AtomicBool>,
        Arc<AtomicBool>,
    ) {
        let grant = Caveats {
            fs_write: agent_bridle_core::Scope::Only(BTreeSet::new()),
            ..Caveats::top()
        };
        let context = Gate::new(0).authorize(&ContextTool, &grant).unwrap();
        let seen = Arc::new(AtomicBool::new(false));
        let dropped = Arc::new(AtomicBool::new(false));
        (
            Arc::new(InspectBroker {
                expected: context.caveats().clone(),
                seen: seen.clone(),
                dropped: dropped.clone(),
            }),
            context,
            seen,
            dropped,
        )
    }

    #[test]
    fn broker_preserves_context_and_releases_owner_after_services_join() {
        let (broker, context, seen, dropped) = fixture();
        let (runtime, endpoint) = BrokerRuntime::start(
            broker,
            context,
            std::process::id(),
            Arc::new(AtomicBool::new(false)),
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
        let command = BrokerCommand {
            program: std::env::current_exe().unwrap(),
            original_command: "fixture".into(),
            argv0: "fixture".into(),
            args: Vec::new(),
            env: Vec::new(),
            cwd: std::env::current_dir().unwrap(),
        };
        let reply = BrokerClient::new(endpoint)
            .request_inner(
                &encode(&Request::Prepare(command)).unwrap(),
                Duration::from_secs(5),
            )
            .unwrap();
        assert!(matches!(
            decode::<Reply>(&reply.payload).unwrap(),
            Reply::Prepared(None)
        ));
        assert!(seen.load(Ordering::Acquire));
        assert!(!dropped.load(Ordering::Acquire));
        drop(runtime);
        assert!(dropped.load(Ordering::Acquire));
    }

    #[test]
    fn cancellation_closes_pending_handshake_before_releasing_resources() {
        use std::io::Read;

        let (broker, context, seen, dropped) = fixture();
        let cancelled = Arc::new(AtomicBool::new(false));
        let (runtime, endpoint) = BrokerRuntime::start(
            broker,
            context,
            std::process::id(),
            cancelled.clone(),
            Instant::now() + Duration::from_secs(30),
        )
        .unwrap();
        let (mut stalled, remote) = UnixStream::pair().unwrap();
        stalled
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        agent_bridle_core::send_control_endpoint(&endpoint, &remote).unwrap();
        // The server has accepted the socket and is waiting for client proof.
        let mut hello = [0; 44];
        stalled.read_exact(&mut hello).unwrap();
        drop(remote);
        assert!(!dropped.load(Ordering::Acquire));
        cancelled.store(true, Ordering::Release);
        let start = Instant::now();
        drop(runtime);
        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(!seen.load(Ordering::Acquire));
        assert!(dropped.load(Ordering::Acquire));
        let mut byte = [0];
        assert_eq!(stalled.read(&mut byte).unwrap(), 0);
    }
    mod lifecycle;
}
