//! The real `LocalExecutionBackend` and the managed owner behind it (#370).
//!
//! # What the owner owns
//!
//! One started execution owns, for exactly as long as it lives: the child and
//! its process tree, the stdout/stderr drainer threads, the stdin writer, the
//! egress proxy that fences the child's network, the fence identity the spawn
//! was admitted under, and the cached terminal result. Nothing is detached —
//! dropping the handle terminates and *joins* the tree rather than letting it
//! outlive its observer.
//!
//! # Why the terminal is honest
//!
//! `Exited` is published only after **all** of the following are true:
//!
//! 1. the direct child has been reaped;
//! 2. no descendant still holds an inherited stdout/stderr writer — if one
//!    does, the tree is force-terminated and the fact is recorded as
//!    [`ExitDisposition::DescendantsReaped`] rather than papered over;
//! 3. both drainer threads have observed EOF and been joined;
//! 4. any egress proxy has been driven to quiescence through
//!    [`crate::ProxyHandle::shutdown_and_join`] (#374).
//!
//! A proxy that cannot be finalized produces `Failed`, never an `Exited` whose
//! egress evidence would be provisional while claiming to be final.
//!
//! # Why none of this runs on a reactor
//!
//! Every blocking step above — `wait(2)`, pipe reads, thread joins, and the
//! proxy's joining finalizer — happens on dedicated `std::thread` workers. An
//! async host may start an execution from inside a Tokio runtime without any of
//! this occupying a reactor worker.

use crate::ConfinedProcess as Child;
use std::io::{ErrorKind, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::Instant;

use super::contract::{
    ExecutionId, ExecutionLimits, ExecutionRequest, ExecutionStdin, ExecutionTerminal,
    ExitDisposition, ExitEvidence, FenceEvidence,
};
use super::stream::{
    execution_stream, ExecutionControl, ExecutionEventSink, ExecutionHandle, OutputStream,
};
use super::tree::{containment, signal_tree, TreeContainment, TreeSignal};
use crate::{
    ConfinedCommand, Denial, DenialKind, ManagedSpawn, SandboxPolicy, ToolContext, ToolError,
    ToolResult,
};

/// Executes on this host, through the existing audited Bridle spawn funnel.
///
/// This is the only execution backend implemented. The event/handle contract is
/// backend-neutral so a remote provider can implement it later, but a remote
/// fence needs the sandbox-grain identity/provenance binding from RFC 5b before
/// it may exist at all — so there is deliberately no remote variant to select,
/// and `ConfinedCommand` carries no execution-location axis.
#[derive(Clone, Default)]
pub struct LocalExecutionBackend {
    sandbox_policy: Option<Arc<SandboxPolicy>>,
}

impl LocalExecutionBackend {
    /// A backend using the built-in sandbox mechanism policy.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A backend using an explicit sandbox mechanism policy.
    ///
    /// This is mechanism configuration (read/exec allow-lists), not authority —
    /// authority still comes from the [`ToolContext`] presented at start.
    #[must_use]
    pub fn with_sandbox_policy(policy: Arc<SandboxPolicy>) -> Self {
        Self {
            sandbox_policy: Some(policy),
        }
    }

    /// Start one execution and return its live event stream and lifecycle
    /// handle.
    ///
    /// Authority comes from `cx` and only from `cx`: the request carries none.
    /// The spawn goes through `ConfinedCommand` — the same exec admission,
    /// `AdmittedFence::admit`, sandbox selection/application, and
    /// `verify_applied` every other confined spawn uses. There is no second
    /// mint path and no way to reach a child around it.
    ///
    /// A refusal is reported *on the stream* as a `Denied` terminal after
    /// `Accepted`, with no `Started` event and no process ever created.
    pub fn start(
        &self,
        cx: &ToolContext,
        request: ExecutionRequest,
    ) -> ToolResult<ExecutionHandle> {
        self.start_with_boundary(cx, request, crate::ExecBoundary::ProcessTree)
    }

    /// Admit one exact absolute root and permit descendant executable identities
    /// only under its unchanged inherited filesystem/network fence.
    pub fn start_named_root(
        &self,
        cx: &ToolContext,
        request: ExecutionRequest,
    ) -> ToolResult<ExecutionHandle> {
        self.start_with_boundary(cx, request, crate::ExecBoundary::NamedRoot)
    }

    fn start_with_boundary(
        &self,
        cx: &ToolContext,
        request: ExecutionRequest,
        boundary: crate::ExecBoundary,
    ) -> ToolResult<ExecutionHandle> {
        request.validate()?;
        let id = ExecutionId::next();
        let limits = request.limits;
        let control = Arc::new(LocalControl::new(limits));
        let (sink, handle) = execution_stream(id, limits, Arc::clone(&control) as Arc<_>);

        // `Accepted` precedes every spawn attempt, so an observer can always
        // tell "refused before we tried" from "never reached the backend".
        sink.accepted()?;

        match self.spawn(cx, &request, boundary) {
            Ok(spawned) => {
                self.attach(spawned, request, sink, &control)?;
                Ok(handle)
            }
            Err(ToolError::Denied { reason }) => {
                let denial = Denial {
                    kind: DenialKind::Exec,
                    target: request.executable.clone(),
                    reason,
                };
                control.publish(&sink, ExecutionTerminal::Denied { denial })?;
                Ok(handle)
            }
            Err(other) => {
                control.publish(
                    &sink,
                    ExecutionTerminal::Failed {
                        message: other.to_string(),
                    },
                )?;
                Ok(handle)
            }
        }
    }

    fn spawn(
        &self,
        cx: &ToolContext,
        request: &ExecutionRequest,
        boundary: crate::ExecBoundary,
    ) -> ToolResult<ManagedSpawn> {
        let mut cmd = ConfinedCommand::new(request.executable.clone())
            .args(request.argv.iter())
            // `ConfinedStdio::Piped` (not a bare `Stdio::piped()`) so this
            // spawn can honestly claim the audited stdio shape ADR 0015
            // amendment E6 requires for the Seatbelt net:none Kernel witness
            // (agent-bridle#416 round-2 review, item 1) — this is the path
            // `run_command` uses, which does require Kernel net under
            // `AgentInfluenced` + `NetGrant::DenyAll`.
            .stdin(crate::ConfinedStdio::Piped)
            .stdout(crate::ConfinedStdio::Piped)
            .stderr(crate::ConfinedStdio::Piped)
            // Bounded tree ownership: the child leads its own process group, so
            // a tree-wide signal can reach its descendants and *only* its
            // descendants.
            .new_process_group();
        if let Some(policy) = &self.sandbox_policy {
            cmd = cmd.sandbox_policy(Arc::clone(policy));
        }
        for (k, v) in &request.env {
            cmd = cmd.env(k, v);
        }
        if let Some(dir) = &request.cwd {
            cmd = cmd.current_dir(dir);
        }
        match boundary {
            crate::ExecBoundary::ProcessTree => cmd.spawn_managed(cx),
            crate::ExecBoundary::NamedRoot => cmd.spawn_named_root_managed(cx),
        }
    }

    /// Wire a freshly spawned tree to its drainers, stdin writer, and reaper.
    pub(super) fn attach(
        &self,
        spawned: ManagedSpawn,
        request: ExecutionRequest,
        sink: ExecutionEventSink,
        control: &Arc<LocalControl>,
    ) -> ToolResult<()> {
        let ManagedSpawn {
            mut child,
            sandbox_kind,
            fence_id,
            admitted,
            build_banner,
            proxy,
            #[cfg(target_os = "linux")]
            build_namespace,
        } = spawned;
        let pid = child.id();
        let fence = FenceEvidence {
            fence_id,
            sandbox_kind,
            egress_proxied: proxy.is_some(),
            admitted: admitted.map(Box::new),
        };

        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let stdin = child.stdin.take();

        // `Started` means a real process tree exists — it is emitted here,
        // after the spawn returned a live child, never before.
        //
        // A live child now exists, so from here until the reaper thread owns it
        // every early return must terminate and reap it. `Child::drop` does NOT
        // kill, so a bare `?` would leave a detached process behind an error the
        // caller sees as "nothing started".
        let target = SignalTarget::for_child(
            pid,
            #[cfg(target_os = "linux")]
            child.private_relay(),
        );
        if let Err(error) = sink.started(pid, fence.clone()) {
            match target {
                SignalTarget::Group(_) => abandon_unattached(&mut child, pid, proxy),
                #[cfg(target_os = "linux")]
                SignalTarget::Private(relay) => {
                    let _ = relay.signal(rustix::process::Signal::KILL);
                    // A refused signal must not block on collection while the
                    // build namespace still holds init's shutdown endpoint.
                    // Dropping the namespace ends it first.
                    drop(build_namespace);
                    let _ = child.wait();
                }
            }
            return Err(error);
        }
        control.arm(target);
        let limits = request.limits;
        let (done_tx, done_rx) = mpsc::channel::<()>();
        let mut drainers = Vec::new();
        if let Some(out) = stdout {
            drainers.push(spawn_drainer(
                out,
                OutputStream::Stdout,
                sink.clone(),
                limits.max_output_chunk_bytes(),
                done_tx.clone(),
            ));
        }
        if let Some(err) = stderr {
            drainers.push(spawn_drainer(
                std::io::Cursor::new(build_banner).chain(err),
                OutputStream::Stderr,
                sink.clone(),
                limits.max_output_chunk_bytes(),
                done_tx.clone(),
            ));
        }
        drop(done_tx);
        let expected_drainers = drainers.len();

        let stdin_thread = stdin.map(|mut pipe| {
            let bytes = match request.stdin {
                ExecutionStdin::Null => Vec::new(),
                ExecutionStdin::Bytes(bytes) => bytes,
            };
            std::thread::spawn(move || {
                // A child that exits without reading gives us EPIPE; that is a
                // normal race, not a failure of the execution.
                let _ = pipe.write_all(&bytes);
                let _ = pipe.flush();
                drop(pipe);
            })
        });

        let reaper_control = Arc::clone(control);
        let reaper = std::thread::spawn(move || {
            reap(
                &mut child,
                Reaping {
                    #[cfg(target_os = "linux")]
                    build_namespace,
                    sink,
                    control: reaper_control,
                    proxy,
                    fence,
                    limits,
                    drainers,
                    expected_drainers,
                    done_rx,
                    stdin_thread,
                },
            );
        });
        control.set_reaper(reaper);
        Ok(())
    }
}

/// Everything the reaper thread needs to reach a quiescent terminal.
struct Reaping {
    /// A private build's PID namespace; `child` is then its relay.
    #[cfg(target_os = "linux")]
    build_namespace: Option<crate::BuildNamespace>,
    sink: ExecutionEventSink,
    control: Arc<LocalControl>,
    proxy: Option<crate::net_proxy::ProxyHandle>,
    fence: FenceEvidence,
    limits: ExecutionLimits,
    drainers: Vec<JoinHandle<()>>,
    expected_drainers: usize,
    done_rx: mpsc::Receiver<()>,
    stdin_thread: Option<JoinHandle<()>>,
}

fn spawn_drainer<R: Read + Send + 'static>(
    mut reader: R,
    stream: OutputStream,
    sink: ExecutionEventSink,
    chunk: usize,
    done: mpsc::Sender<()>,
) -> JoinHandle<()> {
    std::thread::spawn(move || {
        let mut buf = vec![0_u8; chunk];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                // The sink never blocks: if the bounded queue is full the chunk
                // is counted as dropped and we keep reading, so a stalled
                // consumer can never fill the child's pipe buffer and wedge it.
                //
                // A sink ERROR is likewise not a reason to stop reading. The
                // drainer's other job is to keep the pipe empty; abandoning it
                // would let the child block on a full pipe buffer and never
                // exit, converting a reporting fault into a hang.
                Ok(n) => {
                    let _ = sink.output(stream, &buf[..n]);
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        let _ = done.send(());
    })
}

/// Guarantees a terminal exists once the reaper is gone.
///
/// `wait()` blocks until a terminal is published, so a reaper that dies without
/// publishing one — a panic in any step, a poisoned lock turned fatal — would
/// leave every waiter blocked forever. This guard runs on unwind as well as on
/// the normal path and publishes a `Failed` terminal if nothing else did.
/// `publish` keeps the FIRST terminal, so this can never overwrite a real one.
pub(super) struct TerminalGuard {
    sink: ExecutionEventSink,
    control: Arc<LocalControl>,
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = self.control.publish(
            &self.sink,
            ExecutionTerminal::Failed {
                message: "the execution owner terminated without publishing a result".to_string(),
            },
        );
    }
}

/// Terminate and reap a child that was spawned but never handed to a reaper.
fn abandon_unattached(child: &mut Child, pid: u32, proxy: Option<crate::net_proxy::ProxyHandle>) {
    signal_tree(pid, TreeSignal::Forced);
    let _ = child.kill();
    let _ = child.wait();
    // `ProxyHandle::drop` force-closes and blocks until its workers are joined
    // (#372), so the proxy is quiesced here rather than detached.
    drop(proxy);
}

fn wait_for_leader(child: &mut Child, ctx: &Reaping) -> std::io::Result<std::process::ExitStatus> {
    #[cfg(target_os = "linux")]
    if let Some(relay) = child.private_relay().cloned() {
        return ctx
            .control
            .wait_private(&relay, ctx.build_namespace.as_ref(), || child.wait());
    }
    let status = child.wait();
    ctx.control.retire_leader(false);
    status
}

fn reap(child: &mut Child, mut ctx: Reaping) {
    let guard = TerminalGuard {
        sink: ctx.sink.clone(),
        control: Arc::clone(&ctx.control),
    };
    let status = wait_for_leader(child, &ctx);
    // A private build's members are gone only once init exits.
    #[cfg(target_os = "linux")]
    if let Err(error) = ctx.build_namespace.as_ref().map_or(Ok(()), |namespace| {
        namespace.wait_gone(ctx.limits.reap_grace())
    }) {
        let _ = ctx.control.publish(
            &ctx.sink,
            ExecutionTerminal::Failed {
                message: error.to_string(),
            },
        );
        // Incomplete teardown is the terminal. Never turn its bounded wait
        // into an unbounded drainer join. A private build has no proxy.
        return;
    }

    // Bounded wait for both pipes to reach EOF. A descendant that inherited
    // stdout/stderr keeps them open after the leader exits — the case where a
    // naive implementation either hangs or detaches the drain and calls the
    // result final anyway.
    let deadline = Instant::now() + ctx.limits.reap_grace();
    let mut finished = 0;
    while finished < ctx.expected_drainers {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match ctx.done_rx.recv_timeout(remaining) {
            Ok(()) => finished += 1,
            Err(mpsc::RecvTimeoutError::Timeout) => break,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    let mut descendants_reaped = false;
    if finished < ctx.expected_drainers {
        // Someone in this execution's group still holds a writer. Terminate the
        // group so the pipes close; the tree belongs to this execution, so this
        // can reach nothing else. The pid is still a valid group id here: the
        // group is non-empty precisely because those descendants are alive.
        descendants_reaped = true;
        ctx.control.force_tree();
        while finished < ctx.expected_drainers {
            match ctx.done_rx.recv() {
                Ok(()) => finished += 1,
                Err(_) => break,
            }
        }
    }

    // Joined, not detached: after this loop no drainer thread survives.
    for drainer in ctx.drainers.drain(..) {
        let _ = drainer.join();
    }
    if let Some(stdin) = ctx.stdin_thread.take() {
        let _ = stdin.join();
    }

    // #374: live proxy counters are provisional. The frozen, joinable evidence
    // comes only from the consuming finalizer, and it runs *here*, on this
    // dedicated thread, before any terminal becomes observable.
    let mut proxy_evidence = None;
    let mut proxy_failure = None;
    if let Some(proxy) = ctx.proxy.take() {
        match proxy.shutdown_and_join() {
            Ok(evidence) => proxy_evidence = Some(evidence),
            Err(e) => proxy_failure = Some(e),
        }
    }

    let terminal = compose_terminal(
        status
            .as_ref()
            .map(|s| (s.code(), exit_signal(s)))
            .map_err(|e| e.to_string()),
        proxy_evidence,
        proxy_failure.map(|e| e.to_string()),
        ctx.control.disposition(descendants_reaped),
        ctx.fence.clone(),
        ctx.sink.dropped(),
    );

    let _ = ctx.control.publish(&ctx.sink, terminal);
    // The real terminal is published; the guard's fallback is now a no-op
    // because `publish` keeps the first record.
    drop(guard);
}

/// Decide the terminal record from a quiescent execution's parts.
///
/// Pure, and deliberately separated from [`reap`] so the load-bearing rule —
/// *a proxy that could not be finalized is a failure, never an apparently
/// successful exit* — is provable on every platform, including hosts where the
/// egress proxy never engages because their backend cannot address-fence
/// loopback.
pub(super) fn compose_terminal(
    status: Result<(Option<i32>, Option<i32>), String>,
    proxy_evidence: Option<crate::net_proxy::ProxyFinalEvidence>,
    proxy_failure: Option<String>,
    disposition: ExitDisposition,
    fence: FenceEvidence,
    dropped: super::contract::DroppedEvidence,
) -> ExecutionTerminal {
    if let Some(failure) = proxy_failure {
        // Egress evidence that could not be made quiescent is a failed
        // execution. Reporting `Exited` here would label a provisional
        // finalization as final.
        return ExecutionTerminal::Failed {
            message: format!("egress proxy finalization failed: {failure}"),
        };
    }
    match status {
        Ok((code, signal)) => ExecutionTerminal::Exited(Box::new(ExitEvidence {
            code,
            signal,
            disposition,
            fence,
            dropped,
            proxy: proxy_evidence,
        })),
        Err(e) => ExecutionTerminal::Failed {
            message: format!("could not reap the execution's process tree: {e}"),
        },
    }
}

#[cfg(unix)]
fn exit_signal(status: &std::process::ExitStatus) -> Option<i32> {
    use std::os::unix::process::ExitStatusExt;
    status.signal()
}

#[cfg(not(unix))]
fn exit_signal(_status: &std::process::ExitStatus) -> Option<i32> {
    None
}

enum SignalTarget {
    Group(u32),
    #[cfg(target_os = "linux")]
    Private(crate::PrivateRelay),
}

impl SignalTarget {
    fn for_child(
        pid: u32,
        #[cfg(target_os = "linux")] relay: Option<&crate::PrivateRelay>,
    ) -> Self {
        #[cfg(target_os = "linux")]
        if let Some(relay) = relay {
            return Self::Private(relay.clone());
        }
        Self::Group(pid)
    }

    fn send(&self, how: TreeSignal, group: impl FnOnce(u32, TreeSignal)) {
        match self {
            Self::Group(pid) => group(*pid, how),
            #[cfg(target_os = "linux")]
            Self::Private(relay) => {
                use rustix::process::Signal;
                let _ = relay.signal(match how {
                    TreeSignal::Forced => Signal::KILL,
                    TreeSignal::Graceful => Signal::TERM,
                });
            }
        }
    }
}

/// State shared between the handle, the drainers, and the reaper.
struct TreeState {
    /// Private builds can only arm a descriptor, including during escalation.
    target: Option<SignalTarget>,
    /// Cleared when the reaper retires signaling authority.
    leader_alive: bool,
    /// How termination was requested, if it was.
    requested: Option<ExitDisposition>,
    /// A graceful-cancel escalation timer is already armed.
    escalating: bool,
}

pub(super) struct LocalControl {
    limits: ExecutionLimits,
    /// Shared so the bounded cancel-escalation timer can re-check liveness
    /// *under the same lock* that gates `retire_leader` before it signals.
    tree: Arc<Mutex<TreeState>>,
    terminal: Mutex<Option<ExecutionTerminal>>,
    terminal_ready: Condvar,
    reaper: Mutex<Option<JoinHandle<()>>>,
    abandoned: AtomicBool,
}

impl LocalControl {
    fn new(limits: ExecutionLimits) -> Self {
        Self {
            limits,
            tree: Arc::new(Mutex::new(TreeState {
                target: None,
                leader_alive: false,
                requested: None,
                escalating: false,
            })),
            terminal: Mutex::new(None),
            terminal_ready: Condvar::new(),
            reaper: Mutex::new(None),
            abandoned: AtomicBool::new(false),
        }
    }

    fn lock_tree(&self) -> std::sync::MutexGuard<'_, TreeState> {
        self.tree
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn arm(&self, target: SignalTarget) {
        let mut tree = self.lock_tree();
        tree.target = Some(target);
        tree.leader_alive = true;
    }

    fn set_reaper(&self, handle: JoinHandle<()>) {
        *self
            .reaper
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(handle);
    }

    #[cfg(target_os = "linux")]
    fn wait_private(
        &self,
        relay: &crate::PrivateRelay,
        namespace: Option<&crate::BuildNamespace>,
        reap: impl FnOnce() -> std::io::Result<std::process::ExitStatus>,
    ) -> std::io::Result<std::process::ExitStatus> {
        let observed = relay.wait();
        self.retire_leader(true);
        if let Err(error) = observed {
            if error.raw_os_error() != Some(rustix::io::Errno::CHILD.raw_os_error()) {
                let _ = relay.signal(rustix::process::Signal::KILL);
                // A refused signal must not block on collection while the
                // build namespace still holds init's shutdown endpoint.
                // Close the endpoint, but keep the namespace: the reaper's
                // bounded members-gone check still needs it.
                if let Some(namespace) = namespace {
                    namespace.request_shutdown();
                }
                let _ = reap();
            }
            return Err(error);
        }
        reap()
    }

    /// Retire cancellation and escalation under their signaling lock.
    /// Private builds use init's pidfd for subsequent namespace cleanup.
    fn retire_leader(&self, private_namespace: bool) {
        let mut tree = self.lock_tree();
        tree.leader_alive = false;
        if private_namespace {
            tree.target = None;
        }
    }

    /// Force-terminate the tree from inside the reaper, where the group is
    /// known to be non-empty (surviving descendants keep the group id valid).
    fn force_tree(&self) {
        let tree = self.lock_tree();
        if let Some(target) = &tree.target {
            target.send(TreeSignal::Forced, signal_tree);
        }
    }

    fn kill_with(&self, signal: impl FnOnce(u32, TreeSignal)) -> ToolResult<()> {
        let mut tree = self.lock_tree();
        if !tree.leader_alive {
            return Ok(());
        }
        tree.requested = Some(ExitDisposition::Killed);
        if let Some(target) = &tree.target {
            target.send(TreeSignal::Forced, signal);
        }
        Ok(())
    }

    fn disposition(&self, descendants_reaped: bool) -> ExitDisposition {
        let tree = self.lock_tree();
        match tree.requested {
            Some(requested) => requested,
            None if descendants_reaped => ExitDisposition::DescendantsReaped,
            None => ExitDisposition::Natural,
        }
    }

    pub(super) fn publish(
        &self,
        sink: &ExecutionEventSink,
        terminal: ExecutionTerminal,
    ) -> ToolResult<()> {
        {
            let mut slot = self
                .terminal
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if slot.is_some() {
                // A terminal is already cached: this is the guard's fallback
                // arriving after the real result. Never overwrite it, and never
                // emit a second terminal event.
                return Ok(());
            }
            *slot = Some(terminal.clone());
            // Wake `wait()` before the event becomes visible, so a consumer that
            // sees the terminal event and then calls `wait()` never races.
            self.terminal_ready.notify_all();
        }
        sink.publish_terminal(terminal)
    }
}

#[cfg(test)]
impl LocalControl {
    /// A control with no process attached, for exercising terminal publication
    /// without spawning anything.
    pub(super) fn for_test() -> Self {
        Self::new(ExecutionLimits::default())
    }
}

#[cfg(test)]
impl TerminalGuard {
    pub(super) fn for_test(sink: ExecutionEventSink, control: Arc<LocalControl>) -> Self {
        Self { sink, control }
    }
}

impl ExecutionControl for LocalControl {
    fn wait(&self) -> ToolResult<ExecutionTerminal> {
        let mut slot = self
            .terminal
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if let Some(terminal) = slot.as_ref() {
                // Idempotent by construction: every caller gets a clone of the
                // one cached record, so repeated waits cannot disagree.
                return Ok(terminal.clone());
            }
            slot = self
                .terminal_ready
                .wait(slot)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }

    fn cancel(&self) -> ToolResult<()> {
        {
            let mut tree = self.lock_tree();
            if !tree.leader_alive {
                return Ok(());
            }
            tree.requested.get_or_insert(ExitDisposition::Cancelled);
            if tree.escalating {
                // Idempotent: a second cancel re-sends the graceful signal but
                // never arms a second escalation timer.
                if let Some(target) = &tree.target {
                    target.send(TreeSignal::Graceful, signal_tree);
                }
                return Ok(());
            }
            tree.escalating = true;
            if let Some(target) = &tree.target {
                // Finish the signal before the reaper can retire the leader.
                target.send(TreeSignal::Graceful, signal_tree);
            }
        }
        // Escalation is bounded and asynchronous: `cancel` returns promptly, and
        // a tree that ignores the graceful request is killed anyway.
        let tree = Arc::clone(&self.tree);
        let grace = self.limits.cancel_grace();
        std::thread::spawn(move || {
            std::thread::sleep(grace);
            let tree = tree
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // Re-checked under the lock: if the leader was already reaped, the
            // pid is no longer ours to signal and we must not touch it.
            if !tree.leader_alive {
                return;
            }
            if let Some(target) = &tree.target {
                target.send(TreeSignal::Forced, signal_tree);
            }
        });
        Ok(())
    }

    fn kill(&self) -> ToolResult<()> {
        self.kill_with(signal_tree)
    }

    fn abandon(&self) {
        if self.abandoned.swap(true, Ordering::AcqRel) {
            return;
        }
        // Fail-closed: terminate the tree, then *join* the reaper so this
        // returns only once the child, its descendants, the drainers, and the
        // proxy are all finished. Nothing is left detached behind a dropped
        // handle.
        let _ = self.kill();
        let reaper = self
            .reaper
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(reaper) = reaper {
            let _ = reaper.join();
        }
    }
}

/// The tree containment this platform proves for managed executions.
///
/// Reported rather than assumed: a caller that needs group-grain containment
/// can check it instead of trusting that every platform behaves like Linux.
#[must_use]
pub fn local_tree_containment() -> LocalTreeContainment {
    match containment() {
        TreeContainment::ProcessGroup => LocalTreeContainment::ProcessGroup,
        TreeContainment::PlatformTreeKill => LocalTreeContainment::PlatformTreeKill,
        TreeContainment::DirectChildOnly => LocalTreeContainment::DirectChildOnly,
    }
}

/// How completely this platform can terminate a managed execution's tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalTreeContainment {
    /// Unix: the execution leads its own process group and the group is
    /// signalled as one unit.
    ProcessGroup,
    /// Windows: `taskkill /T` walks the parent/child relation. A real tree
    /// kill, but not job-object containment.
    PlatformTreeKill,
    /// No tree primitive; only the direct child can be signalled.
    DirectChildOnly,
}

#[cfg(test)]
mod reaping_tests {
    use super::*;

    /// #567: a signal request at the actual reap boundary must find the
    /// private relay's numeric authority retired. Only the recorder is called.
    #[cfg(target_os = "linux")]
    #[test]
    fn private_relay_retires_group_before_reap() {
        let mut child = std::process::Command::new("/bin/true").spawn().unwrap();
        let control = LocalControl::for_test();
        let relay = crate::PrivateRelay::for_child(&child);
        control.arm(SignalTarget::Private(relay.clone()));
        let mut signals = Vec::new();
        control
            .wait_private(&relay, None, || {
                let status = child.wait()?;
                control.kill_with(|pid, _| signals.push(pid)).unwrap();
                Ok(status)
            })
            .unwrap();
        assert!(signals.is_empty(), "group signal accepted after relay reap");
        assert!(
            control.lock_tree().requested.is_none(),
            "control remained armed after relay reap"
        );
    }

    /// #574: external collection can precede the owner's first wait. The
    /// recorder must see no group signal even while cancellation is armed.
    #[cfg(target_os = "linux")]
    #[test]
    fn externally_collected_relay_cannot_signal_a_group() {
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let relay = crate::PrivateRelay::for_child(&child);
        let control = LocalControl::for_test();
        control.arm(SignalTarget::for_child(child.id(), Some(&relay)));
        child.wait().unwrap();
        let mut signals = Vec::new();
        control.kill_with(|pid, _| signals.push(pid)).unwrap();
        assert!(
            signals.is_empty(),
            "private cancellation addressed a numeric group"
        );
    }

    #[test]
    fn namespace_wait_retires_group_number_only_for_private_builds() {
        for private in [false, true] {
            let control = LocalControl::for_test();
            // `arm` only records the number; no signal is sent to it.
            control.arm(SignalTarget::Group(42));
            control.retire_leader(private);
            assert_eq!(
                matches!(control.lock_tree().target, Some(SignalTarget::Group(42))),
                !private,
                "a private build's forced cleanup must not signal a number"
            );
        }
    }

    /// A refused wait must request the namespace's shutdown before it
    /// collects: the refusal arm closes init's shutdown endpoint while
    /// keeping the namespace, so the stand-in init — a `cat` reading its
    /// stdin — sees end-of-file and exits. The collection closure waits for
    /// that exit, which never comes unless the request came first. The 30 s
    /// poll is only a hang guard.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_refused_wait_ends_the_namespace_before_collecting() {
        use rustix::event::{poll, PollFd, PollFlags, Timespec};
        use rustix::process::{pidfd_open, Pid, PidfdFlags};
        use std::os::unix::process::ExitStatusExt;
        let (shutdown, cat_stdin) = std::os::unix::net::UnixStream::pair().unwrap();
        let mut cat = std::process::Command::new("/bin/cat")
            .stdin(std::process::Stdio::from(std::os::fd::OwnedFd::from(
                cat_stdin,
            )))
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let cat_pid = Pid::from_child(&cat);
        let pidfd = || pidfd_open(cat_pid, PidfdFlags::empty()).unwrap();
        // A descriptor that is not a pidfd: both the observation and the
        // KILL fail, reaching the refusal arm.
        let not_a_pidfd: std::os::fd::OwnedFd = std::fs::File::open("/dev/null").unwrap().into();
        let relay = crate::PrivateRelay::for_fd(not_a_pidfd);
        let namespace = Some(crate::BuildNamespace::stand_in(
            relay.clone(),
            shutdown,
            pidfd(),
            pidfd(),
        ));
        let control = LocalControl::for_test();
        control.arm(SignalTarget::Private(relay.clone()));
        let watch = pidfd();
        let mut ended_first = None;
        let result = control.wait_private(&relay, namespace.as_ref(), || {
            let mut fds = [PollFd::new(&watch, PollFlags::IN)];
            let guard = Timespec::try_from(std::time::Duration::from_secs(30)).unwrap();
            ended_first = Some(matches!(poll(&mut fds, Some(&guard)), Ok(n) if n > 0));
            Ok(std::process::ExitStatus::from_raw(0))
        });
        let _ = cat.kill();
        let _ = cat.wait();
        assert!(
            matches!(&result, Err(e) if e.raw_os_error() == Some(libc::EBADF)),
            "the stand-in did not reach the refusal arm: {result:?}"
        );
        assert_eq!(
            ended_first,
            Some(true),
            "the refusal collected while the namespace was live"
        );
    }

    /// After a refused wait — the leader's pidfd rejected even the kill — the
    /// reaper must still reach its terminal within its bound. The stand-in
    /// init is a `sleep 600` that ignores the shutdown endpoint, like an init
    /// with a member stuck in the kernel. Unlike that init, a KILL ends it,
    /// while its member, outside any namespace, lives on; so the test also
    /// fails a refusal arm that kills init. The 20 s receive is only a hang
    /// guard; the bound under test is the reaper's own grace.
    #[cfg(target_os = "linux")]
    #[test]
    fn reap_stays_bounded_after_a_refused_wait() {
        use rustix::process::{pidfd_open, Pid, PidfdFlags};
        use std::os::fd::AsFd;
        let (shutdown, _shutdown_peer) = std::os::unix::net::UnixStream::pair().unwrap();
        let mut init = std::process::Command::new("sleep")
            .arg("600")
            .spawn()
            .unwrap();
        let init_pid = Pid::from_child(&init);
        // A descriptor that is not a pidfd: both the observation and the
        // KILL fail, reaching the refusal arm.
        let not_a_pidfd: std::os::fd::OwnedFd = std::fs::File::open("/dev/null").unwrap().into();
        let relay = crate::PrivateRelay::for_fd(not_a_pidfd);
        // The member holds the pipe's writer, so the drainer never sees EOF.
        let (reader, writer) = std::io::pipe().unwrap();
        let mut member = std::process::Command::new("sleep")
            .arg("600")
            .stdout(writer)
            .spawn()
            .unwrap();
        let relay_child = std::process::Command::new("true").spawn().unwrap();
        // Opened while `true` is surely this test's child, so the reap at the
        // end cannot reach a reused number.
        let relay_child_pidfd =
            pidfd_open(Pid::from_child(&relay_child), PidfdFlags::empty()).unwrap();
        let mut child = crate::ConfinedProcess::private(relay_child, relay.clone());
        let control = Arc::new(LocalControl::for_test());
        control.arm(SignalTarget::Private(relay.clone()));
        let limits = ExecutionLimits::default();
        let (sink, handle) =
            execution_stream(ExecutionId::next(), limits, Arc::clone(&control) as Arc<_>);
        sink.accepted().unwrap();
        let fence = FenceEvidence {
            fence_id: crate::AdmittedFenceId(content_addressable::ContentId::from_canonical_bytes(
                b"refused-wait-reap",
            )),
            sandbox_kind: crate::SandboxKind::Landlock,
            egress_proxied: false,
            admitted: None,
        };
        sink.started(1, fence.clone()).unwrap();
        let (done_tx, done_rx) = mpsc::channel();
        let drainer = spawn_drainer(
            reader,
            OutputStream::Stdout,
            sink.clone(),
            limits.max_output_chunk_bytes(),
            done_tx,
        );
        let (finished_tx, finished_rx) = mpsc::channel();
        let reaper_control = Arc::clone(&control);
        let reaper = std::thread::spawn(move || {
            reap(
                &mut child,
                Reaping {
                    build_namespace: Some(crate::BuildNamespace::stand_in(
                        relay,
                        shutdown,
                        pidfd_open(init_pid, PidfdFlags::empty()).unwrap(),
                        pidfd_open(init_pid, PidfdFlags::empty()).unwrap(),
                    )),
                    sink,
                    control: reaper_control,
                    proxy: None,
                    fence,
                    limits,
                    drainers: vec![drainer],
                    expected_drainers: 1,
                    done_rx,
                    stdin_thread: None,
                },
            );
            let _ = finished_tx.send(());
        });
        // 20 s is a hang guard for a reaper that stays within its bound.
        let bounded = finished_rx
            .recv_timeout(std::time::Duration::from_secs(20))
            .is_ok();
        let _ = member.kill();
        let _ = member.wait();
        let _ = init.kill();
        let _ = init.wait();
        reaper.join().unwrap();
        // The refusal arm never collects the stand-in relay; reap it here.
        let _ = rustix::process::waitid(
            rustix::process::WaitId::PidFd(relay_child_pidfd.as_fd()),
            rustix::process::WaitIdOptions::EXITED,
        );
        let terminal = handle.wait().unwrap();
        assert!(
            bounded,
            "the reaper did not finish within its 20 s hang guard; terminal: {terminal:?}"
        );
        match &terminal {
            ExecutionTerminal::Failed { message } => assert!(
                message.contains("did not finish within its bound"),
                "unexpected terminal message: {message:?}"
            ),
            other => panic!("expected a bounded teardown failure, got {other:?}"),
        }
    }

    #[test]
    fn namespace_wait_does_not_retain_numeric_signal_authority() {
        let control = LocalControl::for_test();
        // A live leader with no number: a kill records its disposition but
        // cannot reach a real process.
        control.lock_tree().leader_alive = true;
        control.retire_leader(false);
        control.kill().unwrap();
        assert!(
            control.lock_tree().requested.is_none(),
            "the reaped leader must be retired before the teardown wait"
        );
    }
}

// Model: gpt-6-astra | Harness: Codex 0.153.4 | Operator: Shawn Hartsock | Time: 22:29 UTC | Date: 2026-09-12
