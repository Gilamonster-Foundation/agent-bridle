//! The carried **brush engine** (agent-bridle#20 / Track 2): a bash-in-Rust
//! shell run in a dedicated worker behind the L3-aware spawn funnel and the
//! worker-local static command and file-open L2 policies.
//!
//! Unlike `HostShellTool` — which *refuses* a restricted
//! `exec`/`net` grant because it cannot bound a real `/bin/sh`'s forked children
//! — this engine's interceptor fires on every resolved program name and path
//! opened through Brush itself (`authorize_external_cmd` at Brush's external-spawn funnel,
//! `pre_open_file` at `Shell::open_file`). It records each denial into the worker
//! response surfaced as structured `denials` on the envelope. A permitted
//! external child's own syscalls — including carried-uutils file opens and
//! delegated descendants such as `find -exec` — do not re-enter those hooks and
//! rely on the inherited L3 boundary.
//!
//! It uses the `brush-ocap-*` fork based on the upstream static-filter design
//! (reubeno/brush#1314). The worker is born through `SandboxedWorker`; when an
//! effective native backend engages, carried commands and descendants inherit
//! it. The curated builtin set removes `exec`: replacing the authenticated
//! worker would destroy its framed response protocol.

use agent_bridle_core::ConfinedProcess as Child;
use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use agent_bridle_core::{
    default_exec_path, human_gate, is_unbridled, Disclosure, SandboxPolicy, SandboxedWorker,
    SandboxedWorkerChild, Scope, Tool, ToolContext, ToolEnvelope, ToolError, ToolResult,
};
use async_trait::async_trait;
use brush_builtins::{default_builtins, BuiltinSet};
use brush_core::builtins::Registration;
use brush_core::extensions::{
    DefaultErrorFormatter, DefaultProcessLauncher, DefaultTaskSpawner, ShellExtensionsImpl,
};
use brush_core::filter::NoOpSourceFilter;
use brush_core::openfiles::{OpenFile, OpenFiles};
use brush_core::variables::ShellVariable;
use brush_core::{Shell, ShellFd};

use crate::brush_protocol::{read_stream, stream_limits, WorkerOutcome};
use crate::brush_worker::WorkerPayload;
use crate::caveat_interceptor::CaveatInterceptor;
use crate::output_observer::{drain_capped, output_session, OutputEmitter};

mod bash;

/// The engine identity stamped on the disclosure (ADR 0005 D2 / ADR 0019 D4).
const ENGINE_NAME: &str = "brush";
/// Default cap on captured output bytes for [`BrushShellTool::new`]; see
/// [`BrushShellTool::with_limits`] for the 1 MiB `LimitsPolicy` default.
const DEFAULT_MAX_OUTPUT: usize = 64 * 1024;
/// Minimal, standard `PATH` used when `exec` is RESTRICTED: external commands
/// must still *resolve* so they reach the interceptor's `authorize_external_cmd` gate
/// (which then denies the out-of-scope ones). Under full-access the full ambient
/// path is used instead (see [`BrushShellTool::invoke`]).
const RESTRICTED_PATH: &str = "/usr/local/bin:/usr/bin:/bin";
/// `exec` replaces the authenticated worker process and prevents it from
/// completing the private framed response protocol. The fork authorizes exec,
/// but this embedding cannot let its worker be replaced.
const REMOVED_BUILTINS: &[&str] = &["exec"];

/// Default wall-clock ceiling for a confined run (FIX 3). Sourced from the shared
/// shell-limits contract — [`LimitsPolicy::default_timeout_secs`](agent_bridle_core::LimitsPolicy)
/// (60s) — so the brush path bounds itself exactly like the safe-subset and host
/// engines instead of running unbounded.
fn default_timeout() -> Duration {
    Duration::from_secs(agent_bridle_core::LimitsPolicy::default().default_timeout_secs)
}

/// The brush [`ShellExtensions`](brush_core::extensions::ShellExtensions) carried
/// by this engine: the default error formatter plus the capability interceptor.
type LeashedExtensions = ShellExtensionsImpl<
    DefaultErrorFormatter,
    DefaultProcessLauncher,
    DefaultTaskSpawner,
    CaveatInterceptor,
    NoOpSourceFilter,
    CaveatInterceptor,
>;

/// The engine's input schema (shared `cmd`/`env`/`cwd` contract with the other
/// engines), parsed once from the embedded data file — knowledge in data, not an
/// inline literal (three-Cs).
static DEFAULT_SCHEMA: LazyLock<Arc<serde_json::Value>> = LazyLock::new(|| {
    Arc::new(
        serde_json::from_str(include_str!("brush_shell.schema.json"))
            .expect("embedded brush_shell.schema.json must be valid JSON"),
    )
});

/// The carried brush engine — a [`Tool`] that runs a free-form command string
/// through a worker-hosted bash-in-Rust shell with a worker-local
/// static-filter leash and any L3 boundary engaged by the effective
/// caveats. Registered under `"shell"` (the ADR 0005 D2 seam), a peer of
/// [`ShellTool`](crate::ShellTool) / `HostShellTool`.
#[derive(Clone)]
pub struct BrushShellTool {
    max_output: usize,
    schema: Arc<serde_json::Value>,
    output_observer: Option<Arc<dyn crate::ShellOutputObserver>>,
    execution_lease: Option<crate::ExecutionLease>,
    private_build_scratch: Vec<std::path::PathBuf>,
    held_read_roots: Vec<agent_bridle_core::HeldReadRoot>,
    limits: agent_bridle_core::LimitsPolicy,
    command_broker: Option<Arc<dyn crate::CommandBroker>>,
    launcher_image_dir: Option<std::path::PathBuf>,
    /// Wall-clock ceiling for one run (FIX 3). A run that exceeds it is stopped
    /// and reported `timed_out:true` with exit 124.
    timeout: Duration,
    sandbox_policy: Arc<SandboxPolicy>,
    named_host_roots: bool,
    git_commit_guard: bool,
    build_profile: Option<crate::BuildProfile>,
}

impl std::fmt::Debug for BrushShellTool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrushShellTool").finish_non_exhaustive()
    }
}

impl Default for BrushShellTool {
    fn default() -> Self {
        Self::new()
    }
}

impl BrushShellTool {
    /// The engine with default output cap and the embedded schema.
    #[must_use]
    pub fn new() -> Self {
        Self {
            max_output: DEFAULT_MAX_OUTPUT,
            schema: DEFAULT_SCHEMA.clone(),
            output_observer: None,
            execution_lease: None,
            private_build_scratch: Vec::new(),
            held_read_roots: Vec::new(),
            limits: agent_bridle_core::LimitsPolicy::default(),
            command_broker: None,
            launcher_image_dir: None,
            timeout: default_timeout(),
            sandbox_policy: Arc::new(SandboxPolicy::default()),
            named_host_roots: false,
            git_commit_guard: false,
            build_profile: None,
        }
    }

    /// Set the maximum captured bytes per output stream. The shared worker
    /// protocol rejects zero and values beyond its finite capture ceiling.
    /// Output beyond this limit is reported by the envelope's truncation flags.
    pub fn with_max_output_bytes(mut self, max_output: usize) -> ToolResult<Self> {
        stream_limits(max_output)?;
        self.max_output = max_output;
        Ok(self)
    }

    /// Apply a [`LimitsPolicy`](agent_bridle_core::LimitsPolicy): its output
    /// cap (validated as in [`Self::with_max_output_bytes`]), default timeout,
    /// timeout ceiling and env denylist.
    pub fn with_limits(self, limits: agent_bridle_core::LimitsPolicy) -> ToolResult<Self> {
        let mut tool = self.with_max_output_bytes(limits.max_output_bytes)?;
        tool.timeout = Duration::from_secs(limits.default_timeout_secs);
        tool.limits = limits;
        Ok(tool)
    }

    /// Carry already admitted read roots to the kernel fence by descriptor
    /// (#494). This changes the mechanism, never the tool's filesystem
    /// authority: core refuses a root that is not in the admitted `fs_read`
    /// scope, and a backend that cannot anchor on a descriptor.
    #[must_use]
    pub fn with_held_read_roots(mut self, roots: Vec<agent_bridle_core::HeldReadRoot>) -> Self {
        self.held_read_roots = roots;
        self
    }

    /// Retain caller-owned execution resources through worker shutdown.
    ///
    /// Dropping an invocation signals cancellation, but process termination
    /// and reaping happen in its blocking supervisor. A clone of this lease
    /// stays with that owner until cleanup finishes, including on cancellation
    /// and errors. The lease conveys no filesystem or execution authority.
    #[must_use]
    pub fn with_execution_lease(mut self, lease: crate::ExecutionLease) -> Self {
        self.execution_lease = Some(lease);
        self
    }

    /// Override the wall-clock ceiling (three-Cs: Configuration). A run that
    /// exceeds `timeout` has its worker process group terminated on Unix (the
    /// worker process on other targets) and is reported `timed_out:true` with
    /// exit 124.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Carry trusted empty run directories separately from model-facing arguments.
    /// The caller retains their ownership through the execution lease; see
    /// [`agent_bridle_core::ConfinedCommand::private_build_scratch`].
    #[must_use]
    pub fn with_private_build_scratch(mut self, paths: Vec<std::path::PathBuf>) -> Self {
        self.private_build_scratch = paths;
        self
    }

    /// Require broker preparation for Git commits and refuse other
    /// commit-producing lifecycle operations at final argv authorization.
    /// Direct spawns only. Child processes of a native launcher retain the OS fence.
    #[must_use]
    pub fn with_git_commit_guard(mut self) -> Self {
        self.git_commit_guard = true;
        self
    }

    /// Apply a host-approved build profile to selected external commands.
    /// Redirects and all other commands use the profile's ordinary scope.
    #[must_use]
    pub fn with_build_profile(mut self, profile: crate::BuildProfile) -> Self {
        self.build_profile = Some(profile);
        self
    }

    /// Prepare selected native commands through a private, scoped host broker.
    ///
    /// The command still executes under the original worker fence and stdio.
    /// The Linux transport verifies the writer of each request fragment.
    /// On macOS the kernel identifies the sender of a Mach message covering
    /// the exact request ID. Other targets refuse before running shell code.
    #[must_use]
    pub fn with_command_broker(mut self, broker: Arc<dyn crate::CommandBroker>) -> Self {
        self.command_broker = Some(broker);
        self
    }

    /// Start the real developer tool instead of a platform locator stub.
    ///
    /// `dir` is the host's directory of real developer tools: on macOS, the
    /// `usr/bin` of the selected developer directory that `xcode-select -p`
    /// prints. It must be absolute; with a relative `dir` nothing changes. When a
    /// command's program resolves to a locator stub (`/usr/bin/git` typed out, or
    /// a bare `git` that PATH finds there), the worker starts the same-named tool
    /// from `dir` instead, if the exec grant admits it. The stub forwards to the
    /// selected toolchain's tool, which for `git` and `python3` is the one in
    /// `dir`, and often cannot do so inside the fence: it needs a per-user cache,
    /// and sometimes `xcodebuild`, that the fence may hide. The engine never
    /// discovers the directory itself; the host supplies it, and without one
    /// every command is unchanged.
    #[must_use]
    pub fn with_launcher_image_dir(mut self, dir: std::path::PathBuf) -> Self {
        self.launcher_image_dir = Some(dir);
        self
    }

    /// Select the OS-sandbox mechanism policy for the private worker.
    #[must_use]
    pub fn with_sandbox_policy(mut self, policy: Arc<SandboxPolicy>) -> Self {
        self.sandbox_policy = policy;
        self
    }

    /// Enable exact, absolute, literal host roots in the trusted parent.
    ///
    /// A candidate still needs an exact effective exec grant and an admitted
    /// inherited filesystem/network fence. Its descendants may choose their
    /// executable identities within that fence; root exec admission reports
    /// Interceptor strength. Ordinary and dynamic Brush commands keep their
    /// existing execution mechanism. The sandbox policy must also supply its
    /// explicit [`SandboxPolicy::named_root_protected_roots`] inventory; omission
    /// refuses the new operation. This option defaults off.
    #[must_use]
    pub fn with_named_host_roots(mut self) -> Self {
        self.named_host_roots = true;
        self
    }

    /// Attach a presentation-only observer for bounded stdout/stderr chunks.
    ///
    /// The observer receives only output captured by an admitted invocation and
    /// cannot change the interceptor, authority, or final result envelope.
    /// Delivery may finish asynchronously after the invocation returns;
    /// `on_finish` marks the queue-drained boundary.
    #[must_use]
    pub fn with_output_observer(mut self, observer: Arc<dyn crate::ShellOutputObserver>) -> Self {
        self.output_observer = Some(observer);
        self
    }

    /// Override the tool's input schema (three-Cs: Configuration).
    #[must_use]
    pub fn with_schema(mut self, schema: serde_json::Value) -> Self {
        self.schema = Arc::new(schema);
        self
    }

    fn disclosure(&self) -> Disclosure {
        Disclosure {
            unbridled: is_unbridled(),
            engine: Some(ENGINE_NAME.to_string()),
            human_gate: human_gate(),
            ..Disclosure::default()
        }
    }
}

#[async_trait]
impl Tool for BrushShellTool {
    fn name(&self) -> &str {
        "shell"
    }

    fn schema(&self) -> serde_json::Value {
        (*self.schema).clone()
    }

    async fn invoke(
        &self,
        args: serde_json::Value,
        cx: &ToolContext,
    ) -> ToolResult<serde_json::Value> {
        // One request shape for every engine (#490): `env` is the schema's
        // deliberate import surface (this engine runs `do_not_inherit_env`),
        // fenced of loader/hook names (AB-004); `timeout_secs` overrides the
        // configured timeout, clamped to the limits ceiling.
        let limits = &self.limits;
        let request = crate::request::ShellRequest::parse(&args)?;
        if let Some(profile) = &self.build_profile {
            profile.admit(cx)?;
        }
        let cmd = request.require_cmd("brush")?.to_string();
        let timeout = request.timeout(limits, self.timeout);
        let cwd = request
            .cwd
            .as_deref()
            .map(PathBuf::from)
            .unwrap_or(std::env::current_dir().map_err(ToolError::from)?)
            .canonicalize()
            .map_err(|error| ToolError::denied(format!("brush cwd is invalid: {error}")))?;
        cx.check_path_read(&cwd)?;
        let mut env = request.env(limits);

        // PATH parity: the FULL ambient path when `exec` is unrestricted (so the
        // agent's own tools — `~/.cargo/bin`, `/opt/homebrew/bin`, … — resolve
        // like a host shell); a minimal standard path when `exec` is RESTRICTED,
        // so externals still resolve to reach the `authorize_external_cmd` gate that denies
        // the out-of-scope ones. The host env is never inherited otherwise.
        let path_value = if matches!(cx.caveats().exec, Scope::All) {
            default_exec_path()
        } else {
            RESTRICTED_PATH.to_string()
        };

        // Pre-exec must see the same effective search path as the shell below.
        env.entry("PATH".to_string())
            .or_insert_with(|| path_value.clone());

        if let Some((root, argv)) = crate::named_host_root::select_named_host_root(
            self.named_host_roots
                && self.command_broker.is_none()
                && !self.git_commit_guard
                && self.build_profile.is_none(),
            &cmd,
            cx.caveats(),
        )
        .map_err(|error| ToolError::denied(format!("brush: {error}")))?
        {
            let mut request = agent_bridle_core::ExecutionRequest::new(root)
                .args(argv)
                .cwd(cwd);
            request.env = env.into_iter().collect();
            return crate::named_host_root_execution::invoke_named_host_root(
                cx,
                request,
                Arc::clone(&self.sandbox_policy),
                timeout,
                self.max_output,
                self.output_observer.clone(),
                self.disclosure(),
                self.execution_lease.clone(),
            )
            .await;
        }

        let max_output = self.max_output;
        let (output_guard, output) = output_session(self.output_observer.clone(), max_output);
        let mut nonce_bytes = [0_u8; 32];
        getrandom::getrandom(&mut nonce_bytes)
            .map_err(|error| ToolError::denied(format!("cannot create worker nonce: {error}")))?;
        let nonce = nonce_bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        if self.command_broker.is_some() {
            return Err(ToolError::denied(
                "authenticated native command broker is unavailable on this platform",
            ));
        }
        let resources = match &self.command_broker {
            Some(broker) => broker.read_only_resources(cx)?,
            None => Vec::new(),
        };
        let worker = SandboxedWorker::brush()
            .sandbox_policy(Arc::clone(&self.sandbox_policy))
            .temporary_env(&env)
            .private_build_scratch(self.private_build_scratch.clone())
            .read_only_resources(resources)
            .held_read_roots(self.held_read_roots.clone());
        #[cfg(target_os = "linux")]
        let worker = if self.command_broker.is_some() {
            worker.allow_control_endpoint()
        } else {
            worker
        };
        #[cfg(target_os = "macos")]
        let worker = if self.command_broker.is_some() {
            worker.with_command_broker()
        } else {
            worker
        };
        let mut payload = WorkerPayload::new(
            cmd,
            Some(cwd.to_string_lossy().into_owned()),
            path_value,
            env,
            max_output,
        )
        .with_launcher_image_dir(self.launcher_image_dir.clone());
        payload.broker = self.command_broker.is_some();
        payload.git_commit_guard = self.git_commit_guard;
        payload.build_profile = self.build_profile.clone();
        let confined = worker.spawn(cx, &nonce, &cwd)?;
        // The mechanism the funnel admitted for the worker, stdio posture
        // included (#492). Rebuilding it here would drop that posture and
        // under-report a kernel-enforced `net: none` on macOS.
        let mechanism = confined.mechanism;

        let worker_output = output.clone();
        // Dropping this async waiter flags cancellation; the blocking owner
        // then kills and reaps the worker before it releases the lease.
        let cancellation =
            crate::named_host_root_execution::CancelOnDrop(Arc::new(AtomicBool::new(false)));
        let cancelled = Arc::clone(&cancellation.0);
        let execution_lease = self.execution_lease.clone();
        let command_broker = self.command_broker.clone();
        let context = cx.clone();
        let (reply, result) = tokio::sync::oneshot::channel();
        let owner = OwnedWorker::new(confined, execution_lease);
        tokio::task::spawn_blocking(move || {
            report_supervision(
                owner,
                |worker| {
                    supervise_worker(
                        worker,
                        &payload,
                        timeout,
                        max_output,
                        worker_output,
                        &cancelled,
                        command_broker.map(|broker| (broker, context)),
                    )
                },
                |outcome| {
                    let _ = reply.send(outcome);
                },
            )
        });
        let supervised = result.await.map_err(|_| {
            ToolError::Exec(std::io::Error::other(
                "brush supervisor stopped before reporting its outcome",
            ))
        })??;
        match supervised {
            Supervised::Complete(outcome) => {
                let WorkerOutcome {
                    response,
                    stdout,
                    stderr,
                    dropped,
                } = outcome;
                if let Some(error) = response.error {
                    return Err(ToolError::denied(format!(
                        "brush worker refused request: {error}"
                    )));
                }
                // The transcript is the accumulation of the frames an observer
                // already saw live. The terminal contributes status, denials,
                // and drop accounting — never a second copy of the output that
                // could disagree with what was displayed.
                let envelope = ToolEnvelope::new(ENGINE_NAME, cx, mechanism)
                    .with_exit_code(response.exit_code)
                    .with_stdout(String::from_utf8_lossy(&stdout).into_owned())
                    .with_stderr(String::from_utf8_lossy(&stderr).into_owned())
                    .with_truncation(
                        response.dropped.stdout_bytes > 0 || dropped.stdout_bytes > 0,
                        response.dropped.stderr_bytes > 0 || dropped.stderr_bytes > 0,
                    )
                    .with_timed_out(false)
                    .with_denials(response.denials)
                    .into_json();
                output_guard.finish();
                Ok(envelope)
            }
            Supervised::TimedOut => {
                drop(output_guard);
                Ok(ToolEnvelope::new(ENGINE_NAME, cx, mechanism)
                    .with_exit_code(124)
                    .with_stderr(format!("command timed out after {}s", timeout.as_secs()))
                    .with_timed_out(true)
                    .into_json())
            }
        }
    }
}

enum Supervised {
    Complete(WorkerOutcome),
    TimedOut,
}

fn report_supervision<T>(
    mut worker: OwnedWorker,
    supervise: impl FnOnce(&mut OwnedWorker) -> ToolResult<T>,
    reply: impl FnOnce(ToolResult<T>),
) {
    // Report a bounded teardown failure while this same blocking task still
    // owns the child, namespace, readers and lease. Drop finishes collection.
    let outcome = supervise(&mut worker);
    // Once the worker is reaped, its broker stops and joins its service
    // threads before the outcome is reported, so no brokered work outlives
    // the reply. Otherwise Drop releases the broker after reaping the worker.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if matches!(worker.state, RelayState::Reaped(_)) {
        worker.broker_runtime = None;
    }
    // A successful supervision joined both readers and confirmed collection.
    // Release our copy of the execution lease before waking the caller, which
    // can immediately inspect its scratch directory. A teardown error still
    // reports first so the caller never waits on outstanding collection.
    if outcome.is_ok() && matches!(worker.state, RelayState::Reaped(_)) {
        drop(worker);
    }
    reply(outcome);
}

fn supervise_worker(
    worker: &mut OwnedWorker,
    payload: &WorkerPayload,
    timeout: Duration,
    max_output: usize,
    output: OutputEmitter,
    cancelled: &Arc<AtomicBool>,
    command_broker: Option<(Arc<dyn crate::CommandBroker>, ToolContext)>,
) -> ToolResult<Supervised> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let mut broker_runtime = None;
    let deadline = std::time::Instant::now() + timeout;
    // No broker endpoint exists before the worker hello is verified. The
    // runtime then moves into the worker's owner, which reaps the worker
    // before the runtime joins its callbacks.
    let delegate = |confined: &mut SandboxedWorkerChild| {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        // Borrow the owner's reference. Authentication can discard this
        // closure before terminate() collects the worker on a failed hello.
        if let Some((broker, context)) = &command_broker {
            #[cfg(target_os = "macos")]
            return confined.send_payload_with_broker(
                payload,
                timeout,
                |worker_pid, locator, host| {
                    broker_runtime = Some(crate::broker_runtime::BrokerRuntime::bind(
                        broker.clone(),
                        context.clone(),
                        worker_pid,
                        cancelled.clone(),
                        deadline,
                        host,
                        agent_bridle_fdguard::mach_receipt::Inbox::bind_with_timeout(
                            locator,
                            deadline.saturating_duration_since(Instant::now()),
                        )?,
                    )?);
                    Ok(())
                },
            );
            #[cfg(target_os = "linux")]
            {
                let (runtime, endpoint) = crate::broker_runtime::BrokerRuntime::start(
                    broker.clone(),
                    context.clone(),
                    confined.authenticate(timeout)?,
                    cancelled.clone(),
                    deadline,
                )?;
                broker_runtime = Some(runtime);
                return confined.send_payload_with_control_channel(payload, endpoint, timeout);
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let _ = (&command_broker, deadline);
        confined.send_payload(payload, timeout)
    };
    if cancelled.load(Ordering::Acquire) {
        return Err(ToolError::denied("brush invocation cancelled"));
    }
    let authenticated = authenticate_worker(&mut worker.confined, cancelled, delegate);
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        worker.broker_runtime = broker_runtime;
    }
    if let Err(error) = authenticated {
        worker.terminate(Some(deadline))?;
        let stdout = worker
            .confined
            .child
            .stdout
            .take()
            .ok_or_else(|| ToolError::denied("brush worker stdout reader is missing"))?;
        let stderr = worker
            .confined
            .child
            .stderr
            .take()
            .ok_or_else(|| ToolError::denied("brush worker stderr reader is missing"))?;
        let protocol_cap = max_output.saturating_mul(4).saturating_add(1024 * 1024);
        let (stdout, stderr) = std::thread::scope(|scope| {
            let stderr = scope.spawn(move || read_capped(stderr, max_output.saturating_add(4096)));
            let stdout = read_capped(stdout, protocol_cap);
            let stderr = stderr
                .join()
                .map_err(|_| ToolError::denied("brush worker stderr reader panicked"))?;
            Ok::<_, ToolError>((stdout?, stderr?))
        })?;
        let reason = brush_worker_handshake_error_message(&error.to_string(), &stdout, &stderr);
        return Err(ToolError::denied(format!(
            "brush worker authentication handshake failed: {reason}"
        )));
    }

    let stdout = worker
        .confined
        .child
        .stdout
        .take()
        .ok_or_else(|| ToolError::denied("brush worker stdout reader is missing"))?;
    let stderr = worker
        .confined
        .child
        .stderr
        .take()
        .ok_or_else(|| ToolError::denied("brush worker stderr reader is missing"))?;

    let limits = stream_limits(max_output)?;
    supervise_readers(
        worker,
        deadline,
        cancelled,
        move || read_stream(stdout, limits, |stream, chunk| output.emit(stream, chunk)),
        move || read_capped(stderr, max_output.saturating_add(4096)),
        wait_worker_namespace,
    )
}

fn supervise_readers(
    worker: &mut OwnedWorker,
    deadline: Instant,
    cancelled: &AtomicBool,
    stdout: impl FnOnce() -> ToolResult<WorkerOutcome> + Send + 'static,
    stderr: impl FnOnce() -> ToolResult<Vec<u8>> + Send + 'static,
    wait_namespace: impl Fn(&SandboxedWorkerChild, Duration) -> ToolResult<()>,
) -> ToolResult<Supervised> {
    worker.stdout = Some(std::thread::Builder::new().spawn(stdout)?);
    worker.stderr = Some(std::thread::Builder::new().spawn(stderr)?);
    let status = loop {
        if cancelled.load(Ordering::Acquire) {
            break None;
        }
        if let Some(status) = worker.try_reap_with(deadline, &wait_namespace)? {
            break Some(status);
        }
        let now = std::time::Instant::now();
        if now >= deadline {
            break None;
        }
        std::thread::park_timeout(
            deadline
                .saturating_duration_since(now)
                .min(Duration::from_millis(10)),
        );
    };
    if status.is_none() {
        worker.terminate(Some(deadline))?;
        worker.join_readers();
        if cancelled.load(Ordering::Acquire) {
            return Err(ToolError::denied("brush invocation cancelled"));
        }
        return Ok(Supervised::TimedOut);
    }
    let mut outcome = worker
        .stdout
        .take()
        .expect("stdout reader started")
        .join()
        .map_err(|_| ToolError::denied("brush worker stdout reader panicked"))??;
    let stderr = worker
        .stderr
        .take()
        .expect("stderr reader started")
        .join()
        .map_err(|_| ToolError::denied("brush worker stderr reader panicked"))??;
    let response = &outcome.response;
    if response.error.is_some() && !stderr.is_empty() {
        // Keep the authenticated terminal error authoritative. Worker stderr is
        // diagnostic-only and must never become a second result channel.
        eprintln!(
            "brush worker diagnostic stderr: {}",
            String::from_utf8_lossy(&stderr)
        );
    }
    // The launcher supplies this diagnostic after the complete spawn handoff.
    outcome
        .stderr
        .extend_from_slice(&worker.confined.build_banner);
    Ok(Supervised::Complete(outcome))
}

/// The blocking supervisor retains every resource needed after reporting a
/// teardown error. Its lease is released after both readers have joined.
struct OwnedWorker {
    confined: SandboxedWorkerChild,
    state: RelayState,
    /// Whether the owner may still signal the worker by number. Disarmed by
    /// the first wait error, whichever kind it was: `ECHILD` settles the
    /// obligation for good, and any other error moves the owner to
    /// `Uncertain`, where the ordinary path stops polling by number and the
    /// private path recovers only through the relay's descriptor. A later
    /// cleanup therefore never signals a PID whose ownership is uncertain or
    /// that has already been reaped.
    signaling: bool,
    #[cfg(test)]
    /// Test-only: one wait failure injected at the next relay
    /// poll; `try_wait_child` consumes it once.
    injected_wait_error: Option<ToolError>,
    stdout: Option<std::thread::JoinHandle<ToolResult<WorkerOutcome>>>,
    stderr: Option<std::thread::JoinHandle<ToolResult<Vec<u8>>>>,
    // Released only once the worker is reaped: by `report_supervision`, or
    // else after Drop reaps it. Either way it goes before the lease.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    broker_runtime: Option<crate::broker_runtime::BrokerRuntime>,
    _lease: Option<crate::ExecutionLease>,
}

#[derive(Clone, Copy)]
enum RelayState {
    Running,
    Reaped(std::process::ExitStatus),
    /// A wait error left collection uncertain: the descriptor collector is
    /// retained for recovery, but numeric signaling stays disarmed.
    Uncertain,
    /// The obligation ended: the child is no longer ours to wait for, signal
    /// or collect. A later poll returns at once.
    Settled,
}

impl OwnedWorker {
    fn new(confined: SandboxedWorkerChild, lease: Option<crate::ExecutionLease>) -> Self {
        Self {
            confined,
            state: RelayState::Running,
            signaling: true,
            #[cfg(test)]
            injected_wait_error: None,
            stdout: None,
            stderr: None,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            broker_runtime: None,
            _lease: lease,
        }
    }

    fn signal(&mut self) {
        if !self.signaling {
            // Ownership is uncertain or settled: never signal by number.
            return;
        }
        crate::kill_child_tree(&mut self.confined.child);
    }

    /// True when the worker has no private relay descriptor to recover
    /// through, so an uncertain wait ends every numeric obligation.
    fn ordinary_path(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.confined.child.private_relay().is_none()
        }
        #[cfg(not(target_os = "linux"))]
        {
            true
        }
    }

    /// Whether the owner may still wait for its child. Not once the obligation
    /// is reaped or settled, nor on the ordinary path once a wait error left it
    /// uncertain: there is no descriptor to recover through, and the number
    /// may already name another child of this process.
    fn may_wait(&self) -> bool {
        match self.state {
            RelayState::Running => true,
            RelayState::Uncertain => !self.ordinary_path(),
            RelayState::Reaped(_) | RelayState::Settled => false,
        }
    }

    fn terminate(&mut self, deadline: Option<Instant>) -> ToolResult<()> {
        // The private-build deadline covers relay and init. An ordinary
        // command has its own bounded cleanup grace after its run times out.
        #[cfg(target_os = "linux")]
        let deadline = deadline.filter(|_| self.confined.build_namespace.is_some());
        #[cfg(not(target_os = "linux"))]
        let deadline = {
            let _ = deadline;
            None
        };
        self.terminate_with(deadline, Self::signal)
    }

    fn terminate_with(
        &mut self,
        deadline: Option<Instant>,
        signal: impl FnOnce(&mut Self),
    ) -> ToolResult<()> {
        #[cfg(target_os = "linux")]
        let cap = agent_bridle_core::BUILD_TEARDOWN_BOUND;
        #[cfg(not(target_os = "linux"))]
        let cap = Duration::from_millis(500);
        let limit = Instant::now() + cap;
        let end = deadline.map_or(limit, |end| end.min(limit));
        if self.may_wait() && self.poll_relay()?.is_none() {
            signal(self);
            while self.poll_relay()?.is_none() {
                let remaining = end.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "brush relay teardown did not finish within its bound",
                    )
                    .into());
                }
                std::thread::park_timeout(remaining.min(Duration::from_millis(10)));
            }
        }
        wait_worker_namespace(
            &self.confined,
            end.saturating_duration_since(Instant::now()),
        )
    }

    fn poll_relay(&mut self) -> ToolResult<Option<std::process::ExitStatus>> {
        if let RelayState::Reaped(status) = self.state {
            return Ok(Some(status));
        }
        // The obligation ended: the child is no longer ours to wait for,
        // signal or collect, and a later poll returns at once. On the
        // ordinary path a wait error is ownership uncertainty with no
        // descriptor to recover through: never wait, signal or collect by
        // number again. The private path keeps recovering through
        // the relay's descriptor in `try_wait_child`.
        if !self.may_wait() {
            return Ok(None);
        }
        let status = match self.try_wait_child() {
            Ok(status) => status,
            Err(error) => {
                // A wait error establishes nothing about whether the private
                // child was collected. ECHILD means the child is no longer
                // waitable here — a competing waiter already collected it, or
                // the number can already name another child of this process —
                // so the obligation ends for good. Any other
                // error is ownership uncertainty: disarm numeric signaling and
                // move to Uncertain. On the private path the descriptor
                // collector stays, so a later poll can still recover the
                // status; the ordinary path has no descriptor, so an
                // Uncertain worker is never polled, signalled or collected by
                // number again.
                self.signaling = false;
                #[cfg(unix)]
                let settled = matches!(
                    &error,
                    ToolError::Exec(e)
                        if e.raw_os_error() == Some(rustix::io::Errno::CHILD.raw_os_error())
                );
                #[cfg(not(unix))]
                let settled = false;
                self.state = if settled {
                    RelayState::Settled
                } else {
                    RelayState::Uncertain
                };
                return Err(error);
            }
        };
        if let Some(status) = status {
            self.state = RelayState::Reaped(status);
        }
        Ok(status)
    }

    fn try_wait_child(&mut self) -> ToolResult<Option<std::process::ExitStatus>> {
        #[cfg(test)]
        if let Some(error) = self.injected_wait_error.take() {
            // Fixture: a one-shot wait failure at the relay boundary.
            return Err(error);
        }
        #[cfg(target_os = "linux")]
        if self.confined.child.private_relay().is_some() {
            return self.confined.child.try_wait().map_err(ToolError::from);
        }
        reap_worker_tree_if_exited(&mut self.confined.child)
    }

    fn try_reap_with(
        &mut self,
        deadline: Instant,
        wait_namespace: impl FnOnce(&SandboxedWorkerChild, Duration) -> ToolResult<()>,
    ) -> ToolResult<Option<std::process::ExitStatus>> {
        let status = self.poll_relay()?;
        if status.is_some() {
            wait_namespace(
                &self.confined,
                deadline.saturating_duration_since(Instant::now()),
            )?;
        }
        Ok(status)
    }

    fn join_readers(&mut self) {
        if let Some(stdout) = self.stdout.take() {
            let _ = stdout.join();
        }
        if let Some(stderr) = self.stderr.take() {
            let _ = stderr.join();
        }
    }
}

/// A confirmation failure is retried this many times before it is recorded
/// as a permanent observation failure. Each retry sleeps 50 ms,
/// so the bounded window is about 500 ms — the same order as the namespace
/// teardown bound, enough for a transient error while members exit.
const CONFIRMATION_RETRY_LIMIT: usize = 10;

fn wait_worker_namespace(worker: &SandboxedWorkerChild, remaining: Duration) -> ToolResult<()> {
    #[cfg(target_os = "linux")]
    if let Some(namespace) = &worker.build_namespace {
        namespace.wait_gone(remaining.min(agent_bridle_core::BUILD_TEARDOWN_BOUND))?;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (worker, remaining);
    Ok(())
}

impl OwnedWorker {
    /// Confirm collection, retrying transient confirmation errors a bounded
    /// number of times. Returns the last failure when the retries run out, so
    /// the caller can report it; the readers and the lease are released either
    /// way.
    fn finish_collection(
        &mut self,
        mut confirm: impl FnMut(&Self) -> std::io::Result<()>,
    ) -> Option<String> {
        // The poll can end the obligation (a status, or ECHILD) or leave it
        // uncertain. An uncertain private relay is still collected through
        // its descriptor, so check `may_wait` again after the poll instead
        // of treating a poll error as the end.
        let pending =
            self.may_wait() && !matches!(self.poll_relay(), Ok(Some(_))) && self.may_wait();
        if pending {
            self.signal();
        }
        // A confirmation error leaves init's state unknown. Retry a bounded
        // number of times (transient errors: a namespace member still
        // exiting), then return the permanent failure instead of holding this
        // blocking-pool thread, the readers and the lease forever.
        let mut attempts = 0;
        let mut failure = None;
        while let Err(error) = confirm(self) {
            attempts += 1;
            if attempts >= CONFIRMATION_RETRY_LIMIT {
                failure = Some(error.to_string());
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        // A failed confirmation leaves init's shutdown endpoint open. A relay
        // whose signaling a wait error disarmed waits for its members, and so
        // do the readers. End the namespace before the blocking collection and
        // the readers' join, whether or not the relay is still pending.
        #[cfg(target_os = "linux")]
        if failure.is_some() {
            drop(self.confined.build_namespace.take());
        }
        if pending {
            let _ = self.confined.child.wait();
        }
        self.join_readers();
        failure
    }
}

impl Drop for OwnedWorker {
    fn drop(&mut self) {
        // After the bounded retries, a persistent confirmation
        // failure is reported here and the readers and the lease are released
        // with init unconfirmed, instead of looping forever on this
        // blocking-pool thread. The bounded retry covers transient errors (a
        // namespace member still exiting).
        if let Some(failure) = self.finish_collection(|worker| {
            #[cfg(target_os = "linux")]
            if let Some(ns) = &worker.confined.build_namespace {
                return ns.terminate_and_wait();
            }
            let _ = worker;
            Ok(())
        }) {
            eprintln!(
                "brush worker teardown: init confirmation failed after {CONFIRMATION_RETRY_LIMIT} attempts; releasing the owner with init unconfirmed: {failure}"
            );
        }
    }
}

fn authenticate_worker(
    confined: &mut SandboxedWorkerChild,
    cancelled: &AtomicBool,
    delegate: impl FnOnce(&mut SandboxedWorkerChild) -> ToolResult<()>,
) -> ToolResult<()> {
    #[cfg(unix)]
    {
        let pid = i32::try_from(confined.child.id())
            .ok()
            .and_then(rustix::process::Pid::from_raw)
            .ok_or_else(|| ToolError::denied("invalid brush worker PID"))?;
        #[cfg(target_os = "linux")]
        let relay = confined.child.private_relay().cloned();
        watch_worker_authentication(
            cancelled,
            move || {
                #[cfg(target_os = "linux")]
                if let Some(relay) = relay {
                    let _ = relay.signal(rustix::process::Signal::KILL);
                    return;
                }
                stop_authenticating_group(pid);
            },
            || delegate(confined),
        )
    }
    // Private worker authentication is currently supported only on macOS and
    // Linux. Preserve the existing refusal on other platforms.
    #[cfg(not(unix))]
    {
        let _ = cancelled;
        delegate(confined)
    }
}

#[cfg(unix)]
fn stop_authenticating_group(pid: rustix::process::Pid) {
    use rustix::process::{
        kill_process, kill_process_group, waitid, Signal, WaitId, WaitIdOptions,
    };
    if rustix::io::retry_on_intr(|| {
        waitid(
            WaitId::Pid(pid),
            WaitIdOptions::EXITED | WaitIdOptions::NOWAIT | WaitIdOptions::NOHANG,
        )
    })
    .is_ok()
    {
        let _ = kill_process_group(pid, Signal::STOP);
        let _ = kill_process_group(pid, Signal::KILL);
        let _ = kill_process(pid, Signal::KILL);
    }
}

#[cfg(unix)]
fn watch_worker_authentication<T>(
    cancelled: &AtomicBool,
    stop: impl FnOnce() + Send,
    authenticate: impl FnOnce() -> ToolResult<T>,
) -> ToolResult<T> {
    // Killing the worker closes its control endpoint and unblocks authentication.
    std::thread::scope(|scope| {
        let (finished, completion) = std::sync::mpsc::channel::<()>();
        let watcher = std::thread::Builder::new()
            .name("brush-auth-cancellation".into())
            .spawn_scoped(scope, move || loop {
                if cancelled.load(Ordering::Acquire) {
                    stop();
                    break;
                }
                match completion.recv_timeout(Duration::from_millis(10)) {
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                    _ => break,
                }
            })
            .map_err(ToolError::from)?;
        let result = authenticate();
        // Disconnect also happens during unwinding, so the scoped watcher
        // cannot strand its parent if authentication panics.
        drop(finished);
        watcher
            .join()
            .map_err(|_| ToolError::denied("brush authentication watcher panicked"))?;
        result
    })
}

fn brush_worker_handshake_error_message(
    transport_error: &str,
    stdout: &[u8],
    stderr: &[u8],
) -> String {
    if let Ok(outcome) =
        stream_limits(stdout.len().max(1)).and_then(|limits| read_stream(stdout, limits, |_, _| {}))
    {
        let response = outcome.response;
        if let Some(reason) = response.error {
            // Keep the worker's diagnosis first, but it may only have seen
            // the supervisor close the socket after a broker setup failure.
            return format!("{reason} (supervisor: {transport_error})");
        }
        if !response.denials.is_empty() {
            return serde_json::to_string(&response.denials)
                .unwrap_or_else(|_| String::from("unprintable denials"));
        }
        if response.exit_code != 0 {
            return format!("exit_code {}", response.exit_code);
        }
    }
    let stderr_text = String::from_utf8_lossy(stderr).trim().to_string();
    if stderr_text.is_empty() {
        transport_error.to_owned()
    } else {
        format!("{transport_error}: {stderr_text}")
    }
}

fn read_capped(reader: impl Read, cap: usize) -> ToolResult<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .take(cap.saturating_add(1) as u64)
        .read_to_end(&mut bytes)
        .map_err(ToolError::from)?;
    if bytes.len() > cap {
        return Err(ToolError::denied(
            "brush worker protocol output exceeded its cap",
        ));
    }
    Ok(bytes)
}

/// Poll for the worker's exit and, the instant it has exited, reap its **whole
/// process group** before reaping the leader.
///
/// Bounded tree ownership on the NORMAL completion path, not only on timeout: a
/// descendant the command backgrounded would otherwise outlive the worker while
/// still holding dups of its inherited pipe writers, so a terminal could be
/// reported with an output writer — and a process — still alive.
///
/// The ordering is the load-bearing part. `Child::try_wait` *reaps*, which frees
/// the pid; signalling the group afterwards means signalling a process-group id
/// that is no longer ours, and a recycled pid would take the signal. So exit is
/// detected with `waitid(WNOWAIT)`, which leaves the leader in a waitable state:
/// while it is un-reaped its pid cannot be reused, the group id is still ours to
/// signal, and only then is the leader reaped.
#[cfg(unix)]
fn reap_worker_tree_if_exited(child: &mut Child) -> ToolResult<Option<std::process::ExitStatus>> {
    use rustix::process::{waitid, Pid, WaitId, WaitIdOptions};

    let Ok(raw) = i32::try_from(child.id()) else {
        return child.try_wait().map_err(ToolError::from);
    };
    let Some(pid) = Pid::from_raw(raw) else {
        return child.try_wait().map_err(ToolError::from);
    };
    let exited = rustix::io::retry_on_intr(|| {
        waitid(
            WaitId::Pid(pid),
            WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
        )
    })
    .map_err(std::io::Error::from)?;
    if exited.is_none() {
        return Ok(None);
    }
    crate::kill_child_tree(child);
    child.try_wait().map_err(ToolError::from)
}

/// No process groups with POSIX semantics here; fall back to the direct child.
#[cfg(not(unix))]
fn reap_worker_tree_if_exited(child: &mut Child) -> ToolResult<Option<std::process::ExitStatus>> {
    child.try_wait().map_err(ToolError::from)
}

/// What a finished brush run produced.
///
/// Deliberately no stdout/stderr: the run's output already went out over the
/// framed result channel as it was produced, and that stream is the single
/// authoritative transcript. Returning a second copy here would recreate
/// exactly the two-truths problem the protocol removes — and it would be the
/// WORSE copy, because a detached drain (below) leaves it silently short while
/// the live stream already carried the bytes.
#[derive(Debug)]
pub(crate) struct Captured {
    pub(crate) exit_code: i32,
    /// A drain thread had to be detached because a surviving writer kept the
    /// pipe open, so output produced after that point reached neither the
    /// stream nor this result. Reported so the terminal can say output was
    /// omitted instead of presenting a short transcript as complete.
    pub(crate) stdout_detached: bool,
    pub(crate) stderr_detached: bool,
}

/// Drive a brush shell to completion for one command, capturing stdout/stderr
/// via real OS pipes (an `Arc<Mutex<Vec<u8>>>` will not satisfy brush's fd
/// `Stream`; pipes are mandatory). The shell is built with the supplied
/// [`CaveatInterceptor`] so Brush-originated exec/open operations are gated.
/// IO must be enabled on the runtime (not just time): `$(...)` sets up real
/// pipes via tokio's IO driver, and with IO enabled the inner program hits the
/// `authorize_external_cmd` funnel (a legible recorded denial) rather than panicking.
pub(crate) fn run_in_brush(
    cmd: String,
    cwd: Option<String>,
    path_value: String,
    env: BTreeMap<String, String>,
    interceptor: CaveatInterceptor,
    max_output: usize,
    output: OutputEmitter,
) -> ToolResult<Captured> {
    let (out_reader, out_writer) =
        std::io::pipe().map_err(|e| ToolError::Exec(brush_io("create stdout pipe", &e)))?;
    let (err_reader, err_writer) =
        std::io::pipe().map_err(|e| ToolError::Exec(brush_io("create stderr pipe", &e)))?;

    // Drain concurrently so a chatty command cannot fill a pipe and stall.
    let stdout = PipeDrain::start(
        out_reader,
        max_output,
        output.clone(),
        crate::ShellOutputStream::Stdout,
    );
    let stderr = PipeDrain::start(
        err_reader,
        max_output,
        output,
        crate::ShellOutputStream::Stderr,
    );

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| ToolError::Exec(brush_io("build shell runtime", &e)))?;

    let working_dir = cwd.map(std::path::PathBuf::from);

    let exit_code = rt.block_on(async move {
        let mut fds: HashMap<ShellFd, OpenFile> = HashMap::new();
        // FIX 1 (critical #4): seed STDIN_FD with `/dev/null` (an at-EOF reader).
        // Otherwise brush defaults STDIN_FD to the real `std::io::stdin()`
        // (`openfiles.rs` `default_files`), so a confined `cat`/`wc`/`grep`/`sort`
        // with no pipe would read the OPERATOR'S TERMINAL — hanging the turn,
        // stealing keystrokes, and corrupting MCP stdio. `openfiles::null()` is the
        // cross-platform sink (`/dev/null` on unix, `NUL` on Windows), mirroring
        // how the safe-subset engine gives spawned children `Stdio::null()`.
        fds.insert(
            OpenFiles::STDIN_FD,
            brush_core::openfiles::null()
                .map_err(|e| ToolError::Exec(brush_io("open /dev/null stdin", &e)))?,
        );
        fds.insert(OpenFiles::STDOUT_FD, OpenFile::from(out_writer));
        fds.insert(OpenFiles::STDERR_FD, OpenFile::from(err_writer));

        let mut shell = worker_shell(interceptor, fds, working_dir, None, None)
            .await
            .map_err(|e| ToolError::Exec(brush_io("build shell", &e)))?;

        // Every var seeded below MUST be `.export()`ed: `ShellVariable::new`
        // defaults `exported: false` (an ordinary shell variable, visible to
        // brush's own expansion but NOT propagated to a spawned child's OS
        // environment). Without this, a real external command sees NONE of
        // PATH/HOME/USER/the caller's env seam — only brush's own internal
        // variable table has them, which is indistinguishable from working
        // until the first external command needs one of these (any command
        // not in `confined_builtins()`). Found via `env | sort` inside a live
        // confined `run_command` showing only `PWD`/`SHLVL`/`_` — none of the
        // vars this function believed it had seeded.
        let mut path_var = ShellVariable::new(path_value);
        path_var.export();
        shell
            .env_mut()
            .set_global("PATH", path_var)
            .map_err(|e| ToolError::Exec(brush_io("seed PATH", &e)))?;

        // Windows: a child spawned under `do_not_inherit_env(true)` needs the
        // OS-minimal vars (`SystemRoot`, …) or `CreateProcess`/CRT init fails to
        // start it at all. These are not secrets — every Windows process needs
        // them — so seeding them keeps external commands and the carried-coreutils
        // re-exec runnable under confinement. Unix needs none of this.
        #[cfg(windows)]
        for key in [
            "SystemRoot",
            "SystemDrive",
            "windir",
            "TEMP",
            "TMP",
            "USERPROFILE",
            "NUMBER_OF_PROCESSORS",
        ] {
            if let Ok(val) = std::env::var(key) {
                let mut var = ShellVariable::new(val);
                var.export();
                let _ = shell.env_mut().set_global(key, var);
            }
        }

        // Import the caller-provided env (the schema's `env` seam) LAST, so a
        // caller `PATH` (e.g. a venv-prepended one) wins over the exec-scope
        // seed above — matching the host and safe-subset engines. This does NOT
        // widen authority: `authorize_external_cmd` gates the RESOLVED PROGRAM against the
        // caveats regardless of `PATH` (brush_shell.schema.json). Nothing ambient
        // is inherited; only these explicitly-passed vars cross the boundary.
        for (key, val) in &env {
            let mut var = ShellVariable::new(val.clone());
            var.export();
            shell
                .env_mut()
                .set_global(key, var)
                .map_err(|e| ToolError::Exec(brush_io("seed env var", &e)))?;
        }

        pin_trace_prompt(&mut shell)
            .map_err(|e| ToolError::Exec(brush_io("pin readonly PS4", &e)))?;

        #[cfg(unix)]
        let cmd = crate::with_posix_command_discovery(&cmd);
        let result = shell.run_dash_c_command(cmd).await.map_err(|e| {
            // A policy-marked terminating error must retain its actual reason.
            if e.is_terminating() {
                ToolError::denied(format!("brush run terminated: {e}"))
            } else {
                ToolError::Exec(brush_io("run command", &e))
            }
        })?;

        // Drop the shell so it releases its clones of the pipe writers; only then
        // do the reader threads see EOF.
        drop(shell);

        Ok::<i32, ToolError>(i32::from(u8::from(result.exit_code)))
    })?;

    // Still waited on, even though the captured text is discarded: the wait is
    // what synchronizes the drain threads' emission into the framed stream
    // before the worker writes its terminal.
    let (_, stdout_detached) = stdout.collect_drained("stdout")?;
    let (_, stderr_detached) = stderr.collect_drained("stderr")?;

    Ok(Captured {
        exit_code,
        stdout_detached,
        stderr_detached,
    })
}

/// Limit how long a background child holding a writer can pin a worker.
const DRAIN_DETACH_DEADLINE: Duration = Duration::from_millis(500);

struct PipeDrain {
    reader: Arc<std::io::PipeReader>,
    result: std::sync::mpsc::Receiver<ToolResult<String>>,
}

impl PipeDrain {
    fn start(
        reader: std::io::PipeReader,
        max: usize,
        output: OutputEmitter,
        stream: crate::ShellOutputStream,
    ) -> Self {
        let reader = Arc::new(reader);
        let worker = Arc::clone(&reader);
        let (tx, result) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(drain(&worker, max, &output, stream));
        });
        Self { reader, result }
    }

    fn collect_drained(self, stream: &str) -> ToolResult<(String, bool)> {
        let result = self.result.recv_timeout(DRAIN_DETACH_DEADLINE);
        self.finish(stream, result)
    }

    fn finish(
        self,
        stream: &str,
        mut result: Result<ToolResult<String>, std::sync::mpsc::RecvTimeoutError>,
    ) -> ToolResult<(String, bool)> {
        use std::sync::mpsc::RecvTimeoutError::{Disconnected, Timeout};
        if matches!(result, Err(Timeout)) && writers_closed(&self.reader)? {
            // EOF is inevitable even if bytes are buffered or the reader
            // has not been scheduled yet (#592). Wait for its final frame.
            result = self.result.recv().map_err(|_| Disconnected);
        }
        match result {
            Ok(result) => result.map(|text| (text, false)),
            Err(Timeout) => Ok((String::new(), true)),
            Err(Disconnected) => Err(ToolError::denied(format!(
                "{stream} reader thread panicked"
            ))),
        }
    }
}

#[cfg(unix)]
fn writers_closed(reader: &std::io::PipeReader) -> ToolResult<bool> {
    use rustix::event::{poll, PollFd, PollFlags, Timespec};
    let mut fds = [PollFd::new(reader, PollFlags::IN)];
    loop {
        match poll(&mut fds, Some(&Timespec::default())) {
            Ok(_) => {
                let events = fds[0].revents();
                if events.intersects(PollFlags::ERR | PollFlags::NVAL) {
                    return Err(ToolError::denied("invalid drain pipe"));
                }
                return Ok(events.contains(PollFlags::HUP));
            }
            Err(rustix::io::Errno::INTR) => continue,
            Err(e) => return Err(ToolError::Exec(brush_io("poll drain pipe", &e))),
        }
    }
}

// Windows pipes lack poll(2). Retain the bounded wait there.
#[cfg(not(unix))]
fn writers_closed(_: &std::io::PipeReader) -> ToolResult<bool> {
    Ok(false)
}

/// The curated builtin set: the bash-mode default set with [`REMOVED_BUILTINS`]
/// stripped out (robust-by-construction — a removed builtin is simply gone, so a
/// confined shell running `exec` gets "command not found", never a spawn).
fn confined_builtins() -> HashMap<String, Registration<LeashedExtensions>> {
    let mut builtins = default_builtins::<LeashedExtensions>(BuiltinSet::BashMode);
    builtins.insert("bash".into(), Registration::of::<bash::Bash>());
    for name in REMOVED_BUILTINS {
        builtins.remove(*name);
    }
    builtins
}

/// Each shell gets fresh language state under the worker's existing filters.
async fn worker_shell(
    interceptor: CaveatInterceptor,
    fds: HashMap<ShellFd, OpenFile>,
    working_dir: Option<PathBuf>,
    name: Option<String>,
    args: Option<Vec<String>>,
) -> Result<Shell<LeashedExtensions>, brush_core::Error> {
    let shell = Shell::builder_with_extensions::<LeashedExtensions>()
        .cmd_exec_filter(interceptor.clone())
        .file_open_filter(interceptor)
        .builtins(confined_builtins())
        .do_not_inherit_env(true)
        .no_editing(true)
        .interactive(false)
        .kill_external_commands_on_drop(true)
        .fds(fds)
        .maybe_working_dir(working_dir)
        .maybe_shell_name(name)
        .maybe_shell_args(args)
        .build()
        .await?;

    // Register the carried coreutils shims (issue #206). They re-exec
    // `<self> --invoke-bundled <name>`, so they resolve ONLY when
    // the host binary is dispatch-capable (calls `maybe_dispatch()` in main).
    // The re-exec still funnels through the `authorize_external_cmd` interceptor.
    #[cfg(feature = "carried-coreutils")]
    let shell = {
        let mut shell = shell;
        crate::coreutils_dispatch::install_default_providers();
        crate::coreutils_dispatch::register_shims(&mut shell);
        shell
    };
    Ok(shell)
}

fn pin_trace_prompt(shell: &mut Shell<LeashedExtensions>) -> Result<(), brush_core::Error> {
    // Brush expands PS4 when xtrace is enabled, including a second round of
    // command substitution when `promptvars` is on. PS4 is not part of the
    // inspected model command inventory, so allowing model text or imported
    // env to redefine it would create a hidden execution path:
    // `PS4='$(hidden-command)'; set -x`. Pin it to a literal readonly value
    // after every import. Readonly is essential because model text can turn
    // `promptvars` back on even if an embedder initially disables it.
    let mut ps4 = ShellVariable::new("+ ");
    ps4.set_readonly();
    shell.env_mut().set_global("PS4", ps4)?;
    Ok(())
}

/// Read a pipe to EOF (capped at `max` bytes), returning lossy UTF-8.
fn drain(
    reader: &std::io::PipeReader,
    max: usize,
    output: &OutputEmitter,
    stream: crate::ShellOutputStream,
) -> ToolResult<String> {
    let (buf, _truncated) = drain_capped(reader, max, output, stream)
        .map_err(|e| ToolError::Exec(brush_io("drain pipe", &e)))?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Wrap a brush/IO error with context as an [`std::io::Error`].
fn brush_io(ctx: &str, e: &impl std::fmt::Display) -> std::io::Error {
    std::io::Error::other(format!("{ctx}: {e}"))
}

#[cfg(test)]
mod schema_tests {
    use super::*;
    /// #489: the output cap is configurable, finite and validated.
    #[test]
    fn output_capture_limit_is_finite_and_validated() {
        assert!(BrushShellTool::new().with_max_output_bytes(0).is_err());
        assert!(BrushShellTool::new()
            .with_max_output_bytes(crate::brush_protocol::MAX_CONFIGURED_OUTPUT + 1)
            .is_err());
        let limit = agent_bridle_core::LimitsPolicy::default().max_output_bytes;
        let tool = BrushShellTool::new().with_max_output_bytes(limit).unwrap();
        assert_eq!(tool.max_output, limit);
    }

    #[test]
    fn default_schema_describes_brush_without_host_shell_overclaims() {
        let schema = BrushShellTool::new().schema();
        let description = schema["properties"]["cmd"]["description"]
            .as_str()
            .expect("cmd description");
        assert!(description.contains("carried Brush shell"), "{description}");
        assert!(description.contains("exec caveat"), "{description}");
        assert!(description.contains("enforcement report"), "{description}");
        assert!(description.contains("sandbox_kind"), "{description}");
        assert!(!description.contains("/bin/sh -c"), "{description}");
        assert!(
            !description.contains("whole process tree inside the kernel"),
            "{description}"
        );
        assert!(
            !description.contains("Requires exec+net to be unrestricted"),
            "{description}"
        );
    }
}

#[cfg(all(test, unix))]
mod teardown_tests;

/// FIX 2 cancellation-seam tests. These call `run_in_brush` directly in the test
/// process to exercise its per-run cancellation hook; production timeout
/// supervision instead terminates the dedicated worker from outside. They are
/// real-spawn by nature, with no mock. Unix-only for the fixed `/bin/*` external
/// paths that force the `authorize_external_cmd` funnel.
#[cfg(all(test, unix))]
mod cancel_tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    use agent_bridle_core::{Caveats, Denial, DenialKind, Gate, Scope, Tool, ToolResult};

    use crate::caveat_interceptor::DenialSink;

    /// #489: cancelling a call while the worker authenticates kills it at once,
    /// not at the startup deadline.
    #[test]
    fn authentication_cancellation_unblocks_before_the_startup_deadline() {
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};

        let mut child = Command::new("/bin/sleep")
            .arg("5")
            .process_group(0)
            .stdout(Stdio::piped())
            .spawn()
            .expect("start bounded authentication stand-in");
        let pid = rustix::process::Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
        let mut channel = child.stdout.take().unwrap();
        let cancelled = AtomicBool::new(false);
        let started = Instant::now();
        let result = std::thread::scope(|scope| {
            let (auth_started, ready) = std::sync::mpsc::channel();
            let cancellation = &cancelled;
            scope.spawn(move || {
                ready.recv().unwrap();
                cancellation.store(true, Ordering::Release);
            });
            watch_worker_authentication(
                &cancelled,
                || stop_authenticating_group(pid),
                || {
                    auth_started.send(()).unwrap();
                    channel
                        .read_to_end(&mut Vec::new())
                        .map_err(ToolError::from)
                },
            )
        });
        // The identity remains owned and unreaped until the watcher has joined.
        let status = child.wait().expect("reap authentication stand-in");
        assert!(result.is_ok());
        assert!(!status.success(), "cancellation must terminate the child");
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    /// An early hello failure discards the delegate before the supervisor reaps.
    /// Sample the child's pidfd on Linux, or check wait ownership without
    /// consuming an exit on macOS, at the actual last broker drop.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn failed_worker_hello_retains_broker_until_reap() {
        use rustix::process::Pid;
        #[cfg(target_os = "linux")]
        use rustix::process::{pidfd_open, PidfdFlags};
        #[cfg(target_os = "macos")]
        use rustix::process::{waitid, WaitId, WaitIdOptions};
        #[cfg(target_os = "linux")]
        use std::os::fd::{AsFd, OwnedFd};

        struct ObserveReap(
            #[cfg(target_os = "linux")] OwnedFd,
            #[cfg(target_os = "macos")] Pid,
            std::sync::mpsc::Sender<bool>,
        );
        impl Drop for ObserveReap {
            fn drop(&mut self) {
                #[cfg(target_os = "linux")]
                let reaped = agent_bridle_core::process_handle_pid(self.0.as_fd()).is_err();
                #[cfg(target_os = "macos")]
                let reaped = matches!(
                    rustix::io::retry_on_intr(|| waitid(
                        WaitId::Pid(self.0),
                        WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
                    )),
                    Err(rustix::io::Errno::CHILD)
                );
                self.1.send(reaped).unwrap();
            }
        }
        impl crate::CommandBroker for ObserveReap {
            fn prepare(
                &self,
                _: &crate::BrokerCommand,
                _: &ToolContext,
                _: &crate::BrokerControl,
            ) -> ToolResult<Option<crate::PreparedBrokerCommand>> {
                unreachable!("authentication failed before preparation")
            }
        }

        let context = ctx(Caveats::top());
        // The libtest binary has no private worker dispatch. Its hello fails
        // even with a valid spawn, exercising the ordinary authentication exit.
        #[cfg(target_os = "linux")]
        let builder = SandboxedWorker::brush().allow_control_endpoint();
        #[cfg(target_os = "macos")]
        let builder = SandboxedWorker::brush().with_command_broker();
        let confined = builder
            .spawn(&context, "early-hello", std::path::Path::new("/"))
            .unwrap();
        let pid = Pid::from_raw(confined.child.id() as i32).unwrap();
        #[cfg(target_os = "macos")]
        let handle = pid;
        #[cfg(target_os = "linux")]
        let handle = pidfd_open(pid, PidfdFlags::empty()).unwrap();
        #[cfg(target_os = "linux")]
        assert_eq!(
            agent_bridle_core::process_handle_pid(handle.as_fd()).unwrap(),
            confined.child.id()
        );
        let (observe, observed) = std::sync::mpsc::channel();
        let mut worker = OwnedWorker::new(confined, None);
        let result = supervise_worker(
            &mut worker,
            &WorkerPayload::new(":".into(), None, String::new(), BTreeMap::new(), 128),
            Duration::from_secs(5),
            128,
            OutputEmitter::default(),
            &Arc::new(AtomicBool::new(false)),
            Some((Arc::new(ObserveReap(handle, observe)), context)),
        );
        assert!(
            matches!(result, Err(ref err) if err.to_string().contains("authentication handshake failed"))
        );
        assert!(
            observed.try_recv().unwrap(),
            "last broker owner dropped before worker reap"
        );
    }

    /// Mint a `ToolContext` the only legitimate way — through the gate.
    pub(super) fn ctx(granted: Caveats) -> agent_bridle_core::ToolContext {
        struct AnyTool;
        #[async_trait]
        impl Tool for AnyTool {
            fn name(&self) -> &str {
                "any"
            }
            fn schema(&self) -> serde_json::Value {
                serde_json::json!({})
            }
            async fn invoke(
                &self,
                _args: serde_json::Value,
                _cx: &agent_bridle_core::ToolContext,
            ) -> ToolResult<serde_json::Value> {
                Ok(serde_json::Value::Null)
            }
        }
        Gate::new(0)
            .authorize(&AnyTool, &granted)
            .expect("authorize")
    }

    /// #567: normal completion cannot authorize reader joins when a writer
    /// is still open. An expired invocation has zero wait budget at this point.
    #[cfg(target_os = "linux")]
    #[test]
    fn exited_worker_checks_namespace_before_joining_readers() {
        use rustix::process::{waitid, Pid, WaitId, WaitIdOptions};
        let confined = SandboxedWorker::brush()
            .spawn(
                &ctx(Caveats::top()),
                "teardown-test",
                std::path::Path::new("/"),
            )
            .unwrap();
        let mut worker = OwnedWorker::new(confined, None);
        worker.confined.child.kill().unwrap();
        waitid(
            WaitId::Pid(Pid::from_raw(worker.confined.child.id() as i32).unwrap()),
            WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
        )
        .unwrap();
        // The namespace is live while this flag is set. A socket would be a
        // poor stand-in: a parallel test can fork while it is open, and the
        // child holds a copy until it execs.
        let namespace_live = std::cell::Cell::new(true);
        let wait_namespace = |_: &SandboxedWorkerChild, bound| {
            assert_eq!(bound, Duration::ZERO, "wait exceeded invocation deadline");
            if namespace_live.get() {
                Err(std::io::Error::from(std::io::ErrorKind::TimedOut).into())
            } else {
                Ok(())
            }
        };
        let result = worker.try_reap_with(Instant::now(), wait_namespace);
        namespace_live.set(false);
        let drained = worker.try_reap_with(Instant::now(), wait_namespace);
        assert!(
            matches!(&result, Err(ToolError::Exec(e)) if e.kind() == std::io::ErrorKind::TimedOut),
            "live namespace permitted reader joins: {result:?}"
        );
        assert!(drained.unwrap().is_some(), "lost the reaped relay status");
    }

    /// With a live namespace independent of the worker's relay, termination
    /// must report timeout. On the ordinary path success certifies that the
    /// same kernel handles are already gone.
    #[cfg(all(target_os = "linux", feature = "linux-landlock"))]
    #[test]
    fn worker_termination_requires_an_empty_private_namespace() {
        use agent_bridle_core::{ChildNetworkPolicy, ConfinedCommand, ConfinedStdio};
        if !agent_bridle_core::landlock_is_supported() {
            assert!(std::env::var_os("BRIDLE_REQUIRE_LANDLOCK").is_none());
            return;
        }
        let grant = ctx(Caveats {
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
        let Some(namespace) = build.build_namespace.take() else {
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
        };
        let mut worker = OwnedWorker::new(
            SandboxedWorker::brush()
                .spawn(
                    &ctx(Caveats::top()),
                    "teardown-test",
                    std::path::Path::new("/"),
                )
                .unwrap(),
            None,
        );
        worker.confined.build_namespace = Some(namespace);
        worker.confined.child.stdout = build.child.stdout.take();
        worker.confined.child.kill().unwrap();
        use rustix::process::{waitid, Pid, WaitId, WaitIdOptions};
        waitid(
            WaitId::Pid(Pid::from_raw(worker.confined.child.id() as i32).unwrap()),
            WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
        )
        .unwrap();
        let completion = worker.try_reap_with(Instant::now(), wait_worker_namespace);
        // DenyDirect enforces the same empty net grant for the stand-in
        // without creating a second private PID namespace.
        worker.confined.child = ConfinedCommand::new("/bin/cat")
            .new_process_group()
            .stdin(ConfinedStdio::Piped)
            .sandbox_policy(Arc::new(SandboxPolicy {
                child_network: ChildNetworkPolicy::DenyDirect,
                ..SandboxPolicy::default()
            }))
            .spawn(&grant)
            .unwrap()
            .child;
        worker.state = RelayState::Running;
        let refused = worker.terminate(None);
        let still_live = worker
            .confined
            .build_namespace
            .as_ref()
            .unwrap()
            .wait_gone(Duration::ZERO);
        // Put the actual relay back under this owner for the successful leg.
        worker.confined.child = build.child;
        worker.state = RelayState::Running;
        worker.terminate(None).unwrap();
        worker
            .confined
            .build_namespace
            .as_ref()
            .unwrap()
            .wait_gone(Duration::ZERO)
            .expect("successful teardown returned with namespace members alive");
        assert!(
            matches!(&completion, Err(ToolError::Exec(error)) if error.kind() == std::io::ErrorKind::TimedOut),
            "normal completion with a live namespace returned {completion:?}"
        );
        assert_eq!(still_live.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
        assert!(
            matches!(&refused, Err(ToolError::Exec(error)) if error.kind() == std::io::ErrorKind::TimedOut),
            "termination of a live namespace returned {refused:?}"
        );
    }

    /// The real worker's Bash-shaped entry point must use the same read and
    /// redirect filters as direct commands, even without a native backend.
    #[test]
    fn nested_brush_checks_script_reads_and_redirections() {
        let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        assert!(source.is_file());
        let target = std::env::temp_dir().join(format!("nested-brush-{}", std::process::id()));
        for command in [
            format!("bash '{}'", source.display()),
            format!("bash -c 'echo test > \"{}\"'", target.display()),
        ] {
            let sink: DenialSink = Arc::default();
            let interceptor = CaveatInterceptor::new(
                ctx(Caveats {
                    fs_read: Scope::none(),
                    fs_write: Scope::none(),
                    exec: Scope::none(),
                    ..Caveats::top()
                }),
                sink.clone(),
            );
            let _result = run_in_brush(
                command,
                None,
                RESTRICTED_PATH.into(),
                BTreeMap::new(),
                interceptor,
                DEFAULT_MAX_OUTPUT,
                OutputEmitter::default(),
            );
            let recorded = sink.lock().unwrap();
            assert_eq!(recorded.len(), 1, "{recorded:?}");
            assert_eq!(recorded[0].kind, DenialKind::Open);
            assert!(!target.exists());
        }
    }

    /// A pre-tripped flag makes the run abort at the very first external-spawn
    /// boundary (`authorize_external_cmd`) instead of completing — and the abort is recorded
    /// as a structured `exec` denial, i.e. it REFUSED the spawn (OCAP-preserving),
    /// never allowed one.
    #[test]
    fn cancel_flag_aborts_at_the_next_external_command() {
        let cancel = Arc::new(AtomicBool::new(true));
        let sink: DenialSink = Arc::new(Mutex::new(Vec::new()));
        let interceptor = CaveatInterceptor::new(ctx(Caveats::top()), Arc::clone(&sink))
            .with_cancel(Arc::clone(&cancel));

        let res = run_in_brush(
            "/bin/echo hi".to_string(),
            None,
            RESTRICTED_PATH.to_string(),
            BTreeMap::new(),
            interceptor,
            DEFAULT_MAX_OUTPUT,
            OutputEmitter::default(),
        );

        assert!(
            res.is_err(),
            "a cancelled run must abort, not complete: {res:?}"
        );
        let recorded = sink.lock().expect("sink").clone();
        assert_eq!(recorded.len(), 1, "one cancellation denial: {recorded:?}");
        assert_eq!(recorded[0].kind, DenialKind::Exec);
    }

    /// The load-bearing recovery property, shared by every loop shape below: a
    /// loop that would spin forever is stopped PROMPTLY by tripping the flag
    /// mid-run, and the blocking worker FINISHES — no leaked, grinding thread
    /// (report open-Q #4) — returning a cancellation error rather than panicking.
    ///
    /// Hermetic by construction: the caveats grant no exec authority, so a loop
    /// body that *is* an external is refused at `authorize_external_cmd` (a cheap recorded
    /// denial, no real subprocess) while still cycling the interpreter.
    ///
    /// Returns the recorded denials so a caller can assert on them.
    fn assert_loop_is_cancellable(cmd: &str, path: &str, what: &str) -> Vec<Denial> {
        let cancel = Arc::new(AtomicBool::new(false));
        let sink: DenialSink = Arc::new(Mutex::new(Vec::new()));
        let cx = ctx(Caveats {
            exec: Scope::only(["__never_in_scope__".to_string()]),
            ..Caveats::top()
        });
        let interceptor =
            CaveatInterceptor::new(cx, Arc::clone(&sink)).with_cancel(Arc::clone(&cancel));

        let (cmd, path) = (cmd.to_string(), path.to_string());
        let worker = std::thread::spawn(move || {
            run_in_brush(
                cmd,
                None,
                path,
                BTreeMap::new(),
                interceptor,
                DEFAULT_MAX_OUTPUT,
                OutputEmitter::default(),
            )
        });

        // Let the loop get going; it is infinite, so it must still be running.
        std::thread::sleep(Duration::from_millis(150));
        assert!(
            !worker.is_finished(),
            "the {what} loop should still be spinning before cancel"
        );

        // Trip the flag: the next `pre_simple_cmd` observes it and terminates.
        cancel.store(true, Ordering::SeqCst);

        let deadline = Instant::now() + Duration::from_secs(5);
        while !worker.is_finished() {
            assert!(
                Instant::now() < deadline,
                "cancel did not stop the {what} loop — the blocking worker leaked"
            );
            std::thread::sleep(Duration::from_millis(10));
        }

        let res = worker
            .join()
            .expect("the worker must return cleanly, not panic");
        assert!(
            res.is_err(),
            "a cancelled {what} run returns a cancellation error: {res:?}"
        );
        let recorded = sink.lock().expect("sink").clone();
        recorded
    }

    /// **The headline bound.** A loop of PURE BUILTINS reaches no external-spawn
    /// and no file-open boundary, so before `pre_simple_cmd` existed it had no
    /// observation point at all: the timeout fired, the caller got exit 124, and
    /// the detached worker span a CPU until process exit. `pre_simple_cmd` fires
    /// once per command — builtins included — and its `Deny` terminates the run
    /// instead of being folded into an exit status the enclosing loop shrugs off.
    #[test]
    fn tripping_cancel_stops_a_pure_builtin_loop() {
        assert_loop_is_cancellable("while true; do :; done", "", "pure-builtin");
    }

    /// The external-command shape: unchanged behavior, now observed one hook
    /// earlier (`pre_simple_cmd` precedes `authorize_external_cmd` on every path).
    #[test]
    fn tripping_cancel_stops_a_loop_of_an_external_command() {
        assert_loop_is_cancellable(
            "while true; do /bin/true; done",
            RESTRICTED_PATH,
            "external",
        );
    }

    /// **The carried-coreutils cancellation guard.** A loop whose body is a
    /// CARRIED util (`cat`, registered as a shim builtin) must remain
    /// cancellable — the same property the shapes above pin.
    ///
    /// This now holds for the strongest reason: `pre_simple_cmd` fires for the
    /// shim itself, so cancellation no longer depends on the shim's re-exec
    /// crossing `authorize_external_cmd`. It remains a regression guard for the carried
    /// re-exec path: the denial assertion below pins that a carried utility
    /// crosses the leash.
    #[cfg(feature = "carried-coreutils")]
    #[test]
    fn tripping_cancel_stops_a_loop_of_a_carried_coreutil() {
        // `cat` resolves to the carried shim, NOT to /bin/cat: PATH is empty, so
        // nothing external could satisfy it.
        let recorded = assert_loop_is_cancellable(
            "while true; do cat /etc/hostname; done",
            "",
            "carried-util",
        );
        // The loop really did reach the admission seam every iteration (rather
        // than bypassing the worker's leash).
        assert!(
            recorded.iter().any(|d| d.kind == DenialKind::Exec),
            "the carried-util loop must register exec-axis denials: {recorded:?}"
        );
    }
}

/// FIX 4 detach-mechanism tests. The load-bearing behavior — free the scarce
/// `spawn_blocking` worker instead of pinning it for the whole lifetime of a
/// background child that holds a pipe-writer dup — lives in `collect_drained`, so
/// it is exercised DIRECTLY here. (An end-to-end `sleep 5 & echo hi` invoke would
/// route through brush's real `&` job control, which is inherently racy on the
/// per-run current-thread runtime — finding #7 / Effort B — and makes a timing
/// assertion flaky; the detach itself is deterministic.)
#[cfg(test)]
mod drain_tests {
    use super::*;
    use std::io::Write;
    use std::time::Instant;

    /// Ground #592 with a real pipe whose last writer has gone away while the
    /// reader still has buffered bytes to deliver.
    #[cfg(unix)]
    #[test]
    fn collect_drained_keeps_output_when_a_reader_runs_late() {
        let (reader, mut writer) = std::io::pipe().unwrap();
        writer.write_all(b"3\0one\0two\0three\0").unwrap();
        drop(writer);
        assert!(writers_closed(&reader).unwrap());
        let reader = Arc::new(reader);
        let (tx, result) = std::sync::mpsc::channel();
        // Expire the wait before the reader gets to run, regardless of CPU load.
        let initial = result.recv_timeout(Duration::ZERO);
        assert!(matches!(
            initial,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ));
        tx.send(drain(
            &reader,
            DEFAULT_MAX_OUTPUT,
            &OutputEmitter::default(),
            crate::ShellOutputStream::Stdout,
        ))
        .unwrap();
        assert_eq!(
            PipeDrain { reader, result }
                .finish("stdout", initial)
                .unwrap(),
            (String::from("3\0one\0two\0three\0"), false)
        );
    }

    #[cfg(unix)]
    #[test]
    fn collect_drained_reports_reader_failure_after_eof() {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(writer);
        let (tx, result) = std::sync::mpsc::channel();
        let initial = result.recv_timeout(Duration::ZERO);
        drop(tx);
        let drain = PipeDrain {
            reader: Arc::new(reader),
            result,
        };
        assert!(drain
            .finish("stderr", initial)
            .unwrap_err()
            .to_string()
            .contains("stderr reader thread panicked"));
    }

    /// A writer kept open (as a surviving background child would keep its dup)
    /// must NOT pin the caller: `collect_drained` bounded-waits to the deadline,
    /// then DETACHES and returns — freeing the worker while a cheap OS drain
    /// thread lingers until the writer finally closes.
    #[test]
    fn collect_drained_detaches_when_a_writer_stays_open() {
        let (reader, writer) = std::io::pipe().expect("pipe");
        let drain = PipeDrain::start(
            reader,
            DEFAULT_MAX_OUTPUT,
            OutputEmitter::default(),
            crate::ShellOutputStream::Stdout,
        );
        let start = Instant::now();
        let out = drain.collect_drained("stdout").expect("no drain error");
        let elapsed = start.elapsed();

        assert!(
            elapsed >= DRAIN_DETACH_DEADLINE
                && elapsed < DRAIN_DETACH_DEADLINE + Duration::from_secs(2),
            "must detach ~at the deadline, not block on the held-open writer: {elapsed:?}"
        );
        assert_eq!(
            out,
            (String::new(), true),
            "detached before EOF → empty capture, and the detach is REPORTED so \
             the terminal can record that output was omitted"
        );

        // Releasing the writer lets the detached drain thread reach EOF and end.
        drop(writer);
    }

    /// The common case: once every writer is closed the drain reaches EOF and
    /// `collect_drained` returns the FULL captured output PROMPTLY — well under
    /// the detach deadline — so normal runs lose nothing to the backstop.
    #[test]
    fn collect_drained_returns_full_output_promptly_when_writers_close() {
        let (reader, mut writer) = std::io::pipe().expect("pipe");
        writer.write_all(b"captured-output").expect("write");
        drop(writer); // EOF: no surviving writer dup.

        let drain = PipeDrain::start(
            reader,
            DEFAULT_MAX_OUTPUT,
            OutputEmitter::default(),
            crate::ShellOutputStream::Stdout,
        );
        let start = Instant::now();
        let out = drain.collect_drained("stdout").expect("no drain error");
        assert_eq!(
            out,
            ("captured-output".to_string(), false),
            "full foreground output is captured, with no detach reported"
        );
        assert!(
            start.elapsed() < DRAIN_DETACH_DEADLINE,
            "must return as soon as the drain EOFs, not wait out the detach deadline"
        );
    }
}

#[cfg(test)]
mod handshake_error_tests {
    use super::*;
    use crate::brush_protocol::{write_pre_start_terminal, WorkerResponse};
    use std::io::ErrorKind;

    #[test]
    fn handshake_error_prefers_worker_error_over_transport_error() {
        let response = WorkerResponse::failure("worker nonce mismatch");
        let mut stdout = Vec::new();
        write_pre_start_terminal(&mut stdout, &response).expect("frame terminal response");
        let reason = brush_worker_handshake_error_message("transport failed", &stdout, &[]);
        assert_eq!(
            reason,
            "worker nonce mismatch (supervisor: transport failed)"
        );
    }

    #[test]
    fn worker_eof_cannot_hide_supervisor_setup_failure() {
        // The supervisor can close the bootstrap socket before terminating
        // the worker. A worker that reports this EOF saw only the consequence.
        let response = WorkerResponse::failure("receive authenticated control frame: EOF");
        let mut stdout = Vec::new();
        write_pre_start_terminal(&mut stdout, &response).unwrap();
        let setup = "macOS broker unavailable. Run in a user launchd domain";
        let reason = brush_worker_handshake_error_message(setup, &stdout, &[]);
        assert!(reason.contains(setup), "{reason}");
        assert!(reason.contains("control frame: EOF"), "{reason}");
    }

    #[test]
    fn handshake_error_falls_back_to_stderr_when_no_structured_response() {
        let transport_error = std::io::Error::from(ErrorKind::ConnectionReset);
        let reason = brush_worker_handshake_error_message(
            &transport_error.to_string(),
            b"not-json",
            b"stderr text",
        );
        assert!(reason.starts_with("connection reset"));
        assert!(reason.contains("stderr text"));
    }
}

// Model: gpt-6.3-astra | Harness: Codex CLI | Operator: Shawn Hartsock | Time: 11:03 EST | Date: 2026-12-27
