//! [`CaveatInterceptor`] — the worker-local capability hook for free-form shell.
//!
//! Static [`CmdExecFilter`] and [`FileOpenFilter`] policies gate the final
//! external command and every shell-originated file open. Execution admission
//! follows command transformations and checks the final program, not its source
//! spelling or argv[0]. A simple-command filter observes cancellation even for
//! builtin-only loops. Admitted external programs do not re-enter these filters
//! for their own opens or descendants; their inherited L3 boundary confines them.
//!
//! [`CaveatInterceptor`] carries one invocation's **effective** caveats (the
//! `ToolContext` minted by the gate) and delegates every decision to the
//! *shared* leash logic on [`ToolContext`] — [`ToolContext::check_exec`],
//! [`ToolContext::check_path_read`], [`ToolContext::check_path_write`]. It does
//! **not** duplicate the canonicalizing path check; the one in
//! `agent-bridle-core` (realpath, reject symlink/`..` escapes) is the single
//! source of truth.

use std::collections::HashSet;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use agent_bridle_core::{Denial, DenialKind, ToolContext};
use brush_core::extensions::ShellExtensions;
use brush_core::filter::{
    CmdExecFilter, ExternalCmdParams, FileOpenAccess, FileOpenFilter, FileOpenParams,
    PreFilterResult, SimpleCmdOutput, SimpleCmdParams,
};

/// Whether a path names the process descriptor namespace rather than a normal
/// filesystem object.
///
/// These paths can duplicate already-open descriptors. They are therefore not
/// ordinary `fs_read`/`fs_write` authority: while private worker/carried
/// authentication is in flight, admitting one could expose a control endpoint
/// that was intentionally never placed in model-visible data.
pub(crate) fn is_private_descriptor_path(path: &Path) -> bool {
    use std::path::Component;

    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            Component::RootDir | Component::Prefix(_) => parts.clear(),
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = parts.pop();
            }
            Component::Normal(part) => parts.push(part.to_string_lossy().into_owned()),
        }
    }
    match parts.as_slice() {
        [dev, fd, ..] if dev == "dev" && fd == "fd" => true,
        [proc, owner, fd, ..]
            if proc == "proc"
                && fd == "fd"
                && (owner == "self"
                    || owner == "thread-self"
                    || owner.bytes().all(|byte| byte.is_ascii_digit())) =>
        {
            true
        }
        _ => false,
    }
}

/// The shared, per-invocation denial sink.
///
/// brush clones the [`CaveatInterceptor`] internally (the trait requires
/// `Clone`), so to see *every* denial the shell hit we cannot store the log in
/// the struct by value — each clone would get its own copy. The `Arc<Mutex<_>>`
/// makes all clones write to one vec. The `ShellTool` creates a *fresh* sink per
/// `invoke`, so two concurrent invocations never share one — that is what keeps
/// denials from cross-contaminating across invocations.
pub(crate) type DenialSink = Arc<Mutex<Vec<Denial>>>;

/// The shared, per-invocation **allow memo** (B1.3).
///
/// A confined loop re-spawns the same program thousands of times
/// (`while read f; do wc -l "$f"; done` → N identical `/usr/bin/wc` admissions),
/// and [`ToolContext::check_exec`] recomputes the identical answer every time.
/// This set records programs already admitted **under this invocation's `cx`** so
/// the second and later admissions short-circuit to `Allow`.
///
/// # Security invariant (the one thing to enforce in review)
///
/// This is a **pure memo, not an authority**. It is sound only because:
///
/// 1. **The key is the whole admission input.** `check_exec` is a function of
///    exactly `(cx.effective.exec, program)`. `cx` is fixed for the invocation
///    (`ToolContext::effective` is private with no setter — a running tool cannot
///    widen its own caveats), so for a fixed `cx` the answer is a function of
///    `program` alone. Memoizing therefore returns the *same* decision the
///    recomputation would, never a different one.
/// 2. **One cache belongs to exactly one `cx`.** The cache is created *inside*
///    [`CaveatInterceptor::new`], which is the only place a `cx` is installed, and
///    there is no constructor, setter, or accessor that lets a caller inject or
///    share a cache. So a cache cannot outlive, or be reused across, the
///    invocation whose caveats minted it — an `Allow` can never bleed across
///    leashes. The [`Default`] (fail-closed) interceptor gets `None` and caches
///    nothing.
/// 3. **Only `Allow` is memoized.** Denials are recomputed and re-recorded every
///    time, exactly as before, so the denial log and its telemetry are unchanged.
/// 4. **Cancellation is checked before the memo.** Both the simple-command
///    filter and final authorization observe the invocation's cancellation flag.
///
/// `Arc<Mutex<_>>` for the same reason as [`DenialSink`]: brush clones the
/// interceptor internally, and every clone must consult the one shared memo.
pub(crate) type AllowCache = Arc<Mutex<HashSet<String>>>;

/// A brush command and file-open policy that enforces an invocation's effective
/// caveats inside the dedicated Brush worker **and records each denial it
/// makes** into a shared sink.
///
/// Holds an `Option<ToolContext>`:
///
/// - `Some(cx)` — enforce `cx`'s effective caveats (the normal, constructed
///   case). Built per-invocation via [`CaveatInterceptor::new`].
/// - `None` — the [`Default`] value. **Conservatively denies everything.** The
///   trait requires `Default`, but a `ToolContext` is un-forgeable (no public
///   constructor by design), so the default cannot carry caveats; denying is the
///   only safe behavior. A default-constructed interceptor must never reach a
///   live shell — but if one ever did, it is fail-closed, not allow-all.
///
/// Every `Deny` is appended to the [`DenialSink`] so the shell tool can read a
/// **structured** signal after the run instead of string-matching stderr. An
/// `Allow` records nothing — so a permitted command that exits non-zero on its
/// own (e.g. exit 126) is never mistaken for a leash denial.
#[derive(Debug, Clone, Default)]
pub struct CaveatInterceptor {
    /// The minted context whose effective caveats gate this shell, or `None`
    /// for the fail-closed default.
    cx: Option<ToolContext>,
    /// Shared sink every denial is recorded into. `None` only for the
    /// [`Default`] interceptor (which still denies, just records nothing —
    /// it never reaches a live shell).
    sink: Option<DenialSink>,
    /// Per-run cancellation flag (FIX 2). When an outer caller (the wall-clock
    /// timeout, or a future interrupt) trips this, the next `pre_simple_cmd` —
    /// or `pre_open_file`, for a redirect opened outside any command — terminates
    /// the run. `None` (the default) means "no cancellation wired".
    cancel: Option<Arc<AtomicBool>>,
    /// Per-invocation memo of programs already admitted under `cx` (B1.3).
    /// `None` for the [`Default`] interceptor, which denies everything and so
    /// has nothing to memoize. See [`AllowCache`] for the security invariant.
    allow_cache: Option<AllowCache>,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    broker: Option<Arc<crate::broker_runtime::WorkerBroker>>,
    /// Host-supplied directory of the real developer tools, for starting the
    /// tool a platform locator stub would only forward to. `None` leaves
    /// every command unchanged.
    launcher_image_dir: Option<std::path::PathBuf>,
    git_commit_guard: bool,
    build_profile: Option<Arc<crate::BuildProfile>>,
}

impl CaveatInterceptor {
    pub(crate) fn with_build_profile(mut self, profile: Option<crate::BuildProfile>) -> Self {
        self.build_profile = profile.map(Arc::new);
        self
    }

    pub(crate) fn with_git_commit_guard(mut self, enabled: bool) -> Self {
        self.git_commit_guard = enabled;
        self
    }

    /// Build an interceptor that enforces `cx`'s effective caveats and records
    /// every denial it makes into `sink`.
    ///
    /// The allow memo (B1.3) is minted **here**, together with `cx` — that is what
    /// structurally ties one cache to exactly one caveat set. There is
    /// deliberately no way to pass one in: see [`AllowCache`].
    #[must_use]
    pub(crate) fn new(cx: ToolContext, sink: DenialSink) -> Self {
        Self {
            cx: Some(cx),
            sink: Some(sink),
            cancel: None,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            broker: None,
            allow_cache: Some(Arc::new(Mutex::new(HashSet::new()))),
            launcher_image_dir: None,
            git_commit_guard: false,
            build_profile: None,
        }
    }

    /// Whether `program` was already admitted under this invocation's `cx`.
    fn is_memoized_allow(&self, program: &str) -> bool {
        self.allow_cache.as_ref().is_some_and(|c| {
            c.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains(program)
        })
    }

    /// Memoize an `Allow` for `program`. Only ever called after a real
    /// [`ToolContext::check_exec`] returned `Ok`.
    fn memoize_allow(&self, program: &str) {
        if let Some(cache) = &self.allow_cache {
            cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(program.to_string());
        }
    }

    /// Wire a per-run cancellation flag (FIX 2). When tripped, the next
    /// `pre_simple_cmd` terminates the run.
    #[must_use]
    pub(crate) fn with_cancel(mut self, cancel: Arc<AtomicBool>) -> Self {
        self.cancel = Some(cancel);
        self
    }

    /// Start the real tool instead of a platform locator stub: see
    /// `launcher_image`. The directory is host policy, never learned here.
    #[must_use]
    pub(crate) fn with_launcher_image_dir(mut self, dir: Option<std::path::PathBuf>) -> Self {
        self.launcher_image_dir = dir;
        self
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn with_broker(mut self, broker: Arc<crate::broker_runtime::WorkerBroker>) -> Self {
        self.broker = Some(broker);
        self
    }

    /// Whether the run has been cancelled. `false` when no flag is wired.
    fn is_cancelled(&self) -> bool {
        self.cancel
            .as_ref()
            .is_some_and(|c| c.load(Ordering::SeqCst))
    }

    /// Record a cancelled run's refusal as a structured denial and return the
    /// reason to hand back as a `Deny`. This is the fail-closed direction — it
    /// refuses, never permits — so the OCAP guarantee is preserved.
    fn cancelled(&self, kind: DenialKind, target: impl Into<String>) -> String {
        const REASON: &str = "run cancelled (timeout or interrupt)";
        self.record(kind, target, REASON);
        REASON.to_string()
    }

    /// Record a denial into the shared sink (a no-op if there is no sink).
    fn record(&self, kind: DenialKind, target: impl Into<String>, reason: impl Into<String>) {
        if let Some(sink) = &self.sink {
            // A poisoned mutex would only happen if a brush callback panicked
            // mid-record; recover the inner vec rather than poison-propagate so
            // a single bad record cannot lose the rest of the denial log.
            let mut guard = sink
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.push(Denial {
                kind,
                target: target.into(),
                reason: reason.into(),
            });
        }
    }
}

impl CaveatInterceptor {
    /// **The cancellation seam.** Fires once per command — builtin, function,
    /// and external alike — so a run can be stopped wherever it is, and returns
    /// a `Deny` that *terminates* the run rather than becoming an exit status an
    /// enclosing loop would shrug off (`brush_core::error::Error::is_terminating`).
    ///
    /// This is what bounds a PURE-BUILTIN runaway (`while true; do :; done`),
    /// which reaches neither the external-spawn funnel (`authorize_external_cmd`) nor the
    /// file-open one (`pre_open_file`) and so had no observation point at all.
    ///
    /// It makes **no capability decision**: admission stays in `authorize_external_cmd` /
    /// `pre_open_file`, which have the resolved program path and the canonicalized
    /// file path this hook does not. Uncancelled runs always `Allow` — the hot
    /// path is one relaxed atomic load, no allocation.
    fn check_cancelled(&self, name: &str) -> Result<(), brush_core::Error> {
        if self.is_cancelled() {
            return Err(cancelled_error(self.cancelled(DenialKind::Exec, name)));
        }
        Ok(())
    }

    /// Deny unless the effective `exec` caveat allows `program`.
    ///
    /// `program` is what brush is about to spawn: for `PATH`-resolved commands
    /// the resolved absolute path, and for path-separator commands the path as
    /// written (`/bin/rm`, `./x`). We hand that string to
    /// [`ToolContext::check_exec`], which allows it if the `exec` scope contains
    /// it verbatim OR contains its basename — so a bare-name grant (`["git"]`)
    /// matches the resolved `/usr/bin/git`, while `/bin/rm` is denied whenever
    /// neither `rm` nor `/bin/rm` is granted (the path-separator bypass stays
    /// closed at the funnel).
    ///
    /// Cancellation is checked before the memo even when a custom carried
    /// dispatch calls final authorization directly.
    fn check_exec(&self, program: &str, args: &[String]) -> Result<(), brush_core::Error> {
        self.check_cancelled(program)?;
        #[cfg(feature = "carried-coreutils")]
        let logical = crate::coreutils_dispatch::logical_carried_command(program, args);
        #[cfg(feature = "carried-coreutils")]
        let program = logical.as_deref().unwrap_or(program);
        #[cfg(not(feature = "carried-coreutils"))]
        let _ = args;
        if self.is_memoized_allow(program) {
            return Ok(());
        }
        match &self.cx {
            Some(cx) => match cx.check_exec(program) {
                Ok(()) => {
                    // Memoize only the affirmative decision; denials are
                    // recomputed and re-recorded every time (below), so the
                    // denial log is bit-for-bit what it was before B1.3.
                    self.memoize_allow(program);
                    Ok(())
                }
                Err(e) => {
                    let reason = e.to_string();
                    // Record the denial as a structured signal BEFORE returning.
                    self.record(DenialKind::Exec, program, &reason);
                    Err(exec_denied(program, reason))
                }
            },
            // Fail-closed default: no caveats means no authority.
            None => {
                let reason = "no effective caveats (default interceptor); exec denied".to_string();
                self.record(DenialKind::Exec, program, &reason);
                Err(exec_denied(program, reason))
            }
        }
    }

    /// The real tool to start in place of `params`' program, when that program is
    /// a platform locator stub and the exec grant already admits the real one.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn launcher_substitute<SE: ShellExtensions>(
        &self,
        params: &ExternalCmdParams<'_, SE>,
    ) -> Option<std::path::PathBuf> {
        let dir = self.launcher_image_dir.as_deref()?;
        let cx = self.cx.as_ref()?;
        let program = Path::new(params.command.program());
        if !program.is_absolute() {
            return None;
        }
        launcher_image(program, dir, agent_bridle_core::is_xcselect_stub, |image| {
            image
                .to_str()
                .is_some_and(|image| cx.check_exec(image).is_ok())
        })
    }

    /// Deny unless the effective `fs_read`/`fs_write` caveat allows `path`.
    ///
    /// `write` selects the axis. Both checks canonicalize first (realpath) and
    /// reject paths that escape the granted scope via `..` or a symlink — that
    /// logic is the shared one in `agent-bridle-core`, reused here, not copied.
    ///
    /// Checks cancellation before any special-path allowance: a redirect on a
    /// COMPOUND command (`while …; done > f`) is opened by the interpreter's
    /// redirect setup, outside any command dispatch, so `pre_simple_cmd` is not
    /// provably ahead of this hook. Checked before the /dev/null allowance below
    /// so cancellation wins outright. Fail-closed and cheap.
    fn check_open(&self, path: &Path, write: bool) -> Result<(), brush_core::Error> {
        if self.is_cancelled() {
            return Err(cancelled_error(
                self.cancelled(DenialKind::Open, path.to_string_lossy()),
            ));
        }
        // newt#969: the standard sinks are ALWAYS-permitted write targets.
        // `2>/dev/null` is the most common idiom in shell training data, and
        // writing to /dev/null|stdout|stderr is not a filesystem mutation in
        // any capability sense — no data persists, nothing is created. A
        // closed 3-item whitelist, not a general redirect grant.
        if write
            && matches!(
                path.to_str(),
                Some("/dev/null" | "/dev/stdout" | "/dev/stderr")
            )
        {
            return Ok(());
        }
        if is_private_descriptor_path(path) {
            let reason =
                "raw process descriptor paths are reserved for private control".to_string();
            self.record(DenialKind::Open, path.to_string_lossy(), &reason);
            return Err(permission_error(reason));
        }
        let Some(cx) = &self.cx else {
            let reason = "no effective caveats (default interceptor); open denied".to_string();
            self.record(DenialKind::Open, path.to_string_lossy(), &reason);
            return Err(permission_error(reason));
        };
        let result = if write {
            cx.check_path_write(path)
        } else {
            cx.check_path_read(path)
        };
        match result {
            Ok(()) => Ok(()),
            Err(e) => {
                let reason = e.to_string();
                self.record(DenialKind::Open, path.to_string_lossy(), &reason);
                Err(permission_error(reason))
            }
        }
    }
}

/// The real tool to start instead of `program`, when `program` is a platform
/// locator stub (Apple's `/usr/bin/git`, `python3`, ...): the same-named tool in
/// `dir`, the host's directory of real developer tools (on macOS, the `usr/bin`
/// of the selected developer directory). A relative `dir` gives no tool.
///
/// A stub only locates and re-execs the selected toolchain's tool, and inside the
/// kernel fence it often cannot: it needs a per-user cache, and sometimes
/// `xcodebuild`, that the fence may hide. Nothing here is a fixed path: the
/// stub is recognised by `is_launcher` (its Mach-O imports), the directory is
/// host policy, and the image must be a regular file that is neither the stub nor
/// another launcher. `permitted` is the exec grant, so a session that did not
/// admit the real tool keeps the stub and the ordinary denial, never a wider run.
#[cfg(any(target_os = "linux", target_os = "macos", all(test, unix)))]
fn launcher_image(
    program: &Path,
    dir: &Path,
    is_launcher: impl Fn(&Path) -> bool,
    permitted: impl Fn(&Path) -> bool,
) -> Option<std::path::PathBuf> {
    if !dir.is_absolute() {
        return None;
    }
    let real = program.canonicalize().ok()?;
    if !is_launcher(&real) {
        return None;
    }
    let image = dir.join(program.file_name()?).canonicalize().ok()?;
    (image != real && image.is_file() && !is_launcher(&image) && permitted(&image)).then_some(image)
}

fn permission_error(reason: String) -> brush_core::Error {
    std::io::Error::new(std::io::ErrorKind::PermissionDenied, reason).into()
}

/// A refused exec reads as a command that cannot execute, so Brush exits 126
/// and names the program, as it does for a non-executable file.
pub(crate) fn exec_denied(program: &str, reason: String) -> brush_core::Error {
    brush_core::ErrorKind::FailedToExecuteCommand(
        program.to_owned(),
        std::io::Error::new(std::io::ErrorKind::PermissionDenied, reason),
    )
    .into()
}

/// An open refused on an exec's behalf (its working directory, or a raw
/// descriptor path a carried utility would read) refuses that exec: exit 126,
/// naming the program. The `open` denial is already recorded. A terminating
/// error (cancellation) is returned unchanged.
pub(crate) fn open_refuses_exec(program: &str, error: brush_core::Error) -> brush_core::Error {
    match error.as_io_error() {
        Some(io) if !error.is_terminating() => exec_denied(program, io.to_string()),
        _ => error,
    }
}

fn cancelled_error(reason: String) -> brush_core::Error {
    brush_core::Error::from(std::io::Error::new(std::io::ErrorKind::Interrupted, reason))
        .into_terminating()
}

impl CmdExecFilter for CaveatInterceptor {
    async fn pre_external_cmd<'a, SE: ShellExtensions>(
        &self,
        params: ExternalCmdParams<'a, SE>,
    ) -> PreFilterResult<ExternalCmdParams<'a, SE>, brush_core::filter::ExternalCmdOutput> {
        let mut params = params;
        // Before the broker sees the command: it must describe the image that
        // will actually run. Admission of the final program still follows in
        // `authorize_external_cmd`.
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if let Some(image) = self.launcher_substitute(&params) {
            match crate::broker_runtime::rebuild_command(&params.command, image, None) {
                Ok(command) => params.command = command,
                Err(error) => {
                    return PreFilterResult::Return(Err(
                        permission_error(error.to_string()).into_terminating()
                    ));
                }
            }
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if let Some(broker) = &self.broker {
            if let Err(error) = broker.prepare(&mut params) {
                return PreFilterResult::Return(Err(
                    permission_error(error.to_string()).into_terminating()
                ));
            }
        }
        if let Some(profile) = &self.build_profile {
            profile.prepare(&mut params.command);
        }
        PreFilterResult::Continue(params)
    }

    fn spawn_setup(
        &self,
        command: &brush_core::filter::ExternalCommand,
    ) -> Option<brush_core::filter::SpawnSetup> {
        let profile = self.build_profile.as_ref()?;
        if profile.selected(command) && profile.verified(command) {
            return None;
        }

        let program = command.program().to_string_lossy().into_owned();
        #[cfg(feature = "carried-coreutils")]
        let logical = crate::coreutils_dispatch::logical_carried_command(
            &program,
            &command
                .args()
                .iter()
                .map(|s| s.to_string_lossy().into_owned())
                .collect::<Vec<_>>(),
        );
        #[cfg(not(feature = "carried-coreutils"))]
        let logical: Option<String> = None;
        let carried = logical.is_some();
        let name = logical.unwrap_or(program);
        let worker = profile.worker.clone();
        let policy = self.clone();
        Some(Box::new(move || {
            let refuse = |reason: String| {
                policy.record(DenialKind::Exec, name.as_str(), reason.as_str());
                exec_denied(&name, reason)
            };
            let (Some(worker), Some(cx)) = (worker, &policy.cx) else {
                return Err(refuse("missing authenticated worker authority".to_owned()));
            };
            worker
                .restrict_stage(cx, carried)
                .map_err(|err| refuse(err.to_string()))
        }))
    }

    /// A brokered command runs nothing until the broker has registered it, so it
    /// cannot exit, or become another program, before that. Linux registers
    /// through a pidfd instead, and Brush cannot suspend a start there.
    #[cfg(target_os = "macos")]
    fn start_suspended(&self, command: &brush_core::filter::ExternalCommand) -> bool {
        !command.delegated_fds().is_empty()
    }

    async fn external_cmd_spawned(
        &self,
        command: &brush_core::filter::ExternalCommand,
        pid: Option<u32>,
    ) -> Result<(), brush_core::Error> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if let Some(broker) = &self.broker {
            broker
                .spawned(command, pid)
                .map_err(|error| permission_error(error.to_string()).into_terminating())?;
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let _ = (command, pid);
        Ok(())
    }

    async fn pre_simple_cmd<'a, SE: ShellExtensions>(
        &self,
        params: SimpleCmdParams<'a, SE>,
    ) -> PreFilterResult<SimpleCmdParams<'a, SE>, SimpleCmdOutput> {
        match self.check_cancelled(params.command_name()) {
            Ok(()) => PreFilterResult::Continue(params),
            Err(error) => PreFilterResult::Return(Err(error)),
        }
    }

    async fn authorize_external_cmd<SE: ShellExtensions>(
        &self,
        params: &ExternalCmdParams<'_, SE>,
    ) -> Result<(), brush_core::Error> {
        // A transform can replace program, cwd, argv, and environment. Admit
        // this final launch state; original_command() and argv0 are metadata.
        self.check_cancelled(&params.original_command().to_string_lossy())?;
        // Only the carried protocol's fixed ASCII fields are inspected here.
        // Actual OsString arguments and the prepared environment are forwarded
        // unchanged by the launch path after authorization.
        let args: Vec<String> = params
            .command
            .args()
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        // A refusal names the program as `check_exec` does: a carried utility
        // by its logical name, not the host executable it re-execs.
        let name = || {
            let program = params.command.program().to_string_lossy();
            #[cfg(feature = "carried-coreutils")]
            if let Some(logical) =
                crate::coreutils_dispatch::logical_carried_command(&program, &args)
            {
                return logical;
            }
            program.into_owned()
        };
        let deny = |reason: &str| {
            let name = name();
            self.record(DenialKind::Exec, name.as_str(), reason);
            exec_denied(&name, reason.to_owned())
        };
        let cwd = params
            .command
            .current_dir()
            .filter(|cwd| cwd.is_absolute())
            .ok_or_else(|| {
                deny("final executable requires an explicit absolute working directory")
            })?;
        self.check_open(cwd, false)
            .map_err(|error| open_refuses_exec(&name(), error))?;
        if !params.command.env_clear() {
            return Err(deny(
                "final executable must not inherit the worker's ambient environment",
            ));
        }
        #[cfg(unix)]
        if !params.command.delegated_fds().is_empty() {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            {
                let broker = self.broker.as_ref().ok_or_else(|| {
                    deny("final executable must not receive delegated descriptors")
                })?;
                broker
                    .check_delegations(&params.command)
                    .map_err(|error| deny(&error.to_string()))?;
            }
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            return Err(deny(
                "final executable must not receive delegated descriptors",
            ));
        }
        let supplied = Path::new(params.command.program());
        let program = if supplied.is_absolute() {
            supplied.to_path_buf()
        } else if supplied.components().count() > 1 {
            cwd.join(supplied).components().collect()
        } else {
            return Err(deny(
                "final executable is unresolved; an explicit program path is required",
            ));
        };
        if self.git_commit_guard {
            // Delegations above have already been checked against this
            // invocation's prepared native commands. argv0 grants nothing.
            #[cfg(unix)]
            let prepared = !params.command.delegated_fds().is_empty();
            #[cfg(not(unix))]
            let prepared = false;
            crate::git_commit::check(&program, params.command.args(), prepared).map_err(deny)?;
        }
        if let Some(profile) = &self.build_profile {
            if profile.selected(&params.command) {
                if !profile.verified(&params.command) {
                    return Err(deny("build environment changed after preparation"));
                }
                if profile.direct(&program) {
                    // The host supplied this exception only for the admitted
                    // command. Never add it to the ordinary allow cache.
                    return Ok(());
                }
            }
        }
        let program = program
            .to_str()
            .ok_or_else(|| deny("executable path is not representable by the exec grant"))?;
        self.check_exec(program, &args)
    }
}

impl FileOpenFilter for CaveatInterceptor {
    fn pre_open_file<SE: ShellExtensions>(
        &self,
        params: FileOpenParams<'_, SE>,
    ) -> Result<(), brush_core::Error> {
        match params.access {
            FileOpenAccess::Read => self.check_open(params.path, false),
            FileOpenAccess::Write => self.check_open(params.path, true),
            FileOpenAccess::ReadWrite => {
                self.check_open(params.path, false)?;
                self.check_open(params.path, true)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_bridle_core::{Caveats, Gate, Scope, Tool, ToolResult};

    /// A launcher stub is replaced by the same-named real tool in the host's
    /// directory, only when every condition holds; anything else keeps the stub.
    #[cfg(unix)]
    #[test]
    fn launcher_image_replaces_only_a_recognised_stub_with_a_permitted_real_tool() {
        let root = std::env::temp_dir().join(format!("bridle-launcher-{}", std::process::id()));
        // A failed run leaves its tree behind, and a later run that gets the same
        // process id would trip over its files and links: start from nothing.
        let _ = std::fs::remove_dir_all(&root);
        let (stubs, real) = (root.join("stubs"), root.join("real"));
        std::fs::create_dir_all(&stubs).unwrap();
        std::fs::create_dir_all(&real).unwrap();
        let stub = stubs.join("git");
        std::fs::write(&stub, b"stub").unwrap();
        std::fs::write(real.join("git"), b"real").unwrap();
        std::fs::write(stubs.join("plain"), b"x").unwrap();
        std::fs::write(real.join("plain"), b"y").unwrap();
        let stub_real = stub.canonicalize().unwrap();
        let real_git = real.join("git").canonicalize().unwrap();
        let is_stub = |p: &Path| p == stub_real;
        let yes = |_: &Path| true;

        assert_eq!(
            launcher_image(&stub, &real, is_stub, yes),
            Some(real_git.clone())
        );
        // Not a launcher: left alone, whatever sits in the directory.
        assert_eq!(
            launcher_image(&stubs.join("plain"), &real, is_stub, yes),
            None
        );
        // No same-named tool in the directory.
        assert_eq!(
            launcher_image(&stub, &stubs.join("absent"), is_stub, yes),
            None
        );
        // The directory holds the stub itself, or another launcher: no loop.
        assert_eq!(launcher_image(&stub, &stubs, is_stub, yes), None);
        assert_eq!(launcher_image(&stub, &real, |_| true, yes), None);
        // The exec grant does not admit the real tool: keep the stub and its denial.
        assert_eq!(launcher_image(&stub, &real, is_stub, |_| false), None);
        // The admission is asked about the real image, not the stub.
        assert_eq!(
            launcher_image(&stub, &real, is_stub, |image| image == real_git),
            Some(real_git)
        );
        // A symlink to the stub under another name is still the stub, and runs the
        // same-named real tool: the multi-call stub would have forwarded by that
        // name too. With no such tool in the directory the stub is kept.
        std::fs::write(real.join("clang"), b"real clang").unwrap();
        let alias = stubs.join("clang");
        std::os::unix::fs::symlink(&stub, &alias).unwrap();
        assert_eq!(
            launcher_image(&alias, &real, is_stub, yes),
            Some(real.join("clang").canonicalize().unwrap())
        );
        std::fs::remove_file(real.join("clang")).unwrap();
        assert_eq!(launcher_image(&alias, &real, is_stub, yes), None);
        // A directory named like the tool is not a tool: the stub is kept.
        std::fs::create_dir_all(real.join("clang")).unwrap();
        assert_eq!(launcher_image(&alias, &real, is_stub, yes), None);
        // A path with no file name has no same-named tool.
        assert_eq!(
            launcher_image(Path::new("/"), &real, |p| p == Path::new("/"), yes),
            None
        );
        // The real directory's tool is a symlink: the substitute is the canonical
        // file it points at, not the link. The stub is a symlink to the same stub
        // so `is_stub` recognises it.
        std::fs::write(real.join("tool-1"), b"real tool").unwrap();
        std::os::unix::fs::symlink(real.join("tool-1"), real.join("tool")).unwrap();
        let tool_stub = stubs.join("tool");
        std::os::unix::fs::symlink(&stub, &tool_stub).unwrap();
        assert_eq!(
            launcher_image(&tool_stub, &real, is_stub, yes),
            Some(real.join("tool-1").canonicalize().unwrap())
        );
        // A relative directory is refused: it would resolve against the worker's
        // working directory, which the agent can often write. This one climbs
        // from the working directory to `real`, so without the refusal it would
        // give the substitute.
        let up: std::path::PathBuf = std::env::current_dir()
            .unwrap()
            .components()
            .skip(1)
            .map(|_| "..")
            .collect();
        let relative = up.join(real.canonicalize().unwrap().strip_prefix("/").unwrap());
        assert!(relative.is_relative());
        assert_eq!(launcher_image(&stub, &relative, is_stub, yes), None);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Mint a `ToolContext` the only legitimate way — through the gate — using a
    /// trivial tool with default (`top`) requirements so `effective == granted`.
    fn ctx(granted: Caveats) -> ToolContext {
        struct AnyTool;
        #[async_trait::async_trait]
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
                _cx: &ToolContext,
            ) -> ToolResult<serde_json::Value> {
                Ok(serde_json::Value::Null)
            }
        }
        Gate::new(0)
            .authorize(&AnyTool, &granted)
            .expect("authorize")
    }

    /// Build an interceptor with a fresh sink, returning both so a test can
    /// assert on what was recorded.
    fn interceptor_with_sink(granted: Caveats) -> (CaveatInterceptor, DenialSink) {
        let sink: DenialSink = Arc::new(Mutex::new(Vec::new()));
        let interceptor = CaveatInterceptor::new(ctx(granted), Arc::clone(&sink));
        (interceptor, sink)
    }

    /// Snapshot the sink's recorded denials.
    fn drain(sink: &DenialSink) -> Vec<Denial> {
        sink.lock().unwrap().clone()
    }

    #[test]
    fn default_is_fail_closed() {
        let interceptor = CaveatInterceptor::default();
        assert!(interceptor.check_exec("echo", &[]).is_err());
        assert!(interceptor.check_open(Path::new("/tmp"), false).is_err());
    }

    #[test]
    fn exec_allows_in_scope_denies_out_of_scope() {
        let (interceptor, sink) = interceptor_with_sink(Caveats {
            exec: Scope::only(["echo".to_string()]),
            ..Caveats::top()
        });
        assert!(matches!(interceptor.check_exec("echo", &[]), Ok(())));
        assert!(interceptor.check_exec("rm", &["-rf".to_string()]).is_err());
        // An Allow records nothing; only the Deny is in the sink.
        let recorded = drain(&sink);
        assert_eq!(
            recorded.len(),
            1,
            "exactly one denial expected: {recorded:?}"
        );
        assert_eq!(recorded[0].kind, DenialKind::Exec);
        assert_eq!(recorded[0].target, "rm");
        assert!(recorded[0].reason.contains("not within the granted"));
    }

    #[test]
    fn exec_denies_path_separator_spelled_command() {
        // The load-bearing case the hook exists for: `/bin/rm` is denied because
        // `/bin/rm` is not within `exec: Only{echo}` — the path-separator bypass
        // is closed, since the hook fires even for path-separator commands.
        let (interceptor, sink) = interceptor_with_sink(Caveats {
            exec: Scope::only(["echo".to_string()]),
            ..Caveats::top()
        });
        assert!(interceptor
            .check_exec("/bin/rm", &["-rf".to_string()])
            .is_err());
        // The denial records the path-separator program verbatim.
        let recorded = drain(&sink);
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].kind, DenialKind::Exec);
        assert_eq!(recorded[0].target, "/bin/rm");
    }

    #[test]
    fn allow_records_nothing_in_sink() {
        // A permitted exec must NOT leave a denial — this is what keeps a
        // permitted command that exits 126 on its own from being flagged.
        let (interceptor, sink) = interceptor_with_sink(Caveats {
            exec: Scope::only(["echo".to_string()]),
            ..Caveats::top()
        });
        assert!(matches!(interceptor.check_exec("echo", &[]), Ok(())));
        assert!(drain(&sink).is_empty(), "an Allow must record nothing");
    }

    #[test]
    fn dev_null_sinks_are_always_writable() {
        // newt#969: `cmd 2>/dev/null` must never be a capability denial — the
        // sinks are not mutations. Even with NO caveats (fail-closed default
        // interceptor), the three standard sinks stay writable; everything
        // else keeps failing closed.
        let i = CaveatInterceptor::default();
        assert!(matches!(i.check_open(Path::new("/dev/null"), true), Ok(())));
        assert!(matches!(
            i.check_open(Path::new("/dev/stdout"), true),
            Ok(())
        ));
        assert!(matches!(
            i.check_open(Path::new("/dev/stderr"), true),
            Ok(())
        ));
        // Not a general /dev grant, and reads are unaffected by the whitelist.
        assert!(i.check_open(Path::new("/dev/sda"), true).is_err());
        assert!(i.check_open(Path::new("/etc/passwd"), true).is_err());
    }

    #[test]
    fn raw_descriptor_namespaces_are_denied_even_with_ambient_fs() {
        let (interceptor, sink) = interceptor_with_sink(Caveats::top());
        for path in [
            "/dev/fd/0",
            "/dev/ignored/../fd/9",
            "/proc/self/fd/3",
            "/proc/thread-self/fd/4",
            "/proc/1234/fd/5",
        ] {
            assert!(
                interceptor.check_open(Path::new(path), false).is_err(),
                "{path} must not duplicate a private descriptor"
            );
        }
        assert_eq!(drain(&sink).len(), 5);
        assert!(matches!(
            interceptor.check_open(Path::new("/proc/self/status"), false),
            Ok(())
        ));
    }

    #[test]
    fn open_write_uses_fs_write_axis() {
        let dir = std::env::temp_dir();
        let (interceptor, _sink) = interceptor_with_sink(Caveats {
            fs_write: Scope::only([dir.to_string_lossy().into_owned()]),
            ..Caveats::top()
        });
        // A new file under the allowed dir: write allowed.
        assert!(matches!(
            interceptor.check_open(&dir.join("ab-interceptor-ok.txt"), true),
            Ok(())
        ));
        // Clearly outside the allowed dir: write denied.
        assert!(interceptor
            .check_open(Path::new("/etc/shadow"), true)
            .is_err());
    }

    #[test]
    fn open_denial_is_recorded_as_open_kind() {
        let dir = std::env::temp_dir();
        let (interceptor, sink) = interceptor_with_sink(Caveats {
            fs_write: Scope::only([dir.to_string_lossy().into_owned()]),
            ..Caveats::top()
        });
        let _ = interceptor.check_open(Path::new("/etc/shadow"), true);
        let recorded = drain(&sink);
        assert_eq!(recorded.len(), 1, "one open denial expected: {recorded:?}");
        assert_eq!(recorded[0].kind, DenialKind::Open);
        assert_eq!(recorded[0].target, "/etc/shadow");
    }

    // ---- B1.3: the per-invocation allow memo -------------------------------

    /// The memo must not change any decision: repeated admissions return the
    /// same answer the uncached path computes, for both axes.
    #[test]
    fn memo_never_changes_a_decision() {
        let (interceptor, _sink) = interceptor_with_sink(Caveats {
            exec: Scope::only(["echo".to_string()]),
            ..Caveats::top()
        });
        for _ in 0..5 {
            assert!(matches!(interceptor.check_exec("echo", &[]), Ok(())));
            assert!(interceptor.check_exec("rm", &[]).is_err());
        }
    }

    /// Denials are NEVER memoized: each one is recomputed and re-recorded, so
    /// the denial log is exactly what it was before B1.3 (five attempts on the
    /// same out-of-scope program still yield five records).
    #[test]
    fn denials_are_recorded_every_time_not_memoized() {
        let (interceptor, sink) = interceptor_with_sink(Caveats {
            exec: Scope::only(["echo".to_string()]),
            ..Caveats::top()
        });
        for _ in 0..5 {
            let _ = interceptor.check_exec("rm", &[]);
        }
        let recorded = drain(&sink);
        assert_eq!(
            recorded.len(),
            5,
            "every denial must still be recorded: {recorded:?}"
        );
        assert!(recorded.iter().all(|d| d.kind == DenialKind::Exec));
    }

    /// An `Allow` memoized under one invocation's caveats MUST NOT be visible to
    /// another invocation with different caveats. This is the security invariant:
    /// the cache is minted inside `new` alongside the `cx`, so two interceptors
    /// never share one — `echo` allowed over here stays denied over there.
    #[test]
    fn memo_does_not_bleed_across_invocations_with_different_caveats() {
        let (permissive, _s1) = interceptor_with_sink(Caveats {
            exec: Scope::only(["echo".to_string()]),
            ..Caveats::top()
        });
        // Warm the permissive interceptor's memo.
        assert!(matches!(permissive.check_exec("echo", &[]), Ok(())));

        // A DIFFERENT invocation, whose caveats do not grant `echo`.
        let (restrictive, sink) = interceptor_with_sink(Caveats {
            exec: Scope::only(["ls".to_string()]),
            ..Caveats::top()
        });
        assert!(
            restrictive.check_exec("echo", &[]).is_err(),
            "a memoized Allow must never cross into an invocation with different caveats"
        );
        assert_eq!(drain(&sink).len(), 1, "and the denial is recorded");
    }

    /// brush clones the interceptor per pipeline stage; the clones must share the
    /// one memo (that is the whole point — otherwise each stage re-pays the
    /// admission). Sharing within ONE invocation is correct: same `cx`.
    #[test]
    fn clones_share_one_memo_within_an_invocation() {
        let (interceptor, _sink) = interceptor_with_sink(Caveats {
            exec: Scope::only(["echo".to_string()]),
            ..Caveats::top()
        });
        assert!(matches!(interceptor.check_exec("echo", &[]), Ok(())));
        let clone = interceptor.clone();
        assert!(
            clone.is_memoized_allow("echo"),
            "a clone must see the memo its sibling warmed"
        );
        assert!(matches!(clone.check_exec("echo", &[]), Ok(())));
    }

    /// The fail-closed default keeps no memo and still denies everything.
    #[test]
    fn default_interceptor_memoizes_nothing() {
        let interceptor = CaveatInterceptor::default();
        for _ in 0..3 {
            assert!(interceptor.check_exec("echo", &[]).is_err());
        }
        assert!(!interceptor.is_memoized_allow("echo"));
    }

    /// **The cancellation-ordering guard.** A program already memoized as
    /// allowed must not outlive a cancellation, including custom dispatch that
    /// enters final authorization directly.
    #[test]
    fn memoized_allow_does_not_outlive_cancellation() {
        let cancel = Arc::new(AtomicBool::new(false));
        let sink: DenialSink = Arc::new(Mutex::new(Vec::new()));
        let interceptor = CaveatInterceptor::new(ctx(Caveats::top()), Arc::clone(&sink))
            .with_cancel(Arc::clone(&cancel));

        // Warm the memo: `/bin/echo` is now a memoized Allow.
        assert!(matches!(interceptor.check_exec("/bin/echo", &[]), Ok(())));
        assert!(interceptor.is_memoized_allow("/bin/echo"));

        // Trip cancellation; even direct final admission must terminate before
        // consulting a previously warmed allow memo.
        cancel.store(true, Ordering::SeqCst);
        assert!(
            interceptor
                .check_exec("/bin/echo", &[])
                .unwrap_err()
                .is_terminating(),
            "a cancelled run must terminate even for a memoized-Allow program"
        );

        // The cancellation is recorded as a structured exec denial — the memo
        // did not swallow the telemetry either.
        let recorded = drain(&sink);
        assert_eq!(recorded.len(), 1, "one cancellation denial: {recorded:?}");
        assert_eq!(recorded[0].kind, DenialKind::Exec);
    }

    /// An uncancelled run's `pre_simple_cmd` makes no capability decision: it
    /// allows everything, leaving admission to `authorize_external_cmd`/`pre_open_file`.
    #[test]
    fn simple_command_allows_when_not_cancelled() {
        let (interceptor, sink) = interceptor_with_sink(Caveats::default());
        assert!(matches!(interceptor.check_cancelled("rm"), Ok(())));
        assert!(drain(&sink).is_empty(), "an Allow records no denial");
    }

    /// A resolved Git invocation needs the native broker for a commit.
    /// A single recovery argument is different from a message with the same text.
    #[tokio::test]
    async fn git_recovery_is_classified_from_final_arguments() {
        let shell = policy_test_shell().await;
        let cwd = std::env::temp_dir().canonicalize().unwrap();
        let (policy, sink) = interceptor_with_sink(Caveats::top());
        let policy = policy.with_git_commit_guard(true);
        let check = |args: &[&str]| {
            let mut command = brush_core::filter::ExternalCommand::new(cwd.join("git"));
            command.set_current_dir(&cwd).clear_env().args_extend(args);
            ExternalCmdParams::with_original_command(&shell, "git", command)
        };
        for args in [
            &["status"][..],
            &["rebase", "--abort"],
            &["merge", "--quit"],
            &["rebase", "--show-current-patch"],
        ] {
            assert!(
                policy.authorize_external_cmd(&check(args)).await.is_ok(),
                "{args:?}"
            );
        }
        assert!(drain(&sink).is_empty());
        for args in [
            &["merge", "-m", "--abort", "topic"][..],
            &["commit", "-m", "resolved"],
            &["rebase", "--continue"],
        ] {
            assert!(
                policy.authorize_external_cmd(&check(args)).await.is_err(),
                "{args:?}"
            );
        }
        assert_eq!(drain(&sink).len(), 3);
    }

    /// Newt #3778. Approving a build must not approve an unrelated
    /// executable, an interpreter redirect, or a changed child environment.
    #[cfg(unix)]
    #[tokio::test]
    async fn build_uses_frozen_pins_only_at_the_authorized_spawn() {
        use brush_core::filter::{ExternalCommand, FileOpenAccess, FileOpenParams};
        let shell = policy_test_shell().await;
        let cwd = std::env::temp_dir().canonicalize().unwrap();
        let tool = std::env::current_exe().unwrap();
        let ordinary = Caveats {
            fs_write: Scope::none(),
            exec: Scope::none(),
            ..Caveats::top()
        };
        let profile = crate::BuildProfile::new(
            ordinary.clone(),
            [tool.clone()],
            [
                ("PATH".into(), "/usr/bin".into()),
                ("CARGO_NET_OFFLINE".into(), "true".into()),
                ("RUSTC_WRAPPER".into(), String::new()),
            ]
            .into(),
            &[],
        )
        .unwrap();
        let (policy, _sink) = interceptor_with_sink(ordinary);
        let policy = policy.with_build_profile(Some(profile));
        let mut command = ExternalCommand::new(&tool);
        command
            .set_current_dir(&cwd)
            .clear_env()
            .env("CARGO_NET_OFFLINE", "false")
            .env("RUSTC_WRAPPER", "changed")
            .env("RUST_LOG", "debug")
            .env("PATH", "changed");
        let params = ExternalCmdParams::new(&shell, command);
        let PreFilterResult::Continue(mut prepared) = policy.pre_external_cmd(params).await else {
            panic!("expected a prepared build")
        };
        policy.authorize_external_cmd(&prepared).await.unwrap();
        assert!(prepared
            .command
            .envs()
            .iter()
            .any(|(k, v)| k == "RUSTC_WRAPPER" && v.is_empty()));
        assert!(prepared
            .command
            .envs()
            .iter()
            .any(|(k, v)| k == "CARGO_NET_OFFLINE" && v == "true"));
        assert!(prepared
            .command
            .envs()
            .iter()
            .any(|(k, v)| k == "RUST_LOG" && v == "debug"));
        assert!(prepared
            .command
            .envs()
            .iter()
            .any(|(k, v)| k == "PATH" && v == "/usr/bin"));
        prepared.command.env("CARGO_NET_OFFLINE", "false");
        assert!(policy.authorize_external_cmd(&prepared).await.is_err());
        let mut other = ExternalCommand::new(cwd.join("other"));
        other.set_current_dir(&cwd).clear_env();
        assert!(policy
            .authorize_external_cmd(&ExternalCmdParams::new(&shell, other))
            .await
            .is_err());
        let dst = cwd.join("ordinary-only");
        assert!(policy
            .pre_open_file(FileOpenParams::new(
                &shell,
                &dst,
                &dst,
                FileOpenAccess::Write
            ))
            .is_err());
    }

    async fn policy_test_shell() -> brush_core::Shell {
        brush_core::Shell::builder()
            .do_not_inherit_env(true)
            .profile(brush_core::ProfileLoadBehavior::Skip)
            .rc(brush_core::RcLoadBehavior::Skip)
            .build()
            .await
            .expect("isolated shell")
    }

    #[tokio::test]
    async fn final_authorization_checks_final_program_and_cwd_not_source_or_argv0() {
        let shell = policy_test_shell().await;
        let cwd = std::env::temp_dir()
            .canonicalize()
            .expect("temporary directory");
        let allowed = cwd.join("allowed-program");
        let (policy, sink) = interceptor_with_sink(Caveats {
            exec: Scope::only([allowed.to_string_lossy().into_owned()]),
            fs_read: Scope::only([cwd.to_string_lossy().into_owned()]),
            ..Caveats::top()
        });
        let prepared = |program: &Path, cwd: &Path| {
            let mut command = brush_core::filter::ExternalCommand::new(program);
            command.set_current_dir(cwd);
            command.clear_env();
            command.set_argv0("allowed-program");
            ExternalCmdParams::with_original_command(&shell, "allowed-program", command)
        };
        assert!(policy
            .authorize_external_cmd(&prepared(&allowed, &cwd))
            .await
            .is_ok());
        assert!(
            policy
                .authorize_external_cmd(&prepared(Path::new("./allowed-program"), &cwd))
                .await
                .is_ok(),
            "separator-relative commands resolve against final cwd"
        );
        assert!(
            policy
                .authorize_external_cmd(&prepared(&cwd.join("denied-program"), &cwd))
                .await
                .is_err(),
            "an allowed original spelling and argv0 are not exec authority"
        );
        let outside = cwd.parent().expect("temporary directory has a parent");
        assert!(
            policy
                .authorize_external_cmd(&prepared(&allowed, outside))
                .await
                .is_err(),
            "final cwd must pass the existing fs read policy"
        );
        assert!(
            policy
                .authorize_external_cmd(&prepared(Path::new("allowed-program"), &cwd))
                .await
                .is_err(),
            "do not silently redo PATH resolution after final filters"
        );
        assert_eq!(drain(&sink).len(), 3);
    }

    #[tokio::test]
    async fn final_authorization_rejects_implicit_launch_state() {
        let shell = policy_test_shell().await;
        let cwd = std::env::temp_dir()
            .canonicalize()
            .expect("temporary directory");
        let program = cwd.join("fixture-program");
        let (policy, sink) = interceptor_with_sink(Caveats::top());
        let mut command = brush_core::filter::ExternalCommand::new(&program);
        command.clear_env();
        let params = ExternalCmdParams::new(&shell, command);
        assert!(policy
            .authorize_external_cmd(&params)
            .await
            .unwrap_err()
            .to_string()
            .contains("absolute working directory"));
        let mut command = brush_core::filter::ExternalCommand::new(&program);
        command.set_current_dir(cwd);
        let params = ExternalCmdParams::new(&shell, command);
        assert!(policy
            .authorize_external_cmd(&params)
            .await
            .unwrap_err()
            .to_string()
            .contains("ambient environment"));
        assert_eq!(drain(&sink).len(), 2);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn final_authorization_refuses_delegated_descriptors() {
        let shell = policy_test_shell().await;
        let cwd = std::env::temp_dir()
            .canonicalize()
            .expect("temporary directory");
        let (policy, sink) = interceptor_with_sink(Caveats::top());
        let mut command = brush_core::filter::ExternalCommand::new(cwd.join("fixture-program"));
        command.clear_env();
        command.set_current_dir(&cwd);
        let null = std::fs::File::open("/dev/null").expect("open /dev/null");
        command
            .delegate_fd(brush_core::filter::DelegatedFd::new(3, null.into()).expect("delegation"))
            .expect("delegate");
        let params = ExternalCmdParams::new(&shell, command);
        let error = policy.authorize_external_cmd(&params).await.unwrap_err();
        assert!(
            error.to_string().contains("delegated descriptors"),
            "{error}"
        );
        assert_eq!(drain(&sink).len(), 1);
    }

    /// A working directory outside `fs_read` refuses the exec as a command
    /// that cannot execute (exit 126, naming the program), with the one `open`
    /// denial recorded. Cancellation stays terminating.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_unreadable_working_directory_refuses_the_exec_with_126() {
        let shell = policy_test_shell().await;
        let cwd = std::env::temp_dir()
            .canonicalize()
            .expect("temporary directory");
        let (policy, sink) = interceptor_with_sink(Caveats {
            fs_read: Scope::none(),
            ..Caveats::top()
        });
        let mut command = brush_core::filter::ExternalCommand::new(cwd.join("fixture-program"));
        command.clear_env();
        command.set_current_dir(&cwd);
        let params = ExternalCmdParams::new(&shell, command);
        let error = policy.authorize_external_cmd(&params).await.unwrap_err();
        assert!(
            matches!(
                error.kind(),
                brush_core::ErrorKind::FailedToExecuteCommand(program, _)
                    if program.ends_with("fixture-program")
            ),
            "{error}"
        );
        let recorded = drain(&sink);
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].kind, DenialKind::Open);
        let cancelled = open_refuses_exec("cat", cancelled_error("cancelled".to_string()));
        assert!(cancelled.is_terminating(), "{cancelled}");
    }

    /// A carried utility refused before exec admission is named as
    /// `check_exec` names it: the utility, not the host executable it
    /// re-execs. That holds for an unreadable working directory (an `open`
    /// denial) and for an inherited environment (an `exec` denial).
    #[cfg(feature = "carried-coreutils")]
    #[tokio::test]
    async fn a_carried_utility_refused_before_admission_is_named_logically() {
        use crate::coreutils_dispatch::{
            install_default_providers, DISPATCH_FLAG, LIVE_PARENT_FLAG,
        };
        install_default_providers();
        let shell = policy_test_shell().await;
        let readable = std::env::temp_dir()
            .canonicalize()
            .expect("temporary directory");
        let outside = readable.parent().expect("temporary directory has a parent");
        let (policy, sink) = interceptor_with_sink(Caveats {
            fs_read: Scope::only([readable.to_string_lossy().into_owned()]),
            ..Caveats::top()
        });
        // The carried shim's re-exec of this executable for `cat /dev/null`.
        let carried = |cwd: &Path, clear_env: bool| {
            let program = std::env::current_exe().expect("test executable");
            let mut command = brush_core::filter::ExternalCommand::new(program);
            command.args_extend([DISPATCH_FLAG, "cat", LIVE_PARENT_FLAG, "/dev/null"]);
            command.set_current_dir(cwd);
            if clear_env {
                command.clear_env();
            }
            ExternalCmdParams::with_original_command(&shell, "cat", command)
        };
        let names_cat = |error: &brush_core::Error| {
            matches!(
                error.kind(),
                brush_core::ErrorKind::FailedToExecuteCommand(program, _) if program == "cat"
            )
        };

        let error = policy
            .authorize_external_cmd(&carried(outside, true))
            .await
            .unwrap_err();
        assert!(names_cat(&error), "{error}");
        let recorded = drain(&sink);
        assert_eq!(recorded.len(), 1, "{recorded:?}");
        assert_eq!(recorded[0].kind, DenialKind::Open);
        assert_eq!(recorded[0].target, outside.to_string_lossy());

        let error = policy
            .authorize_external_cmd(&carried(&readable, false))
            .await
            .unwrap_err();
        assert!(names_cat(&error), "{error}");
        let recorded = drain(&sink);
        assert_eq!(recorded.len(), 2, "{recorded:?}");
        assert_eq!(recorded[1].kind, DenialKind::Exec);
        assert_eq!(recorded[1].target, "cat");
    }

    #[tokio::test]
    async fn file_filter_read_write_requires_both_capability_axes() {
        let shell = policy_test_shell().await;
        let path = std::env::temp_dir()
            .canonicalize()
            .expect("temporary directory")
            .join("read-write-filter-fixture");
        for (read, write) in [(Scope::All, Scope::none()), (Scope::none(), Scope::All)] {
            let (policy, _) = interceptor_with_sink(Caveats {
                fs_read: read,
                fs_write: write,
                ..Caveats::top()
            });
            assert!(policy
                .pre_open_file(FileOpenParams::new(
                    &shell,
                    &path,
                    &path,
                    FileOpenAccess::ReadWrite,
                ))
                .is_err());
        }
        let (policy, _) = interceptor_with_sink(Caveats::top());
        assert!(policy
            .pre_open_file(FileOpenParams::new(
                &shell,
                &path,
                &path,
                FileOpenAccess::ReadWrite,
            ))
            .is_ok());
    }

    #[test]
    fn clones_share_one_sink() {
        // brush clones the interceptor; every clone must write to the same sink
        // (that is why the sink is Arc-shared). Two denials via two clones
        // appear in the one shared log.
        let (interceptor, sink) = interceptor_with_sink(Caveats {
            exec: Scope::only(["echo".to_string()]),
            ..Caveats::top()
        });
        let clone = interceptor.clone();
        let _ = interceptor.check_exec("rm", &[]);
        let _ = clone.check_exec("curl", &[]);
        let recorded = drain(&sink);
        assert_eq!(
            recorded.len(),
            2,
            "both clones' denials must land: {recorded:?}"
        );
        let targets: Vec<&str> = recorded.iter().map(|d| d.target.as_str()).collect();
        assert!(targets.contains(&"rm"));
        assert!(targets.contains(&"curl"));
    }
}
