//! Real-spawn reality-check for the carried **brush engine** (agent-bridle#20).
//!
//! Proves the engine's whole thesis: it runs a **dynamic construct the
//! safe-subset engine refuses** (`$(...)`) inside its dedicated worker, AND —
//! unlike the sandbox-host engine, which refuses a restricted `exec` grant — it
//! **confines** a restricted `exec` grant there via the static command and file-open filters,
//! denying an out-of-scope command (structured `denied:true`) while it never
//! runs.
//!
//! This is a harnessless, same-image test executable. Its `main` handles private
//! dispatch before running cases, so production builds do not ship a public
//! full-authority helper merely to make re-exec integration tests possible.
#![cfg(feature = "brush")]
#![cfg_attr(
    not(any(target_os = "linux", target_os = "macos")),
    allow(dead_code, unused_imports)
)]

use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use agent_bridle_core::{Caveats, Gate, Scope, Tool, ToolContext};
use agent_bridle_tool_shell::{
    BrushShellTool, ShellInvocationId, ShellOutputObserver, ShellOutputStream,
};

#[cfg(unix)]
#[path = "support/posix_discovery.rs"]
mod posix_discovery;

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "support/broker_round_trip.rs"]
mod broker_round_trip;

#[cfg(target_os = "macos")]
#[path = "support/mach_handoff.rs"]
mod mach_handoff;

fn tool() -> BrushShellTool {
    BrushShellTool::new()
}

fn selected(name: &str) -> bool {
    let filters: Vec<String> = std::env::args()
        .skip(1)
        .filter(|arg| !arg.starts_with('-'))
        .collect();
    filters.is_empty() || filters.iter().any(|filter| name.contains(filter))
}

/// Decode the framed brush-worker terminal response from raw worker stdout.
///
/// The worker emits an 18-byte header (`ABES` magic, version, frame kind,
/// little-endian sequence, little-endian payload length) followed by the JSON
/// payload. Both authentication refusals exercised here are a single TERMINAL
/// frame (kind 5) at sequence 0 carrying the structured `WorkerResponse`.
fn decode_worker_terminal(stdout: &[u8]) -> serde_json::Value {
    const HEADER_LEN: usize = 18;
    assert!(
        stdout.len() >= HEADER_LEN,
        "worker stdout must hold at least one frame header: {stdout:?}"
    );
    assert_eq!(&stdout[..4], b"ABES", "frame magic: {stdout:?}");
    assert_eq!(
        stdout[5], 5,
        "a refusal is a single TERMINAL frame: {stdout:?}"
    );
    let len = u32::from_le_bytes(stdout[14..18].try_into().expect("length field")) as usize;
    let payload = &stdout[HEADER_LEN..HEADER_LEN + len];
    serde_json::from_slice(payload).expect("structured worker terminal response")
}

fn run_case(name: &str, case: impl FnOnce()) {
    if selected(name) {
        eprintln!("test {name} ...");
        case();
        eprintln!("test {name} ... ok");
    }
}

fn run_async_case<F>(runtime: &tokio::runtime::Runtime, name: &str, case: impl FnOnce() -> F)
where
    F: Future<Output = ()>,
{
    if selected(name) {
        eprintln!("test {name} ...");
        runtime.block_on(case());
        eprintln!("test {name} ... ok");
    }
}

fn main() {
    // This must be the first branch: worker mode must never initialize the
    // test runner or any ambient-authority fixture.
    if let Some(code) = agent_bridle_tool_shell::maybe_dispatch() {
        std::process::exit(code);
    }
    #[cfg(target_os = "macos")]
    if mach_handoff::fixture() {
        return;
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--broker-reply-fixture"))
    {
        broker_round_trip::helper();
        return;
    }
    run_platform();
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn run_platform() {
    #[cfg(target_os = "macos")]
    run_case("mach_receipt_imports", mach_handoff::imports);
    #[cfg(target_os = "macos")]
    run_case("mach_receipt_git_hooks", mach_handoff::git_hooks);
    #[cfg(target_os = "macos")]
    run_case("mach_receipt_restart", mach_handoff::restart);
    #[cfg(target_os = "macos")]
    run_case("mach_receipt_unavailable", mach_handoff::unavailable);
    let runtime = tokio::runtime::Runtime::new().expect("test runtime");
    run_async_case(
        &runtime,
        "broker_prepares_registers_and_replies",
        broker_round_trip::exercise,
    );
    run_async_case(
        &runtime,
        "fast_exiting_command_reports_its_exit_code",
        broker_round_trip::fast_exiting_command_reports_its_exit_code,
    );
    #[cfg(target_os = "macos")]
    run_async_case(
        &runtime,
        "timeout_kills_a_suspended_command",
        broker_round_trip::timeout_kills_a_suspended_command,
    );
    #[cfg(target_os = "macos")]
    run_async_case(
        &runtime,
        "sh_launcher_requires_its_expected_image",
        broker_round_trip::sh_launcher_requires_its_expected_image,
    );
    #[cfg(all(target_os = "linux", feature = "linux-landlock"))]
    run_async_case(
        &runtime,
        "read_only_resources_declared",
        broker_round_trip::read_only_resources_declared,
    );
    run_async_case(&runtime, "posix_command_discovery", || async {
        posix_discovery::exercise(&tool()).await;
    });
    run_async_case(
        &runtime,
        "confined_bash_entry_point",
        confined_bash_entry_point,
    );
    run_async_case(
        &runtime,
        "posix_discovery_does_not_authorize_execution",
        posix_discovery_does_not_authorize_execution,
    );
    run_async_case(
        &runtime,
        "posix_discovery_preserves_line_numbers",
        posix_discovery_preserves_line_numbers,
    );
    run_async_case(
        &runtime,
        "posix_discovery_preserves_error_line_numbers",
        posix_discovery_preserves_error_line_numbers,
    );
    #[cfg(not(feature = "carried-coreutils"))]
    run_async_case(
        &runtime,
        "brush_worker_dispatch_does_not_require_carried_coreutils",
        brush_worker_dispatch_does_not_require_carried_coreutils,
    );
    run_case(
        "direct_worker_dispatch_cannot_mint_its_own_authority",
        direct_worker_dispatch_cannot_mint_its_own_authority,
    );
    #[cfg(unix)]
    run_case(
        "different_image_socket_parent_cannot_answer_worker_challenge",
        different_image_socket_parent_cannot_answer_worker_challenge,
    );
    run_async_case(
        &runtime,
        "output_observer_matches_the_brush_envelope",
        output_observer_matches_the_brush_envelope,
    );
    run_async_case(
        &runtime,
        "real_worker_delivers_line_one_before_the_command_can_exit",
        real_worker_delivers_line_one_before_the_command_can_exit,
    );
    #[cfg(unix)]
    run_async_case(
        &runtime,
        "stderr_observer_and_brush_envelope_apply_the_output_cap",
        stderr_observer_and_brush_envelope_apply_the_output_cap,
    );
    #[cfg(unix)]
    run_async_case(
        &runtime,
        "brush_loader_hook_env_vars_are_fenced_out",
        brush_loader_hook_env_vars_are_fenced_out,
    );
    #[cfg(unix)]
    run_async_case(
        &runtime,
        "brush_honors_timeout_secs",
        brush_honors_timeout_secs,
    );
    run_async_case(
        &runtime,
        "full_access_runs_dynamic_construct_and_captures",
        full_access_runs_dynamic_construct_and_captures,
    );
    run_async_case(
        &runtime,
        "static_words_match_real_brush_argv",
        static_words_match_real_brush_argv,
    );
    #[cfg(unix)]
    run_async_case(
        &runtime,
        "delimiter_quotes_keep_the_plain_word_boundary",
        delimiter_quotes_keep_the_plain_word_boundary,
    );
    #[cfg(unix)]
    run_async_case(
        &runtime,
        "heredoc_projection_matches_real_brush",
        heredoc_projection_matches_real_brush,
    );
    #[cfg(unix)]
    run_async_case(
        &runtime,
        "quoted_braces_in_a_default_value_remain_literal",
        quoted_braces_in_a_default_value_remain_literal,
    );
    #[cfg(unix)]
    run_async_case(
        &runtime,
        "brace_reassembly_is_refused_before_brush_runs_it",
        brace_reassembly_is_refused_before_brush_runs_it,
    );
    #[cfg(unix)]
    run_async_case(
        &runtime,
        "nested_operand_expansion_runs_in_real_brush",
        nested_operand_expansion_runs_in_real_brush,
    );
    #[cfg(unix)]
    run_async_case(
        &runtime,
        "assignment_index_inspection_survives_worker_updates",
        assignment_index_inspection_survives_worker_updates,
    );
    run_async_case(
        &runtime,
        "literal_shell_words_match_real_brush_argv",
        literal_shell_words_match_real_brush_argv,
    );
    #[cfg(unix)]
    run_async_case(
        &runtime,
        "xtrace_ps4_cannot_hide_an_uninspected_command",
        xtrace_ps4_cannot_hide_an_uninspected_command,
    );
    run_async_case(
        &runtime,
        "restricted_exec_denies_out_of_scope_command_in_worker",
        restricted_exec_denies_out_of_scope_command_in_worker,
    );
    #[cfg(feature = "carried-coreutils")]
    run_async_case(
        &runtime,
        "restricted_exec_refuses_a_carried_utility_in_worker",
        restricted_exec_refuses_a_carried_utility_in_worker,
    );
    #[cfg(feature = "carried-coreutils")]
    run_async_case(
        &runtime,
        "restricted_descriptor_argument_refuses_a_carried_utility_in_worker",
        restricted_descriptor_argument_refuses_a_carried_utility_in_worker,
    );
    #[cfg(all(target_os = "linux", feature = "linux-landlock"))]
    run_async_case(
        &runtime,
        "restricted_fs_write_denies_a_redirect_in_worker",
        restricted_fs_write_denies_a_redirect_in_worker,
    );
    #[cfg(all(
        target_os = "linux",
        feature = "linux-landlock",
        feature = "carried-coreutils"
    ))]
    run_async_case(
        &runtime,
        "restricted_cwd_refuses_a_carried_utility_by_name_in_worker",
        restricted_cwd_refuses_a_carried_utility_by_name_in_worker,
    );
    // The Brush production path installs the DenyDirect seccomp egress floor via
    // core's ConfinedCommand `Sandbox::apply` (same seam the safe-subset engine
    // uses). Only meaningful with the Landlock backend + a python3 probe.
    #[cfg(all(target_os = "linux", feature = "linux-landlock"))]
    run_async_case(
        &runtime,
        "brush_deny_direct_denies_a_childs_socket",
        brush_deny_direct_denies_a_childs_socket,
    );
    #[cfg(all(target_os = "linux", feature = "linux-landlock"))]
    run_async_case(
        &runtime,
        "private_build_worker_runs_as_its_namespaces_payload",
        private_build_worker_runs_as_its_namespaces_payload,
    );
    #[cfg(all(target_os = "linux", feature = "linux-landlock"))]
    run_async_case(
        &runtime,
        "fs_restricted_command_runs_under_landlock",
        fs_restricted_command_runs_under_landlock,
    );
    // agent-bridle#416 round-3 / newt#2673 regression: the trusted-worker
    // control channel is now an audited stdio shape (ADR 0015 E7), so a
    // `net: none` BrushShellTool spawn resolves a real bound instead of
    // `Unknown` and admits. (A host-allowlist config stays out of scope —
    // see the test's own doc comment.)
    #[cfg(all(target_os = "macos", feature = "macos-seatbelt"))]
    run_async_case(
        &runtime,
        "trusted_worker_net_none_runs_after_worker_control_audit",
        trusted_worker_net_none_runs_after_worker_control_audit,
    );
    run_async_case(
        &runtime,
        "command_substitution_keeps_inner_exec_independently_gated",
        command_substitution_keeps_inner_exec_independently_gated,
    );
    run_async_case(
        &runtime,
        "restricted_exec_allows_in_scope_command",
        restricted_exec_allows_in_scope_command,
    );
    #[cfg(not(any(
        feature = "linux-landlock",
        feature = "macos-seatbelt",
        feature = "windows-appcontainer"
    )))]
    run_async_case(
        &runtime,
        "restricted_filesystem_without_l3_refuses_before_execution",
        restricted_filesystem_without_l3_refuses_before_execution,
    );
    run_async_case(
        &runtime,
        "env_seam_delivers_caller_vars_to_the_shell",
        env_seam_delivers_caller_vars_to_the_shell,
    );
    #[cfg(unix)]
    run_async_case(
        &runtime,
        "confined_stdin_reader_gets_eof_not_the_operator_terminal",
        confined_stdin_reader_gets_eof_not_the_operator_terminal,
    );
    #[cfg(unix)]
    run_async_case(
        &runtime,
        "confined_run_is_bounded_by_the_wall_clock_ceiling",
        confined_run_is_bounded_by_the_wall_clock_ceiling,
    );
    #[cfg(unix)]
    run_async_case(
        &runtime,
        "timeout_kills_worker_descendants",
        timeout_kills_worker_descendants,
    );
    #[cfg(unix)]
    run_async_case(
        &runtime,
        "a_background_descendant_cannot_hang_or_falsify_normal_completion",
        a_background_descendant_cannot_hang_or_falsify_normal_completion,
    );
    run_async_case(
        &runtime,
        "env_seam_delivers_home_for_tilde_class_tooling",
        env_seam_delivers_home_for_tilde_class_tooling,
    );
    run_async_case(
        &runtime,
        "env_seam_vars_reach_a_real_spawned_childs_environment",
        env_seam_vars_reach_a_real_spawned_childs_environment,
    );
    run_async_case(
        &runtime,
        "a_child_gets_the_seeded_path_and_the_seam_but_no_ambient_variable",
        a_child_gets_the_seeded_path_and_the_seam_but_no_ambient_variable,
    );
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn run_platform() {
    let runtime = tokio::runtime::Runtime::new().expect("test runtime");
    let tool = tool();
    let result = runtime.block_on(tool.invoke(
        serde_json::json!({ "cmd": "echo MUST-NOT-RUN" }),
        &ctx(Caveats::top()),
    ));
    let error = result.expect_err("unsupported private control must fail closed");
    assert!(
        error.to_string().contains("private-control transport"),
        "unsupported target must explain the fail-closed boundary: {error}"
    );
}

#[cfg(unix)]
const OUTPUT_CAP: usize = 64 * 1024;

#[derive(Default)]
struct OutputRecorder {
    chunks: Mutex<Vec<(ShellOutputStream, Vec<u8>)>>,
    finished: Mutex<bool>,
    finished_cv: Condvar,
}

impl ShellOutputObserver for OutputRecorder {
    fn on_output(&self, _invocation: ShellInvocationId, stream: ShellOutputStream, chunk: &[u8]) {
        self.chunks
            .lock()
            .expect("output recorder lock")
            .push((stream, chunk.to_vec()));
        self.finished_cv.notify_all();
    }

    fn on_finish(&self, _invocation: ShellInvocationId) {
        *self.finished.lock().expect("finished lock") = true;
        self.finished_cv.notify_all();
    }
}

impl OutputRecorder {
    fn bytes(&self, stream: ShellOutputStream) -> Vec<u8> {
        self.chunks
            .lock()
            .expect("output recorder lock")
            .iter()
            .filter(|(seen, _)| *seen == stream)
            .flat_map(|(_, chunk)| chunk.iter().copied())
            .collect()
    }

    /// Bound the wait for the observer's asynchronous finish notification.
    ///
    /// This is a LIVENESS bound, not a latency assertion — the test asserts
    /// that the observer finishes, never that it finishes quickly. It is
    /// deliberately generous: output now reaches the observer as a stream of
    /// per-chunk frames rather than one terminal blob, so a run makes many more
    /// hops than it used to, and under `cargo llvm-cov` instrumentation on a
    /// loaded machine the old two-second deadline expired while the run was
    /// still healthy (agent-bridle#360: wall-clock failures under build
    /// saturation are artifacts, not defects). A real hang still fails here,
    /// just after a bound that load cannot cross.
    fn wait_finished(&self) {
        const OBSERVER_FINISH_BOUND: Duration = Duration::from_secs(60);
        let finished = self.finished.lock().expect("finished lock");
        let (finished, _) = self
            .finished_cv
            .wait_timeout_while(finished, OBSERVER_FINISH_BOUND, |finished| !*finished)
            .expect("finished condition variable");
        assert!(
            *finished,
            "timed out waiting for observer finish after {OBSERVER_FINISH_BOUND:?}"
        );
    }

    fn wait_for_bytes(&self, stream: ShellOutputStream, expected: &[u8], timeout: Duration) {
        let chunks = self.chunks.lock().expect("output recorder lock");
        let (chunks, _) = self
            .finished_cv
            .wait_timeout_while(chunks, timeout, |chunks| {
                !chunks
                    .iter()
                    .filter(|(seen, _)| *seen == stream)
                    .flat_map(|(_, chunk)| chunk.iter().copied())
                    .collect::<Vec<_>>()
                    .windows(expected.len())
                    .any(|window| window == expected)
            })
            .expect("output condition variable");
        let seen = chunks
            .iter()
            .filter(|(seen, _)| *seen == stream)
            .flat_map(|(_, chunk)| chunk.iter().copied())
            .collect::<Vec<_>>();
        assert!(
            seen.windows(expected.len())
                .any(|window| window == expected),
            "timed out waiting for live bytes {expected:?}; saw {seen:?}"
        );
    }
}

/// Mint a [`ToolContext`] carrying `granted` — the public-API path an embedder
/// uses (mirrors `host_shell_real.rs`).
fn ctx(granted: Caveats) -> ToolContext {
    Gate::new(0)
        .authorize(&tool(), &granted)
        .expect("authorize")
}

fn unique_temp(tag: &str) -> std::path::PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    std::env::temp_dir().join(format!(
        "ab-brush-{}-{}-{}",
        tag,
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ))
}

fn static_word_cases() -> [(&'static str, Option<&'static str>); 33] {
    [
        ("@(a|b)", None),
        ("+(x)", None),
        ("!(x)", None),
        ("?(x)", None),
        ("*(x)", None),
        ("a@(b)", None),
        ("!()", None),
        ("{a}{b,c}", None),
        ("{}{1..2}", None),
        ("'{a}'{b,c}", None),
        ("x{a}{,}", None),
        ("{a}{b,c}{d}", None),
        ("a=(b c)", None),
        ("*", None),
        ("x.*", None),
        ("[", None),
        ("{a,b}", None),
        ("{1..2}", None),
        ("literal", Some("literal")),
        ("owner/r", Some("owner/r")),
        ("done", Some("done")),
        ("a=~/x", Some("a=~/x")),
        ("{a}b{c}", Some("{a}b{c}")),
        ("''", Some("")),
        ("'two words'", Some("two words")),
        ("'!(x)'", Some("!(x)")),
        (r#""@(a|b)""#, Some("@(a|b)")),
        (r"a\(b", Some("a(b")),
        (r"@\(a\|b\)", Some("@(a|b)")),
        ("'a=(b c)'", Some("a=(b c)")),
        (r"a=\(b\ c\)", Some("a=(b c)")),
        ("'*.rs'", Some("*.rs")),
        ("résumé", Some("résumé")),
    ]
}

/// Grounds the inspector's static-word promise in the real worker's expansion.
/// The public find projection resolves each descendant argument through
/// static_shell_word, so this needs no test-only classification API. The find
/// source is inspected only; the worker runs a builtin argv-recording function.
async fn static_words_match_real_brush_argv() {
    use agent_bridle_tool_shell::inspect_shell;

    let dir = unique_temp("static-words");
    std::fs::create_dir(&dir).expect("create word-expansion fixture");
    for name in ["a", "b", "x", "x.rs", "ab"] {
        std::fs::write(dir.join(name), "").expect("write glob fixture");
    }
    let cases = [
        ("@(a|b)", None),
        ("+(x)", None),
        ("!(x)", None),
        ("?(x)", None),
        ("*(x)", None),
        ("a@(b)", None),
        ("!()", None),
        ("{a}{b,c}", None),
        ("{}{1..2}", None),
        ("'{a}'{b,c}", None),
        ("x{a}{,}", None),
        ("{a}{b,c}{d}", None),
        ("a=(b c)", None),
        ("*", None),
        ("x.*", None),
        ("[", None),
        ("{a,b}", None),
        ("{1..2}", None),
        ("literal", Some("literal")),
        ("owner/r", Some("owner/r")),
        ("done", Some("done")),
        ("a=~/x", Some("a=~/x")),
        ("{a}b{c}", Some("{a}b{c}")),
        ("''", Some("")),
        ("'two words'", Some("two words")),
        ("'!(x)'", Some("!(x)")),
        (r#""@(a|b)""#, Some("@(a|b)")),
        (r"a\(b", Some("a(b")),
        (r"@\(a\|b\)", Some("@(a|b)")),
        ("'a=(b c)'", Some("a=(b c)")),
        (r"a=\(b\ c\)", Some("a=(b c)")),
        ("'*.rs'", Some("*.rs")),
        ("résumé", Some("résumé")),
    ];
    let mut mismatches = Vec::new();
    for (source, expected) in cases {
        let claim = inspect_shell(&format!("find . -exec word-probe {source} \\;"))
            .ok()
            .map(|inspection| {
                let argv = &inspection.commands[0].descendant_execs[0].argv;
                assert_eq!(argv.len(), 2, "one source word: {source:?}");
                argv[1].clone()
            });
        let cmd =
            format!("capture_argv() {{ printf '%s\\0' \"$#\" \"$@\"; }}; capture_argv {source}");
        let out = tool()
            .invoke(
                serde_json::json!({ "cmd": cmd, "cwd": dir }),
                &ctx(Caveats::top()),
            )
            .await
            .expect("invoke word-expansion worker");
        assert_eq!(out["exit_code"], 0, "word {source:?}: {out}");
        let mut fields = out["stdout"].as_str().unwrap().split_terminator('\0');
        let count: usize = fields.next().unwrap().parse().expect("argument count");
        let actual: Vec<_> = fields.collect();
        assert_eq!(actual.len(), count, "framed argv: {source:?}");
        let agrees = claim.as_deref().is_none_or(|literal| actual == [literal]);
        if !agrees || claim.as_deref() != expected {
            mismatches.push(format!("{source:?}: static={claim:?}, Brush={actual:?}"));
        }
    }
    std::fs::remove_dir_all(&dir).expect("remove word-expansion fixture");
    eprintln!(
        "static word differential: {} cases, {} mismatches",
        cases.len(),
        mismatches.len()
    );
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

/// Grounds the parameter-operand refusal in the real worker: Brush runs a
/// prompt expansion nested in a default value, so the inspection, which
/// returned no construct for it, must refuse it.
#[cfg(unix)]
async fn nested_operand_expansion_runs_in_real_brush() {
    let source = r#"payload='$(printf ran)'; echo "${unset:-${payload@P}}""#;
    agent_bridle_tool_shell::inspect_shell(source)
        .expect_err("a prompt expansion nested in an operand must fail closed");
    let out = tool()
        .invoke(serde_json::json!({ "cmd": source }), &ctx(Caveats::top()))
        .await
        .expect("invoke the nested operand expansion");
    assert_eq!(out["exit_code"], 0, "{out}");
    assert_eq!(out["stdout"], "ran\n", "{out}");
}

/// The new worker preserves the quoted default literally. Keep the
/// inspection decision independent of the parser version.
#[cfg(unix)]
async fn quoted_braces_in_a_default_value_remain_literal() {
    let source = r#"echo "${unset:-"{$,}(printf ran)"}""#;
    agent_bridle_tool_shell::inspect_shell(source)
        .expect_err("a substitution assembled by brace expansion must fail closed");
    let out = tool()
        .invoke(serde_json::json!({ "cmd": source }), &ctx(Caveats::top()))
        .await
        .expect("invoke the brace-assembled substitution");
    assert_eq!(out["exit_code"], 0, "{out}");
    assert_eq!(out["stdout"], "{$,}(printf ran)\n", "{out}");
}

/// Each source runs in Brush only if the inspector approves it, as a caller
/// that gates on inspection would run it, and none may leave its marker.
/// Before this fix the inspector approved all eight and Brush ran the first
/// six payloads. It brace-expands neither an assignment value nor a
/// here-string, so the inspector approves the last two.
#[cfg(unix)]
async fn brace_reassembly_is_refused_before_brush_runs_it() {
    let dir = unique_temp("brace-reassembly");
    std::fs::create_dir(&dir).expect("create brace fixture");
    let mut ran = Vec::new();
    for source in [
        "payload='$(touch M)'; echo ${{payload@P,y}}",
        r#"echo "${unset:-"${(,x}touch M){}"}""#,
        "payload='$(touch M)'; echo hi > /dev/null${{payload@P,y}}",
        "payload='$(touch M)'; for v in {$,}{payload@P}; do :; done",
        "payload='$(touch M)'; a=(${{payload@P,y}})",
        "payload='$(touch M)'; a[{$,}{payload@P}]=1",
        "payload='$(touch M)'; x=${{payload@P,y}}; echo \"$x\"",
        "payload='$(touch M)'; read -r v <<< {$,}{payload@P}",
    ] {
        if agent_bridle_tool_shell::inspect_shell(source).is_ok() {
            tool()
                .invoke(
                    serde_json::json!({ "cmd": source, "cwd": dir }),
                    &ctx(Caveats::top()),
                )
                .await
                .expect("invoke an approved source");
        }
        if std::fs::remove_file(dir.join("M")).is_ok() {
            ran.push(source);
        }
    }
    std::fs::remove_dir_all(&dir).expect("remove brace fixture");
    assert!(
        ran.is_empty(),
        "approved, and Brush ran the payload: {ran:#?}"
    );
}

/// The inspector rejects all six assignment indices. Record the pinned
/// worker's behavior separately so a parser change cannot change that rule.
#[cfg(unix)]
async fn assignment_index_inspection_survives_worker_updates() {
    let dir = unique_temp("assignment-index");
    std::fs::create_dir(&dir).expect("create index fixture");
    let (mut approved, mut inert) = (Vec::new(), Vec::new());
    let literal_braces = [
        "payload='$(touch M)'; a['{$,}{payload@P}']=1",
        "x='{$,}(touch M)'; a[$x]=1",
    ];
    for source in literal_braces.into_iter().chain([
        "a['$(touch M)']=1",
        "x='$(touch M)'; a[$x]=1",
        "mkdir 'x$(touch M)' && cd 'x$(touch M)' && a[~0]=1",
        "shopt -s expand_aliases; alias e=; e a['$(touch M)']=1",
    ]) {
        if agent_bridle_tool_shell::inspect_shell(source).is_ok() {
            approved.push(source);
        }
        tool()
            .invoke(
                serde_json::json!({ "cmd": source, "cwd": dir }),
                &ctx(Caveats::top()),
            )
            .await
            .expect("invoke the index assignment");
        // The tilde row runs its payload in the directory it made.
        let ran =
            ["M", "x$(touch M)/M"].map(|marker| std::fs::remove_file(dir.join(marker)).is_ok());
        if !ran.contains(&true) {
            inert.push(source);
        }
    }
    std::fs::remove_dir_all(&dir).expect("remove index fixture");
    assert!(approved.is_empty(), "unexpected approval: {approved:#?}");
    assert_eq!(inert, literal_braces);
}

/// Grounds the here-document projection in the real worker: a literal body
/// reaches the command verbatim, and only an expanding body's substitution
/// runs. The path form runs the external `/bin/cat`, as the stdin test does.
#[cfg(unix)]
async fn heredoc_projection_matches_real_brush() {
    use agent_bridle_tool_shell::{inspect_shell, RedirectOperation};

    for (source, operation, stdout) in [
        (
            "/bin/cat <<'EOF'\n$(printf ran)\nEOF\n",
            RedirectOperation::LiteralHereDocument,
            "$(printf ran)\n",
        ),
        (
            "/bin/cat <<\"EOF\"\n$(printf ran)\nEOF\n",
            RedirectOperation::LiteralHereDocument,
            "$(printf ran)\n",
        ),
        (
            "/bin/cat <<\\EOF\n$(printf ran)\nEOF\n",
            RedirectOperation::LiteralHereDocument,
            "$(printf ran)\n",
        ),
        (
            "/bin/cat <<EOF\n$(printf ran)\nEOF\n",
            RedirectOperation::HereDocument,
            "ran\n",
        ),
        (
            "/bin/cat <<-EOF\n\t$(printf ran)\n\tEOF\n",
            RedirectOperation::HereDocument,
            "ran\n",
        ),
    ] {
        let inspection = inspect_shell(source).expect("inspect here-document");
        assert_eq!(
            inspection.commands[0].redirects[0].operation, operation,
            "{source:?}"
        );
        assert_eq!(
            inspection.constructs.len(),
            usize::from(operation == RedirectOperation::HereDocument),
            "{source:?}"
        );
        let out = tool()
            .invoke(serde_json::json!({ "cmd": source }), &ctx(Caveats::top()))
            .await
            .expect("invoke here-document worker");
        assert_eq!(out["exit_code"], 0, "{source:?}: {out}");
        assert_eq!(out["stdout"], stdout, "{source:?}: {out}");
    }
}

/// Brush rc.2 and /bin/sh agree on these four bodies. The inspector
/// still requires a plain tag independently of either runtime.
#[cfg(unix)]
async fn delimiter_quotes_keep_the_plain_word_boundary() {
    for source in [
        "/bin/cat <<\"a'b\"\na'b\nprintf hidden\nab\n",
        "/bin/cat <<\"${EOF}\"\n${EOF}\nprintf hidden\nEOF\n",
        "/bin/cat <<\r'EOF'\n\rEOF\nprintf hidden\nEOF\n",
        "/bin/cat <<\"${<<'EOF' }\"\n${<<'EOF' }\nprintf hidden\nEOF\n",
    ] {
        let error = agent_bridle_tool_shell::inspect_shell(source).expect_err(source);
        assert!(
            error
                .to_string()
                .contains("is not a plain word, the only delimiter the inspector accepts"),
            "{error}"
        );
        let posix = std::process::Command::new("/bin/sh")
            .args(["-c", source])
            .output()
            .expect("run /bin/sh");
        assert_eq!(
            String::from_utf8_lossy(&posix.stdout),
            "hidden",
            "{source:?}"
        );
        let out = tool()
            .invoke(serde_json::json!({ "cmd": source }), &ctx(Caveats::top()))
            .await
            .expect("invoke the delimiter");
        assert_eq!(
            out["stdout"].as_str(),
            Some(std::str::from_utf8(&posix.stdout).unwrap()),
            "{source:?}: {out}"
        );
    }
}

/// The private worker protocol belongs to `brush`, not `carried-coreutils`.
/// This test is compiled and run specifically in the lean Brush-only feature
/// lane, proving the dispatch-capable helper can serve the worker without any
/// bundled uutils provider.
#[cfg(not(feature = "carried-coreutils"))]
async fn brush_worker_dispatch_does_not_require_carried_coreutils() {
    let out = tool()
        .invoke(
            serde_json::json!({ "cmd": "echo brush-only-worker-ok" }),
            &ctx(Caveats::top()),
        )
        .await
        .expect("invoke Brush-only worker");

    assert_ne!(out["denied"], true, "Brush-only worker must run: {out}");
    assert_eq!(out["exit_code"], 0, "Brush-only worker must succeed: {out}");
    assert_eq!(
        out["stdout"].as_str().unwrap_or("").trim(),
        "brush-only-worker-ok"
    );
}

/// A caller that selects the hidden worker argv, its environment nonce, and the
/// complete JSON request still lacks the live inherited control capability. The
/// worker must reject before parsing or executing the supplied command.
fn direct_worker_dispatch_cannot_mint_its_own_authority() {
    use std::io::{BufRead as _, Read as _, Write as _};
    use std::process::{Command, Stdio};

    let nonce = "caller-selected-nonce";
    let forged_payload = serde_json::json!({
        "cmd": "echo FORGED-WORKER-RAN",
        "cwd": null,
        "path": "",
        "env": {},
        "max_output": 4096,
    });
    let mut child = Command::new(std::env::current_exe().expect("current test executable"))
        .args(["--agent-bridle-worker", "brush"])
        .env_clear()
        .env("AGENT_BRIDLE_WORKER_NONCE", nonce)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn direct worker");

    // Be a genuinely interactive attacker: wait for and inspect the worker's
    // advertised challenge, then answer it and send a complete model-chosen
    // payload. Challenge knowledge is deliberately insufficient without the
    // parent-created kernel capability.
    let mut stderr = std::io::BufReader::new(child.stderr.take().expect("worker stderr"));
    let mut challenge_line = String::new();
    stderr
        .read_line(&mut challenge_line)
        .expect("read advertised worker challenge");
    let challenge = challenge_line
        .strip_prefix("agent-bridle-private-control-v1 challenge ")
        .and_then(|line| line.strip_suffix('\n'))
        .expect("well-formed advertised challenge");
    let mut stdin = child.stdin.take().expect("worker stdin");
    let _ = writeln!(
        stdin,
        "agent-bridle-private-control-v1 response {challenge}"
    );
    let _ = serde_json::to_writer(&mut stdin, &forged_payload);
    let _ = stdin.flush();
    drop(stdin);

    let status = child.wait().expect("wait direct worker");
    let mut stdout_bytes = Vec::new();
    child
        .stdout
        .take()
        .expect("worker stdout")
        .read_to_end(&mut stdout_bytes)
        .expect("read worker stdout");
    let stdout = String::from_utf8_lossy(&stdout_bytes);
    assert_eq!(
        status.code(),
        Some(126),
        "authentication refusal must be a process-level cannot-execute"
    );
    assert!(
        !stdout.contains("FORGED-WORKER-RAN"),
        "the forged request must not execute: {stdout:?}"
    );
    let response = decode_worker_terminal(&stdout_bytes);
    assert!(
        response["error"]
            .as_str()
            .is_some_and(|error| error.contains("trusted worker authentication failed")),
        "worker must refuse the missing inherited capability: {response}"
    );
}

/// Even a launcher that supplies a real socketpair, reads the child-selected
/// challenge, and sends a correctly-shaped response is not the trusted parent.
/// The kernel peer PID may match PPID, but its executable image is Python rather
/// than this same-image host, so authentication must fail before payload decode.
#[cfg(unix)]
fn different_image_socket_parent_cannot_answer_worker_challenge() {
    use std::process::Command;

    let python = r#"
import os, socket, struct, subprocess, sys
parent, child = socket.socketpair()
env = {"AGENT_BRIDLE_WORKER_NONCE": "different-image-attacker"}
p = subprocess.Popen(
    [sys.argv[1], "--agent-bridle-worker", "brush"],
    stdin=child.fileno(),
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    pass_fds=(child.fileno(),),
    env=env,
)
child.close()
challenge_line = p.stderr.readline()
parent.sendall(b"ABTW-B1\x00")
hello = b""
while len(hello) < 44:
    chunk = parent.recv(44 - len(hello))
    if not chunk:
        break
    hello += chunk
if len(hello) == 44:
    parent.sendall(b"ABTW-R1\x00" + struct.pack("<I", 0) + hello[12:44] + bytes(32))
parent.shutdown(socket.SHUT_WR)
stdout, stderr = p.communicate(timeout=10)
sys.stdout.buffer.write(stdout)
sys.stderr.buffer.write(challenge_line + stderr)
sys.exit(p.returncode)
"#;
    let out = match Command::new("python3")
        .arg("-c")
        .arg(python)
        .arg(std::env::current_exe().expect("current test executable"))
        .output()
    {
        Ok(out) => out,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("skipping different-image adversary: python3 is unavailable");
            return;
        }
        Err(error) => panic!("launch different-image adversary: {error}"),
    };

    assert_eq!(
        out.status.code(),
        Some(126),
        "different-image private parent must be refused: stderr={:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    let response = decode_worker_terminal(&out.stdout);
    assert!(
        response["error"]
            .as_str()
            .is_some_and(|error| error.contains("parent image is not this executable")),
        "refusal must identify the image mismatch: {response}"
    );
}

async fn output_observer_matches_the_brush_envelope() {
    let observer = Arc::new(OutputRecorder::default());
    let out = tool()
        .with_output_observer(observer.clone())
        .invoke(
            serde_json::json!({ "cmd": "printf brush-out; printf brush-err >&2" }),
            &ctx(Caveats::top()),
        )
        .await
        .expect("invoke");

    observer.wait_finished();
    assert_eq!(observer.bytes(ShellOutputStream::Stdout), b"brush-out");
    assert_eq!(observer.bytes(ShellOutputStream::Stderr), b"brush-err");
    assert_eq!(out["stdout"], "brush-out");
    assert_eq!(out["stderr"], "brush-err");
}

/// Acceptance proof for the private worker transport: line 1 must cross the
/// worker boundary while the command is still blocked on a gate that only this
/// test can open. Observing both chunks after completion is insufficient.
async fn real_worker_delivers_line_one_before_the_command_can_exit() {
    let gate = unique_temp("live-stream-gate");
    let _ = std::fs::remove_file(&gate);
    let observer = Arc::new(OutputRecorder::default());
    let command = format!(
        "printf 'line 1\\n'; while [ ! -f '{}' ]; do sleep 0.05; done; printf 'line 2\\n'",
        gate.display()
    );
    let tool = tool()
        .with_timeout(Duration::from_secs(2))
        .with_output_observer(observer.clone());
    let cx = ctx(Caveats::top());
    let invocation = tokio::spawn(async move {
        tool.invoke(serde_json::json!({ "cmd": command }), &cx)
            .await
    });

    observer.wait_for_bytes(
        ShellOutputStream::Stdout,
        b"line 1\n",
        Duration::from_millis(500),
    );
    assert!(
        !invocation.is_finished(),
        "the invocation cannot finish while the child is waiting on the unopened gate"
    );
    assert!(!gate.exists(), "the command's wait gate is still closed");

    std::fs::write(&gate, b"continue").expect("open command wait gate");
    let out = invocation
        .await
        .expect("join Brush invocation")
        .expect("complete Brush invocation");
    let _ = std::fs::remove_file(&gate);
    observer.wait_finished();
    assert_eq!(out["exit_code"], 0, "the gated command completes: {out}");
    assert_eq!(out["stdout"], "line 1\nline 2\n");
}

#[cfg(unix)]
async fn stderr_observer_and_brush_envelope_apply_the_output_cap() {
    let observer = Arc::new(OutputRecorder::default());
    let out = tool()
        .with_output_observer(observer.clone())
        .invoke(
            serde_json::json!({
                "cmd": format!("yes b | head -c {} >&2", OUTPUT_CAP + 4),
            }),
            &ctx(Caveats::top()),
        )
        .await
        .expect("invoke chatty brush shell");

    observer.wait_finished();
    let observed = observer.bytes(ShellOutputStream::Stderr);
    assert_eq!(observed.len(), OUTPUT_CAP);
    assert_eq!(
        out["stderr"].as_str().expect("stderr string").as_bytes(),
        observed
    );
    // #489: the dropped bytes must surface as a truncation flag.
    assert_eq!(out["stderr_truncated"], true, "{out}");
}

/// Full-access: a `$(...)` command substitution — refused by the safe-subset
/// engine — runs inside the dedicated worker, and the engine identity is
/// disclosed.
async fn full_access_runs_dynamic_construct_and_captures() {
    let out = tool()
        .invoke(
            serde_json::json!({ "cmd": "echo \"$(echo composed)\"" }),
            &ctx(Caveats::top()),
        )
        .await
        .expect("invoke");

    assert_ne!(out["denied"], true, "ambient grant must run: {out}");
    assert_eq!(out["exit_code"], 0, "the command must succeed: {out}");
    assert_eq!(
        out["stdout"].as_str().unwrap_or("").trim(),
        "composed",
        "the $(...) substitution must have executed in the Brush worker: {out}"
    );
    assert_eq!(
        out["disclosure"]["engine"], "brush",
        "engine identity must be disclosed: {out}"
    );
}

/// Xtrace reparses PS4 as a prompt. A model-controlled PS4 could therefore hide
/// a second command from the up-front shell inspection inventory. The confined
/// runtime pins PS4 to a readonly literal after env import, so even full-access
/// execution cannot smuggle an uninspected side effect through `set -x`.
#[cfg(unix)]
async fn xtrace_ps4_cannot_hide_an_uninspected_command() {
    let sentinel = unique_temp("ps4-hidden-command");
    let _ = std::fs::remove_file(&sentinel);
    let cmd = format!(
        "PS4='$(/usr/bin/touch \"{}\")'; set -x; echo ok",
        sentinel.display()
    );

    let out = tool()
        .invoke(serde_json::json!({ "cmd": cmd }), &ctx(Caveats::top()))
        .await
        .expect("invoke xtrace regression");

    assert!(
        !sentinel.exists(),
        "readonly literal PS4 must prevent the hidden command: {out}"
    );
}

/// Ground the builtin's argument handling and shared filters in the real
/// worker. No external interpreter has been granted to this invocation.
async fn confined_bash_entry_point() {
    let dir = unique_temp("nested-shell");
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(dir.join("args.sh"), "printf '%s|%s' \"$0\" \"$1\"").unwrap();
    std::fs::write(dir.join("recursive.sh"), "bash recursive.sh").unwrap();
    std::fs::write(
        dir.join("test script.sh"),
        r#"printf '%s|%s|%s\n' "$0" "$1" "$2"
printf 'diagnostic\n' >&2
exit 5
"#,
    )
    .unwrap();
    let cx = ctx(Caveats {
        exec: Scope::none(),
        ..Caveats::top()
    });
    let command = r#"local_only=outer
export shared=ok
bash -c 'printf "%s|%s|%s|%s\n" "$0" "$1" "$shared" "${local_only-unset}"; shared=inner; exit 7' name 'two words'
printf '%s|%s\n' "$?" "$shared"
bash -- 'test script.sh' one 'two words' 2>&1
printf 'status=%s\n' "$?""#;
    let out = tool()
        .invoke(serde_json::json!({"cmd": command, "cwd": dir}), &cx)
        .await
        .unwrap();
    assert_eq!(
        out["stdout"],
        "name|two words|ok|unset\n7|ok\ntest script.sh|one|two words\ndiagnostic\nstatus=5\n",
        "{out}"
    );
    // An unadorned script operand and redirection match the common form
    // generated by a model. Resolve the script under the worker's cwd.
    let out = tool()
        .invoke(
            serde_json::json!({"cmd": "bash args.sh 'two words' > out.txt", "cwd": dir}),
            &cx,
        )
        .await
        .unwrap();
    assert_eq!(out["exit_code"], 0, "{out}");
    assert_eq!(
        std::fs::read_to_string(dir.join("out.txt")).unwrap(),
        "args.sh|two words"
    );
    let out = tool()
        .invoke(
            serde_json::json!({"cmd": "bash recursive.sh", "cwd": dir}),
            &cx,
        )
        .await
        .unwrap();
    assert_eq!(out["exit_code"], 2, "{out}");
    assert!(
        out["stderr"].as_str().unwrap().contains("nesting limit"),
        "{out}"
    );
    std::fs::remove_dir_all(dir).unwrap();
    for cmd in ["bash", "bash -c", "bash -lc 'echo unexpected'"] {
        let out = tool()
            .invoke(serde_json::json!({"cmd": cmd}), &cx)
            .await
            .unwrap();
        assert_eq!(out["exit_code"], 2, "{out}");
        assert_eq!(out["stdout"], "", "{out}");
        assert_ne!(out["denied"], true, "attempted host dispatch: {out}");
    }
    let out = tool()
        .invoke(
            serde_json::json!({"cmd": "bash -c '/bin/echo forbidden'"}),
            &cx,
        )
        .await
        .unwrap();
    assert_eq!(out["denied"], true, "{out}");
    assert_eq!(out["denials"][0]["kind"], "exec", "{out}");
    assert_eq!(out["denials"][0]["target"], "/bin/echo", "{out}");
    assert_eq!(out["stdout"], "", "{out}");
}

/// Restricted `exec` (only `echo`): an out-of-scope external is DENIED by the
/// interceptor — structured `denied:true`, `kind:"exec"` — and never runs. This
/// is the engine's differentiator: it confines a restricted exec grant that the
/// sandbox-host engine refuses to serve.
async fn restricted_exec_denies_out_of_scope_command_in_worker() {
    let caveats = Caveats {
        exec: Scope::only(["echo".to_string()]),
        ..Caveats::top()
    };
    let sentinel = unique_temp("exec-sentinel");
    let _ = std::fs::remove_file(&sentinel);
    // Path-separator form goes straight to the external-spawn funnel.
    let cmd = format!(
        "/bin/touch {}; echo \"status=$?\"",
        sentinel.to_string_lossy()
    );

    let out = tool()
        .invoke(serde_json::json!({ "cmd": cmd }), &ctx(caveats))
        .await
        .expect("invoke");

    assert_eq!(
        out["denied"], true,
        "an out-of-scope exec must be denied by the interceptor: {out}"
    );
    assert_eq!(
        out["denials"][0]["kind"], "exec",
        "denial names exec: {out}"
    );
    assert!(
        !sentinel.exists(),
        "the denied command must not have run: {out}"
    );
    assert_eq!(
        out["stdout"], "status=126\n",
        "a refused exec exits 126: {out}"
    );
}

/// A carried utility outside the `exec` grant is refused by the same final
/// authorization as an external program: one `exec` denial naming it, exit
/// 126, and none of its output. (A builtin's error inside a pipeline ends the
/// rest of that line in Brush, so the status is read on the next line.)
#[cfg(feature = "carried-coreutils")]
async fn restricted_exec_refuses_a_carried_utility_in_worker() {
    let caveats = Caveats {
        exec: Scope::only(["echo".to_string()]),
        ..Caveats::top()
    };
    let out = tool()
        .invoke(
            serde_json::json!({ "cmd": "printf 'x\\n' | cat\necho \"status=$?\"" }),
            &ctx(caveats),
        )
        .await
        .expect("invoke");
    assert_eq!(out["denied"], true, "{out}");
    let denials = out["denials"].as_array().expect("denials");
    assert_eq!(denials.len(), 1, "{out}");
    assert_eq!(denials[0]["kind"], "exec", "{out}");
    // The logical name: only the carried shim produces it, not a PATH `cat`.
    assert_eq!(denials[0]["target"], "cat", "{out}");
    assert_eq!(out["stdout"], "status=126\n", "{out}");
}

/// A carried utility handed a raw `/dev/fd` path, as process substitution
/// does, is refused at the open filter on the utility's behalf: one `open`
/// denial for the path, and exit 126 naming the utility, as the fork did.
#[cfg(feature = "carried-coreutils")]
async fn restricted_descriptor_argument_refuses_a_carried_utility_in_worker() {
    let out = tool()
        .invoke(
            serde_json::json!({ "cmd": "cat <(echo hi)\necho \"status=$?\"" }),
            &ctx(Caveats::top()),
        )
        .await
        .expect("invoke");
    let denials = out["denials"].as_array().expect("denials");
    assert_eq!(denials.len(), 1, "{out}");
    assert_eq!(denials[0]["kind"], "open", "{out}");
    assert!(
        denials[0]["target"]
            .as_str()
            .is_some_and(|target| target.starts_with("/dev/fd/")),
        "{out}"
    );
    assert_eq!(out["stdout"], "status=126\n", "{out}");
    assert!(
        out["stderr"]
            .as_str()
            .is_some_and(|stderr| stderr.contains("'cat'")),
        "{out}"
    );
}

/// A redirect outside the `fs_write` grant is refused at Brush's open filter
/// as a structured `open` denial, and the file is not created. A restricted
/// `fs_write` needs the kernel backend, or the tool refuses to spawn at all.
#[cfg(all(target_os = "linux", feature = "linux-landlock"))]
async fn restricted_fs_write_denies_a_redirect_in_worker() {
    if !agent_bridle_core::landlock_is_supported() {
        assert!(
            std::env::var_os("BRIDLE_REQUIRE_LANDLOCK").is_none(),
            "BRIDLE_REQUIRE_LANDLOCK is set, but this kernel lacks Landlock"
        );
        eprintln!("skipping: kernel lacks Landlock");
        return;
    }
    let (granted, outside) = (unique_temp("write-granted"), unique_temp("write-outside"));
    std::fs::create_dir_all(&granted).expect("granted dir");
    std::fs::create_dir_all(&outside).expect("outside dir");
    let target = outside.join("written");
    let caveats = Caveats {
        fs_write: Scope::only([granted.to_string_lossy().into_owned()]),
        ..Caveats::top()
    };
    let cmd = format!("echo hi > {}", target.to_string_lossy());
    let out = tool()
        .invoke(serde_json::json!({ "cmd": cmd }), &ctx(caveats))
        .await
        .expect("invoke");
    assert_eq!(out["denied"], true, "{out}");
    assert_eq!(out["denials"][0]["kind"], "open", "{out}");
    assert!(
        !target.exists(),
        "the refused redirect must not write: {out}"
    );
    let _ = std::fs::remove_dir_all(&granted);
    let _ = std::fs::remove_dir_all(&outside);
}

/// A carried utility whose working directory is outside `fs_read` is refused
/// by its own name, not the host executable it re-execs: exit 126, `'cat'` on
/// stderr, and one `open` denial for the directory. A restricted `fs_read`
/// needs the kernel backend, or the tool refuses to spawn at all.
#[cfg(all(
    target_os = "linux",
    feature = "linux-landlock",
    feature = "carried-coreutils"
))]
async fn restricted_cwd_refuses_a_carried_utility_by_name_in_worker() {
    if !agent_bridle_core::landlock_is_supported() {
        assert!(
            std::env::var_os("BRIDLE_REQUIRE_LANDLOCK").is_none(),
            "BRIDLE_REQUIRE_LANDLOCK is set, but this kernel lacks Landlock"
        );
        eprintln!("skipping: kernel lacks Landlock");
        return;
    }
    // Every entry of `/` except `/var`.
    let fs_read = std::fs::read_dir("/")
        .expect("list /")
        .map(|entry| entry.expect("entry of /").path())
        .filter(|path| path != std::path::Path::new("/var"))
        .map(|path| path.to_string_lossy().into_owned());
    let caveats = Caveats {
        fs_read: Scope::only(fs_read),
        ..Caveats::top()
    };
    let out = tool()
        .invoke(
            serde_json::json!({ "cmd": "cd /var\ncat /dev/null\necho \"status=$?\"" }),
            &ctx(caveats),
        )
        .await
        .expect("invoke");
    assert_eq!(out["stdout"], "status=126\n", "{out}");
    let stderr = out["stderr"].as_str().unwrap_or_default();
    assert!(stderr.contains("'cat'"), "{out}");
    let executable = std::env::current_exe().expect("test executable");
    assert!(!stderr.contains(&*executable.to_string_lossy()), "{out}");
    let denials = out["denials"].as_array().expect("denials");
    assert_eq!(denials.len(), 1, "{out}");
    assert_eq!(denials[0]["kind"], "open", "{out}");
    assert_eq!(denials[0]["target"], "/var", "{out}");
}

/// The Brush production path (worker → core `ConfinedCommand` → `Sandbox::apply`)
/// installs the `ChildNetworkPolicy::DenyDirect` seccomp egress floor: a python3
/// child in the brush worker cannot create an AF_INET socket under `net: none`.
/// This proves the BrushShellTool threads `child_network` through the SAME apply
/// seam the safe-subset engine uses.
#[cfg(all(target_os = "linux", feature = "linux-landlock"))]
async fn brush_deny_direct_denies_a_childs_socket() {
    use agent_bridle_core::{landlock_is_supported, ChildNetworkPolicy, SandboxPolicy};
    if !landlock_is_supported() || !std::path::Path::new("/usr/bin/python3").exists() {
        eprintln!("skipping brush_deny_direct: needs Landlock + python3");
        return;
    }
    let t = BrushShellTool::new().with_sandbox_policy(Arc::new(SandboxPolicy {
        child_network: ChildNetworkPolicy::DenyDirect,
        ..SandboxPolicy::default()
    }));
    let caveats = Caveats {
        exec: Scope::only(["python3".to_string()]),
        net: Scope::none(),
        ..Caveats::top()
    };
    let cx = Gate::new(0).authorize(&t, &caveats).expect("authorize");
    let out = t
        .invoke(
            serde_json::json!({ "cmd": r#"python3 -c "import socket; socket.socket(socket.AF_INET, socket.SOCK_DGRAM)""# }),
            &cx,
        )
        .await
        .expect("invoke");
    assert_ne!(
        out["exit_code"], 0,
        "DenyDirect must deny the brush child's AF_INET socket creation: {out}"
    );
}

/// A private build runs the Brush worker as PID 2 of its own PID namespace,
/// the payload of the relay this process spawned. Both sides authenticate
/// across that boundary before the command runs: the worker accepts a launcher
/// it sees as pid 0, and this process checks the payload the relay reported.
#[cfg(all(target_os = "linux", feature = "linux-landlock"))]
async fn private_build_worker_runs_as_its_namespaces_payload() {
    use agent_bridle_core::{landlock_is_supported, ChildNetworkPolicy, SandboxPolicy};
    use agent_bridle_fdguard::build_isolation::PRIVATE;
    let skip = |required: &str, what: &str| {
        assert!(
            std::env::var_os(required).is_none(),
            "{required} is set: {what}"
        );
        eprintln!("skipping: {what}");
    };
    if !landlock_is_supported() {
        skip("BRIDLE_REQUIRE_LANDLOCK", "the kernel lacks Landlock");
        return;
    }
    let t = BrushShellTool::new().with_sandbox_policy(Arc::new(SandboxPolicy {
        child_network: ChildNetworkPolicy::PrivateBuild,
        ..SandboxPolicy::default()
    }));
    let caveats = Caveats {
        net: Scope::none(),
        ..Caveats::top()
    };
    let cx = Gate::new(0).authorize(&t, &caveats).expect("authorize");
    let out = t
        .invoke(serde_json::json!({ "cmd": "echo $$" }), &cx)
        .await
        .expect("the private worker authenticates and runs");
    if !out["stderr"].as_str().unwrap_or("").contains(PRIVATE) {
        let what = "private mode is unavailable: no user namespaces, or a path under /tmp";
        skip("BRIDLE_REQUIRE_USERNS", what);
        return;
    }
    assert_eq!(out["stdout"].as_str().unwrap_or("").trim(), "2", "{out}");
}

/// agent-bridle#416 round-3 / newt#2673 — the exact field-reported refusal
/// this fix closes, reproduced with `net: none` (the `net_direct_denied`
/// family this fix actually resolves — see the correction note below).
/// Before ADR 0015 E7, the trusted-worker stdin control channel was
/// `ConfinedStdio::Other` (never `Piped`/`Null`), so `stdio_audited` was
/// false for EVERY `BrushShellTool` spawn; `SeatbeltSandbox::resolved_authority`
/// (`agent_bridle_core::sandbox`) resolved `Unknown` for `net: none` under an
/// incomplete deputy audit, and admission refused before the worker ever ran
/// — even for a command that touches no network at all. Measured RED on
/// agent-bridle main (`a37e78c`, before this fix): `Denied { reason:
/// "...backend authority on the Net axis is not decidable..." }`, the exact
/// field-reported shape. Green after: a purely local pipeline (`sed` piped
/// to `grep`, no network touched) RUNS under `net: none`, because the
/// control channel now audits as `ConfinedStdio::WorkerControl`.
///
/// **Narrowing (measured on the Mac test runner, 2026-10-02):** Bridle's own
/// `seatbelt_net_projection` resolves `Unknown` for a RAW `Scope::Only` that
/// is not `net_direct_denied` (every entry `unix:`/`mach:`-structural,
/// including the empty set) REGARDLESS of `stdio_audited` — "Loopback and
/// remote-host shapes stay Unknown under either state" (`sandbox.rs`,
/// `seatbelt_net_projection`'s own doc comment). Verified empirically: the
/// same test with `net: Scope::only(["127.0.0.1:65535"])` handed DIRECTLY to
/// Bridle (no caller-side narrowing) still refuses on THIS fix's branch,
/// identically to main. That is the pre-existing, separate, documented
/// `#124` remote-host-allowlist frontier (ADR 0015's original 2026-06-30
/// scope, predating #416/#405 entirely) — out of scope for this fix, which
/// only closes the stdio-posture gap for the direct-denied family. **This
/// is a limit on Bridle taking a raw host list directly, not on the
/// operator's field config:** newt-agent's own `shell.rs`
/// (`dispatch_caveats_for_command`/`spawn_net_scope`) narrows the operator's
/// `[tui.permissions] net = ["host:port"]` allow-list to `net: none` before
/// it ever reaches Bridle, so Bridle only ever sees the `net: none` shape
/// this fix resolves — confirmed end-to-end on newt-agent #2680's Mac TUI
/// probe under the operator's real config, no refusal. Resolving a RAW
/// host-allowlist handed directly to Bridle still needs the
/// local-egress-proxy mechanism wired into `TrustedWorker` admission, a
/// separate, materially larger change (`#124`).
#[cfg(all(target_os = "macos", feature = "macos-seatbelt"))]
async fn trusted_worker_net_none_runs_after_worker_control_audit() {
    use agent_bridle_core::seatbelt_is_supported;
    if !seatbelt_is_supported() {
        eprintln!("skipping: /usr/bin/sandbox-exec unavailable");
        return;
    }
    let file = unique_temp("worker-control-net-none.txt");
    std::fs::write(&file, "one\ntwo\nthree\n").expect("write fixture");

    let caveats = Caveats {
        exec: Scope::only(["sed".to_string(), "grep".to_string()]),
        net: Scope::none(),
        ..Caveats::top()
    };
    let out = tool()
        .invoke(
            serde_json::json!({ "cmd": format!("sed -n '1,3p' {} | grep two", file.display()) }),
            &ctx(caveats),
        )
        .await
        .expect("invoke");

    assert_ne!(
        out["denied"], true,
        "a net:none spawn must admit once the worker control channel \
         is audited (ADR 0015 E7): {out}"
    );
    assert_eq!(
        out["exit_code"], 0,
        "the local pipeline must actually run and succeed: {out}"
    );
    assert_eq!(
        out["stdout"].as_str().unwrap_or_default().trim(),
        "two",
        "the piped command must have actually executed, not merely been admitted: {out}"
    );
    // #492: the envelope reports the mechanism the funnel admitted, audited
    // stdio included, so `net: none` is kernel-enforced, not advisory.
    assert_eq!(out["enforcement"]["net"], "kernel", "{out}");

    let _ = std::fs::remove_file(&file);
}

/// Syntax consent is not exec consent: even when Brush interprets `$()`, the
/// inner command crosses the ordinary interceptor independently and is denied.
async fn command_substitution_keeps_inner_exec_independently_gated() {
    let caveats = Caveats {
        exec: Scope::only(["echo".to_string()]),
        ..Caveats::top()
    };
    let sentinel = unique_temp("substitution-exec-sentinel");
    let _ = std::fs::remove_file(&sentinel);
    let cmd = format!("echo \"$(/bin/touch '{}')\"", sentinel.display());

    let out = tool()
        .invoke(serde_json::json!({ "cmd": cmd }), &ctx(caveats))
        .await
        .expect("invoke");

    assert_eq!(out["denied"], true, "inner touch must be denied: {out}");
    assert!(
        out["denials"]
            .as_array()
            .is_some_and(
                |denials| denials.iter().any(|denial| denial["kind"] == "exec"
                    && denial["target"]
                        .as_str()
                        .is_some_and(|target| target.ends_with("touch")))
            ),
        "the structured denial must name the inner executable: {out}"
    );
    assert!(
        !sentinel.exists(),
        "syntax approval must not let an ungranted inner command run: {out}"
    );
}

/// Restricted `exec` (only `echo`): an in-scope command still runs.
async fn restricted_exec_allows_in_scope_command() {
    let caveats = Caveats {
        exec: Scope::only(["echo".to_string()]),
        ..Caveats::top()
    };

    let out = tool()
        .invoke(serde_json::json!({ "cmd": "echo ok" }), &ctx(caveats))
        .await
        .expect("invoke");

    assert_ne!(out["denied"], true, "in-scope command must run: {out}");
    assert_eq!(out["stdout"].as_str().unwrap_or("").trim(), "ok", "{out}");
}

/// #498: a filesystem-restricted Brush command runs under Landlock whether or
/// not the host allows unprivileged user namespaces. Core refused the worker
/// on a host that allows them; the `Userns Proofs` lane runs this with them on.
#[cfg(all(target_os = "linux", feature = "linux-landlock"))]
async fn fs_restricted_command_runs_under_landlock() {
    if !agent_bridle_core::landlock_is_supported() {
        // The `Userns Proofs` lane sets the flag: a runner without Landlock
        // fails the lane instead of passing it unproven.
        assert!(
            std::env::var_os("BRIDLE_REQUIRE_LANDLOCK").is_none(),
            "BRIDLE_REQUIRE_LANDLOCK is set, but this kernel lacks Landlock"
        );
        eprintln!("skipping: kernel lacks Landlock");
        return;
    }
    let dir = unique_temp("fs-restricted");
    std::fs::create_dir_all(&dir).expect("create the granted directory");
    let caveats = Caveats {
        fs_write: Scope::only([dir.to_string_lossy().into_owned()]),
        ..Caveats::top()
    };
    let out = tool()
        .invoke(
            serde_json::json!({ "cmd": format!("echo written > '{}/out'", dir.display()) }),
            &ctx(caveats),
        )
        .await
        .expect("an fs-restricted Brush command must run");
    assert_ne!(out["denied"], true, "{out}");
    // The worker ran under the OS fence: the result names Landlock.
    assert_eq!(out["sandbox_kind"], "landlock", "{out}");
    assert_eq!(
        std::fs::read_to_string(dir.join("out")).expect("the command wrote its file"),
        "written\n",
        "{out}"
    );
    // A write outside the grant must not land. Brush's own open check (L2) or
    // the fence (L3) refuses it; the Landlock proof is the `sandbox_kind`
    // assertion above, not this one.
    let outside = unique_temp("fs-restricted-outside");
    std::fs::create_dir_all(&outside).expect("create the directory outside the grant");
    let _ = tool()
        .invoke(
            serde_json::json!({ "cmd": format!("echo escaped > '{}/out'", outside.display()) }),
            &ctx(Caveats {
                fs_write: Scope::only([dir.to_string_lossy().into_owned()]),
                ..Caveats::top()
            }),
        )
        .await;
    assert!(
        !outside.join("out").exists(),
        "a write outside the grant must be refused"
    );
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&outside);
}

/// A restricted filesystem grant is never silently downgraded to the L2
/// interceptor when this build has no OS backend for the worker boundary.
#[cfg(not(any(
    feature = "linux-landlock",
    feature = "macos-seatbelt",
    feature = "windows-appcontainer"
)))]
async fn restricted_filesystem_without_l3_refuses_before_execution() {
    let marker = unique_temp("l3-refusal");
    let caveats = Caveats {
        fs_write: Scope::only([marker.to_string_lossy().into_owned()]),
        ..Caveats::top()
    };
    let result = tool()
        .invoke(
            serde_json::json!({ "cmd": format!("echo escaped > '{}'", marker.display()) }),
            &ctx(caveats),
        )
        .await;

    assert!(result.is_err(), "restricted fs must fail closed without L3");
    assert!(!marker.exists(), "refused command must not execute");
}

/// The schema's `env` seam now reaches the shell (EPIC #1243 Leg 2). Before
/// this, brush silently DROPPED `args["env"]` — a caller var expanded to empty.
/// This is the regression guard: a passed var expands inside the confined shell.
async fn env_seam_delivers_caller_vars_to_the_shell() {
    let out = tool()
        .invoke(
            serde_json::json!({
                "cmd": "echo \"$NEWT_SEAM_PROBE\"",
                "env": { "NEWT_SEAM_PROBE": "delivered" },
            }),
            &ctx(Caveats::top()),
        )
        .await
        .expect("invoke");

    assert_ne!(out["denied"], true, "{out}");
    assert_eq!(
        out["stdout"].as_str().unwrap_or("").trim(),
        "delivered",
        "the caller-provided env var must expand in the shell (was dropped before Leg 2): {out}"
    );
}

/// FIX 1 (critical #4): a confined stdin-reader must get **immediate EOF**, not
/// the operator's terminal. Before the fix `run_in_brush` seeded `STDIN_FD` from
/// the real `std::io::stdin()`, so a bare `cat`/`wc`/`grep` with no pipe read the
/// operator's fd 0 — hanging the turn and stealing keystrokes. With `STDIN_FD`
/// backed by `/dev/null`, a bare `cat` returns promptly with empty output + EOF.
/// The `tokio::time::timeout` here is the regression teeth: on the old behavior a
/// terminal fd 0 would block `cat` forever and this test would time out.
#[cfg(unix)]
async fn confined_stdin_reader_gets_eof_not_the_operator_terminal() {
    let cx = ctx(Caveats::top());
    let tool = tool();
    // Path-separator form runs the real external `/bin/cat` (the carried-coreutils
    // `cat` shim would otherwise re-exec this non-dispatch test binary); an
    // external child inherits the shell's STDIN_FD, so this proves the null fd
    // reaches spawned children.
    let invoke = tool.invoke(serde_json::json!({ "cmd": "/bin/cat" }), &cx);
    let out = tokio::time::timeout(Duration::from_secs(10), invoke)
        .await
        .expect("a confined stdin-reader must not block on the operator terminal")
        .expect("invoke");

    assert_eq!(out["exit_code"], 0, "cat on /dev/null exits 0: {out}");
    assert_eq!(
        out["stdout"], "",
        "stdin is /dev/null → cat reads immediate EOF, empty output: {out}"
    );
}

/// FIX 3 (critical #2/#8): the brush path had NO wall-clock timeout and hardcoded
/// `timed_out:false`, so a grinding/blocking confined command ran unbounded. With
/// a ceiling, a command that outlasts it is cut AT the ceiling — `timed_out:true`,
/// exit 124 — not after the command's full duration.
///
/// A short `sleep` (not the 30s of the field repro) keeps this real-spawn test
/// fast. The supervisor terminates the worker process group at the ceiling; the
/// next test separately proves a background descendant cannot survive it.
#[cfg(unix)]
async fn confined_run_is_bounded_by_the_wall_clock_ceiling() {
    let cx = ctx(Caveats::top());
    let tool = tool().with_timeout(Duration::from_secs(1));
    let start = std::time::Instant::now();
    let out = tokio::time::timeout(
        Duration::from_secs(20),
        tool.invoke(serde_json::json!({ "cmd": "sleep 3" }), &cx),
    )
    .await
    .expect("invoke must return at the ~1s ceiling, not after the sleep completes")
    .expect("invoke");
    let elapsed = start.elapsed();

    assert!(
        elapsed < Duration::from_secs(3),
        "the run must be cut at the ~1s ceiling, took {elapsed:?}: {out}"
    );
    assert_eq!(out["timed_out"], true, "timed_out must be raised: {out}");
    assert_eq!(out["exit_code"], 124, "the timeout exit code is 124: {out}");
}

#[cfg(unix)]
async fn timeout_kills_worker_descendants() {
    let marker = unique_temp("timeout-descendant");
    let _ = std::fs::remove_file(&marker);
    let tool = tool().with_timeout(Duration::from_millis(150));
    let out = tool
        .invoke(
            serde_json::json!({
                "cmd": format!("(sleep 1; touch '{}') & wait", marker.display())
            }),
            &ctx(Caveats::top()),
        )
        .await
        .expect("invoke");
    assert_eq!(out["timed_out"], true, "{out}");
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert!(
        !marker.exists(),
        "a descendant must not survive the worker timeout"
    );
}

/// #373-C: a background descendant that outlives the worker and keeps the
/// inherited stdout/stderr writers open must not be able to hang the supervisor
/// or leave a terminal that claims completion while a writer is still alive.
///
/// The command exits immediately while a descendant sleeps far longer than this
/// test would tolerate. The supervisor owns the worker's process group, so it
/// reaps the tree on the NORMAL completion path — not only on timeout — and the
/// framed stream reaches end-of-stream instead of blocking on the surviving dup.
///
/// Honesty about strength: this is a GUARD, not a proven-failing regression.
/// With the tree reap disabled it still passes on Linux, because Brush does not
/// leave this descendant holding the worker's own stdout — so the hazard the
/// reap closes could not be reproduced through the public tool. The test pins
/// the properties that must never regress (prompt completion, complete
/// transcript, no surviving descendant); the reap makes them true by
/// construction rather than by luck.
///
/// The positive control matters regardless: without it, a lane where the marker
/// simply cannot be written would pass this test for the wrong reason.
#[cfg(unix)]
async fn a_background_descendant_cannot_hang_or_falsify_normal_completion() {
    let tool = tool().with_timeout(Duration::from_secs(30));
    let cx = ctx(Caveats::top());

    // Positive control: this lane can create a marker from the shell at all.
    let control = unique_temp("descendant-control");
    let _ = std::fs::remove_file(&control);
    tool.invoke(
        serde_json::json!({"cmd": format!("touch '{}'", control.display())}),
        &cx,
    )
    .await
    .expect("control invoke");
    assert!(
        control.exists(),
        "positive control failed: this lane cannot write a marker, so the \
         descendant assertion below would pass vacuously"
    );

    let marker = unique_temp("normal-descendant");
    let _ = std::fs::remove_file(&marker);
    // No `wait`: the command completes at once and leaves the descendant running.
    let invocation = tool.invoke(
        serde_json::json!({
            "cmd": format!("(sleep 5; touch '{}') & echo done", marker.display())
        }),
        &cx,
    );
    let out = tokio::time::timeout(Duration::from_secs(10), invocation)
        .await
        .expect("a surviving descendant must not hang the supervisor")
        .expect("invoke");

    assert_eq!(out["timed_out"], false, "{out}");
    assert_eq!(out["exit_code"], 0, "{out}");
    assert!(
        out["stdout"].as_str().unwrap_or_default().contains("done"),
        "the transcript must still be complete: {out}"
    );

    // The terminal was honest: by the time it was reported, the tree was gone.
    tokio::time::sleep(Duration::from_secs(7)).await;
    assert!(
        !marker.exists(),
        "a descendant survived a terminal that claimed the execution was complete"
    );
}

/// HOME crosses the seam — the concrete #783-class motivation: without it,
/// `~` expansion and HOME-relative tooling misbehave under the brush engine.
/// Nothing ambient leaks in (do_not_inherit_env); only the passed value shows.
async fn env_seam_delivers_home_for_tilde_class_tooling() {
    let out = tool()
        .invoke(
            serde_json::json!({
                "cmd": "echo \"$HOME\"",
                "env": { "HOME": "/seam/home" },
            }),
            &ctx(Caveats::top()),
        )
        .await
        .expect("invoke");

    assert_eq!(
        out["stdout"].as_str().unwrap_or("").trim(),
        "/seam/home",
        "HOME must cross the import surface: {out}"
    );
}

/// The vacuous-green gap the two tests above shared: `echo "$VAR"` is a brush
/// BUILTIN, so it reads brush's own internal variable table directly — it
/// would pass identically whether or not the seeded variable was ever
/// `.export()`ed, since export only controls what a *spawned child process*
/// inherits, never brush's own expansion. `ShellVariable::new` defaults
/// `exported: false`; `set_global` alone never flips it. Found live: a real
/// confined `run_command` dispatch showed only `PWD`/`SHLVL`/`_` in `env |
/// sort`'s output — none of PATH/HOME/USER, despite this file's own tests all
/// passing. `/usr/bin/env` (never a shell builtin) is this test's ground
/// truth: it can only print what its OWN process actually inherited.
async fn env_seam_vars_reach_a_real_spawned_childs_environment() {
    let out = tool()
        .invoke(
            serde_json::json!({
                "cmd": "env",
                "env": { "NEWT_SEAM_EXPORT_PROBE": "reached-the-child" },
            }),
            &ctx(Caveats::top()),
        )
        .await
        .expect("invoke");

    assert_ne!(out["denied"], true, "{out}");
    let stdout = out["stdout"].as_str().unwrap_or("");
    assert!(
        stdout
            .lines()
            .any(|line| line == "NEWT_SEAM_EXPORT_PROBE=reached-the-child"),
        "the caller-provided env var must reach a REAL spawned child's \
         environment, not just brush's own variable table (a `set_global` \
         without `.export()` passes `echo \"$VAR\"` yet still fails this): \
         {out}"
    );
}

/// The two halves of the child-environment contract, checked against a REAL
/// spawned child (`env` is never a shell builtin), so a `set_global` without
/// `.export()` cannot pass:
///
/// * the seeded PATH and the caller's `env` seam ARE in the child's
///   environment — without PATH a toolchain cannot find its own helpers
///   (`rustc` reports "linker `cc` not found" from an otherwise fine host);
/// * a variable that exists only in the AMBIENT process environment and was
///   NOT passed through the seam is ABSENT: `do_not_inherit_env` still holds,
///   so exporting the seeded set widened nothing.
async fn a_child_gets_the_seeded_path_and_the_seam_but_no_ambient_variable() {
    const AMBIENT: &str = "BRIDLE_AMBIENT_MUST_NOT_LEAK";
    // SAFETY: this runner executes its cases sequentially on one thread.
    unsafe { std::env::set_var(AMBIENT, "ambient-secret") };
    let out = tool()
        .invoke(
            serde_json::json!({
                "cmd": "env",
                "env": { "BRIDLE_SEAM_PROBE": "passed" },
            }),
            &ctx(Caveats::top()),
        )
        .await
        .expect("invoke");
    unsafe { std::env::remove_var(AMBIENT) };

    assert_ne!(out["denied"], true, "{out}");
    let stdout = out["stdout"].as_str().unwrap_or("");
    let has = |name: &str| stdout.lines().any(|l| l.starts_with(&format!("{name}=")));
    assert!(has("PATH"), "the seeded PATH must reach the child: {out}");
    assert!(
        stdout.lines().any(|l| l == "BRIDLE_SEAM_PROBE=passed"),
        "a seam variable must reach the child: {out}"
    );
    assert!(
        !stdout.contains("ambient-secret") && !has(AMBIENT),
        "an ambient variable that was not passed must NOT reach the child: {out}"
    );
}

/// #490: Brush fences loader/hook names out of the caller `env`, like safe-subset.
#[cfg(unix)]
async fn brush_loader_hook_env_vars_are_fenced_out() {
    let out = tool()
        .invoke(
            serde_json::json!({
                "cmd": "env",
                "env": {"LD_PRELOAD": "/evil.so", "BASH_ENV": "/evil", "SAFE_VAR": "keep"},
            }),
            &ctx(Caveats::top()),
        )
        .await
        .expect("invoke");
    let stdout = out["stdout"].as_str().unwrap_or_default();
    assert!(!stdout.contains("LD_PRELOAD"), "{stdout}");
    assert!(!stdout.contains("BASH_ENV"), "{stdout}");
    assert!(stdout.contains("SAFE_VAR=keep"), "{stdout}");
}

/// #490: Brush honors a per-call `timeout_secs`.
#[cfg(unix)]
async fn brush_honors_timeout_secs() {
    // The engine is configured for 3s; the call asks for 1s.
    let out = tool()
        .with_timeout(std::time::Duration::from_secs(3))
        .invoke(
            serde_json::json!({"cmd": "while :; do :; done", "timeout_secs": 1}),
            &ctx(Caveats::top()),
        )
        .await
        .expect("timeout envelope");
    assert_eq!(out["timed_out"], true, "{out}");
    assert_eq!(out["exit_code"], 124, "{out}");
    assert!(
        out["stderr"].as_str().unwrap().contains("after 1s"),
        "{out}"
    );
}

#[cfg(unix)]
async fn posix_discovery_does_not_authorize_execution() {
    let out = tool()
        .invoke(
            serde_json::json!({
                "cmd": "which /bin/sh; /bin/sh -c 'printf SHOULD_NOT_RUN'",
                "env": {"PATH": ""},
            }),
            &ctx(Caveats {
                exec: Scope::none(),
                ..Caveats::top()
            }),
        )
        .await
        .unwrap();
    let seatbelt = out["sandbox_kind"] == "seatbelt";
    let lookup = if seatbelt { "" } else { "/bin/sh\n" };
    eprintln!(
        "posix discovery: sandbox={}; exec={}; lookup={:?}",
        out["sandbox_kind"].as_str().unwrap(),
        out["enforcement"]["exec"].as_str().unwrap(),
        out["stdout"].as_str().unwrap()
    );
    // Seatbelt can hide an ungranted executable from command -v's X_OK check.
    assert_eq!(out["stdout"], lookup, "backend-aware lookup: {out}");
    assert_eq!(out["denied"], true, "{out}");
    assert!(
        !out["stdout"].as_str().unwrap().contains("SHOULD_NOT_RUN"),
        "{out}"
    );
    assert_eq!(
        out["enforcement"]["exec"],
        if seatbelt { "kernel" } else { "interceptor" },
        "{out}"
    );
    assert!(
        out["denials"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["kind"] == "exec" && d["target"] == "/bin/sh"),
        "{out}"
    );
}

#[cfg(unix)]
async fn posix_discovery_preserves_line_numbers() {
    for (command, expected) in posix_discovery::line_number_cases() {
        let out = tool()
            .invoke(serde_json::json!({"cmd": command}), &ctx(Caveats::top()))
            .await
            .unwrap();
        assert_eq!(out["exit_code"], 0, "{command}: {out}");
        assert_eq!(out["stdout"], expected, "{command}: {out}");
        assert_eq!(out["stderr"], "", "{command}: {out}");
    }
}

#[cfg(unix)]
async fn posix_discovery_preserves_error_line_numbers() {
    for (command, line, column) in [
        (
            "echo 'unterminated",
            1,
            agent_bridle_tool_shell::with_posix_command_discovery("").len() + 6,
        ),
        ("echo ok\necho 'unterminated", 2, 6),
    ] {
        let out = tool()
            .invoke(serde_json::json!({"cmd": command}), &ctx(Caveats::top()))
            .await
            .unwrap();
        assert_ne!(out["exit_code"], 0, "{out}");
        let stderr = out["stderr"].as_str().unwrap();
        eprintln!("Brush user line {line}, diagnostic column {column}: {stderr:?}");
        assert!(stderr.contains(&format!("at {line},{column} ")), "{out}");
    }
}

async fn literal_shell_words_match_real_brush_argv() {
    use agent_bridle_tool_shell::literal_shell_word;

    let dir = unique_temp("literal-words");
    std::fs::create_dir(&dir).unwrap();
    for name in ["a", "b", "x", "x.rs", "ab"] {
        std::fs::write(dir.join(name), "").unwrap();
    }
    let cases: Vec<_> = static_word_cases()
        .into_iter()
        .chain([
            ("$'x'", None),
            (r"$'a\tb'", None),
            (r#"$"x""#, None),
            ("~", None),
            ("~/x", None),
            ("~root", None),
            ("# comment", None),
            ("x # comment", None),
            (" x", None),
            ("x ", None),
            ("x\t", None),
            ("x\n", None),
            ("a b", None),
            ("<<<x", None),
            ("x <<<y", None),
            ("$HOME", None),
            ("$(printf x)", None),
            ("x\\\ny", None),
            ("x\\", None),
            ("'unterminated", None),
            ("o/r", Some("o/r")),
            ("if", Some("if")),
            ("sh", Some("sh")),
            (r#""two words""#, Some("two words")),
            (r"two\ words", Some("two words")),
            ("'$(touch file)'", Some("$(touch file)")),
            (r#""""#, Some("")),
            (r"\$HOME", Some("$HOME")),
            (r"\*.rs", Some("*.rs")),
            (r#""*.rs""#, Some("*.rs")),
            ("'a'\"b\"c", Some("abc")),
            (r#""a\qb""#, Some(r"a\qb")),
            ("'café ü'", Some("café ü")),
        ])
        .collect();
    let mut mismatches = Vec::new();
    for &(source, expected) in &cases {
        let claim = literal_shell_word(source).ok();
        let cmd =
            format!("capture_argv() {{ printf '%s\\0' \"$#\" \"$@\"; }}; capture_argv {source}");
        let out = tool()
            .invoke(
                serde_json::json!({"cmd": cmd, "cwd": dir, "env": {"HOME": dir}}),
                &ctx(Caveats::top()),
            )
            .await
            .unwrap();
        let actual = if out["exit_code"] == 0 {
            let mut fields = out["stdout"].as_str().unwrap().split_terminator('\0');
            let count: usize = fields.next().unwrap().parse().expect("argument count");
            let argv: Vec<_> = fields.collect();
            assert_eq!(argv.len(), count, "framed argv for {source:?}: {out}");
            Some(argv)
        } else {
            None
        };
        let agrees = claim
            .as_deref()
            .is_none_or(|literal| actual.as_deref() == Some(&[literal]));
        if !agrees || claim.as_deref() != expected {
            mismatches.push(format!("{source:?}: helper={claim:?}, Brush={actual:?}"));
        }
    }
    std::fs::remove_dir_all(&dir).unwrap();
    eprintln!(
        "literal helper differential: {} cases, {} mismatches",
        cases.len(),
        mismatches.len()
    );
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

// Model: gpt-6.3-astra | Harness: Codex CLI | Operator: Shawn Hartsock | Time: 10:33 EST | Date: 2026-12-27
