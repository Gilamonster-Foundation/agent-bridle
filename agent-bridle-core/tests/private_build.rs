//! `ChildNetworkPolicy::PrivateBuild` on a real kernel, through core's public
//! spawn funnel (`Gate::authorize`, then `ConfinedCommand::spawn`), never
//! `build_isolation::confine` itself. The child is this test binary's `child`
//! fixture, which reports what it reached in one `PROBE` line.
//!
//! A leg whose prerequisite is missing skips. It fails instead when
//! `BRIDLE_REQUIRE_LANDLOCK` is set (every leg) or `BRIDLE_REQUIRE_USERNS` is
//! set (the private leg).

#![cfg(all(target_os = "linux", feature = "linux-landlock"))]

use agent_bridle_core::{
    landlock_is_supported, BuildIsolation, Caveats, ChildNetworkPolicy, ConfinedCommand,
    ConfinedStdio, Gate, SandboxPolicy, Scope, Tool, ToolContext, ToolResult,
};
use agent_bridle_fdguard::build_isolation::{FALLBACK, PRIVATE};
use std::collections::BTreeMap;
use std::io;
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

const PORT: &str = "BRIDLE_PRIVATE_BUILD_PORT";
const MARKER: &str = "BRIDLE_PRIVATE_BUILD_MARKER";
const RUN: &str = "BRIDLE_PRIVATE_BUILD_RUN";
const LANDLOCK: &str = "BRIDLE_REQUIRE_LANDLOCK";
const USERNS: &str = "BRIDLE_REQUIRE_USERNS";

/// Not a test: the confined child. One `PROBE` line of errnos (0 for
/// success): a UDP socket, a loopback listener, a connection to the host's
/// listener, a write in /tmp and a write in the run directory; then the
/// object it finds at Git's exec-path alias.
#[test]
#[ignore = "child-process entrypoint run by the legs below"]
fn child() {
    let (Ok(port), Ok(marker), Ok(run)) = (
        std::env::var(PORT),
        std::env::var(MARKER),
        std::env::var(RUN),
    ) else {
        return;
    };
    fn errno<T>(result: io::Result<T>) -> i32 {
        result
            .err()
            .map_or(0, |error| error.raw_os_error().unwrap_or(-1))
    }
    println!(
        "\nPROBE inet={} bind={} connect={} tmp={} run={} git={}",
        errno(UdpSocket::bind(("127.0.0.1", 0))),
        errno(TcpListener::bind(("127.0.0.1", 0))),
        errno(TcpStream::connect((
            "127.0.0.1",
            port.parse::<u16>().unwrap()
        ))),
        errno(std::fs::write(marker, "probe")),
        errno(std::fs::write(Path::new(&run).join("probe"), "probe")),
        git_alias().map_or(String::new(), |alias| object(&alias)),
    );
}

/// A file's object identity, `device:inode`.
fn object(path: &Path) -> String {
    std::fs::metadata(path).map_or(String::new(), |meta| {
        format!("{}:{}", meta.dev(), meta.ino())
    })
}

/// The copy of itself that a Git installed in /usr/bin re-executes.
fn git_alias() -> Option<PathBuf> {
    ["/usr/lib/git-core/git", "/usr/libexec/git-core/git"]
        .into_iter()
        .find_map(|alias| Path::new(alias).canonicalize().ok())
}

/// `/usr/bin/git`, when this host has the pair a private build binds: a
/// distinct, byte-identical [`git_alias`], with both reached through
/// directories that are root-owned and writable by no group or other.
fn bound_git() -> Option<PathBuf> {
    let primary = Path::new("/usr/bin/git").canonicalize().ok()?;
    let alias = git_alias()?;
    let root_owned = |path: &Path| {
        path.ancestors().all(|part| {
            std::fs::symlink_metadata(part)
                .is_ok_and(|meta| meta.uid() == 0 && meta.mode() & 0o022 == 0)
        })
    };
    let pair = primary.parent() == Some(Path::new("/usr/bin"))
        && object(&primary) != object(&alias)
        && root_owned(&primary)
        && root_owned(&alias)
        && std::fs::read(&primary).ok()? == std::fs::read(&alias).ok()?;
    pair.then_some(primary)
}

/// An empty run directory the test owns in the host's /tmp, an unused name
/// beside it, and a listener on the host's loopback.
struct Fixture {
    run: PathBuf,
    marker: PathBuf,
    listener: TcpListener,
}

impl Fixture {
    fn new() -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        // Literally /tmp, whatever TMPDIR says: that is what the mount covers.
        let run = format!(
            "/tmp/agent-bridle-private-build-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        );
        std::fs::create_dir(&run).unwrap();
        Self {
            marker: PathBuf::from(format!("{run}.marker")),
            run: PathBuf::from(run),
            listener: TcpListener::bind(("127.0.0.1", 0)).unwrap(),
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.run);
        let _ = std::fs::remove_file(&self.marker);
    }
}

struct Probe;

#[async_trait::async_trait]
impl Tool for Probe {
    fn name(&self) -> &str {
        "private_build"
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

fn exe() -> String {
    std::env::current_exe()
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned()
}

/// `net: none`, nothing readable or writable beyond the backend's base, and
/// exec of this test binary only.
fn caveats() -> Caveats {
    Caveats {
        fs_read: Scope::none(),
        fs_write: Scope::none(),
        exec: Scope::only([exe()]),
        net: Scope::none(),
        ..Caveats::top()
    }
}

/// Spawn `program`, this test binary or a link to it, through the funnel under
/// `PrivateBuild` with Landlock filesystem ABI floor `floor`: the isolation
/// the funnel reports, the child's stderr and its `PROBE` fields.
#[track_caller]
fn run(
    fixture: &Fixture,
    program: &str,
    floor: u32,
    caveats: &Caveats,
    scratch: Vec<PathBuf>,
) -> (Option<BuildIsolation>, String, BTreeMap<String, String>) {
    let cx = Gate::new(0).authorize(&Probe, caveats).expect("authorize");
    let policy = SandboxPolicy {
        child_network: ChildNetworkPolicy::PrivateBuild,
        landlock_abi_floor: floor,
        ..SandboxPolicy::default()
    };
    let confined = ConfinedCommand::new(program)
        .args(["--exact", "child", "--ignored", "--nocapture"])
        .env(
            PORT,
            fixture.listener.local_addr().unwrap().port().to_string(),
        )
        .env(MARKER, &fixture.marker)
        .env(RUN, &fixture.run)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .stdin(ConfinedStdio::Null)
        .stdout(ConfinedStdio::Piped)
        .stderr(ConfinedStdio::Piped)
        .sandbox_policy(Arc::new(policy))
        .private_build_scratch(scratch)
        .spawn(&cx)
        .expect("the funnel spawns the child");
    let isolation = confined.build_isolation;
    let output = confined.child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let line = stdout
        .lines()
        .find_map(|line| line.strip_prefix("PROBE "))
        .unwrap_or_else(|| panic!("the child did not report:\n{stdout}\n{stderr}"));
    let fields = line
        .split(' ')
        .filter_map(|field| field.split_once('='))
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect();
    (isolation, stderr, fields)
}

#[track_caller]
fn check(what: &str, fields: &BTreeMap<String, String>, expected: &[(&str, &str)]) {
    for (key, value) in expected {
        let actual = fields.get(*key).map(String::as_str);
        assert_eq!(actual, Some(*value), "{what}: {key} in {fields:?}");
    }
}

/// Whether to skip for a missing prerequisite. Fails instead when `required`
/// is set, so a lane that requires the proof cannot pass without it.
fn skip_unless(present: bool, required: &str, what: &str) -> bool {
    if present {
        return false;
    }
    assert!(
        std::env::var_os(required).is_none(),
        "{required} is set: {what}"
    );
    eprintln!("skipping: {what}");
    true
}

fn no_landlock() -> bool {
    skip_unless(
        landlock_is_supported(),
        LANDLOCK,
        "the kernel lacks Landlock",
    )
}

/// The private mounts would hide a test binary under them, and a working
/// directory under them selects the fallback before fork.
fn hidden(required: &str) -> bool {
    let hidden = [
        std::env::current_exe().unwrap(),
        PathBuf::from(env!("CARGO_MANIFEST_DIR")),
    ]
    .iter()
    .any(|path| {
        ["/tmp", "/dev/shm"]
            .iter()
            .any(|root| path.starts_with(root))
    });
    let what = "a checkout or test binary under /tmp or /dev/shm";
    skip_unless(!hidden, required, what)
}

/// Private mode: a network namespace with its own loopback, so the host's
/// listener is refused while the child binds its own; a private /tmp whose
/// writes never reach the host; and the caller's empty run directory
/// recreated in it. A floor above the kernel's Landlock ABI changes nothing:
/// the private grants ask only for rights the kernel handles. On a host with
/// the system Git pair, the child reaches /usr/bin/git's own object under the
/// alias's name, which no grant of the child named.
#[test]
fn private_build_gives_the_child_its_own_loopback_tmp_and_run_directory() {
    if no_landlock() || hidden(USERNS) {
        return;
    }
    let git = bound_git();
    if git.is_none() {
        eprintln!("not checked: this host has no distinct system Git pair to bind");
    }
    // Floor 5 asks for IOCTL_DEV, which kernels before ABI 5 do not handle.
    for floor in [3, 5] {
        let fixture = Fixture::new();
        let scratch = vec![fixture.run.clone()];
        let (isolation, stderr, fields) = run(&fixture, &exe(), floor, &caveats(), scratch);
        // The default floor decides whether this host runs private mode at all.
        if floor == 3 && isolation == Some(BuildIsolation::DenyAllFallback) {
            let what = "unprivileged user namespaces are unavailable, or no account entry";
            skip_unless(false, USERNS, what);
            return;
        }
        let what = format!("private, floor {floor}");
        assert_eq!(isolation, Some(BuildIsolation::Private), "{what}");
        assert!(stderr.starts_with(PRIVATE), "{what}: {stderr}");
        let refused = libc::ECONNREFUSED.to_string();
        check(
            &what,
            &fields,
            &[
                ("inet", "0"),
                ("bind", "0"),
                ("connect", &refused),
                ("tmp", "0"),
                ("run", "0"),
            ],
        );
        assert!(
            !fixture.marker.exists(),
            "{what}: a private /tmp write reached the host"
        );
        let host_run = std::fs::read_dir(&fixture.run).unwrap().count();
        assert_eq!(
            host_run, 0,
            "{what}: a private run-directory write reached the host"
        );
        if let Some(git) = &git {
            check(&what, &fields, &[("git", &object(git))]);
        }
    }
}

/// The deny-all fallback, chosen before fork for a /tmp input, output or
/// program the caller did not declare as scratch, or after a private setup
/// that failed in the child, where the funnel must retry one fresh child.
/// Either way no inet socket opens.
#[test]
fn a_tmp_input_or_a_failed_private_setup_runs_the_child_under_deny_all() {
    if no_landlock() || hidden(LANDLOCK) {
        return;
    }
    let fixture = Fixture::new();
    let input = Caveats {
        fs_read: Scope::only([fixture.run.to_str().unwrap().to_owned()]),
        ..caveats()
    };
    // Private mode would keep these writes in its own /tmp, off the host.
    let output = Caveats {
        fs_write: Scope::only([fixture.run.to_str().unwrap().to_owned()]),
        ..caveats()
    };
    // A granted program under /tmp, which the private /tmp would hide: exec
    // would fail with ENOENT.
    let program = fixture.run.join("child");
    std::fs::hard_link(exe(), &program)
        .or_else(|_| std::fs::copy(exe(), &program).map(drop))
        .unwrap();
    let program = program.to_str().unwrap().to_owned();
    let tmp_program = Caveats {
        exec: Scope::only([program.clone()]),
        ..caveats()
    };
    // The private passwd file is written here after the namespaces and mounts
    // exist; a scratch directory in its way fails that setup in the child (a
    // host without user namespaces fails earlier). Were the file moved, this
    // route would run private and fail, not pass without a retry.
    let collision = PathBuf::from("/tmp/.agent-bridle-build-passwd");
    let eacces = libc::EACCES.to_string();
    for (route, program, caveats, scratch) in [
        ("a /tmp input", exe(), input, vec![]),
        ("a /tmp output", exe(), output, vec![]),
        ("a /tmp program", program, tmp_program, vec![]),
        ("a failed private setup", exe(), caveats(), vec![collision]),
    ] {
        let (isolation, stderr, fields) = run(&fixture, &program, 3, &caveats, scratch);
        assert_eq!(isolation, Some(BuildIsolation::DenyAllFallback), "{route}");
        assert!(stderr.starts_with(FALLBACK), "{route}: {stderr}");
        let expected = ["inet", "bind", "connect"].map(|key| (key, eacces.as_str()));
        check(route, &fields, &expected);
    }
}

/// Without `net: none` the mode is inert: no isolation reported, no line, and
/// the host's listener answers, the control for the private leg's refusal.
#[test]
fn private_build_is_inert_unless_net_is_none() {
    if no_landlock() {
        return;
    }
    let fixture = Fixture::new();
    let granted = Caveats {
        net: Scope::All,
        ..caveats()
    };
    let scratch = vec![fixture.run.clone()];
    let (isolation, stderr, fields) = run(&fixture, &exe(), 3, &granted, scratch);
    assert_eq!(isolation, None);
    assert!(!stderr.contains("Build isolation:"), "{stderr}");
    check("inert", &fields, &[("connect", "0")]);
}

// Model: claude-opus-5-5 | Harness: Claude Code 2.1.345 | Operator: Shawn Hartsock | Time: 18:50 UTC | Date: 2026-12-12
