//! #1599. A host-wide sandbox probe used to say nothing about the child
//! asking for a broker operation. Exercise the real one-child channel.
#[path = "../src/spawn/resource_test_dir.rs"]
mod resource_test_dir;

use agent_bridle_core::{
    Caveats, ChildNetworkPolicy, ConfinedCommand, ConfinedStdio, Gate, IsolatedSession,
    SandboxPolicy, Scope, Tool, ToolContext, ToolResult,
};
use resource_test_dir::ResourceDir;
use std::io::{self, Write};
use std::path::Path;
use std::time::Duration;

struct Probe;

#[async_trait::async_trait]
impl Tool for Probe {
    fn name(&self) -> &str {
        "isolated-session-test"
    }

    fn schema(&self) -> serde_json::Value {
        serde_json::Value::Null
    }

    async fn invoke(&self, _: serde_json::Value, _: &ToolContext) -> ToolResult<serde_json::Value> {
        Ok(serde_json::Value::Null)
    }
}

fn granted(image: &Path) -> ToolContext {
    let path = image.to_str().unwrap().to_owned();
    let grant = Caveats {
        exec: Scope::only([path.clone()]),
        fs_read: Scope::only([path]),
        fs_write: Scope::none(),
        net: Scope::none(),
        ..Caveats::top()
    };
    Gate::new(0).authorize(&Probe, &grant).unwrap()
}

fn child(image: &Path, role: &str) {
    #[cfg(target_os = "linux")]
    if role == "ordinary" {
        use rustix::net::{socketpair, AddressFamily, SocketFlags, SocketType};
        use std::os::unix::net::{UnixDatagram, UnixStream};
        assert_eq!(
            UnixDatagram::unbound().unwrap_err().raw_os_error(),
            Some(libc::EACCES)
        );
        assert_eq!(
            UnixDatagram::pair().unwrap_err().raw_os_error(),
            Some(libc::EACCES)
        );
        assert!(
            UnixStream::pair().is_ok(),
            "private stream IPC remains available"
        );
        socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .expect("private sequenced IPC remains available");
        return;
    }
    assert_eq!(std::env::args_os().count(), 1);
    // #1599: the instrumented executable sets this exact marker before
    // main, even when started with an empty environment. Reject every
    // inherited value in normal builds and every other value during coverage.
    const INIT: &str = "__LLVM_PROFILE_RT_INIT_ONCE";
    assert!(
        std::env::vars_os().all(|(key, value)| {
            option_env!("CARGO_LLVM_COV") == Some("1") && key == INIT && value == INIT
        }),
        "the isolated child inherited an environment entry"
    );
    let sentinel = image.with_file_name("fixture-only");
    assert!(std::fs::read(&sentinel).is_err());
    assert!(std::fs::write(&sentinel, b"changed").is_err());
    // No external addresses, connections or real credentials are involved.
    #[cfg(target_os = "linux")]
    {
        use std::net::{TcpListener, UdpSocket};
        use std::os::unix::net::{UnixDatagram, UnixStream};
        for address in ["127.0.0.1:0", "[::1]:0"] {
            assert!(TcpListener::bind(address).is_err());
            assert!(UdpSocket::bind(address).is_err());
        }
        assert!(UnixDatagram::unbound().is_err());
        assert!(UnixStream::pair().is_err());
        assert!(std::thread::Builder::new().spawn(|| ()).is_err());
    }
    if role == "silent" {
        let _ = io::stdin().read_line(&mut String::new());
        return;
    }
    let label = if role == "invalid" {
        "not a label"
    } else {
        "fixture.read"
    };
    println!("{label}");
    io::stdout().flush().unwrap();
    let mut input = String::new();
    io::stdin().read_line(&mut input).unwrap();
    assert_eq!(input, "accepted\n");
}

#[cfg(all(
    target_os = "linux",
    feature = "linux-landlock",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn supported() -> bool {
    agent_bridle_core::landlock_net_is_supported()
}

#[cfg(not(all(
    target_os = "linux",
    feature = "linux-landlock",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
fn supported() -> bool {
    false
}

fn main() {
    let argv0 = std::env::args_os().next().unwrap();
    let path = Path::new(&argv0);
    #[cfg(target_os = "linux")]
    if std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "--agent-bridle-worker")
    {
        child(path, "ordinary");
        // A native child of the fixed worker must keep its socket policy.
        let nested = std::env::current_dir().unwrap().join("ordinary");
        assert!(std::process::Command::new(nested)
            .status()
            .unwrap()
            .success());
        return;
    }
    if let Some(role @ ("probe" | "invalid" | "silent" | "ordinary")) =
        path.file_stem().and_then(|s| s.to_str())
    {
        child(path, role);
        return;
    }
    let executable = std::env::current_exe().unwrap();
    let dir = ResourceDir::new_in(executable.parent().unwrap());
    let fixture = |name: &str| {
        let image = dir
            .0
            .join(name)
            .with_extension(std::env::consts::EXE_EXTENSION);
        std::fs::copy(&executable, &image).unwrap();
        image
    };
    // #1599. The two ordinary denied-network profiles must also prevent
    // host-local socket creation, including the private build fallback.
    let ordinary = fixture("ordinary");
    for policy in [
        ChildNetworkPolicy::DenyDirectAndLocal,
        ChildNetworkPolicy::PrivateBuildNoLocal,
    ] {
        let spawned = ConfinedCommand::new(ordinary.display().to_string())
            .sandbox_policy(std::sync::Arc::new(SandboxPolicy {
                child_network: policy,
                ..SandboxPolicy::default()
            }))
            .stdin(ConfinedStdio::Null)
            .stdout(ConfinedStdio::Piped)
            .stderr(ConfinedStdio::Piped)
            .spawn(&granted(&ordinary));
        if !supported() {
            assert!(spawned.is_err(), "{policy:?} must fail closed");
            continue;
        }
        let child = spawned.unwrap();
        assert_eq!(child.mechanism.child_network(), policy);
        assert_eq!(child.build_isolation.is_some(), policy.is_private_build());
        let out = child.child.wait_with_output().unwrap();
        assert!(out.status.success(), "{policy:?}: {out:?}");

        #[cfg(target_os = "linux")]
        {
            let worker_context = Gate::new(0)
                .authorize(
                    &Probe,
                    &Caveats {
                        fs_read: Scope::only([dir.0.to_str().unwrap().to_owned()]),
                        fs_write: Scope::none(),
                        exec: Scope::only([ordinary.to_str().unwrap().to_owned()]),
                        net: Scope::none(),
                        ..Caveats::top()
                    },
                )
                .unwrap();
            let mut worker = agent_bridle_core::SandboxedWorker::brush()
                .sandbox_policy(std::sync::Arc::new(SandboxPolicy {
                    child_network: policy,
                    ..SandboxPolicy::default()
                }))
                .spawn(&worker_context, "fixture", &dir.0)
                .unwrap();
            assert_eq!(worker.mechanism.child_network(), policy);
            assert_eq!(worker.build_isolation.is_some(), policy.is_private_build());
            assert!(worker.child.wait().unwrap().success(), "{policy:?} worker");
            eprintln!(
                "{policy:?} verified in command, worker and descendant. Build isolation {:?}",
                worker.build_isolation
            );
        }
    }

    let image = fixture("probe");
    let sentinel = image.with_file_name("fixture-only");
    std::fs::write(&sentinel, b"unchanged").unwrap();
    let cx = granted(&image);
    let budget = Duration::from_secs(10);
    assert!(IsolatedSession::spawn(&cx, &image, Duration::ZERO).is_err());
    assert!(IsolatedSession::spawn(&cx, &image, Duration::from_secs(61)).is_err());
    assert!(IsolatedSession::spawn(&granted(&sentinel), &image, budget).is_err());
    let session = IsolatedSession::spawn(&cx, &image, budget);
    if !supported() {
        assert!(session.is_err(), "unsupported backends must refuse");
        eprintln!("Unsupported host refused both socket profiles and the isolated session");
        return;
    }

    let mut session = session.unwrap();
    let evidence = session.evidence().unwrap();
    evidence.recheck().unwrap();
    assert_eq!(evidence.capability(), "fixture.read");
    assert_eq!(
        evidence.request_id(),
        content_addressable::RawContentId::from_content(b"fixture.read")
    );
    assert!(!evidence.fence_id().0.to_string().is_empty());
    evidence.reply(b"accepted").unwrap();
    assert!(session.evidence().is_err(), "one request only");
    assert!(session.finish().unwrap().success());
    assert_eq!(std::fs::read(sentinel).unwrap(), b"unchanged");

    // An earlier successful read is insufficient. The owner enforces
    // this deadline even while the host is holding the request.
    let mut expired = IsolatedSession::spawn(&cx, &image, Duration::from_secs(1)).unwrap();
    let request = expired.evidence().unwrap();
    std::thread::sleep(Duration::from_secs(1));
    assert!(request.recheck().is_err());
    assert!(request.reply(b"accepted").is_err());
    // The later finish may observe either a timeout or the child's exit
    // in response to our closing stdin. Neither can issue a fresh request.
    let _ = expired.finish();

    let mut rejected = IsolatedSession::spawn(&cx, &image, budget).unwrap();
    assert!(rejected.evidence().unwrap().reply(b"two\nlines").is_err());
    assert!(rejected.evidence().is_err(), "a refusal cannot be retried");

    for (role, timeout) in [("invalid", budget), ("silent", Duration::from_millis(500))] {
        let image = fixture(role);
        let mut session = IsolatedSession::spawn(&granted(&image), &image, timeout).unwrap();
        assert!(session.evidence().is_err(), "{role} must not mint evidence");
        assert!(
            session.evidence().is_err(),
            "a bad request consumes the session"
        );
        if role == "silent" {
            assert!(
                session.finish().is_err(),
                "the owner must enforce the deadline"
            );
        }
    }
    eprintln!(
        "Isolated session verified with native child, exclusive request and enforced deadline"
    );
}

// Model: gpt-6.3-astra | Harness: Codex CLI | Operator: Shawn Hartsock | Time: 11:09 EST | Date: 2026-12-27
