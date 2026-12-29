//! Ground the macOS receipt handoff in real executable and service lifetimes.
use agent_bridle_fdguard::mach_receipt::{send, Inbox, Locator};
use std::fs;
use std::process::Command;
use std::time::{Duration, Instant};

/// Check the linked worker even when a foreign binding omits deprecation metadata.
pub(super) fn imports() {
    let nm = Command::new("/usr/bin/nm")
        .arg("-u")
        .arg(std::env::current_exe().unwrap())
        .output()
        .unwrap();
    assert!(nm.status.success());
    let imports = String::from_utf8(nm.stdout).unwrap();
    let links = |symbol| imports.split_whitespace().any(|item| item == symbol);
    for symbol in [
        "_bootstrap_register",
        "_bootstrap_look_up",
        "_mach_port_destroy",
    ] {
        assert!(!links(symbol), "obsolete broker import {symbol}");
    }
    for symbol in [
        "_mach_port_construct",
        "_mach_port_destruct",
        "_xpc_dictionary_set_mach_send",
        "_xpc_dictionary_copy_mach_send",
    ] {
        assert!(links(symbol), "missing broker import {symbol}");
    }
}

fn label(locator: Locator) -> String {
    format!(
        "org.gilamonster.bridle.{:032x}",
        u128::from_be_bytes(locator)
    )
}

pub(super) fn fixture() -> bool {
    match std::env::args().nth(1).as_deref() {
        Some("--no-receipt-service") => {
            tokio::runtime::Runtime::new()
                .unwrap()
                .block_on(super::broker_round_trip::unavailable());
            true
        }
        Some("--abandon-inbox") => {
            // Terminate without running the supervisor's destructors.
            let inbox = Inbox::new().unwrap();
            println!("{}", label(inbox.locator()));
            std::process::exit(0);
        }
        _ if std::env::var_os("BRIDLE_TEST_HOOK_LOCATOR").is_some() => {
            let locator = std::env::var("BRIDLE_TEST_HOOK_LOCATOR")
                .unwrap()
                .parse::<u128>()
                .unwrap()
                .to_be_bytes();
            let tag = std::env::var("BRIDLE_TEST_HOOK_TAG")
                .unwrap()
                .parse::<u8>()
                .unwrap();
            let denied =
                std::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, 9)).unwrap_err();
            assert_eq!(denied.kind(), std::io::ErrorKind::PermissionDenied);
            fs::write("hook.pid", std::process::id().to_string()).unwrap();
            send(&locator, [tag; 36], Duration::from_secs(3)).unwrap();
            // Sender::matches checks the live incarnation, so stay alive
            // until the parent has checked the audit trailer.
            let end = Instant::now() + Duration::from_secs(10);
            while !std::path::Path::new("verified").exists() {
                assert!(Instant::now() < end, "supervisor did not verify hook");
                std::thread::sleep(Duration::from_millis(5));
            }
            true
        }
        _ => false,
    }
}

pub(super) fn unavailable() {
    let status = Command::new("/usr/bin/sandbox-exec")
        .args([
            "-p",
            r#"(version 1)(allow default)(deny process-exec (literal "/bin/launchctl"))"#,
        ])
        .arg(std::env::current_exe().unwrap())
        .arg("--no-receipt-service")
        .status()
        .unwrap();
    assert!(status.success());
}

/// Ground the exact lookup grant in two real Git hooks. Each must send to
/// its own inbox under Seatbelt and the sender must be the live hook itself.
pub(super) fn git_hooks() {
    let first = Inbox::new().unwrap();
    let second = Inbox::new().unwrap();
    assert_ne!(first.locator(), second.locator());
    std::thread::scope(|scope| {
        for (inbox, tag) in [(first, 1u8), (second, 2)] {
            scope.spawn(move || run_hook(inbox, tag));
        }
    });
}

fn run_hook(inbox: Inbox, tag: u8) {
    let repo = tempfile::tempdir().unwrap();
    let root = repo.path();
    let status = Command::new("/usr/bin/git")
        .current_dir(root)
        .env_clear()
        .args(["init", "-q"])
        .status()
        .unwrap();
    assert!(status.success());
    fs::create_dir_all(root.join(".git/hooks")).unwrap();
    std::os::unix::fs::symlink(
        std::env::current_exe().unwrap(),
        root.join(".git/hooks/pre-commit"),
    )
    .unwrap();
    let profile = format!(
        r#"(version 1)(allow default)(deny network*)(deny mach-lookup)(allow mach-lookup (global-name "{}"))"#,
        label(inbox.locator())
    );
    let mut child = Command::new("/usr/bin/sandbox-exec")
        .current_dir(root)
        .env_clear()
        .env(
            "BRIDLE_TEST_HOOK_LOCATOR",
            u128::from_be_bytes(inbox.locator()).to_string(),
        )
        .env("BRIDLE_TEST_HOOK_TAG", tag.to_string())
        .args([
            "-p",
            &profile,
            "/usr/bin/git",
            "-c",
            "core.hooksPath=.git/hooks",
            "hook",
            "run",
            "pre-commit",
        ])
        .spawn()
        .unwrap();
    let receipt = inbox.receive(10_000).unwrap();
    let verified = receipt.is_some_and(|(id, sender)| {
        let pid = fs::read_to_string(root.join("hook.pid"))
            .unwrap()
            .parse()
            .unwrap();
        id == [tag; 36] && sender.matches(pid)
    });
    fs::write(root.join("verified"), []).unwrap();
    assert!(child.wait().unwrap().success());
    assert!(verified, "receipt did not come from the expected Git hook");
    assert!(inbox.receive(0).unwrap().is_none());
}

/// A lost supervisor should retire its single-use user job. A subsequent
/// invocation must start on a fresh name without an installation step.
pub(super) fn restart() {
    let output = Command::new(std::env::current_exe().unwrap())
        .arg("--abandon-inbox")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let name = std::str::from_utf8(&output.stdout).unwrap().trim();
    assert!(name.starts_with("org.gilamonster.bridle."));
    let target = format!("user/{}", nix::unistd::geteuid());
    let registered = |name: &str| {
        let jobs = Command::new("/bin/launchctl")
            .args(["print", &target])
            .output()
            .unwrap();
        assert!(jobs.status.success());
        String::from_utf8_lossy(&jobs.stdout).contains(name)
    };
    let end = Instant::now() + Duration::from_secs(10);
    while registered(name) {
        assert!(Instant::now() < end, "abandoned job still registered");
        std::thread::sleep(Duration::from_millis(20));
    }
    let next = Inbox::new().unwrap();
    assert_ne!(name, label(next.locator()));
    assert!(registered(&label(next.locator())));
    send(&next.locator(), [8; 36], Duration::from_secs(3)).unwrap();
    assert_eq!(next.receive(1000).unwrap().unwrap().0, [8; 36]);
}
