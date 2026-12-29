//! Check the resolved dependency graph even on Cargo versions that do not
//! warn about unused dependencies.

/// The empty web crate used to pull in core and four other dependencies.
/// Check only the platform features enabled for this test. Asking offline
/// Cargo for extra features can require packages absent from a fresh cache.
#[test]
fn disabling_web_removes_all_runtime_dependencies() {
    let mut tree = std::process::Command::new(env!("CARGO"));
    tree.args([
        "tree",
        "--offline",
        "--locked",
        "--package",
        env!("CARGO_PKG_NAME"),
        "--no-default-features",
        "--edges=normal",
        "--depth=1",
    ]);
    if cfg!(feature = "linux-landlock") {
        tree.arg("--features=linux-landlock");
    }
    if cfg!(feature = "macos-seatbelt") {
        tree.arg("--features=macos-seatbelt");
    }

    let output = tree.output().expect("run cargo tree");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let graph = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        graph.lines().count(),
        1,
        "unexpected dependencies:\n{graph}"
    );
}

// Model: gpt-6.3-astra | Harness: Codex CLI | Operator: Shawn Hartsock | Time: 06:10 EST | Date: 2026-12-29
