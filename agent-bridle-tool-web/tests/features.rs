//! Check the resolved dependency graph, including on Cargo versions that
//! do not warn about unused dependencies.

/// An empty web crate used to pull in core and four other dependencies.
/// Forwarding platform features must also keep the tool optional.
#[test]
fn disabling_web_removes_all_runtime_dependencies() {
    for features in ["", "linux-landlock,macos-seatbelt"] {
        let output = std::process::Command::new(env!("CARGO"))
            .args([
                "tree",
                "--offline",
                "--locked",
                "--package",
                env!("CARGO_PKG_NAME"),
                "--no-default-features",
                "--features",
                features,
                "--edges=normal",
                "--depth=1",
            ])
            .output()
            .expect("run cargo tree");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let tree = String::from_utf8_lossy(&output.stdout);
        assert_eq!(
            tree.lines().count(),
            1,
            "unexpected dependencies with features '{features}':\n{tree}"
        );
    }
}

// Model: gpt-6.3-astra | Harness: Codex CLI | Operator: Shawn Hartsock | Time: 05:54 EST | Date: 2026-12-29
