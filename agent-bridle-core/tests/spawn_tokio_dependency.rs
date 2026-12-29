//! Keep the async pipe dependency aligned with the Unix-only spawn API.

/// A platform-independent dependency included Tokio in the Windows graph with
/// `spawn-tokio` even though only the cross-platform tests use it there.
#[test]
fn tokio_is_an_optional_unix_runtime_dependency() {
    let manifest: toml::Table = include_str!("../Cargo.toml").parse().unwrap();
    assert!(manifest["dependencies"].get("tokio").is_none());
    let unix = &manifest["target"]["cfg(unix)"]["dependencies"];
    assert_eq!(unix["tokio"]["optional"].as_bool(), Some(true));
}

// Model: gpt-6.3-astra | Harness: Codex CLI | Operator: Shawn Hartsock | Time: 06:20 EST | Date: 2026-12-29
