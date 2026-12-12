//! An unbridled worker runs with all authority, so it cannot keep a declared
//! resource directory read-only: `SandboxedWorker::spawn` refuses the
//! declaration before it starts a process. This is its own test binary
//! because `set_unbridled` is a process-wide `OnceLock`.

#![cfg(any(target_os = "linux", target_os = "macos"))]

use agent_bridle_core::{
    set_unbridled, Caveats, Gate, SandboxedWorker, Scope, Tool, ToolContext, ToolResult,
};

struct Probe;

#[async_trait::async_trait]
impl Tool for Probe {
    fn name(&self) -> &str {
        "unbridled_worker_resources"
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

#[test]
fn an_unbridled_worker_refuses_read_only_resources() {
    set_unbridled();
    let dir =
        std::env::temp_dir().join(format!("bridle-unbridled-resources-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // The request bounds writes, but an unbridled worker runs with all of them.
    let granted = Caveats {
        fs_write: Scope::only([]),
        ..Caveats::top()
    };
    let cx = Gate::new(0).authorize(&Probe, &granted).expect("authorize");
    let spawned = SandboxedWorker::brush()
        .read_only_resources(vec![dir.clone()])
        .spawn(&cx, "nonce", &dir);
    std::fs::remove_dir_all(&dir).unwrap();
    let error = spawned.expect_err("an unbridled worker must refuse read-only resources");
    assert!(
        error.to_string().contains("bounded write authority"),
        "{error}"
    );
}
