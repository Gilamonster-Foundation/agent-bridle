//! MCP protocol handlers: `initialize`, `tools/list`, `tools/call`.
//!
//! These translate between the MCP wire shapes and the agent-bridle
//! [`Registry`]. The load-bearing one is [`tools_call_with_floor`]: it dispatches
//! through the registry (the single capability choke point) and — crucially —
//! surfaces a leash **denial** as an MCP *tool error* (`isError: true`) inside an
//! `Ok` result, NOT a JSON-RPC transport error. The MCP boundary must carry the
//! denial reason back to the model so the leash is observable end-to-end.

use agent_bridle::{EnforcementFloor, Grant, Registry, ToolError};
use serde_json::Value;

use crate::server::PROTOCOL_VERSION;

/// `initialize` → advertise protocol version, the `tools` capability, and our
/// server identity (name + crate version).
#[must_use]
pub fn initialize() -> Value {
    serde_json::json!({
        "protocolVersion": PROTOCOL_VERSION,
        "capabilities": { "tools": {} },
        "serverInfo": {
            "name": "agent-bridle-mcp",
            "version": env!("CARGO_PKG_VERSION"),
        }
    })
}

/// `tools/list` → wrap the registry's tool definitions as MCP tool defs.
///
/// Each entry is `{ name, description, inputSchema }`; the registry already
/// produces `{ name, inputSchema }`, so we add a generic description noting the
/// tool runs under the agent-bridle capability leash.
#[must_use]
pub fn tools_list(registry: &Registry) -> Value {
    let tools: Vec<Value> = registry
        .tool_definitions()
        .into_iter()
        .map(|mut def| {
            if let Value::Object(map) = &mut def {
                map.entry("description").or_insert_with(|| {
                    Value::String(
                        "Capability-confined agent-bridle tool. Dispatch is enforced by the \
                         granted Caveats leash."
                            .to_string(),
                    )
                });
            }
            def
        })
        .collect();
    serde_json::json!({ "tools": tools })
}

/// `tools/call` → `{ name, arguments }` → `registry.dispatch(name, args,
/// grant)` → MCP content result.
///
/// The whole point: dispatch is confined to the session `grant`. A leash denial (or any
/// other tool failure) becomes an MCP **tool error** — `{ content: [...],
/// isError: true }` — carrying the reason, so the model sees *why* it was
/// refused without the call collapsing into a transport-level fault.
///
/// This handler returns `Value` (never `Err`) on purpose: a well-formed
/// `tools/call` always yields a `result`. Genuinely malformed params (e.g. a
/// missing/non-string `name`) also come back as an `isError` content result,
/// because they are a tool-level mistake, not a protocol fault.
///
/// `floor` is the per-axis confinement floor (#495): it is stamped into the
/// tool's context at the gate, and a spawn refuses when a restricted axis
/// would fall below it.
pub async fn tools_call_with_floor(
    registry: &Registry,
    grant: &Grant,
    floor: EnforcementFloor,
    params: Value,
) -> Value {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return tool_error("missing or non-string `name` in tools/call params");
    };
    let arguments = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| Value::Object(serde_json::Map::new()));

    match registry
        .dispatch_with_enforcement_floor(name, arguments, grant, floor)
        .await
    {
        // An Ok result can still carry a STRUCTURED in-band denial: a free-form
        // shell `cmd` that the interceptor refused returns `Ok` with
        // `denied: true` in the envelope (the brush run "succeeded" at the
        // process level — exit 126 — but a capability was refused). Surface that
        // as an MCP tool error too, reading the structured field, NOT stderr.
        // The reason leads, but the whole envelope follows (#478): a Brush run
        // keeps going past a refused exec, so stdout and exit code report
        // effects that already happened.
        Ok(result) if is_denied(&result) => tool_denied(&denial_reason(&result), &result),
        Ok(result) => tool_success(&result),
        // A leash denial on the Err path — the argv/pre-dispatch case. Surface
        // the reason in-band.
        Err(e @ ToolError::Denied { .. }) => tool_error(&e.to_string()),
        // Other leash/runtime failures are also tool-level outcomes, not
        // transport faults: budget exhausted, generation mismatch, unknown
        // tool, or an error from inside a tool that passed the leash.
        Err(e) => tool_error(&e.to_string()),
    }
}

/// [`tools_call_with_floor`] at the default floor.
#[cfg(test)]
pub async fn tools_call(registry: &Registry, grant: &Grant, params: Value) -> Value {
    tools_call_with_floor(registry, grant, EnforcementFloor::DEFAULT, params).await
}

/// Whether a tool result carries the structured `denied: true` flag.
fn is_denied(result: &Value) -> bool {
    result
        .get("denied")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

/// Build a denial message from a result's structured `denials`, falling back to
/// a generic reason if the list is missing or empty.
fn denial_reason(result: &Value) -> String {
    let reasons: Vec<String> = result
        .get("denials")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|d| d.get("reason").and_then(Value::as_str))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    if reasons.is_empty() {
        "denied: the capability leash refused an operation".to_string()
    } else {
        reasons.join("; ")
    }
}

/// A tool's JSON value rendered as `text`. (Structured output is preserved
/// verbatim so a client that prefers the raw envelope can re-parse it.)
fn render(result: &Value) -> String {
    match result {
        Value::String(s) => s.clone(),
        other => serde_json::to_string(other).unwrap_or_else(|_| other.to_string()),
    }
}

/// A successful MCP tool result: the tool's JSON value as `text` content.
fn tool_success(result: &Value) -> Value {
    serde_json::json!({
        "content": [{ "type": "text", "text": render(result) }],
        "isError": false,
    })
}

/// An in-band denial: `isError: true`, the reason as the first text block and
/// the whole envelope (output, typed denials, disclosure) as the second.
fn tool_denied(reason: &str, result: &Value) -> Value {
    serde_json::json!({
        "content": [
            { "type": "text", "text": reason },
            { "type": "text", "text": render(result) },
        ],
        "isError": true,
    })
}

/// An MCP tool *error* result: `isError: true` with the reason as `text`
/// content. This is what a leash denial looks like across the MCP boundary.
fn tool_error(reason: &str) -> Value {
    serde_json::json!({
        "content": [{ "type": "text", "text": reason }],
        "isError": true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_bridle::Caveats;

    /// The program + args for an in-scope **success** spawn that exists as a real
    /// executable on the host. On Windows `echo` is a `cmd` builtin (there is no
    /// `echo.exe`, so `std::process::Command::new("echo")` fails "program not
    /// found"); spawn `cmd /c echo hi` instead. On Unix spawn `echo hi`. The
    /// denial tests run an *out-of-scope* program, so the leash refuses them
    /// before any spawn — those are portable as-is. (Fixes agent-bridle#43: the
    /// nightly Windows `cargo test` failed on the `echo` spawn.)
    #[cfg(all(feature = "shell", not(feature = "carried-coreutils"), not(windows)))]
    const OK_PROGRAM: &str = "echo";
    #[cfg(all(feature = "shell", not(feature = "carried-coreutils"), windows))]
    const OK_PROGRAM: &str = "cmd";

    #[cfg(all(
        feature = "shell",
        not(feature = "carried-coreutils"),
        not(windows),
        any(
            all(target_os = "linux", feature = "linux-landlock"),
            all(target_os = "macos", feature = "macos-seatbelt"),
            all(windows, feature = "windows-appcontainer")
        )
    ))]
    fn ok_args() -> serde_json::Value {
        serde_json::json!(["hi"])
    }
    #[cfg(all(
        feature = "shell",
        not(feature = "carried-coreutils"),
        windows,
        any(
            all(target_os = "linux", feature = "linux-landlock"),
            all(target_os = "macos", feature = "macos-seatbelt"),
            all(windows, feature = "windows-appcontainer")
        )
    ))]
    fn ok_args() -> serde_json::Value {
        serde_json::json!(["/c", "echo hi"])
    }

    /// A grant that allows only the host's in-scope success program
    /// ([`OK_PROGRAM`]) — used by the shell-tool tests.
    #[cfg(all(feature = "shell", not(feature = "carried-coreutils")))]
    fn echo_grant() -> Caveats {
        use agent_bridle::{CountBound, Scope};
        Caveats {
            exec: Scope::only([OK_PROGRAM.to_string()]),
            max_calls: CountBound::AtMost(4),
            ..Caveats::top()
        }
    }

    #[test]
    fn initialize_shape() {
        let v = initialize();
        assert_eq!(v["protocolVersion"], PROTOCOL_VERSION);
        assert_eq!(v["serverInfo"]["name"], "agent-bridle-mcp");
        assert!(v["capabilities"]["tools"].is_object());
    }

    #[cfg(any(feature = "shell", feature = "carried-coreutils"))]
    #[test]
    fn tools_list_wraps_definitions_with_descriptions() {
        let reg = agent_bridle::registry();
        let v = tools_list(&reg);
        let tools = v["tools"].as_array().unwrap();
        let shell = tools
            .iter()
            .find(|t| t["name"] == "shell")
            .expect("shell present");
        assert!(shell["inputSchema"].is_object());
        assert!(shell["description"].is_string());
    }

    // The shell tool is the argv + safe-subset engine (ADR 0005, agent-bridle#34).
    // These exercise the MCP boundary: a successful run, an out-of-scope exec
    // surfaced as an in-band denial, and a free-form denial read from the
    // structured `denied` field (not stderr).

    // A narrowed `exec` grant only spawns where an OS backend can enforce it;
    // a no-backend build refuses it (L3 BOUND, covered in tool-shell's
    // `real_no_backend_restricted_exec_refuses_before_spawn`).
    #[cfg(all(
        feature = "shell",
        not(feature = "carried-coreutils"),
        any(
            all(target_os = "linux", feature = "linux-landlock"),
            all(target_os = "macos", feature = "macos-seatbelt"),
            all(windows, feature = "windows-appcontainer")
        )
    ))]
    #[tokio::test]
    async fn call_in_scope_succeeds() {
        let reg = agent_bridle::registry();
        let grant = reg.mint_grant(echo_grant());
        let v = tools_call(
            &reg,
            &grant,
            serde_json::json!({ "name": "shell", "arguments": { "program": OK_PROGRAM, "args": ok_args() } }),
        )
        .await;
        assert_eq!(v["isError"], false, "in-scope program must succeed: {v}");
        let text = v["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("hi"), "stdout must carry through: {text}");
    }

    #[cfg(all(feature = "shell", not(feature = "carried-coreutils")))]
    #[tokio::test]
    async fn call_out_of_scope_is_in_band_denial() {
        // `rm` is not in the echo-only grant: the exec leash denies it, surfaced
        // as an in-band MCP tool error (isError: true), not a transport fault.
        let reg = agent_bridle::registry();
        let grant = reg.mint_grant(echo_grant());
        let v = tools_call(
            &reg,
            &grant,
            serde_json::json!({ "name": "shell", "arguments": { "program": "rm", "args": ["-rf", "/tmp/x"] } }),
        )
        .await;
        assert_eq!(v["isError"], true, "out-of-scope exec must be denied: {v}");
        let text = v["content"][0]["text"].as_str().unwrap();
        assert!(
            text.contains("rm") && text.contains("not within the granted"),
            "denial reason must name the refused exec: {text}"
        );
    }

    #[cfg(all(feature = "shell", not(feature = "carried-coreutils")))]
    #[tokio::test]
    async fn call_freeform_denied_is_in_band_error_from_structured_field() {
        // A free-form cmd whose program is out of scope returns Ok(envelope) with
        // the structured `denied: true` field; the handler turns that into an MCP
        // tool error read from the structured field, not from stderr.
        let reg = agent_bridle::registry();
        let grant = reg.mint_grant(echo_grant());
        let v = tools_call(
            &reg,
            &grant,
            serde_json::json!({ "name": "shell", "arguments": { "cmd": "rm -rf /tmp/x" } }),
        )
        .await;
        assert_eq!(
            v["isError"], true,
            "free-form out-of-scope must be denied: {v}"
        );
        let text = v["content"][0]["text"].as_str().unwrap();
        assert!(
            text.contains("rm"),
            "denial must name the refused program: {text}"
        );
    }

    /// AB-001 #309-A regression at the **MCP surface**: an in-band shell denial
    /// (`Ok(envelope{denied:true})`, surfaced as an MCP `isError`) must not
    /// consume the grant's `max_calls` budget. With a single-call grant, the
    /// denied free-form `cmd` must leave the budget intact so a later in-scope
    /// call still runs. Before the typed `Invocation` accounting this in-band
    /// denial silently spent the call, and the follow-up would fail with Budget.
    // A narrowed `exec` grant only spawns where an OS backend can enforce it;
    // a no-backend build refuses it (L3 BOUND, covered in tool-shell's
    // `real_no_backend_restricted_exec_refuses_before_spawn`).
    #[cfg(all(
        feature = "shell",
        not(feature = "carried-coreutils"),
        any(
            all(target_os = "linux", feature = "linux-landlock"),
            all(target_os = "macos", feature = "macos-seatbelt"),
            all(windows, feature = "windows-appcontainer")
        )
    ))]
    #[tokio::test]
    async fn mcp_inband_denial_does_not_consume_budget() {
        use agent_bridle::{CountBound, Scope};
        let reg = agent_bridle::registry();
        let grant = reg.mint_grant(Caveats {
            exec: Scope::only([OK_PROGRAM.to_string()]),
            max_calls: CountBound::AtMost(1),
            ..Caveats::top()
        });
        // In-band denial (out-of-scope free-form cmd) → MCP isError, cost 0.
        let denied = tools_call(
            &reg,
            &grant,
            serde_json::json!({ "name": "shell", "arguments": { "cmd": "rm -rf /tmp/x" } }),
        )
        .await;
        assert_eq!(denied["isError"], true, "in-band denial: {denied}");
        // The single-call budget must be intact: the in-scope call still runs.
        let ok = tools_call(
            &reg,
            &grant,
            serde_json::json!({ "name": "shell", "arguments": { "program": OK_PROGRAM, "args": ok_args() } }),
        )
        .await;
        assert_ne!(
            ok["isError"], true,
            "the in-band denial must not have consumed the AtMost(1) budget: {ok}"
        );
    }

    #[tokio::test]
    async fn call_unknown_tool_is_in_band_error() {
        let reg = agent_bridle::registry();
        let grant = reg.mint_grant(Caveats::top());
        let v = tools_call(
            &reg,
            &grant,
            serde_json::json!({ "name": "no_such_tool", "arguments": {} }),
        )
        .await;
        assert_eq!(v["isError"], true);
        assert!(v["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("no_such_tool"));
    }

    /// #478: a denied `Ok` envelope must keep the output of commands that ran
    /// and the typed denial, not collapse to its reason strings.
    #[tokio::test]
    async fn denied_envelope_keeps_output_and_typed_denials() {
        struct Stub;
        #[async_trait::async_trait]
        impl agent_bridle::Tool for Stub {
            fn name(&self) -> &str {
                "stub"
            }
            fn schema(&self) -> Value {
                serde_json::json!({ "type": "object" })
            }
            async fn invoke(
                &self,
                _args: Value,
                _cx: &agent_bridle::ToolContext,
            ) -> agent_bridle::ToolResult<Value> {
                Ok(serde_json::json!({
                    "stdout": "before\n",
                    "exit_code": 0,
                    "denied": true,
                    "denials": [{ "kind": "exec", "target": "rm", "reason": "rm not granted" }],
                }))
            }
        }
        let reg = Registry::builder().tool(std::sync::Arc::new(Stub)).build();
        let grant = reg.mint_grant(Caveats::top());
        let v = tools_call(&reg, &grant, serde_json::json!({ "name": "stub" })).await;
        assert_eq!(v["isError"], true, "{v}");
        assert_eq!(v["content"][0]["text"], "rm not granted");
        let text = v["content"].to_string();
        assert!(text.contains("before"), "stdout dropped: {text}");
        assert!(
            text.contains(r#"\"target\":\"rm\""#),
            "typed denial dropped: {text}"
        );
    }

    #[tokio::test]
    async fn call_missing_name_is_in_band_error() {
        let reg = agent_bridle::registry();
        let grant = reg.mint_grant(Caveats::top());
        let v = tools_call(&reg, &grant, serde_json::json!({})).await;
        assert_eq!(v["isError"], true);
    }
}
