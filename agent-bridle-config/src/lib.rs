//! Layered configuration loader for the bridle (agent-bridle#142 / ADR 0017).
//!
//! Resolves a [`BridleConfig`] from four layers, lowest precedence first:
//! **built-in defaults → config file → environment → programmatic API**. Each
//! layer is a *partial* overlay; layers are deep-merged **per field**, so setting
//! one key (e.g. `BRIDLE_LIMITS_MAX_TIMEOUT_SECS=120`) overrides only that field
//! and leaves its siblings at the lower layer's value.
//!
//! This crate loads `[bridle]` settings into the configuration types in
//! `agent-bridle-core`. It shares the TOML parser with core policy files
//! and MCP. The server reads `[caveats]` separately and denies all access
//! when the operator supplies no grant.
//!
//! [`resolve`] is a **pure function** of `(file, env, api)` — unit-testable with
//! in-memory inputs, no process state. [`load`] is the thin process-facing wrapper.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::BTreeMap;
use std::path::Path;

use agent_bridle_core::BridleConfig;
use anyhow::{Context, Result};
use serde_json::{Map, Value};

/// Where each layer's value came from, for the startup banner / provenance.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConfigProvenance {
    /// A config file supplied a `[bridle]` table.
    pub file: bool,
    /// One or more `BRIDLE_*` / `AGENT_BRIDLE_CONFIG` env vars applied.
    pub env: bool,
    /// A programmatic overlay was applied.
    pub api: bool,
}

/// Deep-merge `overlay` onto `base` in place: objects merge key-by-key
/// (recursively); any non-object value (scalar, array, null) **replaces** the base
/// value. This gives per-field precedence for the layered resolution.
fn deep_merge(base: &mut Value, overlay: Value) {
    match (base, overlay) {
        (Value::Object(b), Value::Object(o)) => {
            for (k, v) in o {
                match b.get_mut(&k) {
                    Some(slot) => deep_merge(slot, v),
                    None => {
                        b.insert(k, v);
                    }
                }
            }
        }
        (b, o) => *b = o,
    }
}

/// Parse the `[bridle]` table out of a config-file's TOML text into a JSON overlay.
/// Returns `Value::Null` when the file has no `[bridle]` table (its `[caveats]`
/// table and any other content are ignored here — the grant is sourced elsewhere).
fn file_overlay(toml_text: &str) -> Result<Value> {
    let parsed: toml::Value = toml::from_str(toml_text).context("parsing config TOML")?;
    let json: Value = serde_json::to_value(parsed).context("TOML → JSON")?;
    Ok(json.get("bridle").cloned().unwrap_or(Value::Null))
}

/// Coerce an env-var string into the most specific JSON scalar/array: `true`/`false`
/// → bool, all-digits → integer, comma-separated → array (recursively coerced),
/// else string. (Typed deserialization into `BridleConfig` still validates it.)
fn coerce(raw: &str) -> Value {
    if raw.eq_ignore_ascii_case("true") {
        return Value::Bool(true);
    }
    if raw.eq_ignore_ascii_case("false") {
        return Value::Bool(false);
    }
    if let Ok(n) = raw.parse::<u64>() {
        return Value::from(n);
    }
    if raw.contains(',') {
        return Value::Array(raw.split(',').map(|s| coerce(s.trim())).collect());
    }
    Value::String(raw.to_string())
}

/// The known top-level policy areas (the sub-tables of `BridleConfig`). An env var
/// `BRIDLE_<AREA>_<FIELD>` maps to `{ area: { field: value } }`.
const AREAS: &[&str] = &[
    "gate",
    "sandbox",
    "normalization",
    "rootfs",
    "net",
    "limits",
    "shell",
    "web",
    "vm",
];

/// Build a JSON overlay from an env map: the `AGENT_BRIDLE_CONFIG` JSON blob (a full
/// overlay), the legacy aliases, then the generic `BRIDLE_<AREA>_<FIELD>` scalars
/// (later sources override earlier via deep-merge).
fn env_overlay(env: &BTreeMap<String, String>) -> Result<Value> {
    let mut overlay = Value::Object(Map::new());

    // 1. Full-overlay escape hatch (lowest of the env sources).
    if let Some(blob) = env.get("AGENT_BRIDLE_CONFIG") {
        let v: Value = serde_json::from_str(blob).context("AGENT_BRIDLE_CONFIG must be JSON")?;
        deep_merge(&mut overlay, v);
    }

    // 2. Legacy aliases (kept for one release), mapped into the new shape.
    if env
        .get("BRIDLE_REQUIRE_LANDLOCK")
        .is_some_and(|v| truthy(v))
    {
        deep_merge(
            &mut overlay,
            json_at(
                &["sandbox", "backends", "require_landlock"],
                Value::Bool(true),
            ),
        );
    }
    if env
        .get("BRIDLE_REQUIRE_SEATBELT")
        .is_some_and(|v| truthy(v))
    {
        deep_merge(
            &mut overlay,
            json_at(
                &["sandbox", "backends", "require_seatbelt"],
                Value::Bool(true),
            ),
        );
    }
    if let Some(p) = env.get("BRIDLE_NET_AUDIT") {
        deep_merge(
            &mut overlay,
            json_at(&["limits", "audit_sink"], Value::String(p.clone())),
        );
    }
    if let Some(p) = env.get("BRIDLE_JAILD_SOCKET") {
        deep_merge(
            &mut overlay,
            json_at(&["vm", "jaild_socket"], Value::String(p.clone())),
        );
    }
    if let Some(p) = env.get("BRIDLE_JAIL_INIT") {
        deep_merge(
            &mut overlay,
            json_at(&["vm", "jail_init"], Value::String(p.clone())),
        );
    }

    // 3. Generic BRIDLE_<AREA>_<FIELD> (and BRIDLE_MODE) — highest of the env sources.
    for (k, raw) in env {
        let Some(rest) = k.strip_prefix("BRIDLE_") else {
            continue;
        };
        let lower = rest.to_ascii_lowercase();
        if lower == "mode" {
            deep_merge(
                &mut overlay,
                json_at(&["mode"], Value::String(raw.to_ascii_lowercase())),
            );
            continue;
        }
        // area is the first segment; field is the remainder.
        let Some((area, field)) = lower.split_once('_') else {
            continue;
        };
        if AREAS.contains(&area) && !field.is_empty() {
            deep_merge(&mut overlay, json_at(&[area, field], coerce(raw)));
        }
    }

    Ok(overlay)
}

/// `true` if the env value is a set/enabled flag (`1`/`true`/`yes`).
fn truthy(v: &str) -> bool {
    matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
}

/// Build `{ path0: { path1: { … : val } } }`.
fn json_at(path: &[&str], val: Value) -> Value {
    let mut v = val;
    for key in path.iter().rev() {
        let mut m = Map::new();
        m.insert((*key).to_string(), v);
        v = Value::Object(m);
    }
    v
}

/// Resolve a [`BridleConfig`] from the three overlay layers atop the defaults.
/// Pure: no file/env I/O. `file_toml` is a config file's full TOML text (its
/// `[bridle]` table is used); `env` is the relevant env vars; `api` is a
/// programmatic overlay (already JSON). Returns the config + its provenance.
pub fn resolve(
    file_toml: Option<&str>,
    env: &BTreeMap<String, String>,
    api: Option<Value>,
) -> Result<(BridleConfig, ConfigProvenance)> {
    let mut prov = ConfigProvenance::default();
    let mut merged = serde_json::to_value(BridleConfig::default()).expect("config is serializable");

    if let Some(text) = file_toml {
        let fo = file_overlay(text)?;
        if !fo.is_null() {
            prov.file = true;
            deep_merge(&mut merged, fo);
        }
    }

    let eo = env_overlay(env)?;
    if eo.as_object().is_some_and(|m| !m.is_empty()) {
        prov.env = true;
        deep_merge(&mut merged, eo);
    }

    if let Some(a) = api {
        if !a.is_null() {
            prov.api = true;
            deep_merge(&mut merged, a);
        }
    }

    let cfg: BridleConfig =
        serde_json::from_value(merged).context("merged config failed to deserialize")?;
    Ok((cfg, prov))
}

/// Load the process configuration: `~/.agent-bridle/config.toml` (if present) +
/// the process environment, no API overlay. Missing file ⇒ defaults + env only.
///
/// Only a file that does not exist counts as absent (AB-010). One that exists
/// but cannot be read is an error: falling back to the defaults there would
/// silently drop the operator's mechanism settings.
pub fn load() -> Result<(BridleConfig, ConfigProvenance)> {
    let file_text = match home_config_path() {
        Some(path) => read_config_file(&path)?,
        None => None,
    };
    let env: BTreeMap<String, String> = std::env::vars()
        .filter(|(k, _)| k.starts_with("BRIDLE_") || k == "AGENT_BRIDLE_CONFIG")
        .collect();
    resolve(file_text.as_deref(), &env, None)
}

/// Read a config file. `Ok(None)` only when it does not exist.
fn read_config_file(path: &Path) -> Result<Option<String>> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("reading {}", path.display())),
    }
}

/// `~/.agent-bridle/config.toml` (the same file the caveats grant reads).
fn home_config_path() -> Option<std::path::PathBuf> {
    let home = std::env::var_os("HOME")?;
    let p = Path::new(&home).join(".agent-bridle").join("config.toml");
    Some(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn no_layers_yields_defaults() {
        let (cfg, prov) = resolve(None, &env(&[]), None).unwrap();
        assert_eq!(cfg, BridleConfig::default());
        assert_eq!(prov, ConfigProvenance::default());
    }

    #[test]
    fn env_overrides_a_single_field_without_clobbering_siblings() {
        let (cfg, prov) = resolve(
            None,
            &env(&[("BRIDLE_LIMITS_MAX_TIMEOUT_SECS", "120")]),
            None,
        )
        .unwrap();
        assert_eq!(cfg.limits.max_timeout_secs, 120);
        // sibling untouched (still the default)
        assert_eq!(
            cfg.limits.default_timeout_secs,
            BridleConfig::default().limits.default_timeout_secs
        );
        assert!(prov.env && !prov.file && !prov.api);
    }

    #[test]
    fn precedence_is_defaults_then_file_then_env_then_api() {
        let file = r#"
            [caveats]
            exec = { only = ["git"] }
            [bridle.limits]
            max_timeout_secs = 100
            default_timeout_secs = 50
        "#;
        // file sets 100/50; env overrides max to 200; api overrides max to 300.
        let (cfg, prov) = resolve(
            Some(file),
            &env(&[("BRIDLE_LIMITS_MAX_TIMEOUT_SECS", "200")]),
            Some(json_at(
                &["limits", "max_timeout_secs"],
                Value::from(300u64),
            )),
        )
        .unwrap();
        assert_eq!(cfg.limits.max_timeout_secs, 300, "api wins");
        assert_eq!(cfg.limits.default_timeout_secs, 50, "file value survives");
        assert!(prov.file && prov.env && prov.api);
    }

    #[test]
    fn bare_file_without_bridle_table_is_defaults() {
        let file = "[caveats]\nexec = { only = [\"git\"] }\n";
        let (cfg, prov) = resolve(Some(file), &env(&[]), None).unwrap();
        assert_eq!(cfg, BridleConfig::default());
        assert!(!prov.file, "no [bridle] table ⇒ file layer inert");
    }

    #[test]
    fn legacy_aliases_map_into_the_new_shape() {
        let (cfg, _) = resolve(
            None,
            &env(&[
                ("BRIDLE_REQUIRE_LANDLOCK", "1"),
                ("BRIDLE_NET_AUDIT", "/tmp/egress.jsonl"),
                ("BRIDLE_JAILD_SOCKET", "/run/x.sock"),
            ]),
            None,
        )
        .unwrap();
        assert!(cfg.sandbox.backends.require_landlock);
        assert_eq!(cfg.limits.audit_sink.as_deref(), Some("/tmp/egress.jsonl"));
        assert_eq!(cfg.vm.jaild_socket.as_deref(), Some("/run/x.sock"));
    }

    #[test]
    fn agent_bridle_config_json_blob_applies_as_an_overlay() {
        let blob = r#"{"limits":{"max_output_bytes":2048},"mode":"unbridle"}"#;
        let (cfg, prov) = resolve(None, &env(&[("AGENT_BRIDLE_CONFIG", blob)]), None).unwrap();
        assert_eq!(cfg.limits.max_output_bytes, 2048);
        assert_eq!(cfg.mode, agent_bridle_core::BridleMode::Unbridle);
        assert!(prov.env);
    }

    #[test]
    fn both_mode_axes_settable_across_file_env_api_with_precedence() {
        // ADR 0018 R6: the two axes of the mode lattice are ordinary config fields,
        // so both flow through the documented defaults→file→env→API precedence.
        //   capability axis  = `mode`            (env `BRIDLE_MODE`)
        //   human-gesture ax = `gate.step_up`    (env `BRIDLE_GATE_STEP_UP`)
        use agent_bridle_core::{BridleMode, HumanGate};

        // Defaults: Guarded (bridled) + human leash on (passkey).
        let (d, _) = resolve(None, &env(&[]), None).unwrap();
        assert_eq!(d.mode, BridleMode::Bridled);
        assert_eq!(d.gate.step_up, HumanGate::Passkey);

        // File sets both; env overrides the human-gesture floor; API overrides mode.
        let file = r#"
            [bridle]
            mode = "bridled"
            [bridle.gate]
            step_up = "passkey"
        "#;
        let (cfg, prov) = resolve(
            Some(file),
            &env(&[("BRIDLE_GATE_STEP_UP", "prompt")]), // env beats file on this axis
            Some(json_at(&["mode"], Value::String("unbridle".into()))), // api beats all on mode
        )
        .unwrap();
        assert_eq!(
            cfg.mode,
            BridleMode::Unbridle,
            "api wins the capability axis"
        );
        assert_eq!(
            cfg.gate.step_up,
            HumanGate::Prompt,
            "env wins the human-gesture axis over the file"
        );
        // A sibling gate field the layers never touched keeps its default.
        assert_eq!(
            cfg.gate.max_freshness_window,
            BridleConfig::default().gate.max_freshness_window
        );
        assert!(prov.file && prov.env && prov.api);
    }

    #[test]
    fn step_up_floor_none_is_the_legal_no_ceremony_case() {
        // `gate.step_up = none` is the *legal* "no step-up ceremony" posture (e.g.
        // CI) — settable via config. (The illegal thing the loader rejects is the
        // no-step-up *ack* while bridled, which rides a separate env-only channel in
        // the caveats source, not this config surface — ADR 0018 D3/R6.)
        use agent_bridle_core::HumanGate;
        let (cfg, _) = resolve(None, &env(&[("BRIDLE_GATE_STEP_UP", "none")]), None).unwrap();
        assert_eq!(cfg.gate.step_up, HumanGate::None);
    }

    #[test]
    fn list_valued_env_extends_via_comma() {
        // sandbox.base_read_paths is a PathList: setting `.extra` via a comma list.
        let (cfg, _) = resolve(
            None,
            &env(&[]),
            Some(json_at(
                &["sandbox", "base_read_paths", "extra"],
                coerce("/opt/a,/opt/b"),
            )),
        )
        .unwrap();
        let resolved = cfg.sandbox.base_read_paths.resolve();
        assert!(resolved.contains(&"/opt/a".to_string()));
        assert!(resolved.contains(&"/opt/b".to_string()));
        // The platform-specific base is preserved (extend, not replace). The
        // default base differs by active backend (Landlock vs Seatbelt; I5-B #144).
        #[cfg(target_os = "macos")]
        let base_entry = "/System";
        #[cfg(not(target_os = "macos"))]
        let base_entry = "/lib";
        assert!(
            resolved.contains(&base_entry.to_string()),
            "base preserved (extend)"
        );
    }

    /// AB-010 (#495): a missing config file is absent; one that exists but
    /// cannot be read is an error, never a silent fall back to the defaults.
    #[test]
    fn only_a_missing_file_counts_as_absent() {
        let dir = std::env::temp_dir().join(format!("ab-config-495-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(read_config_file(&dir.join("absent.toml")).unwrap(), None);
        let present = dir.join("config.toml");
        std::fs::write(&present, "[bridle.shell]\nengine = \"host\"\n").unwrap();
        assert!(read_config_file(&present).unwrap().is_some());
        // A directory exists but is not readable as a file.
        let error = read_config_file(&dir).expect_err("an unreadable config must not be ignored");
        assert!(error.to_string().contains("reading"), "{error}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #495: `[bridle.shell] engine` resolves from the file and from the
    /// `BRIDLE_SHELL_ENGINE` env override, env winning.
    #[test]
    fn shell_engine_resolves_from_file_and_env() {
        let file = "[bridle.shell]\nengine = \"safe-subset\"\n";
        let (cfg, _) = resolve(Some(file), &env(&[]), None).unwrap();
        assert_eq!(cfg.shell.engine.as_deref(), Some("safe-subset"));
        let (cfg, _) =
            resolve(Some(file), &env(&[("BRIDLE_SHELL_ENGINE", "brush")]), None).unwrap();
        assert_eq!(cfg.shell.engine.as_deref(), Some("brush"));
        let (cfg, _) = resolve(None, &env(&[]), None).unwrap();
        assert_eq!(cfg.shell.engine, None);
    }

    /// #495: the gate floor is a per-axis table; the old scalar form is a
    /// load error, in the file and in the env override alike.
    #[test]
    fn a_scalar_gate_floor_fails_to_load() {
        let table =
            "[bridle.gate.default_strength_floor]\nexec = \"interceptor\"\nnet = \"kernel\"\n";
        let (cfg, _) = resolve(Some(table), &env(&[]), None).unwrap();
        assert_eq!(
            cfg.gate.default_strength_floor.net(),
            agent_bridle_core::AxisEnforcement::Kernel
        );
        let scalar = "[bridle.gate]\ndefault_strength_floor = \"kernel\"\n";
        assert!(resolve(Some(scalar), &env(&[]), None).is_err());
        assert!(resolve(
            None,
            &env(&[("BRIDLE_GATE_DEFAULT_STRENGTH_FLOOR", "kernel")]),
            None
        )
        .is_err());
    }
}

// Model: gpt-6.3-astra | Harness: Codex CLI | Operator: Shawn Hartsock | Time: 11:53 EST | Date: 2026-12-27
