//! A build profile is configuration of an admitted Brush worker, never an
//! argument in the model's shell schema. Only the supervisor supplies it.
use agent_bridle_core::{Caveats, ToolError, ToolResult};
use brush_core::filter::ExternalCommand;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

/// The ordinary ceiling and the exact images and environment approved
/// for builds. The OS worker grant remains the upper bound on both.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildProfile {
    pub(crate) ordinary: Caveats,
    // Never accept a worker identity as part of a profile. Only the
    // authenticated handoff can supply the original authority.
    #[serde(skip)]
    pub(crate) worker: Option<std::sync::Arc<agent_bridle_core::WorkerAuthority>>,
    programs: BTreeMap<PathBuf, PathBuf>,
    launchers: BTreeMap<PathBuf, PathBuf>,
    pins: BTreeMap<String, String>,
    reserved: BTreeSet<String>,
}

impl BuildProfile {
    /// Freeze absolute, host-resolved program paths before evaluating the shell.
    /// A reserved variable absent from the host's pins stays absent.
    pub fn new(
        ordinary: Caveats,
        programs: impl IntoIterator<Item = PathBuf>,
        pins: BTreeMap<String, String>,
        reserved: &[&str],
    ) -> ToolResult<Self> {
        let programs = images(programs)?;
        if programs.is_empty() {
            return Err(ToolError::denied(
                "no approved build program could be resolved",
            ));
        }
        let mut reserved: BTreeSet<_> = reserved
            .iter()
            .map(|key| key.to_ascii_uppercase())
            .collect();
        reserved.extend(pins.keys().map(|key| key.to_ascii_uppercase()));
        reserved.extend(agent_bridle_core::default_env_denylist());
        Ok(Self {
            ordinary,
            worker: None,
            programs,
            launchers: BTreeMap::new(),
            pins,
            reserved,
        })
    }

    /// Permit the standard numeric timeout and niceness wrappers. These
    /// programs still need ordinary exec authority. The child must resolve
    /// to the approved build image on the frozen search path.
    pub fn with_launchers(mut self, paths: impl IntoIterator<Item = PathBuf>) -> ToolResult<Self> {
        self.launchers = images(paths)?;
        Ok(self)
    }

    pub(crate) fn admit(&self, cx: &agent_bridle_core::ToolContext) -> ToolResult<()> {
        for (path, image) in self.programs.iter().chain(&self.launchers) {
            let name = path
                .to_str()
                .ok_or_else(|| ToolError::denied("unrepresentable build image"))?;
            cx.check_exec(name)?;
            if cx.check_path_write(path).is_ok() || cx.check_path_write(image).is_ok() {
                return Err(ToolError::denied(
                    "approved build image must be outside the worker write roots",
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn direct(&self, path: &Path) -> bool {
        matches_image(&self.programs, path)
    }

    fn wrapped(&self, command: &ExternalCommand) -> bool {
        let path = Path::new(command.program());
        if !matches_image(&self.launchers, path) {
            return false;
        }
        let args = command.args();
        let integer = |v: &std::ffi::OsString| v.to_str().is_some_and(|s| s.parse::<u64>().is_ok());
        let child = match (path.file_name().and_then(OsStr::to_str), args) {
            (Some("timeout"), [duration, child, ..]) if integer(duration) => child,
            (Some("nice"), [flag, n, child, ..]) if flag == "-n" && integer(n) => child,
            (Some("nice"), [child, ..]) if !child.to_string_lossy().starts_with('-') => child,
            _ => return false,
        };
        let child = Path::new(child);
        if child.is_absolute() {
            return self.direct(child);
        }
        if child.components().count() != 1 {
            return false;
        }
        let Some(search) = self.pins.get("PATH") else {
            return false;
        };
        for dir in std::env::split_paths(search) {
            if !dir.is_absolute() {
                return false;
            }
            let candidate = dir.join(child);
            if candidate.is_file() {
                return self.direct(&candidate);
            }
        }
        false
    }

    pub(crate) fn selected(&self, command: &ExternalCommand) -> bool {
        self.direct(Path::new(command.program())) || self.wrapped(command)
    }

    /// Interpret the final environment as a map. Variables unrelated to
    /// the profile, such as an operator's test filter, survive intact.
    pub(crate) fn prepare(&self, command: &mut ExternalCommand) {
        if !self.selected(command) {
            return;
        }
        let keep: Vec<_> = command
            .envs()
            .iter()
            .filter(|(k, _)| {
                !self
                    .reserved
                    .contains(&k.to_string_lossy().to_ascii_uppercase())
            })
            .cloned()
            .collect();
        command.clear_env();
        for (k, v) in keep {
            command.env(k, v);
        }
        for (k, v) in &self.pins {
            command.env(k, v);
        }
    }

    /// A later filter cannot change or remove a pin after preparation.
    pub(crate) fn verified(&self, command: &ExternalCommand) -> bool {
        let mut seen = 0;
        for (k, v) in command.envs() {
            let Some(key) = k.to_str() else {
                return false;
            };
            if self.reserved.contains(&key.to_ascii_uppercase()) {
                if self.pins.get(key).map(OsStr::new) != Some(v.as_os_str()) {
                    return false;
                }
                seen += 1;
            }
        }
        command.env_clear() && seen == self.pins.len()
    }
}

fn images(paths: impl IntoIterator<Item = PathBuf>) -> ToolResult<BTreeMap<PathBuf, PathBuf>> {
    paths
        .into_iter()
        .map(|path| {
            if !path.is_absolute() || !path.is_file() {
                return Err(ToolError::denied(
                    "an approved build image must be an absolute file",
                ));
            }
            let target = path.canonicalize().map_err(ToolError::from)?;
            Ok((path, target))
        })
        .collect()
}

fn matches_image(images: &BTreeMap<PathBuf, PathBuf>, path: &Path) -> bool {
    images
        .get(path)
        .is_some_and(|approved| path.canonicalize().is_ok_and(|real| real == *approved))
}
