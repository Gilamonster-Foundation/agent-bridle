//! The authority a trusted worker re-mints its [`ToolContext`] from.
//!
//! Constructible only by decoding a core-framed [`super::TrustedWorkerRequest`]
//! (no public constructor), so a worker cannot assemble one from tool-specific
//! payload fields. [`WorkerAuthority::authorize`] mints through
//! [`Gate::authorize`], stamping the sandbox kind from the fence evidence
//! core captured at spawn (#499).

use crate::{
    Caveats, EnforcementFloor, FenceEvidence, Gate, Scope, Tool, ToolContext, ToolError, ToolResult,
};

/// Core-captured authority carried to a trusted worker: the effective caveats,
/// the per-axis strength floor, and the evidence of the fence it runs under.
#[derive(Debug)]
pub struct WorkerAuthority {
    pub(super) caveats: Caveats,
    pub(super) strength_floor: EnforcementFloor,
    pub(super) fence: FenceEvidence,
}

impl WorkerAuthority {
    /// The effective caveats frozen by the supervisor at spawn.
    #[must_use]
    pub fn caveats(&self) -> &Caveats {
        &self.caveats
    }

    /// The per-axis strength floor delegated by the supervisor.
    #[must_use]
    pub fn strength_floor(&self) -> EnforcementFloor {
        self.strength_floor
    }

    /// The fence evidence copied from the [`crate::ConfinedChild`] at spawn.
    #[must_use]
    pub fn fence(&self) -> &FenceEvidence {
        &self.fence
    }

    /// Mint the worker's context through [`Gate::authorize`], re-applying the
    /// delegated floor and reporting the fence's actual sandbox kind.
    pub fn authorize(&self, tool: &dyn Tool) -> ToolResult<ToolContext> {
        self.authorize_under(tool, &self.caveats)
    }

    /// Authorize a stage whose ordinary file roots can be narrower than
    /// the enclosing worker's roots. All other axes use the usual meet.
    pub fn authorize_stage(&self, tool: &dyn Tool) -> ToolResult<ToolContext> {
        self.authorize_under(tool, &self.stage_ceiling(&tool.required()))
    }

    fn stage_ceiling(&self, required: &Caveats) -> Caveats {
        let mut grant = self.caveats.clone();
        include_covered_paths(&mut grant.fs_read, &required.fs_read);
        include_covered_paths(&mut grant.fs_write, &required.fs_write);
        grant
    }

    fn authorize_under(&self, tool: &dyn Tool, ceiling: &Caveats) -> ToolResult<ToolContext> {
        let generation = match &self.caveats.valid_for_generation {
            Scope::All => 0,
            Scope::Only(values) => values
                .iter()
                .copied()
                .next()
                .ok_or_else(|| ToolError::denied("worker grant has no valid generation"))?,
        };
        Gate::new(generation)
            .with_enforcement_floor(self.strength_floor)
            .with_sandbox_kind(self.fence.sandbox_kind)
            .authorize(tool, ceiling)
    }
}

impl WorkerAuthority {
    /// Enforce the ordinary grant on a disposable launch thread.
    ///
    /// Seatbelt covers the whole worker and its descendants. An identical
    /// grant can keep that fence. A narrower child still needs its own
    /// restriction, which this backend cannot install.
    ///
    /// The worker has already checked the final command against its ordinary
    /// context. This extra layer bounds the program's own opens and descendants.
    /// The carried case binds only this worker image for its private re-exec.
    /// The restriction is permanent on this thread. Never call on a runtime
    /// thread or reuse the launch thread for another command.
    pub fn restrict_stage(&self, cx: &ToolContext, carried: bool) -> ToolResult<()> {
        #[cfg(any(target_os = "macos", test))]
        if self.fence.sandbox_kind == crate::SandboxKind::Seatbelt
            && cx.sandbox_kind() == self.fence.sandbox_kind
            && cx.strength_floor() == self.strength_floor
            && cx.caveats() == &self.caveats
        {
            return Ok(());
        }
        if self.fence.sandbox_kind != crate::SandboxKind::Landlock
            || cx.sandbox_kind() != self.fence.sandbox_kind
            || self.stage_ceiling(cx.caveats()).meet(cx.caveats()) != *cx.caveats()
        {
            return Err(ToolError::denied(
                "this worker cannot install the requested child restriction",
            ));
        }
        #[cfg(all(target_os = "linux", feature = "linux-landlock"))]
        return self.restrict_landlock_stage(cx.caveats(), carried);
        #[cfg(not(all(target_os = "linux", feature = "linux-landlock")))]
        {
            let _ = carried;
            Err(ToolError::denied(
                "per-stage child restrictions unavailable",
            ))
        }
    }

    #[cfg(all(target_os = "linux", feature = "linux-landlock"))]
    fn restrict_landlock_stage(&self, ordinary: &Caveats, carried: bool) -> ToolResult<()> {
        use crate::{
            AdmittedFence, ApplyToken, BackendProjection, ChildNetworkPolicy, ConfinementMechanism,
            LandlockSandbox, RuntimeClosure, Sandbox, SandboxPolicy, StdioPosture,
        };
        use std::sync::Arc;

        // A second ruleset intersects the live worker domain. Do not add
        // the build's private scratch, caches, held inputs or network mode.
        let policy = Arc::new(SandboxPolicy {
            child_network: ChildNetworkPolicy::DenyDirect,
            ..SandboxPolicy::default()
        });
        let sandbox = LandlockSandbox::with_policy(Arc::clone(&policy));
        let mechanism = ConfinementMechanism::new(sandbox.kind(), policy.child_network);
        let image = carried
            .then(|| super::WorkerImage::running("/proc/self/exe"))
            .transpose()?;
        let closure = match &image {
            Some(image) => super::trusted_worker_closure(
                sandbox.kind(),
                super::SpawnAuthority::TrustedWorker,
                &image.program,
                &policy,
            )?,
            None => RuntimeClosure::for_policy(&policy),
        };
        let admitted =
            AdmittedFence::admit(ordinary, closure, mechanism, self.strength_floor, |_| {
                // Landlock applies the image rule on the held file, outside
                // its path resolver. Mirror that split here. In particular,
                // /proc/self/exe is not a grant root to be canonicalized.
                let mut resolved = sandbox.resolved_authority(ordinary, StdioPosture::Unaudited);
                let mut runtime_closure = sandbox.runtime_closure(ordinary);
                if let Some(image) = &image {
                    let held = crate::ResolvedScope::concrete([image.program.clone()]);
                    resolved.fs_read = resolved.fs_read.union(&held);
                    resolved.exec = resolved.exec.union(&held);
                    // The pathname resolver cannot see the private re-exec
                    // operand. Account for exactly the image bound above in
                    // the runtime closure as well as the installed rules.
                    runtime_closure.exec = runtime_closure.exec.union(&held);
                }
                BackendProjection {
                    resolved,
                    runtime_closure,
                }
            })?;
        let effective = admitted.mechanism_caveats();
        admitted.verify_applied(effective)?;
        match image {
            Some(image) => sandbox.apply_with_worker(
                effective,
                &image.program,
                &image.file,
                &[],
                ApplyToken::core(),
            ),
            None => sandbox.apply(effective, ApplyToken::core()),
        }
    }
}

// The algebra intersects sets of names. A directory grant also covers
// its descendants. Spell out only the already-covered physical roots
// for that meet, leaving the actual worker grant and evidence intact.
fn include_covered_paths(grant: &mut Scope<String>, request: &Scope<String>) {
    use std::path::Path;
    let (Scope::Only(allowed), Scope::Only(requested)) = (grant, request) else {
        return;
    };
    let canonical = |s: &String| {
        let path = Path::new(s);
        path.is_absolute() && path.canonicalize().is_ok_and(|real| path == real)
    };
    let roots: Vec<_> = allowed.iter().filter(|s| canonical(s)).cloned().collect();
    for path in requested {
        if canonical(path)
            && roots
                .iter()
                .any(|root| crate::context::path_is_within(Path::new(path), Path::new(root)))
        {
            allowed.insert(path.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_worker(sandbox_kind: crate::SandboxKind, caveats: Caveats) -> WorkerAuthority {
        WorkerAuthority {
            caveats,
            strength_floor: EnforcementFloor::CONFINED,
            fence: FenceEvidence {
                fence_id: crate::AdmittedFenceId(
                    content_addressable::ContentId::from_canonical_bytes(b"stage-test"),
                ),
                sandbox_kind,
                egress_proxied: false,
                admitted: None,
            },
        }
    }

    /// Newt #3778. A linked checkout runs ordinary Git next to a build.
    /// Seatbelt already confines the child when the two grants coincide.
    /// A reduced grant still requires its own kernel restriction.
    #[test]
    fn seatbelt_stage_requires_the_same_worker_grant() {
        use crate::SandboxKind;
        struct Stage(Caveats);
        #[async_trait::async_trait]
        impl Tool for Stage {
            fn name(&self) -> &str {
                "stage"
            }
            fn schema(&self) -> serde_json::Value {
                serde_json::json!({})
            }
            fn required(&self) -> Caveats {
                self.0.clone()
            }
            async fn invoke(
                &self,
                _: serde_json::Value,
                _: &ToolContext,
            ) -> ToolResult<serde_json::Value> {
                unreachable!()
            }
        }

        let grant = Caveats {
            fs_write: Scope::only(["out".to_owned()]),
            net: Scope::none(),
            ..Caveats::top()
        };
        let worker = test_worker(SandboxKind::Seatbelt, grant.clone());
        let same = worker.authorize_stage(&Stage(Caveats::top())).unwrap();
        assert_eq!(same.caveats(), &grant);
        worker.restrict_stage(&same, false).unwrap();
        worker.restrict_stage(&same, true).unwrap();

        for reduced in [
            Caveats {
                fs_write: Scope::none(),
                ..grant.clone()
            },
            Caveats {
                fs_read: Scope::none(),
                ..grant.clone()
            },
            Caveats {
                exec: Scope::none(),
                ..grant.clone()
            },
        ] {
            let inner = worker.authorize_stage(&Stage(reduced)).unwrap();
            assert_ne!(inner.caveats(), &grant);
            assert!(worker.restrict_stage(&inner, false).is_err());
            assert!(worker.restrict_stage(&inner, true).is_err());
        }
        let other = test_worker(SandboxKind::AppContainer, grant);
        let context = other.authorize_stage(&Stage(Caveats::top())).unwrap();
        assert!(worker.restrict_stage(&context, false).is_err());
        assert!(other.restrict_stage(&context, false).is_err());
        assert!(other.restrict_stage(&same, false).is_err());

        let different_floor = Gate::new(0)
            .with_sandbox_kind(SandboxKind::Seatbelt)
            .authorize(&Stage(Caveats::top()), worker.caveats())
            .unwrap();
        assert_ne!(different_floor.strength_floor(), worker.strength_floor());
        assert!(worker.restrict_stage(&different_floor, false).is_err());
    }

    /// The carried utility uses one private, already held image. The
    /// ordinary program list stays empty, including after admission.
    #[cfg(all(target_os = "linux", feature = "linux-landlock"))]
    #[test]
    fn carried_stage_accounts_for_the_worker_without_an_exec_grant() {
        if !crate::landlock_net_is_supported() {
            return;
        }
        let authority = test_worker(
            crate::SandboxKind::Landlock,
            Caveats {
                fs_read: Scope::none(),
                fs_write: Scope::none(),
                exec: Scope::none(),
                net: Scope::none(),
                ..Caveats::top()
            },
        );
        // The extra domain must never be installed on the test runner.
        std::thread::scope(|threads| {
            threads
                .spawn(|| authority.restrict_landlock_stage(authority.caveats(), true))
                .join()
                .unwrap()
                .expect("admit the held worker image");
        });
        assert_eq!(authority.caveats().exec, Scope::none());
    }

    /// A permitted stage may write below one parent, never its neighbor.
    #[test]
    fn stage_meet_keeps_the_inner_directory_and_drops_adjacent_paths() {
        let dir = crate::spawn::resource_test_dir::ResourceDir::new_in(&std::env::temp_dir());
        let root = &dir.0;
        let inner = root.join("work").join("output");
        let outside = root.join("working");
        std::fs::create_dir_all(&inner).unwrap();
        std::fs::create_dir(&outside).unwrap();
        let text = |p: &std::path::Path| p.to_str().unwrap().to_owned();
        let mut parent = Scope::only([text(&root.join("work"))]);
        let requested = vec![text(&inner), text(&outside)];
        #[cfg(unix)]
        let requested = {
            let mut requested = requested;
            let link = root.join("work").join("link");
            std::os::unix::fs::symlink(&outside, &link).unwrap();
            requested.push(text(&link));
            requested
        };
        let request = Scope::only(requested);
        include_covered_paths(&mut parent, &request);
        assert_eq!(parent.meet(&request), Scope::only([text(&inner)]));
    }
}

// Model: gpt-6.3-astra | Harness: Codex CLI | Operator: Shawn Hartsock | Time: 15:10 EST | Date: 2026-12-27
