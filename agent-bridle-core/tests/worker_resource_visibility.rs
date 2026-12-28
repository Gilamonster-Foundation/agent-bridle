//! Same-image PrivateBuild check. In worker mode this test binary only reports
//! whether it could open the named directory, by exit status.
#[cfg(target_os = "linux")]
#[path = "../src/spawn/resource_test_dir.rs"]
mod resource_test_dir;

#[cfg(target_os = "linux")]
mod linux {
    use super::resource_test_dir::ResourceDir;
    use agent_bridle_core::{
        landlock_is_supported, BuildIsolation, Caveats, ChildNetworkPolicy, Gate, SandboxPolicy,
        SandboxedWorker, Scope, Tool, ToolContext, ToolResult,
    };
    use std::ffi::OsStr;
    use std::os::unix::{ffi::OsStrExt, fs::symlink};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    struct Probe;

    #[async_trait::async_trait]
    impl Tool for Probe {
        fn name(&self) -> &str {
            "worker_resource_visibility"
        }
        fn schema(&self) -> serde_json::Value {
            serde_json::Value::Null
        }
        async fn invoke(
            &self,
            _: serde_json::Value,
            _: &ToolContext,
        ) -> ToolResult<serde_json::Value> {
            Ok(serde_json::Value::Null)
        }
    }

    fn context() -> ToolContext {
        let grant = Caveats {
            fs_read: Scope::All,
            fs_write: Scope::none(),
            exec: Scope::All,
            net: Scope::none(),
            ..Caveats::top()
        };
        Gate::new(0).authorize(&Probe, &grant).unwrap()
    }

    /// Newt #3780: installing a replacement unlinks the running image.
    /// An ordinary worker must still execute this image and retain its fence.
    fn replaced_image_worker(cwd: &Path) {
        // The parent closes this pipe after replacing *its own test copy*.
        std::io::copy(&mut std::io::stdin(), &mut std::io::sink()).unwrap();
        let mut worker = SandboxedWorker::brush()
            .sandbox_policy(Arc::new(SandboxPolicy {
                child_network: ChildNetworkPolicy::PrivateBuild,
                ..SandboxPolicy::default()
            }))
            .spawn(&context(), cwd.to_str().unwrap(), cwd)
            .expect("start worker from the running image after replacement");
        assert_eq!(
            worker.sandbox_kind,
            agent_bridle_core::SandboxKind::Landlock
        );
        assert!(worker.child.wait().unwrap().success());
    }

    pub fn run() {
        let cwd = Path::new(env!("CARGO_MANIFEST_DIR"));
        match std::env::args_os()
            .nth(1)
            .as_deref()
            .and_then(OsStr::to_str)
        {
            Some("--agent-bridle-worker") => {
                let path = std::env::var_os("AGENT_BRIDLE_WORKER_NONCE").unwrap();
                std::process::exit(if std::fs::read_dir(path).is_ok() {
                    0
                } else {
                    11
                });
            }
            Some("--check-replaced-image") => return replaced_image_worker(cwd),
            Some("--check-image-path") => {
                let error = SandboxedWorker::brush()
                    .spawn(&context(), "probe", cwd)
                    .unwrap_err();
                assert!(
                    error
                        .to_string()
                        .contains("worker executable is not representable exactly"),
                    "{error}"
                );
                return;
            }
            _ => {}
        }
        let image = std::env::current_exe().unwrap();
        let outside = ResourceDir::new_in(image.parent().unwrap());
        // The same operand validated by core must be representable at handoff.
        let copied = outside.0.join(OsStr::from_bytes(b"worker-\xff"));
        std::fs::copy(&image, &copied).unwrap();
        let exact = std::process::Command::new(&copied)
            .arg("--check-image-path")
            .status()
            .unwrap();

        if !landlock_is_supported() {
            assert!(
                std::env::var_os("BRIDLE_REQUIRE_LANDLOCK").is_none(),
                "Landlock required"
            );
            assert!(exact.success());
            eprintln!("skipping resource visibility: kernel lacks Landlock");
            return;
        }
        let pinned = outside.0.join("worker");
        std::fs::copy(&image, &pinned).unwrap();
        let mut probe = std::process::Command::new(&pinned)
            .arg("--check-replaced-image")
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        std::fs::remove_file(&pinned).unwrap();
        std::fs::write(&pinned, b"replacement is not executable").unwrap();
        drop(probe.stdin.take());
        let replaced = probe.wait().unwrap();
        assert!(replaced.success(), "replacement probe failed: {replaced}");

        let temp = ResourceDir::new_in(Path::new("/tmp"));
        let plain = outside.0.join("empty");
        std::fs::create_dir(&plain).unwrap();
        let visible = temp.0.join("alias");
        symlink(&plain, &visible).unwrap();
        let hop = outside.0.join("indirect");
        symlink(&visible, &hop).unwrap();
        let through = temp.0.join("return");
        symlink(&outside.0, &through).unwrap();
        let parent_hop = outside.0.join("via");
        symlink(&through, &parent_hop).unwrap();
        let nested = parent_hop.join("empty");
        let direct = outside.0.join("direct");
        symlink("empty", &direct).unwrap();

        let probe = |name: &Path, roots: Vec<PathBuf>| {
            let mut worker = SandboxedWorker::brush()
                .sandbox_policy(Arc::new(SandboxPolicy {
                    child_network: ChildNetworkPolicy::PrivateBuild,
                    ..SandboxPolicy::default()
                }))
                .read_only_resources(roots)
                .spawn(&context(), name.to_str().unwrap(), cwd)
                .unwrap();
            (worker.build_isolation, worker.child.wait().unwrap().code())
        };
        let control = probe(&visible, vec![]);
        if control.0 != Some(BuildIsolation::Private) {
            assert!(
                std::env::var_os("BRIDLE_REQUIRE_USERNS").is_none(),
                "private control required"
            );
            eprintln!("skipping resource visibility: private mode unavailable");
        } else {
            assert_eq!(
                control.1,
                Some(11),
                "the private mount must hide the control"
            );
            // #565: the child must see the same intermediate mount when the
            // supplied directory name ends in a separator or a dot component.
            let actual = [direct, visible, hop.join(""), hop.join("."), hop, nested]
                .map(|name| probe(&name, vec![name.clone()]));
            let private = (Some(BuildIsolation::Private), Some(0));
            let fallback = (Some(BuildIsolation::DenyAllFallback), Some(0));
            assert_eq!(
                actual,
                [private, fallback, fallback, fallback, fallback, fallback],
                "direct, temporary, hop/, hop/., hop, linked parent"
            );
            eprintln!("public worker opened all six declared spellings in the expected modes");
        }
        assert!(
            exact.success(),
            "non-UTF-8 worker image must be refused exactly"
        );
    }
}

fn main() {
    #[cfg(target_os = "linux")]
    linux::run();
}
