use agent_bridle_core::{Caveats, Gate, Scope, Tool, ToolContext, ToolResult};
use agent_bridle_tool_shell::{
    BrokerClient, BrokerCommand, BrokerControl, BrokerPeer, BrokerProcess, BrokerSession,
    BrushShellTool, CommandBroker, PreparedBrokerCommand,
};
use std::sync::{Arc, Mutex};

const ENDPOINT: i32 = 7;
// On macOS /bin/sh execs another image. Keep the registered parent stable.
const SHELL: &str = if cfg!(target_os = "macos") {
    "/bin/bash"
} else {
    "/bin/sh"
};

pub(super) fn helper() {
    // Ground the net:none envelope in the very helper that uses the receipt
    // service. It must still be unable to open a local TCP listener.
    #[cfg(all(target_os = "macos", feature = "macos-seatbelt"))]
    assert_eq!(
        std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::PermissionDenied
    );
    let mut client = BrokerClient::from_delegated_fd(ENDPOINT).unwrap();
    let reply = client.request(b"question").unwrap();
    print!("{}", std::str::from_utf8(&reply).unwrap());
}

#[derive(Default)]
struct Observed {
    prepared: bool,
    child: Option<u32>,
    replied: bool,
    stopped_before_release: bool,
}

struct Policy(Arc<Mutex<Observed>>, BrokerControl);
impl Drop for Policy {
    fn drop(&mut self) {
        self.0.lock().unwrap().stopped_before_release = self.1.is_cancelled();
    }
}
impl BrokerSession for Policy {
    fn on_spawn(&self, process: &BrokerProcess, control: &BrokerControl) -> ToolResult<()> {
        control.check()?;
        assert_eq!(process.executable, std::fs::canonicalize(SHELL)?);
        self.0.lock().unwrap().child = Some(process.process_id);
        Ok(())
    }

    fn request(
        &self,
        peer: &BrokerPeer,
        payload: &[u8],
        control: &BrokerControl,
    ) -> ToolResult<Vec<u8>> {
        control.check()?;
        assert_eq!(payload, b"question");
        let mut observed = self.0.lock().unwrap();
        assert_eq!(Some(peer.parent_process_id), observed.child);
        assert_eq!(peer.executable, std::env::current_exe()?);
        observed.replied = true;
        Ok(b"broker reply".to_vec())
    }
}

struct Prepare(Arc<Mutex<Observed>>);
impl CommandBroker for Prepare {
    fn prepare(
        &self,
        command: &BrokerCommand,
        context: &ToolContext,
        control: &BrokerControl,
    ) -> ToolResult<Option<PreparedBrokerCommand>> {
        #[cfg(all(target_os = "macos", feature = "macos-seatbelt"))]
        assert_eq!(context.caveats().net, Scope::none());
        #[cfg(not(all(target_os = "macos", feature = "macos-seatbelt")))]
        let _ = context;
        assert_eq!(
            std::fs::canonicalize(&command.program)?,
            std::fs::canonicalize(SHELL)?
        );
        assert_eq!(command.args.last().unwrap(), "exit 7");
        self.0.lock().unwrap().prepared = true;
        // Keep sh as the registered parent while its same-image helper calls
        // the broker. Pass the executable as a separate positional argument.
        Ok(Some(PreparedBrokerCommand {
            args: Some(vec![
                "-c".into(),
                r#""$1" --broker-reply-fixture; exit $?"#.into(),
                "fixture".into(),
                std::env::current_exe()?.into_os_string(),
            ]),
            expected_process_image: None,
            env: Vec::new(),
            target_fd: ENDPOINT,
            session: Arc::new(Policy(self.0.clone(), control.clone())),
        }))
    }
}

/// A prepared command that exits at once must still report its exit code.
struct FastPrepare;
impl CommandBroker for FastPrepare {
    fn prepare(
        &self,
        _: &BrokerCommand,
        _: &ToolContext,
        _: &BrokerControl,
    ) -> ToolResult<Option<PreparedBrokerCommand>> {
        Ok(Some(PreparedBrokerCommand {
            args: Some(vec!["-c".into(), "exit 7".into()]),
            expected_process_image: None,
            env: Vec::new(),
            target_fd: ENDPOINT,
            session: Arc::new(FastPolicy),
        }))
    }
}

/// Whether the child has exited by the time the broker handles its spawn is up
/// to the scheduler. A child still running registers, and one that already
/// exited is acknowledged unregistered: either way the run reports its code.
struct FastPolicy;
impl BrokerSession for FastPolicy {
    fn on_spawn(&self, _: &BrokerProcess, _: &BrokerControl) -> ToolResult<()> {
        Ok(())
    }
    fn request(&self, _: &BrokerPeer, _: &[u8], _: &BrokerControl) -> ToolResult<Vec<u8>> {
        panic!("the fast-exiting command starts no helper")
    }
}

/// Every one of 20 runs of a fast-exiting prepared command returns its exit
/// code; the run must never terminate on the registration path.
pub(super) async fn fast_exiting_command_reports_its_exit_code() {
    for attempt in 1..=20 {
        let tool = BrushShellTool::new().with_command_broker(Arc::new(FastPrepare));
        let context = Gate::new(0).authorize(&tool, &Caveats::top()).unwrap();
        let result = tool
            .invoke(
                serde_json::json!({"cmd": format!("{SHELL} -c 'exit 7'")}),
                &context,
            )
            .await
            .unwrap_or_else(|error| panic!("fast-exit run {attempt}/20 failed: {error}"));
        assert_eq!(
            result["exit_code"], 7,
            "fast-exit run {attempt}/20: {result}"
        );
    }
}

/// Ground the mocked broker lifecycle in a real worker, command and helper.
/// The macOS commit path needs an offline Seatbelt worker, even for "allow".
pub(super) async fn exercise() {
    for allowed in [true, false] {
        let observed = Arc::new(Mutex::new(Observed::default()));
        let tool = BrushShellTool::new().with_command_broker(Arc::new(Prepare(observed.clone())));
        let grant = Caveats {
            exec: if allowed { Scope::All } else { Scope::none() },
            #[cfg(all(target_os = "macos", feature = "macos-seatbelt"))]
            net: Scope::none(),
            ..Caveats::top()
        };
        let context = Gate::new(0).authorize(&tool, &grant).unwrap();
        let result = tool
            .invoke(
                serde_json::json!({"cmd": format!("{SHELL} -c 'exit 7'")}),
                &context,
            )
            .await
            .unwrap();
        let observed = observed.lock().unwrap();
        assert!(observed.prepared, "{result}");
        #[cfg(all(target_os = "macos", feature = "macos-seatbelt"))]
        assert_eq!(result["enforcement"]["net"], "kernel", "{result}");
        if allowed {
            assert_eq!(result["exit_code"], 0, "{result}");
            assert_eq!(result["stdout"], "broker reply", "{result}");
            assert!(observed.child.is_some() && observed.replied);
        } else {
            assert_eq!(result["exit_code"], 126, "{result}");
            assert!(observed.child.is_none() && !observed.replied);
        }
        assert!(
            observed.stopped_before_release,
            "released session before publishing shutdown"
        );
    }
}

/// `/bin/sh` on macOS execs the selected shell. Its helpers are accepted only
/// when the host names that image.
#[cfg(target_os = "macos")]
#[derive(Clone)]
struct Launcher(Option<std::path::PathBuf>);
#[cfg(target_os = "macos")]
impl CommandBroker for Launcher {
    fn prepare(
        &self,
        _: &BrokerCommand,
        _: &ToolContext,
        _: &BrokerControl,
    ) -> ToolResult<Option<PreparedBrokerCommand>> {
        Ok(Some(PreparedBrokerCommand {
            args: Some(vec![
                "-c".into(),
                r#""$1" --broker-reply-fixture; exit $?"#.into(),
                "fixture".into(),
                std::env::current_exe()?.into_os_string(),
            ]),
            expected_process_image: self.0.clone(),
            env: Vec::new(),
            target_fd: ENDPOINT,
            session: Arc::new(self.clone()),
        }))
    }
}
#[cfg(target_os = "macos")]
impl BrokerSession for Launcher {
    fn on_spawn(&self, _: &BrokerProcess, _: &BrokerControl) -> ToolResult<()> {
        Ok(())
    }
    fn request(&self, _: &BrokerPeer, _: &[u8], _: &BrokerControl) -> ToolResult<Vec<u8>> {
        assert!(self.0.is_some(), "helper of an undeclared image was served");
        Ok(b"broker reply".to_vec())
    }
}

#[cfg(target_os = "macos")]
pub(super) async fn sh_launcher_requires_its_expected_image() {
    let selected = std::fs::canonicalize("/private/var/select/sh").unwrap();
    for image in [Some(selected), None] {
        let declared = image.is_some();
        let tool = BrushShellTool::new().with_command_broker(Arc::new(Launcher(image)));
        let grant = Caveats {
            #[cfg(feature = "macos-seatbelt")]
            net: Scope::none(),
            ..Caveats::top()
        };
        let context = Gate::new(0).authorize(&tool, &grant).unwrap();
        let result = tool
            .invoke(serde_json::json!({"cmd": "/bin/sh -c 'exit 7'"}), &context)
            .await;
        if declared {
            let result = result.unwrap();
            assert_eq!(result["exit_code"], 0, "{result}");
            assert_eq!(result["stdout"], "broker reply", "{result}");
        } else if let Ok(result) = result {
            // Registration itself refuses if the exec has already happened.
            assert_ne!(result["exit_code"], 0, "{result}");
            assert_ne!(result["stdout"], "broker reply", "{result}");
        }
    }
}

/// A broker that declares a read-only resource directory.
#[cfg(all(target_os = "linux", feature = "linux-landlock"))]
struct ResourcePrepare(std::path::PathBuf);
#[cfg(all(target_os = "linux", feature = "linux-landlock"))]
impl CommandBroker for ResourcePrepare {
    fn read_only_resources(&self, _: &ToolContext) -> ToolResult<Vec<std::path::PathBuf>> {
        Ok(vec![self.0.clone()])
    }
    fn prepare(
        &self,
        _: &BrokerCommand,
        _: &ToolContext,
        _: &BrokerControl,
    ) -> ToolResult<Option<PreparedBrokerCommand>> {
        Ok(None)
    }
}

/// A declared resource directory becomes a worker read root, and nothing else
/// does. Core admits only alias directories (each entry one absolute symlink to
/// the worker image) and only under bounded write authority. With `fs_read`
/// leaving out `/var`, the worker lists a declared directory in `/var/tmp` but
/// not its undeclared sibling. A restricted `fs_read` needs Landlock.
#[cfg(all(target_os = "linux", feature = "linux-landlock"))]
pub(super) async fn read_only_resources_declared() {
    if !agent_bridle_core::landlock_is_supported() {
        assert!(
            std::env::var_os("BRIDLE_REQUIRE_LANDLOCK").is_none(),
            "BRIDLE_REQUIRE_LANDLOCK is set, but this kernel lacks Landlock"
        );
        eprintln!("skipping: kernel lacks Landlock");
        return;
    }
    let id = std::process::id();
    let base = std::path::Path::new("/var/tmp").join(format!("ab-brush-resource-{id}"));
    let writable = std::env::temp_dir().join(format!("ab-brush-resource-{id}-write"));
    let image = std::env::current_exe().unwrap().canonicalize().unwrap();
    let (declared, undeclared) = (base.join("declared"), base.join("undeclared"));
    for dir in [&declared, &undeclared] {
        std::fs::create_dir_all(dir).unwrap();
        std::os::unix::fs::symlink(&image, dir.join("worker")).unwrap();
    }
    std::fs::create_dir_all(&writable).unwrap();
    // Every entry of `/` except `/var`.
    let fs_read = std::fs::read_dir("/")
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path != std::path::Path::new("/var"))
        .map(|path| path.to_string_lossy().into_owned());
    let caveats = Caveats {
        fs_read: Scope::only(fs_read),
        fs_write: Scope::only([writable.to_string_lossy().into_owned()]),
        ..Caveats::top()
    };
    let tool =
        BrushShellTool::new().with_command_broker(Arc::new(ResourcePrepare(declared.clone())));
    let context = Gate::new(0).authorize(&tool, &caveats).unwrap();
    let list = |dir: &std::path::Path| serde_json::json!({"cmd": format!("ls {}", dir.display())});

    let result = tool.invoke(list(&declared), &context).await.unwrap();
    assert_eq!(result["exit_code"], 0, "declared listing: {result}");
    assert_eq!(result["stdout"], "worker\n", "declared listing: {result}");

    let result = tool.invoke(list(&undeclared), &context).await.unwrap();
    assert_ne!(result["exit_code"], 0, "undeclared listing: {result}");

    std::fs::remove_dir_all(&base).unwrap();
    std::fs::remove_dir_all(&writable).unwrap();
}
