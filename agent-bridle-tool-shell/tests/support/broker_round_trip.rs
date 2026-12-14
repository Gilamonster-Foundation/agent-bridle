use agent_bridle_core::{Caveats, Gate, Scope, Tool, ToolContext, ToolResult};
use agent_bridle_tool_shell::{
    BrokerClient, BrokerCommand, BrokerControl, BrokerPeer, BrokerProcess, BrokerSession,
    BrushShellTool, CommandBroker, PreparedBrokerCommand,
};
use std::sync::{Arc, Mutex};

const ENDPOINT: i32 = 7;

pub(super) fn helper() {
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
        assert_eq!(process.executable, std::fs::canonicalize("/bin/sh")?);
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
        _: &ToolContext,
        control: &BrokerControl,
    ) -> ToolResult<Option<PreparedBrokerCommand>> {
        assert_eq!(
            std::fs::canonicalize(&command.program)?,
            std::fs::canonicalize("/bin/sh")?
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

/// Exercise the public builder through both outcomes of final authorization.
pub(super) async fn exercise() {
    for allowed in [true, false] {
        let observed = Arc::new(Mutex::new(Observed::default()));
        let tool = BrushShellTool::new().with_command_broker(Arc::new(Prepare(observed.clone())));
        let grant = Caveats {
            exec: if allowed { Scope::All } else { Scope::none() },
            ..Caveats::top()
        };
        let context = Gate::new(0).authorize(&tool, &grant).unwrap();
        let result = tool
            .invoke(serde_json::json!({"cmd": "/bin/sh -c 'exit 7'"}), &context)
            .await
            .unwrap();
        let observed = observed.lock().unwrap();
        assert!(observed.prepared, "{result}");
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
