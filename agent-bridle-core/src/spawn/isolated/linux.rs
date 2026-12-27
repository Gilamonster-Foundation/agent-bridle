//! Linux implementation of the single-use stdio broker.
use super::super::{ConfinedCommand, ConfinedProcess, ConfinedStdio, SpawnAuthority};
use super::{
    Command, ConfinementMechanism, ExitStatus, Instant, IsolatedSession, Path, ToolContext,
    ToolError, ToolResult,
};
use crate::{
    Caveats, ChildNetworkPolicy, PathList, SandboxKind, SandboxPolicy, Scope, StdioPosture,
};
use rustix::event::{poll, PollFd, PollFlags, Timespec};
use std::io;
use std::sync::Arc;

pub(in super::super) fn single_process(
    cmd: &mut Command,
    mechanism: ConfinementMechanism,
) -> ToolResult<()> {
    if mechanism.kind() != SandboxKind::Landlock
        || mechanism.child_network() != ChildNetworkPolicy::DenyDirectAndLocal
        || mechanism.stdio_posture() != StdioPosture::Audited
    {
        return Err(ToolError::denied("isolated session fence mismatch"));
    }
    agent_bridle_fdguard::confine_single_process(cmd)?;
    Ok(())
}

/// Pin the runtime to the loader and the native C/Rust libraries. The
/// general shell's runtime, search paths, user data and procfs reads do
/// not belong to this profile.
fn policy() -> SandboxPolicy {
    let mut policy = SandboxPolicy {
        child_network: ChildNetworkPolicy::DenyDirectAndLocal,
        base_read_paths: PathList::from_defaults(&["/dev/null", "/etc/ld.so.cache"]),
        device_sink_paths: PathList::from_defaults(&["/dev/null"]),
        bin_read_paths: PathList::from_defaults(&[]),
        ..SandboxPolicy::default()
    };
    policy.backends.require_landlock = true;
    let reads = &mut policy.base_read_paths.base;
    reads.extend(policy.loader_paths.resolve());
    for root in [
        "/lib/x86_64-linux-gnu",
        "/lib/aarch64-linux-gnu",
        "/lib64",
        "/usr/lib64",
        "/usr/lib",
        "/lib",
    ] {
        for library in [
            "libgcc_s.so.1",
            "libc.so.6",
            "libm.so.6",
            "libdl.so.2",
            "libpthread.so.0",
            "librt.so.1",
        ] {
            reads.push(format!("{root}/{library}"));
        }
    }
    policy
}

pub(super) fn launch(
    cx: &ToolContext,
    executable: &Path,
    deadline: Instant,
) -> ToolResult<IsolatedSession> {
    if crate::is_unbridled()
        || !executable.is_absolute()
        || executable.canonicalize()? != executable
    {
        return Err(ToolError::denied(
            "expected a confined canonical executable",
        ));
    }
    let image = executable
        .to_str()
        .ok_or_else(|| ToolError::denied("non-UTF-8 executable"))?;
    cx.check_exec(image)?;
    cx.check_path_read(executable)?;
    let image_only = Scope::only([image.to_owned()]);
    let ceiling = Caveats {
        exec: image_only.clone(),
        fs_read: image_only,
        fs_write: Scope::none(),
        net: Scope::none(),
        ..Caveats::top()
    };
    let effective = cx.caveats().meet(&ceiling);
    if effective.exec != ceiling.exec || effective.fs_read != ceiling.fs_read {
        return Err(ToolError::denied("missing isolated executable grant"));
    }

    // Reject a missing pidfd facility before any child can start. The
    // actual owner is still acquired and verified after the real spawn.
    use rustix::process::{getpid, pidfd_open, PidfdFlags};
    drop(pidfd_open(getpid(), PidfdFlags::empty()).map_err(io::Error::from)?);
    let spawned = ConfinedCommand::new(image)
        .sandbox_policy(Arc::new(policy()))
        .stdin(ConfinedStdio::Piped)
        .stdout(ConfinedStdio::Piped)
        .stderr(ConfinedStdio::Null)
        .current_dir("/")
        .new_process_group()
        .spawn_authorized(cx, effective, SpawnAuthority::IsolatedSession)?;
    let mut owner = Owner {
        child: spawned.child,
        collected: false,
    };
    let live = owner
        .child
        .private_relay()
        .cloned()
        .ok_or_else(|| ToolError::denied("missing isolated process handle"))?;
    let input = owner
        .child
        .stdin
        .take()
        .ok_or_else(|| ToolError::denied("missing isolated input"))?;
    let output = owner
        .child
        .stdout
        .take()
        .ok_or_else(|| ToolError::denied("missing isolated output"))?;
    let owner = std::thread::Builder::new()
        .name("isolated-session".into())
        .spawn(move || owner.collect(deadline))?;
    Ok(IsolatedSession {
        live,
        input: Some(input),
        output: Some(output),
        owner: Some(owner),
        deadline,
        fence: spawned.fence_id,
    })
}

/// The child may not clone, fork or escape through another process. The
/// verified process handle therefore owns the entire computation. This
/// guard also covers failures during pipe setup and supervisor creation.
struct Owner {
    child: ConfinedProcess,
    collected: bool,
}

impl Owner {
    fn collect(mut self, deadline: Instant) -> io::Result<ExitStatus> {
        let live = self
            .child
            .private_relay()
            .ok_or_else(|| io::Error::other("missing isolated process handle"))?;
        let fd = live.poll_fd();
        loop {
            let timeout = Timespec::try_from(deadline.saturating_duration_since(Instant::now()))
                .map_err(|_| io::Error::other("invalid isolated session deadline"))?;
            let mut fds = [PollFd::new(&fd, PollFlags::IN)];
            match poll(&mut fds, Some(&timeout)) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "isolated session deadline",
                    ))
                }
                Ok(_) if fds[0].revents().intersects(PollFlags::IN | PollFlags::HUP) => break,
                Ok(_) => return Err(io::Error::other("unobservable isolated process")),
                Err(rustix::io::Errno::INTR) => continue,
                Err(error) => return Err(error.into()),
            }
        }
        let status = self.child.wait()?;
        self.collected = true;
        Ok(status)
    }
}

impl Drop for Owner {
    fn drop(&mut self) {
        if !self.collected {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}
