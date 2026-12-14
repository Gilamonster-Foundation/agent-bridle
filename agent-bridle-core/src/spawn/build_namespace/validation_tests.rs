//! An isolated subreaper checks core's return boundary, including zombies.
use super::*;
use crate::{Caveats, ChildNetworkPolicy, SandboxPolicy, Scope};
use rustix::process::{set_child_subreaper, wait, Pid, WaitOptions};
use std::process::{Command, Stdio};
use std::sync::Arc;

#[test]
fn core_validation_failure_collects_both_private_members() {
    const FIXTURE: &str = "BRIDLE_CORE_VALIDATION_FIXTURE";
    if std::env::var_os(FIXTURE).is_none() {
        let name = concat!(
            module_path!(),
            "::core_validation_failure_collects_both_private_members"
        );
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name.split_once("::").unwrap().1, "--nocapture"])
            .env(FIXTURE, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        return;
    }
    if !crate::landlock_is_supported() {
        assert!(
            std::env::var_os("BRIDLE_REQUIRE_LANDLOCK").is_none(),
            "Landlock unavailable"
        );
        return;
    }
    set_child_subreaper(Some(Pid::INIT)).unwrap();
    let (reader, writer) = std::os::unix::net::UnixStream::pair().unwrap();
    let mut cmd = Command::new("/bin/cat");
    cmd.env_clear()
        .current_dir("/")
        .stdin(Stdio::from(OwnedFd::from(reader)))
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let policy = SandboxPolicy {
        child_network: ChildNetworkPolicy::PrivateBuild,
        ..SandboxPolicy::default()
    };
    let limits = Caveats {
        fs_read: Scope::none(),
        fs_write: Scope::none(),
        exec: Scope::only(["/bin/cat".to_string()]),
        net: Scope::none(),
        ..Caveats::top()
    };
    let prepared = crate::best_available_sandbox(&Arc::new(policy))
        .apply_to_command(
            &mut cmd,
            &limits,
            None,
            &[],
            &[],
            &[],
            crate::ApplyToken::core(),
        )
        .unwrap()
        .unwrap();
    let mut saw_live_members = false;
    let result = BuildNamespace::spawn(cmd, prepared, |report, _relay| {
        let packet = agent_bridle_fdguard::receive_message(report.as_fd(), &mut [0; 17])?;
        assert_eq!(packet.rights.len(), 2);
        let mut polls: Vec<_> = packet
            .rights
            .iter()
            .map(|fd| rustix::event::PollFd::new(fd, rustix::event::PollFlags::IN))
            .collect();
        assert_eq!(
            rustix::event::poll(
                &mut polls,
                Some(&rustix::event::Timespec {
                    tv_sec: 0,
                    tv_nsec: 0
                })
            )?,
            0
        );
        saw_live_members = true;
        Err(io::Error::from_raw_os_error(libc::EMFILE))
    });
    let owed = wait(WaitOptions::NOHANG);
    drop(writer);
    if let Ok((mut child, None, _)) = result {
        child.wait().unwrap();
        assert!(
            std::env::var_os("BRIDLE_REQUIRE_USERNS").is_none(),
            "private mode unavailable"
        );
        return;
    }
    while wait(WaitOptions::empty()).is_ok() {}
    assert!(
        saw_live_members,
        "validation never observed the live payload"
    );
    assert_eq!(result.unwrap_err().raw_os_error(), Some(libc::EMFILE));
    assert_eq!(
        owed.err(),
        Some(rustix::io::Errno::CHILD),
        "core returned with a live or uncollected member"
    );
}
