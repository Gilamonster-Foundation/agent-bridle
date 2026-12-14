//! A private build's PID namespace: the relay's startup report, checked
//! against the kernel, and pidfds for the namespace's init and payload.

use agent_bridle_fdguard::build_isolation::STARTUP_REPORT_TAG;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Pidfds made with init and the payload, never reopened from a pid. A
/// handle stays pollable after its process is reaped; the report's kernel
/// credentials, not task metadata, vouch for such a handle.
#[derive(Debug)]
pub struct BuildNamespace {
    init: OwnedFd,
    payload: OwnedFd,
    waited: AtomicBool,
    /// The payload's pid in this process's namespace, from the startup report.
    /// A coordinate to check kernel facts against, never a lookup operand.
    pub payload_pid: u32,
}

/// How long dropping a [`BuildNamespace`] waits for its teardown. A member
/// stuck in uninterruptible kernel I/O can outlast it; the wait then reports
/// that, never that the member stopped.
pub const BUILD_TEARDOWN_BOUND: Duration = Duration::from_millis(500);

impl Drop for BuildNamespace {
    /// Kill every member through init. A drop cannot report: an owner that
    /// needs the outcome calls [`BuildNamespace::terminate`] or
    /// [`BuildNamespace::wait_gone`] first, after which this only re-sends the
    /// kill and does not wait again.
    fn drop(&mut self) {
        let bound = if self.waited.load(Ordering::Relaxed) {
            Duration::ZERO
        } else {
            BUILD_TEARDOWN_BOUND
        };
        let _ = self.terminate(bound);
    }
}

impl BuildNamespace {
    /// Resolve the startup channel before spawning. A private attempt keeps
    /// cancellation and its relay through the caller's member validation.
    pub(super) fn spawn(
        mut cmd: std::process::Command,
        prepared: crate::sandbox::BuildPreparation,
        validate: impl FnOnce(OwnedFd, u32) -> io::Result<Self>,
    ) -> io::Result<(std::process::Child, Option<Self>, Vec<u8>)> {
        use agent_bridle_fdguard::build_isolation::{FALLBACK, RETRY_DENY_ALL};
        use std::sync::atomic::Ordering::Relaxed;

        if !prepared.fallback.load(Relaxed) {
            let report = prepared
                .report
                .ok_or_else(|| io::Error::other("private build has no startup report"))?;
            match cmd.spawn() {
                Ok(child) => {
                    drop(cmd); // Close the launcher's relay endpoints before validation.
                    let banner = report.private_banner().to_vec();
                    let (child, members) = report.accept_release(child, validate)?;
                    return Ok((child, Some(members), banner));
                }
                Err(e) if e.raw_os_error() == Some(RETRY_DENY_ALL) => {
                    prepared.fallback.store(true, Relaxed)
                }
                Err(e) => return Err(e),
            }
        }
        Ok((cmd.spawn()?, None, FALLBACK.as_bytes().to_vec()))
    }

    /// Read the relay's one record, after the spawn returned. `relay` is the
    /// spawned child's pid. The record was sent before the spawn could return,
    /// so the nonblocking reads reject a missing record or an extra packet
    /// queued at inspection time. A concurrently forked sender may remain open.
    pub(super) fn receive(channel: OwnedFd, relay: u32) -> io::Result<Self> {
        rustix::io::ioctl_fionbio(&channel, true)?;
        let mut bytes = [0u8; 17];
        let record = agent_bridle_fdguard::receive_message(channel.as_fd(), &mut bytes)?;
        let another = match agent_bridle_fdguard::receive_message(channel.as_fd(), &mut [0; 1]) {
            Ok(next) => next.len > 0 || !next.rights.is_empty() || next.credentials.is_some(),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => false,
            Err(error) => return Err(error),
        };
        let info = record
            .rights
            .iter()
            .map(|fd| std::fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd())))
            .collect::<io::Result<Vec<_>>>()?;
        let info: Vec<&str> = info.iter().map(String::as_str).collect();
        let pids = validate_report(
            &bytes[..record.len.min(bytes.len())],
            record.credentials,
            (relay, rustix::process::getuid().as_raw()),
            &info,
            another,
        )?;
        let [init, payload] = <[OwnedFd; 2]>::try_from(record.rights).map_err(|_| invalid())?;
        Ok(Self {
            init,
            payload,
            waited: AtomicBool::new(false),
            payload_pid: pids[1],
        })
    }

    /// Wait at most `bound` for init to be gone. The kernel ends init only
    /// after every other member is gone, so `Ok` means the namespace is empty.
    /// Expiry is an error, never a claim that the members stopped.
    pub fn wait_gone(&self, bound: Duration) -> io::Result<()> {
        use rustix::event::{poll, PollFd, PollFlags, Timespec};
        self.waited.store(true, Ordering::Relaxed);
        let start = Instant::now();
        loop {
            let remaining =
                Timespec::try_from(bound.saturating_sub(start.elapsed())).map_err(|_| {
                    io::Error::other("private PID namespace teardown bound is too long")
                })?;
            let mut init = [PollFd::new(&self.init, PollFlags::IN)];
            match poll(&mut init, Some(&remaining)) {
                Ok(_) if init[0].revents().intersects(PollFlags::IN | PollFlags::HUP) => {
                    return Ok(())
                }
                Ok(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "private PID namespace teardown did not finish within its bound; \
                         members may be blocked in the kernel",
                    ))
                }
                Err(rustix::io::Errno::INTR) => continue,
                Err(error) => return Err(error.into()),
            }
        }
    }

    /// Kill every member through init's handle, then [`Self::wait_gone`].
    pub fn terminate(&self, bound: Duration) -> io::Result<()> {
        match rustix::process::pidfd_send_signal(&self.init, rustix::process::Signal::KILL) {
            // ESRCH: init has already exited.
            Ok(()) | Err(rustix::io::Errno::SRCH) => self.wait_gone(bound),
            Err(error) => Err(error.into()),
        }
    }

    /// The payload's pidfd, for identity checks and polling for exit.
    pub fn payload_handle(&self) -> BorrowedFd<'_> {
        self.payload.as_fd()
    }
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid private PID namespace startup report",
    )
}

/// The record's init and payload pids. `credentials` are the kernel's record
/// of its sender and `relay` the spawned child's; `fdinfo` is each received
/// descriptor's `/proc/self/fdinfo`, and `another` whether a second record
/// followed.
fn validate_report(
    bytes: &[u8],
    credentials: Option<(i32, u32)>,
    relay: (u32, u32),
    fdinfo: &[&str],
    another: bool,
) -> io::Result<[u32; 2]> {
    let sender = credentials.and_then(|(pid, uid)| Some((u32::try_from(pid).ok()?, uid)));
    if another
        || sender != Some(relay)
        || fdinfo.len() != 2
        || bytes.len() != 16
        || bytes[..8] != STARTUP_REPORT_TAG[..]
    {
        return Err(invalid());
    }
    let pids = [
        u32::from_ne_bytes(bytes[8..12].try_into().map_err(|_| invalid())?),
        u32::from_ne_bytes(bytes[12..16].try_into().map_err(|_| invalid())?),
    ];
    if pids[0] == pids[1]
        || pids
            .iter()
            .any(|pid| *pid == 0 || *pid > i32::MAX as u32 || *pid == relay.0)
    {
        return Err(invalid());
    }
    for (index, info) in fdinfo.iter().enumerate() {
        let field = |name: &str| -> io::Result<Option<&str>> {
            let mut matches = info.lines().filter_map(|line| line.strip_prefix(name));
            let value = matches.next();
            if matches.next().is_some() {
                return Err(invalid());
            }
            Ok(value)
        };
        let pid: i32 = field("Pid:")?
            .ok_or_else(invalid)?
            .trim()
            .parse()
            .map_err(|_| invalid())?;
        let nspids = field("NSpid:")?
            .map(|line| {
                line.split_whitespace()
                    .map(str::parse::<i32>)
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()
            .map_err(|_| invalid())?;
        if pid == -1 {
            // Already reaped: the kernel discarded its metadata, and the
            // credentialed record is the only witness of whose handle it is.
            if nspids.as_ref().is_some_and(|ids| ids != &[-1]) {
                return Err(invalid());
            }
        } else if pid <= 0
            || pid as u32 != pids[index]
            || nspids.as_ref().is_none_or(|ids| {
                // An unreaped handle must identify init (1) or the payload (2).
                ids.first() != Some(&pid) || ids.last() != Some(&(index as i32 + 1))
            })
        {
            return Err(invalid());
        }
    }
    Ok(pids)
}

#[cfg(all(test, feature = "linux-landlock"))]
mod validation_tests;

#[cfg(test)]
mod tests {
    use super::*;
    const RELAY: (u32, u32) = (40, 1000);
    const SENDER: Option<(i32, u32)> = Some((40, 1000));
    const LIVE: [&str; 2] = ["Pid:\t41\nNSpid:\t41\t1\n", "Pid:\t42\nNSpid:\t42\t2\n"];

    fn report() -> Vec<u8> {
        report_for(41, 42)
    }

    fn report_for(init: u32, payload: u32) -> Vec<u8> {
        let mut bytes = STARTUP_REPORT_TAG.to_vec();
        bytes.extend(init.to_ne_bytes());
        bytes.extend(payload.to_ne_bytes());
        bytes
    }

    #[test]
    fn accepts_exact_credentialed_report_and_live_handles() {
        assert_eq!(
            validate_report(&report(), SENDER, RELAY, &LIVE, false).unwrap(),
            [41, 42]
        );
    }

    #[test]
    fn accepts_reaped_handles_on_creator_provenance() {
        for reaped in [
            ["Pid:\t-1\nNSpid:\t-1\n", LIVE[1]],
            ["Pid:\t-1\n", "Pid:\t-1\n"],
        ] {
            assert_eq!(
                validate_report(&report(), SENDER, RELAY, &reaped, false).unwrap(),
                [41, 42]
            );
        }
    }

    #[test]
    fn refuses_missing_short_extra_or_malformed_report() {
        let bytes = report();
        for end in 0..bytes.len() {
            assert!(validate_report(&bytes[..end], SENDER, RELAY, &LIVE, false).is_err());
        }
        let pid = |pid: u32| {
            [
                STARTUP_REPORT_TAG.as_slice(),
                &pid.to_ne_bytes(),
                &42u32.to_ne_bytes(),
            ]
            .concat()
        };
        for invalid in [
            vec![0; 16],
            [bytes.clone(), vec![0]].concat(),
            [STARTUP_REPORT_TAG.as_slice(), &[0; 8]].concat(),
            // The relay's own pid, a pid twice, and one no pid_t can hold.
            pid(40),
            pid(42),
            pid(i32::MAX as u32 + 1),
        ] {
            assert!(validate_report(&invalid, SENDER, RELAY, &LIVE, false).is_err());
        }
    }

    /// An empty credentialed packet is still queued data on the report socket.
    /// EOF and a sender that stays open after the first report are both valid.
    #[test]
    fn receive_distinguishes_empty_second_packet_from_eof_and_idle_sender() {
        use rustix::net::{
            send, sendmsg, shutdown, socketpair, AddressFamily, SendAncillaryBuffer,
            SendAncillaryMessage, SendFlags, Shutdown, SocketFlags, SocketType,
        };

        let child_with_pidfd = || {
            let child = std::process::Command::new("true").spawn().unwrap();
            let fd = rustix::process::pidfd_open(
                rustix::process::Pid::from_child(&child),
                rustix::process::PidfdFlags::empty(),
            );
            (child, fd)
        };
        // Keep both PIDs allocated until the two handles and report are ready.
        let (init_child, init) = child_with_pidfd();
        let (payload_child, payload) = child_with_pidfd();
        let payload_pid = payload_child.id();
        let bytes = report_for(init_child.id(), payload_pid);
        for mut child in [init_child, payload_child] {
            assert!(child.wait().unwrap().success());
        }
        let (init, payload) = (init.unwrap(), payload.unwrap());
        let rights = [init.as_fd(), payload.as_fd()];

        for (close_sender, extra_packet) in [(false, false), (true, false), (true, true)] {
            let (sender, receiver) = socketpair(
                AddressFamily::UNIX,
                SocketType::SEQPACKET,
                SocketFlags::CLOEXEC,
                None,
            )
            .unwrap();
            rustix::net::sockopt::set_socket_passcred(&receiver, true).unwrap();
            let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
            let mut control = SendAncillaryBuffer::new(&mut space);
            assert!(control.push(SendAncillaryMessage::ScmRights(&rights)));
            assert_eq!(
                sendmsg(
                    &sender,
                    &[io::IoSlice::new(&bytes)],
                    &mut control,
                    SendFlags::empty()
                )
                .unwrap(),
                bytes.len()
            );
            if extra_packet {
                assert_eq!(send(&sender, &[], SendFlags::empty()).unwrap(), 0);
            }
            if close_sender {
                shutdown(&sender, Shutdown::Write).unwrap();
            }
            let received = BuildNamespace::receive(receiver, std::process::id());
            if extra_packet {
                assert_eq!(
                    received
                        .expect_err("accepted an empty second packet")
                        .kind(),
                    io::ErrorKind::InvalidData
                );
            } else {
                assert_eq!(received.unwrap().payload_pid, payload_pid);
            }
        }
    }

    /// A matching host PID alone cannot establish the init or payload role.
    #[test]
    fn refuses_unreaped_handle_without_namespace_role() {
        for infos in [["Pid: 41\n", LIVE[1]], [LIVE[0], "Pid: 42\n"]] {
            assert!(
                validate_report(&report(), SENDER, RELAY, &infos, false).is_err(),
                "accepted a handle without NSpid: {infos:?}"
            );
        }
    }

    #[test]
    fn refuses_a_second_record() {
        assert!(validate_report(&report(), SENDER, RELAY, &LIVE, true).is_err());
    }

    #[test]
    fn refuses_missing_or_wrong_kernel_credentials() {
        for credentials in [
            None,
            Some((99, 1000)),
            Some((40, 99)),
            Some((0, 1000)),
            Some((-1, 1000)),
        ] {
            assert!(
                validate_report(&report(), credentials, RELAY, &LIVE, false).is_err(),
                "{credentials:?}"
            );
        }
    }

    #[test]
    fn refuses_missing_extra_non_pidfd_or_malformed_handles() {
        for infos in [
            vec![],
            vec![LIVE[0]],
            vec![LIVE[0], LIVE[1], LIVE[1]],
            vec![LIVE[0], "pos:\t0\n"],
            vec![LIVE[0], "Pid:\tbad\n"],
            vec![LIVE[0], "Pid:\t0\nNSpid:\t0\n"],
            vec![LIVE[0], "Pid:\t42\nPid:\t42\nNSpid:\t42\t2\n"],
            vec![LIVE[0], "Pid:\t-1\nNSpid:\t42\t2\n"],
        ] {
            assert!(
                validate_report(&report(), SENDER, RELAY, &infos, false).is_err(),
                "{infos:?}"
            );
        }
    }

    /// A process this test owns, killed and reaped when dropped.
    struct Owned(std::process::Child);

    impl Drop for Owned {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// A namespace whose handles both name a sleeping child of this test.
    fn sleeping() -> (Owned, BuildNamespace) {
        let child = Owned(
            std::process::Command::new("sleep")
                .arg("600")
                .spawn()
                .unwrap(),
        );
        let pid = rustix::process::Pid::from_child(&child.0);
        let handle = || rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty());
        let namespace = BuildNamespace {
            init: handle().unwrap(),
            payload: handle().unwrap(),
            waited: AtomicBool::new(false),
            payload_pid: child.0.id(),
        };
        (child, namespace)
    }

    fn killed(child: &mut Owned) -> bool {
        use std::os::unix::process::ExitStatusExt;
        let status = child.0.try_wait().unwrap();
        status.and_then(|status| status.signal()) == Some(rustix::process::Signal::KILL.as_raw())
    }

    /// Reaping before inspection must refuse the hello without looking up a PID.
    #[test]
    fn reaped_payload_is_refused_before_procfs_inspection() {
        let (mut child, ns) = sleeping();
        ns.terminate(BUILD_TEARDOWN_BOUND).unwrap();
        assert!(killed(&mut child));
        let result = super::super::verify_live_worker_hello(
            std::process::id(),
            Some(&ns),
            2,
            (ns.payload_pid, rustix::process::getuid().as_raw()),
            |_| panic!("procfs inspection ran after the payload was reaped"),
        );
        assert!(matches!(result, Err(crate::ToolError::Denied { .. })));
    }

    /// Reap at the inspection boundary. The saved metadata still describes
    /// the original worker, but its pidfd no longer vouches for that PID.
    #[test]
    fn payload_reaped_during_procfs_inspection_is_refused() {
        let (mut child, ns) = sleeping();
        let parent = std::process::id();
        let result = super::super::verify_live_worker_hello(
            parent,
            Some(&ns),
            2,
            (ns.payload_pid, rustix::process::getuid().as_raw()),
            |pid| {
                let status = format!("PPid: {parent}\nNSpid: {pid} 2\n");
                ns.terminate(BUILD_TEARDOWN_BOUND).unwrap();
                assert!(killed(&mut child));
                Ok((status, true))
            },
        );
        assert!(
            matches!(result, Err(crate::ToolError::Denied { .. })),
            "{result:?}"
        );
    }

    #[test]
    fn private_spawn_without_report_refuses_before_starting_the_command() {
        let prepared = crate::sandbox::BuildPreparation {
            fallback: std::sync::Arc::new(AtomicBool::new(false)),
            report: None,
        };
        // An attempted spawn would fail with NotFound.
        let cmd = std::process::Command::new("/absent-private-build-command");
        let error = BuildNamespace::spawn(cmd, prepared, BuildNamespace::receive).unwrap_err();
        assert_eq!(error.to_string(), "private build has no startup report");
    }

    #[test]
    fn private_spawn_refuses_a_malformed_member_report() {
        let (sender, receiver) = std::os::unix::net::UnixDatagram::pair().unwrap();
        sender.send(b"invalid").unwrap();
        let error = BuildNamespace::receive(receiver.into(), std::process::id()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    /// The wait reports a live init as an expired bound, never as gone, and
    /// terminating kills init and waits until it is.
    #[test]
    fn wait_gone_refuses_a_live_init_and_terminate_ends_it() {
        let (mut child, namespace) = sleeping();
        let error = namespace.wait_gone(Duration::ZERO).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut, "{error}");
        namespace.terminate(BUILD_TEARDOWN_BOUND).unwrap();
        assert!(
            killed(&mut child),
            "terminate returned before init was gone"
        );
    }

    #[test]
    fn dropping_the_namespace_kills_its_init() {
        let (mut child, namespace) = sleeping();
        drop(namespace);
        assert!(killed(&mut child), "drop returned with init alive");
    }

    #[test]
    fn refuses_each_live_pid_or_namespace_role_mismatch() {
        for infos in [
            [LIVE[1], LIVE[0]],
            [LIVE[0], "Pid:\t43\nNSpid:\t43\t2\n"],
            [LIVE[0], "Pid:\t42\nNSpid:\t42\t1\n"],
            [LIVE[0], "Pid:\t42\nNSpid:\t99\t2\n"],
            ["Pid:\t41\nNSpid:\t41\t2\n", LIVE[1]],
        ] {
            assert!(
                validate_report(&report(), SENDER, RELAY, &infos, false).is_err(),
                "{infos:?}"
            );
        }
    }
}
