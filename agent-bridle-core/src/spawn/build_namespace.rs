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

/// Maximum time spent waiting for init during drop if no earlier wait was
/// attempted. After any earlier wait, including a zero-duration poll, drop
/// uses a zero wait bound. Members blocked in kernel I/O can outlive the wait.
/// Call [`BuildNamespace::terminate`] or [`BuildNamespace::wait_gone`] and
/// check its result when the caller needs confirmation of an empty namespace.
pub const BUILD_TEARDOWN_BOUND: Duration = Duration::from_millis(500);

impl Drop for BuildNamespace {
    /// Request teardown through init's pidfd and discard the bounded result.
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
    /// Finish a private spawn only with a validated report. On error the
    /// caller must regain control only after its relay has been reaped.
    pub(super) fn from_spawn(
        child: &mut std::process::Child,
        isolation: super::BuildIsolation,
        report: Option<OwnedFd>,
    ) -> io::Result<Option<Self>> {
        let namespace = match (isolation, report) {
            (super::BuildIsolation::Private, Some(report)) => {
                Self::receive(report, child.id()).map(Some)
            }
            (super::BuildIsolation::Private, None) => {
                Err(io::Error::other("private build has no startup report"))
            }
            (super::BuildIsolation::DenyAllFallback, _) => Ok(None),
        };
        match namespace {
            Ok(namespace) => Ok(namespace),
            Err(error) => {
                // The relay's death ends its namespace.
                let _ = child.kill();
                let _ = child.wait();
                Err(error)
            }
        }
    }

    /// Read the relay's one record, after the spawn returned. `relay` is the
    /// spawned child's pid. The record was sent before the spawn could return,
    /// so nothing here waits: a missing record is refused, and so is a second
    /// one. A sender still open in a concurrent fork of this process is not.
    pub(super) fn receive(channel: OwnedFd, relay: u32) -> io::Result<Self> {
        rustix::io::ioctl_fionbio(&channel, true)?;
        let mut bytes = [0u8; 17];
        let record = agent_bridle_fdguard::receive_message(channel.as_fd(), &mut bytes)?;
        let another = match agent_bridle_fdguard::receive_message(channel.as_fd(), &mut [0; 1]) {
            Ok(next) => next.len > 0 || !next.rights.is_empty(),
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

    /// The payload's pidfd, for checks that must see whether it still lives.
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
            || nspids.as_ref().is_some_and(|ids| {
                // Init is 1 and the payload 2 in their own namespace.
                ids.first() != Some(&pid) || ids.last() != Some(&(index as i32 + 1))
            })
        {
            return Err(invalid());
        }
    }
    Ok(pids)
}

#[cfg(test)]
mod tests {
    use super::*;
    const RELAY: (u32, u32) = (40, 1000);
    const SENDER: Option<(i32, u32)> = Some((40, 1000));
    const LIVE: [&str; 2] = ["Pid:\t41\nNSpid:\t41\t1\n", "Pid:\t42\nNSpid:\t42\t2\n"];

    fn report() -> Vec<u8> {
        let mut bytes = STARTUP_REPORT_TAG.to_vec();
        bytes.extend(41u32.to_ne_bytes());
        bytes.extend(42u32.to_ne_bytes());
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
        let reaped = ["Pid:\t-1\nNSpid:\t-1\n", LIVE[1]];
        assert_eq!(
            validate_report(&report(), SENDER, RELAY, &reaped, false).unwrap(),
            [41, 42]
        );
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

    /// Private startup must refuse a missing or invalid record and reap its
    /// relay before returning. An open stdin keeps this stand-in relay live.
    fn assert_report_refusal(report: Option<OwnedFd>, kind: io::ErrorKind) {
        use rustix::process::{waitid, Pid, WaitId, WaitIdOptions};
        let mut relay = Owned(
            std::process::Command::new("cat")
                .stdin(std::process::Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let _input = relay.0.stdin.take().unwrap();
        let pid = Pid::from_child(&relay.0);
        let result =
            BuildNamespace::from_spawn(&mut relay.0, super::super::BuildIsolation::Private, report);
        assert_eq!(result.unwrap_err().kind(), kind);
        // Using the kernel here distinguishes a reaped relay from a zombie.
        assert!(
            matches!(
                waitid(
                    WaitId::Pid(pid),
                    WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT
                ),
                Err(rustix::io::Errno::CHILD)
            ),
            "the refused relay was not reaped"
        );
    }

    #[test]
    fn private_spawn_without_report_reaps_relay() {
        assert_report_refusal(None, io::ErrorKind::Other);
    }

    #[test]
    fn private_spawn_with_malformed_report_reaps_relay() {
        let (sender, receiver) = std::os::unix::net::UnixDatagram::pair().unwrap();
        sender.send(b"invalid").unwrap();
        assert_report_refusal(Some(receiver.into()), io::ErrorKind::InvalidData);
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

    /// #567: a rejected pipe must collect the relay. Init's exit signals
    /// that namespace cleanup has run, even when the owner reaps off-thread.
    #[cfg(feature = "spawn-tokio")]
    #[tokio::test]
    async fn invalid_tokio_pipe_collects_relay_and_init() {
        use rustix::process::{
            pidfd_open, pidfd_send_signal, waitid, Pid, PidfdFlags, Signal, WaitId, WaitIdOptions,
        };
        let (mut init, namespace) = sleeping();
        let mut relay = std::process::Command::new("cat")
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let _keep_alive = relay.stdin.take().unwrap();
        let relay_fd = pidfd_open(Pid::from_child(&relay), PidfdFlags::empty()).unwrap();
        // Fail the first pipe conversion while the real stdin stays open.
        relay.stdin = Some(OwnedFd::from(std::fs::File::open("/dev/null").unwrap()).into());
        let result = super::super::tokio_spawn::register_pipes(
            relay,
            crate::SandboxKind::None,
            None,
            Some(namespace),
        );
        let status = init.0.wait().unwrap();
        let relay_id = || WaitId::PidFd(relay_fd.as_fd());
        let after_cleanup = waitid(relay_id(), WaitIdOptions::EXITED | WaitIdOptions::NOHANG);
        // Collect the fixture ourselves if the registration path abandoned it.
        if matches!(after_cleanup, Ok(None)) {
            pidfd_send_signal(&relay_fd, Signal::KILL).unwrap();
            waitid(relay_id(), WaitIdOptions::EXITED).unwrap();
        }
        assert!(
            matches!(result, Err(crate::ToolError::Exec(e)) if e.kind() == io::ErrorKind::InvalidInput)
        );
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(status.signal(), Some(Signal::KILL.as_raw()));
        assert!(
            matches!(after_cleanup, Err(rustix::io::Errno::CHILD)),
            "pipe conversion abandoned the relay"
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
