//! A private build's PID namespace: the relay's startup report, checked
//! against the kernel, and pidfds for the namespace's init and payload.

use super::private_relay::{spawning_thread_only, PrivateRelay};
use agent_bridle_fdguard::build_isolation::STARTUP_REPORT_TAG;
use rustix::process::{waitid, Signal, WaitId, WaitIdOptions};
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Pidfds made with init and the payload, never reopened from a pid. A
/// handle stays pollable after its process is reaped; the report's kernel
/// credentials, not task metadata, vouch for such a handle.
#[derive(Debug)]
pub struct BuildNamespace {
    pub(crate) relay: PrivateRelay,
    /// Keep the parent shutdown endpoint open while init is owned here.
    _shutdown: std::os::unix::net::UnixStream,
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
    /// Resolve the startup channel before spawning. A private attempt keeps
    /// cancellation and its relay through the caller's member validation.
    pub(super) fn spawn(
        mut cmd: std::process::Command,
        prepared: crate::sandbox::BuildPreparation,
        validate: impl FnOnce(OwnedFd, u32) -> io::Result<(OwnedFd, OwnedFd, u32)>,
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
                    let namespace = Self::finish_startup(
                        &child,
                        members,
                        prepared.shutdown,
                        PrivateRelay::acquire,
                    )?;
                    return Ok((child, Some(namespace), banner));
                }
                Err(e) if e.raw_os_error() == Some(RETRY_DENY_ALL) => {
                    prepared.fallback.store(true, Relaxed)
                }
                Err(e) => return Err(e),
            }
        }
        Ok((cmd.spawn()?, None, FALLBACK.as_bytes().to_vec()))
    }

    /// Attach the spawning thread's relay handle to the accepted members. If
    /// none can be acquired, end the namespace and collect the relay first.
    fn finish_startup(
        child: &std::process::Child,
        (init, payload, payload_pid): (OwnedFd, OwnedFd, u32),
        shutdown: std::os::unix::net::UnixStream,
        acquire: impl FnOnce(&std::process::Child) -> io::Result<PrivateRelay>,
    ) -> io::Result<Self> {
        match acquire(child) {
            Ok(relay) => Ok(Self {
                relay,
                _shutdown: shutdown,
                init,
                payload,
                payload_pid,
                waited: AtomicBool::new(false),
            }),
            Err(error) => {
                // The socket was paired before spawn. EOF at init ends the
                // namespace and releases the relay's payload wait, even if
                // the relay descriptor is unusable.
                let _ = shutdown.shutdown(std::net::Shutdown::Write);
                let _ = rustix::process::pidfd_send_signal(&init, Signal::KILL);
                // Only collect children of this spawning thread.
                let _ = rustix::io::retry_on_intr(|| {
                    waitid(
                        WaitId::Pid(rustix::process::Pid::from_child(child)),
                        spawning_thread_only() | WaitIdOptions::EXITED,
                    )
                });
                Err(error)
            }
        }
    }

    /// The private relay's signaling and non-consuming observation handle.
    pub fn relay(&self) -> &PrivateRelay {
        &self.relay
    }

    /// Read the relay's one record, after the spawn returned. `relay` is the
    /// spawned child's pid. The record was sent before the spawn could return,
    /// so the nonblocking reads reject a missing record or an extra packet
    /// queued at inspection time. A concurrently forked sender may remain open.
    pub(super) fn receive(channel: OwnedFd, relay: u32) -> io::Result<(OwnedFd, OwnedFd, u32)> {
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
        Ok((init, payload, pids[1]))
    }

    /// Wait at most `bound` for init to be gone. The kernel ends init only
    /// after every other member is gone, so `Ok` means the namespace is empty.
    /// Expiry is an error, never a claim that the members stopped.
    pub fn wait_gone(&self, bound: Duration) -> io::Result<()> {
        self.wait_init(Some(bound))
    }

    /// Finish cleanup on a collector that can keep ownership until init exits.
    pub fn terminate_and_wait(&self) -> io::Result<()> {
        if let Err(error) = self.kill_init() {
            // A positive exit observation suffices even if signaling failed.
            // Otherwise let the collector retry the failed request.
            return self.wait_gone(Duration::ZERO).map_err(|_| error);
        }
        self.wait_init(None)
    }

    fn wait_init(&self, bound: Option<Duration>) -> io::Result<()> {
        use rustix::event::{poll, PollFd, PollFlags, Timespec};
        self.waited.store(true, Ordering::Relaxed);
        let start = Instant::now();
        loop {
            let remaining = bound
                .map(|bound| Timespec::try_from(bound.saturating_sub(start.elapsed())))
                .transpose()
                .map_err(|_| {
                    io::Error::other("private PID namespace teardown bound is too long")
                })?;
            let mut init = [PollFd::new(&self.init, PollFlags::IN)];
            match poll(&mut init, remaining.as_ref()) {
                Ok(_) if init[0].revents().intersects(PollFlags::IN | PollFlags::HUP) => {
                    return Ok(())
                }
                // An expired bound reports no revents bits. Any other
                // revents bit means the observation itself broke, not that
                // init is live: report it as a permanent failure instead of
                // folding it into a timeout a collector would retry forever
                // (finding 3).
                Ok(_) if init[0].revents().is_empty() => {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "private PID namespace teardown did not finish within its bound; \
                         members may be blocked in the kernel",
                    ))
                }
                Ok(_) => {
                    return Err(io::Error::other(
                        "private PID namespace init pidfd reported an unexpected event",
                    ))
                }
                Err(rustix::io::Errno::INTR) => continue,
                Err(error) => return Err(error.into()),
            }
        }
    }

    /// Kill every member through init's handle, then [`Self::wait_gone`].
    pub fn terminate(&self, bound: Duration) -> io::Result<()> {
        self.kill_init()?;
        self.wait_gone(bound)
    }

    /// End init through the pre-armed parent endpoint. EOF releases init's
    /// teardown wait, and the kernel then ends every namespace member. The
    /// relay is outside the namespace: it exits once its members die. Request
    /// this before any blocking collection on a refusal path.
    pub(crate) fn request_shutdown(&self) {
        let _ = self._shutdown.shutdown(std::net::Shutdown::Write);
    }

    fn kill_init(&self) -> io::Result<()> {
        match rustix::process::pidfd_send_signal(&self.init, rustix::process::Signal::KILL) {
            // ESRCH: init has already exited.
            Ok(()) | Err(rustix::io::Errno::SRCH) => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    /// The payload's pidfd, for identity checks and polling for exit.
    pub fn payload_handle(&self) -> BorrowedFd<'_> {
        self.payload.as_fd()
    }
}

/// A stand-in namespace over the given descriptors, for tests that need a
/// namespace value without a spawned init.
#[cfg(test)]
impl BuildNamespace {
    pub(crate) fn stand_in(
        relay: PrivateRelay,
        shutdown: std::os::unix::net::UnixStream,
        init: OwnedFd,
        payload: OwnedFd,
    ) -> Self {
        Self {
            relay,
            _shutdown: shutdown,
            init,
            payload,
            waited: AtomicBool::new(false),
            payload_pid: 1,
        }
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
                let (_, _, received_pid) = received.unwrap();
                assert_eq!(received_pid, payload_pid);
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

    #[cfg(feature = "spawn-tokio")]
    impl Owned {
        fn wait_bounded(&mut self, bound: Duration) -> io::Result<std::process::ExitStatus> {
            use rustix::event::{poll, PollFd, PollFlags};
            use rustix::process::{pidfd_open, Pid, PidfdFlags};
            let fd = pidfd_open(Pid::from_child(&self.0), PidfdFlags::empty())?;
            let end = Instant::now() + bound;
            let mut fds = [PollFd::new(&fd, PollFlags::IN)];
            loop {
                let left = end
                    .saturating_duration_since(Instant::now())
                    .try_into()
                    .unwrap();
                match poll(&mut fds, Some(&left)) {
                    Ok(0) => return Err(io::ErrorKind::TimedOut.into()),
                    Ok(_) => return self.0.try_wait()?.ok_or(io::ErrorKind::TimedOut.into()),
                    Err(rustix::io::Errno::INTR) => continue,
                    Err(error) => return Err(error.into()),
                }
            }
        }
    }

    /// #574: the fixture guard must get control back even if cleanup never
    /// kills its child. Closing stdin releases the stand-in on a regression.
    #[cfg(feature = "spawn-tokio")]
    #[test]
    fn fixture_exit_observation_returns_at_an_expired_bound() {
        let mut child = Owned(
            std::process::Command::new("cat")
                .stdin(std::process::Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let writer = child.0.stdin.take().unwrap();
        let (send, recv) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(move || {
                let _ = send.send(child.wait_bounded(Duration::ZERO));
            });
            let result = recv.recv_timeout(Duration::from_secs(3));
            drop(writer);
            assert!(
                matches!(result, Ok(Err(e)) if e.kind() == io::ErrorKind::TimedOut),
                "fixture wait did not return its timeout to the guard"
            );
        });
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
            relay: PrivateRelay::acquire(&child.0).unwrap(),
            _shutdown: std::os::unix::net::UnixStream::pair().unwrap().0,
            init: handle().unwrap(),
            payload: handle().unwrap(),
            waited: AtomicBool::new(false),
            payload_pid: child.0.id(),
        };
        (child, namespace)
    }

    /// #574: a replacement child owned by another thread of the embedder
    /// must never acquire private-relay signaling authority.
    #[test]
    fn relay_handle_refuses_a_different_threads_child() {
        let child = Owned(std::process::Command::new("true").spawn().unwrap());
        std::thread::scope(|scope| {
            let result = scope
                .spawn(|| PrivateRelay::acquire(&child.0))
                .join()
                .unwrap();
            assert!(
                matches!(result, Err(e) if e.raw_os_error() == Some(rustix::io::Errno::CHILD.raw_os_error())),
                "accepted another spawning thread's child as the relay"
            );
        });
    }

    /// #574: a cloned public observer and the movable collector see the
    /// same exit; cleanup cannot fall back to signaling a process number.
    #[test]
    fn mixed_private_observations_share_status_and_signal_target() {
        let raw = std::process::Command::new("true").spawn().unwrap();
        let fd = rustix::process::pidfd_open(
            rustix::process::Pid::from_child(&raw),
            rustix::process::PidfdFlags::empty(),
        )
        .unwrap();
        let observer = PrivateRelay::acquire(&raw).unwrap();
        let mut child = super::super::ConfinedProcess::private(raw, observer.clone());
        let status = observer.wait().unwrap();
        let still_waitable = waitid(
            WaitId::PidFd(fd.as_fd()),
            WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
        )
        .is_ok_and(|status| status.is_some());
        let mut numeric_signals = 0;
        let record_numeric = |_: &mut std::process::Child| {
            numeric_signals += 1;
            Ok::<_, io::Error>(())
        };
        child.kill_with(record_numeric).unwrap();
        let owner_status = child.try_wait();
        assert!(
            still_waitable
                && matches!(owner_status, Ok(Some(value)) if value == status)
                && numeric_signals == 0,
            "private cleanup lost the observed status or selected a numeric signal"
        );
        assert!(
            matches!(
                waitid(
                    WaitId::PidFd(fd.as_fd()),
                    WaitIdOptions::EXITED | WaitIdOptions::NOHANG
                ),
                Err(rustix::io::Errno::CHILD)
            ),
            "collector left a waitable relay"
        );
        assert_eq!(child.wait().unwrap(), status);
        assert_eq!(observer.try_wait().unwrap(), Some(status));
    }

    /// #574: a relay handle refused after acceptance must end the namespace
    /// and collect the relay before returning. The independent writer
    /// releases the stand-in relay on regression.
    #[test]
    fn relay_handle_refusal_stops_the_accepted_relay() {
        use std::os::unix::net::UnixStream;
        use std::os::unix::process::ExitStatusExt;
        let (input, stop) = UnixStream::pair().unwrap();
        let rescue = stop.try_clone().unwrap();
        // A stand-in init, whose handle must receive the kill.
        let mut init = Owned(
            std::process::Command::new("sleep")
                .arg("30")
                .spawn()
                .unwrap(),
        );
        let pid = rustix::process::Pid::from_child(&init.0);
        let handle = || rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty());
        let members = (handle().unwrap(), handle().unwrap(), init.0.id());
        let (done, result) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let worker = scope.spawn(move || {
                let mut child = std::process::Command::new("cat")
                    .stdin(OwnedFd::from(input))
                    .spawn()
                    .unwrap();
                let failure = BuildNamespace::finish_startup(&child, members, stop, |_| {
                    Err(io::Error::from_raw_os_error(libc::EMFILE))
                })
                .unwrap_err();
                let reaped =
                    matches!(child.try_wait(), Err(e) if e.raw_os_error() == Some(libc::ECHILD));
                if !reaped {
                    let _ = child.wait();
                }
                done.send((failure.raw_os_error(), reaped)).unwrap();
            });
            let observed = result.recv_timeout(Duration::from_secs(3));
            rescue.shutdown(std::net::Shutdown::Write).unwrap();
            worker.join().unwrap();
            assert_eq!(
                observed,
                Ok((Some(libc::EMFILE), true)),
                "refusal waited for an independent release"
            );
        });
        let status = init.0.wait().unwrap();
        assert_eq!(
            status.signal(),
            Some(rustix::process::Signal::KILL.as_raw()),
            "the accepted namespace's init was not killed"
        );
    }

    /// #574 round seven, finding 1: a refused handoff with a pending relay
    /// must request shutdown through the pre-armed parent endpoint before the
    /// blocking collection. The observer sees the endpoint's EOF while the
    /// collector is still blocked; releasing the fixture's writer then lets
    /// collection finish with the relay collected.
    #[cfg(feature = "spawn-tokio")]
    #[test]
    fn refused_relay_signal_ends_the_namespace_before_collection() {
        use rustix::process::{pidfd_open, waitid, Pid, PidfdFlags, WaitId, WaitIdOptions};
        use std::io::Read;
        use std::os::unix::net::UnixStream;
        let (_init_child, mut namespace) = sleeping();
        // An observable endpoint: init's end reports EOF only after the
        // refusal path requests shutdown, never by closing the whole socket.
        let (parent_end, mut init_end) = UnixStream::pair().unwrap();
        namespace._shutdown = parent_end;
        init_end.set_nonblocking(true).unwrap();
        let mut pending = std::process::Command::new("cat")
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let writer = pending.stdin.take().unwrap();
        namespace.relay = PrivateRelay::acquire(&pending).unwrap();
        let relay_fd = pidfd_open(Pid::from_child(&pending), PidfdFlags::empty()).unwrap();
        let cleanup = super::super::tokio_spawn::ReapChild {
            child: pending.into(),
            #[cfg(target_os = "linux")]
            _namespace: Some(namespace),
            proxy: None,
        };
        let (eof_sender, eof) = std::sync::mpsc::channel::<bool>();
        std::thread::scope(|scope| {
            let observer = scope.spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(30);
                let mut probe = [0u8; 1];
                let observed = loop {
                    match init_end.read(&mut probe) {
                        Ok(0) => break true,
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            if Instant::now() >= deadline {
                                break false;
                            }
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) | Ok(_) => break false,
                    }
                };
                let _ = eof_sender.send(observed);
            });
            let dropper = scope.spawn(move || drop(cleanup));
            // The observer reports EOF (or its expired deadline) while the
            // collector is still blocked; only then release its writer.
            let observed = eof
                .recv_timeout(Duration::from_secs(60))
                .expect("the endpoint observer never reported");
            drop(writer);
            observer.join().unwrap();
            dropper.join().unwrap();
            assert!(
                observed,
                "the refusal did not request shutdown before the blocking collection"
            );
            assert!(
                matches!(
                    waitid(
                        WaitId::PidFd(relay_fd.as_fd()),
                        WaitIdOptions::EXITED | WaitIdOptions::NOHANG
                    ),
                    Err(rustix::io::Errno::CHILD)
                ),
                "the pending relay was not collected"
            );
        });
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
            shutdown: std::os::unix::net::UnixStream::pair().unwrap().0,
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

    /// #567: a rejected pipe must collect the relay. Init's exit signals
    /// that namespace cleanup has run, even when the owner reaps off-thread.
    #[cfg(feature = "spawn-tokio")]
    #[tokio::test]
    async fn invalid_tokio_pipe_collects_relay_and_init() {
        assert_pipe_cleanup(None);
    }

    /// #574: losing the reaper thread must preserve both the registration
    /// error and ownership of the child's final wait.
    #[cfg(feature = "spawn-tokio")]
    #[tokio::test]
    async fn rejected_reaper_handoff_collects_relay() {
        assert_pipe_cleanup(Some(|_| Err(io::Error::other("reaper unavailable"))));
    }

    #[cfg(feature = "spawn-tokio")]
    fn registration_before_deadline<T: Send>(
        writer: impl Send,
        bound: Duration,
        register: impl FnOnce() -> T + Send,
    ) -> Result<T, std::sync::mpsc::RecvTimeoutError> {
        std::thread::scope(|scope| {
            let (done, completion) = std::sync::mpsc::channel();
            let worker = scope.spawn(move || {
                let result = register();
                let _ = done.send(());
                result
            });
            let completed = completion.recv_timeout(bound);
            drop(writer);
            let result = worker.join().expect("registration worker panicked");
            completed.map(|()| result)
        })
    }

    /// #574: the fixture releases the writer and joins even when rejected
    /// inline collection is pending. The outer timeout bounds the old fixture.
    #[cfg(feature = "spawn-tokio")]
    #[test]
    fn fixture_releases_writer_before_joining_pending_registration() {
        let (writer, input) = std::sync::mpsc::channel::<()>();
        let mut joined = false;
        let flag = &mut joined;
        let result = registration_before_deadline(writer, Duration::ZERO, move || {
            let eof = input.recv_timeout(Duration::from_secs(2));
            *flag = eof == Err(std::sync::mpsc::RecvTimeoutError::Disconnected);
        });
        assert!(
            result == Err(std::sync::mpsc::RecvTimeoutError::Timeout) && joined,
            "fixture failed to release the writer and join its pending worker"
        );
    }

    #[cfg(feature = "spawn-tokio")]
    fn assert_pipe_cleanup(reaper: Option<super::super::tokio_spawn::StartReaper>) {
        use rustix::process::{
            pidfd_open, pidfd_send_signal, waitid, Pid, PidfdFlags, Signal, WaitId, WaitIdOptions,
        };
        let (mut init, mut namespace) = sleeping();
        let mut relay = std::process::Command::new("cat")
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        namespace.relay = PrivateRelay::acquire(&relay).unwrap();
        let writer = relay.stdin.take().unwrap();
        let relay_fd = pidfd_open(Pid::from_child(&relay), PidfdFlags::empty()).unwrap();
        // Fail the first pipe conversion while the real stdin stays open.
        relay.stdin = Some(OwnedFd::from(std::fs::File::open("/dev/null").unwrap()).into());
        use super::super::tokio_spawn::{register_pipes, register_pipes_with};
        let relay = super::super::ConfinedProcess::private(relay, namespace.relay().clone());
        let runtime = tokio::runtime::Handle::current();
        let result = registration_before_deadline(writer, Duration::from_secs(5), move || {
            let _runtime = runtime.enter();
            match reaper {
                Some(start) => register_pipes_with(
                    relay,
                    crate::SandboxKind::None,
                    Vec::new(),
                    None,
                    Some(namespace),
                    start,
                ),
                None => register_pipes(
                    relay,
                    crate::SandboxKind::None,
                    Vec::new(),
                    None,
                    Some(namespace),
                ),
            }
        })
        .expect("pipe registration exceeded the fixture hang guard");
        assert!(
            matches!(result, Err(crate::ToolError::Exec(e)) if e.kind() == io::ErrorKind::InvalidInput),
            "expected the original pipe conversion error"
        );
        let status = init
            .wait_bounded(Duration::from_secs(5))
            .expect("init exceeded the fixture hang guard");
        let relay_id = || WaitId::PidFd(relay_fd.as_fd());
        let after_cleanup = waitid(relay_id(), WaitIdOptions::EXITED | WaitIdOptions::NOHANG);
        // Collect the fixture ourselves if the registration path abandoned it.
        if matches!(after_cleanup, Ok(None)) {
            pidfd_send_signal(&relay_fd, Signal::KILL).unwrap();
            waitid(relay_id(), WaitIdOptions::EXITED).unwrap();
        }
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
