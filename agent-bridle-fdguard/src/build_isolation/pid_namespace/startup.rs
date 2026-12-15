//! The credentialed handle report and the relay's independent startup result.
use super::{check, credentialed_pair, read_byte, send_byte, signal_pidfd};
use std::io;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::panic::{self, AssertUnwindSafe};
use std::process::Child;

pub(super) const RELEASED: u8 = b'G';
pub(super) const SETUP_FAILED: u8 = b'H';
pub(super) const CANCELED: u8 = b'C';
pub(super) const COLLECTED: u8 = b'W';

pub(in super::super) struct RelayChannels<F> {
    pub(super) handles: F,
    pub(super) control: F,
    pub(super) identity: F,
}

impl RelayChannels<OwnedFd> {
    pub(in super::super) fn raw(&self) -> RelayChannels<i32> {
        RelayChannels {
            handles: self.handles.as_raw_fd(),
            control: self.control.as_raw_fd(),
            identity: self.identity.as_raw_fd(),
        }
    }
}

impl RelayChannels<i32> {
    pub(super) unsafe fn close_senders(&self) {
        unsafe {
            libc::close(self.handles);
            libc::close(self.control);
        }
    }
}

/// The launcher's startup channels for one private build attempt.
pub struct StartupReport {
    pub(super) handles: OwnedFd,
    control: OwnedFd,
    identity: OwnedFd,
    pub(in super::super) banner: Vec<u8>,
}

pub(in super::super) fn report_channel() -> io::Result<(StartupReport, RelayChannels<OwnedFd>)> {
    // std waits for its pre-exec child on an error. An explicit ignore
    // or SA_NOCLDWAIT in the launcher makes that wait impossible.
    let mut action = std::mem::MaybeUninit::<libc::sigaction>::uninit();
    // SAFETY: inspect the process-wide disposition without changing it.
    let action = unsafe {
        check(libc::sigaction(
            libc::SIGCHLD,
            std::ptr::null(),
            action.as_mut_ptr(),
        ))?;
        action.assume_init()
    };
    if action.sa_sigaction == libc::SIG_IGN || action.sa_flags & libc::SA_NOCLDWAIT != 0 {
        return Err(io::Error::from_raw_os_error(libc::ECHILD));
    }
    let (handles, sender) = credentialed_pair()?;
    let (control, requests) = credentialed_pair()?;
    let (identity, relay_identity) = credentialed_pair()?;
    let on: libc::c_int = 1;
    check(unsafe { libc::ioctl(identity.as_raw_fd(), libc::FIONBIO, &on) })?;
    Ok((
        StartupReport {
            handles,
            control,
            identity,
            banner: super::super::PRIVATE.as_bytes().to_vec(),
        },
        RelayChannels {
            handles: sender,
            control: requests,
            identity: relay_identity,
        },
    ))
}

impl StartupReport {
    /// Diagnostic for the caller to present after a successful private
    /// handoff, with one line for each installed bind. Fallback uses
    /// [`FALLBACK`](crate::build_isolation::FALLBACK) instead.
    pub fn private_banner(&self) -> &[u8] {
        &self.banner
    }

    /// Validate the member report on the spawning thread before acknowledging
    /// permission for the payload to proceed. A release can precede death in
    /// pre-exec, or a successful fast exec. Proving entry into the intended
    /// image requires a witness from that image. Only success returns the relay,
    /// with its own pidfd: once this returns, another waiter can collect the
    /// relay and free its number, so wait and signal through the pidfd.
    pub fn accept_release<T>(
        self,
        relay: Child,
        validate: impl FnOnce(OwnedFd, u32) -> io::Result<T>,
    ) -> io::Result<(Child, OwnedFd, T)> {
        self.released_with(relay, validate, |report, pid| {
            let mut byte = [0];
            let packet = crate::receive_message(report.identity.as_fd(), &mut byte)?;
            if packet.len == 1
                && byte == *b"I"
                && packet.credentials == Some((pid as i32, unsafe { libc::getuid() }))
            {
                if let Ok(pair) = <[OwnedFd; 2]>::try_from(packet.rights) {
                    return Ok(pair);
                }
            }
            Err(io::Error::other("missing relay identity"))
        })
    }

    pub(super) fn released_with<T>(
        self,
        relay: Child,
        validate: impl FnOnce(OwnedFd, u32) -> io::Result<T>,
        open: impl FnOnce(&Self, u32) -> io::Result<[OwnedFd; 2]>,
    ) -> io::Result<(Child, OwnedFd, T)> {
        let pid = relay.id();
        let [fd, receipt] = match open(&self, pid) {
            Ok(pair) => pair,
            // No descriptor could be received (for example EMFILE). Only the
            // just-spawned child of this thread may be waited for by number.
            Err(error) => {
                return Self::cancel_and_collect(&self.control, pid, libc::P_PID, pid, error)
            }
        };
        let observed = with_waitable_relay(&fd, || Self::receive_status(pid, &fd, &receipt));
        let relay_fd = fd.as_raw_fd() as u32;
        // A validator that panics still owes the relay its cancellation and
        // collection: run them, then resume the unwind.
        let control = &self.control;
        let validate = |handles, pid| {
            panic::catch_unwind(AssertUnwindSafe(|| validate(handles, pid))).unwrap_or_else(
                |unwind| {
                    let error = io::Error::other("member validation panicked");
                    let _ =
                        Self::cancel_and_collect::<T>(control, pid, libc::P_PIDFD, relay_fd, error);
                    panic::resume_unwind(unwind)
                },
            )
        };
        let mut accepted = false;
        let validated = match observed {
            Ok(Decision::Released) => validate(self.handles, pid).and_then(|members| {
                with_waitable_relay(&fd, || {
                    // The relay may already have collected a fast payload.
                    match unsafe { send_byte(self.control.as_raw_fd(), ACCEPTED) } {
                        Ok(()) => {
                            accepted = true;
                            if exited(&fd)? {
                                // A fork alias can take the byte after the relay
                                // is gone, so an exited relay must show its receipt.
                                Self::confirm_collection(&self.control, pid)?;
                            }
                            Ok(members)
                        }
                        Err(e)
                            if matches!(e.raw_os_error(), Some(libc::EPIPE | libc::ECONNRESET)) =>
                        {
                            Self::confirm_collection(&self.control, pid)?;
                            Ok(members)
                        }
                        Err(e) => Err(e),
                    }
                })
            }),
            Ok(Decision::Collected(error)) => {
                collect_relay(pid, libc::P_PIDFD, relay_fd)?;
                return Err(error);
            }
            Err(error) => Err(error),
        };
        match validated {
            Ok(members) => Ok((relay, fd, members)),
            // A relay that took the acceptance runs the build and no longer
            // hears a cancellation, so end it rather than wait the build out.
            Err(error) if accepted => {
                kill_relay(libc::P_PIDFD, relay_fd)?;
                collect_relay(pid, libc::P_PIDFD, relay_fd)?;
                Err(error)
            }
            Err(error) => {
                Self::cancel_and_collect(&self.control, pid, libc::P_PIDFD, relay_fd, error)
            }
        }
    }

    fn cancel_and_collect<T>(
        control: &OwnedFd,
        pid: u32,
        kind: libc::idtype_t,
        id: libc::id_t,
        error: io::Error,
    ) -> io::Result<T> {
        // Shutdown reaches the relay past fork aliases and needs no new fd.
        // Where it is refused, a cancellation byte does; where that is
        // refused too, end the relay rather than wait on it.
        if unsafe { libc::shutdown(control.as_raw_fd(), libc::SHUT_WR) } != 0
            && unsafe { send_byte(control.as_raw_fd(), CANCELED) }.is_err()
        {
            kill_relay(kind, id)?;
        }
        collect_relay(pid, kind, id)?;
        Self::confirm_collection(control, pid)?;
        Err(error)
    }

    fn confirm_collection(control: &OwnedFd, pid: u32) -> io::Result<()> {
        // Relay death alone cannot certify both member waits. Concurrent
        // forks can still hold a writer, so only inspect the queued receipt.
        let on: libc::c_int = 1;
        check(unsafe { libc::ioctl(control.as_raw_fd(), libc::FIONBIO, &on) })?;
        let mut byte = [0];
        let packet = crate::receive_message(control.as_fd(), &mut byte)?;
        if packet.len != 1
            || byte != [COLLECTED]
            || !packet.rights.is_empty()
            || packet.credentials != Some((pid as i32, unsafe { libc::getuid() }))
        {
            return Err(io::Error::other("relay did not confirm member collection"));
        }
        Ok(())
    }

    fn receive_status(relay: u32, pidfd: &OwnedFd, receipt: &OwnedFd) -> io::Result<Decision> {
        let pollfd = |fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let mut fds = [pollfd(receipt.as_raw_fd()), pollfd(pidfd.as_raw_fd())];
        loop {
            // SAFETY: both descriptors and their poll slots live across poll.
            if unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) } >= 0 {
                break;
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
        // If the relay exited just after poll inspected the socket, its
        // receipt may already be queued. Always try that final read.
        let on: libc::c_int = 1;
        check(unsafe { libc::ioctl(receipt.as_raw_fd(), libc::FIONBIO, &on) })?;
        let mut byte = [0];
        let packet = crate::receive_message(receipt.as_fd(), &mut byte)?;
        let uid = unsafe { libc::getuid() };
        if packet.len == 1
            && packet.rights.is_empty()
            && packet.credentials == Some((relay as i32, uid))
        {
            match byte[0] {
                RELEASED => return Ok(Decision::Released),
                SETUP_FAILED => {
                    return Ok(Decision::Collected(io::Error::other(
                        "Build supervisor could not be confined; build stopped.",
                    )))
                }
                CANCELED => {
                    return Ok(Decision::Collected(io::Error::from_raw_os_error(
                        libc::ECANCELED,
                    )))
                }
                _ => (),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing or invalid relay release confirmation",
        ))
    }
}

pub(super) fn with_waitable_relay<T>(
    pidfd: &OwnedFd,
    use_handle: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    wait_for(
        libc::P_PIDFD,
        pidfd.as_raw_fd() as u32,
        libc::WNOWAIT | libc::WNOHANG,
    )?;
    use_handle()
}

/// Whether the relay has exited, collected or not: its pidfd polls readable.
fn exited(pidfd: &OwnedFd) -> io::Result<bool> {
    let mut fds = [libc::pollfd {
        fd: pidfd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    }];
    loop {
        // SAFETY: the descriptor and its poll slot live across poll.
        if unsafe { libc::poll(fds.as_mut_ptr(), 1, 0) } >= 0 {
            return Ok(fds[0].revents & libc::POLLIN != 0);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

enum Decision {
    Released,
    Collected(io::Error),
}

const ACCEPTED: u8 = b'A';

fn collect(kind: libc::idtype_t, id: libc::id_t) -> io::Result<()> {
    match wait_for(kind, id, 0) {
        // A competing waiter already collected the relay.
        Err(e) if e.raw_os_error() == Some(libc::ECHILD) => Ok(()),
        result => result,
    }
}

/// Collect the relay by its number `pid` when the wait by `kind` and `id` is
/// refused: a refused wait must not leave the relay uncollected. Like every
/// wait here, it takes only this thread's children: once a competing waiter
/// frees the relay's number, another thread's child can have it.
pub(super) fn collect_relay(pid: u32, kind: libc::idtype_t, id: libc::id_t) -> io::Result<()> {
    collect(kind, id).or_else(|_| loop {
        let pid = pid as libc::pid_t;
        // SAFETY: no status is read.
        match check(unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::__WNOTHREAD) }) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            // A competing waiter already collected the relay.
            Err(e) if e.raw_os_error() == Some(libc::ECHILD) => return Ok(()),
            result => return result,
        }
    })
}

/// Kill the relay only through a pidfd: `id` itself, or one opened for its
/// number and checked to name this thread's child, since a competing waiter
/// may have freed the number. Without a descriptor to spare, this fails
/// rather than signal by number. A relay already gone needs nothing.
pub(super) fn kill_relay(kind: libc::idtype_t, id: libc::id_t) -> io::Result<()> {
    let killed = if kind == libc::P_PIDFD {
        signal_pidfd(id as i32, libc::SIGKILL)
    } else {
        open_child(id).and_then(|fd| signal_pidfd(fd.as_raw_fd(), libc::SIGKILL))
    };
    match killed {
        // Collected already, or never this thread's child.
        Err(e) if matches!(e.raw_os_error(), Some(libc::ESRCH | libc::ECHILD)) => Ok(()),
        result => result,
    }
}

/// A pidfd for `pid`, checked to name an uncollected child of this thread.
fn open_child(pid: u32) -> io::Result<OwnedFd> {
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0u32) } as i32;
    check(fd)?;
    // SAFETY: pidfd_open returned this descriptor, and nothing else owns it.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    wait_for(
        libc::P_PIDFD,
        fd.as_raw_fd() as u32,
        libc::WNOWAIT | libc::WNOHANG,
    )?;
    Ok(fd)
}

fn wait_for(kind: libc::idtype_t, id: libc::id_t, flags: i32) -> io::Result<()> {
    loop {
        let mut info = std::mem::MaybeUninit::uninit();
        let result = check(unsafe {
            libc::waitid(
                kind,
                id,
                info.as_mut_ptr(),
                libc::WEXITED | libc::__WNOTHREAD | flags,
            )
        });
        if !matches!(&result, Err(e) if e.kind() == io::ErrorKind::Interrupted) {
            return result;
        }
    }
}

/// The payload peeks at the same decision the launcher receives after spawn.
/// Gate EOF only wakes this check. A relay that died before sending its packet
/// cannot authorize exec, even if its gate byte was delivered.
pub(super) unsafe fn payload_released(fd: i32) -> bool {
    let mut byte = 0u8;
    loop {
        let n = unsafe {
            libc::recv(
                fd,
                (&mut byte as *mut u8).cast(),
                1,
                libc::MSG_PEEK | libc::MSG_DONTWAIT | libc::MSG_TRUNC,
            )
        };
        if n >= 0 {
            return n == 1 && byte == RELEASED;
        }
        if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return false;
        }
    }
}

/// Until the caller accepts the receipt, it may request collection by
/// shutting down its write half. A payload that exits in pre-exec (including
/// an exec error inside std) must be collected even while spawn is waiting.
pub(super) unsafe fn await_acceptance(status: i32, payload: i32) -> bool {
    let mut fds = [status, payload].map(|fd| libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    });
    loop {
        if unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) } >= 0 {
            return fds[1].revents & libc::POLLIN != 0
                || (fds[0].revents & (libc::POLLIN | libc::POLLHUP) != 0
                    && matches!(unsafe { read_byte(status) }, Ok(Some(ACCEPTED))));
        }
        if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return false;
        }
    }
}
