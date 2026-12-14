//! The credentialed handle report and the relay's independent startup result.
use super::{check, credentialed_pair, read_byte, send_byte};
use std::io;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};

pub(super) const RELEASED: u8 = b'G';
pub(super) const SETUP_FAILED: u8 = b'H';
pub(super) const CANCELED: u8 = b'C';

pub(in super::super) struct RelayChannels<F> {
    pub(super) handles: F,
    pub(super) status: F,
    pub(super) decision: F,
    pub(super) identity: F,
}

impl RelayChannels<OwnedFd> {
    pub(in super::super) fn raw(&self) -> RelayChannels<i32> {
        RelayChannels {
            handles: self.handles.as_raw_fd(),
            status: self.status.as_raw_fd(),
            decision: self.decision.as_raw_fd(),
            identity: self.identity.as_raw_fd(),
        }
    }
}

impl RelayChannels<i32> {
    pub(super) unsafe fn close_senders(&self) {
        unsafe {
            libc::close(self.handles);
            libc::close(self.status);
        }
    }
}

/// The launcher's startup channels for one private build attempt.
pub struct StartupReport {
    pub(super) handles: OwnedFd,
    status: OwnedFd,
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
    let (status, receipt) = credentialed_pair()?;
    let decision = status.try_clone()?;
    let (identity, relay_identity) = credentialed_pair()?;
    let on: libc::c_int = 1;
    check(unsafe { libc::ioctl(identity.as_raw_fd(), libc::FIONBIO, &on) })?;
    Ok((
        StartupReport {
            handles,
            status,
            identity,
            banner: super::super::PRIVATE.as_bytes().to_vec(),
        },
        RelayChannels {
            handles: sender,
            status: receipt,
            decision,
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

    /// Consume on the spawning thread immediately after spawn. A confirmed
    /// release remains valid for a fast exit. A refusal is returned after the
    /// relay has completed both waits.
    pub fn released(self, relay: &mut std::process::Child) -> io::Result<OwnedFd> {
        self.released_with(relay, |report, pid| {
            let mut byte = [0];
            let packet = crate::receive_message(report.identity.as_fd(), &mut byte)?;
            if packet.len == 1
                && byte == *b"I"
                && packet.credentials == Some((pid as i32, unsafe { libc::getuid() }))
            {
                if let Ok([fd]) = <[OwnedFd; 1]>::try_from(packet.rights) {
                    return Ok(fd);
                }
            }
            Err(io::Error::other("missing relay identity"))
        })
    }

    pub(super) fn released_with(
        self,
        relay: &mut std::process::Child,
        open: impl FnOnce(&Self, u32) -> io::Result<OwnedFd>,
    ) -> io::Result<OwnedFd> {
        let pid = relay.id();
        let fd = match open(&self, pid) {
            Ok(fd) => fd,
            // No descriptor could be received (for example EMFILE). Only the
            // just-spawned child of this thread may be waited for by number.
            Err(error) => return self.cancel_and_collect(libc::P_PID, pid, error),
        };
        let observed = with_waitable_relay(&fd, || self.receive_status(pid, &fd));
        let relay_fd = fd.as_raw_fd() as u32;
        match observed {
            Ok(Decision::Released) => {
                // A fast payload exit permits the relay to finish both waits
                // before the launcher acknowledges the release.
                match unsafe { send_byte(self.status.as_raw_fd(), ACCEPTED) } {
                    Ok(()) => Ok(self.handles),
                    Err(e) if matches!(e.raw_os_error(), Some(libc::EPIPE | libc::ECONNRESET)) => {
                        Ok(self.handles)
                    }
                    Err(e) => self.cancel_and_collect(libc::P_PIDFD, relay_fd, e),
                }
            }
            Ok(Decision::Collected(error)) => {
                collect(libc::P_PIDFD, relay_fd)?;
                Err(error)
            }
            Err(error) => self.cancel_and_collect(libc::P_PIDFD, relay_fd, error),
        }
    }

    fn cancel_and_collect(
        &self,
        kind: libc::idtype_t,
        id: libc::id_t,
        error: io::Error,
    ) -> io::Result<OwnedFd> {
        // Cancellation addresses the per-attempt channel. Shutdown also
        // reaches the relay past fork aliases and needs no free descriptors.
        unsafe { libc::shutdown(self.status.as_raw_fd(), libc::SHUT_WR) };
        collect(kind, id)?;
        Err(error)
    }

    fn receive_status(&self, relay: u32, pidfd: &OwnedFd) -> io::Result<Decision> {
        let pollfd = |fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let mut fds = [pollfd(self.status.as_raw_fd()), pollfd(pidfd.as_raw_fd())];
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
        check(unsafe { libc::ioctl(self.status.as_raw_fd(), libc::FIONBIO, &on) })?;
        let mut byte = [0];
        let packet = crate::receive_message(self.status.as_fd(), &mut byte)?;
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
                libc::MSG_PEEK | libc::MSG_DONTWAIT,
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
