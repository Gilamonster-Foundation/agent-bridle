//! The credentialed handle report and the relay's independent startup result.
use super::{check, credentialed_pair};
use std::io;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};

pub(super) const RELEASED: u8 = b'G';
pub(super) const SETUP_FAILED: u8 = b'H';
pub(super) const CANCELED: u8 = b'C';

pub(in super::super) struct RelayChannels<F> {
    pub(super) handles: F,
    pub(super) status: F,
}

impl RelayChannels<OwnedFd> {
    pub(in super::super) fn raw(&self) -> RelayChannels<i32> {
        RelayChannels {
            handles: self.handles.as_raw_fd(),
            status: self.status.as_raw_fd(),
        }
    }
}

impl RelayChannels<i32> {
    pub(super) unsafe fn close(&self) {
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
    Ok((
        StartupReport { handles, status },
        RelayChannels {
            handles: sender,
            status: receipt,
        },
    ))
}

impl StartupReport {
    /// Consume before waiting for the spawned relay. A confirmed release
    /// remains valid if the payload has already exited. Refusal reaps the relay.
    pub fn released(self, relay: &mut std::process::Child) -> io::Result<OwnedFd> {
        self.released_with(relay, |report, pid| report.confirm(pid))
    }

    pub(super) fn released_with(
        self,
        relay: &mut std::process::Child,
        observe: impl FnOnce(&Self, u32) -> io::Result<()>,
    ) -> io::Result<OwnedFd> {
        if let Err(error) = observe(&self, relay.id()) {
            let _ = relay.kill();
            relay.wait()?;
            return Err(error);
        }
        Ok(self.handles)
    }

    fn confirm(&self, relay: u32) -> io::Result<()> {
        // A concurrent fork may still hold a copy of the status sender. Wait
        // for the relay itself as well, so its death never needs socket EOF.
        // SAFETY: the caller owns this as-yet-unreaped child and status fd.
        let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, relay, 0u32) } as i32;
        check(pidfd)?;
        let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd) };
        with_waitable_relay(&pidfd, || self.receive_status(relay, &pidfd))
    }

    fn receive_status(&self, relay: u32, pidfd: &OwnedFd) -> io::Result<()> {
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
                RELEASED => return Ok(()),
                SETUP_FAILED => {
                    return Err(io::Error::other(
                        "Build supervisor could not be confined; build stopped.",
                    ))
                }
                CANCELED => return Err(io::Error::from_raw_os_error(libc::ECANCELED)),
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
    _pidfd: &OwnedFd,
    use_handle: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    use_handle()
}
