use rustix::process::{waitid, Signal, WaitId, WaitIdOptions};
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::process::ExitStatus;
use std::sync::{Arc, OnceLock};

/// A private relay's stable signaling and non-consuming observation handle.
#[derive(Clone, Debug)]
pub struct PrivateRelay(Arc<Relay>);

#[derive(Debug)]
struct Relay {
    fd: OwnedFd,
    observed: OnceLock<ExitStatus>,
}

/// Only the movable child owner can consume a verified relay's kernel status.
#[derive(Debug)]
pub(super) struct RelayCollector {
    relay: PrivateRelay,
    collected: Option<ExitStatus>,
}

impl RelayCollector {
    pub(super) fn observer(&self) -> &PrivateRelay {
        &self.relay
    }

    pub(super) fn collect(&mut self, nonblocking: bool) -> io::Result<Option<ExitStatus>> {
        if self.collected.is_none() {
            if self.relay.observe(nonblocking)?.is_none() {
                return Ok(None);
            }
            self.collected = self.relay.status(WaitIdOptions::empty())?;
        }
        Ok(self.collected)
    }
}

pub(super) fn spawning_thread_only() -> WaitIdOptions {
    WaitIdOptions::from_bits_retain(libc::__WNOTHREAD as u32)
}

impl PrivateRelay {
    /// The funnel calls this on its one-spawn thread, before that thread
    /// returns. Check the opened descriptor against *this thread's* child.
    /// Auto-reaping or an embedder's competing wait can lose that child, and
    /// even a new child of a sibling thread at the same number must be refused.
    pub(super) fn acquire(child: &std::process::Child) -> io::Result<Self> {
        use rustix::process::{pidfd_open, Pid, PidfdFlags};
        let fd = pidfd_open(Pid::from_child(child), PidfdFlags::empty())?;
        rustix::io::retry_on_intr(|| {
            waitid(
                WaitId::PidFd(fd.as_fd()),
                spawning_thread_only()
                    | WaitIdOptions::EXITED
                    | WaitIdOptions::NOWAIT
                    | WaitIdOptions::NOHANG,
            )
        })?;
        Ok(PrivateRelay(Arc::new(Relay {
            fd,
            observed: OnceLock::new(),
        })))
    }

    /// Send a signal to the original relay, even if its PID has been reused.
    pub fn signal(&self, signal: Signal) -> io::Result<()> {
        match rustix::process::pidfd_send_signal(&self.0.fd, signal) {
            Ok(()) | Err(rustix::io::Errno::SRCH) => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    fn status(&self, options: WaitIdOptions) -> io::Result<Option<ExitStatus>> {
        use std::os::unix::process::ExitStatusExt;
        let status = rustix::io::retry_on_intr(|| {
            waitid(
                WaitId::PidFd(self.0.fd.as_fd()),
                WaitIdOptions::EXITED | options,
            )
        })?;
        status
            .map(|s| {
                let raw = match s.exit_status() {
                    Some(code) => code << 8,
                    None => {
                        s.terminating_signal()
                            .ok_or_else(|| io::Error::other("unexpected relay wait status"))?
                            | if s.dumped() { 0x80 } else { 0 }
                    }
                };
                Ok(ExitStatus::from_raw(raw))
            })
            .transpose()
    }

    pub(super) fn into_collector(self) -> RelayCollector {
        RelayCollector {
            relay: self,
            collected: None,
        }
    }

    fn observe(&self, nonblocking: bool) -> io::Result<Option<ExitStatus>> {
        if let Some(status) = self.0.observed.get() {
            return Ok(Some(*status));
        }
        let mut options = WaitIdOptions::NOWAIT;
        if nonblocking {
            options |= WaitIdOptions::NOHANG;
        }
        match self.status(options) {
            Ok(Some(status)) => Ok(Some(*self.0.observed.get_or_init(|| status))),
            // The collector publishes the observation before consuming it. It
            // may have done both between our cache lookup and the syscall.
            Err(error) if error.raw_os_error() == Some(libc::ECHILD) => {
                self.0.observed.get().copied().map(Some).ok_or(error)
            }
            other => other,
        }
    }

    /// Observe the exit status if available, leaving collection to the child owner.
    pub fn try_wait(&self) -> io::Result<Option<ExitStatus>> {
        self.observe(true)
    }

    /// Observe the exit status, leaving collection to the child owner.
    pub fn wait(&self) -> io::Result<ExitStatus> {
        self.observe(false)?
            .ok_or_else(|| io::Error::other("missing relay exit status"))
    }

    #[cfg(test)]
    pub(crate) fn for_child(child: &std::process::Child) -> Self {
        Self::acquire(child).unwrap()
    }
}
