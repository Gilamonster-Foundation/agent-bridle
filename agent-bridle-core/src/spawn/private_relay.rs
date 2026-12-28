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
            let Some(observed) = self.relay.observe(nonblocking)? else {
                return Ok(None);
            };
            // An embedder's wait may reap the relay between that verified
            // observation and this consuming wait; the observed status then
            // completes the collection.
            self.collected = match self.relay.status(WaitIdOptions::empty()) {
                Err(error) if error.raw_os_error() == Some(libc::ECHILD) => Some(observed),
                other => other?,
            };
        }
        Ok(self.collected)
    }
}

pub(super) fn spawning_thread_only() -> WaitIdOptions {
    WaitIdOptions::from_bits_retain(libc::__WNOTHREAD as u32)
}

impl PrivateRelay {
    /// The funnel calls this on its one-spawn thread, before that thread
    /// returns, with the relay's own pidfd from the startup handoff. Check it
    /// against *this thread's* child: auto-reaping or an embedder's competing
    /// wait can lose that child.
    pub(super) fn adopt(fd: OwnedFd) -> io::Result<Self> {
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

    /// Open `child` by number and adopt it. Even a new child of a sibling
    /// thread at the same number is refused.
    pub(super) fn acquire(child: &std::process::Child) -> io::Result<Self> {
        use rustix::process::{pidfd_open, Pid, PidfdFlags};
        Self::adopt(pidfd_open(Pid::from_child(child), PidfdFlags::empty())?)
    }

    /// Borrow the live handle for a bounded non-consuming poll.
    #[cfg(all(
        feature = "linux-landlock",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(super) fn poll_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.0.fd.as_fd()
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

    /// A stand-in relay over an arbitrary descriptor, for tests that drive
    /// the refusal path without a spawned relay child.
    #[cfg(test)]
    pub(crate) fn for_fd(fd: OwnedFd) -> Self {
        PrivateRelay(Arc::new(Relay {
            fd,
            observed: OnceLock::new(),
        }))
    }

    #[cfg(test)]
    pub(crate) fn for_child(child: &std::process::Child) -> Self {
        Self::acquire(child).unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::PrivateRelay;
    use std::process::Command;

    /// An embedder's wait can reap the relay between
    /// the verified observation and the collector's consuming wait. The
    /// collector must settle with the observed status, not fail with ECHILD.
    #[test]
    fn an_embedder_reap_after_observation_collects_the_observed_status() {
        let mut child = Command::new("true").spawn().expect("spawn true");
        let relay = PrivateRelay::for_child(&child);
        let observed = relay.wait().expect("the relay's exit is observed");
        child.wait().expect("the embedder reaps the relay first");

        let collected = relay
            .into_collector()
            .collect(false)
            .expect("the collector settles with the observed status, not ECHILD");
        assert_eq!(collected, Some(observed));
    }
}
