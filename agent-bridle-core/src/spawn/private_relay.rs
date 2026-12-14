use rustix::process::{waitid, Signal, WaitId, WaitIdOptions};
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::process::ExitStatus;
use std::sync::Arc;

/// A private relay's stable signal and wait target.
#[derive(Clone, Debug)]
pub struct PrivateRelay(Arc<OwnedFd>);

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
        Ok(PrivateRelay(Arc::new(fd)))
    }

    /// Send a signal to the original relay, even if its PID has been reused.
    pub fn signal(&self, signal: Signal) -> io::Result<()> {
        match rustix::process::pidfd_send_signal(&*self.0, signal) {
            Ok(()) | Err(rustix::io::Errno::SRCH) => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    fn status(&self, options: WaitIdOptions) -> io::Result<Option<ExitStatus>> {
        use std::os::unix::process::ExitStatusExt;
        let status = rustix::io::retry_on_intr(|| {
            waitid(
                WaitId::PidFd(self.0.as_fd()),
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

    /// Observe exit without consuming the relay's status.
    pub(crate) fn observe_exit(&self) -> io::Result<()> {
        self.status(WaitIdOptions::NOWAIT).map(|_| ())
    }

    /// Collect the relay's status if it has exited.
    pub fn try_wait(&self) -> io::Result<Option<ExitStatus>> {
        self.status(WaitIdOptions::NOHANG)
    }

    /// Collect the relay through its original handle.
    pub fn wait(&self) -> io::Result<ExitStatus> {
        self.status(WaitIdOptions::empty())?
            .ok_or_else(|| io::Error::other("missing relay exit status"))
    }

    #[cfg(test)]
    pub(crate) fn for_child(child: &std::process::Child) -> Self {
        Self::acquire(child).unwrap()
    }
}
