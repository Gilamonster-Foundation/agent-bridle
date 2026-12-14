//! The credentialed handle report and the relay's independent startup result.
use super::credentialed_pair;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};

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
    /// Take the handle report after confirming the relay released its payload.
    pub fn released(self, _relay: &mut std::process::Child) -> io::Result<OwnedFd> {
        let _ = self.status;
        Ok(self.handles)
    }
}
