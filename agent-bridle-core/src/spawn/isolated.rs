//! One request from a confined native process over private stdio pipes.
//! Authority, journaling and disclosure filtering remain with the host.
use crate::{AdmittedFenceId, ConfinementMechanism, ToolContext, ToolError, ToolResult};
use content_addressable::RawContentId;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::{ChildStdin, ChildStdout, Command, ExitStatus};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

#[cfg(all(
    target_os = "linux",
    feature = "linux-landlock",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod linux;

#[cfg(not(all(
    target_os = "linux",
    feature = "linux-landlock",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
mod linux {
    use super::*;

    pub(super) fn launch(_: &ToolContext, _: &Path, _: Instant) -> ToolResult<IsolatedSession> {
        Err(ToolError::denied(
            "isolated sessions require native Linux Landlock and seccomp",
        ))
    }

    pub(in super::super) fn single_process(
        _: &mut Command,
        _: ConfinementMechanism,
    ) -> ToolResult<()> {
        Err(ToolError::denied(
            "single-process confinement is unavailable",
        ))
    }
}

pub(super) use linux::single_process;

/// An owned session with exactly one child and one broker request.
///
/// The host supplies a native executable with an explicit read and execute
/// grant. The child receives no arguments or environment, only private
/// stdin and stdout and a null stderr. No shell, subprocesses, arbitrary
/// network or unconfined fallback are available. Dropping the session
/// terminates and collects the child.
pub struct IsolatedSession {
    #[cfg(target_os = "linux")]
    live: super::PrivateRelay,
    input: Option<ChildStdin>,
    output: Option<ChildStdout>,
    owner: Option<JoinHandle<io::Result<ExitStatus>>>,
    deadline: Instant,
    fence: AdmittedFenceId,
}

/// A one-use, exclusive borrow of the child that submitted this request.
///
/// The request is an untrusted capability **label**, never proof of
/// authorization. The host must authorize an exact match, audit the
/// decision and filter the response before calling [Self::reply].
///
/// ```compile_fail
/// use agent_bridle_core::{IsolationEvidence, IsolatedSession};
/// fn detach(session: &mut IsolatedSession) -> IsolationEvidence<'static> {
///     session.evidence().unwrap()
/// }
/// ```
pub struct IsolationEvidence<'session> {
    session: &'session mut IsolatedSession,
    label: String,
}

impl IsolatedSession {
    /// Launch a single native image under the restricted Linux profile.
    /// The wall-clock budget covers the entire session and must be
    /// positive and at most one minute. Unsupported hosts refuse.
    pub fn spawn(cx: &ToolContext, executable: &Path, timeout: Duration) -> ToolResult<Self> {
        if timeout.is_zero() || timeout > Duration::from_secs(60) {
            return Err(ToolError::denied("invalid isolated session timeout"));
        }
        linux::launch(cx, executable, Instant::now() + timeout)
    }

    fn check(&self) -> ToolResult<()> {
        if Instant::now() >= self.deadline
            || self.owner.as_ref().is_none_or(JoinHandle::is_finished)
        {
            return Err(ToolError::denied("isolated session expired"));
        }
        #[cfg(target_os = "linux")]
        if let Some(input) = &self.input {
            use rustix::event::{poll, PollFd, PollFlags, Timespec};
            let mut fds = [PollFd::new(input, PollFlags::OUT)];
            poll(&mut fds, Some(&Timespec::default())).map_err(io::Error::from)?;
            // A closed reader reports ERR even when the pipe has room.
            if fds[0].revents() == PollFlags::OUT && self.live.try_wait()?.is_none() {
                return Ok(());
            }
        }
        Err(ToolError::denied("isolated process is no longer live"))
    }

    /// Receive exactly one LF-terminated capability label. The dedicated
    /// owner enforces the deadline even during a blocked pipe read. Bad
    /// input consumes the only request, just as a successful read does.
    pub fn evidence(&mut self) -> ToolResult<IsolationEvidence<'_>> {
        self.check()?;
        let output = self
            .output
            .take()
            .ok_or_else(|| ToolError::denied("request consumed"))?;
        let label = read_label(output)?;
        self.check()?;
        Ok(IsolationEvidence {
            session: self,
            label,
        })
    }

    /// Close the broker and wait for collection within the original budget.
    pub fn finish(mut self) -> ToolResult<ExitStatus> {
        drop(self.input.take());
        drop(self.output.take());
        let owner = self
            .owner
            .take()
            .ok_or_else(|| ToolError::denied("missing child owner"))?;
        Ok(owner
            .join()
            .map_err(|_| ToolError::denied("isolated child owner failed"))??)
    }
}

impl Drop for IsolatedSession {
    fn drop(&mut self) {
        drop(self.input.take());
        drop(self.output.take());
        if let Some(owner) = self.owner.take() {
            #[cfg(target_os = "linux")]
            let _ = self.live.signal(rustix::process::Signal::KILL);
            let _ = owner.join();
        }
    }
}

impl IsolationEvidence<'_> {
    /// The ASCII label submitted by the live session.
    #[must_use]
    pub fn capability(&self) -> &str {
        &self.label
    }

    /// Content identity of the request bytes without the line terminator.
    #[must_use]
    pub fn request_id(&self) -> RawContentId {
        RawContentId::from_content(self.label.as_bytes())
    }

    /// Content identity of the fence actually admitted and applied.
    #[must_use]
    pub fn fence_id(&self) -> &AdmittedFenceId {
        &self.session.fence
    }

    /// Check the deadline and original process handle immediately before
    /// any host-side dispatch. A prior successful check is insufficient.
    pub fn recheck(&self) -> ToolResult<()> {
        self.session.check()
    }

    /// Return a single host-filtered printable UTF-8 line, at most 4095
    /// bytes before framing. This limit bounds the private pipe write.
    pub fn reply(self, filtered: &[u8]) -> ToolResult<()> {
        if !(1..=4095).contains(&filtered.len())
            || !std::str::from_utf8(filtered).is_ok_and(|s| !s.chars().any(char::is_control))
        {
            return Err(ToolError::denied("invalid isolated session reply"));
        }
        let mut bytes = filtered.to_vec();
        bytes.push(b'\n');
        self.recheck()?;
        let mut input = self
            .session
            .input
            .take()
            .ok_or_else(|| ToolError::denied("reply consumed"))?;
        input.write_all(&bytes)?;
        Ok(())
    }
}

fn read_label(mut output: impl Read) -> ToolResult<String> {
    let mut label = String::new();
    loop {
        let mut byte = [0];
        output.read_exact(&mut byte)?;
        match byte[0] {
            b'\n' if !label.is_empty() => return Ok(label),
            b @ (b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'_' | b'-')
                if label.len() < 64 =>
            {
                label.push(char::from(b))
            }
            _ => return Err(ToolError::denied("invalid isolated session label")),
        }
    }
}

#[cfg(target_os = "linux")]
pub(super) fn pin(mut child: std::process::Child) -> ToolResult<super::ConfinedProcess> {
    // Acquire and check ownership before the one-spawn thread exits.
    match super::PrivateRelay::acquire(&child) {
        Ok(live) => Ok(super::ConfinedProcess::private(child, live)),
        Err(error) => {
            if matches!(child.try_wait(), Ok(None)) {
                let _ = child.kill();
                let _ = child.wait();
            }
            Err(error.into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::read_label;

    #[test]
    fn one_bounded_line_is_the_only_request() {
        let longest = "a".repeat(64);
        assert_eq!(
            read_label(format!("{longest}\n").as_bytes()).unwrap(),
            longest
        );
        assert!(read_label(format!("{longest}b\n").as_bytes()).is_err());
        for bad in [
            "",
            "\n",
            "no-newline",
            "two words\n",
            "control\r\n",
            "test/\n",
            "ñ\n",
        ] {
            assert!(read_label(bad.as_bytes()).is_err());
        }
        assert_eq!(
            read_label("ok.A_b-1\nnever\n".as_bytes()).unwrap(),
            "ok.A_b-1"
        );
    }
}
