//! Movable collection authority for one confined process.

use std::io;
#[cfg(windows)]
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, RawHandle};
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, ExitStatus, Output};

/// The sole collector for a spawned process. Supervisors take this value by move.
#[derive(Debug)]
pub struct ConfinedProcess {
    /// Piped input, if requested.
    pub stdin: Option<ChildStdin>,
    /// Piped output, if requested.
    pub stdout: Option<ChildStdout>,
    /// Piped diagnostic output, if requested.
    pub stderr: Option<ChildStderr>,
    process: Process,
}

#[derive(Debug)]
enum Process {
    Ordinary(Child),
    #[cfg(target_os = "linux")]
    Private {
        pid: u32,
        relay: super::private_relay::RelayCollector,
    },
}

impl From<Child> for ConfinedProcess {
    fn from(mut child: Child) -> Self {
        Self {
            stdin: child.stdin.take(),
            stdout: child.stdout.take(),
            stderr: child.stderr.take(),
            process: Process::Ordinary(child),
        }
    }
}

impl ConfinedProcess {
    #[cfg(target_os = "linux")]
    pub(crate) fn private(mut child: Child, relay: super::PrivateRelay) -> Self {
        Self {
            stdin: child.stdin.take(),
            stdout: child.stdout.take(),
            stderr: child.stderr.take(),
            process: Process::Private {
                pid: child.id(),
                relay: relay.into_collector(),
            },
        }
    }

    /// The private relay's observation and signaling handle, when applicable.
    #[cfg(target_os = "linux")]
    pub fn private_relay(&self) -> Option<&super::PrivateRelay> {
        match &self.process {
            Process::Private { relay, .. } => Some(relay.observer()),
            Process::Ordinary(_) => None,
        }
    }

    /// The child's original process number.
    pub fn id(&self) -> u32 {
        match &self.process {
            Process::Ordinary(child) => child.id(),
            #[cfg(target_os = "linux")]
            Process::Private { pid, .. } => *pid,
        }
    }

    /// Request termination through the original process handle.
    pub fn kill(&mut self) -> io::Result<()> {
        self.kill_with(Child::kill)
    }

    pub(super) fn kill_with(
        &mut self,
        ordinary: impl FnOnce(&mut Child) -> io::Result<()>,
    ) -> io::Result<()> {
        match &mut self.process {
            Process::Ordinary(child) => ordinary(child),
            #[cfg(target_os = "linux")]
            Process::Private { relay, .. } => {
                relay.observer().signal(rustix::process::Signal::KILL)
            }
        }
    }

    /// Collect the exit status if ready and retain it for subsequent waits.
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        match &mut self.process {
            Process::Ordinary(child) => child.try_wait(),
            #[cfg(target_os = "linux")]
            Process::Private { relay, .. } => relay.collect(true),
        }
    }

    /// Close piped stdin and collect the exit status.
    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        drop(self.stdin.take());
        match &mut self.process {
            Process::Ordinary(child) => child.wait(),
            #[cfg(target_os = "linux")]
            Process::Private { relay, .. } => relay
                .collect(false)?
                .ok_or_else(|| io::Error::other("missing relay exit status")),
        }
    }

    /// Close stdin and drain both output pipes while the child runs.
    pub fn wait_with_output(self) -> io::Result<Output> {
        match self.process {
            Process::Ordinary(mut child) => {
                child.stdin = self.stdin;
                child.stdout = self.stdout;
                child.stderr = self.stderr;
                child.wait_with_output()
            }
            #[cfg(target_os = "linux")]
            Process::Private { .. } => {
                let mut child = self;
                use std::io::Read;
                fn drain(pipe: Option<impl Read>) -> io::Result<Vec<u8>> {
                    let mut bytes = Vec::new();
                    if let Some(mut pipe) = pipe {
                        pipe.read_to_end(&mut bytes)?;
                    }
                    Ok(bytes)
                }
                drop(child.stdin.take());
                let stdout = child.stdout.take();
                let stderr = child.stderr.take();
                let output = std::thread::scope(|scope| -> io::Result<_> {
                    if stdout.is_some() && stderr.is_some() {
                        let reader = std::thread::Builder::new()
                            .spawn_scoped(scope, move || drain(stderr))?;
                        let out = drain(stdout);
                        let err = reader
                            .join()
                            .map_err(|_| io::Error::other("stderr reader panicked"))?;
                        Ok((out?, err?))
                    } else {
                        Ok((drain(stdout)?, drain(stderr)?))
                    }
                });
                let status = child.wait()?;
                let (stdout, stderr) = output?;
                Ok(Output {
                    status,
                    stdout,
                    stderr,
                })
            }
        }
    }
}

/// On Windows a confined process is always an ordinary child. Its handle lets
/// a supervisor hold the process in a job object. Waiting on the handle
/// collects nothing: Windows keeps the exit status for every holder.
///
/// The handle carries full access: a holder can also end the process, with an
/// exit code that `wait` then reports, and can duplicate the handle. The child
/// is already running, so what it starts before it joins a job stays outside
/// that job.
#[cfg(windows)]
impl AsHandle for ConfinedProcess {
    fn as_handle(&self) -> BorrowedHandle<'_> {
        let Process::Ordinary(child) = &self.process;
        child.as_handle()
    }
}

#[cfg(windows)]
impl AsRawHandle for ConfinedProcess {
    fn as_raw_handle(&self) -> RawHandle {
        self.as_handle().as_raw_handle()
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::ConfinedProcess;
    use std::os::windows::io::{AsHandle, AsRawHandle};
    use std::process::{Command, Stdio};

    #[test]
    fn the_handle_is_the_ordinary_childs_own() {
        let child = Command::new("cmd")
            .args(["/C", "exit 0"])
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        let raw = child.as_raw_handle();
        let mut process = ConfinedProcess::from(child);
        assert_eq!(process.as_raw_handle(), raw);
        assert_eq!(process.as_handle().as_raw_handle(), raw);
        assert!(process.wait().unwrap().success());
    }
}
