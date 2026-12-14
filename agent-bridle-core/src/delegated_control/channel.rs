//! Per-exchange I/O on a borrowed Unix socket. Bounded operations use
//! nonblocking syscalls so a competing holder cannot invalidate readiness.
use super::{receive_fragment, Fragment};
use rustix::event::{poll, PollFd, PollFlags};
use rustix::net::SendFlags;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

/// Descriptor-aware reader and writer for one private control exchange.
/// A deadline applies to every fragment, including a descriptor marker.
/// On macOS the first send enables `SO_NOSIGPIPE` on the borrowed stream.
pub struct ControlSocket<'a> {
    stream: &'a UnixStream,
    deadline: Option<Instant>,
    #[cfg(target_os = "linux")]
    writer: Option<(i32, u32, u32)>,
    #[cfg(target_os = "macos")]
    nosigpipe_set: bool,
}

pub(super) fn remaining_until(deadline: Instant, now: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(now)
        .filter(|left| !left.is_zero())
        .ok_or(io::ErrorKind::TimedOut.into())
}

#[cfg(target_os = "macos")]
fn marker_fits(socket: &UnixStream) -> io::Result<bool> {
    use libproc::libproc::{file_info::pidfdinfo, net_info::SocketFDInfo};
    use std::os::fd::AsRawFd;

    const REQUIRED: usize = rustix::cmsg_aligned_space!(ScmRights(1)) + super::MARKER.len();
    let info =
        pidfdinfo::<SocketFDInfo>(rustix::process::getpid().as_raw_pid(), socket.as_raw_fd())
            .map_err(io::Error::other)?;
    // The peer can close while its unread bytes still consume send credit.
    const SOI_S_CANTSENDMORE: i16 = 0x10; // <sys/proc_info.h>
    if info.psi.soi_state & SOI_S_CANTSENDMORE != 0 {
        return Err(rustix::io::Errno::PIPE.into());
    }
    #[cfg(test)]
    super::marker_tests::SAMPLE_OBSERVED.with(|state| state.set(true));
    let snd = info.psi.soi_snd;
    // XNU's sosendcheck admits a short stream write at its send low-water
    // mark. Require the kernel to reserve the entire first marker even if a
    // competing writer consumes credit after this snapshot.
    if (snd.sbi_lowat as usize) < REQUIRED {
        if rustix::net::sockopt::socket_send_buffer_size(socket)? < REQUIRED {
            return Err(rustix::io::Errno::MSGSIZE.into());
        }
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "socket send low-water mark cannot protect a descriptor marker",
        ));
    }
    // XNU sbspace takes the smaller signed difference. Unix-stream sends
    // debit both limits, and reads by the peer credit them again.
    let bytes = snd.sbi_hiwat.wrapping_sub(snd.sbi_cc) as i32;
    let mbufs = snd.sbi_mbmax.wrapping_sub(snd.sbi_mbcnt) as i32;
    Ok(bytes.min(mbufs) >= REQUIRED as i32)
}

impl std::os::fd::AsFd for ControlSocket<'_> {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.stream.as_fd()
    }
}

impl<'a> ControlSocket<'a> {
    /// Use the caller's existing blocking mode and socket timeouts.
    pub fn new(stream: &'a UnixStream) -> Self {
        Self {
            stream,
            deadline: None,
            #[cfg(target_os = "linux")]
            writer: None,
            #[cfg(target_os = "macos")]
            nosigpipe_set: false,
        }
    }

    /// Bound all I/O by one absolute monotonic deadline, preserving the
    /// stream's blocking mode and timeouts.
    pub fn until(stream: &'a UnixStream, deadline: Instant) -> Self {
        Self {
            deadline: Some(deadline),
            ..Self::new(stream)
        }
    }

    /// Check the same budget before returning a completed result to its caller.
    pub fn check_deadline(&self) -> io::Result<()> {
        if let Some(deadline) = self.deadline {
            remaining_until(deadline, Instant::now())?;
        }
        Ok(())
    }

    pub(super) fn io<T>(
        &self,
        interest: PollFlags,
        mut operation: impl FnMut(&UnixStream, bool) -> io::Result<T>,
    ) -> io::Result<T> {
        let Some(deadline) = self.deadline else {
            return operation(self.stream, false);
        };
        loop {
            remaining_until(deadline, Instant::now())?;
            match operation(self.stream, true) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                other => return other,
            }
            let remaining = remaining_until(deadline, Instant::now())?
                .try_into()
                .map_err(io::Error::other)?;
            let mut fds = [PollFd::new(self.stream, interest)];
            match poll(&mut fds, Some(&remaining)) {
                Ok(0) => return Err(io::ErrorKind::TimedOut.into()),
                Ok(_) | Err(rustix::io::Errno::INTR) => {}
                Err(error) => return Err(error.into()),
            }
        }
    }

    fn send_flags(&mut self) -> io::Result<SendFlags> {
        // The stream is borrowed and may have been created outside this library.
        #[cfg(target_os = "macos")]
        if !self.nosigpipe_set {
            rustix::net::sockopt::set_socket_nosigpipe(self.stream, true)?;
            self.nosigpipe_set = true;
        }
        let flags = if self.deadline.is_some() {
            SendFlags::DONTWAIT
        } else {
            SendFlags::empty()
        };
        #[cfg(target_os = "linux")]
        let flags = flags | SendFlags::NOSIGNAL;
        Ok(flags)
    }

    pub(super) fn send_marker_at(
        &mut self,
        check: impl Fn() -> io::Result<()>,
        mut send_marker: impl FnMut(&UnixStream, SendFlags) -> io::Result<usize>,
        now: impl Fn() -> Instant,
    ) -> io::Result<usize> {
        let deadline = self.deadline;
        let flags = self.send_flags()?;
        #[cfg(target_os = "macos")]
        if let Some(deadline) = deadline {
            loop {
                remaining_until(deadline, now())?;
                check()?;
                let fits = marker_fits(self.stream)?;
                let left = remaining_until(deadline, now())?;
                if fits {
                    check()?;
                    remaining_until(deadline, now())?;
                    // Another holder can change the socket after the snapshot.
                    // In XNU sosendcheck, DONTWAIT bounds the lock acquisition
                    // and MSG_NBIO (sys/socket_private.h) bounds the space wait.
                    const MSG_NBIO: SendFlags = SendFlags::from_bits_retain(0x20000);
                    return send_marker(self.stream, flags | MSG_NBIO);
                }
                std::thread::sleep(left.min(Duration::from_millis(5)));
            }
        }
        self.io(PollFlags::OUT, |socket, _| {
            check()?;
            if let Some(deadline) = deadline {
                remaining_until(deadline, now())?;
            }
            send_marker(socket, flags)
        })
    }

    pub(super) fn fragment(&self, bytes: &mut [u8]) -> io::Result<Fragment> {
        let fragment = self.io(PollFlags::IN, |stream, bounded| {
            receive_fragment(stream, bytes, bounded)
        })?;
        #[cfg(target_os = "linux")]
        if fragment.count != 0 || !fragment.rights.is_empty() {
            super::verify_writer(self.writer, fragment.credentials)?;
        }
        Ok(fragment)
    }

    fn byte_fragment(&self, bytes: &mut [u8]) -> io::Result<Fragment> {
        self.fragment(bytes)?
            .without_rights()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }

    /// Read a credential-bearing hello, pinning its first kernel PID, UID and GID
    /// for the rest of the hello and all subsequent byte and marker reads.
    #[cfg(target_os = "linux")]
    pub fn read_sender(&mut self, mut hello: &mut [u8]) -> io::Result<(i32, u32, u32)> {
        if hello.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty credential-bearing hello",
            ));
        }
        loop {
            let fragment = self.byte_fragment(hello)?;
            if fragment.count == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            let sender = fragment.credentials.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "control frame carried no SCM_CREDENTIALS",
                )
            })?;
            self.writer = Some(sender);
            hello = &mut hello[fragment.count..];
            if hello.is_empty() {
                return Ok(sender);
            }
        }
    }
}

impl Read for ControlSocket<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        Ok(self.byte_fragment(bytes)?.count)
    }
}

impl Write for ControlSocket<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let flags = self.send_flags()?;
        self.io(PollFlags::OUT, |stream, _| {
            rustix::net::send(stream, bytes, flags).map_err(Into::into)
        })
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A bounded byte write must suppress SIGPIPE even on a caller-supplied socket.
    #[cfg(target_os = "macos")]
    #[test]
    fn bounded_byte_write_sets_nosigpipe() {
        use rustix::net::sockopt::{set_socket_nosigpipe, socket_nosigpipe};

        let (sender, _peer) = UnixStream::pair().unwrap();
        set_socket_nosigpipe(&sender, false).unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        ControlSocket::until(&sender, deadline)
            .write_all(b"x")
            .unwrap();
        assert!(socket_nosigpipe(&sender).unwrap());
    }

    #[test]
    fn queued_fragment_after_timeout_cannot_restart_exchange() {
        let (mut sender, receiver) = UnixStream::pair().unwrap();
        let now = Instant::now();
        let mut channel = ControlSocket::until(&receiver, now + Duration::from_secs(30));
        sender.write_all(b"a").unwrap();
        let mut byte = [0];
        channel.read_exact(&mut byte).unwrap();
        assert_eq!(byte, *b"a");

        // Advance this fixture to the deadline between fragments. Both reads
        // have ready data, so only checking the absolute budget can refuse.
        channel.deadline = Some(now);
        sender.write_all(b"b").unwrap();
        assert_eq!(
            channel.read(&mut byte).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }
}
