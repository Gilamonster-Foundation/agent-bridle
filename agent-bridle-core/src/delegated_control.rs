//! Bounded transport for an explicitly delegated Unix control endpoint.
//!
//! This is a descriptor transport, not authentication or a grant. Callers must
//! authenticate the enclosing private channel before accepting an endpoint and
//! apply their own protocol policy to every request carried by it.

use std::io::{self, Write};

mod channel;
#[cfg(test)]
use channel::remaining_until;
pub use channel::ControlSocket;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;

use rustix::io::IoSlice;
#[cfg(target_os = "macos")]
use rustix::io::IoSliceMut;
#[cfg(target_os = "macos")]
use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags};
use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags};

use crate::{ToolError, ToolResult};

const MARKER: [u8; 8] = *b"ABTC-F1\0";
// Receive the whole kernel-supported rights message before rejecting extra fds.
// Darwin externalizes *all* rights before copyout_control truncates the buffer;
// unseen fd numbers cannot be closed by OwnedFd. XNU bounds a control record by
// MCLBYTES (2048) in sockargs, and UIPC_MAX_CMSG_FD (512) covers even 32-bit
// senders. unp_internalize accepts one rights message per record; recvmsg stops
// at the next record's control data. Do not shrink this to the accepted count.
// See xnu-11215.1.10: bsd/kern/{uipc_syscalls,uipc_usrreq,uipc_socket}.c.
#[cfg(target_os = "macos")]
const RECEIVE_CONTROL_SPACE: usize = rustix::cmsg_space!(ScmRights(512));

/// Send exactly one separate Unix stream endpoint over an authenticated channel.
///
/// Ownership stays with the caller; the receiver obtains a new owned reference.
/// No filesystem path is opened and no filesystem/network grant is changed.
pub fn send_control_endpoint(channel: &UnixStream, endpoint: &UnixStream) -> ToolResult<()> {
    send_descriptor(channel, endpoint.as_fd())
}

/// Send one owned-by-the-caller descriptor using the existing bounded marker.
/// The enclosing authenticated frame determines its role and required checks.
pub fn send_descriptor(channel: &UnixStream, descriptor: BorrowedFd<'_>) -> ToolResult<()> {
    ControlSocket::new(channel).send_descriptor(descriptor)
}

fn send_marker(
    channel: &UnixStream,
    descriptor: BorrowedFd<'_>,
    flags: SendFlags,
) -> io::Result<usize> {
    let descriptors = [descriptor];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut ancillary = SendAncillaryBuffer::new(&mut space);
    if !ancillary.push(SendAncillaryMessage::ScmRights(&descriptors)) {
        return Err(io::Error::other(
            "control endpoint ancillary buffer is too small",
        ));
    }
    rustix::net::sendmsg(channel, &[IoSlice::new(&MARKER)], &mut ancillary, flags)
        .map_err(io::Error::from)
}

/// Receive exactly one connected Unix stream endpoint, owned and close-on-exec.
///
/// Only call this after authenticating the channel peer. Unknown markers,
/// truncated control data, missing/extra descriptors, non-sockets and other
/// socket families are rejected. Rejected descriptors are closed by ownership.
/// After this marker, close the channel unread or use descriptor-aware
/// receives with a full control buffer: plain reads on macOS can install
/// further peer-supplied descriptors without reporting their numbers.
pub fn receive_control_endpoint(channel: &UnixStream) -> ToolResult<UnixStream> {
    ControlSocket::new(channel).receive_endpoint()
}

fn validate_endpoint(endpoint: OwnedFd) -> ToolResult<UnixStream> {
    if rustix::net::sockopt::socket_type(&endpoint).map_err(std::io::Error::from)?
        != rustix::net::SocketType::STREAM
        || rustix::net::getsockname(&endpoint)
            .map_err(std::io::Error::from)?
            .address_family()
            != rustix::net::AddressFamily::UNIX
    {
        return Err(ToolError::denied(
            "delegated control endpoint must be a Unix stream socket",
        ));
    }
    let endpoint = UnixStream::from(endpoint);
    endpoint.peer_addr()?;
    Ok(endpoint)
}

/// Receive one pidfd for a process visible and unreaped at validation.
/// This attests only the kernel handle; callers still check parent/image/birth
/// and compare its namespace translation with the declared child coordinate.
#[cfg(target_os = "linux")]
pub fn receive_process_handle(channel: &UnixStream) -> ToolResult<OwnedFd> {
    ControlSocket::new(channel).receive_process_handle()
}

#[cfg(target_os = "linux")]
fn validate_process_handle(descriptor: OwnedFd) -> ToolResult<OwnedFd> {
    crate::process_handle_pid(descriptor.as_fd())?;
    Ok(descriptor)
}

#[cfg(target_os = "linux")]
fn verify_writer(
    expected: Option<(i32, u32, u32)>,
    actual: Option<(i32, u32, u32)>,
) -> io::Result<()> {
    if expected.is_some() && expected != actual {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "control fragment lacks the authenticated writer's credentials",
        ));
    }
    Ok(())
}

struct Fragment {
    count: usize,
    rights: Vec<OwnedFd>,
    #[cfg(target_os = "linux")]
    credentials: Option<(i32, u32, u32)>,
}

impl Fragment {
    fn without_rights(self) -> ToolResult<Self> {
        if self.rights.is_empty() {
            Ok(self)
        } else {
            Err(ToolError::denied("unexpected descriptor on byte stream"))
        }
    }
}

#[cfg(target_os = "linux")]
fn receive_fragment(
    channel: &UnixStream,
    buf: &mut [u8],
    nonblocking: bool,
) -> io::Result<Fragment> {
    let message =
        agent_bridle_fdguard::receive_message_with_credentials(channel.as_fd(), buf, nonblocking)?;
    Ok(Fragment {
        count: message.len,
        rights: message.rights,
        credentials: message.credentials,
    })
}

#[cfg(target_os = "macos")]
fn receive_fragment(
    channel: &UnixStream,
    buf: &mut [u8],
    nonblocking: bool,
) -> io::Result<Fragment> {
    let mut space = [MaybeUninit::uninit(); RECEIVE_CONTROL_SPACE];
    let mut ancillary = RecvAncillaryBuffer::new(&mut space);
    let received = rustix::net::recvmsg(
        channel,
        &mut [IoSliceMut::new(buf)],
        &mut ancillary,
        if nonblocking {
            RecvFlags::DONTWAIT
        } else {
            RecvFlags::empty()
        },
    )
    .map_err(std::io::Error::from)?;
    let mut rights = Vec::new();
    for item in ancillary.drain() {
        match item {
            RecvAncillaryMessage::ScmRights(fds) => rights.extend(fds),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected control endpoint ancillary data",
                ))
            }
        }
    }
    if received
        .flags
        .intersects(ReturnFlags::CTRUNC | ReturnFlags::TRUNC)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated control endpoint ancillary data",
        ));
    }
    Ok(Fragment {
        count: received.bytes,
        rights,
    })
}

/// Read one byte fragment, closing and refusing any attached descriptors.
/// Linux sender credentials are allowed on a credential-enabled channel.
pub fn receive_bytes_refusing_rights(channel: &UnixStream, buf: &mut [u8]) -> ToolResult<usize> {
    if buf.is_empty() {
        return Ok(0);
    }
    Ok(ControlSocket::new(channel)
        .fragment(buf)?
        .without_rights()?
        .count)
}

impl ControlSocket<'_> {
    /// Send one descriptor with the control marker. Only its first successful
    /// sendmsg attaches rights. A short send writes the remaining bytes once.
    pub fn send_descriptor(&mut self, descriptor: BorrowedFd<'_>) -> ToolResult<()> {
        self.send_descriptor_if(descriptor, || Ok(()))
    }

    /// Recheck the invocation immediately before each attempt to hand the
    /// descriptor to the kernel, including retries after backpressure.
    /// A bounded macOS handoff requires a send low-water mark large enough for
    /// the control record and marker. Keep the sending socket's buffer options
    /// stable during submission. After a send error, abandon the exchange.
    /// An unbounded macOS send returns the kernel's `EMSGSIZE` immediately.
    pub fn send_descriptor_if(
        &mut self,
        descriptor: BorrowedFd<'_>,
        check: impl Fn() -> io::Result<()>,
    ) -> ToolResult<()> {
        let sent = self.send_marker_at(
            check,
            |socket, flags| send_marker(socket, descriptor, flags),
            std::time::Instant::now,
        )?;
        if sent == 0 || sent > MARKER.len() {
            return Err(ToolError::denied(
                "control endpoint transfer made no progress",
            ));
        }
        self.write_all(&MARKER[sent..])?;
        Ok(())
    }

    /// Receive and validate one connected Unix stream.
    pub fn receive_endpoint(&mut self) -> ToolResult<UnixStream> {
        validate_endpoint(self.receive_descriptor()?)
    }

    /// Receive a pidfd for a process visible and unreaped at validation.
    #[cfg(target_os = "linux")]
    pub fn receive_process_handle(&mut self) -> ToolResult<OwnedFd> {
        validate_process_handle(self.receive_descriptor()?)
    }

    fn receive_descriptor(&self) -> ToolResult<OwnedFd> {
        let mut marker = [0; MARKER.len()];
        let mut descriptors = Vec::new();
        let mut offset = 0;
        while offset < marker.len() {
            let Fragment { count, rights, .. } = self.fragment(&mut marker[offset..])?;
            descriptors.extend(rights);
            if count == 0 || count > marker.len() - offset || descriptors.len() != 1 {
                return Err(ToolError::denied(
                    "control transfer requires exactly one complete endpoint",
                ));
            }
            // Every fragment must use recvmsg: a plain read could discard an extra
            // rights message attached to the marker's tail without owning its fds.
            offset += count;
        }
        if marker != MARKER {
            return Err(ToolError::denied(
                "invalid control endpoint transfer marker",
            ));
        }
        let endpoint = descriptors.pop().expect("exactly one descriptor checked");
        rustix::io::fcntl_setfd(&endpoint, rustix::io::FdFlags::CLOEXEC)
            .map_err(std::io::Error::from)?;
        Ok(endpoint)
    }
}

#[cfg(test)]
mod marker_tests;
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    /// Sending a descriptor must suppress SIGPIPE on the channel carrying the marker.
    #[cfg(target_os = "macos")]
    #[test]
    fn descriptor_send_sets_nosigpipe() {
        use rustix::net::sockopt::{set_socket_nosigpipe, socket_nosigpipe};

        let (sender, _peer) = UnixStream::pair().unwrap();
        set_socket_nosigpipe(&sender, false).unwrap();
        let (reader, _writer) = std::io::pipe().unwrap();
        send_descriptor(&sender, reader.as_fd()).unwrap();
        assert!(socket_nosigpipe(&sender).unwrap());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pinned_writer_requires_all_credentials_on_each_fragment() {
        for credentials in [
            None,
            Some((17, 101, 10)),
            Some((18, 100, 10)),
            Some((17, 100, 11)),
            Some((17, 100, 10)),
        ] {
            assert_eq!(
                verify_writer(Some((17, 100, 10)), credentials).is_ok(),
                credentials == Some((17, 100, 10))
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bound_reader_checks_native_byte_and_marker_fragments() {
        use std::time::{Duration, Instant};
        let pid = i32::try_from(std::process::id()).unwrap();
        let uid = rustix::process::getuid().as_raw();
        let gid = rustix::process::getgid().as_raw();
        for credentials_present in [false, true] {
            for marker in [false, true] {
                let (mut sender, receiver) = UnixStream::pair().unwrap();
                rustix::net::sockopt::set_socket_passcred(&receiver, true).unwrap();
                let mut channel =
                    ControlSocket::until(&receiver, Instant::now() + Duration::from_secs(5));
                sender.write_all(b"h").unwrap();
                assert_eq!(channel.read_sender(&mut [0]).unwrap(), (pid, uid, gid));
                rustix::net::sockopt::set_socket_passcred(&receiver, credentials_present).unwrap();
                let accepted = if marker {
                    let (endpoint, _) = UnixStream::pair().unwrap();
                    send_raw(&sender, &[endpoint.as_fd()], &MARKER[..3]);
                    sender.write_all(&MARKER[3..]).unwrap();
                    channel.receive_endpoint().is_ok()
                } else {
                    sender.write_all(b"x").unwrap();
                    channel.read_exact(&mut [0]).is_ok()
                };
                assert_eq!(accepted, credentials_present, "marker={marker}");
            }
        }
    }

    #[test]
    fn partial_progress_keeps_the_original_deadline() {
        let start = std::time::Instant::now();
        let deadline = start + std::time::Duration::from_secs(5);
        for (elapsed, seconds_left) in [(0, 5), (4, 1), (5, 0), (6, 0)] {
            let result = remaining_until(deadline, start + std::time::Duration::from_secs(elapsed));
            if seconds_left == 0 {
                assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
            } else {
                assert_eq!(
                    result.unwrap(),
                    std::time::Duration::from_secs(seconds_left)
                );
            }
        }
    }

    /// A forked child can keep the pipe readable after this process closes the right.
    #[test]
    fn byte_receive_refuses_and_closes_attached_rights() {
        use rustix::fs::{fstat, open, stat, Mode, OFlags, Stat};
        use rustix::io::Errno;
        use std::os::fd::AsRawFd;

        let (sender, receiver) = UnixStream::pair().unwrap();
        let (reader, writer) = std::io::pipe().unwrap();
        let identity = |s: Stat| (s.st_dev, s.st_ino);
        let read_end = identity(fstat(&reader).unwrap());
        // macOS can report a shorter inode through /dev/fd than through fstat.
        // Filter by the directory's view, then fstat only a matching descriptor.
        let listed = identity(stat(format!("/dev/fd/{}", reader.as_raw_fd())).unwrap());
        send_raw(&sender, &[reader.as_fd()], b"x");
        drop(reader);
        assert!(receive_bytes_refusing_rights(&receiver, &mut [0]).is_err());
        let inspect = |fd| -> rustix::io::Result<()> {
            let path = format!("/dev/fd/{fd}");
            if identity(stat(&path)?) == listed {
                let copy = open(
                    &path,
                    OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
                    Mode::empty(),
                )?;
                assert_ne!(
                    identity(fstat(copy)?),
                    read_end,
                    "refusal leaked pipe read end at fd {fd}"
                );
            }
            Ok(())
        };
        for fd in open_descriptors() {
            if fd != writer.as_raw_fd() {
                match inspect(fd) {
                    Ok(()) | Err(Errno::BADF | Errno::NOENT) => {}
                    Err(error) => panic!("could not inspect fd {fd}: {error}"),
                }
            }
        }
    }

    #[test]
    fn byte_receive_accepts_ordinary_bytes() {
        let (mut sender, receiver) = UnixStream::pair().unwrap();
        sender.write_all(b"x").unwrap();
        let mut bytes = [0];
        assert_eq!(
            receive_bytes_refusing_rights(&receiver, &mut bytes).unwrap(),
            1
        );
        assert_eq!(&bytes, b"x");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn byte_receive_accepts_credentials() {
        let (mut sender, receiver) = UnixStream::pair().unwrap();
        rustix::net::sockopt::set_socket_passcred(&receiver, true).unwrap();
        sender.write_all(b"x").unwrap();
        let mut bytes = [0];
        assert_eq!(
            receive_bytes_refusing_rights(&receiver, &mut bytes).unwrap(),
            1
        );
        assert_eq!(&bytes, b"x");
    }

    #[test]
    fn separate_endpoint_is_usable_and_close_on_exec() {
        let (parent, child) = UnixStream::pair().unwrap();
        let (endpoint, mut peer) = UnixStream::pair().unwrap();
        #[cfg(target_os = "linux")]
        rustix::net::sockopt::set_socket_passcred(&child, true).unwrap();
        send_control_endpoint(&parent, &endpoint).unwrap();
        let mut received = receive_control_endpoint(&child).unwrap();
        #[cfg(target_os = "linux")]
        assert!(rustix::net::sockopt::socket_passcred(&child).unwrap());
        assert!(rustix::io::fcntl_getfd(&received)
            .unwrap()
            .contains(rustix::io::FdFlags::CLOEXEC));
        drop(endpoint);
        received.write_all(b"private").unwrap();
        let mut bytes = [0; 7];
        peer.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"private");
        // The original bootstrap is an independent channel, not the broker.
        (&parent).write_all(b"a").unwrap();
        let mut byte = [0];
        (&child).read_exact(&mut byte).unwrap();
        assert_eq!(byte, *b"a");
    }

    #[test]
    fn missing_or_duplicate_endpoints_are_refused() {
        let (parent, child) = UnixStream::pair().unwrap();
        #[cfg(target_os = "linux")]
        rustix::net::sockopt::set_socket_passcred(&child, true).unwrap();
        (&parent).write_all(&MARKER).unwrap();
        assert!(receive_control_endpoint(&child).is_err());
        #[cfg(target_os = "linux")]
        assert!(rustix::net::sockopt::socket_passcred(&child).unwrap());
        let (one, _peer) = UnixStream::pair().unwrap();
        let (two, _peer) = UnixStream::pair().unwrap();
        let descriptors = [one.as_fd(), two.as_fd()];
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
        let mut ancillary = SendAncillaryBuffer::new(&mut space);
        assert!(ancillary.push(SendAncillaryMessage::ScmRights(&descriptors)));
        rustix::net::sendmsg(
            &parent,
            &[IoSlice::new(&MARKER)],
            &mut ancillary,
            SendFlags::empty(),
        )
        .unwrap();
        assert!(receive_control_endpoint(&child).is_err());
    }

    #[test]
    fn ordinary_files_cannot_be_transferred_as_control_sockets() {
        let (parent, child) = UnixStream::pair().unwrap();
        let file = std::fs::File::open("/dev/null").unwrap();
        let descriptors = [file.as_fd()];
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut ancillary = SendAncillaryBuffer::new(&mut space);
        assert!(ancillary.push(SendAncillaryMessage::ScmRights(&descriptors)));
        rustix::net::sendmsg(
            &parent,
            &[IoSlice::new(&MARKER)],
            &mut ancillary,
            SendFlags::empty(),
        )
        .unwrap();
        assert!(receive_control_endpoint(&child).is_err());
        assert!(file.metadata().is_ok());
    }

    fn send_raw(channel: &UnixStream, fds: &[std::os::fd::BorrowedFd<'_>], marker: &[u8]) {
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_TRANSFER_FDS))];
        let mut ancillary = SendAncillaryBuffer::new(&mut space);
        assert!(ancillary.push(SendAncillaryMessage::ScmRights(fds)));
        assert_eq!(
            rustix::net::sendmsg(
                channel,
                &[IoSlice::new(marker)],
                &mut ancillary,
                SendFlags::empty()
            )
            .unwrap(),
            marker.len()
        );
    }

    // Linux SCM_MAX_FD; Darwin's LP64 sockargs limit is
    // (MCLBYTES - sizeof(cmsghdr)) / sizeof(fileglob *) = (2048 - 12) / 8.
    #[cfg(target_os = "linux")]
    const MAX_TRANSFER_FDS: usize = 253;
    #[cfg(target_os = "macos")]
    const MAX_TRANSFER_FDS: usize = 254;

    fn isolated(case: &str, check: impl FnOnce()) {
        const CHILD_CASE: &str = "BRIDLE_DELEGATED_CONTROL_TEST_CASE";
        if std::env::var(CHILD_CASE).as_deref() == Ok(case) {
            // macOS commonly starts with a soft limit of 256. Leave room for
            // the maximum batch plus the harness's own descriptors; only this
            // isolated child changes its limit, and never its hard limit.
            use rustix::process::{getrlimit, setrlimit, Resource};
            let mut limit = getrlimit(Resource::Nofile);
            if limit.current.is_some_and(|current| current < 512) {
                limit.current = Some(512);
                setrlimit(Resource::Nofile, limit).expect("test needs a 512-fd soft limit");
            }
            check();
            return;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                &format!("delegated_control::tests::{case}"),
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD_CASE, case)
            .output()
            .unwrap();
        // Emit each child's diagnostics together, even with parallel tests.
        eprint!("{}", String::from_utf8_lossy(&output.stderr));
        assert!(
            output.status.success(),
            "isolated descriptor check failed: {case}\n{}",
            String::from_utf8_lossy(&output.stdout)
        );
        assert!(
            String::from_utf8_lossy(&output.stdout)
                .contains("test result: ok. 1 passed; 0 failed; 0 ignored;"),
            "isolated descriptor check must run exactly one test: {case}\n{}",
            String::from_utf8_lossy(&output.stdout)
        );
    }

    #[test]
    #[should_panic(expected = "isolated descriptor check must run exactly one test")]
    fn isolation_refuses_an_unmatched_test_name() {
        isolated("no_such_delegated_control_test", || {
            panic!("unmatched test must not run a child check");
        });
    }

    fn open_descriptors() -> std::collections::BTreeSet<std::os::fd::RawFd> {
        use std::os::fd::AsRawFd;
        let path = "/dev/fd";
        let directory = rustix::fs::Dir::new(std::fs::File::open(path).unwrap()).unwrap();
        let directory_fd = directory.fd().unwrap().as_raw_fd();
        directory
            .filter_map(|entry| {
                let entry = entry.unwrap();
                let fd = entry.file_name().to_str().unwrap().parse().ok()?;
                (fd != directory_fd).then_some(fd)
            })
            .collect()
    }

    fn rejected_transfer(case: &str, marker: &[u8], count: usize) {
        rejected_fragments(case, &[(marker, count)]);
    }

    fn rejected_fragments(case: &str, fragments: &[(&[u8], usize)]) {
        isolated(case, || {
            use std::os::fd::AsRawFd;
            let (parent, child) = UnixStream::pair().unwrap();
            let (endpoint, mut peer) = UnixStream::pair().unwrap();
            peer.set_read_timeout(Some(std::time::Duration::from_secs(2)))
                .unwrap();
            let count: usize = fragments.iter().map(|(_, count)| count).sum();
            for &(marker, count) in fragments {
                send_raw(&parent, &vec![endpoint.as_fd(); count], marker);
            }
            parent.shutdown(std::net::Shutdown::Write).unwrap();
            drop(endpoint);
            let mut before = open_descriptors();
            let refused = receive_control_endpoint(&child).is_err();
            let after_refusal = open_descriptors();
            let extra_after_refusal: Vec<_> = after_refusal.difference(&before).copied().collect();
            let peer_before_drop = peer.read(&mut [0]);
            before.remove(&child.as_raw_fd());
            drop(child);
            let after_drop = open_descriptors();
            let extra_after_drop: Vec<_> = after_drop.difference(&before).copied().collect();
            let peer_after_drop = peer.read(&mut [0]);
            eprintln!(
                "{case}: sent={count}; refused={refused}; \
                 extra_fds_after_refusal={extra_after_refusal:?}; peer_before_drop={peer_before_drop:?}; \
                 extra_fds_after_drop={extra_after_drop:?}; peer_after_drop={peer_after_drop:?}"
            );
            assert!(refused, "{case}: malformed transfer accepted");
            assert!(
                extra_after_refusal.is_empty(),
                "{case}: descriptors installed and leaked"
            );
            assert_eq!(
                after_drop, before,
                "{case}: descriptors remain after socket drop"
            );
            assert!(
                matches!(peer_before_drop, Ok(0)),
                "{case}: rights remain before socket drop"
            );
            assert!(
                matches!(peer_after_drop, Ok(0)),
                "{case}: rights remain after socket drop"
            );
        });
    }

    #[test]
    fn malformed_wrong_marker() {
        rejected_transfer("malformed_wrong_marker", b"wrong!!!", 1);
    }

    #[test]
    fn malformed_short_marker() {
        rejected_transfer("malformed_short_marker", &MARKER[..3], 1);
    }

    #[test]
    fn malformed_two_descriptors() {
        rejected_transfer("malformed_two_descriptors", &MARKER, 2);
    }

    #[test]
    fn malformed_eighty_descriptors() {
        rejected_transfer("malformed_eighty_descriptors", &MARKER, 80);
    }

    #[test]
    fn malformed_maximum_descriptors() {
        rejected_transfer("malformed_maximum_descriptors", &MARKER, MAX_TRANSFER_FDS);
    }

    #[test]
    fn malformed_extra_descriptor_on_marker_tail() {
        rejected_fragments(
            "malformed_extra_descriptor_on_marker_tail",
            &[(&MARKER[..3], 1), (&MARKER[3..], 1)],
        );
    }

    #[test]
    fn maximum_rights_batch_is_received_without_truncation() {
        let case = "maximum_rights_batch_is_received_without_truncation";
        isolated(case, || {
            let (parent, child) = UnixStream::pair().unwrap();
            // The bootstrap may also request Linux credentials.
            #[cfg(target_os = "linux")]
            rustix::net::sockopt::set_socket_passcred(&child, true).unwrap();
            let (endpoint, _peer) = UnixStream::pair().unwrap();
            send_raw(&parent, &vec![endpoint.as_fd(); MAX_TRANSFER_FDS], &MARKER);
            let mut marker = [0; MARKER.len()];
            // Linux receives through fdguard, which refuses a truncated message.
            #[cfg(target_os = "linux")]
            let (bytes, count, truncated) = {
                let message = agent_bridle_fdguard::receive_message(child.as_fd(), &mut marker)
                    .expect("receiver must see every fd");
                (message.len, message.rights.len(), false)
            };
            #[cfg(target_os = "macos")]
            let (bytes, count, truncated) = {
                let mut space = [MaybeUninit::uninit(); RECEIVE_CONTROL_SPACE];
                let mut ancillary = RecvAncillaryBuffer::new(&mut space);
                let received = rustix::net::recvmsg(
                    &child,
                    &mut [IoSliceMut::new(&mut marker)],
                    &mut ancillary,
                    RecvFlags::empty(),
                )
                .unwrap();
                let mut count = 0;
                for item in ancillary.drain() {
                    if let RecvAncillaryMessage::ScmRights(fds) = item {
                        count += fds.count(); // Each OwnedFd is dropped, including on failure.
                    }
                }
                let truncated = received.flags.contains(ReturnFlags::CTRUNC);
                (received.bytes, count, truncated)
            };
            let complete = bytes == MARKER.len() && marker == MARKER;
            eprintln!(
                "{case}: sent={MAX_TRANSFER_FDS}; received={count}; \
                 ctrunc={truncated}; marker_complete={complete}"
            );
            assert!(!truncated, "receiver must see every fd");
            assert_eq!(count, MAX_TRANSFER_FDS);
            assert!(complete);
        });
    }

    #[test]
    fn split_marker_is_completed_without_losing_the_endpoint() {
        let (parent, child) = UnixStream::pair().unwrap();
        let (endpoint, mut peer) = UnixStream::pair().unwrap();
        send_raw(&parent, &[endpoint.as_fd()], &MARKER[..3]);
        (&parent).write_all(&MARKER[3..]).unwrap();
        let mut received = receive_control_endpoint(&child).unwrap();
        received.write_all(b"x").unwrap();
        let mut byte = [0];
        peer.read_exact(&mut byte).unwrap();
        assert_eq!(byte, *b"x");
    }

    #[test]
    fn wrong_socket_type_family_and_disconnected_stream_are_refused() {
        use rustix::net::{socket, AddressFamily, SocketType};
        for (family, kind) in [
            (AddressFamily::UNIX, SocketType::DGRAM),
            (AddressFamily::INET, SocketType::STREAM),
            (AddressFamily::UNIX, SocketType::STREAM),
        ] {
            let (parent, child) = UnixStream::pair().unwrap();
            let endpoint = socket(family, kind, None).unwrap();
            rustix::io::fcntl_setfd(&endpoint, rustix::io::FdFlags::CLOEXEC).unwrap();
            send_raw(&parent, &[endpoint.as_fd()], &MARKER);
            assert!(receive_control_endpoint(&child).is_err());
            assert!(
                rustix::io::fcntl_getfd(&endpoint).is_ok(),
                "sender retains ownership"
            );
        }
        // A connected datagram socket has a peer, so only the type check
        // refuses it.
        let (parent, child) = UnixStream::pair().unwrap();
        let (datagram, _peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
        send_raw(&parent, &[datagram.as_fd()], &MARKER);
        let error = receive_control_endpoint(&child).unwrap_err();
        assert!(error.to_string().contains("Unix stream socket"), "{error}");
    }

    /// An endpoint sent from outside the receiver's PID namespace, as a
    /// supervisor sends one to a worker in a PID namespace of its own. With
    /// `SO_PASSCRED` on, the kernel names that sender as pid 0, which rustix's
    /// `UCred` cannot hold (rustix#1698); the receipt reads it raw and accepts
    /// the endpoint. The receiver is this test, re-executed by `unshare -Urp
    /// --fork` in a new user and PID namespace. A host that restricts
    /// unprivileged user namespaces skips, unless `BRIDLE_REQUIRE_USERNS` is
    /// set, which fails instead.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_endpoint_from_outside_the_pid_namespace_is_received() {
        const RECEIVER: &str = "BRIDLE_NAMESPACED_ENDPOINT_RECEIVER";
        if std::env::var_os(RECEIVER).is_some() {
            // Inside the namespace: stdin is the receiving end, SO_PASSCRED on.
            let channel = UnixStream::from(std::io::stdin().as_fd().try_clone_to_owned().unwrap());
            let mut marker = [0; MARKER.len()];
            let message =
                agent_bridle_fdguard::receive_message(channel.as_fd(), &mut marker).unwrap();
            assert_eq!(
                message.credentials.map(|(pid, _)| pid),
                Some(0),
                "{message:?}"
            );
            receive_control_endpoint(&channel).unwrap();
            return;
        }
        let probe = std::process::Command::new("unshare")
            .args(["-Urp", "--fork", "true"])
            .output();
        if !probe.as_ref().is_ok_and(|probe| probe.status.success()) {
            assert!(
                std::env::var_os("BRIDLE_REQUIRE_USERNS").is_none(),
                "BRIDLE_REQUIRE_USERNS is set, but `unshare -Urp` failed: {probe:?}"
            );
            eprintln!("skipping: `unshare -Urp` failed here: {probe:?}");
            return;
        }
        let (parent, child) = UnixStream::pair().unwrap();
        rustix::net::sockopt::set_socket_passcred(&child, true).unwrap();
        let (endpoint, _peer) = UnixStream::pair().unwrap();
        // One transfer for the raw receipt, one for the endpoint receipt.
        send_control_endpoint(&parent, &endpoint).unwrap();
        send_control_endpoint(&parent, &endpoint).unwrap();
        let output = std::process::Command::new("unshare")
            .args(["-Urp", "--fork"])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "delegated_control::tests::an_endpoint_from_outside_the_pid_namespace_is_received",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(RECEIVER, "1")
            .stdin(std::process::Stdio::from(std::os::fd::OwnedFd::from(child)))
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("test result: ok. 1 passed;"),
            "the namespaced receiver failed or did not run:\n{stdout}{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
