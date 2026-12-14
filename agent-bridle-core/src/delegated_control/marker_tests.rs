use super::*;
use std::cell::Cell;
use std::io::{ErrorKind, Read};
use std::time::{Duration, Instant};

/// Leave no room for a marker. Count the filler so the receiver can drain
/// exactly those bytes without consuming a subsequently transferred right.
fn full_stream() -> (UnixStream, UnixStream, usize) {
    let (mut sender, receiver) = UnixStream::pair().unwrap();
    sender.set_nonblocking(true).unwrap();
    let mut queued = 0;
    for bytes in [&[0; 4096][..], &[0][..]] {
        loop {
            match sender.write(bytes) {
                Ok(0) => panic!("socket write made no progress"),
                Ok(n) => queued += n,
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) => panic!("could not fill marker socket: {e}"),
            }
        }
    }
    assert!(queued > 0);
    sender.set_nonblocking(false).unwrap();
    receiver.set_nonblocking(true).unwrap();
    (sender, receiver, queued)
}

/// Cancellation after a real blocked send must precede the retry's handoff.
#[cfg(target_os = "linux")]
#[test]
fn cancelled_reply_retry_leaves_no_endpoint() {
    let (sender, mut receiver, queued) = full_stream();
    let (endpoint, _peer) = UnixStream::pair().unwrap();
    let mut channel = ControlSocket::until(&sender, Instant::now() + Duration::from_secs(5));
    let cancelled = Cell::new(false);
    let result = channel.send_marker_at(
        || {
            if cancelled.get() {
                return Err(io::Error::other("invocation cancelled"));
            }
            Ok(())
        },
        |socket, flags| {
            let sent = send_marker(socket, endpoint.as_fd(), flags);
            if !cancelled.get() {
                assert!(
                    matches!(&sent, Err(e) if e.kind() == ErrorKind::WouldBlock),
                    "{sent:?}"
                );
                cancelled.set(true);
                receiver.read_exact(&mut vec![0; queued]).unwrap();
            }
            sent
        },
        Instant::now,
    );
    let received = receive_control_endpoint(&receiver);
    assert!(
        matches!(&received, Err(ToolError::Exec(e)) if e.kind() == ErrorKind::WouldBlock),
        "cancelled reply handed off its endpoint: {received:?}"
    );
    assert!(cancelled.get());
    assert!(matches!(result, Err(e) if e.to_string() == "invocation cancelled"));
}

/// Drain only on the second attempt, when the first marker send has returned.
#[cfg(target_os = "macos")]
#[test]
fn bounded_marker_succeeds_after_peer_drains() {
    let (sender, receiver, queued) = full_stream();
    let (endpoint, mut peer) = UnixStream::pair().unwrap();
    let mut channel = ControlSocket::until(&sender, Instant::now() + Duration::from_secs(5));
    let attempts = Cell::new(0);
    channel
        .send_descriptor_if(endpoint.as_fd(), || {
            attempts.set(attempts.get() + 1);
            if attempts.get() == 2 {
                (&receiver).read_exact(&mut vec![0; queued])?;
            }
            Ok(())
        })
        .unwrap();
    assert!(attempts.get() >= 2);
    let mut received = receive_control_endpoint(&receiver).unwrap();
    peer.write_all(b"x").unwrap();
    received.set_nonblocking(true).unwrap();
    let mut byte = [0];
    received.read_exact(&mut byte).unwrap();
    assert_eq!(byte, *b"x");
}

/// A configured send buffer smaller than the rights header cannot recover by draining.
#[cfg(target_os = "macos")]
#[test]
fn bounded_marker_refuses_permanently_small_buffer() {
    let (sender, _receiver) = UnixStream::pair().unwrap();
    rustix::net::sockopt::set_socket_send_buffer_size(&sender, 1).unwrap();
    let (endpoint, _peer) = UnixStream::pair().unwrap();
    let mut channel = ControlSocket::until(&sender, Instant::now() + Duration::from_secs(5));
    let attempts = Cell::new(0);
    let result = channel.send_descriptor_if(endpoint.as_fd(), || {
        attempts.set(attempts.get() + 1);
        Ok(())
    });
    assert!(matches!(result, Err(ToolError::Exec(e))
        if e.raw_os_error() == Some(rustix::io::Errno::MSGSIZE.raw_os_error())));
    assert_eq!(attempts.get(), 1);
}

/// A successful caller check can consume the last instant before submission.
#[test]
fn marker_callback_expiry_prevents_submission() {
    let (sender, _peer) = UnixStream::pair().unwrap();
    let start = Instant::now();
    let deadline = start + Duration::from_secs(30);
    let clock = Cell::new(start);
    let submissions = Cell::new(0);
    let mut channel = ControlSocket::until(&sender, deadline);
    let result = channel.send_marker_at(
        || {
            assert!(clock.get() < deadline);
            clock.set(deadline);
            Ok(())
        },
        |_, _| {
            submissions.set(submissions.get() + 1);
            Ok(MARKER.len())
        },
        || clock.get(),
    );
    assert_eq!(clock.get(), deadline);
    assert_eq!(
        submissions.get(),
        0,
        "marker submitted after callback expiry"
    );
    assert_eq!(result.unwrap_err().kind(), ErrorKind::TimedOut);
}
