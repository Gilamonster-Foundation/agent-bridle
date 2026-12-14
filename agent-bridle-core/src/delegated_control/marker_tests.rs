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
    #[cfg(target_os = "macos")]
    SAMPLE_OBSERVED.set(false);
    let result = channel.send_marker_at(
        || {
            #[cfg(target_os = "macos")]
            if !SAMPLE_OBSERVED.get() {
                return Ok(());
            }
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

#[cfg(target_os = "macos")]
fn drain_marker(sender: &UnixStream, receiver: &UnixStream) -> (Vec<u8>, usize) {
    sender.shutdown(std::net::Shutdown::Write).unwrap();
    let mut payload = Vec::new();
    let mut rights = 0;
    let mut bytes = [0; 512];
    loop {
        let fragment = receive_fragment(receiver, &mut bytes, true).unwrap();
        if fragment.count == 0 && fragment.rights.is_empty() {
            return (payload, rights);
        }
        rights += fragment.rights.len();
        payload.extend_from_slice(&bytes[..fragment.count]);
    }
}

/// A control-only buffer must leave the peer empty. An exact fit transfers once.
#[cfg(target_os = "macos")]
#[test]
fn bounded_marker_counts_rights_at_capacity_boundary() {
    let control = rustix::cmsg_aligned_space!(ScmRights(1));
    for size in [control, control + MARKER.len()] {
        let (sender, receiver) = UnixStream::pair().unwrap();
        sender.set_nonblocking(true).unwrap();
        rustix::net::sockopt::set_socket_send_buffer_size(&sender, size).unwrap();
        let (reader, _writer) = std::io::pipe().unwrap();
        let mut channel = ControlSocket::until(&sender, Instant::now() + Duration::from_secs(1));
        let result = channel.send_descriptor(reader.as_fd());
        let (bytes, rights) = drain_marker(&sender, &receiver);
        if size == control {
            assert_eq!((bytes.len(), rights), (0, 0));
            assert!(matches!(result, Err(ToolError::Exec(e))
                if e.raw_os_error() == Some(rustix::io::Errno::MSGSIZE.raw_os_error())));
        } else {
            result.unwrap();
            assert_eq!(bytes, MARKER);
            assert_eq!(rights, 1);
        }
    }
}

/// Growing SO_SNDBUF leaves the earlier low-water clamp in place.
#[cfg(target_os = "macos")]
#[test]
fn bounded_marker_refuses_unsafe_low_water_before_submission() {
    use rustix::net::sockopt::set_socket_send_buffer_size;

    let (sender, receiver) = UnixStream::pair().unwrap();
    set_socket_send_buffer_size(&sender, rustix::cmsg_aligned_space!(ScmRights(1))).unwrap();
    set_socket_send_buffer_size(&sender, 4096).unwrap();
    let mut channel = ControlSocket::until(&sender, Instant::now() + Duration::from_secs(1));
    let mut submissions = 0;
    let result = channel.send_marker_at(
        || Ok(()),
        |_, _| {
            submissions += 1;
            Ok(MARKER.len())
        },
        Instant::now,
    );
    assert_eq!(submissions, 0);
    assert_eq!(result.unwrap_err().kind(), ErrorKind::InvalidInput);
    assert_eq!(drain_marker(&sender, &receiver), (Vec::new(), 0));
}

/// A marker can fit after a small peer read while POLLOUT still stays clear.
#[cfg(target_os = "macos")]
#[test]
fn bounded_marker_completes_after_partial_drain_below_low_water() {
    use rustix::event::{poll, PollFd, PollFlags};

    let control = rustix::cmsg_aligned_space!(ScmRights(1));
    let (mut sender, receiver) = UnixStream::pair().unwrap();
    let capacity = 4096;
    rustix::net::sockopt::set_socket_send_buffer_size(&sender, capacity).unwrap();
    sender.set_nonblocking(true).unwrap();
    sender.write_all(&vec![0; capacity - control]).unwrap();
    let (reader, _writer) = std::io::pipe().unwrap();
    let mut channel = ControlSocket::until(&sender, Instant::now() + Duration::from_secs(2));
    let attempts = Cell::new(0);
    channel
        .send_descriptor_if(reader.as_fd(), || {
            attempts.set(attempts.get() + 1);
            if attempts.get() == 2 {
                let mut drained = [0; MARKER.len()];
                (&receiver).read_exact(&mut drained)?;
                assert_eq!(drained, [0; MARKER.len()]);
                let mut fds = [PollFd::new(&sender, PollFlags::OUT)];
                assert_eq!(
                    poll(&mut fds, Some(&Duration::ZERO.try_into().unwrap())).unwrap(),
                    0
                );
            }
            Ok(())
        })
        .unwrap();
    // Two samples, then the final cancellation check on admission.
    assert_eq!(attempts.get(), 3);
    let (bytes, rights) = drain_marker(&sender, &receiver);
    let mut expected = vec![0; capacity - control - MARKER.len()];
    expected.extend_from_slice(&MARKER);
    assert_eq!(bytes, expected);
    assert_eq!(rights, 1);
}

/// A stale capacity snapshot must never resubmit a possibly delivered right.
#[cfg(target_os = "macos")]
#[test]
fn bounded_marker_does_not_resubmit_on_ambiguous_error() {
    for kind in [ErrorKind::WouldBlock, ErrorKind::Interrupted] {
        let (sender, _receiver) = UnixStream::pair().unwrap();
        let mut channel = ControlSocket::until(&sender, Instant::now() + Duration::from_secs(1));
        let mut calls = 0;
        let result = channel.send_marker_at(
            || Ok(()),
            |_, _| {
                calls += 1;
                if calls == 1 {
                    Err(kind.into())
                } else {
                    Ok(MARKER.len())
                }
            },
            Instant::now,
        );
        assert_eq!(calls, 1, "{kind:?} resubmitted the descriptor");
        assert_eq!(result.unwrap_err().kind(), kind);
    }
}

#[cfg(target_os = "macos")]
std::thread_local! {
    pub(super) static SAMPLE_OBSERVED: Cell<bool> = const { Cell::new(false) };
}

/// Model cancellation while the socket information query is in progress.
/// The submission callback only counts calls and transfers no descriptor.
#[cfg(target_os = "macos")]
#[test]
fn cancellation_during_admission_precedes_submission() {
    let (sender, _peer) = UnixStream::pair().unwrap();
    let mut channel = ControlSocket::until(&sender, Instant::now() + Duration::from_secs(5));
    let calls = Cell::new(0);
    SAMPLE_OBSERVED.with(|cancelled| {
        cancelled.set(false);
        let result = channel.send_marker_at(
            || {
                if cancelled.get() {
                    return Err(std::io::Error::other("cancelled during admission"));
                }
                Ok(())
            },
            |_, _| {
                calls.set(calls.get() + 1);
                Ok(MARKER.len())
            },
            Instant::now,
        );
        assert!(cancelled.get(), "the native query must have run");
        assert_eq!(
            calls.get(),
            0,
            "submission preceded the cancellation recheck"
        );
        assert_eq!(
            result.unwrap_err().to_string(),
            "cancelled during admission"
        );
    });
}

/// A competing write leaves room for control and only a prefix of the marker.
/// Even on a blocking socket the single real sendmsg must refuse immediately.
#[cfg(target_os = "macos")]
#[test]
fn lost_capacity_refuses_blocking_marker_without_rights() {
    let (sender, receiver) = UnixStream::pair().unwrap();
    let mut alias = sender.try_clone().unwrap();
    let capacity = 4096;
    rustix::net::sockopt::set_socket_send_buffer_size(&sender, capacity).unwrap();
    // Bound even a regression that waits inside sendmsg. All aliases keep
    // the same blocking mode, send timeout and buffer settings throughout.
    sender
        .set_write_timeout(Some(Duration::from_secs(4)))
        .unwrap();
    let remaining = rustix::cmsg_aligned_space!(ScmRights(1)) + MARKER.len() - 1;
    let filler = vec![0; capacity - remaining];
    let (reader, _writer) = std::io::pipe().unwrap();
    let mut channel = ControlSocket::until(&sender, Instant::now() + Duration::from_secs(1));
    let mut submissions = 0;
    let start = Instant::now();
    let result = channel.send_marker_at(
        || Ok(()),
        |socket, flags| {
            if submissions == 0 {
                alias.write_all(&filler)?;
            }
            submissions += 1;
            send_marker(socket, reader.as_fd(), flags)
        },
        Instant::now,
    );
    let elapsed = start.elapsed();
    let (bytes, rights) = drain_marker(&sender, &receiver);
    assert_eq!(submissions, 1);
    assert_eq!(rights, 0, "lost capacity transferred a descriptor");
    assert_eq!(bytes.len(), filler.len(), "unexpected marker bytes");
    assert_eq!(bytes, filler);
    assert_eq!(result.unwrap_err().kind(), ErrorKind::WouldBlock);
    assert!(elapsed < Duration::from_secs(1), "send waited {elapsed:?}");
}
