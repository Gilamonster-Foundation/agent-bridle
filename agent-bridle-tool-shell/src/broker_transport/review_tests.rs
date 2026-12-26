use super::*;
use std::io::{ErrorKind, IoSlice};
use std::os::fd::{AsFd, AsRawFd};

fn control() -> BrokerControl {
    BrokerControl {
        cancelled: Default::default(),
        deadline: Instant::now() + Duration::from_secs(5),
    }
}

fn attach_right(stream: &UnixStream, bytes: &[u8]) {
    use nix::sys::socket::{sendmsg, ControlMessage, MsgFlags};
    let harmless = std::fs::File::open("/dev/null").unwrap();
    let n = sendmsg::<()>(
        stream.as_raw_fd(),
        &[IoSlice::new(bytes)],
        &[ControlMessage::ScmRights(&[harmless.as_raw_fd()])],
        MsgFlags::empty(),
        None,
    )
    .unwrap();
    assert_eq!(n, bytes.len());
}

fn server_hello(stream: &mut UnixStream, attach: bool) {
    let mut hello = Vec::from(*HELLO);
    hello.extend_from_slice(&std::process::id().to_le_bytes());
    hello.extend_from_slice(&[7; 32]);
    if attach {
        attach_right(stream, &hello);
    } else {
        stream.write_all(&hello).unwrap();
    }
}

#[cfg(target_os = "linux")]
fn with_pinned_reader(payload: &[u8], inspect: impl FnOnce(&mut ControlSocket<'_>)) {
    let (mut sender, receiver) = UnixStream::pair().unwrap();
    crate::private_control::prepare_broker_receiver(&receiver).unwrap();
    server_hello(&mut sender, false);
    sender.write_all(payload).unwrap();
    drop(sender);

    let mut reader = ControlSocket::new(&receiver);
    let mut hello = [0; 44];
    let pid = crate::private_control::read_broker_peer(&mut reader, &mut hello).unwrap();
    assert_eq!(pid, std::process::id());
    assert_eq!(&hello[..8], HELLO);
    inspect(&mut reader);
}

/// Linux may attach PID zero at EOF after valid data from the pinned writer.
#[cfg(target_os = "linux")]
#[test]
fn pinned_reader_accepts_orderly_eof() {
    with_pinned_reader(b"reply", |reader| {
        let mut bytes = Vec::new();
        let count = reader.read_to_end(&mut bytes);
        assert!(matches!(count, Ok(5)), "{count:?}");
        assert_eq!(bytes, b"reply");
    });
}

/// An incomplete body through the authenticated reader must retain its EOF kind.
#[cfg(target_os = "linux")]
#[test]
fn pinned_reader_reports_truncated_frame() {
    with_pinned_reader(&[2, 0, 0, 0, 42], |reader| {
        let error = read_frame(reader).err().expect("truncated body accepted");
        assert!(
            matches!(&error, ToolError::Exec(e) if e.kind() == ErrorKind::UnexpectedEof),
            "{error}"
        );
        assert!(error.to_string().contains("read frame body"), "{error}");
    });
}

#[test]
fn client_refuses_rights_at_hello_and_linked_reply() {
    for at_hello in [true, false] {
        let (host, client) = UnixStream::pair().unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let mut rpc = receive_control_endpoint(&host).unwrap();
                rpc.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                server_hello(&mut rpc, at_hello);
                if !at_hello {
                    let mut pid = [0; 4];
                    rpc.read_exact(&mut pid).unwrap();
                    let request = read_request(&mut rpc, &[7; 32]).unwrap();
                    #[cfg(target_os = "macos")]
                    {
                        let inbox = agent_bridle_fdguard::mach_receipt::Inbox::new().unwrap();
                        rpc.write_all(&inbox.locator()).unwrap();
                        let (id, sender) = inbox.receive(5000).unwrap().unwrap();
                        assert_eq!(id.as_slice(), request.id.to_bytes());
                        assert!(sender.matches(std::process::id()));
                    }
                    let reply =
                        make_frame(vec![], vec![7; 32], [request.id].into(), None, false).unwrap();
                    let mut wire = vec![];
                    write_frame(&mut wire, &reply).unwrap();
                    attach_right(&rpc, &wire);
                }
            });
            let error = BrokerClient::new(client)
                .request(b"request")
                .unwrap_err()
                .to_string();
            assert!(error.contains("descriptor"), "{error}");
            assert!(
                error.contains(if at_hello {
                    "handshake"
                } else {
                    "read frame length"
                }),
                "{error}"
            );
        });
    }
}

#[test]
fn client_limit_precedes_rpc_socket_allocation() {
    for (size, should_open) in [(524_288, true), (524_289, false)] {
        let mut opened = false;
        let error = create_rpc_pair(size, || {
            opened = true;
            Err(ErrorKind::Unsupported.into())
        })
        .unwrap_err();
        assert_eq!(opened, should_open, "{error}");
        if should_open {
            assert!(matches!(error, ToolError::Exec(e) if e.kind() == ErrorKind::Unsupported));
        } else {
            assert!(matches!(error, ToolError::Denied { .. }));
        }
    }
}

#[test]
fn client_preflights_literal_payload_limit_before_delegating() {
    let (host, client) = UnixStream::pair().unwrap();
    let mut broker = BrokerClient::new(client);
    let error = broker.request(&vec![0; 524_289]).unwrap_err().to_string();
    assert!(error.contains("bounded payload budget"), "{error}");
    host.set_nonblocking(true).unwrap();
    assert!(
        matches!(receive_control_endpoint(&host), Err(ToolError::Exec(e)) if e.kind() == ErrorKind::WouldBlock)
    );
    host.set_nonblocking(false).unwrap();
    // A boundary-sized payload proceeds to delegation. Shut the peer down
    // first: a concurrent test's fork can hold a copy of `host` until it execs.
    host.shutdown(std::net::Shutdown::Both).unwrap();
    drop(host);
    let error = broker.request(&vec![0; 524_288]).unwrap_err().to_string();
    assert!(error.contains("send RPC endpoint"), "{error}");
}

#[test]
fn delegation_backpressure_consumes_the_exchange_budget() {
    let (mut client, _undrained) = UnixStream::pair().unwrap();
    client.set_nonblocking(true).unwrap();
    for bytes in [&[0; 4096][..], &[0][..]] {
        loop {
            match client.write(bytes) {
                Ok(0) => panic!("socket write made no progress"),
                Ok(_) => continue,
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) => panic!("could not fill delegation socket: {e}"),
            }
        }
    }
    // Exercise the public blocking-socket case. The fixture's own timeout
    // bounds regressions that fall back to a blocking send on this socket.
    client.set_nonblocking(false).unwrap();
    client
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let shared = client.try_clone().unwrap();
    let original_timeout = shared.write_timeout().unwrap();
    let original_flags = nix::fcntl::fcntl(&shared, nix::fcntl::FcntlArg::F_GETFL).unwrap();
    let error = BrokerClient::new(client)
        .request_inner(&[], Duration::from_millis(10))
        .err()
        .unwrap()
        .to_string();
    assert!(
        error.contains("send RPC endpoint") && error.contains("timed out"),
        "{error}"
    );
    assert_eq!(shared.write_timeout().unwrap(), original_timeout);
    assert_eq!(
        nix::fcntl::fcntl(&shared, nix::fcntl::FcntlArg::F_GETFL).unwrap(),
        original_flags
    );
}

#[cfg(target_os = "linux")]
#[test]
fn image_comparison_stats_both_live_proc_links() {
    let mut paths = Vec::new();
    check_running_image(17, |path| {
        paths.push(path.to_owned());
        std::fs::metadata("Cargo.toml")
    })
    .unwrap();
    assert_eq!(
        paths,
        [
            PathBuf::from("/proc/self/exe"),
            PathBuf::from("/proc/17/exe")
        ]
    );
    let mismatch = check_running_image(17, |path| {
        std::fs::metadata(if path == std::path::Path::new("/proc/self/exe") {
            "Cargo.toml"
        } else {
            "README.md"
        })
    });
    assert!(matches!(mismatch, Err(ToolError::Denied { .. })));
}

#[cfg(target_os = "linux")]
#[test]
fn live_pidfd_reaches_the_callback() {
    let (host, client) = UnixStream::pair().unwrap();
    std::thread::scope(|scope| {
        let server = scope.spawn(|| {
            let rpc = receive_control_endpoint(&host).unwrap();
            serve_request(
                rpc,
                &control(),
                Some(std::process::id()),
                |_, bytes, handle, _| {
                    assert_eq!(bytes, b"pidfd");
                    assert_eq!(
                        agent_bridle_core::process_handle_pid(handle.unwrap().as_fd())?,
                        std::process::id()
                    );
                    Ok(RpcReply {
                        payload: vec![1],
                        endpoint: None,
                    })
                },
            )
        });
        let pidfd = rustix::process::pidfd_open(
            rustix::process::getpid(),
            rustix::process::PidfdFlags::empty(),
        )
        .unwrap();
        let reply = BrokerClient::new(client).request_with_process(
            b"pidfd",
            Duration::from_secs(5),
            Some(pidfd.as_fd()),
        );
        server.join().unwrap().unwrap();
        assert_eq!(reply.unwrap().payload, [1]);
    });
}

#[cfg(target_os = "linux")]
#[test]
fn announced_missing_or_invalid_pidfd_refused_before_callback() {
    for missing in [true, false] {
        let (mut client, server) = UnixStream::pair().unwrap();
        std::thread::scope(|scope| {
            let served = scope.spawn(|| {
                serve_request(
                    server,
                    &control(),
                    Some(std::process::id()),
                    |_, _, _, _| panic!("invalid handle reached callback"),
                )
            });
            let mut hello = [0; 44];
            client.read_exact(&mut hello).unwrap();
            client.write_all(&std::process::id().to_le_bytes()).unwrap();
            let frame =
                make_frame(vec![], hello[12..].to_vec(), BTreeSet::new(), None, true).unwrap();
            write_frame(&mut client, &frame).unwrap();
            if !missing {
                let file = std::fs::File::open("/dev/null").unwrap();
                agent_bridle_core::send_descriptor(&client, file.as_fd()).unwrap();
            }
            client.shutdown(std::net::Shutdown::Write).unwrap();
            let error = served.join().unwrap().unwrap_err().to_string();
            assert!(
                error.contains(if missing { "endpoint" } else { "pidfd" }),
                "{error}"
            );
        });
    }
}

#[cfg(target_os = "linux")]
#[test]
fn server_refuses_rights_on_endpoint_receipt() {
    let (mut client, server) = UnixStream::pair().unwrap();
    std::thread::scope(|scope| {
        let served = scope.spawn(|| {
            serve_request(
                server,
                &control(),
                Some(std::process::id()),
                |_, _, _, _| {
                    Ok(RpcReply {
                        payload: vec![],
                        endpoint: Some(UnixStream::pair()?.0),
                    })
                },
            )
        });
        let mut hello = [0; 44];
        client.read_exact(&mut hello).unwrap();
        client.write_all(&std::process::id().to_le_bytes()).unwrap();
        let req = make_frame(vec![], hello[12..].to_vec(), BTreeSet::new(), None, false).unwrap();
        write_frame(&mut client, &req).unwrap();
        read_frame(&mut client).unwrap();
        let _endpoint = receive_control_endpoint(&client).unwrap();
        attach_right(&client, &[1]);
        let error = served.join().unwrap().unwrap_err().to_string();
        assert!(
            error.contains("acknowledgment") && error.contains("descriptor"),
            "{error}"
        );
    });
}

#[cfg(target_os = "macos")]
#[test]
fn a_different_request_id_cannot_authorize_a_waiting_callback() {
    use agent_bridle_fdguard::mach_receipt;
    let receipts = Receipts::new(mach_receipt::Inbox::new().unwrap()).unwrap();
    for expected in [None, Some(std::process::id())] {
        let (mut client, server) = UnixStream::pair().unwrap();
        let mut control = control();
        if expected.is_some() {
            control.deadline = Instant::now() + Duration::from_secs(1);
        }
        std::thread::scope(|scope| {
            let served = scope.spawn(|| {
                serve_request(server, &control, &receipts, expected, |_, _, _, _| {
                    panic!("unattributed callback")
                })
            });
            let mut hello = [0; 44];
            client.read_exact(&mut hello).unwrap();
            client.write_all(&std::process::id().to_le_bytes()).unwrap();
            let frame = |body| {
                make_frame(
                    vec![body],
                    hello[12..].to_vec(),
                    BTreeSet::new(),
                    None,
                    false,
                )
                .unwrap()
            };
            write_frame(&mut client, &frame(1)).unwrap();
            let mut locator = [0; 16];
            client.read_exact(&mut locator).unwrap();
            let other = frame(2).id.to_bytes().try_into().unwrap();
            mach_receipt::send(&locator, other, Duration::from_secs(1)).unwrap();
            if expected.is_none() {
                control
                    .cancelled
                    .store(true, std::sync::atomic::Ordering::Release);
            }
            let error = served.join().unwrap().unwrap_err().to_string();
            assert!(
                error.contains("budget exhausted") || error.contains("TimedOut"),
                "{error}"
            );
        });
    }
}

#[cfg(target_os = "macos")]
#[test]
fn client_refuses_process_handle_before_delegation() {
    let (host, client) = UnixStream::pair().unwrap();
    let handle = std::fs::File::open("/dev/null").unwrap();
    let error = BrokerClient::new(client)
        .request_with_process(&[], Duration::from_secs(1), Some(handle.as_fd()))
        .err()
        .unwrap();
    assert!(
        error
            .to_string()
            .contains("process handle delegation is unavailable"),
        "{error}"
    );
    // The client dropped the only sender. A queued marker would return an endpoint.
    assert!(receive_control_endpoint(&host).is_err());
}
