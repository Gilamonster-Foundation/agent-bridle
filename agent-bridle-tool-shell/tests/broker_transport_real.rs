//! Real sockets ground the injected endpoint-lifetime tests: a missing hello
//! reaches the read timeout, and both backends complete authenticated exchanges.
//! Run explicitly with `--broker-transport-real`; cases execute sequentially.

// Keep the production module hierarchy so the codec and transport resolve
// their own test submodules when Cargo sets cfg(test) on this binary.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "../src"]
#[allow(
    dead_code,
    unused_imports,
    reason = "harnessless target uses only the private RPC path and omits unit tests"
)]
mod shell {
    pub(super) mod broker_codec;
    pub(super) mod broker_transport;
    pub(super) mod command_broker;
    pub(super) mod private_control;

    #[cfg(target_os = "macos")]
    pub(super) fn write_request(
        socket: &mut std::os::unix::net::UnixStream,
        challenge: &[u8],
    ) -> Vec<u8> {
        let request =
            broker_codec::make_frame(vec![], challenge.to_vec(), Default::default(), None, false)
                .unwrap();
        broker_codec::write_frame(socket, &request).unwrap();
        request.id.to_bytes()
    }
}
#[cfg(any(target_os = "linux", target_os = "macos"))]
use shell::{broker_codec, broker_transport, command_broker, private_control};

fn main() {
    #[cfg(target_os = "macos")]
    if let Some(code) = agent_bridle_tool_shell::maybe_dispatch() {
        std::process::exit(code);
    }
    #[cfg(target_os = "macos")]
    if std::env::args().nth(1).as_deref() == Some("--receipt-child") {
        receipt_child();
        return;
    }
    if std::env::args().any(|arg| arg == "--list") {
        if std::env::args().any(|arg| arg == "--ignored") {
            println!("broker_transport_real: test");
        }
        return;
    }
    if !std::env::args().any(|arg| arg == "--broker-transport-real" || arg == "--ignored") {
        eprintln!("broker_transport_real requires --broker-transport-real (real sockets)");
        return;
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    server_died_before_hello();
    #[cfg(target_os = "macos")]
    shared_socket_cannot_delegate_sender_identity();
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    broker_handshakes();
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    panic!("broker transport requires Linux or macOS");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn server_died_before_hello() {
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};

    use agent_bridle_core::receive_control_endpoint;
    use broker_transport::BrokerClient;

    // Grounds transferred_endpoint_closes_on_every_hello_failure: retaining
    // the sent end masks EOF when the receiver dies before writing its hello.
    let (sender, receiver) = UnixStream::pair().unwrap();
    receiver
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    std::thread::scope(|scope| {
        let server = scope.spawn(move || {
            drop(receive_control_endpoint(&receiver).unwrap());
            Instant::now()
        });
        let start = Instant::now();
        let budget = Duration::from_secs(1);
        let error = BrokerClient::new(sender)
            .request_inner(b"abandoned", budget)
            .err()
            .expect("missing hello must time out");
        let dropped_at = server.join().unwrap();
        assert!(
            dropped_at < start + budget,
            "inconclusive: receiver kept its copy past the deadline"
        );
        let message = error.to_string();
        assert!(message.contains("read peer handshake"), "{message}");
        assert!(message.contains("kind=TimedOut"), "{message}");
        println!("server_died_before_hello: finite read timeout, no EOF ... ok");
    });
}

#[cfg(target_os = "macos")]
fn receipts() -> broker_transport::Receipts {
    let inbox = agent_bridle_fdguard::mach_receipt::Inbox::new().unwrap();
    broker_transport::Receipts::new(inbox).unwrap()
}

/// Ground the sender check with a second, live copy of this executable. The
/// socket's owner starts a valid handshake. Its child holds the same socket,
/// writes the request and sends the correct ID. Only the kernel's receipt
/// distinguishes the child from the owner after the handshake.
#[cfg(target_os = "macos")]
fn shared_socket_cannot_delegate_sender_identity() {
    use std::io::Write;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let receipts = receipts();
    for expected in [Some(std::process::id()), None] {
        let (mut client, server) = UnixStream::pair().unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let control = command_broker::BrokerControl {
            cancelled: Default::default(),
            deadline: Instant::now() + Duration::from_secs(10),
        };
        std::thread::scope(|scope| {
            let served = scope.spawn(|| {
                broker_transport::serve_request(
                    server,
                    &control,
                    &receipts,
                    expected,
                    |_, _, _, _| panic!("a different process authorized a callback"),
                )
            });
            client.write_all(&std::process::id().to_le_bytes()).unwrap();
            let mut command = Command::new(std::env::current_exe().unwrap());
            command
                .arg("--receipt-child")
                .stdin(Stdio::from(OwnedFd::from(client.try_clone().unwrap())));
            agent_bridle_fdguard::deny_inherited_fds(&mut command);
            let mut child = command.spawn().unwrap();
            let error = served.join().unwrap().unwrap_err().to_string();
            assert!(child.wait().unwrap().success());
            assert!(error.contains("broker receipt sender mismatch"), "{error}");
        });
    }
    println!("shared_socket_cannot_delegate_sender_identity ... ok");
}

#[cfg(target_os = "macos")]
fn receipt_child() {
    use std::io::Read;
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixStream;

    let mut socket = UnixStream::from(std::io::stdin().as_fd().try_clone_to_owned().unwrap());
    let mut hello = [0; 44];
    socket.read_exact(&mut hello).unwrap();
    let id = shell::write_request(&mut socket, &hello[12..]);
    let mut locator = [0; 16];
    socket.read_exact(&mut locator).unwrap();
    agent_bridle_fdguard::mach_receipt::send(
        &locator,
        id.try_into().unwrap(),
        std::time::Duration::from_secs(2),
    )
    .unwrap();
    // Stay alive until the server has ruled on the sender.
    assert_eq!(socket.read(&mut [0]).unwrap(), 0);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn broker_handshakes() {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use agent_bridle_core::receive_control_endpoint;
    use broker_transport::{BrokerClient, RpcReply};
    use command_broker::BrokerControl;

    // Exercise the full RPC, including receipt and use of the reply endpoint.
    let iterations: usize = std::env::args()
        .find_map(|arg| {
            arg.strip_prefix("--iterations=")
                .map(|n| n.parse().unwrap())
        })
        .unwrap_or(300_000);
    assert!(iterations > 0);
    let (sender, receiver) = UnixStream::pair().unwrap();
    receiver
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    std::thread::scope(|scope| {
        let server = scope.spawn(move || {
            #[cfg(target_os = "macos")]
            let receipts = receipts();
            for _ in 0..iterations {
                std::thread::yield_now();
                let stream = receive_control_endpoint(&receiver).unwrap();
                let control = BrokerControl {
                    cancelled: Arc::new(AtomicBool::new(false)),
                    deadline: Instant::now() + Duration::from_secs(30),
                };
                let (mut peer, endpoint) = UnixStream::pair().unwrap();
                peer.set_read_timeout(Some(Duration::from_secs(30)))
                    .unwrap();
                broker_transport::serve_request(
                    stream,
                    &control,
                    #[cfg(target_os = "macos")]
                    &receipts,
                    Some(std::process::id()),
                    |_, payload, process, _| {
                        assert!(process.is_none());
                        assert_eq!(payload, b"request");
                        Ok(RpcReply {
                            payload: b"reply".to_vec(),
                            endpoint: Some(endpoint),
                        })
                    },
                )
                .unwrap();
                let mut receipt = [0];
                peer.read_exact(&mut receipt).unwrap();
                assert_eq!(receipt, [7]);
            }
        });
        let client = BrokerClient::new(sender);
        for iteration in 0..iterations {
            let reply = client
                .request_inner(b"request", Duration::from_secs(30))
                .unwrap_or_else(|error| panic!("handshake {iteration}: {error}"));
            assert_eq!(reply.payload, b"reply");
            reply.endpoint.unwrap().write_all(&[7]).unwrap();
        }
        server.join().unwrap();
    });
    println!(
        "broker_handshakes os={} iterations={iterations} ENOTCONN=0 other_errors=0",
        std::env::consts::OS
    );
}
