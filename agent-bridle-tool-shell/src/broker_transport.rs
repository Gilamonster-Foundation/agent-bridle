//! One bounded, authenticated, content-addressed RPC per fresh socket.
//!
//! An inherited endpoint accepts a fresh RPC socket for each exchange. The
//! server challenge is a freshness locator; MerkleNode content IDs identify the
//! actual request/reply, and replies commit to the exact request ID.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

#[cfg(test)]
use agent_bridle_core::receive_control_endpoint;
#[cfg(all(test, target_os = "linux"))]
use agent_bridle_core::send_control_endpoint;
use agent_bridle_core::{ControlSocket, ToolError, ToolResult};

use crate::broker_codec::{
    broker_io, make_frame, read_frame, read_request, verify_frame, write_frame, MAX_PAYLOAD,
};
use crate::command_broker::{BrokerControl, BrokerPeer, BrokerProcess};

#[cfg(target_os = "macos")]
mod receipts;
#[cfg(target_os = "macos")]
pub(crate) use receipts::Receipts;

const HELLO: &[u8; 8] = b"ABBR-H1\0";

pub(crate) struct RpcReply {
    pub payload: Vec<u8>,
    pub endpoint: Option<UnixStream>,
}

/// A client for one explicitly delegated, invocation-scoped helper endpoint.
///
/// The descriptor is duplicated safely and is never authority by its number or
/// by a message kind. The trusted launcher's endpoint selects the server.
/// A zero Linux server credential PID in a nested namespace indicates that
/// the server has no locally visible PID. It supplies no ancestry evidence.
/// The host callback must apply its domain policy to the request.
pub struct BrokerClient {
    endpoint: UnixStream,
}

impl BrokerClient {
    /// Duplicate an explicitly delegated endpoint without opening `/dev/fd` or
    /// taking ownership of the caller's descriptor. The duplicate is CLOEXEC.
    /// A helper spawning other commands must apply the ordinary ambient-fd guard
    /// so its original inherited endpoint is not delegated onward accidentally.
    /// On macOS, keep the send buffer size and send low-water mark stable on
    /// every alias during a request. The kernel uses those settings to refuse
    /// a partial marker if another writer consumes the sampled capacity.
    pub fn from_delegated_fd(fd: RawFd) -> ToolResult<Self> {
        Ok(Self {
            endpoint: agent_bridle_fdguard::duplicate_control_socket(fd)?,
        })
    }

    pub(crate) fn new(endpoint: UnixStream) -> Self {
        Self { endpoint }
    }

    /// Send bounded opaque request bytes and verify the exact linked response.
    /// Each call uses a fresh socket and challenge; no successful reply can be
    /// replayed into a later request. This does not request additional grants.
    pub fn request(&mut self, payload: &[u8]) -> ToolResult<Vec<u8>> {
        let reply = self.request_inner(payload, Duration::from_secs(30))?;
        if reply.endpoint.is_some() {
            return Err(ToolError::denied(
                "helper reply unexpectedly delegated a descriptor",
            ));
        }
        Ok(reply.payload)
    }

    pub(crate) fn request_inner(&self, payload: &[u8], timeout: Duration) -> ToolResult<RpcReply> {
        self.request_with_process(payload, timeout, None)
    }

    pub(crate) fn request_with_process(
        &self,
        payload: &[u8],
        timeout: Duration,
        process: Option<BorrowedFd<'_>>,
    ) -> ToolResult<RpcReply> {
        let start = Instant::now();
        #[cfg(target_os = "macos")]
        if process.is_some() {
            return Err(ToolError::denied(
                "process handle delegation is unavailable on this platform",
            ));
        }
        let (local, remote) = create_rpc_pair(payload.len(), UnixStream::pair)?;
        let deadline = start
            .checked_add(timeout)
            .ok_or_else(|| ToolError::denied("broker timeout exceeds the monotonic clock range"))?;
        let mut rpc = ControlSocket::until(&local, deadline);
        crate::private_control::prepare_broker_receiver(&local)?;
        ControlSocket::until(&self.endpoint, deadline)
            .send_descriptor(remote.as_fd())
            .map_err(|error| {
                ToolError::denied(format!(
                    "broker delegation socket send RPC endpoint: {error}"
                ))
            })?;
        let challenge = read_server_hello(remote, |hello| {
            crate::private_control::read_broker_peer(&mut rpc, hello)
        })?;
        rpc.write_all(&std::process::id().to_le_bytes())
            .map_err(|error| broker_io("write client PID", error))?;
        let request = make_frame(
            payload.to_vec(),
            challenge.clone(),
            BTreeSet::new(),
            None,
            process.is_some(),
        )?;
        write_frame(&mut rpc, &request)?;
        #[cfg(target_os = "macos")]
        receipts::send(&mut rpc, &request.id, deadline)?;
        if let Some(process) = process {
            rpc.send_descriptor(process)?;
        }
        let response = read_frame(&mut rpc)?;
        verify_frame(&response, &challenge, [request.id].into_iter().collect())?;
        if let Some(error) = response.node.payload().error.as_ref() {
            return Err(ToolError::denied(error.clone()));
        }
        let endpoint = if response.node.payload().endpoint {
            let endpoint = rpc.receive_endpoint().map_err(|error| {
                ToolError::denied(format!("broker RPC socket receive reply endpoint: {error}"))
            })?;
            rpc.write_all(&[1])
                .map_err(|error| broker_io("acknowledge reply endpoint", error))?;
            Some(endpoint)
        } else {
            None
        };
        rpc.check_deadline()?;
        Ok(RpcReply {
            payload: response.node.payload().payload.clone(),
            endpoint,
        })
    }
}

fn create_rpc_pair(
    payload_len: usize,
    create: impl FnOnce() -> std::io::Result<(UnixStream, UnixStream)>,
) -> ToolResult<(UnixStream, UnixStream)> {
    if payload_len > MAX_PAYLOAD {
        return Err(ToolError::denied(
            "broker request exceeds its bounded payload budget",
        ));
    }
    create().map_err(|error| broker_io("create pair", error))
}

fn read_server_hello(
    remote: impl Sized,
    read_peer: impl FnOnce(&mut [u8; 44]) -> ToolResult<u32>,
) -> ToolResult<Vec<u8>> {
    // The trusted launcher selected the server by delegating the endpoint.
    let mut hello = [0; 44];
    let server_pid = read_peer(&mut hello)
        .map_err(|error| ToolError::denied(format!("broker server hello: {error}")))?;
    #[cfg(target_os = "linux")]
    let namespace = if server_pid == 0 {
        Some(
            std::fs::read_link("/proc/self/ns/pid")?
                .to_string_lossy()
                .into_owned(),
        )
    } else {
        None
    };
    #[cfg(not(target_os = "linux"))]
    let namespace: Option<String> = None;
    if &hello[..8] != HELLO
        || !server_pid_matches(
            u32::from_le_bytes(hello[8..12].try_into().unwrap()),
            server_pid,
            namespace.as_deref(),
        )
    {
        return Err(ToolError::denied("broker server hello identity mismatch"));
    }
    // macOS can lose peer identity if the transferred reference is closed
    // before receipt. Keep it through the hello and BOTH kernel lookups, with
    // no I/O on this copy. A missing hello uses the finite read timeout; RAII
    // also closes the copy on every authentication or I/O failure.
    drop(remote);
    Ok(hello[12..].to_vec())
}

fn server_pid_matches(declared: u32, credential: u32, namespace: Option<&str>) -> bool {
    const INITIAL_PID_NAMESPACE: u64 = 4026531836;
    let invisible_in_nested_namespace = credential == 0
        && namespace
            .and_then(|link| link.strip_prefix("pid:[")?.strip_suffix(']'))
            .and_then(|inode| inode.parse::<u64>().ok())
            .is_some_and(|inode| inode != 0 && inode != INITIAL_PID_NAMESPACE);
    declared != 0 && (declared == credential || invisible_in_nested_namespace)
}

fn client_pid_matches(credential: u32, declared: u32, translated: u32) -> bool {
    credential != 0 && declared != 0 && translated == declared
}

pub(crate) fn process_innermost_pid(pid: u32) -> ToolResult<u32> {
    #[cfg(target_os = "linux")]
    {
        agent_bridle_core::nspid_innermost(&std::fs::read_to_string(format!("/proc/{pid}/status"))?)
    }
    #[cfg(target_os = "macos")]
    {
        Ok(pid)
    }
}

pub(crate) fn serve_request(
    stream: UnixStream,
    control: &BrokerControl,
    #[cfg(target_os = "macos")] receipts: &Receipts,
    expected_peer: Option<u32>,
    callback: impl FnOnce(&RequestPeer, &[u8], Option<OwnedFd>, Instant) -> ToolResult<RpcReply>,
) -> ToolResult<()> {
    let now = Instant::now();
    with_request_timeout(
        control.deadline().saturating_duration_since(now),
        |timeout| {
            serve_request_inner(
                stream,
                control,
                #[cfg(target_os = "macos")]
                receipts,
                expected_peer,
                callback,
                now + timeout,
            )
        },
    )
}

// The remaining budget is injected so expiry between the control check and
// socket setup can be exercised without a real clock or socket.
fn with_request_timeout(
    remaining: Duration,
    request: impl FnOnce(Duration) -> ToolResult<()>,
) -> ToolResult<()> {
    let timeout = remaining.min(Duration::from_secs(30));
    let result = if timeout.is_zero() {
        Err(ToolError::denied(
            "command broker invocation budget exhausted before hello",
        ))
    } else {
        request(timeout)
    };
    result.map_err(|error| {
        ToolError::denied(format!(
            "broker server request failed (timeout_ms={}): {error}",
            timeout.as_secs_f64() * 1000.0,
        ))
    })
}

fn serve_request_inner(
    stream: UnixStream,
    control: &BrokerControl,
    #[cfg(target_os = "macos")] receipts: &Receipts,
    expected_peer: Option<u32>,
    callback: impl FnOnce(&RequestPeer, &[u8], Option<OwnedFd>, Instant) -> ToolResult<RpcReply>,
    deadline: Instant,
) -> ToolResult<()> {
    control.check()?;
    let mut rpc = ControlSocket::until(&stream, deadline);
    crate::private_control::prepare_broker_receiver(&stream)?;
    let mut challenge = [0; 32];
    getrandom::getrandom(&mut challenge).map_err(|error| ToolError::denied(error.to_string()))?;
    let mut hello = Vec::from(*HELLO);
    hello.extend_from_slice(&std::process::id().to_le_bytes());
    hello.extend_from_slice(&challenge);
    // Setup can consume the remaining budget; never announce an expired request.
    control.check()?;
    rpc.write_all(&hello)
        .map_err(|error| broker_io("write server hello", error))?;
    let mut declared_pid = [0; 4];
    let peer_pid = crate::private_control::read_broker_peer(&mut rpc, &mut declared_pid)
        .map_err(|error| ToolError::denied(format!("broker client identity: {error}")))?;
    if !client_pid_matches(
        peer_pid,
        u32::from_le_bytes(declared_pid),
        process_innermost_pid(peer_pid)?,
    ) || expected_peer.is_some_and(|pid| pid != peer_pid)
    {
        return Err(ToolError::denied(
            "broker request peer is not the registered process",
        ));
    }
    let peer = request_identity(peer_pid, expected_peer.is_some())?;
    let request = read_request(&mut rpc, &challenge)?;
    let process = if request.node.payload().endpoint {
        #[cfg(target_os = "linux")]
        {
            Some(rpc.receive_process_handle().map_err(|error| {
                ToolError::denied(format!("broker request pidfd endpoint: {error}"))
            })?)
        }
        #[cfg(not(target_os = "linux"))]
        {
            return Err(ToolError::denied(
                "process handle delegation is unavailable on this platform",
            ));
        }
    } else {
        None
    };
    #[cfg(target_os = "macos")]
    receipts.verify(&mut rpc, &request.id, peer_pid, control, deadline)?;
    if request_identity(peer_pid, expected_peer.is_some())? != peer {
        return Err(ToolError::denied("broker peer changed during request"));
    }
    control.check()?;
    rpc.check_deadline()?;
    let result = callback(&peer, &request.node.payload().payload, process, deadline);
    control.check()?;
    let (payload, error, endpoint) = match result {
        Ok(reply) => (reply.payload, None, reply.endpoint),
        Err(error) => (Vec::new(), Some(error.to_string()), None),
    };
    let response = make_frame(
        payload,
        challenge.to_vec(),
        [request.id].into_iter().collect(),
        error,
        endpoint.is_some(),
    )?;
    write_frame(&mut rpc, &response)?;
    if let Some(endpoint) = endpoint {
        rpc.send_descriptor_if(endpoint.as_fd(), || {
            control.check().map_err(std::io::Error::other)
        })
        .map_err(|error| {
            ToolError::denied(format!("broker RPC socket send reply endpoint: {error}"))
        })?;
        read_endpoint_ack(endpoint, &mut rpc)?;
    }
    control.check()?;
    rpc.check_deadline()?;
    Ok(())
}

fn read_endpoint_ack(endpoint: impl Sized, stream: &mut impl Read) -> ToolResult<()> {
    // The bounded RPC socket carries receipt; never use the retained copy for
    // I/O. Failed, missing or invalid acknowledgements release it by ownership.
    let mut ack = [0];
    stream
        .read_exact(&mut ack)
        .map_err(|error| broker_io("read reply endpoint acknowledgment", error))?;
    if ack != [1] {
        return Err(ToolError::denied("invalid reply endpoint acknowledgment"));
    }
    drop(endpoint);
    Ok(())
}

// Bootstrap pins the worker's parent relationship before binding its PID.
// Its private relay is non-dumpable; only helper requests need a parent image.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RequestPeer {
    Worker {
        process: BrokerProcess,
        parent: u32,
        parent_birth: u64,
        parent_image: Option<PathBuf>,
    },
    Helper(BrokerPeer),
}

pub(super) fn request_identity(pid: u32, bound_worker: bool) -> ToolResult<RequestPeer> {
    let (parent, process_birth) = process_parent_and_birth(pid)?;
    let (_, parent_birth) = process_parent_and_birth(parent)?;
    let executable = executable_path(pid)?;
    #[cfg(target_os = "linux")]
    check_running_image(pid, |path| std::fs::metadata(path))?;
    #[cfg(target_os = "macos")]
    compare_images(
        std::fs::metadata(std::env::current_exe()?)?,
        std::fs::metadata(&executable)?,
    )?;
    if bound_worker {
        Ok(RequestPeer::Worker {
            process: BrokerProcess {
                process_id: pid,
                birth: process_birth,
                executable,
            },
            parent,
            parent_birth,
            // Preserve the flat check; only a translated, bootstrap-bound
            // worker has the non-dumpable namespace relay as its parent.
            parent_image: if process_innermost_pid(pid)? == pid {
                Some(executable_path(parent)?)
            } else {
                None
            },
        })
    } else {
        Ok(RequestPeer::Helper(BrokerPeer {
            process_id: pid,
            process_birth,
            parent_process_id: parent,
            executable,
            parent_executable: executable_path(parent)?,
            parent_birth,
        }))
    }
}

#[cfg(target_os = "linux")]
fn check_running_image(
    pid: u32,
    mut metadata: impl FnMut(&std::path::Path) -> std::io::Result<std::fs::Metadata>,
) -> ToolResult<()> {
    compare_images(
        metadata(std::path::Path::new("/proc/self/exe"))?,
        metadata(std::path::Path::new(&format!("/proc/{pid}/exe")))?,
    )
}

fn compare_images(own: std::fs::Metadata, other: std::fs::Metadata) -> ToolResult<()> {
    if own.dev() != other.dev() || own.ino() != other.ino() {
        return Err(ToolError::denied(
            "broker helper is not the harness executable image",
        ));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub(crate) fn executable_path(pid: u32) -> ToolResult<PathBuf> {
    let pid = i32::try_from(pid).map_err(|_| ToolError::denied("invalid process ID"))?;
    let path = libproc::libproc::proc_pid::pidpath(pid).map_err(ToolError::denied)?;
    std::fs::canonicalize(path).map_err(ToolError::from)
}

#[cfg(target_os = "linux")]
pub(crate) fn executable_path(pid: u32) -> ToolResult<PathBuf> {
    std::fs::read_link(format!("/proc/{pid}/exe")).map_err(ToolError::from)
}

#[cfg(target_os = "macos")]
fn bsd_info(pid: u32, arg: u64) -> ToolResult<libproc::libproc::bsd_info::BSDInfo> {
    libproc::libproc::proc_pid::pidinfo(
        i32::try_from(pid).map_err(|_| ToolError::denied("invalid process ID"))?,
        arg,
    )
    .map_err(ToolError::denied)
}

#[cfg(target_os = "macos")]
fn birth(info: &libproc::libproc::bsd_info::BSDInfo) -> u64 {
    info.pbi_start_tvsec
        .saturating_mul(1_000_000)
        .saturating_add(info.pbi_start_tvusec)
}

#[cfg(target_os = "macos")]
pub(crate) fn process_parent_and_birth(pid: u32) -> ToolResult<(u32, u64)> {
    let info = bsd_info(pid, 0)?;
    Ok((info.pbi_ppid, birth(&info)))
}

/// The parent and birth of a spawned child, and whether it has exited. Unlike
/// [`process_parent_and_birth`], this still describes a child that exited but
/// was not reaped, as `/proc` does on Linux.
#[cfg(target_os = "macos")]
pub(crate) fn child_parent_birth_and_exit(pid: u32) -> ToolResult<(u32, u64, bool)> {
    // xnu's PROC_PIDTBSDINFO includes zombies only when its argument is 1.
    let info = bsd_info(pid, 1)?;
    Ok((info.pbi_ppid, birth(&info), info.pbi_status == SZOMB))
}

/// `SZOMB` from `<sys/proc.h>`: exited, awaiting collection by its parent.
#[cfg(target_os = "macos")]
const SZOMB: u32 = 5;

#[cfg(target_os = "linux")]
pub(crate) fn process_parent_and_birth(pid: u32) -> ToolResult<(u32, u64)> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let tail = stat
        .rsplit_once(')')
        .ok_or_else(|| ToolError::denied("invalid process identity"))?
        .1;
    let fields: Vec<_> = tail.split_whitespace().collect();
    let parent = fields
        .get(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| ToolError::denied("invalid process parent"))?;
    let birth = fields
        .get(19)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| ToolError::denied("invalid process birth identity"))?;
    Ok((parent, birth))
}

#[cfg(test)]
mod tests {
    use super::*;
    use content_addressable::canonical;

    #[test]
    fn broker_request_refuses_rights_on_frame_fragments() {
        use nix::sys::socket::{sendmsg, ControlMessage, MsgFlags};
        use std::io::IoSlice;
        use std::os::fd::AsRawFd;

        let challenge = [5; 32];
        let frame =
            make_frame(Vec::new(), challenge.to_vec(), BTreeSet::new(), None, false).unwrap();
        let mut wire = Vec::new();
        write_frame(&mut wire, &frame).unwrap();
        for offset in [0, 4, wire.len() - 1] {
            let (mut sender, receiver) = UnixStream::pair().unwrap();
            let descriptor = std::fs::File::open("/dev/null").unwrap();
            sender.write_all(&wire[..offset]).unwrap();
            let fragment = &wire[offset..];
            let sent = sendmsg::<()>(
                sender.as_raw_fd(),
                &[IoSlice::new(fragment)],
                &[ControlMessage::ScmRights(&[descriptor.as_raw_fd()])],
                MsgFlags::empty(),
                None,
            )
            .unwrap();
            assert_eq!(sent, fragment.len());
            assert!(
                read_request(&mut ControlSocket::new(&receiver), &challenge).is_err(),
                "offset {offset}"
            );
        }
    }

    #[test]
    fn delegated_server_may_have_no_pid_visible_in_a_nested_namespace() {
        assert!(server_pid_matches(42, 42, None));
        assert!(server_pid_matches(42, 0, Some("pid:[4026533000]")));
        for (declared, peer, namespace) in [
            (42, 0, None),
            (42, 0, Some("pid:[4026531836]")),
            (0, 0, Some("pid:[4026533000]")),
            (42, 43, Some("pid:[4026533000]")),
            (42, 0, Some("not a PID namespace")),
        ] {
            assert!(!server_pid_matches(declared, peer, namespace));
        }
    }

    #[test]
    fn pidns_client_hello_uses_kernel_translation() {
        assert!(client_pid_matches(42, 42, 42));
        assert!(client_pid_matches(42, 2, 2));
        assert!(!client_pid_matches(42, 42, 2));
        assert!(!client_pid_matches(0, 0, 0));
    }

    struct Retained<'a>(&'a std::cell::Cell<bool>);

    impl Drop for Retained<'_> {
        fn drop(&mut self) {
            assert!(!self.0.replace(true), "endpoint closed twice");
        }
    }

    #[test]
    fn transferred_endpoint_outlives_hello_and_both_identity_lookups() {
        let closed = std::cell::Cell::new(false);
        let challenge = read_server_hello(Retained(&closed), |hello| {
            assert!(
                !closed.get(),
                "transferred endpoint closed before hello/identity lookup"
            );
            hello[..8].copy_from_slice(HELLO);
            hello[8..12].copy_from_slice(&42_u32.to_le_bytes());
            hello[12..].fill(7);
            // The production closure reads the hello, LOCAL_PEERPID and
            // LOCAL_PEERTOKEN before returning; the copy must outlive it all.
            assert!(
                !closed.get(),
                "transferred endpoint closed before token lookup"
            );
            Ok(42)
        })
        .unwrap();
        assert_eq!(challenge, vec![7; 32]);
        assert!(closed.get());
    }

    #[test]
    fn transferred_endpoint_closes_on_every_hello_failure() {
        for phase in [
            "read peer handshake",
            "LOCAL_PEERPID",
            "LOCAL_PEERTOKEN",
            "magic",
            "pid",
        ] {
            let closed = std::cell::Cell::new(false);
            let error = read_server_hello(Retained(&closed), |hello| {
                assert!(!closed.get(), "transferred endpoint closed before {phase}");
                hello[..8].copy_from_slice(HELLO);
                hello[8..12].copy_from_slice(&42_u32.to_le_bytes());
                match phase {
                    "magic" => {
                        hello[0] = 0;
                        Ok(42)
                    }
                    "pid" => Ok(43),
                    _ => Err(broker_io(phase, std::io::ErrorKind::TimedOut.into())),
                }
            })
            .unwrap_err();
            assert!(closed.get(), "endpoint leaked after {phase}");
            assert!(
                error
                    .to_string()
                    .contains(if phase == "magic" || phase == "pid" {
                        "identity mismatch"
                    } else {
                        phase
                    }),
                "{error}"
            );
        }
    }

    #[test]
    fn transferred_endpoint_reply_waits_for_receipt_and_closes_on_failure() {
        struct Receipt<'a> {
            closed: &'a std::cell::Cell<bool>,
            read: bool,
            result: std::io::Result<u8>,
        }
        impl Read for Receipt<'_> {
            fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
                assert!(!self.closed.get(), "reply endpoint closed before receipt");
                self.read = true;
                bytes[0] = std::mem::replace(&mut self.result, Ok(0))?;
                Ok(1)
            }
        }
        for result in [
            Ok(1),
            Ok(0),
            Err(std::io::ErrorKind::TimedOut.into()),
            Err(std::io::ErrorKind::UnexpectedEof.into()),
        ] {
            let success = matches!(&result, Ok(1));
            let closed = std::cell::Cell::new(false);
            let mut receipt = Receipt {
                closed: &closed,
                read: false,
                result,
            };
            let result = read_endpoint_ack(Retained(&closed), &mut receipt);
            assert!(receipt.read, "sender never waited for endpoint receipt");
            assert_eq!(result.is_ok(), success);
            assert!(closed.get(), "reply endpoint leaked");
        }
    }

    #[test]
    fn exhausted_broker_budget_never_starts_the_hello() {
        // Inject a clock at and past the invocation deadline after an earlier
        // successful control check. The old floor starts the abandoned hello.
        let deadline = Duration::from_secs(60);
        for now in [deadline, deadline + Duration::from_millis(1)] {
            let mut hello_written = false;
            let error = with_request_timeout(deadline.saturating_sub(now), |_| {
                hello_written = true;
                Err(broker_io(
                    "read client PID",
                    std::io::ErrorKind::TimedOut.into(),
                ))
            })
            .unwrap_err();
            assert!(
                !hello_written,
                "exhausted invocation wrote a hello then timed out: {error}"
            );
            assert!(error.to_string().contains("budget exhausted"), "{error}");
            assert!(error.to_string().contains("timeout_ms=0"), "{error}");
        }
    }

    #[test]
    fn broker_timeout_keeps_the_remaining_budget_and_cap() {
        for (remaining, expected) in [
            (Duration::from_micros(500), Duration::from_micros(500)),
            (Duration::from_secs(60), Duration::from_secs(30)),
        ] {
            with_request_timeout(remaining, |timeout| {
                assert_eq!(timeout, expected);
                Ok(())
            })
            .unwrap();
        }
    }

    #[test]
    fn broker_server_diagnostic_names_timeout_phase_kind_and_errno() {
        let errno = nix::errno::Errno::ENOTCONN as i32;
        let error = with_request_timeout(Duration::from_millis(7), |_| {
            Err(broker_io(
                "read peer handshake",
                std::io::Error::from_raw_os_error(errno),
            ))
        })
        .unwrap_err();
        let message = error.to_string();
        for expected in [
            "timeout_ms=7".to_owned(),
            "broker RPC socket read peer handshake".to_owned(),
            "kind=NotConnected".to_owned(),
            format!("raw_os_error=Some({errno})"),
        ] {
            assert!(message.contains(&expected), "missing {expected}: {message}");
        }

        // Authenticated reads pass through a String-valued error before the
        // broker adds its context. Keep metadata even when there is no errno.
        let error = with_request_timeout(Duration::from_micros(500), |_| {
            Err(ToolError::denied(crate::private_control::io_diagnostic(
                "receive authenticated control frame",
                std::io::ErrorKind::TimedOut.into(),
            )))
        })
        .unwrap_err();
        assert_eq!(error.to_string(), "denied: broker server request failed (timeout_ms=0.5): denied: receive authenticated control frame: timed out (kind=TimedOut, raw_os_error=None)");
    }

    #[test]
    fn broker_server_diagnostic_does_not_echo_malformed_payload() {
        for bytes in [
            canonical::to_canonical_dagcbor(&"private-payload-marker").unwrap(),
            canonical::to_canonical_dagcbor(&std::collections::BTreeMap::from([(
                "private-payload-marker",
                1,
            )]))
            .unwrap(),
        ] {
            let mut wire = (bytes.len() as u32).to_le_bytes().to_vec();
            wire.extend_from_slice(&bytes);
            let error = with_request_timeout(Duration::from_secs(1), |_| {
                read_frame(&mut wire.as_slice()).map(|_| ())
            })
            .unwrap_err();
            let message = error.to_string();
            assert!(!message.contains("private-payload-marker"), "{message}");
            assert!(
                message.contains("invalid canonical broker frame"),
                "{message}"
            );
        }
    }

    /// Grounds the message-credential check against a real child and a reply
    /// socket created in that child then transferred to its parent. In
    /// particular, the socketpair creator is not the server's identity.
    #[cfg(target_os = "linux")]
    #[test]
    fn actual_writer_identity_survives_endpoint_transfer_and_rejects_forgery() {
        for forged in [false, true] {
            let (host, child) = UnixStream::pair().unwrap();
            host.set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut command = std::process::Command::new(std::env::current_exe().unwrap());
            command
                .args([
                    "--exact",
                    "broker_transport::tests::broker_peer_child",
                    "--ignored",
                    "--nocapture",
                ])
                .env("BRIDLE_BROKER_TEST_FORGED", if forged { "1" } else { "0" })
                .stdin(std::process::Stdio::from(std::os::fd::OwnedFd::from(child)))
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped());
            agent_bridle_fdguard::deny_inherited_fds(&mut command);
            let mut child = command.spawn().unwrap();
            let pid = child.id();
            let socket = receive_control_endpoint(&host).unwrap();
            let control = BrokerControl {
                cancelled: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
                deadline: std::time::Instant::now() + Duration::from_secs(10),
            };
            let called = std::cell::Cell::new(false);
            let served = serve_request(socket, &control, Some(pid), |peer, bytes, process, _| {
                assert!(process.is_none());
                called.set(true);
                let RequestPeer::Worker {
                    process,
                    parent,
                    parent_image,
                    ..
                } = peer
                else {
                    panic!("bound worker must have a worker snapshot");
                };
                assert_eq!(process.process_id, pid);
                assert_eq!(*parent, std::process::id());
                assert_eq!(
                    parent_image.as_ref(),
                    Some(&std::env::current_exe().unwrap())
                );
                assert_eq!(bytes, b"bound request");
                Ok(RpcReply {
                    payload: b"bound reply".to_vec(),
                    endpoint: None,
                })
            });
            if forged {
                assert!(served.is_err());
                assert!(!called.get());
            } else {
                assert!(served.is_ok(), "{served:?}");
                assert!(called.get());
            }
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while child.try_wait().unwrap().is_none() {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            let output = child.wait_with_output().unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "self-exec fixture, run by the positive/forgery parent test"]
    fn broker_peer_child() {
        use std::os::fd::AsFd;
        let mode = std::env::var("BRIDLE_BROKER_TEST_FORGED").expect("parent fixture marker");
        let endpoint = UnixStream::from(std::io::stdin().as_fd().try_clone_to_owned().unwrap());
        if mode == "0" {
            let mut client = BrokerClient::new(endpoint);
            assert_eq!(client.request(b"bound request").unwrap(), b"bound reply");
        } else {
            let (mut local, remote) = UnixStream::pair().unwrap();
            local
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            crate::private_control::prepare_broker_receiver(&local).unwrap();
            send_control_endpoint(&endpoint, &remote).unwrap();
            let mut hello = [0; 44];
            let server = crate::private_control::read_broker_peer(
                &mut ControlSocket::new(&local),
                &mut hello,
            )
            .unwrap();
            assert_eq!(server, nix::unistd::getppid().as_raw() as u32);
            drop(remote);
            // Claim the server's PID; kernel credentials still name this child.
            local.write_all(&server.to_le_bytes()).unwrap();
            let mut byte = [0];
            assert_eq!(ControlSocket::new(&local).read(&mut byte).unwrap(), 0);
        }
    }
}

#[cfg(test)]
mod review_tests;
