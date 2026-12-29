//! A one-way, per-invocation Mach receiver. The only accepted message body
//! is the broker's existing CIDv1 (dag-cbor, BLAKE3-256). The sender identity
//! comes from the kernel trailer outside that body. No Mach reply, descriptors,
//! out-of-line data, caller-selected service names or general IPC interface.

mod handoff;
pub use handoff::maybe_serve;
use mach2::mach_port::mach_port_deallocate;
use mach2::message::*;
use mach2::port::{mach_port_t, MACH_PORT_NULL};
use mach2::traps::mach_task_self;
use std::io;
use std::mem::size_of;
use std::time::{Duration, Instant};

unsafe extern "C" {
    fn bridle_port_create(port: *mut mach_port_t) -> i32;
    fn bridle_port_release(port: mach_port_t) -> i32;
}

/// A freshness locator, never a credential. Only the host chooses it.
pub type Locator = [u8; 16];
/// Exact bytes of an existing request ID, including its CID profile.
pub type RequestId = [u8; 36];

const RECEIPT: i32 = 0x41425231;
// MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_AUDIT) from mach/message.h.
const AUDIT: i32 = (MACH_RCV_TRAILER_AUDIT << 24) as i32;

#[repr(C)]
struct Message {
    header: mach_msg_header_t,
    id: RequestId,
}

#[repr(C)]
struct Delivery {
    message: Message,
    trailer: mach_msg_audit_trailer_t,
}

// Mach rounds msgh_size to a four-byte boundary before adding the trailer.
const _: () = assert!(size_of::<Message>() == size_of::<mach_msg_header_t>() + 36);
const _: () = assert!(std::mem::offset_of!(Delivery, trailer) == size_of::<Message>());

fn service(locator: &Locator) -> String {
    format!(
        "org.gilamonster.bridle.{:032x}",
        u128::from_be_bytes(*locator)
    )
}

fn check(code: i32, operation: &str) -> io::Result<()> {
    if code == MACH_MSG_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "broker Mach {operation} failed ({code})"
        )))
    }
}

#[link(name = "bsm")]
unsafe extern "C" {
    fn audit_token_to_pid(token: audit_token_t) -> libc::pid_t;
    fn audit_token_to_euid(token: audit_token_t) -> libc::uid_t;
}

unsafe extern "C" {
    fn proc_pidpath_audittoken(
        token: *mut audit_token_t,
        path: *mut libc::c_void,
        size: u32,
    ) -> i32;
}

/// Kernel evidence for one message. There is no constructor from caller bytes.
#[derive(Debug)]
pub struct Sender(audit_token_t);

impl Sender {
    /// Check uid, pid and the audit token's live process incarnation. The caller
    /// separately checks the expected image, birth and parent around the RPC.
    pub fn matches(&self, pid: u32) -> bool {
        let mut token = self.0;
        let mut path = [0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        // SAFETY: the audit token was written by the kernel. libproc checks the
        // pid version in that token and receives the exact writable buffer size.
        unsafe {
            pid != 0
                && audit_token_to_pid(token) as u32 == pid
                && audit_token_to_euid(token) == libc::geteuid()
                && proc_pidpath_audittoken(&mut token, path.as_mut_ptr().cast(), path.len() as u32)
                    > 0
        }
    }
}

/// One atomic construction owns both the receive right and one send uref.
/// Even a failed publication must retire this pair.
#[derive(Debug)]
struct Port(mach_port_t);

impl Port {
    fn new() -> io::Result<Self> {
        let mut port = MACH_PORT_NULL;
        // SAFETY: The kernel writes the new name to this live scalar.
        check(unsafe { bridle_port_create(&mut port) }, "construct")?;
        Ok(Self(port))
    }
}

impl Drop for Port {
    fn drop(&mut self) {
        // SAFETY: This is the unique owner of the constructed pair.
        unsafe { bridle_port_release(self.0) };
    }
}

/// The supervisor owns the service and its receive right until teardown.
#[derive(Debug)]
pub struct Inbox {
    _job: handoff::Job,
    port: Port,
    locator: Locator,
}

impl Inbox {
    /// Register a fresh receiver for a standalone exchange.
    pub fn new() -> io::Result<Self> {
        let mut locator = [0; 16];
        // SAFETY: the byte buffer has the indicated writable length.
        unsafe { libc::arc4random_buf(locator.as_mut_ptr().cast(), locator.len()) };
        Self::bind(locator)
    }

    /// Bind the exact locator reserved by the supervisor before admission.
    pub fn bind(locator: Locator) -> io::Result<Self> {
        Self::bind_with_timeout(locator, handoff::SETUP)
    }

    /// Publish the right within the remaining invocation budget.
    pub fn bind_with_timeout(locator: Locator, budget: Duration) -> io::Result<Self> {
        let port = Port::new()?;
        let job = handoff::Job::publish(&locator, port.0, budget)?;
        Ok(Self {
            _job: job,
            port,
            locator,
        })
    }

    /// Sent over the private broker RPC socket after the frame is verified.
    pub fn locator(&self) -> Locator {
        self.locator
    }

    /// Poll for one fixed receipt. Invalid messages cannot supply their own
    /// trailer by moving the end of the message. Release any unsolicited rights.
    pub fn receive(&self, timeout_ms: u32) -> io::Result<Option<(RequestId, Sender)>> {
        let mut delivery = Delivery {
            message: Message {
                header: Default::default(),
                id: [0; 36],
            },
            trailer: Default::default(),
        };
        // SAFETY: Delivery has a Mach header at offset zero and space for exactly
        // the requested trailer. All fields permit every kernel-written bit pattern.
        let result = unsafe {
            mach_msg(
                std::ptr::from_mut(&mut delivery).cast(),
                MACH_RCV_MSG | MACH_RCV_TIMEOUT | AUDIT,
                0,
                size_of::<Delivery>() as u32,
                self.port.0,
                timeout_ms,
                MACH_PORT_NULL,
            )
        };
        if matches!(result, MACH_RCV_TIMED_OUT | MACH_RCV_TOO_LARGE) {
            return Ok(None);
        }
        check(result, "receive")?;
        let header = delivery.message.header;
        if header.msgh_size != size_of::<Message>() as u32
            || header.msgh_id != RECEIPT
            || header.msgh_bits & MACH_MSGH_BITS_COMPLEX != 0
            || header.msgh_remote_port != MACH_PORT_NULL
            || header.msgh_voucher_port != MACH_PORT_NULL
            || delivery.trailer.msgh_trailer_type != MACH_MSG_TRAILER_FORMAT_0
            || delivery.trailer.msgh_trailer_size != size_of::<mach_msg_audit_trailer_t>() as u32
        {
            // SAFETY: this is an unmodified, successfully received Mach message.
            unsafe { mach_msg_destroy(std::ptr::from_mut(&mut delivery).cast()) };
            return Ok(None);
        }
        Ok(Some((
            delivery.message.id,
            Sender(delivery.trailer.msgh_audit),
        )))
    }
}

/// Attest one locally computed request ID. The Mach message includes no PID.
pub fn send(locator: &Locator, id: RequestId, remaining: Duration) -> io::Result<()> {
    let start = Instant::now();
    let port = handoff::lookup(locator, remaining)?;
    let mut message = Message {
        header: mach_msg_header_t {
            msgh_bits: MACH_MSG_TYPE_COPY_SEND,
            msgh_size: size_of::<Message>() as u32,
            msgh_remote_port: port,
            msgh_id: RECEIPT,
            ..Default::default()
        },
        id,
    };
    let remaining = remaining.saturating_sub(start.elapsed());
    // SAFETY: Message starts with a header and contains no padding or rights.
    // The XPC copy returns one owned send uref. COPY_SEND retains it.
    unsafe {
        if remaining.is_zero() {
            mach_port_deallocate(mach_task_self(), port);
            return Err(io::ErrorKind::TimedOut.into());
        }
        let ms = remaining.as_millis().min(u32::MAX as u128) as u32;
        let result = mach_msg(
            std::ptr::from_mut(&mut message).cast(),
            MACH_SEND_MSG | MACH_SEND_TIMEOUT,
            size_of::<Message>() as u32,
            0,
            MACH_PORT_NULL,
            ms,
            MACH_PORT_NULL,
        );
        mach_port_deallocate(mach_task_self(), port);
        check(result, "send")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mach2::port::{MACH_PORT_RIGHT_RECEIVE, MACH_PORT_RIGHT_SEND};

    /// Inspect the compiled handoff, since the final executable can report
    /// macOS 11 even when the C object was built for a much newer SDK.
    #[test]
    fn handoff_defaults_to_the_supported_macos_floor() {
        if option_env!("MACOSX_DEPLOYMENT_TARGET").is_some() {
            return;
        }
        let output = std::process::Command::new("/usr/bin/otool")
            .args(["-l", concat!(env!("OUT_DIR"), "/libbridle_receipt.a")])
            .output()
            .unwrap();
        assert!(output.status.success());
        let text = String::from_utf8(output.stdout).unwrap();
        let floor = text
            .lines()
            .find_map(|line| line.trim().strip_prefix("minos "));
        assert_eq!(floor, Some("11.0"));
    }

    unsafe extern "C" {
        fn mach_port_get_refs(
            task: mach_port_t,
            name: mach_port_t,
            right: u32,
            refs: *mut u32,
        ) -> i32;
    }

    fn refs(port: mach_port_t, right: u32) -> u32 {
        let mut count = 0;
        // SAFETY: Query our task only, with a writable out parameter.
        if unsafe { mach_port_get_refs(mach_task_self(), port, right, &mut count) } == 0 {
            count
        } else {
            0 // The retired name no longer exists in this task.
        }
    }

    /// Check the actual rights on each side of the RAII boundary, including
    /// the partially initialized state before a service has been installed.
    #[test]
    fn repeated_teardown_retires_exactly_the_constructed_pair() {
        for _ in 0..64 {
            let pair = Port::new().unwrap();
            let name = pair.0;
            assert_eq!(refs(name, MACH_PORT_RIGHT_RECEIVE), 1);
            assert_eq!(refs(name, MACH_PORT_RIGHT_SEND), 1);
            drop(pair);
            assert_eq!(refs(name, MACH_PORT_RIGHT_RECEIVE), 0);
            assert_eq!(refs(name, MACH_PORT_RIGHT_SEND), 0);
        }
        let inbox = Inbox::new().unwrap();
        let name = inbox.port.0;
        let locator = inbox.locator();
        drop(inbox);
        assert_eq!(refs(name, MACH_PORT_RIGHT_RECEIVE), 0);
        assert_eq!(refs(name, MACH_PORT_RIGHT_SEND), 0);
        let error = Inbox::bind_with_timeout(locator, Duration::ZERO).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(send(&locator, [0; 36], Duration::from_secs(1)).is_err());
        let _fresh = Inbox::bind(locator).unwrap();
    }

    // libtest owns main in this binary. Its filter routes the same private
    // service argument to the listener that normal embedders call at entry.
    #[test]
    fn __agent_bridle_receipt_service() {
        assert_eq!(maybe_serve(), None);
    }

    #[test]
    fn expired_handoff_never_sends_a_receipt() {
        let inbox = Inbox::new().unwrap();
        let error = send(&inbox.locator(), [1; 36], Duration::ZERO).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(inbox.receive(0).unwrap().is_none());
    }

    #[test]
    fn cancelling_setup_does_not_leave_a_registered_name() {
        use std::process::Command;
        for ms in 1..=15 {
            let mut locator = [0; 16];
            // SAFETY: this is a writable buffer of the specified size.
            unsafe { libc::arc4random_buf(locator.as_mut_ptr().cast(), locator.len()) };
            let name = service(&locator);
            // SAFETY: geteuid takes no arguments.
            let target = format!("user/{}", unsafe { libc::geteuid() });
            drop(Inbox::bind_with_timeout(locator, Duration::from_millis(ms)));
            let jobs = Command::new("/bin/launchctl")
                .args(["print", &target])
                .output()
                .unwrap();
            assert!(jobs.status.success());
            assert!(
                !String::from_utf8_lossy(&jobs.stdout).contains(&name),
                "job left behind after {ms}ms setup budget"
            );
        }
    }

    #[test]
    fn failed_second_registration_preserves_the_original_job() {
        let inbox = Inbox::new().unwrap();
        let locator = inbox.locator();
        let error = Inbox::bind(locator).unwrap_err();
        assert!(error.to_string().contains("user launchd domain"), "{error}");
        send(&locator, [5; 36], Duration::from_secs(2)).unwrap();
        assert_eq!(inbox.receive(1000).unwrap().unwrap().0, [5; 36]);
    }

    /// Ground the broker's sender and lifetime checks in a live Mach queue.
    #[test]
    fn a_receipt_is_specific_to_a_live_service_and_process() {
        let inbox = Inbox::new().unwrap();
        let other = Inbox::new().unwrap();
        let locator = inbox.locator();
        assert_ne!(locator, other.locator());
        let id = [9; 36];
        send(&locator, id, Duration::from_secs(1)).unwrap();
        assert!(other.receive(0).unwrap().is_none());
        let (received, sender) = inbox.receive(1000).unwrap().unwrap();
        assert_eq!(received, id);
        assert!(sender.matches(std::process::id()));
        assert!(!sender.matches(0));
        assert!(!sender.matches(std::process::id() + 1));
        assert!(inbox.receive(0).unwrap().is_none());
        drop(inbox);
        assert!(send(&locator, id, Duration::from_secs(1)).is_err());
    }
}
