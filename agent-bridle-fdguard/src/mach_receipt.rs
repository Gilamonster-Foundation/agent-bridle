//! A one-way, per-invocation Mach receiver. The only accepted message body
//! is the broker's existing CIDv1 (dag-cbor, BLAKE3-256). The sender identity
//! comes from the kernel trailer outside that body. No Mach reply, descriptors,
//! out-of-line data, caller-selected service names or general IPC interface.

use mach2::bootstrap::{bootstrap_look_up, bootstrap_port, bootstrap_register};
use mach2::mach_port::{
    mach_port_allocate, mach_port_deallocate, mach_port_destroy, mach_port_insert_right,
};
use mach2::message::*;
use mach2::port::{mach_port_t, MACH_PORT_NULL, MACH_PORT_RIGHT_RECEIVE};
use mach2::traps::mach_task_self;
use std::ffi::CString;
use std::io;
use std::mem::size_of;
use std::time::Duration;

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

/// Owned receive right, kept alive by the worker's supervisor until teardown.
#[derive(Debug)]
pub struct Inbox {
    port: mach_port_t,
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
        let mut port = MACH_PORT_NULL;
        // SAFETY: the output port is a live writable scalar.
        unsafe {
            check(
                mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &mut port),
                "allocate",
            )?;
        }
        let inbox = Self { port, locator };
        let mut name = CString::new(service(&locator))
            .unwrap()
            .into_bytes_with_nul();
        // SAFETY: the receive right is ours. The fixed ASCII service name is
        // NUL-terminated and shorter than bootstrap's name_t. Any failure drops
        // the newly owned rights. An existing service is never adopted.
        unsafe {
            check(
                mach_port_insert_right(mach_task_self(), port, port, MACH_MSG_TYPE_MAKE_SEND),
                "make send right",
            )?;
            check(
                bootstrap_register(bootstrap_port, name.as_mut_ptr().cast(), port),
                "register",
            )?;
        }
        Ok(inbox)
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
                self.port,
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

impl Drop for Inbox {
    fn drop(&mut self) {
        // SAFETY: this object owns the receive right and its local send right.
        // Destroying the port also retires the dynamic bootstrap registration.
        unsafe { mach_port_destroy(mach_task_self(), self.port) };
    }
}

/// Attest one locally computed request ID. The Mach message includes no PID.
pub fn send(locator: &Locator, id: RequestId, remaining: Duration) -> io::Result<()> {
    let mut port = MACH_PORT_NULL;
    let name = CString::new(service(locator)).unwrap();
    // SAFETY: name is a fixed-size NUL-terminated service name, port is writable.
    unsafe {
        check(
            bootstrap_look_up(bootstrap_port, name.as_ptr(), &mut port),
            "lookup",
        )?
    };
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
    let ms = remaining.as_millis().min(u32::MAX as u128) as u32;
    // SAFETY: Message starts with a header and contains no padding or rights.
    // COPY_SEND retains our lookup reference even on a successful send.
    unsafe {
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
