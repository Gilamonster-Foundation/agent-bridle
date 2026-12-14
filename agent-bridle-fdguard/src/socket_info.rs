//! Darwin's private libproc interface can change between macOS releases.
//! The macOS 15.0 and 26.0 XNU headers (xnu-11215.1.10 and xnu-12377.1.9,
//! bsd/sys/proc_info.h) agree on these records. The native test compares
//! the size, alignment and offsets with the installed SDK.

use std::io;
use std::mem::{size_of, MaybeUninit};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;

const PROC_PIDFDSOCKETINFO: i32 = 3;
const SOI_S_CANTSENDMORE: i16 = 0x10;

// Only the socket state and the five send-buffer counters are interpreted.
#[repr(C, align(8))]
struct SocketFdInfo {
    _before_state: [u8; 192],
    state: i16,
    _before_send_buffer: [u8; 38],
    cc: u32,
    hiwat: u32,
    mbcnt: u32,
    mbmax: u32,
    lowat: u32,
    _rest: [u8; 540],
}

/// A snapshot of the sending socket's low-water mark and available space.
pub struct SocketSendCapacity {
    /// Number of bytes required by the kernel's low-water admission check.
    pub low_water: u32,
    /// Smaller of the remaining byte and mbuf credits at inspection time.
    pub available: i32,
}

/// Read a complete socket record for this Unix stream. A closed send side
/// returns EPIPE even when the peer's unread bytes still consume send credit.
pub fn socket_send_capacity(socket: &UnixStream) -> io::Result<SocketSendCapacity> {
    let mut info = MaybeUninit::<SocketFdInfo>::zeroed();
    let size = size_of::<SocketFdInfo>() as i32;
    // SAFETY: the borrowed fd stays live. The output pointer addresses exactly
    // `size` writable bytes and proc_pidfdinfo does not retain it.
    let copied = unsafe {
        libc::proc_pidfdinfo(
            std::process::id() as i32,
            socket.as_raw_fd(),
            PROC_PIDFDSOCKETINFO,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    if copied <= 0 {
        return Err(io::Error::last_os_error());
    }
    if copied != size {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected Darwin socket_fdinfo size",
        ));
    }
    // SAFETY: the buffer was zeroed, the query returned a complete record,
    // and all fields admit every bit pattern.
    let info = unsafe { info.assume_init() };
    if info.state & SOI_S_CANTSENDMORE != 0 {
        return Err(io::Error::from_raw_os_error(libc::EPIPE));
    }
    // Match XNU's sbspace: Unix-stream sends debit both limits and reads by
    // the peer credit them again. Either difference may be negative.
    let bytes = info.hiwat.wrapping_sub(info.cc) as i32;
    let mbufs = info.mbmax.wrapping_sub(info.mbcnt) as i32;
    Ok(SocketSendCapacity {
        low_water: info.lowat,
        available: bytes.min(mbufs),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::mem::{align_of, offset_of};
    use std::process::{Command, Stdio};

    /// Compare with the active SDK's C definition, including every field read.
    #[test]
    fn socket_fdinfo_matches_native_sdk() {
        let mut clang = Command::new("xcrun")
            .args(["--sdk", "macosx", "clang", "-x", "c", "-fsyntax-only", "-"])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = clang.stdin.take().unwrap();
        writeln!(input, "#include <stddef.h>\n#include <libproc.h>").unwrap();
        for (expr, expected) in [
            ("sizeof(struct socket_fdinfo)", size_of::<SocketFdInfo>()),
            ("_Alignof(struct socket_fdinfo)", align_of::<SocketFdInfo>()),
            ("PROC_PIDFDSOCKETINFO", PROC_PIDFDSOCKETINFO as usize),
            ("SOI_S_CANTSENDMORE", SOI_S_CANTSENDMORE as usize),
        ] {
            writeln!(input, "_Static_assert({expr} == {expected}, \"{expr}\");").unwrap();
        }
        for (field, offset) in [
            ("psi.soi_state", offset_of!(SocketFdInfo, state)),
            ("psi.soi_snd.sbi_cc", offset_of!(SocketFdInfo, cc)),
            ("psi.soi_snd.sbi_hiwat", offset_of!(SocketFdInfo, hiwat)),
            ("psi.soi_snd.sbi_mbcnt", offset_of!(SocketFdInfo, mbcnt)),
            ("psi.soi_snd.sbi_mbmax", offset_of!(SocketFdInfo, mbmax)),
            ("psi.soi_snd.sbi_lowat", offset_of!(SocketFdInfo, lowat)),
        ] {
            writeln!(
                input,
                "_Static_assert(offsetof(struct socket_fdinfo, {field}) == {offset}, \"{field}\");"
            )
            .unwrap();
        }
        drop(input);
        assert!(
            clang.wait().unwrap().success(),
            "socket_fdinfo SDK mismatch"
        );
    }
}
