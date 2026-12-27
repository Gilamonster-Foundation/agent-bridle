//! Linux socket creation under the two opt-in local-denial profiles.
//! The original direct egress rules, including io_uring, remain in force.
use crate::{ToolError, ToolResult};
use seccompiler::{SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompRule};
use std::collections::BTreeMap;

fn except(arg: u8, allowed: &[i32]) -> ToolResult<SeccompRule> {
    let terms = allowed
        .iter()
        .map(|value| {
            SeccompCondition::new(
                arg,
                SeccompCmpArgLen::Dword,
                SeccompCmpOp::Ne,
                *value as u64,
            )
            .map_err(|e| ToolError::denied(e.to_string()))
        })
        .collect::<ToolResult<_>>()?;
    SeccompRule::new(terms).map_err(|e| ToolError::denied(e.to_string()))
}

pub(super) fn restrict(
    denied: &mut BTreeMap<i64, Vec<SeccompRule>>,
    private_loopback: bool,
) -> ToolResult<()> {
    // The private branch is installed only inside the new network
    // namespace. The fallback and ordinary branches have no creation
    // authority, including for abstract or filesystem Unix sockets.
    let sockets = if private_loopback {
        vec![except(0, &[libc::AF_INET, libc::AF_INET6])?]
    } else {
        denied.insert(libc::SYS_connect, Vec::new());
        denied.insert(libc::SYS_bind, Vec::new());
        Vec::new()
    };
    denied.insert(libc::SYS_socket, sockets);
    denied.insert(libc::SYS_pidfd_getfd, Vec::new());

    // Preserve private, already-connected pairs used by launchers and
    // local pipelines. A datagram pair is addressable, so it is excluded.
    let kinds: Vec<_> = [libc::SOCK_STREAM, libc::SOCK_SEQPACKET]
        .into_iter()
        .flat_map(|kind| {
            [
                kind,
                kind | libc::SOCK_CLOEXEC,
                kind | libc::SOCK_NONBLOCK,
                kind | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            ]
        })
        .collect();
    denied.insert(
        libc::SYS_socketpair,
        vec![except(0, &[libc::AF_UNIX])?, except(1, &kinds)?],
    );

    // The kernel's x32 entry points use the same audit architecture.
    #[cfg(target_arch = "x86_64")]
    for (syscall, rules) in denied.clone() {
        denied.insert(syscall | 0x4000_0000, rules);
    }
    Ok(())
}
