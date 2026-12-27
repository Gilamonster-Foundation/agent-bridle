//! Additional syscall restriction for a single native broker client.
//! This is applied in the fork child. The parent's launcher may still spawn.
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch,
};
use std::collections::BTreeMap;
use std::io;
use std::os::unix::process::CommandExt;

/// Add the single-process syscall floor to a command that already has
/// Landlock read/exec restrictions and `deny_inherited_fds`. The profile
/// permits the native loader, ordinary computation, pipe I/O and exit.
/// Neither subprocesses nor sockets are available after the hook runs.
/// A setup failure prevents execution.
pub fn confine_single_process(cmd: &mut std::process::Command) -> io::Result<()> {
    let filter = program()?;
    // SAFETY: compile and allocate the program before fork. The pre-exec
    // child disables core dumps with the raw prlimit64 system call,
    // then installs the prepared instructions. seccompiler 0.5's
    // apply_filter uses prctl and seccomp, with errno-only errors. The
    // closure never formats, allocates, logs, takes a lock or unwinds.
    unsafe {
        cmd.pre_exec(move || {
            let zero = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::syscall(
                libc::SYS_prlimit64,
                0,
                libc::RLIMIT_CORE,
                &zero,
                std::ptr::null_mut::<libc::rlimit>(),
            ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            seccompiler::apply_filter(&filter)
                .map_err(|_| io::Error::from_raw_os_error(libc::EPERM))
        });
    }
    Ok(())
}

fn program() -> io::Result<BpfProgram> {
    // Each syscall must be present here. Keep new kernel APIs, process
    // creation, ambient IPC, device controls and asynchronous I/O closed.
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = [
        libc::SYS_read,
        libc::SYS_readv,
        libc::SYS_write,
        libc::SYS_writev,
        libc::SYS_pread64,
        libc::SYS_close,
        libc::SYS_lseek,
        libc::SYS_fstat,
        libc::SYS_execve,
        libc::SYS_exit,
        libc::SYS_exit_group,
        libc::SYS_brk,
        libc::SYS_mmap,
        libc::SYS_munmap,
        libc::SYS_mprotect,
        libc::SYS_madvise,
        libc::SYS_mremap,
        libc::SYS_futex,
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_sigaltstack,
        libc::SYS_set_tid_address,
        libc::SYS_set_robust_list,
        libc::SYS_rseq,
        libc::SYS_sched_yield,
        libc::SYS_clock_gettime,
        libc::SYS_clock_nanosleep,
        libc::SYS_nanosleep,
        libc::SYS_getrandom,
        libc::SYS_getpid,
        libc::SYS_gettid,
        libc::SYS_getuid,
        libc::SYS_geteuid,
        libc::SYS_getgid,
        libc::SYS_getegid,
        libc::SYS_ppoll,
    ]
    .into_iter()
    .map(|syscall| (syscall, Vec::new()))
    .collect();
    #[cfg(target_arch = "x86_64")]
    {
        rules.insert(libc::SYS_arch_prctl, Vec::new());
        rules.insert(libc::SYS_poll, Vec::new());
    }
    let equal = |arg, value| {
        SeccompCondition::new(arg, SeccompCmpArgLen::Qword, SeccompCmpOp::Eq, value)
            .map_err(io::Error::other)
    };
    let rule = |conditions| SeccompRule::new(conditions).map_err(io::Error::other);
    // Only read-only loader opens under the already applied Landlock rules.
    let denied = libc::O_ACCMODE | libc::O_CREAT | libc::O_TRUNC | libc::O_APPEND | libc::O_PATH;
    let readonly = SeccompCondition::new(
        2,
        SeccompCmpArgLen::Dword,
        SeccompCmpOp::MaskedEq(denied as u64),
        libc::O_RDONLY as u64,
    )
    .map_err(io::Error::other)?;
    rules.insert(libc::SYS_openat, vec![rule(vec![readonly])?]);
    rules.insert(
        libc::SYS_newfstatat,
        vec![rule(vec![equal(3, libc::AT_EMPTY_PATH as u64)?])?],
    );
    rules.insert(
        libc::SYS_fcntl,
        vec![
            rule(vec![equal(1, libc::F_GETFD as u64)?])?,
            rule(vec![equal(1, libc::F_GETFL as u64)?])?,
        ],
    );
    rules.insert(
        libc::SYS_prlimit64,
        vec![rule(vec![equal(0, 0)?, equal(2, 0)?])?],
    );
    let arch = TargetArch::try_from(std::env::consts::ARCH).map_err(io::Error::other)?;
    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Errno(libc::EACCES as u32),
        SeccompAction::Allow,
        arch,
    )
    .map_err(io::Error::other)?;
    BpfProgram::try_from(filter).map_err(io::Error::other)
}
