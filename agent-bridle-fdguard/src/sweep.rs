//! Parent-side planning for the macOS descriptor sweep (agent-bridle#319/#352).
//!
//! macOS has no `close_range(2)`, so the confined-spawn guard has to walk the
//! descriptor table itself with `fcntl(F_SETFD, FD_CLOEXEC)`. A walk needs a
//! bound, and a bound is a *security* object: any descriptor above it survives
//! `exec` unmarked. This module derives that bound in the parent (where
//! non-async-signal-safe calls are allowed) and — the point of #352 — **refuses
//! the spawn** when no trustworthy bound can be established, instead of clamping
//! a required range down to something cheap to scan.
//!
//! Compiled on macOS (the enforcement leg) and, under `cfg(test)`, on Linux, so
//! the fail-closed decision table and both `pre_exec` installers are exercised
//! by the Linux CI tier as well as by the macOS job.

use std::process::Command;

/// Largest descriptor universe the child-side sweep is willing to visit.
///
/// This is a *cost* cap on the sweep, and it is deliberately **not** allowed to
/// act as a security boundary: a required bound above it does not get clamped,
/// it refuses the spawn ([`Refusal::RangeExceedsSweepCap`]). 2^20 `fcntl` calls
/// is the most async-signal-safe work we are willing to do between `fork` and
/// `exec`; a process whose descriptor universe is genuinely wider than that
/// cannot be confined by this mechanism, and saying so is the honest answer.
pub(crate) const SWEEP_CAP: u64 = 1 << 20;

/// Why a confined spawn must be refused rather than swept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// No trustworthy ceiling on the descriptors this process may still
    /// allocate: `getrlimit(RLIMIT_NOFILE)` failed or is `RLIM_INFINITY`, *and*
    /// `kern.maxfilesperproc` could not be read either.
    UnknownAllocationLimit,
    /// The descriptors already open could not be enumerated: `/dev/fd` was
    /// unreadable, an entry failed to read, or an entry was not a descriptor
    /// number. A partial enumeration is treated as no enumeration.
    UnknownOpenDescriptors,
    /// The required range is wider than [`SWEEP_CAP`], so the sweep cannot cover
    /// the descriptor universe. Refused, never truncated.
    RangeExceedsSweepCap,
}

impl Refusal {
    /// `errno` the refused spawn reports.
    ///
    /// A `pre_exec` failure reaches the parent as a bare `errno` — std writes
    /// `raw_os_error()` down its exec-status pipe and reconstructs the error
    /// there — so the *reason* has to ride in the code itself. Building a
    /// message instead would allocate, which is forbidden after `fork` in a
    /// multi-threaded parent.
    pub(crate) fn errno(self) -> libc::c_int {
        match self {
            Refusal::UnknownAllocationLimit => libc::ENOTSUP,
            Refusal::UnknownOpenDescriptors => libc::EIO,
            Refusal::RangeExceedsSweepCap => libc::EMFILE,
        }
    }
}

/// Decide the exclusive sweep bound, or refuse.
///
/// The descriptor universe a forked child can inherit is bounded by the union
/// of two sets, so the sweep bound must cover both:
///
/// - **Descriptors already open** when the guard is installed. Enumerated from
///   `/dev/fd` (`highest_open`); one past the highest of them covers the set.
///   These can sit *above* the current soft limit if the limit was lowered
///   after they were opened, which is why the allocation limit alone is not
///   sufficient.
/// - **Descriptors created between installation and `fork`** — by this thread
///   (`Command::spawn` itself creates stdio pipes and its exec-status pipe) or
///   by any other thread. Every such descriptor is allocated below the
///   allocation limit in force at creation time (`alloc_limit`): XNU's
///   `fdalloc` bounds an allocation by `min(RLIMIT_NOFILE.rlim_cur,
///   kern.maxfilesperproc)`, and `dup2`/`F_DUPFD` reject a target at or above
///   that same limit.
///
/// Hence `bound = max(alloc_limit, highest_open + 1)`, and a missing input is
/// not a bound at all: `None` on either leg refuses. If the resulting required
/// range exceeds what the child-side sweep can inspect ([`SWEEP_CAP`]), the
/// spawn is refused — `required <= supported` is checked, never assumed.
pub(crate) fn plan_sweep_bound(
    alloc_limit: Option<u64>,
    highest_open: Option<u64>,
) -> Result<u64, Refusal> {
    let alloc_limit = alloc_limit.ok_or(Refusal::UnknownAllocationLimit)?;
    let highest_open = highest_open.ok_or(Refusal::UnknownOpenDescriptors)?;
    let required = alloc_limit.max(highest_open.saturating_add(1));
    if required > SWEEP_CAP {
        return Err(Refusal::RangeExceedsSweepCap);
    }
    Ok(required)
}

/// One past the highest descriptor currently open, or `None` if the descriptor
/// table could not be enumerated **completely**.
///
/// `/dev/fd` is the per-process descriptor directory on macOS (devfs) and a
/// `/proc/self/fd` symlink on Linux. Any failure — the directory is unreadable,
/// an entry errors mid-iteration, an entry is not a number — yields `None`,
/// which refuses the spawn. A partially enumerated table is indistinguishable
/// from a table with a descriptor we did not see.
pub(crate) fn highest_open_fd() -> Option<u64> {
    let mut highest: u64 = 0;
    for entry in std::fs::read_dir("/dev/fd").ok()? {
        let fd = entry.ok()?.file_name().to_str()?.parse::<u64>().ok()?;
        highest = highest.max(fd);
    }
    Some(highest)
}

/// The ceiling the kernel enforces on descriptor *allocation* for this process,
/// or `None` if neither source can be read.
///
/// `min(RLIMIT_NOFILE.rlim_cur, kern.maxfilesperproc)` is the value XNU's
/// `fdalloc` compares against, so it is the tightest trustworthy bound on any
/// descriptor number this process can still obtain. `RLIM_INFINITY` is not a
/// bound; when the soft limit is unlimited the sysctl is the only ceiling, and
/// if that is unreadable too the answer is "unknown" (⇒ refuse), never a guess.
#[cfg(target_os = "macos")]
pub(crate) fn allocation_limit() -> Option<u64> {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `getrlimit` writes only into the stack struct above; no aliasing.
    let soft = if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } == 0
        && lim.rlim_cur != libc::RLIM_INFINITY
    {
        Some(lim.rlim_cur)
    } else {
        None
    };

    match (soft, max_files_per_proc()) {
        (Some(soft), Some(sysctl)) => Some(soft.min(sysctl)),
        (Some(soft), None) => Some(soft),
        (None, Some(sysctl)) => Some(sysctl),
        (None, None) => None,
    }
}

/// `kern.maxfilesperproc` — the kernel's own per-process descriptor ceiling.
#[cfg(target_os = "macos")]
fn max_files_per_proc() -> Option<u64> {
    let mut value: libc::c_int = 0;
    let mut size = std::mem::size_of::<libc::c_int>();
    // SAFETY: `sysctlbyname` writes at most `size` bytes into `value` and
    // updates `size`; the name is a NUL-terminated literal and the new-value
    // pointer is null (read-only query).
    let rc = unsafe {
        libc::sysctlbyname(
            c"kern.maxfilesperproc".as_ptr(),
            std::ptr::from_mut(&mut value).cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || size != std::mem::size_of::<libc::c_int>() || value <= 0 {
        return None;
    }
    u64::try_from(value).ok()
}

/// Install the parent-side plan on `cmd`: sweep the planned range, or refuse.
///
/// The dispatch lives here, and takes the plan as an argument, so a test can
/// drive the *production* path with a constructed plan — including the refusal
/// branches that a healthy machine cannot reach on its own (on macOS 26 with
/// `kern.maxfilesperproc` = 61440, no descriptor above the cap can exist, so
/// `RangeExceedsSweepCap` is unreachable by ordinary means).
pub(crate) fn install(cmd: &mut Command, plan: Result<libc::c_int, Refusal>) {
    match plan {
        Ok(bound) => install_sweep(cmd, bound),
        Err(refusal) => install_refusal(cmd, refusal),
    }
}

/// The parent-side plan for this spawn: a sweepable bound, or a refusal.
#[cfg(target_os = "macos")]
pub(crate) fn plan() -> Result<libc::c_int, Refusal> {
    plan_sweep_bound(allocation_limit(), highest_open_fd()).map(|bound| {
        // `plan_sweep_bound` refuses anything above SWEEP_CAP (2^20), so this
        // conversion cannot truncate; it runs in the parent, before `fork`.
        libc::c_int::try_from(bound).expect("sweep bound is capped at SWEEP_CAP")
    })
}

/// Install the child-side sweep over `[3, bound)`.
pub(crate) fn install_sweep(cmd: &mut Command, bound: libc::c_int) {
    use std::os::unix::process::CommandExt;

    // SAFETY: the closure runs in the forked child after `fork` and before
    // `exec`. It calls only `fcntl` — async-signal-safe per POSIX — and
    // `io::Error::last_os_error`/`raw_os_error` (an `errno` read; OS-errno
    // errors do not allocate); it allocates nothing, takes no locks, and is
    // bounded by `bound` (<= `SWEEP_CAP`), satisfying `pre_exec`'s
    // async-signal-safety contract. Rust's `Command` performs its stdio `dup2`
    // onto fds 0/1/2 *before* running pre-exec hooks, so sweeping `[3, bound)`
    // covers only ambient descriptors and never the child's delegated stdio.
    // Marking `FD_CLOEXEC` rather than closing immediately keeps std's own
    // `CLOEXEC` exec-status pipe alive to report an `exec` failure (it is
    // already close-on-exec, so re-marking it is a no-op); every marked fd
    // closes atomically at `exec`, so the confined child never inherits one.
    unsafe {
        cmd.pre_exec(move || {
            for fd in 3..bound {
                let flags = libc::fcntl(fd, libc::F_GETFD);
                if flags == -1 {
                    let err = std::io::Error::last_os_error();
                    // A hole in the descriptor table is not an error.
                    if err.raw_os_error() == Some(libc::EBADF) {
                        continue;
                    }
                    return Err(err);
                }
                if flags & libc::FD_CLOEXEC == 0
                    && libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) == -1
                {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
}

/// Install a hook that refuses the spawn: the descriptor universe cannot be
/// proven sweepable, so no confined child may run.
///
/// The refusal is decided in the parent but *reported* from `pre_exec` so that
/// `deny_inherited_fds` stays infallible for callers (no API churn at the three
/// confined-spawn sites) while `Command::spawn` still returns `Err` and `exec`
/// never happens.
pub(crate) fn install_refusal(cmd: &mut Command, refusal: Refusal) {
    use std::os::unix::process::CommandExt;

    let errno = refusal.errno();
    // SAFETY: the closure runs after `fork` and before `exec`; it only builds an
    // `io::Error` from a raw `errno` (a plain integer copy — no allocation, no
    // locks, no non-reentrant calls) and returns it, which makes std abandon the
    // exec and report the failure to the parent.
    unsafe {
        cmd.pre_exec(move || Err(std::io::Error::from_raw_os_error(errno)));
    }
}

#[cfg(all(test, target_os = "macos"))]
#[path = "../tests/common/isolated.rs"]
mod isolated;

#[cfg(test)]
#[path = "../tests/common/probe_report.rs"]
mod probe_report;

#[cfg(test)]
mod tests {
    use super::*;
    use probe_report::parse_probe_report;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::process::Stdio;

    // Keep concurrent high placements from consuming each other's headroom.
    fn fd_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Optional fixtures report the prerequisite. Strict runs count its
    /// absence as a failure so a skipped fixture cannot supply evidence.
    fn skip_or_fail_fixture(test: &str, why: &str) {
        assert!(
            std::env::var_os("BRIDLE_REQUIRE_FD_FIXTURES").is_none(),
            "REQUIRED FIXTURE UNAVAILABLE: {test}: {why}"
        );
        eprintln!("skipping {test}: {why}");
    }

    #[repr(i32)]
    enum OnExec {
        Close = libc::F_DUPFD_CLOEXEC,
        Inherit = libc::F_DUPFD,
    }

    fn duplicate_at_least(minimum: libc::c_int, on_exec: OnExec) -> io::Result<OwnedFd> {
        let file = std::fs::File::open("/dev/null")?;
        // SAFETY: F_DUPFD and F_DUPFD_CLOEXEC allocate a new descriptor
        // referring to the open file. Only the caller owns that duplicate.
        let fd = unsafe { libc::fcntl(file.as_raw_fd(), on_exec as libc::c_int, minimum) };
        if fd == -1 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fcntl returned a fresh descriptor.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    fn duplicate_above_table(test: &str, offset: u64, on_exec: OnExec) -> Option<OwnedFd> {
        let highest = highest_open_fd().expect("/dev/fd must be enumerable");
        let Ok(minimum) = libc::c_int::try_from(highest + offset) else {
            skip_or_fail_fixture(test, "the requested descriptor number does not fit");
            return None;
        };
        match duplicate_at_least(minimum, on_exec) {
            Ok(fd) => Some(fd),
            Err(error) if matches!(error.raw_os_error(), Some(libc::EINVAL | libc::EMFILE)) => {
                skip_or_fail_fixture(
                    test,
                    &format!("need a free fd at or above {minimum}: {error}"),
                );
                None
            }
            Err(error) => panic!("allocating a descriptor at or above {minimum}: {error}"),
        }
    }

    /// Descriptor number the re-exec'd child must report on.
    const PROBE_ENV: &str = "BRIDLE_FDGUARD_UNIT_PROBE";

    /// NOT A TEST — the child-process entrypoint the probes `exec`.
    ///
    /// It asserts nothing: when `PROBE_ENV` is set it reports whether the named
    /// descriptor is open in ITS OWN table (a shell cannot answer that soundly
    /// — see the module docs of `tests/hostile_fds.rs`), and otherwise returns.
    /// `#[ignore]` keeps it out of the passed count, because a `#[test]` that
    /// always succeeds inflates static enumeration and the runtime `--list`
    /// **identically** — so the count cross-check protocol, which exists to
    /// catch vacuous evidence, is structurally blind to it. The probes pass
    /// `--include-ignored` to invoke it deliberately.
    #[test]
    #[ignore = "child-process entrypoint invoked by the probes, not coverage"]
    fn harness_child_entrypoint_not_a_test() {
        let Ok(target) = std::env::var(PROBE_ENV) else {
            return; // ordinary test run: nothing to do
        };
        let fd: libc::c_int = target.parse().expect("probe target");
        // SAFETY: `fcntl(F_GETFD)` is defined for any integer — it reports
        // `EBADF` for a descriptor number that is not open.
        let open = unsafe { libc::fcntl(fd, libc::F_GETFD) } != -1;
        // Leading newline: the harness's own line and this report can otherwise
        // share a line, which would hide the marker from the parser.
        println!("\nFDPROBE {fd} {}", if open { "open" } else { "closed" });
        println!("PROBE_DONE");
    }

    /// Spawn the probe child with `plan` installed; `true` if the child found
    /// `fd` still open (i.e. the descriptor was inherited).
    fn probe_child(fd: libc::c_int, plan: Result<libc::c_int, Refusal>) -> bool {
        probe_child_open(fd, probe_child_reported(fd, plan))
    }

    /// The child's stdout, exit status, and stderr after its exit status and
    /// completion marker passed.
    fn probe_child_reported(
        fd: libc::c_int,
        plan: Result<libc::c_int, Refusal>,
    ) -> (String, std::process::ExitStatus, String) {
        let mut cmd = Command::new(std::env::current_exe().expect("current_exe"));
        cmd.args([
            "--exact",
            "sweep::tests::harness_child_entrypoint_not_a_test",
            "--include-ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(PROBE_ENV, fd.to_string())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        install(&mut cmd, plan);
        let out = cmd.output().expect("spawn the probe child");
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(
            out.status.success() && text.contains("PROBE_DONE"),
            "expected a successful probe and PROBE_DONE ({}).\nstdout:\n{text}\nstderr:\n{}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        (
            text,
            out.status,
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    /// Parse the child's report for the requested `fd`; `true` if the child
    /// found it still open (i.e. the descriptor was inherited). A report the
    /// parser rejects fails the test with the child's exit status and both
    /// streams, never passes silently.
    fn probe_child_open(
        fd: libc::c_int,
        reported: (String, std::process::ExitStatus, String),
    ) -> bool {
        let (text, status, stderr) = reported;
        parse_probe_report(&text, &[fd])
            .unwrap_or_else(|err| {
                panic!(
                "incomplete probe report ({err}) ({status}).\nstdout:\n{text}\nstderr:\n{stderr}"
            )
            })
            .get(&fd)
            .is_some_and(Option::is_some)
    }

    /// The bound covers the descriptors already open even when they sit above
    /// the current allocation limit (a soft limit lowered after they opened).
    #[test]
    fn the_sweep_bound_covers_both_the_allocation_limit_and_the_open_table() {
        assert_eq!(plan_sweep_bound(Some(256), Some(10)), Ok(256));
        assert_eq!(plan_sweep_bound(Some(64), Some(300)), Ok(301));
        assert_eq!(plan_sweep_bound(Some(0), Some(0)), Ok(1));
    }

    /// The defect this module exists to remove, stated as a test: the previous
    /// bound was `max(min(rlimit, CAP), min(highest + 1, CAP))`, so a descriptor
    /// above `CAP` produced a bound *below that descriptor* — and the spawn was
    /// still permitted. The replacement refuses instead. Regression for
    /// agent-bridle#352.
    #[test]
    fn the_old_clamped_bound_swept_below_a_live_descriptor_where_this_one_refuses() {
        let old_clamped_bound =
            |rlimit: u64, highest: u64| rlimit.min(SWEEP_CAP).max((highest + 1).min(SWEEP_CAP));
        let highest = SWEEP_CAP + 5;
        assert!(
            old_clamped_bound(SWEEP_CAP * 2, highest) <= highest,
            "the old bound silently skipped fd {highest} and spawned anyway"
        );
        assert_eq!(
            plan_sweep_bound(Some(SWEEP_CAP * 2), Some(highest)),
            Err(Refusal::RangeExceedsSweepCap),
            "a descriptor universe wider than the sweep must refuse the spawn"
        );
    }

    /// An unknown input is not a bound. Regression for agent-bridle#352: the
    /// old implementation substituted a constant when `getrlimit` failed and
    /// treated an unreadable `/dev/fd` as "no descriptors open".
    #[test]
    fn an_unknowable_descriptor_universe_refuses_instead_of_guessing() {
        assert_eq!(
            plan_sweep_bound(None, Some(10)),
            Err(Refusal::UnknownAllocationLimit)
        );
        assert_eq!(
            plan_sweep_bound(Some(256), None),
            Err(Refusal::UnknownOpenDescriptors)
        );
        assert_eq!(
            plan_sweep_bound(None, None),
            Err(Refusal::UnknownAllocationLimit)
        );
    }

    /// `required <= supported` decides; a wider requirement refuses rather than
    /// clamping. Regression for agent-bridle#352 (the cap used to be a silent
    /// `min`, which let a descriptor above it survive `exec` unmarked).
    #[test]
    fn a_required_range_wider_than_the_cap_refuses_instead_of_clamping() {
        assert_eq!(plan_sweep_bound(Some(SWEEP_CAP), Some(3)), Ok(SWEEP_CAP));
        assert_eq!(
            plan_sweep_bound(Some(SWEEP_CAP + 1), Some(3)),
            Err(Refusal::RangeExceedsSweepCap)
        );
        assert_eq!(
            plan_sweep_bound(Some(64), Some(SWEEP_CAP)),
            Err(Refusal::RangeExceedsSweepCap)
        );
        assert_eq!(
            plan_sweep_bound(Some(u64::MAX), Some(u64::MAX)),
            Err(Refusal::RangeExceedsSweepCap)
        );
    }

    /// Each refusal reason reaches the parent as its own `errno`, so a
    /// fail-closed spawn is diagnosable without allocating after `fork`.
    #[test]
    fn every_refusal_reason_has_a_distinct_errno() {
        let codes = [
            Refusal::UnknownAllocationLimit.errno(),
            Refusal::UnknownOpenDescriptors.errno(),
            Refusal::RangeExceedsSweepCap.errno(),
        ];
        for (i, a) in codes.iter().enumerate() {
            for b in &codes[i + 1..] {
                assert_ne!(a, b, "refusal errnos must be distinguishable");
            }
        }
    }

    /// Regression for #577. If another opener already owns the requested
    /// minimum, the fixture must take a higher slot and preserve the owner's fd.
    #[test]
    fn an_occupied_minimum_is_left_with_its_owner() {
        let owner = std::fs::File::open("/dev/null").unwrap();
        let minimum = owner.as_raw_fd();
        let duplicate = duplicate_at_least(minimum, OnExec::Inherit).unwrap();
        assert!(
            duplicate.as_raw_fd() > minimum,
            "the fixture reused the occupied minimum"
        );
        // SAFETY: reading the flags of the original File while it is alive.
        let flags = unsafe { libc::fcntl(minimum, libc::F_GETFD) };
        assert!(flags >= 0 && flags & libc::FD_CLOEXEC != 0);
    }

    /// The enumeration leg actually sees a descriptor placed near the top of the
    /// table — it is not silently reporting only the low, dense range.
    #[test]
    fn the_enumeration_leg_sees_a_descriptor_high_in_the_table() {
        let _guard = fd_lock();
        let Some(held) = duplicate_above_table(
            "the_enumeration_leg_sees_a_descriptor_high_in_the_table",
            64,
            OnExec::Close,
        ) else {
            return;
        };
        let target = held.as_raw_fd();
        let seen = highest_open_fd().expect("/dev/fd must be enumerable");
        assert!(
            seen >= u64::try_from(target).unwrap(),
            "enumeration must see fd {target}, saw a maximum of {seen}"
        );
    }

    /// A refused plan fails the spawn closed: `Command::spawn` errors with the
    /// refusal's `errno` and the program never runs (no marker file appears).
    /// Driven through [`install`] — the same dispatch `deny_inherited_fds` uses
    /// — because on a healthy machine the refusal branches are unreachable from
    /// the OS probes alone. Regression for agent-bridle#352: an unsupported
    /// descriptor universe must not fall back to "spawn anyway".
    #[test]
    fn a_refused_plan_fails_the_spawn_and_the_program_never_runs() {
        let marker = std::env::temp_dir().join(format!(
            "fdguard-refusal-{}-{}",
            std::process::id(),
            line!()
        ));
        let _ = std::fs::remove_file(&marker);

        for refusal in [
            Refusal::UnknownAllocationLimit,
            Refusal::UnknownOpenDescriptors,
            Refusal::RangeExceedsSweepCap,
        ] {
            let mut cmd = Command::new("/bin/bash");
            cmd.arg("-c")
                .arg(format!("touch {}", marker.display()))
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            install(&mut cmd, Err(refusal));
            let err = cmd
                .spawn()
                .expect_err("a refused confined spawn must not succeed");
            assert_eq!(
                err.raw_os_error(),
                Some(refusal.errno()),
                "the refusal reason must survive to the parent"
            );
            assert!(
                !marker.exists(),
                "the confined program must never run when the guard refuses"
            );
        }
    }

    /// Why the cap may not be a silent clamp, demonstrated: a sweep bound that
    /// stops below a live ambient descriptor LEAKS it into the child, while the
    /// honest bound closes it. Same command, same descriptor, two bounds.
    /// Regression for agent-bridle#352 (this is the property the old
    /// `min(bound, 1 << 20)` traded away silently).
    ///
    /// The child is a re-exec of this test binary reporting on its own
    /// descriptor table (`probe_child`) — never a shell. See the module docs of
    /// `tests/hostile_fds.rs` for why a shell cannot be trusted with this
    /// question on Darwin.
    #[test]
    fn a_truncated_sweep_bound_leaks_a_descriptor_the_honest_bound_closes() {
        let _guard = fd_lock();
        let Some(held) = duplicate_above_table(
            "a_truncated_sweep_bound_leaks_a_descriptor_the_honest_bound_closes",
            32,
            OnExec::Inherit,
        ) else {
            return;
        };
        let target = held.as_raw_fd();
        let leaked = probe_child(target, Ok(4));
        let closed = !probe_child(target, Ok(target + 1));

        assert!(
            leaked,
            "a bound truncated below fd {target} must leak it — otherwise this \
             test proves nothing about clamping"
        );
        assert!(
            closed,
            "the honest bound must close fd {target} in the child"
        );
    }

    /// End-to-end fail-closed for the case the brief names explicitly: the
    /// required range exceeds the supported range. Planned by
    /// [`plan_sweep_bound`], dispatched by [`install`] (the production path),
    /// and the spawn must fail rather than sweep what fits.
    #[test]
    fn a_required_range_wider_than_the_supported_range_refuses_the_spawn() {
        let plan = plan_sweep_bound(Some(SWEEP_CAP + 1), highest_open_fd())
            .map(|bound| libc::c_int::try_from(bound).unwrap());
        assert_eq!(plan, Err(Refusal::RangeExceedsSweepCap));

        let mut cmd = Command::new("/bin/bash");
        cmd.arg("-c")
            .arg("exit 0")
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        install(&mut cmd, plan);
        let err = cmd
            .spawn()
            .expect_err("required > supported must refuse the confined spawn");
        assert_eq!(err.raw_os_error(), Some(libc::EMFILE));
    }

    /// A soft limit *lowered* after descriptors were opened must not shrink the
    /// bound below the live table — the enumeration leg is what covers that
    /// case, and dropping it would silently leak every descriptor above the new
    /// limit. Uses the real `/dev/fd` enumeration with a synthetic (lowered)
    /// allocation limit, so no process-wide `setrlimit` is needed.
    #[test]
    fn a_lowered_allocation_limit_never_shrinks_the_bound_below_the_open_table() {
        let _guard = fd_lock();
        let Some(held) = duplicate_above_table(
            "a_lowered_allocation_limit_never_shrinks_the_bound_below_the_open_table",
            16,
            OnExec::Close,
        ) else {
            return;
        };
        let target = held.as_raw_fd();
        let bound = plan_sweep_bound(Some(4), highest_open_fd());
        // Other threads can hold descriptors above our target during enumeration.
        let bound = bound.expect("the lowered allocation limit must still yield a sweep bound");
        assert!(
            bound > u64::try_from(target).unwrap(),
            "bound {bound} must cover fd {target}, which predates the lowered limit"
        );
    }

    /// Read the test expectation independently of the planner's sysctl reader.
    #[cfg(target_os = "macos")]
    fn observed_kernel_ceiling() -> u64 {
        let out = Command::new("/usr/sbin/sysctl")
            .args(["-n", "kern.maxfilesperproc"])
            .output()
            .expect("run sysctl for kern.maxfilesperproc");
        assert!(
            out.status.success(),
            "sysctl kern.maxfilesperproc failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        std::str::from_utf8(&out.stdout)
            .expect("sysctl output must be UTF-8")
            .trim()
            .parse()
            .expect("kern.maxfilesperproc must be an unsigned integer")
    }

    #[cfg(target_os = "macos")]
    fn nofile_limit() -> libc::rlimit {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: getrlimit writes the limit into this stack struct.
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
            0
        );
        limit
    }

    #[cfg(target_os = "macos")]
    fn set_soft_limit(test: &str, soft: u64) -> bool {
        let mut limit = nofile_limit();
        limit.rlim_cur = soft;
        // SAFETY: setrlimit reads the initialized struct. Only the fixture
        // child changes its limit, and the hard limit is preserved.
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) } == -1 {
            let error = io::Error::last_os_error();
            skip_or_fail_fixture(
                test,
                &format!(
                    "need soft RLIMIT_NOFILE {soft} (hard {}): {error}",
                    limit.rlim_max
                ),
            );
            return false;
        }
        assert_eq!(nofile_limit().rlim_cur, soft, "fixture soft limit");
        true
    }

    /// Regression for #577. Hold an fd across a real soft-limit reduction
    /// so a planner that omits enumeration necessarily misses it.
    #[cfg(target_os = "macos")]
    #[test]
    fn plan_covers_an_fd_held_across_a_soft_limit_reduction() {
        const TEST: &str = "sweep::tests::plan_covers_an_fd_held_across_a_soft_limit_reduction";
        if !isolated::in_child(TEST, crate::deny_inherited_fds) {
            return;
        }
        const LOW: u64 = 8;
        if nofile_limit().rlim_cur < LOW + 2 && !set_soft_limit(TEST, LOW + 2) {
            return;
        }
        let held = duplicate_at_least(LOW as libc::c_int + 1, OnExec::Close)
            .expect("fixture needs a free descriptor above the reduced soft limit");
        if !set_soft_limit(TEST, LOW) {
            return;
        }
        let bound = plan().expect("plan after lowering the soft limit");
        let target = held.as_raw_fd();
        assert!(
            bound > target,
            "bound {bound} must cover held fd {target} above soft limit {LOW}"
        );
    }

    /// Regression for #577. The historical clamp differs from the kernel
    /// ceiling when kern.maxfilesperproc is below SWEEP_CAP and the child
    /// can set a soft RLIMIT_NOFILE above kern.maxfilesperproc.
    #[cfg(target_os = "macos")]
    #[test]
    fn plan_uses_the_kernel_ceiling_with_a_higher_soft_limit() {
        const TEST: &str = "sweep::tests::plan_uses_the_kernel_ceiling_with_a_higher_soft_limit";
        if !isolated::in_child(TEST, crate::deny_inherited_fds) {
            return;
        }
        let maxfiles = observed_kernel_ceiling();
        if maxfiles >= SWEEP_CAP {
            skip_or_fail_fixture(TEST, "kern.maxfilesperproc must be below SWEEP_CAP");
            return;
        }
        if nofile_limit().rlim_cur <= maxfiles && !set_soft_limit(TEST, maxfiles + 1) {
            return;
        }
        assert!(highest_open_fd().expect("enumerate the child's table") < maxfiles);
        assert_eq!(
            plan(),
            Ok(maxfiles as libc::c_int),
            "plan must use kern.maxfilesperproc with a higher soft limit"
        );
    }

    /// Check the plan against the allocation ceiling and the live table on
    /// this runner with its ordinary limits and concurrent descriptor use.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_planned_bound_tracks_the_kernel_ceiling_rather_than_a_constant() {
        let _guard = fd_lock();
        let maxfiles = observed_kernel_ceiling();
        let lim = nofile_limit();
        let soft = if lim.rlim_cur == libc::RLIM_INFINITY {
            None
        } else {
            Some(lim.rlim_cur)
        };
        let expected_alloc = soft.map_or(maxfiles, |soft| soft.min(maxfiles));

        // Descriptors above the allocation ceiling can close, but new ones
        // cannot open there. The later snapshot supplies a lower bound on the
        // plan and the earlier snapshot an upper bound. Both equal the ceiling
        // when it covers the open table. If fd 80 survives planning at ceiling
        // 64 but closes before the last sample, this range also admits 64.
        let highest_before = highest_open_fd().expect("/dev/fd must be enumerable");
        let planned = u64::try_from(plan().expect("macOS must plan a sweepable bound")).unwrap();
        let highest_after = highest_open_fd().expect("/dev/fd must be enumerable");
        let bounds = expected_alloc.max(highest_after + 1)..=expected_alloc.max(highest_before + 1);
        assert!(
            bounds.contains(&planned),
            "planned bound {planned} must be in {bounds:?} for kernel ceiling {expected_alloc} \
             and highest fds {highest_before} before planning and {highest_after} after"
        );
    }
}
