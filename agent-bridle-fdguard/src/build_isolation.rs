//! Child-side private loopback, scratch, PTYs and identity, with the existing floor on error.
//! Allocation happens before fork. Private-mount rules bind descriptors opened
//! after mounting, before either fence. No host or parent namespace is changed.
//!
//! Private PID namespace: the hook's process stays in the host PID namespace
//! as a relay that never execs. It forks an init (PID 1, also never exec'd)
//! and then the payload (PID 2), which finishes the hook and is the process
//! std execs. The relay mirrors the payload's wait status; the relay's death
//! by any means ends init, and the kernel then kills every member of the
//! namespace.

use std::ffi::{CStr, CString, OsStr};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

mod pid_namespace;
pub use pid_namespace::{StartupReport, STARTUP_REPORT_TAG};

/// Private pre-exec signal: namespace setup failed before any program ran.
pub const RETRY_DENY_ALL: i32 = libc::ENONET;

/// Directory controls needed to decide whether private mounts hide build inputs.
/// Shared with worker bootstrap; loader and authentication controls are excluded.
pub fn is_path_env(name: &OsStr) -> bool {
    name.as_bytes().ends_with(b"HOME")
        || [
            "HOME",
            "TMPDIR",
            "TMP",
            "TEMP",
            "XDG_RUNTIME_DIR",
            "PATH",
            "CARGO_TARGET_DIR",
            "VIRTUAL_ENV",
            "SDKROOT",
            "DOTNET_ROOT",
            "GOPATH",
            "GOROOT",
        ]
        .iter()
        .any(|key| name == OsStr::new(key))
}

/// All I/O is injected so the pre-fork choice is tested without host state.
fn needs_fallback<'a, 'b>(
    identity_available: bool,
    cwd: &Path,
    mut roots: impl Iterator<Item = &'a Path>,
    env: impl Iterator<Item = (&'b OsStr, &'b OsStr)>,
    private_scratch: &[PathBuf],
    mut canonicalize: impl FnMut(&Path) -> io::Result<PathBuf>,
) -> bool {
    if !identity_available || cwd.components().any(|part| part == Component::ParentDir) {
        return true;
    }
    let spelling = cwd;
    let Ok(cwd) = canonicalize(cwd) else {
        return true;
    };
    if temporary_root(spelling).is_some() || temporary_root(&cwd).is_some() {
        return true;
    }
    let mut hidden = |path: &Path, scratch_allowed: bool| {
        let path = cwd.join(path);
        if path.components().any(|part| part == Component::ParentDir) {
            return true;
        }
        // A path that does not exist holds nothing a private mount could hide:
        // judge it by its nearest existing ancestor. A stale `PATH` entry must
        // not cost the build its private mode. Any other failure stays covered.
        let mut existing = path.as_path();
        let resolved = loop {
            match canonicalize(existing) {
                Ok(resolved) => break resolved,
                Err(error) if error.kind() == io::ErrorKind::NotFound => match existing.parent() {
                    Some(parent) => existing = parent,
                    None => return true,
                },
                Err(_) => return true,
            }
        };
        // Only the exact, existing, canonical run directory supplied by the
        // trusted owner is empty scratch. Neighbors, descendants, aliases and
        // missing paths retain the covered-input decision.
        if scratch_allowed
            && existing == path
            && resolved == path
            && private_scratch.contains(&path)
        {
            return false;
        }
        // A covered spelling disappears even if its symlink points out.
        temporary_root(&path).is_some() || temporary_root(&resolved).is_some()
    };
    roots.any(|path| hidden(path, true))
        || env
            .filter(|(name, _)| is_path_env(name))
            .any(|(name, value)| {
                if name == "PATH" || name == "GOPATH" {
                    std::env::split_paths(value).any(|path| hidden(&path, false))
                } else {
                    let temporary = ["HOME", "TMPDIR", "TMP", "TEMP", "XDG_RUNTIME_DIR"]
                        .iter()
                        .any(|key| name == OsStr::new(key));
                    hidden(Path::new(value), temporary)
                }
            })
}

/// Private mode's banner, returned to the launcher. Each bind the child
/// attached adds a line after it:
/// `Build isolation: <source> bound read-only over <target>.`
pub const PRIVATE: &str = "Build isolation: private loopback only; private tmpfs /tmp (2 GiB) and /dev/shm (256 MiB); private devpts (64 PTYs); private account files; private process IDs (this build's processes only), and the command starts only once a private /proc is mounted; external networking unavailable.\n";
pub const FALLBACK: &str = "Build isolation: deny-all fallback; loopback, private scratch and private PTYs unavailable; host process IDs remain visible and signalable. Local tests may fail because of this fence.\n";

/// One mode's fences: the Landlock ruleset the child restricts itself to
/// and the seccomp network program it applies.
pub struct Fences {
    /// The prepared Landlock ruleset; the child restricts itself to it last,
    /// just before exec.
    pub filesystem: OwnedFd,
    /// The seccomp program, applied before the ruleset.
    pub network: seccompiler::BpfProgram,
}

/// Both modes' fences, and private mode's binds, as one argument: every call
/// site names each mode.
pub struct BuildFences {
    /// Private mode's fences. The child first adds its private mounts' rules
    /// to the ruleset, and applies the program in its own network namespace.
    pub private: Fences,
    /// Private mode only: files attached under a second name in the child's
    /// own mount namespace, after its private mounts and account files and
    /// before either fence. The fallback child has no mount namespace and
    /// sees no binding.
    pub private_binds: Vec<SameObjectBind>,
    /// The fallback's fences. The fallback child shares the host network
    /// namespace, so its program must be the deny-all.
    pub fallback: Fences,
}

/// One regular file a private build must reach under a second name: `source`
/// is attached read-only over `target` in the child's own mount namespace,
/// before either fence. The caller verified both in the host namespace and
/// keeps them open here. The child inherits a mount, never a claim: nothing
/// about the pair is written to the environment, a file or a message.
/// A bind is a grant: the child reaches `source` under the rules that cover
/// `target`'s directories, so a caller binds only what the build may already
/// read there.
pub struct SameObjectBind {
    source: (CString, OwnedFd),
    target: (CString, OwnedFd),
}

impl SameObjectBind {
    /// Each path is the absolute, canonical spelling of the held file beside it.
    pub fn new(
        source_path: &std::path::Path,
        source: OwnedFd,
        target_path: &std::path::Path,
        target: OwnedFd,
    ) -> io::Result<Self> {
        let spell = |path: &std::path::Path, held| match CString::new(path.as_os_str().as_bytes()) {
            Ok(spelling) if path.is_absolute() => Ok((spelling, held)),
            _ => Err(io::Error::from_raw_os_error(libc::EINVAL)),
        };
        Ok(Self {
            source: spell(source_path, source)?,
            target: spell(target_path, target)?,
        })
    }
}

/// Install the prepared filesystem fence after new user, network and mount
/// namespaces, with private tmpfs/devpts grants bound after mounting, in a
/// private PID namespace with its own read-only `/proc`. Namespace setup errors
/// return RETRY_DENY_ALL before exec; the caller sets the returned flag and
/// spawns a fresh child under the `fallback` fences. Fence installation
/// errors refuse exec entirely. Host terminals and non-AF_UNIX sockets on stdio
/// refuse exec in both private and fallback modes. A binding in
/// `private_binds` that cannot be attached exactly is a setup error, so private
/// mode never runs with a partial or substituted view.
/// `deny_inherited_fds` must also be installed by the confined spawn funnel.
///
/// In private mode the spawned process is a relay: it stays in the caller's
/// PID namespace under both `fallback` fences, never execs, and exits as the
/// payload (PID 2, the process released to exec the program) did. After hardening
/// and closing its ambient descriptors, the relay sends one record, then lets
/// the payload proceed toward exec. The caller must consume the returned
/// [`StartupReport`] with the spawned relay before accepting the pidfds.
/// Release grants permission to continue through pre-exec. Only the new image
/// can witness entry. Validate the member record inside [`StartupReport::accept_release`].
/// The relay confirms release on an independent socket. On startup failure
/// it kills and collects the payload, collects init, and reports the refusal.
/// The caller presents [`StartupReport::private_banner`] after the complete
/// private handoff, or [`FALLBACK`] after a successful fallback spawn.
/// The startup record on the confirmed receiver carries
/// the relay's kernel credentials: [`STARTUP_REPORT_TAG`], init's and the
/// payload's pids as native-endian `u32`s, and a pidfd for each. The receiver
/// is `None` when the fallback is chosen here, before fork.
///
/// Preconditions:
/// - the command's environment is cleared and set explicitly, because the
///   fallback choice judges only variables set on the command;
/// - the working directory and environment are final when `confine` is called:
///   both are read then. The working directory is checked again in the child;
///   a variable set later is not judged;
/// - `private.filesystem` serves one command only: each private child adds its
///   private mounts' rules to it, so a reused ruleset carries them along;
/// - keep the receiver open through release confirmation. A private launch
///   requires a waitable SIGCHLD disposition from preparation through spawn.
///
/// The fallback choice is a heuristic over the working directory, the roots and
/// the directory variables [`is_path_env`] names. A /tmp input named anywhere
/// else (argv, an unlisted variable) is hidden in private mode, which fails the
/// build but never widens a grant.
pub fn confine<'a>(
    command: &mut Command,
    fences: BuildFences,
    scratch: (u64, &[PathBuf]),
    roots: impl Iterator<Item = &'a Path>,
) -> io::Result<(Arc<AtomicBool>, Option<StartupReport>)> {
    confine_inner(command, fences, scratch, roots, None)
}

/// Prepare a one-spawn command with a parent-owned shutdown endpoint.
/// Shutting down its write half ends init's lifeline even if the startup
/// report and all attempts to acquire a relay handle fail.
pub fn confine_with_shutdown<'a>(
    command: &mut Command,
    fences: BuildFences,
    scratch: (u64, &[PathBuf]),
    roots: impl Iterator<Item = &'a Path>,
) -> io::Result<(Arc<AtomicBool>, Option<StartupReport>, UnixStream)> {
    let (init, shutdown) = UnixStream::pair()?;
    // Neither endpoint may occupy a standard stream during spawn.
    let above_stdio = |socket: UnixStream| {
        if socket.as_raw_fd() < 3 {
            socket.try_clone()
        } else {
            Ok(socket)
        }
    };
    let init = above_stdio(init)?;
    let shutdown = above_stdio(shutdown)?;
    let (fallback, report) = confine_inner(command, fences, scratch, roots, Some(init))?;
    Ok((fallback, report, shutdown))
}

fn confine_inner<'a>(
    command: &mut Command,
    fences: BuildFences,
    (scratch_access, private_scratch): (u64, &[PathBuf]),
    roots: impl Iterator<Item = &'a Path>,
    shutdown: Option<UnixStream>,
) -> io::Result<(Arc<AtomicBool>, Option<StartupReport>)> {
    // Map to the same numeric identity so build tools do not suddenly run as
    // uid 0. Kernel credentials continue to name the original host identity.
    let uid = unsafe { libc::geteuid() };
    let gid = unsafe { libc::getegid() };
    // NSS may allocate, load modules or contact a service: resolve only here,
    // before fork. A failed lookup selects the same fresh-child fallback.
    let identity = account_files(uid, gid);
    // The kernel's addresses of this process's argv, for init to clear in its
    // copy. A denied or malformed stat selects the fallback, never a guess.
    let argv = std::fs::read_to_string("/proc/self/stat")
        .ok()
        .and_then(|stat| pid_namespace::argv_range(&stat));
    // Restore only the caller-owned run directories, never values discovered
    // in the child environment. All allocation and validation precede fork.
    let empty_dirs = empty_scratch_dirs(private_scratch);
    // The spawn funnel clears ambient env and supplies the effective values,
    // including the worker's eventual directory controls. Decide before fork:
    // a covered input must retain its host view and its original grant rules.
    let use_fallback = Arc::new(AtomicBool::new(needs_fallback(
        identity.is_ok() && empty_dirs.is_ok() && argv.is_some(),
        command.get_current_dir().unwrap_or(Path::new(".")),
        roots,
        command
            .get_envs()
            .filter_map(|(key, value)| value.map(|value| (key, value))),
        private_scratch,
        |path| path.canonicalize(),
    )));
    let empty_dirs = empty_dirs.unwrap_or_default();
    // Only a child that may run private reports. The harness's copy of the
    // sender lives in the hook and closes with the command.
    let (report, sender) = if use_fallback.load(Ordering::Relaxed) {
        (None, None)
    } else {
        let (mut receiver, sender) = pid_namespace::report_channel()?;
        for bind in &fences.private_binds {
            for part in [
                b"Build isolation: ".as_slice(),
                bind.source.0.as_bytes(),
                b" bound read-only over ",
                bind.target.0.as_bytes(),
                b".\n",
            ] {
                receiver.banner.extend_from_slice(part);
            }
        }
        (Some(receiver), Some(sender))
    };
    let child_fallback = Arc::clone(&use_fallback);
    let uid_map = format!("{uid} {uid} 1\n").into_bytes();
    let gid_map = format!("{gid} {gid} 1\n").into_bytes();
    // SAFETY: the hook uses fork-safe operations, stack storage and preallocated
    // rules/maps. Owned rule fds outlive the hook and remain CLOEXEC. No locks,
    // allocation, environment mutation or Rust stdio occur after fork.
    unsafe {
        command.pre_exec(move || {
            // The common fd guard closes >=3 at exec. Stdio is delegated and
            // survives, so refuse host terminals and network sockets there too.
            // AF_UNIX is needed for the authenticated worker-control channel.
            for fd in 0..3 {
                let mut terminal = std::mem::MaybeUninit::<libc::termios>::uninit();
                if libc::tcgetattr(fd, terminal.as_mut_ptr()) == 0 {
                    return Err(io::Error::from_raw_os_error(libc::EACCES));
                }
                let error = io::Error::last_os_error();
                if !matches!(error.raw_os_error(), Some(libc::ENOTTY | libc::EBADF)) {
                    return Err(error);
                }
                let mut domain = 0;
                let mut size = std::mem::size_of_val(&domain) as libc::socklen_t;
                let result = libc::getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_DOMAIN,
                    (&mut domain as *mut i32).cast(),
                    &mut size,
                );
                if result == 0 && domain != libc::AF_UNIX {
                    return Err(io::Error::from_raw_os_error(libc::EACCES));
                }
                if result < 0 {
                    let error = io::Error::last_os_error();
                    if !matches!(error.raw_os_error(), Some(libc::ENOTSOCK | libc::EBADF)) {
                        return Err(error);
                    }
                }
            }
            let private_mode = !child_fallback.load(Ordering::Relaxed);
            let ruleset = fences.private.filesystem.as_raw_fd();
            if private_mode {
                namespace(&uid_map, &gid_map)
                    .and_then(|()| private_filesystems(ruleset, scratch_access, &empty_dirs))
                    .and_then(|()| {
                        let files = identity
                            .as_ref()
                            .map_err(|_| io::Error::from_raw_os_error(libc::EACCES))?;
                        private_identity(ruleset, scratch_access, files)
                    })
                    .and_then(|()| fences.private_binds.iter().try_for_each(bind_same_object))
                    .map_err(|_| io::Error::from_raw_os_error(RETRY_DENY_ALL))?;
                let missing = || io::Error::from_raw_os_error(RETRY_DENY_ALL);
                let sender = sender.as_ref().ok_or_else(missing)?;
                let argv = argv.as_ref().ok_or_else(missing)?;
                pid_namespace::private_pids(
                    &fences.fallback,
                    sender.raw(),
                    argv,
                    shutdown.as_ref().map(AsRawFd::as_raw_fd),
                )?;
                pid_namespace::private_proc(ruleset, scratch_access)
                    .map_err(|_| io::Error::from_raw_os_error(RETRY_DENY_ALL))?;
            }
            let fences = if private_mode {
                &fences.private
            } else {
                &fences.fallback
            };
            seccompiler::apply_filter(&fences.network)
                .map_err(|_| io::Error::from_raw_os_error(libc::EACCES))?;
            restrict(fences.filesystem.as_raw_fd())
        });
    }
    Ok((use_fallback, report))
}

fn temporary_root(path: &std::path::Path) -> Option<&'static std::path::Path> {
    [
        std::path::Path::new("/tmp"),
        std::path::Path::new("/dev/shm"),
    ]
    .into_iter()
    .find(|root| path.starts_with(root))
}

fn account_files(uid: libc::uid_t, gid: libc::gid_t) -> io::Result<[Vec<u8>; 2]> {
    // Bound NSS scratch storage; an oversized entry is a setup failure, never
    // a reason to import the host databases or truncate an account field.
    let mut buffer = vec![0; 65536];
    let mut user: libc::passwd = unsafe { std::mem::zeroed() };
    let mut group: libc::group = unsafe { std::mem::zeroed() };
    let mut user_ptr = std::ptr::null_mut();
    let mut group_ptr = std::ptr::null_mut();
    // SAFETY: reentrant NSS writes into these live records and scratch storage.
    // The owned line is completed before the buffer is reused for the group.
    let rc = unsafe {
        libc::getpwuid_r(
            uid,
            &mut user,
            buffer.as_mut_ptr(),
            buffer.len(),
            &mut user_ptr,
        )
    };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc));
    }
    if user_ptr.is_null()
        || user.pw_uid != uid
        || user.pw_gid != gid
        || [user.pw_name, user.pw_dir, user.pw_shell]
            .iter()
            .any(|p| p.is_null())
    {
        return Err(io::Error::from_raw_os_error(libc::ENOENT));
    }
    let passwd = unsafe {
        account_line(&[
            CStr::from_ptr(user.pw_name).to_bytes(),
            b"x",
            uid.to_string().as_bytes(),
            gid.to_string().as_bytes(),
            b"",
            CStr::from_ptr(user.pw_dir).to_bytes(),
            CStr::from_ptr(user.pw_shell).to_bytes(),
        ])?
    };
    let rc = unsafe {
        libc::getgrgid_r(
            gid,
            &mut group,
            buffer.as_mut_ptr(),
            buffer.len(),
            &mut group_ptr,
        )
    };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc));
    }
    if group_ptr.is_null() || group.gr_gid != gid || group.gr_name.is_null() {
        return Err(io::Error::from_raw_os_error(libc::ENOENT));
    }
    let group = unsafe {
        account_line(&[
            CStr::from_ptr(group.gr_name).to_bytes(),
            b"x",
            gid.to_string().as_bytes(),
            b"",
        ])?
    };
    Ok([passwd, group])
}

fn account_line(fields: &[&[u8]]) -> io::Result<Vec<u8>> {
    if fields.first().is_none_or(|name| name.is_empty())
        || fields.iter().any(|field| {
            field
                .iter()
                .any(|byte| matches!(byte, b':' | b'\n' | b'\r' | 0))
        })
    {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    let mut line = fields.join(&b':');
    line.push(b'\n');
    Ok(line)
}

fn private_identity(ruleset: i32, access: u64, files: &[Vec<u8>; 2]) -> io::Result<()> {
    for ((source, target), bytes) in [
        (c"/tmp/.agent-bridle-build-passwd", c"/etc/passwd"),
        (c"/tmp/.agent-bridle-build-group", c"/etc/group"),
    ]
    .into_iter()
    .zip(files)
    {
        // The source exists only in the freshly mounted private tmpfs. No build
        // code runs until both readonly mounts and their object grants succeed.
        let fd = unsafe {
            libc::open(
                source.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        check(fd)?;
        let result = (|| {
            let written = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
            if written != bytes.len() as isize {
                return Err(io::Error::from_raw_os_error(libc::EIO));
            }
            check(unsafe { libc::fchmod(fd, 0o444) })?;
            check(unsafe {
                libc::mount(
                    source.as_ptr(),
                    target.as_ptr(),
                    std::ptr::null(),
                    libc::MS_BIND,
                    std::ptr::null(),
                )
            })?;
            check(unsafe {
                libc::mount(
                    std::ptr::null(),
                    target.as_ptr(),
                    std::ptr::null(),
                    libc::MS_BIND
                        | libc::MS_REMOUNT
                        | libc::MS_RDONLY
                        | libc::MS_NOSUID
                        | libc::MS_NODEV
                        | libc::MS_NOEXEC,
                    std::ptr::null(),
                )
            })?;
            // Remove the writable-mount alias before granting the readonly one.
            check(unsafe { libc::unlink(source.as_ptr()) })?;
            let read = access & u64::from(linux_raw_sys::landlock::LANDLOCK_ACCESS_FS_READ_FILE);
            if read != 0 {
                grant_private_mount(ruleset, read, target)?;
            }
            Ok(())
        })();
        unsafe { libc::close(fd) };
        result?;
    }
    Ok(())
}

fn empty_scratch_dirs(scratch: &[PathBuf]) -> io::Result<Vec<CString>> {
    let mut directories = Vec::new();
    for path in scratch {
        if !path.is_absolute() || path.components().any(|part| part == Component::ParentDir) {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        let Some(root) = temporary_root(path) else {
            continue;
        };
        for parent in path.ancestors().take_while(|path| *path != root) {
            directories.push(
                CString::new(parent.as_os_str().as_bytes())
                    .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?,
            );
        }
    }
    // Parents first; no host contents are copied.
    directories.sort();
    directories.dedup();
    Ok(directories)
}

fn private_filesystems(ruleset: i32, access: u64, empty_dirs: &[CString]) -> io::Result<()> {
    // SAFETY: only the new mount namespace is affected; propagation is made
    // private recursively BEFORE the first mount, so no event reaches the host.
    check(unsafe {
        libc::mount(
            std::ptr::null(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        )
    })?;
    for (path, options) in [
        // Four concurrent debug-executable copies exceeded 1 GiB in acceptance.
        (c"/tmp", c"size=2g,nr_inodes=65536,mode=0700"),
        (c"/dev/shm", c"size=256m,nr_inodes=16384,mode=0700"),
    ] {
        check(unsafe {
            libc::mount(
                c"tmpfs".as_ptr(),
                path.as_ptr(),
                c"tmpfs".as_ptr(),
                libc::MS_NOSUID | libc::MS_NODEV,
                options.as_ptr().cast(),
            )
        })?;
        grant_private_mount(ruleset, access, path)?;
    }
    // A fresh instance has its own slave indices and allocation limit. It must
    // permit device opens (no MS_NODEV), but neither set-id nor executable files.
    check(unsafe {
        libc::mount(
            c"devpts".as_ptr(),
            c"/dev/pts".as_ptr(),
            c"devpts".as_ptr(),
            libc::MS_NOSUID | libc::MS_NOEXEC,
            c"newinstance,ptmxmode=0666,mode=0600,max=64"
                .as_ptr()
                .cast(),
        )
    })?;
    check(unsafe {
        libc::mount(
            c"/dev/pts/ptmx".as_ptr(),
            c"/dev/ptmx".as_ptr(),
            std::ptr::null(),
            libc::MS_BIND,
            std::ptr::null(),
        )
    })?;
    use linux_raw_sys::landlock::{
        LANDLOCK_ACCESS_FS_IOCTL_DEV, LANDLOCK_ACCESS_FS_READ_DIR, LANDLOCK_ACCESS_FS_READ_FILE,
        LANDLOCK_ACCESS_FS_WRITE_FILE,
    };
    // ABI 3/4 do not gate ioctls. If the prepared ruleset handles IOCTL_DEV
    // (ABI >=5), allow it only on the new instance and its ptmx bind alias.
    let terminal = access
        & u64::from(
            LANDLOCK_ACCESS_FS_READ_FILE
                | LANDLOCK_ACCESS_FS_WRITE_FILE
                | LANDLOCK_ACCESS_FS_IOCTL_DEV,
        );
    grant_private_mount(
        ruleset,
        terminal | (access & u64::from(LANDLOCK_ACCESS_FS_READ_DIR)),
        c"/dev/pts",
    )?;
    // Bind the source inode: /dev/ptmx can itself be a symlink on the host.
    grant_private_mount(ruleset, terminal, c"/dev/pts/ptmx")?;
    for path in empty_dirs {
        // SAFETY: paths were validated before fork; this is the private mount.
        let rc = unsafe { libc::mkdir(path.as_ptr(), 0o700) };
        if rc < 0 && io::Error::last_os_error().raw_os_error() != Some(libc::EEXIST) {
            check(rc)?;
        }
    }
    Ok(())
}

fn grant_private_mount(ruleset: i32, access: u64, path: &CStr) -> io::Result<()> {
    // SAFETY: the mount has succeeded in this child. The fd binds the private
    // object, never the host mount covered by it. The generated kernel ABI type
    // avoids a second handwritten Landlock layout. Close the fd on every path.
    let fd = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    check(fd)?;
    let rule = linux_raw_sys::landlock::landlock_path_beneath_attr {
        allowed_access: access,
        parent_fd: fd,
    };
    let result = check(unsafe {
        libc::syscall(
            libc::SYS_landlock_add_rule,
            ruleset,
            linux_raw_sys::landlock::landlock_rule_type::LANDLOCK_RULE_PATH_BENEATH,
            &rule,
            0,
        )
    } as i32);
    unsafe { libc::close(fd) };
    result
}

fn restrict(fd: i32) -> io::Result<()> {
    // SAFETY: fd is a live, prepared Landlock ruleset; flags are zero.
    check(unsafe { libc::syscall(libc::SYS_landlock_restrict_self, fd, 0) } as i32)
}

fn check(result: i32) -> io::Result<()> {
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn write_map(path: &std::ffi::CStr, bytes: &[u8]) -> io::Result<()> {
    // SAFETY: a static NUL-terminated path; the returned fd is local and closed
    // on every path. A short write is an error, never a successful mapping.
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
    check(fd)?;
    let written = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
    let result = if written == bytes.len() as isize {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(libc::EACCES))
    };
    unsafe { libc::close(fd) };
    result
}

fn namespace(uid: &[u8], gid: &[u8]) -> io::Result<()> {
    // Inspect the child's actual cwd after Command's chdir, including relative
    // paths and symlinks. Hiding a workspace would strand the build; fall back
    // rather than import host temporary content into a private mount.
    let mut cwd = [0; libc::PATH_MAX as usize];
    check(unsafe { libc::syscall(libc::SYS_getcwd, cwd.as_mut_ptr(), cwd.len()) } as i32)?;
    let cwd = unsafe { CStr::from_ptr(cwd.as_ptr()) };
    if temporary_root(std::path::Path::new(std::ffi::OsStr::from_bytes(
        cwd.to_bytes(),
    )))
    .is_some()
    {
        return Err(io::Error::from_raw_os_error(libc::ENOTSUP));
    }
    // SAFETY: only this fork child's namespaces change. Combined unshare must
    // succeed before any mapping or interface operation; no host interface can
    // ever be touched. A later error stays isolated and selects deny-all.
    check(unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET | libc::CLONE_NEWNS) })?;
    write_map(c"/proc/self/uid_map", uid)?;
    write_map(c"/proc/self/setgroups", b"deny")?;
    write_map(c"/proc/self/gid_map", gid)?;
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    check(fd)?;
    // SAFETY: zeroed ifreq has valid integer/union storage. Both ioctls use the
    // interface name and flags members; the socket belongs to the NEW netns.
    let mut interface: libc::ifreq = unsafe { std::mem::zeroed() };
    interface.ifr_name[0] = b'l' as libc::c_char;
    interface.ifr_name[1] = b'o' as libc::c_char;
    let result = (|| {
        check(unsafe { libc::ioctl(fd, libc::SIOCGIFFLAGS as libc::Ioctl, &mut interface) })?;
        unsafe { interface.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short };
        check(unsafe { libc::ioctl(fd, libc::SIOCSIFFLAGS as libc::Ioctl, &interface) })
    })();
    unsafe { libc::close(fd) };
    result
}

/// Runs with the new namespace's capabilities, before exec drops them and
/// before Landlock freezes the mount topology. Descriptors inherited from the
/// parent sit on the host's mounts and can be neither cloned nor covered here,
/// so each spelling is reopened in this namespace and accepted only as the
/// held object. The mount is made detached, restricted, then attached by
/// descriptor. Every descriptor is owned and closes on every path.
fn bind_same_object(bind: &SameObjectBind) -> io::Result<()> {
    use linux_raw_sys::general as sys;
    let source = reopen(&bind.source.0, &bind.source.1)?;
    let target = reopen(&bind.target.0, &bind.target.1)?;
    // SAFETY: raw syscalls on live owned descriptors, static empty paths and a
    // stack attribute of the stated size. No allocation after fork.
    unsafe {
        let mount = libc::syscall(
            libc::SYS_open_tree,
            source.as_raw_fd(),
            c"".as_ptr(),
            sys::AT_EMPTY_PATH | sys::OPEN_TREE_CLONE | sys::OPEN_TREE_CLOEXEC,
        ) as i32;
        check(mount)?;
        let mount = OwnedFd::from_raw_fd(mount);
        let attributes = sys::mount_attr {
            attr_set: (sys::MOUNT_ATTR_RDONLY | sys::MOUNT_ATTR_NOSUID | sys::MOUNT_ATTR_NODEV)
                as u64,
            attr_clr: 0,
            propagation: 0,
            userns_fd: 0,
        };
        check(libc::syscall(
            libc::SYS_mount_setattr,
            mount.as_raw_fd(),
            c"".as_ptr(),
            sys::AT_EMPTY_PATH,
            &attributes,
            std::mem::size_of_val(&attributes),
        ) as i32)?;
        check(libc::syscall(
            libc::SYS_move_mount,
            mount.as_raw_fd(),
            c"".as_ptr(),
            target.as_raw_fd(),
            c"".as_ptr(),
            sys::MOVE_MOUNT_F_EMPTY_PATH | sys::MOVE_MOUNT_T_EMPTY_PATH,
        ) as i32)?;
    }
    // The second name must now reach the held source, or no program runs.
    reopen(&bind.target.0, &bind.source.1).map(drop)
}

/// Open `path` in the current mount namespace with every symlink refused, and
/// return it only if it is the regular file `held` already names. A held
/// descriptor pins its inode, so equal device and inode means the same object.
fn reopen(path: &CStr, held: &OwnedFd) -> io::Result<OwnedFd> {
    let how = crate::beneath::OpenHow {
        flags: (libc::O_PATH | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve: libc::RESOLVE_NO_SYMLINKS,
    };
    let found = crate::beneath::openat2_fd(libc::AT_FDCWD, path, &how)?;
    let identity = |fd: &OwnedFd| {
        // SAFETY: zeroed stat is valid storage for fstat on a live descriptor.
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        check(unsafe { libc::fstat(fd.as_raw_fd(), &mut stat) })?;
        Ok::<_, io::Error>((stat.st_dev, stat.st_ino, stat.st_mode & libc::S_IFMT))
    };
    let seen = identity(&found)?;
    if seen == identity(held)? && seen.2 == libc::S_IFREG {
        Ok(found)
    } else {
        Err(io::Error::from_raw_os_error(libc::ESTALE))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_banner_states_proc_as_a_condition_of_running() {
        // The banner names /proc only inside the condition.
        assert_eq!(PRIVATE.matches("/proc").count(), 1, "{PRIVATE}");
        assert!(
            PRIVATE.contains("the command starts only once a private /proc is mounted"),
            "{PRIVATE}"
        );
    }

    #[test]
    fn covered_build_inputs_select_fallback_before_fork() {
        // Every path resolution is injected: no filesystem, NSS or process state.
        let resolve = |path: &std::path::Path| match path.to_str().unwrap() {
            "/missing"
            | "/missing/deeper"
            | "/missing/deeper/still"
            | "/symlink/missing"
            | "/tmp/missing"
            | "/opt/stale/bin"
            | "/opt/stale" => Err(io::Error::from_raw_os_error(libc::ENOENT)),
            "/unreadable" | "/unreadable/missing" => {
                Err(io::Error::from_raw_os_error(libc::EACCES))
            }
            "/symlink" => Ok(std::path::PathBuf::from("/tmp/tool")),
            "/tmp/outward" => Ok(std::path::PathBuf::from("/workspace/tool")),
            "/workspace/relative" => Ok(std::path::PathBuf::from("/dev/shm/tool")),
            _ => Ok(path.to_path_buf()),
        };
        for (identity, cwd, roots, expected) in [
            (true, "/workspace", vec![], false),
            (false, "/workspace", vec![], true),
            (true, "/tmp", vec![], true),
            (true, "/dev/shm/work", vec![], true),
            (true, "/symlink", vec![], true),
            (true, "/tmp/outward", vec![], true),
            (true, "/missing", vec![], true),
            (true, "/workspace", vec!["/tmp/write"], true),
            (true, "/workspace", vec!["/dev/shm/read"], true),
            (true, "/workspace", vec!["/symlink"], true),
            (true, "/workspace", vec!["/missing"], false),
            (true, "/workspace", vec!["/missing/deeper/still"], false),
            (true, "/workspace", vec!["/symlink/missing"], true),
            (true, "/workspace", vec!["/tmp/missing"], true),
            (true, "/workspace", vec!["/unreadable"], true),
            (true, "/workspace", vec!["/unreadable/missing"], true),
            (
                true,
                "/workspace",
                vec!["/tmp-other", "/dev/shm-other"],
                false,
            ),
        ] {
            assert_eq!(
                needs_fallback(
                    identity,
                    Path::new(cwd),
                    roots.iter().map(Path::new),
                    std::iter::empty(),
                    &[],
                    resolve,
                ),
                expected,
                "identity={identity}, cwd={cwd}, roots={roots:?}"
            );
        }
        for (key, value, expected) in [
            ("PATH", "/usr/bin:/tmp/bin", true),
            ("PATH", "/usr/bin:relative", true),
            ("PATH", ":/usr/bin:", false),
            ("CARGO_HOME", "/symlink", true),
            ("CARGO_HOME", "/tmp/outward", true),
            ("RUSTUP_HOME", "/dev/shm/rust", true),
            ("JAVA_HOME", "/tmp/java", true),
            ("PYTHONHOME", "/tmp/python", true),
            ("DOTNET_ROOT", "/tmp/dotnet", true),
            ("HOME", "/tmp/../workspace", true),
            ("PATH", "/usr/bin:/opt/stale/bin", false),
            ("PATH", "/usr/bin:/symlink/missing", true),
            ("TMPDIR", "/missing", false),
            ("TMPDIR", "/tmp/missing", true),
            ("TEMP", "/tmp/temp", true),
            ("TMP", "/dev/shm/temp", true),
            ("XDG_RUNTIME_DIR", "/tmp/runtime", true),
            ("CARGO_TARGET_DIR", "/tmp/target", true),
            ("VIRTUAL_ENV", "/tmp/venv", true),
            ("GOPATH", "/usr/go:/tmp/go", true),
            ("SDKROOT", "/tmp/sdk", true),
            ("UNRELATED", "/tmp/text", false),
        ] {
            assert_eq!(
                needs_fallback(
                    true,
                    Path::new("/workspace"),
                    std::iter::empty(),
                    [(OsStr::new(key), OsStr::new(value))].into_iter(),
                    &[],
                    resolve,
                ),
                expected,
                "{key}={value}"
            );
        }
        assert!(needs_fallback(
            false,
            Path::new("/workspace"),
            std::iter::empty(),
            std::iter::empty(),
            &[],
            |_| panic!("a known account failure must select fallback immediately"),
        ));
    }

    /// The real default-scratch and neighboring-grant probes ground this table.
    #[test]
    fn only_the_owned_empty_run_is_exempt_from_covered_inputs() {
        let scratch = [PathBuf::from("/tmp/managed/run")];
        let resolve = |path: &Path| match path.to_str().unwrap() {
            "/tmp/managed/missing" => Err(io::Error::from_raw_os_error(libc::ENOENT)),
            "/alias" => Ok(scratch[0].clone()),
            _ => Ok(path.to_owned()),
        };
        for (root, expected) in [
            ("/tmp/managed/run", false),
            ("/tmp/managed", true),
            ("/tmp/managed/neighbor", true),
            ("/tmp/managed/run/input", true),
            ("/tmp/managed/missing", true),
            ("/alias", true),
        ] {
            assert_eq!(
                needs_fallback(
                    true,
                    Path::new("/workspace"),
                    [Path::new(root)].into_iter(),
                    std::iter::empty(),
                    &scratch,
                    resolve
                ),
                expected,
                "{root}"
            );
        }
        for (name, value, expected) in [
            ("HOME", "/tmp/managed/run", false),
            ("TMPDIR", "/tmp/managed/run", false),
            ("TMP", "/tmp/managed/run", false),
            ("TEMP", "/tmp/managed/run", false),
            ("XDG_RUNTIME_DIR", "/tmp/managed/run", false),
            ("HOME", "/tmp/managed/run/child", true),
            ("HOME", "/alias", true),
            ("TMPDIR", "/tmp/managed/neighbor", true),
            ("CARGO_HOME", "/tmp/managed/run", true),
            ("PATH", "/usr/bin:/tmp/managed/run", true),
            ("GOPATH", "/tmp/managed/run", true),
        ] {
            assert_eq!(
                needs_fallback(
                    true,
                    Path::new("/workspace"),
                    std::iter::empty(),
                    [(OsStr::new(name), OsStr::new(value))].into_iter(),
                    &scratch,
                    resolve
                ),
                expected,
                "{name}={value}"
            );
        }
        assert!(
            needs_fallback(
                true,
                &scratch[0],
                std::iter::empty(),
                std::iter::empty(),
                &scratch,
                resolve
            ),
            "a workspace is never scratch"
        );
        let missing = [PathBuf::from("/tmp/managed/missing")];
        assert!(needs_fallback(
            true,
            Path::new("/workspace"),
            missing.iter().map(PathBuf::as_path),
            std::iter::empty(),
            &missing,
            resolve
        ));
        assert_eq!(
            empty_scratch_dirs(&scratch).unwrap(),
            [c"/tmp/managed".to_owned(), c"/tmp/managed/run".to_owned()]
        );
        assert!(empty_scratch_dirs(&[PathBuf::from("/var/tmp/run")])
            .unwrap()
            .is_empty());
        assert!(empty_scratch_dirs(&[PathBuf::from("/tmp/../run")]).is_err());
    }

    #[test]
    fn account_line_preserves_fields_without_adding_records() {
        assert_eq!(
            account_line(&[b"builder", b"x", b"1000", b"1000", b"", b"/build", b"/bin/sh"])
                .unwrap(),
            b"builder:x:1000:1000::/build:/bin/sh\n"
        );
        assert_eq!(
            account_line(&[b"builders", b"x", b"1000", b""]).unwrap(),
            b"builders:x:1000:\n"
        );
        assert_eq!(account_line(&[b"\xff", b""]).unwrap(), b"\xff:\n");
    }

    #[test]
    fn account_line_rejects_empty_names_and_injected_fields() {
        assert!(account_line(&[]).is_err());
        assert!(account_line(&[b"", b"x"]).is_err());
        for field in [b"other:0".as_slice(), b"\nother", b"\rother", b"\0other"] {
            assert!(account_line(&[b"builder", field]).is_err());
        }
    }

    /// Real files: the hook's only defence against a spelling that was
    /// redirected after the caller's check is that `reopen` compares objects.
    #[test]
    fn a_spelling_is_accepted_only_as_the_held_regular_file() {
        let directory = std::env::temp_dir().join(format!("fdguard-alias-{}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let spell = |name: &str| {
            let path = directory.join(name);
            (CString::new(path.as_os_str().as_bytes()).unwrap(), path)
        };
        let (held_spelling, held_path) = spell("held");
        let (other_spelling, other_path) = spell("other");
        let (link_spelling, link_path) = spell("link");
        std::fs::write(&held_path, b"same bytes").unwrap();
        std::fs::write(&other_path, b"same bytes").unwrap();
        std::os::unix::fs::symlink(&held_path, &link_path).unwrap();
        let held = OwnedFd::from(std::fs::File::open(&held_path).unwrap());
        let folder = OwnedFd::from(std::fs::File::open(&directory).unwrap());
        let directory_spelling = CString::new(directory.as_os_str().as_bytes()).unwrap();

        let refused = |result: io::Result<OwnedFd>| result.unwrap_err().raw_os_error();
        assert!(reopen(&held_spelling, &held).is_ok());
        assert_eq!(refused(reopen(&other_spelling, &held)), Some(libc::ESTALE));
        assert_eq!(refused(reopen(&link_spelling, &held)), Some(libc::ELOOP));
        assert_eq!(
            refused(reopen(&directory_spelling, &folder)),
            Some(libc::ESTALE),
            "only a regular file is ever bound"
        );
        let relative = SameObjectBind::new(
            std::path::Path::new("held"),
            held.try_clone().unwrap(),
            &other_path,
            held,
        );
        assert_eq!(
            relative.err().and_then(|error| error.raw_os_error()),
            Some(libc::EINVAL)
        );
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
