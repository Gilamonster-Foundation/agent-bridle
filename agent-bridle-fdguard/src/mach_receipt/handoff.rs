//! A temporary, per-invocation launchd job. Only the supervisor bootstraps
//! a service. The worker and its helpers need one exact mach-lookup grant.
use super::{service, Locator};
use mach2::port::{mach_port_t, MACH_PORT_NULL};
use std::ffi::{c_char, CString, OsStr};
use std::io::{self, Write};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

const ENTRY: &str = "__agent_bridle_receipt_service";
pub(super) const SETUP: Duration = Duration::from_secs(5);
const GUIDANCE: &str = "macOS broker unavailable. Run in a user launchd domain, allow /bin/launchctl to bootstrap the job and call maybe_dispatch() at startup";

unsafe extern "C" {
    fn bridle_handoff(name: *const c_char, port: *mut mach_port_t, timeout_ns: i64) -> i32;
    fn bridle_serve(name: *const c_char, owner: libc::pid_t) -> i32;
}

fn exchange(name: &str, mut port: mach_port_t, timeout: Duration) -> io::Result<mach_port_t> {
    if timeout.is_zero() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    let name = CString::new(name).unwrap();
    let ns = timeout.as_nanos().min(i64::MAX as u128) as i64;
    // SAFETY: The fixed ASCII name and scalar live through the call. XPC
    // copies a supplied right or returns one owned send uref on success.
    // Its asynchronous callbacks keep neither pointer.
    let status = unsafe { bridle_handoff(name.as_ptr(), &mut port, ns) };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status));
    }
    Ok(port)
}

pub(super) fn lookup(locator: &Locator, timeout: Duration) -> io::Result<mach_port_t> {
    exchange(&service(locator), MACH_PORT_NULL, timeout)
}

fn wait_for_job(mut child: Child, deadline: Instant) -> io::Result<ExitStatus> {
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            let _ = child.kill();
            child.wait()?;
            return Err(io::ErrorKind::TimedOut.into());
        }
        std::thread::sleep(left.min(Duration::from_millis(2)));
    }
}

fn launchctl(
    action: &str,
    target: &str,
    file: Option<&OsStr>,
    deadline: Instant,
) -> io::Result<()> {
    let mut cmd = Command::new("/bin/launchctl");
    cmd.args([action, target])
        .args(file)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    crate::deny_inherited_fds(&mut cmd);
    if Instant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    let status = wait_for_job(cmd.spawn()?, deadline)?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "launchctl {action} failed ({status})"
        )))
    }
}

#[derive(Debug)]
pub(super) struct Job(String);

impl Job {
    pub(super) fn publish(
        locator: &Locator,
        port: mach_port_t,
        budget: Duration,
    ) -> io::Result<Self> {
        Self::start(&service(locator), port, budget.min(SETUP))
            .map_err(|e| io::Error::new(e.kind(), format!("{GUIDANCE}: {e}")))
    }

    fn start(name: &str, port: mach_port_t, budget: Duration) -> io::Result<Self> {
        let deadline = Instant::now() + budget;
        let executable = std::env::current_exe()?;
        let program = executable
            .to_str()
            .ok_or_else(|| io::Error::other("executable path is not UTF-8"))?
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;");
        // SAFETY: geteuid takes no pointers and has no preconditions.
        let domain = format!("user/{}", unsafe { libc::geteuid() });
        let owner = std::process::id();
        let mut file = tempfile::Builder::new()
            .rand_bytes(20)
            .suffix(".plist")
            .tempfile()?;
        // A service locator can collide. Make the *job* label private to
        // this attempt so even an interrupted bootstrap can be rolled back
        // without ever unloading an existing publisher for the same name.
        let label = format!(
            "{name}.{}",
            file.path().file_stem().unwrap().to_str().unwrap()
        );
        // The program is fixed to this executable. The service name is a
        // fixed prefix and hex digits. argv[0] identifies this one job.
        write!(
            file,
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Label</key><string>{label}</string>
<key>Program</key><string>{program}</string>
<key>ProgramArguments</key><array><string>{name}.{owner}</string><string>{ENTRY}</string></array>
<key>MachServices</key><dict><key>{name}</key><true/></dict>
<key>LimitLoadToSessionType</key><string>Background</string>
<key>ProcessType</key><string>Background</string>
<key>LaunchOnlyOnce</key><true/>
</dict></plist>"#
        )?;
        file.flush()?;
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        // launchd may have committed the job before launchctl reports success.
        let job = Self(format!("{domain}/{label}"));
        launchctl(
            "bootstrap",
            &domain,
            Some(file.path().as_os_str()),
            deadline,
        )?;
        exchange(
            name,
            port,
            deadline.saturating_duration_since(Instant::now()),
        )?;
        Ok(job)
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        // Also runs on failed publication. After a crash the single-use
        // service exits when the kernel reports the receive right gone.
        let _ = launchctl("bootout", &self.0, None, Instant::now() + SETUP);
    }
}

/// Handle the private listener invocation before the embedder starts. The
/// listener can only check in for its own launchd job. It runs no commands.
#[must_use]
pub fn maybe_serve() -> Option<i32> {
    let mut args = std::env::args_os();
    let job = args.next()?;
    if args.next()? != ENTRY || args.next().is_some() {
        return None;
    }
    let (name, owner) = job.to_str()?.rsplit_once('.')?;
    let hex = name.strip_prefix("org.gilamonster.bridle.")?;
    let owner = owner.parse::<libc::pid_t>().ok()?;
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) || owner <= 0 {
        return Some(1);
    }
    let name = CString::new(name).unwrap();
    // SAFETY: The name is a validated NUL-terminated string. The call
    // either fails immediately or serves for the lifetime of this process.
    Some(unsafe { bridle_serve(name.as_ptr(), owner) })
}

/// A stalled launchctl must consume only the remaining setup budget.
#[cfg(test)]
#[test]
fn expired_job_budget_reaps_the_subprocess() {
    let child = Command::new("/bin/sleep").arg("60").spawn().unwrap();
    let error = wait_for_job(child, Instant::now()).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}
