use std::process::Command;

/// Run a single test with its own descriptor table. The parent checks that
/// the named test actually ran, and forwards child diagnostics to libtest.
pub fn in_child(test: &str, prepare: fn(&mut Command)) -> bool {
    const CHILD: &str = "BRIDLE_FDGUARD_ISOLATED_TEST";
    if std::env::var(CHILD).as_deref() == Ok(test) {
        return true;
    }
    let mut cmd = Command::new(std::env::current_exe().expect("current test binary"));
    cmd.args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env(CHILD, test);
    prepare(&mut cmd);
    let output = cmd.output().expect("run isolated descriptor fixture");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stdout.contains("test result: ok. 1 passed;"),
        "{test} in child ({}):\n{stdout}{stderr}",
        output.status
    );
    eprint!("{stderr}");
    false
}
