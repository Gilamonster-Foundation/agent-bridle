//! Optional commit policy at the final argv boundary. The host selects this
//! per invocation. Reading a repository or backing out a pending operation
//! never requires a commit helper. No model-facing request field selects it.
use std::ffi::OsStr;
use std::path::Path;

const NEEDS_BROKER: &str = "Git commit creation requires a native commit broker. Stop and report this refusal to the operator. Do not retry through another command or tool.";

fn git_name(path: &Path) -> bool {
    path.file_name()
        .and_then(OsStr::to_str)
        .is_some_and(|name| {
            name.eq_ignore_ascii_case("git") || name.eq_ignore_ascii_case("git.exe")
        })
}

pub(super) fn check<T: AsRef<OsStr>>(
    program: &Path,
    args: &[T],
    prepared: bool,
) -> Result<(), &'static str> {
    if !git_name(program)
        && !(program.is_absolute() && program.canonicalize().is_ok_and(|p| git_name(&p)))
    {
        return Ok(());
    }
    let mut rest = args;
    while let Some((first, tail)) = rest.split_first() {
        let word = first
            .as_ref()
            .to_str()
            .ok_or("unrecognized Git invocation")?;
        match word {
            "-c" | "-C" | "--git-dir" | "--work-tree" | "--namespace" | "--config-env" => {
                rest = tail.get(1..).ok_or("missing Git option value")?;
            }
            "--no-pager"
            | "--paginate"
            | "-p"
            | "-P"
            | "--no-optional-locks"
            | "--bare"
            | "--literal-pathspecs"
            | "--glob-pathspecs"
            | "--noglob-pathspecs"
            | "--icase-pathspecs"
            | "--no-replace-objects"
            | "--no-lazy-fetch" => rest = tail,
            "--version" | "--help" | "--html-path" | "--man-path" | "--info-path" => return Ok(()),
            value
                if [
                    "--git-dir=",
                    "--work-tree=",
                    "--namespace=",
                    "--config-env=",
                    "--exec-path=",
                ]
                .iter()
                .any(|prefix| value.starts_with(prefix)) =>
            {
                rest = tail
            }
            "commit" if !prepared => return Err(NEEDS_BROKER),
            "merge" | "rebase" | "cherry-pick" | "revert" => {
                let [only] = tail else {
                    return Err(NEEDS_BROKER);
                };
                return match only.as_ref().to_str() {
                    Some("--abort" | "--quit") => Ok(()),
                    Some("--show-current-patch") if word == "rebase" => Ok(()),
                    _ => Err(NEEDS_BROKER),
                };
            }
            option if option.starts_with('-') => return Err("unrecognized Git global option"),
            _ => return Ok(()),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_broker_covers_only_plain_commit() {
        let git = Path::new("git");
        for broker in [false, true] {
            for verb in ["merge", "cherry-pick", "rebase", "revert"] {
                for flag in ["--abort", "--quit"] {
                    assert!(check(git, &["-C", ".", verb, flag], broker).is_ok());
                    assert!(check(git, &[verb, "-m", flag, "topic"], broker).is_err());
                }
                assert!(check(git, &[verb, "--continue"], broker).is_err());
            }
            assert_eq!(
                check(git, &["-c", "user.name=X", "commit", "-m", "x"], broker).is_ok(),
                broker
            );
            assert!(check(git, &["--no-pager", "status"], broker).is_ok());
            assert!(check(git, &["--unknown", "commit"], broker).is_err());
            assert!(check(Path::new("echo"), &["git", "merge", "topic"], broker).is_ok());
        }
    }
}
