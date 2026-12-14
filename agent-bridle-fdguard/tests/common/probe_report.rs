//! Parsing for the probe child's stdout report.
//!
//! The hostile-descriptor child prints one
//! `FDPROBE <n> open cloexec=<0|1> wrote=<n>` or `FDPROBE <n> closed` line per
//! requested descriptor, then `PROBE_DONE`. The inheritance child prints the
//! shorter `FDPROBE <n> open|closed` form. The parser locates the marker
//! rather than assuming a line start, because the harness's own output and the
//! probe write itself can share a line.

use std::collections::BTreeMap;
use std::os::fd::RawFd;

/// What the child reported for each probed descriptor: `Some(wrote)` if the
/// descriptor was open in the child, `None` if it was closed.
pub type ProbeReport = BTreeMap<RawFd, Option<isize>>;

/// Why a child's report is not a complete answer about the requested fds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeReportError {
    /// No row for a requested descriptor.
    MissingRow(RawFd),
    /// A row for a descriptor that was never requested.
    UnknownFd(RawFd),
    /// More than one row for the same requested descriptor.
    DuplicateRow(RawFd),
    /// A row whose state is neither `open` nor `closed`.
    UnknownState { fd: RawFd, state: String },
    /// A row that does not carry the marker and an integer descriptor.
    MalformedRow(String),
}

impl std::fmt::Display for ProbeReportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingRow(fd) => write!(f, "missing FDPROBE row for fd {fd}"),
            Self::UnknownFd(fd) => write!(f, "FDPROBE row for unrequested fd {fd}"),
            Self::DuplicateRow(fd) => write!(f, "duplicate FDPROBE row for fd {fd}"),
            Self::UnknownState { fd, state } => {
                write!(f, "unknown FDPROBE state {state:?} for fd {fd}")
            }
            Self::MalformedRow(line) => write!(f, "malformed FDPROBE row: {line:?}"),
        }
    }
}

impl std::error::Error for ProbeReportError {}

/// Parse the child's report for each requested descriptor.
///
/// The caller has already checked the child's exit status and the `PROBE_DONE`
/// marker; this parser enforces that the rows themselves are a complete
/// answer: exactly one well-formed row per requested descriptor, no rows for
/// unrequested descriptors, no duplicates, and every state `open` or `closed`.
pub fn parse_probe_report(text: &str, targets: &[RawFd]) -> Result<ProbeReport, ProbeReportError> {
    let mut report = ProbeReport::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace().skip_while(|t| *t != "FDPROBE");
        if parts.next() != Some("FDPROBE") {
            continue;
        }
        let Some(fd) = parts.next().and_then(|f| f.parse::<RawFd>().ok()) else {
            return Err(ProbeReportError::MalformedRow(line.to_string()));
        };
        if !targets.contains(&fd) {
            return Err(ProbeReportError::UnknownFd(fd));
        }
        if report.contains_key(&fd) {
            return Err(ProbeReportError::DuplicateRow(fd));
        }
        let state = parts.next();
        let rest: Vec<&str> = parts.collect();
        let malformed = || ProbeReportError::MalformedRow(line.to_string());
        match state {
            Some("closed") if rest.is_empty() => {
                report.insert(fd, None);
            }
            // The inheritance child stops at `open`: it never attempts a
            // write, the documented `wrote=-1` meaning.
            Some("open") if rest.is_empty() => {
                report.insert(fd, Some(-1));
            }
            // The hostile-descriptor child adds exactly these two fields.
            Some("open") => {
                let [cloexec, wrote] = rest.as_slice() else {
                    return Err(malformed());
                };
                if !matches!(*cloexec, "cloexec=0" | "cloexec=1") {
                    return Err(malformed());
                }
                let wrote = wrote
                    .strip_prefix("wrote=")
                    .and_then(|w| w.parse::<isize>().ok())
                    .ok_or_else(malformed)?;
                report.insert(fd, Some(wrote));
            }
            Some("closed") => return Err(malformed()),
            _ => {
                return Err(ProbeReportError::UnknownState {
                    fd,
                    state: state.unwrap_or("<missing>").to_string(),
                });
            }
        }
    }
    for target in targets {
        if !report.contains_key(target) {
            return Err(ProbeReportError::MissingRow(*target));
        }
    }
    Ok(report)
}
