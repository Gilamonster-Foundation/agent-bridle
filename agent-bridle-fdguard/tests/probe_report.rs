//! Negative controls for the shared probe-report parser.
//!
//! Each control feeds `parse_probe_report` a transcript shaped like a child
//! that exited zero and printed `PROBE_DONE` (the callers check both before
//! parsing; only the transcript text reaches the parser), but whose `FDPROBE`
//! rows are incomplete or wrong. Each must be rejected.
#![cfg(any(target_os = "linux", target_os = "macos"))]

#[path = "common/probe_report.rs"]
mod probe_report;

use probe_report::{parse_probe_report, ProbeReportError};

/// A transcript with no `FDPROBE` row at all, only the completion marker.
#[test]
fn a_missing_row_is_rejected() {
    let transcript = "some child noise\nPROBE_DONE\n";
    let result = parse_probe_report(transcript, &[7]);
    let Err(err) = result else {
        panic!("a transcript with no row for fd 7 must be rejected, got Ok: {result:?}");
    };
    assert!(
        matches!(err, ProbeReportError::MissingRow(7)),
        "expected MissingRow(7), got {err:?}"
    );
}

/// A transcript whose requested fd is reported twice.
#[test]
fn a_duplicate_row_is_rejected() {
    let transcript =
        "\nFDPROBE 7 open cloexec=0 wrote=5\nFDPROBE 7 open cloexec=0 wrote=5\nPROBE_DONE\n";
    let result = parse_probe_report(transcript, &[7]);
    let Err(err) = result else {
        panic!("a duplicated row for fd 7 must be rejected, got Ok: {result:?}");
    };
    assert!(
        matches!(err, ProbeReportError::DuplicateRow(7)),
        "expected DuplicateRow(7), got {err:?}"
    );
}

/// A transcript that answers for an fd nobody asked about.
#[test]
fn a_row_for_an_unrequested_fd_is_rejected() {
    let transcript = "\nFDPROBE 8 closed\nPROBE_DONE\n";
    let result = parse_probe_report(transcript, &[7]);
    let Err(err) = result else {
        panic!("a row for unrequested fd 8 must be rejected, got Ok: {result:?}");
    };
    assert!(
        matches!(err, ProbeReportError::UnknownFd(8)),
        "expected UnknownFd(8), got {err:?}"
    );
}

/// A transcript whose state is neither `open` nor `closed`.
#[test]
fn an_unknown_state_is_rejected() {
    let transcript = "\nFDPROBE 7 maybe-open\nPROBE_DONE\n";
    let result = parse_probe_report(transcript, &[7]);
    let Err(err) = result else {
        panic!("an unknown state for fd 7 must be rejected, got Ok: {result:?}");
    };
    assert!(
        matches!(
            err,
            ProbeReportError::UnknownState {
                fd: 7,
                state: ref s
            } if s == "maybe-open"
        ) || matches!(err, ProbeReportError::MalformedRow(_)),
        "expected UnknownState for fd 7, got {err:?}"
    );
}

/// A row cut short, or with fields no child prints, is malformed: a hostile
/// row without its `wrote=` count must not read as "never wrote".
#[test]
fn a_truncated_or_padded_row_is_rejected() {
    for row in [
        "FDPROBE 7 open cloexec=0",
        "FDPROBE 7 open wrote=5",
        "FDPROBE 7 open cloexec=0 wrote=",
        "FDPROBE 7 open cloexec=0 wrote=5 extra",
        "FDPROBE 7 closed extra",
    ] {
        let transcript = format!("\n{row}\nPROBE_DONE\n");
        let result = parse_probe_report(&transcript, &[7]);
        assert!(
            matches!(result, Err(ProbeReportError::MalformedRow(_))),
            "{row:?} must be rejected as malformed, got {result:?}"
        );
    }
}

/// The positive control: each shape a child prints parses. The hostile row
/// carries its write count; the inheritance child's bare `open` has none.
#[test]
fn a_complete_report_parses() {
    let transcript =
        "\nFDPROBE 7 open cloexec=0 wrote=5\nFDPROBE 8 closed\nFDPROBE 9 open\nPROBE_DONE\n";
    let report = parse_probe_report(transcript, &[7, 8, 9]).expect("complete report parses");
    assert_eq!(report[&7], Some(5));
    assert_eq!(report[&8], None);
    assert_eq!(report[&9], Some(-1));
}
