//! Parse bounds: no source within the shell inspector's bounds overflows a
//! stack or runs the parser for seconds.
//!
//! A stack overflow aborts the whole process, so each deep source runs in a
//! child process (this test binary again), and the parent asserts that the
//! child exits.
#![cfg(feature = "brush")]

use std::process::Command;

use agent_bridle_tool_shell::{inspect_shell, literal_shell_word, lower_named_host_root_command};

/// The inspector's size bound and nesting-driver budget, restated so that
/// `the_bounds_are_pinned` pins their values.
const MAX_SOURCE_BYTES: usize = 32 * 1024;
const BUDGET: usize = 1024;
const BUDGET_REFUSAL: &str = "groups, expansions or compound commands";
const SHAPE_ENV: &str = "SHELL_INSPECT_BOUNDS_SHAPE";
const COUNT_ENV: &str = "SHELL_INSPECT_BOUNDS_COUNT";
const CHILD: &str = "bounds_child";

/// One shape per way brush-parser recurses, repeated `n` times.
fn shape(name: &str, n: usize) -> String {
    let r = |text: &str, count: usize| text.repeat(count);
    match name {
        // The tokenizer and the word grammar.
        "substitutions" => format!("echo {}x{}", r("$(", n), r(")", n)),
        "parameters" => format!("echo {}x{}", r("${x:-", n), r("}", n)),
        "legacy-arithmetic" => format!("echo {}1{}", r("$[", n), r("]", n)),
        "quoted-closers" => format!("echo {}", r("$( ')' ", n)),
        "extglobs" => format!("echo {}a{}", r("@(", n), r(")", n)),
        "brace-expansions" => format!("echo $x{}b{}", r("{a,", n), r("}", n)),
        // #557: a comment hides each `)`, so every `$(` stays open.
        "here-document-comments" => format!("cat <<E\n{}E\n", r("$(echo # )\n", n)),
        // The program grammar.
        "subshells-then-case" => format!("{}case x in {}esac", r("( ", n), r("p) ;; ", n)),
        "arithmetic-command-groups" => format!("(( {}1{} ))", r("(", n), r(")", n)),
        "brace-groups" => format!("{}echo;{}", r("{ ", n), r(" }", n)),
        "ifs" => format!("{}:", r("if ", n)),
        "continued-ifs" => format!("{}:", r("i\\\nf ", n)),
        "whiles" => format!("{}:{}", r("while :; do ", n), r("; done", n)),
        "fors" => format!("{}:{}", r("for x do ", n), r("; done", n)),
        "cases" => format!("{}:{}", r("case x in x) ", n), r(" ;; esac", n)),
        "functions" => format!("{}:{}", r("f() { ", n), r("; }", n)),
        "coprocs" => format!("{}:", r("coproc ", n)),
        "test-negations" => format!("[[ {}x ]]", r("! ", n)),
        "test-chain" => format!("[[ a{} ]]", r(" && a", n)),
        // The arithmetic grammar, which only the inspector runs.
        "arithmetic-negations" => format!("echo $(( {}1 ))", r("!", n)),
        "arithmetic-minus" => format!("echo $(( {}1 ))", r("- ", n)),
        "arithmetic-sum" => format!("echo $(( 1{} ))", r("+1", n)),
        "arithmetic-ternary" => format!("echo $(( {}1{} ))", r("1?", n), r(":1", n)),
        "declared-index" => format!("declare 'a[{}1]=1'", r("!", n)),
        "assigned-index" => format!("a[{}1]=1", r("- ", n)),
        "substring-offset" => format!("echo ${{x:{}1}}", r("- ", n)),
        other => panic!("unknown shape {other}"),
    }
}

const SHAPES: [&str; 26] = [
    "substitutions",
    "parameters",
    "legacy-arithmetic",
    "quoted-closers",
    "extglobs",
    "brace-expansions",
    "here-document-comments",
    "subshells-then-case",
    "arithmetic-command-groups",
    "brace-groups",
    "ifs",
    "continued-ifs",
    "whiles",
    "fors",
    "cases",
    "functions",
    "coprocs",
    "test-negations",
    "test-chain",
    "arithmetic-negations",
    "arithmetic-minus",
    "arithmetic-sum",
    "arithmetic-ternary",
    "declared-index",
    "assigned-index",
    "substring-offset",
];

/// The nesting drivers in `source`, counted as the inspector counts them.
fn drivers(source: &str) -> usize {
    let joined = source.replace("\\\n", "");
    let reserved = joined
        .split(|c: char| !c.is_ascii_lowercase())
        .filter(|word| {
            matches!(
                *word,
                "if" | "while" | "until" | "for" | "case" | "function" | "coproc"
            )
        })
        .count();
    reserved
        + joined
            .bytes()
            .filter(|byte| b"([{`!".contains(byte))
            .count()
}

/// The largest repetition count of `name` whose source `fits`.
fn largest(name: &str, fits: impl Fn(&str) -> bool) -> usize {
    let (mut low, mut high) = (0, MAX_SOURCE_BYTES);
    while low < high {
        let middle = (low + high).div_ceil(2);
        if fits(&shape(name, middle)) {
            low = middle;
        } else {
            high = middle - 1;
        }
    }
    low
}

/// Runs in a child process: inspects one source through each entry point on
/// a thread with a 2 MiB stack, the default for a spawned thread.
#[test]
#[ignore = "a child of every_source_within_the_bounds_parses_without_aborting"]
fn bounds_child() {
    let (Ok(name), Ok(count)) = (std::env::var(SHAPE_ENV), std::env::var(COUNT_ENV)) else {
        return;
    };
    let source = shape(&name, count.parse().expect("a repetition count"));
    let verdict = std::thread::Builder::new()
        .stack_size(2 << 20)
        .spawn(move || {
            let _ = lower_named_host_root_command(&source);
            let _ = literal_shell_word(&source);
            inspect_shell(&source).map_or_else(
                |error| error.message().to_owned(),
                |_| "inspected".to_owned(),
            )
        })
        .expect("spawn the inspecting thread")
        .join()
        .expect("join the inspecting thread");
    println!("verdict: {verdict}");
}

/// Runs `bounds_child` on `name` ×`count` and returns its verdict.
fn verdict_in_child(name: &str, count: usize) -> String {
    let output = Command::new(std::env::current_exe().expect("this test binary"))
        .args(["--ignored", "--exact", CHILD, "--nocapture"])
        .env(SHAPE_ENV, name)
        .env(COUNT_ENV, count.to_string())
        .output()
        .expect("run the child");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let verdict = stdout
        .lines()
        .find_map(|line| line.strip_prefix("verdict: "));
    match verdict {
        Some(verdict) if output.status.success() => verdict.to_owned(),
        _ => panic!(
            "`{name}` ×{count} did not finish: {}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        ),
    }
}

/// Before this fix most of these sources overflowed the stack and aborted
/// the process, at the size bound and well short of it: 200 commented `$(`
/// in a here-document, 200 `( ` before a 200-pattern `case`, or 300 `!` in
/// an index on a 2 MiB stack. Each shape runs twice: filling the size bound,
/// and holding as many nesting drivers as the budget admits, the deepest
/// parse the inspector still runs.
#[test]
fn every_source_within_the_bounds_parses_without_aborting() {
    for name in SHAPES {
        let at_size = largest(name, |source| source.len() <= MAX_SOURCE_BYTES);
        let at_budget = largest(name, |source| {
            source.len() <= MAX_SOURCE_BYTES && drivers(source) <= BUDGET
        });
        verdict_in_child(name, at_size);
        let verdict = verdict_in_child(name, at_budget);
        assert!(
            !verdict.contains(BUDGET_REFUSAL),
            "`{name}` ×{at_budget} is within the budget: {verdict}"
        );
    }
}

/// The restated bounds hold. Every driver counts, wherever it is: these
/// spellings nest nothing, yet `BUDGET` of them are inspected and one more
/// is refused.
#[test]
fn the_bounds_are_pinned() {
    let past_size = " ".repeat(MAX_SOURCE_BYTES + 1);
    let error = inspect_shell(&past_size).expect_err("past the size bound");
    assert!(error.message().contains("byte limit"), "{error}");
    for driver in [
        "\\(", "\\[", "\\{", "\\`", "\\!", "if", "while", "until", "for", "case", "function",
        "coproc", "i\\\nf",
    ] {
        let source = |count: usize| format!("echo {}", vec![driver; count].join(" "));
        inspect_shell(&source(BUDGET))
            .unwrap_or_else(|error| panic!("{driver:?} ×{BUDGET}: {error}"));
        let error = inspect_shell(&source(BUDGET + 1)).expect_err("one past the budget");
        assert!(
            error.message().contains(BUDGET_REFUSAL),
            "{driver:?}: {error}"
        );
    }
    let word = "\\(".repeat(BUDGET + 1);
    let error = literal_shell_word(&word).expect_err("one past the budget");
    assert!(error.message().contains(BUDGET_REFUSAL), "{error}");
    // Past the budget the lowering keeps the ordinary route, as past the
    // size bound.
    let command = |count: usize| format!("/bin/echo {}", vec!["\\("; count].join(" "));
    assert!(lower_named_host_root_command(&command(BUDGET))
        .unwrap()
        .is_some());
    assert_eq!(
        lower_named_host_root_command(&command(BUDGET + 1)).unwrap(),
        None
    );
}

/// Each `(` token still open at a `;` or the end doubled brush-parser's
/// parse: `( ` ×24 took 7.6 s.
#[test]
fn open_groups_are_refused_before_parsing() {
    let open = |count: usize| format!("{}x", "( ".repeat(count));
    for source in ["( ".repeat(24), open(9)] {
        let error = inspect_shell(&source).expect_err("too many open groups");
        assert!(error.message().contains("nests `(`"), "{source:?}: {error}");
    }
    let error = inspect_shell(&open(8)).expect_err("unclosed groups");
    assert!(error.message().contains("malformed"), "{error}");
}

/// Inside `$(`, a comment or a here-document hides a `)` from brush-parser,
/// which then tries each `$(` to the end: 1,024 commented `$(` lines in a
/// here-document took 3.5 s to parse. The scan now leaves each one open.
#[test]
fn hidden_closers_stay_open_in_the_scan() {
    for line in ["$(echo # )\n", "$(cat <<X\n)\nX\n"] {
        let document = |count: usize| format!("cat <<E\n{}E\n", line.repeat(count));
        let verdict = inspect_shell(&document(10))
            .err()
            .map(|error| error.to_string());
        assert!(
            !verdict
                .as_deref()
                .unwrap_or_default()
                .contains("nests too deeply"),
            "{line:?} ×10: {verdict:?}"
        );
        let error = inspect_shell(&document(11)).expect_err("11 open `$(`");
        assert!(
            error.message().contains("nests too deeply"),
            "{line:?}: {error}"
        );
    }
    // A comment ends with its line, and `<<<` opens no here-document.
    inspect_shell("echo \"$(date # the year\n)\"").expect("a closed substitution");
    let word = format!("echo \"$(cat <<< x){}\"", "$(date)".repeat(10));
    inspect_shell(&word).expect("closed substitutions after a here-string");
}

/// brush-parser's arithmetic grammar recursed once per operator, with
/// nothing bounding it.
#[test]
fn arithmetic_operators_are_bounded() {
    let sum = |count: usize| format!("echo $(( 1{} ))", "+1".repeat(count));
    inspect_shell(&sum(BUDGET)).unwrap_or_else(|error| panic!("{error}"));
    let error = inspect_shell(&sum(BUDGET + 1)).expect_err("one operator past the bound");
    assert!(error.message().contains("operators"), "{error}");
}
