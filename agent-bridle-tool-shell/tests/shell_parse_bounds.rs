//! Parse bounds: every source within the shell inspector's bounds finishes
//! without an abort. A stack overflow aborts the whole process, so each deep
//! source runs in a child process (this test binary again), and the parent
//! asserts that the child exits.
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
/// The hang guard: a child that has not printed its verdict after this long
/// is killed and fails the test by the shape's name.
const HANG_GUARD: std::time::Duration = std::time::Duration::from_secs(120);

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
        // The P1 shape: the last item's body has no `;;`, so brush-parser
        // parses every level's body twice.
        "cases-no-semicolons" => format!("{}:{}{}", r("case x in x) ", n), ":", r("; esac", n)),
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
        "assigned-index" => format!("a[{}1]=1", r("+-", n)),
        "substring-offset" => format!("echo ${{x: {}1}}", r("- ", n)),
        "substring-length" => format!("echo ${{x:0:{}1}}", r("- ", n)),
        "parameter-subscript" => format!("echo ${{a[{}1]}}", r("- ", n)),
        other => panic!("unknown shape {other}"),
    }
}

const SHAPES: [&str; 29] = [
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
    "cases-no-semicolons",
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
    "substring-length",
    "parameter-subscript",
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

/// Runs `bounds_child` on `name` ×`count` and returns its verdict. A child
/// still running after [`HANG_GUARD`] is killed and fails the test with the
/// shape's name, so a hang fails CI instead of hanging it.
fn verdict_in_child(name: &str, count: usize) -> String {
    let mut child = Command::new(std::env::current_exe().expect("this test binary"))
        .args(["--ignored", "--exact", CHILD, "--nocapture"])
        .env(SHAPE_ENV, name)
        .env(COUNT_ENV, count.to_string())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("run the child");
    let started = std::time::Instant::now();
    let status = loop {
        match child.try_wait().expect("poll the child") {
            Some(status) => break status,
            None if started.elapsed() >= HANG_GUARD => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("`{name}` ×{count} hung: no verdict within {HANG_GUARD:?}");
            }
            None => std::thread::sleep(std::time::Duration::from_millis(50)),
        }
    };
    let mut stdout = String::new();
    if let Some(mut pipe) = child.stdout.take() {
        use std::io::Read;
        let _ = pipe.read_to_string(&mut stdout);
    }
    let verdict = stdout
        .lines()
        .find_map(|line| line.strip_prefix("verdict: "));
    match verdict {
        Some(verdict) if status.success() => verdict.to_owned(),
        _ => panic!("`{name}` ×{count} did not finish: {status}\n{stdout}"),
    }
}

/// Before this fix most of these sources overflowed the stack and aborted
/// the process, at the size bound and well short of it: 200 commented `$(`
/// in a here-document, 200 `( ` before a 200-pattern `case`, or 300 `!` in
/// an index, on a 2 MiB stack in a debug build. Each shape runs twice:
/// filling the size bound, and holding as many nesting drivers as the budget
/// admits, the deepest parse the inspector still runs.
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
/// parse: `( ` ×24 took 4.9 s in a debug build and 0.40 s in a release build.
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

/// brush-parser parses a `case` item's body twice when the item ends in
/// nothing (no `;;`, legal sh) or anything inside it fails, so each nesting
/// level doubles the work: the shape below at depth 24 took about 53 s in a
/// release build, inside every bound but the two case bounds.
#[test]
fn nested_cases_are_refused_before_parsing() {
    let open = |count: usize| format!("{}x", "case x in x) ".repeat(count));
    let refused = |source: &str, needle: &str| {
        let error = inspect_shell(source).expect_err("past the case bound");
        assert!(error.message().contains(needle), "{source:?}: {error}");
    };
    // Five nested cases pass the case bound itself.
    refused(&open(5), "more than 4 nested `case`");
    // Four cases inside five open `(` pass the joint bound.
    refused(
        &format!("{}{}", "( ".repeat(5), "case x in x) ".repeat(4)),
        "nests `case` and `(`",
    );
    // The joint bound holds when the cases open first: four cases, then
    // five open `(`, refuse at the `(`.
    refused(
        &format!("{}{}:", "case x in x) ".repeat(4), "( ".repeat(5)),
        "nests",
    );
    // The `(x)` pattern spelling counts.
    refused(
        &format!("{}x", "case x in (x) ".repeat(5)),
        "more than 4 nested `case`",
    );
    // A `case W in` among a command's arguments counts as an open case too.
    refused(
        &format!("echo {}", "case x in ".repeat(5)),
        "more than 4 nested `case`",
    );
    // `: esac` is not command position and closes nothing, so a counter that
    // closed on it would wrongly accept the source below.
    refused(
        &format!(
            "{}{}",
            "case x in x) : esac ".repeat(5),
            "case x in x) : esac ".repeat(4)
        ),
        "more than 4 nested `case`",
    );
    // Four nested cases are merely malformed, not refused by the bound.
    let error = inspect_shell(&open(4)).expect_err("unclosed cases");
    assert!(error.message().contains("malformed"), "{error}");
    // Cases closed before the next opens never pile up: the source parses
    // past the bound and fails only later, on the unclosed group, as a
    // malformed source, never with a case refusal. Six sequential cases
    // reach the bound of four only if `esac` closes no case.
    let source = "case x in x) : ;; esac; ".repeat(6) + "( x";
    let error = inspect_shell(&source).expect_err("unclosed group");
    assert!(
        !error.message().contains("nested `case`"),
        "{source:?}: {error}"
    );
}

/// Only a case's `in`, `;;`, `;&` or `;;&` starts a pattern, every `(` counts, and a
/// pattern's `)` closes only the pattern's own leading `(`. So no `in` and no
/// pattern can hide an open group from the `(` bound: when an argument `in`
/// stopped `(` being counted, `case x in x) echo in; ` and `( ` ×24 took
/// about 0.96 s to parse in a release build, doubling with each `(`.
#[test]
fn case_patterns_hide_no_open_group() {
    let refused = |source: &str, needle: &str| {
        let error = inspect_shell(source).expect_err("past a bound");
        assert!(error.message().contains(needle), "{source:?}: {error}");
    };
    let groups = "( ".repeat(9);
    // An argument `in`, or a loop's `in`, starts no pattern.
    refused(&format!("case x in x) echo in; {groups}:"), "nests");
    refused(&format!("case x in x) for i in a; do {groups}:"), "nests");
    // Each `(` in a pattern counts.
    refused(&format!("case x in {groups}x) : ;; esac"), "nests");
    // A later pattern's `)` closes no group opened before the case.
    refused(
        &format!("{}case x in a) ;; b) ;; c) ( ( :", "( ".repeat(7)),
        "nests",
    );
    // The same, after a fall-through: only `;;`, `;&` and `;;&` start one.
    refused(
        &format!("{}case x in a) ;& b) ;;& c) ( ( :", "( ".repeat(7)),
        "nests",
    );
    // `case WORD`, newlines, then `in` opens a case too.
    refused(
        &format!("{}x", "case x\nin x) ".repeat(5)),
        "more than 4 nested `case`",
    );
    // Patterns with a leading `(` and subshell bodies pile nothing up, and an
    // `esac` in pattern position closes its case.
    let bound = |source: &str| {
        inspect_shell(source)
            .err()
            .map(|error| error.message().to_owned())
            .filter(|message| message.contains("nests") || message.contains("nested `case`"))
    };
    let items = "(a) ( : ) ;; ".repeat(20);
    assert_eq!(bound(&format!("case x in {items}esac")), None);
    assert_eq!(bound(&"case x in esac; ".repeat(6)), None);
}

/// brush-parser reads `esac` as a plain word wherever a word fits, and such
/// an `esac` closes no case. When the scan closed a case on each shape
/// below, twenty nested cases took 4.0 to 11.3 s to parse in a release
/// build, the time doubling with each case.
#[test]
fn esac_read_as_a_word_closes_no_case() {
    for item in [
        "esac) ",                    // a pattern
        "x|esac) ",                  // a later pattern alternative
        "(esac) ",                   // a pattern after its `(`
        "a) ;; esac) ",              // a pattern after `;;`
        "x) : > esac; ",             // a redirection target
        "x) : <(:) esac; ",          // an argument after a process substitution
        "x) a=(x\nesac); ",          // an array element
        "x) (( 1 & esac )); ",       // arithmetic
        "x) [[ x &&\nesac ]]; ",     // a test operand
        "x) [[\nesac ]]; ",          // a test operand after `[[`
        "x) [[ !\nesac ]]; ",        // a test operand after `!`
        "x) coproc\nesac\n{ :; }; ", // a coprocess name after a newline
    ] {
        let source = format!("{}x", format!("case x in {item}").repeat(5));
        let error = inspect_shell(&source).expect_err("past the case bound");
        assert!(
            error.message().contains("more than 4 nested `case`"),
            "{source:?}: {error}"
        );
    }
    // The usual ways to end a case still close it, so six in a row pass the
    // case bound.
    for closed in [
        "case x in a) :\nesac\n",
        "case x in a) : ;; esac; ",
        "case x in a) :; esac; ",
        "case x in a) : & esac; ",
        "case x in a) :;\nesac\n",
        "case x in a) : &\nesac\n",
        "case x in a) ( : )\nesac\n",
        "case x in a) [[ x ]]\nesac\n",
        "case x in\nesac\n",
        "( case x in a) :; esac )\n",
    ] {
        let source = closed.repeat(6);
        let verdict = inspect_shell(&source)
            .err()
            .map(|error| error.message().to_owned());
        assert!(
            !verdict
                .as_deref()
                .unwrap_or_default()
                .contains("nested `case`"),
            "{source:?}: {verdict:?}"
        );
    }
}

/// Inside `$(`, a comment or a here-document hides a `)` from brush-parser,
/// which then tries each `$(` to the end: 1,024 commented `$(` lines in a
/// here-document took 3.2 s to parse in a debug build (0.54 s in a release
/// build). The scan now leaves each one open.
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
