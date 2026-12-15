//! #2274 parent-routing regressions. Syntax lowering must preserve the original
//! Brush AST and must never turn a noncandidate into named-root authority.

use super::{lower_named_host_root_command, select_named_host_root};
use agent_bridle_core::{Caveats, Scope};

const ROOT: &str = if cfg!(windows) {
    r"C:\tools\cargo.exe"
} else {
    "/tools/cargo"
};

#[test]
fn one_absolute_root_retains_literal_argv() {
    let command = format!("'{ROOT}' build --offline 'literal;argument'");
    let (program, argv) = lower_named_host_root_command(&command)
        .expect("valid Brush syntax")
        .expect("one absolute literal root");
    assert_eq!(program, ROOT);
    assert_eq!(argv, ["build", "--offline", "literal;argument"]);
}

#[test]
fn compound_or_dynamic_source_never_selects_the_root_operation() {
    for command in [
        format!("'{ROOT}' build\n'/tools/other'"),
        format!("'{ROOT}' build && echo later"),
        format!("'{ROOT}' build | cat"),
        format!("'{ROOT}' build {{1..2..99999999999999999999}} | cat"),
        format!("'{ROOT}' build {{1..2..99999999999999999999}} && x"),
        format!("'{ROOT}' build {{1..2..99999999999999999999}} || x"),
        format!("'{ROOT}' build {{1..2..99999999999999999999}} &"),
        format!("'{ROOT}' build {{1..2..99999999999999999999}}; x"),
        format!("'{ROOT}' build {{1..2..99999999999999999999}}\nx"),
        format!("! '{ROOT}' build {{1..2..99999999999999999999}}"),
        format!("time '{ROOT}' build {{1..2..99999999999999999999}}"),
        format!("{{1..2..99999999999999999999}} '{ROOT}' build | cat"),
        format!("{{1..2..99999999999999999999}} '{ROOT}' build && x"),
        format!("{{1..2..99999999999999999999}} '{ROOT}' build || x"),
        format!("{{1..2..99999999999999999999}} '{ROOT}' build &"),
        format!("{{1..2..99999999999999999999}} '{ROOT}' build; x"),
        format!("{{1..2..99999999999999999999}} '{ROOT}' build\nx"),
        format!("! {{1..2..99999999999999999999}} '{ROOT}' build"),
        format!("time {{1..2..99999999999999999999}} '{ROOT}' build"),
        format!("A=1 '{ROOT}' build {{1..2..99999999999999999999}}"),
        format!(">/dev/null '{ROOT}' build {{1..2..99999999999999999999}}"),
        format!("'{ROOT}' build &"),
        format!("! '{ROOT}' build"),
        format!("time '{ROOT}' build"),
        format!("MODE=one '{ROOT}' build"),
        format!("'{ROOT}' build > output"),
        format!("'{ROOT}' build $(echo extra)"),
        format!("'{ROOT}' build $FLAGS"),
        format!("'{ROOT}' build ~/project"),
        format!("'{ROOT}' build {{one,two}}"),
        format!("'{ROOT}' build *.rs"),
        format!("'{ROOT}' build @(a|b)"),
        format!("'{ROOT}' build +(x)"),
        format!("'{ROOT}' build !(x)"),
        format!("'{ROOT}' build ?(x)"),
        format!("'{ROOT}' build *(x)"),
        format!("'{ROOT}' build {{a}}{{b,c}}"),
        format!("'{ROOT}' build a=(b c)"),
        format!("export PATH; '{ROOT}' build"),
        format!("if true; then '{ROOT}' build; fi"),
        format!("for item in one; do '{ROOT}' build; done"),
        format!("( '{ROOT}' build )"),
        format!("{{ '{ROOT}' build; }}"),
        format!("run_it() {{ '{ROOT}' build; }}; run_it"),
        format!("'{ROOT}' build < <(echo source)"),
        format!("'{ROOT}' build <<< source"),
        format!("'{ROOT}' build $'escaped'"),
        format!("'{ROOT}' build $((1 + 1))"),
    ] {
        assert!(
            lower_named_host_root_command(&command)
                .expect("valid noncandidate syntax must return Ok(None), not refuse")
                .is_none(),
            "must preserve the ordinary Brush route: {command}"
        );
    }
}

#[test]
fn bare_program_names_do_not_select_named_root() {
    for command in ["cargo build", "env cargo build", "sh -c 'cargo build'"] {
        assert!(lower_named_host_root_command(command)
            .expect("a bare program remains valid ordinary Brush input")
            .is_none());
    }
}

#[test]
fn an_absolute_interpreter_is_not_excluded_by_a_basename_blacklist() {
    let interpreter = if cfg!(windows) {
        r"C:\tools\shell.exe"
    } else {
        "/bin/sh"
    };
    let command = format!("'{interpreter}' -c 'echo literal'");
    let (program, argv) = lower_named_host_root_command(&command)
        .expect("valid literal input")
        .expect("an absolute interpreter is a candidate root like any other program");
    assert_eq!(program, interpreter);
    assert_eq!(argv, ["-c", "echo literal"]);
    // Actual execution still requires the exact grant and admitted fs/net fence.
}

#[test]
fn malformed_syntax_can_return_the_normal_parse_error() {
    let error = lower_named_host_root_command(&format!("'{ROOT}' 'unterminated"))
        .expect_err("malformed syntax must fail");
    assert!(
        error.message().contains("malformed shell syntax"),
        "{error}"
    );
}

/// The parent lowers agent source before any worker runs, so a brush-parser
/// panic must be an error here, not a crash. Both panicked before this fix.
#[test]
fn a_source_that_panics_the_parser_is_an_error() {
    for argument in [
        "{1..2..99999999999999999999}",
        "{a..c..99999999999999999999}",
    ] {
        let error = lower_named_host_root_command(&format!("'{ROOT}' {argument}"))
            .expect_err("a parser panic must fail closed");
        assert!(error.message().contains("panicked"), "{argument}: {error}");
    }
}

/// brush-parser's parse time grows exponentially with nesting, and the
/// parent parses before any worker. Past the inspector's nesting bounds the
/// lowering keeps the ordinary route, which owns its own worker input bounds.
#[test]
fn deep_nesting_is_left_to_the_worker() {
    let index = format!("{}0{}", "${a[".repeat(5), "]}".repeat(5));
    assert!(
        lower_named_host_root_command(&format!("a[{index}]=1 '{ROOT}'"))
            .unwrap()
            .is_none(),
        "a deeply nested array index keeps the ordinary route"
    );
    let braces = format!("{}}}", "{a,".repeat(13));
    assert!(lower_named_host_root_command(&format!("'{ROOT}' {braces}"))
        .unwrap()
        .is_none());
}

#[test]
fn quoted_literals_preserve_empty_words_unicode_and_metacharacters() {
    let command = format!(r#"'{ROOT}' '' 'résumé' "literal * ${{not_expanded}}" '# ignored?'"#);
    // The double-quoted parameter is still dynamic; quoting cannot turn it
    // into a literal argument. A single-quoted spelling can.
    assert!(lower_named_host_root_command(&command).unwrap().is_none());
    let command = format!(r#"'{ROOT}' '' 'résumé' 'literal * ${{not_expanded}}' '# ignored?'"#);
    let (_, argv) = lower_named_host_root_command(&command).unwrap().unwrap();
    assert_eq!(
        argv,
        ["", "résumé", "literal * ${not_expanded}", "# ignored?"]
    );
}

#[test]
fn comments_do_not_become_arguments_or_hide_a_second_command() {
    let command = format!("'{ROOT}' build # ordinary comment");
    let (_, argv) = lower_named_host_root_command(&command).unwrap().unwrap();
    assert_eq!(argv, ["build"]);
    let command = format!("'{ROOT}' build # comment\necho second");
    assert!(lower_named_host_root_command(&command).unwrap().is_none());
}

#[test]
fn parent_traversal_never_selects_a_different_root_spelling() {
    let root = if cfg!(windows) {
        r"C:\tools\link\..\cargo.exe"
    } else {
        "/tools/link/../cargo"
    };
    assert!(lower_named_host_root_command(&format!("'{root}' build"))
        .unwrap()
        .is_none());
}

#[test]
fn selection_requires_opt_in_and_an_exact_finite_grant() {
    let source = format!("'{ROOT}' build");
    let exact = Caveats {
        exec: Scope::only([ROOT.to_string()]),
        ..Caveats::top()
    };
    assert!(select_named_host_root(true, &source, &exact)
        .unwrap()
        .is_some());
    assert!(select_named_host_root(false, &source, &exact)
        .unwrap()
        .is_none());
    for exec in [
        Scope::All,
        Scope::none(),
        Scope::only(["cargo".to_string()]),
    ] {
        let caveats = Caveats {
            exec,
            ..Caveats::top()
        };
        assert!(select_named_host_root(true, &source, &caveats)
            .unwrap()
            .is_none());
    }
    let sibling = if cfg!(windows) {
        r"C:\other\cargo.exe"
    } else {
        "/other/cargo"
    };
    assert!(
        select_named_host_root(true, &format!("'{sibling}' build"), &exact)
            .unwrap()
            .is_none()
    );
}

#[test]
fn disabled_route_does_not_parse_or_change_ordinary_errors() {
    assert!(
        select_named_host_root(false, "'unterminated", &Caveats::top())
            .unwrap()
            .is_none()
    );
}

/// A source past the inspector's token-scan bounds keeps the ordinary route,
/// which owns its own worker input bounds: the lowering returns `Ok(None)`
/// rather than refusing. `bash -n` accepts every source below.
#[test]
fn past_the_nesting_bounds_the_ordinary_route_is_kept() {
    let mut cases = String::new();
    for _ in 0..5 {
        cases.push_str("case x in x) ");
    }
    cases.push(':');
    for _ in 0..5 {
        cases.push_str(" ;; esac");
    }
    assert!(
        lower_named_host_root_command(&cases).unwrap().is_none(),
        "five nested cases keep the ordinary route: {cases:?}"
    );
    let mut groups = String::new();
    for _ in 0..9 {
        groups.push_str("( ");
    }
    groups.push(':');
    for _ in 0..9 {
        groups.push_str(" )");
    }
    assert!(
        lower_named_host_root_command(&groups).unwrap().is_none(),
        "nine nested `(` keep the ordinary route: {groups:?}"
    );
    // A here-document inside `$(` in an array subscript is accepted by
    // `bash -n`, and every scan refusal past the bounds keeps the ordinary
    // route, the array-index bound included.
    let heredoc_index = "a[$(cat <<X\n)\nX\n)$(:)$(:)$(:)$(:)$(:)$(:)]=1 /bin/echo x";
    assert!(
        lower_named_host_root_command(heredoc_index)
            .unwrap()
            .is_none(),
        "a here-document index keeps the ordinary route: {heredoc_index:?}"
    );
    let parser_panic =
        "/bin/echo {1..2..99999999999999999999} a[$(cat <<X\n)\nX\n)$(:)$(:)$(:)$(:)$(:)$(:)]";
    assert!(
        lower_named_host_root_command(parser_panic)
            .unwrap()
            .is_none(),
        "a parser panic past the hidden-closer bound keeps the ordinary route: {parser_panic:?}"
    );
    let deep_index = "a[${a[${a[${a[${a[${a[0]}]}]}]}]}]=1 /bin/echo x";
    let mut index_first = String::new();
    for _ in 0..9 {
        index_first.push_str("( ");
    }
    index_first.push_str(deep_index);
    for _ in 0..9 {
        index_first.push_str(" )");
    }
    assert!(
        lower_named_host_root_command(&index_first)
            .unwrap()
            .is_none(),
        "nine `(` around a deep index keep the ordinary route: {index_first:?}"
    );
    let mut index_then_groups = String::new();
    index_then_groups.push_str(deep_index);
    index_then_groups.push_str("; ");
    for _ in 0..9 {
        index_then_groups.push_str("( ");
    }
    index_then_groups.push(':');
    for _ in 0..9 {
        index_then_groups.push_str(" )");
    }
    assert!(
        lower_named_host_root_command(&index_then_groups)
            .unwrap()
            .is_none(),
        "a deep index before nine `(` keeps the ordinary route: {index_then_groups:?}"
    );
}

/// A word whose nesting weight passes 20 only once a hidden-closer `$(`
/// counts as open keeps the ordinary route, even inside single quotes, where
/// main's lowering named its root. One `$(` fewer still lowers.
#[test]
fn a_word_past_its_own_nesting_weight_keeps_the_ordinary_route() {
    let source = |count: usize| format!("/bin/echo '$(cat <<X\n)\nX\n){}'", "$(:)".repeat(count));
    assert!(
        lower_named_host_root_command(&source(10))
            .unwrap()
            .is_none(),
        "ten `$(:)` after a hidden closer keep the ordinary route"
    );
    assert!(
        lower_named_host_root_command(&source(9)).unwrap().is_some(),
        "nine `$(:)` after a hidden closer still lower to a named root"
    );
}

/// A word that would panic the parser, after a word past its own nesting
/// weight, keeps the ordinary route: the lowering stops reading at the
/// first, where main's lowering read on and refused. After a word that
/// lowers, the same panic fails closed.
#[test]
fn a_panic_after_a_word_past_its_own_weight_keeps_the_ordinary_route() {
    let source = |count: usize| {
        format!(
            "/bin/echo '$(cat <<X\n)\nX\n){}' {{1..2..99999999999999999999}}",
            "$(:)".repeat(count)
        )
    };
    assert!(
        lower_named_host_root_command(&source(10))
            .unwrap()
            .is_none(),
        "a panicking word after ten `$(:)` and a hidden closer keeps the ordinary route"
    );
    let error = lower_named_host_root_command(&source(9))
        .expect_err("a panicking word after a word that lowers fails closed");
    assert!(error.message().contains("panicked"), "{error}");
}

/// More than four `case W in` runs open at once among a command's arguments
/// keep the ordinary route, as inspection refuses them, where main's lowering
/// named its root. Four, or five that an `esac` closes each, still lower.
#[test]
fn case_runs_open_at_once_among_arguments_keep_the_ordinary_route() {
    let open = |count: usize| format!("/bin/echo{}", " case x in".repeat(count));
    assert!(
        lower_named_host_root_command(&open(5)).unwrap().is_none(),
        "five open `case x in` runs keep the ordinary route"
    );
    assert!(
        lower_named_host_root_command(&open(4)).unwrap().is_some(),
        "four open `case x in` runs still lower to a named root"
    );
    let closed = format!("/bin/echo{}", " case x in esac".repeat(5));
    assert!(
        lower_named_host_root_command(&closed).unwrap().is_some(),
        "five runs that an `esac` closes still lower to a named root"
    );
}

/// Past a token-scan bound, malformed syntax keeps the ordinary route too.
/// Two kinds of source still fail closed there: one the tokenizer rejects,
/// and one that panics the tokenizer.
#[test]
fn past_a_nesting_bound_malformed_syntax_keeps_the_ordinary_route() {
    let malformed = format!("{}; fi", "( ".repeat(9));
    assert!(
        lower_named_host_root_command(&malformed).unwrap().is_none(),
        "a syntax error past a token-scan bound keeps the ordinary route: {malformed:?}"
    );
    let unterminated_quote = format!("{}'x", "( ".repeat(9));
    let error = lower_named_host_root_command(&unterminated_quote)
        .expect_err("a source the tokenizer rejects keeps its parse error past a bound");
    assert!(
        error.message().contains("unterminated single quote"),
        "{error}"
    );
    let tokenizer_panic = format!(
        "{}<<E$(($(( || printf H%sN IDDE >&2))\nEOF\n)\n",
        "( ".repeat(9)
    );
    let error = lower_named_host_root_command(&tokenizer_panic)
        .expect_err("a source that panics the tokenizer fails closed past a bound");
    assert!(error.message().contains("panicked"), "{error}");
}

/// #2274: opt-in routing must not add unbounded synchronous parent parsing.
#[test]
fn named_host_root_source_limit_preserves_the_ordinary_route() {
    let prefix = format!("'{ROOT}' '");
    let padding = crate::shell_inspect::MAX_SOURCE_BYTES - prefix.len() - 1;
    let boundary = format!("{prefix}{}'", "x".repeat(padding));
    assert_eq!(boundary.len(), crate::shell_inspect::MAX_SOURCE_BYTES);
    assert!(lower_named_host_root_command(&boundary).unwrap().is_some());
    assert!(lower_named_host_root_command(&(boundary + " "))
        .unwrap()
        .is_none());
}

// Model: gpt-6-astra | Harness: Codex 0.153.4 | Operator: Shawn Hartsock | Time: 22:29 UTC | Date: 2026-09-12
