//! Trusted-parent selection for an explicitly granted literal host root.

use std::path::{Component, Path};

use agent_bridle_core::{Caveats, Scope};
use brush_parser::ast::{Command, CommandPrefixOrSuffixItem, SeparatorOperator};
use brush_parser::ParserOptions;

use crate::shell_inspect::{
    contain_parser, ensure_nesting_is_bounded, ensure_parse_is_bounded, named_root_word,
    parse_shell_program, ShellInspectionError,
};

/// Lower one synchronous, literal, absolute command without evaluating it.
///
/// Returns the root spelling and arguments after `argv[0]`. This describes
/// syntax only and grants no authority. The parent must still require the
/// exact root in the effective exec allowlist and obtain NamedRoot admission.
/// Valid compound or dynamic syntax returns `Ok(None)` and keeps the ordinary
/// Brush route, as does a source past the inspector's size bound, driver
/// budget or token-scan bounds, array indexes included, or a word past its
/// own nesting weight. Past a token-scan bound, a source the tokenizer
/// rejects or panics on still fails closed (see Errors).
/// Parent-directory traversal likewise selects no new operation.
///
/// # Errors
///
/// Past the size bound or the driver budget, returns `Ok(None)` without
/// tokenizing. Otherwise a source the tokenizer rejects returns its parse
/// error, and one that panics the tokenizer returns an error, whatever else
/// it holds. Any other source past a token-scan bound (the `(` depth, the
/// case bounds, or an array index's weight) returns `Ok(None)` without
/// parsing. Otherwise malformed Brush syntax returns the normal parse error,
/// and a source that panics the parser returns an error. After the parse,
/// a source that is not one simple command in the foreground (two commands
/// on one line or two, a pipeline, `&&`, `||`, `&`, `!`, `time`, a compound
/// command, a function definition or `coproc`) returns `Ok(None)` before any
/// word is read. Otherwise the command is read from its start, and the first
/// word or form that keeps the ordinary route or panics the parser decides:
/// an assignment, a redirect, a process substitution, a dynamic word, a
/// root that is relative or has a `..` component, or a word past its own
/// nesting weight returns `Ok(None)`. An invalid range step or a parser
/// panic returns an error. A word's nesting weight is checked before the parser
/// reads that word.
pub fn lower_named_host_root_command(
    source: &str,
) -> Result<Option<(String, Vec<String>)>, ShellInspectionError> {
    contain_parser(|| lower_literal_command(source))
}

fn lower_literal_command(
    source: &str,
) -> Result<Option<(String, Vec<String>)>, ShellInspectionError> {
    // Keep large or deeply nested requests on the ordinary route, which owns
    // its existing worker input bounds, rather than adding unbounded
    // parent-side parsing.
    if ensure_parse_is_bounded(source).is_err() {
        return Ok(None);
    }
    let options = ParserOptions::default();
    // Past any bound of the scans, the lowering keeps the ordinary route,
    // which owns its existing worker input bounds: the parent parses
    // nothing on that route. Within the bounds, malformed syntax and a
    // parser panic fail closed in the program parse below; `# Errors` gives
    // the checks after it, in order. A source the tokenizer
    // rejects or panics on fails closed past a token-scan bound too. The
    // scan tokenizes first, so a tokenizer panic fails closed there. A
    // rejected source gives the scan no tokens, so the parse below reports
    // its error.
    if ensure_nesting_is_bounded(source, &options).is_err() {
        return Ok(None);
    }
    let program = parse_shell_program(source, &options)?;
    let [complete] = program.complete_commands.as_slice() else {
        return Ok(None);
    };
    let [item] = complete.0.as_slice() else {
        return Ok(None);
    };
    if matches!(item.1, SeparatorOperator::Async) || !item.0.additional.is_empty() {
        return Ok(None);
    }
    let pipeline = &item.0.first;
    if pipeline.bang || pipeline.timed.is_some() {
        return Ok(None);
    }
    let [Command::Simple(simple)] = pipeline.seq.as_slice() else {
        return Ok(None);
    };
    if simple
        .prefix
        .as_ref()
        .is_some_and(|prefix| !prefix.0.is_empty())
    {
        return Ok(None);
    }
    let Some(word) = &simple.word_or_name else {
        return Ok(None);
    };
    let Some(root) = named_root_word(word, &options)? else {
        return Ok(None);
    };
    if !Path::new(&root).is_absolute()
        || Path::new(&root)
            .components()
            .any(|part| part == Component::ParentDir)
    {
        return Ok(None);
    }
    let mut argv = Vec::new();
    if let Some(suffix) = &simple.suffix {
        for item in &suffix.0 {
            let CommandPrefixOrSuffixItem::Word(word) = item else {
                return Ok(None);
            };
            let Some(value) = named_root_word(word, &options)? else {
                return Ok(None);
            };
            argv.push(value);
        }
    }
    Ok(Some((root, argv)))
}

pub(crate) fn select_named_host_root(
    enabled: bool,
    source: &str,
    caveats: &Caveats,
) -> Result<Option<(String, Vec<String>)>, ShellInspectionError> {
    if !enabled {
        return Ok(None);
    }
    let Some((root, argv)) = lower_named_host_root_command(source)? else {
        return Ok(None);
    };
    if !matches!(&caveats.exec, Scope::Only(grants) if grants.contains(&root)) {
        return Ok(None);
    }
    Ok(Some((root, argv)))
}

#[cfg(test)]
#[path = "named_host_root_tests.rs"]
mod tests;

// Model: gpt-6.3-astra | Harness: Codex CLI | Operator: Shawn Hartsock | Time: 10:19 EST | Date: 2026-12-27
