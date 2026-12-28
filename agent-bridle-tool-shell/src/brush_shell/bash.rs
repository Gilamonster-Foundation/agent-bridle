//! A non-interactive Bash-shaped entry point inside the existing Brush worker.
//! Brush passes the expanded argv and effective redirections to this builtin.
//! An unsupported invocation always ends here, never in a PATH search.
use super::{pin_trace_prompt, worker_shell, LeashedExtensions};
use brush_core::{
    builtins::{Builtin, ContentOptions, ContentType, Invocation, ParseArgs, UsageError},
    commands::ExecutionContext,
    ExecutionResult,
};
use std::io::Write;

const USAGE: &str = "bash [-c command [name [args...]] | [--] script [args...]]";

pub(super) struct Bash(Vec<String>);

#[derive(Clone, Copy)]
struct Depth(u8);

impl ParseArgs for Bash {
    fn parse(invocation: Invocation<'_>) -> Result<Self, UsageError> {
        Ok(Self(
            invocation
                .into_args()
                .into_iter()
                .map(|arg| arg.to_string())
                .collect(),
        ))
    }

    fn content(
        _name: &str,
        _kind: ContentType,
        _options: &ContentOptions,
    ) -> Result<String, brush_core::Error> {
        Ok(format!("Confined Brush shell. Usage: {USAGE}"))
    }
}

impl Builtin<LeashedExtensions> for Bash {
    type Error = brush_core::Error;

    async fn execute(
        self,
        context: ExecutionContext<'_, LeashedExtensions>,
    ) -> Result<ExecutionResult, Self::Error> {
        let mut args = self.0.into_iter();
        let first = args.next();
        let command = first.as_deref() == Some("-c");
        let source = match first.as_deref() {
            Some("-c" | "--") => args.next(),
            Some(path) if !path.starts_with('-') && !path.is_empty() => first,
            _ => None,
        };
        let Some(source) = source else {
            writeln!(context.stderr(), "Confined Brush supports {USAGE}")?;
            return Ok(ExecutionResult::new(2));
        };
        // Bound recursive script calls independently of user variables.
        let Depth(depth) = context.shell.builtin_state().copied().unwrap_or(Depth(0));
        if depth >= 8 {
            writeln!(
                context.stderr(),
                "bash: confined shell nesting limit reached"
            )?;
            return Ok(ExecutionResult::new(2));
        }
        let name = if command {
            args.next().unwrap_or_else(|| "bash".into())
        } else {
            source.clone()
        };
        let mut child = worker_shell(
            context.shell.cmd_exec_filter().clone(),
            context.iter_fds().collect(),
            Some(context.shell.working_dir().to_owned()),
            Some(name),
            command.then(|| args.by_ref().collect()),
        )
        .await?;
        child.set_builtin_state(Depth(depth + 1));
        for (name, var) in context.shell.env().iter_exported() {
            child.env_mut().set_global(name, var.clone())?;
        }
        pin_trace_prompt(&mut child)?;
        let result = if command {
            child.run_dash_c_command(source).await?
        } else {
            // run_script opens the operand via Shell::open_file and its read filter.
            child.run_script(source, args).await?
        };
        // An explicit exit belongs to this invocation alone.
        Ok(result.exit_code.into())
    }
}
