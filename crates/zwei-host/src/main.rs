//! `zwei-host`: the Host Scanner binary. See [`zwei_host::cli`].

#![forbid(unsafe_code)]

use std::io::{self, IsTerminal};
use std::process::ExitCode;

use zwei_host::cli::{self, EXIT_USAGE, Io};
use zwei_host::runner::SystemRunner;
use zwei_host::{Ctx, rules};

fn main() -> ExitCode {
    let mut args = Vec::new();
    for a in std::env::args_os().skip(1) {
        match a.into_string() {
            Ok(s) => args.push(s),
            Err(_) => {
                eprintln!("zwei-host: arguments must be valid UTF-8");
                return ExitCode::from(EXIT_USAGE as u8);
            }
        }
    }
    let runner = SystemRunner::new();
    let ctx = Ctx::new(&runner);
    let stdout = io::stdout();
    let stderr = io::stderr();
    let color = stdout.is_terminal();
    let stderr_tty = stderr.is_terminal();
    let code = cli::run(
        &args,
        &ctx,
        &rules::all(),
        &mut Io {
            stdout: &mut stdout.lock(),
            stderr: &mut stderr.lock(),
            color,
            stderr_tty,
        },
    );
    ExitCode::from(code as u8)
}
