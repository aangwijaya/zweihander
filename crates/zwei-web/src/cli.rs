//! Command line of `zwei-web`.
//!
//! ```text
//! zwei-web --version | --help
//! ```
//!
//! stdout carries data only; diagnostics go to stderr. Exit codes: 0 success,
//! 2 bad arguments, 3 cannot write the output.

use std::io::{self, Write};

/// Success.
pub const EXIT_OK: u8 = 0;
/// Bad arguments.
pub const EXIT_USAGE: u8 = 2;
/// The output could not be written.
pub const EXIT_WRITE: u8 = 3;

const USAGE: &str = "\
zwei-web: the Web Scanner of Zweihander

Usage:
  zwei-web --version | --help
";

/// Run with the arguments after the program name and return the exit code.
pub fn run(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> u8 {
    let text = match args {
        [a] if a == "--version" => format!("zwei-web {}\n", env!("CARGO_PKG_VERSION")),
        [a] if a == "--help" => USAGE.to_string(),
        [] => return usage_error("missing command", stderr),
        _ => return usage_error("unknown arguments", stderr),
    };
    match stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush())
    {
        Ok(()) => EXIT_OK,
        // The reader has seen enough, as in `zwei-web --help | head -1`.
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => EXIT_OK,
        Err(e) => {
            let _ = writeln!(stderr, "zwei-web: cannot write the output: {e}");
            EXIT_WRITE
        }
    }
}

fn usage_error(message: &str, stderr: &mut dyn Write) -> u8 {
    let _ = write!(stderr, "zwei-web: {message}\n\n{USAGE}");
    EXIT_USAGE
}
