//! Command line of `zwei-web`.
//!
//! ```text
//! zwei-web init <URL> [--label production|staging]
//! zwei-web --version | --help
//! ```
//!
//! stdout carries data only; diagnostics go to stderr. Exit codes: 0 success,
//! 2 bad arguments or a refused target, `zwei.toml` or state, 3 cannot write
//! the output or a file.

use std::fmt::Display;
use std::io::{self, Write};

use crate::Env;
use crate::init::init;
use crate::scope::{Label, Origin};

/// Success.
pub const EXIT_OK: u8 = 0;
/// Bad arguments, or a target, `zwei.toml` or state that is refused.
pub const EXIT_USAGE: u8 = 2;
/// The output or a file could not be written.
pub const EXIT_WRITE: u8 = 3;

const USAGE: &str = "\
zwei-web: the Web Scanner of Zweihander

Usage:
  zwei-web init <URL> [--label production|staging]
                       add a target to zwei.toml and print how to verify it
  zwei-web --version | --help
";

/// Run with the arguments after the program name and return the exit code.
pub fn run(args: &[String], env: &Env, stdout: &mut dyn Write, stderr: &mut dyn Write) -> u8 {
    let text = match args {
        [a] if a == "--version" => format!("zwei-web {}\n", env!("CARGO_PKG_VERSION")),
        [a] if a == "--help" => USAGE.to_string(),
        [a, rest @ ..] if a == "init" => {
            let (origin, label) = match init_args(rest) {
                Ok(parsed) => parsed,
                Err(message) => return usage_error(&message, stderr),
            };
            match init(origin, label, env) {
                Ok(text) => text,
                Err(e) => return failure(&e, e.exit_code(), stderr),
            }
        }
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
        Err(e) => failure(
            &format_args!("cannot write the output: {e}"),
            EXIT_WRITE,
            stderr,
        ),
    }
}

/// The messages do not repeat an argument: a URL may hold a password.
fn init_args(args: &[String]) -> Result<(Origin, Option<Label>), String> {
    let (mut url, mut label) = (None, None);
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if arg == "--label" {
            let value = args
                .next()
                .and_then(|value| Label::parse(value))
                .ok_or("--label needs production or staging")?;
            if label.replace(value).is_some() {
                return Err("--label given more than once".to_string());
            }
        } else if arg.starts_with('-') {
            return Err("init: unknown option".to_string());
        } else if url.replace(arg).is_some() {
            return Err("init takes one URL".to_string());
        }
    }
    let url = url.ok_or("init needs a URL")?;
    let origin = Origin::parse(url).map_err(|e| e.to_string())?;
    Ok((origin, label))
}

fn failure(message: &dyn Display, code: u8, stderr: &mut dyn Write) -> u8 {
    let _ = writeln!(stderr, "zwei-web: {message}");
    code
}

fn usage_error(message: &str, stderr: &mut dyn Write) -> u8 {
    let _ = write!(stderr, "zwei-web: {message}\n\n{USAGE}");
    EXIT_USAGE
}
