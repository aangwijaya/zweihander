//! Command line of `zwei-web`.
//!
//! ```text
//! zwei-web init <URL> [--label production|staging]
//! zwei-web verify
//! zwei-web scan --format jsonl
//! zwei-web --version | --help
//! ```
//!
//! stdout carries data only; diagnostics go to stderr. Exit codes: 0 success,
//! 2 bad arguments or a refused target, `zwei.toml` or state, 3 cannot write
//! the output or a file.

use std::fmt::Display;
use std::io::{self, Write};

use zwei_core::Lang;
use zwei_core::verify::VERIFY_PATH;

use crate::audit::AuditLog;
use crate::client::{Client, Network, Session, TokenClient, TokenError};
use crate::init::init;
use crate::scan::{Ctx, scan};
use crate::scope::{self, Label, Origin};
use crate::state::{State, StateError};
use crate::{Env, checks, user};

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
  zwei-web verify      check the token file of every target in zwei.toml
  zwei-web scan --format jsonl
                       check the token files, then scan every target
                       (one ScanEvent per line)
  zwei-web --version | --help
";

/// Run with the arguments after the program name and return the exit code.
pub fn run(args: &[String], env: &Env, stdout: &mut dyn Write, stderr: &mut dyn Write) -> u8 {
    run_with(args, env, &Network::system(), stdout, stderr)
}

/// Like [`run`], with another [`Network`] for tests.
pub fn run_with(
    args: &[String],
    env: &Env,
    network: &Network,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> u8 {
    run_with_lookup(args, env, network, &user::lookup, stdout, stderr)
}

/// Like [`run_with`], with another answer to who runs this when `env` has no
/// uid, because tests do not run as root.
pub fn run_with_lookup(
    args: &[String],
    env: &Env,
    network: &Network,
    lookup: &dyn Fn() -> Option<u32>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> u8 {
    let text = match args {
        [a] if a == "--version" => format!("zwei-web {}\n", env!("CARGO_PKG_VERSION")),
        [a] if a == "--help" => USAGE.to_string(),
        [a, rest @ ..] if a == "init" => {
            let (origin, label) = match init_args(rest) {
                Ok(parsed) => parsed,
                Err(message) => return usage_error(&message, stderr),
            };
            match init(origin, label, env, lookup) {
                Ok(text) => text,
                Err(e) => return failure(&e, e.exit_code(), stderr),
            }
        }
        [a] if a == "verify" => {
            let checked = match check_tokens(env, network, lookup, stderr) {
                Ok(checked) => checked,
                Err(code) => return code,
            };
            let text = checked.iter().map(|(t, result)| token_text(t, result));
            let code = written(print(stdout, &text.collect::<String>()), stderr);
            let all = checked.iter().all(|(_, result)| result.is_ok());
            return if code == EXIT_OK && !all {
                EXIT_USAGE
            } else {
                code
            };
        }
        [a, format, value] if a == "scan" && format == "--format" && value == "jsonl" => {
            return scan_all(env, network, lookup, stdout, stderr);
        }
        [a, ..] if a == "scan" => return usage_error("scan needs --format jsonl", stderr),
        [] => return usage_error("missing command", stderr),
        _ => return usage_error("unknown arguments", stderr),
    };
    written(print(stdout, &text), stderr)
}

fn print(stdout: &mut dyn Write, text: &str) -> io::Result<()> {
    stdout.write_all(text.as_bytes())?;
    stdout.flush()
}

fn written(result: io::Result<()>, stderr: &mut dyn Write) -> u8 {
    match result {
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

type Checked = (TokenClient, Result<Client, TokenError>);

/// Check the token of every target. This is the only way from the command line
/// to a [`Client`]. An error was already written to `stderr`.
fn check_tokens(
    env: &Env,
    network: &Network,
    lookup: &dyn Fn() -> Option<u32>,
    stderr: &mut dyn Write,
) -> Result<Vec<Checked>, u8> {
    let env = &match user::refuse_root(env, lookup) {
        Ok(env) => env,
        Err(e) => return Err(failure(&e, EXIT_USAGE, stderr)),
    };
    let scope = match scope::load(&env.cwd, env.euid) {
        Ok(scope) => scope,
        Err(e) => return Err(failure(&e, EXIT_USAGE, stderr)),
    };
    // Before the log is made, so that a foreign `zwei.toml` leaves no trace.
    let prepare = || -> Result<(State, AuditLog), StateError> {
        let state = State::locate(env)?;
        state.secrets_for(&scope)?;
        let audit = AuditLog::create(&state)?;
        Ok((state, audit))
    };
    let (state, audit) = match prepare() {
        Ok(prepared) => prepared,
        Err(e) => return Err(failure(&e, e.exit_code(), stderr)),
    };
    let targets = match Session::open(&scope, &state, audit, network) {
        Ok(targets) => targets,
        Err(e) => return Err(failure(&e, EXIT_USAGE, stderr)),
    };
    Ok(targets
        .into_iter()
        .map(|target| {
            let result = target.verify();
            (target, result)
        })
        .collect())
}

fn token_text(target: &TokenClient, result: &Result<Client, TokenError>) -> String {
    let origin = target.origin();
    match result {
        Ok(_) if target.is_local() => format!("{origin}: local, no token needed\n"),
        Ok(_) => format!("{origin}: verified\n"),
        Err(e) => format!(
            "{origin}: not verified: {e}\n  Publish this line at {origin}{VERIFY_PATH}\n    {}\n",
            target.expected()
        ),
    }
}

fn scan_all(
    env: &Env,
    network: &Network,
    lookup: &dyn Fn() -> Option<u32>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> u8 {
    let checked = match check_tokens(env, network, lookup, stderr) {
        Ok(checked) => checked,
        Err(code) => return code,
    };
    let mut clients = Vec::with_capacity(checked.len());
    let mut missing = String::new();
    for (target, result) in checked {
        match result {
            Ok(client) => clients.push(client),
            Err(_) => missing.push_str(&token_text(&target, &result)),
        }
    }
    if !missing.is_empty() {
        let message = format!("nothing was scanned\n{}", missing.trim_end());
        return failure(&message, EXIT_USAGE, stderr);
    }

    let ctx = Ctx {
        clients: &clients,
        lang: Lang::En,
    };
    let result = scan(&ctx, &checks::all(), |event| {
        let mut line = serde_json::to_string(event)?;
        line.push('\n');
        print(stdout, &line)
    });
    if let Some(client) = clients.first() {
        for (from, to) in client.redirects() {
            let _ = writeln!(stderr, "zwei-web: not followed: {from} redirects to {to}");
        }
        if let Some(stop) = client.stopped() {
            let _ = writeln!(stderr, "zwei-web: {stop}");
        }
    }
    written(result, stderr)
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
