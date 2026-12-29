//! `zwei-web`: the Web Scanner binary. See [`zwei_web::cli`].

#![forbid(unsafe_code)]

use std::io;
use std::process::ExitCode;

use zwei_web::{Env, cli};

fn main() -> ExitCode {
    // An argument that is not UTF-8 is no known argument either way.
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let env = match Env::current() {
        Ok(env) => env,
        Err(e) => {
            eprintln!("zwei-web: cannot read the current folder: {e}");
            return ExitCode::from(cli::EXIT_USAGE);
        }
    };
    ExitCode::from(cli::run(
        &args,
        &env,
        &mut io::stdout().lock(),
        &mut io::stderr().lock(),
    ))
}
