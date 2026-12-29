//! `zwei-web`: the Web Scanner binary. See [`zwei_web::cli`].

#![forbid(unsafe_code)]

use std::io;
use std::process::ExitCode;

use zwei_web::cli;

fn main() -> ExitCode {
    // An argument that is not UTF-8 is no known argument either way.
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    ExitCode::from(cli::run(
        &args,
        &mut io::stdout().lock(),
        &mut io::stderr().lock(),
    ))
}
