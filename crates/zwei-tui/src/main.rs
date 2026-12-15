//! Entry point for the `zwei` CLI. All logic lives in the `zwei_tui` library.

#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    ExitCode::from(zwei_tui::run(&args))
}
