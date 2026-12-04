//! Entry point for the `zwei` CLI and TUI.
//!
//! Milestone M1: only `--version` works. Everything else is not implemented
//! yet and exits with code 2 (wrong argument), matching the CLI section of
//! `docs/SPEC.md`.

#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() == 1 && args[0] == "--version" {
        println!("zwei {}", env!("CARGO_PKG_VERSION"));
        ExitCode::SUCCESS
    } else {
        eprintln!("belum diimplementasikan");
        ExitCode::from(2)
    }
}
