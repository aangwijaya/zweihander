//! `zwei host` is not available on Windows (ADR 0012): `crate::run` refuses it
//! before anything here is used. This keeps the callers free of `cfg`.

use std::path::{Path, PathBuf};

use zwei_core::{Report, ScanEvent};

/// Groups `--only` accepts, as on Linux.
pub const GROUPS: [&str; 7] = [
    "accounts", "ssh", "fs", "network", "kernel", "firewall", "deploy",
];

const UNAVAILABLE: &str = "zwei host is not available on Windows";

/// How the Host Scanner would run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    pub sudo: bool,
}

/// The machine as `zwei` without a subcommand sees it; it never has Host here.
pub struct Machine {
    pub sudo: &'static Path,
}

impl Machine {
    pub fn system() -> Machine {
        Machine {
            sudo: Path::new(""),
        }
    }
}

pub fn plan(_scanner: PathBuf, _no_sudo: bool, _only: Vec<String>, _interactive: bool) -> Run {
    Run { sudo: false }
}

pub(crate) fn sudo_validate_with(_sudo: &Path, _interactive: bool) -> bool {
    false
}

pub(crate) fn run_scanner_with(
    _sudo: &Path,
    run: &Run,
    emit: &mut dyn FnMut(ScanEvent),
) -> Result<Report, String> {
    run_scanner(run, emit)
}

pub fn run_scanner(_run: &Run, _emit: &mut dyn FnMut(ScanEvent)) -> Result<Report, String> {
    Err(UNAVAILABLE.to_string())
}
