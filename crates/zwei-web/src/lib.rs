//! The Web Scanner: a program of its own, so that `zwei` contains no network
//! crate (ADR 0015).

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};

pub mod address;
pub mod audit;
pub mod checks;
pub mod cli;
pub mod client;
mod files;
pub mod init;
pub mod scan;
pub mod scope;
pub mod state;
pub mod user;

/// What the program takes from its surroundings, read once in `main`.
#[derive(Debug, Clone)]
pub struct Env {
    /// The current folder, which holds `zwei.toml`.
    pub cwd: PathBuf,
    /// `$HOME`.
    pub home: Option<PathBuf>,
    /// `$XDG_STATE_HOME`, as set.
    pub xdg_state_home: Option<PathBuf>,
    /// The effective uid; `None` where there is no `/proc`, until
    /// [`user::refuse_root`] looks it up.
    pub euid: Option<u32>,
}

impl Env {
    /// Read the real surroundings.
    pub fn current() -> std::io::Result<Env> {
        Ok(Env {
            cwd: std::env::current_dir()?,
            home: std::env::var_os("HOME").map(PathBuf::from),
            xdg_state_home: std::env::var_os("XDG_STATE_HOME").map(PathBuf::from),
            euid: std::fs::read_to_string("/proc/self/status")
                .ok()
                .and_then(|status| zwei_code::euid_from_status(&status)),
        })
    }
}

/// `path` for a message.
fn shown(path: &Path) -> String {
    zwei_core::text::escape_invisible(&path.display().to_string())
}
