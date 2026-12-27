//! What differs between Unix and Windows for `zwei` (ADR 0012).

use std::fs::{Metadata, OpenOptions};
use std::path::{Path, PathBuf};

use crate::cli::{Command, Mode};

/// Environment variable that names the home folder.
pub const HOME: &str = if cfg!(windows) { "USERPROFILE" } else { "HOME" };

/// The home folder, when [`HOME`] is an absolute path.
pub fn home() -> Option<PathBuf> {
    std::env::var_os(HOME)
        .map(PathBuf::from)
        .filter(|home| home.is_absolute())
}

/// Owner of a file. Windows has no uid: 0, which `safe_read` does not use.
pub fn uid(meta: &Metadata) -> u32 {
    #[cfg(unix)]
    return std::os::unix::fs::MetadataExt::uid(meta);
    #[cfg(not(unix))]
    {
        let _ = meta;
        0
    }
}

/// New files are for this user only; on Windows the folder decides.
pub fn private(options: &mut OpenOptions) -> &mut OpenOptions {
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(options, 0o600);
    options
}

/// `path` without the `\\?\` that `canonicalize` adds on Windows: people and
/// editors expect `C:\…` and `\\server\share\…`.
pub fn plain(path: PathBuf) -> PathBuf {
    if cfg!(windows) {
        path.to_str().and_then(without_verbatim).unwrap_or(path)
    } else {
        path
    }
}

fn without_verbatim(path: &str) -> Option<PathBuf> {
    let rest = path.strip_prefix(r"\\?\")?;
    if let Some(share) = rest.strip_prefix(r"UNC\") {
        return Some(PathBuf::from(format!(r"\\{share}")));
    }
    // Only `C:\…`: other verbatim paths have no plain form.
    let mut start = rest.chars();
    let drive = start.next().is_some_and(|c| c.is_ascii_alphabetic());
    (drive && start.as_str().starts_with(r":\")).then(|| PathBuf::from(rest))
}

/// Name of a program as [`crate::tui::editor_command`] compares it: on Windows
/// without `.exe`, `.cmd` or `.bat` and in lower case.
pub fn program_name(program: &str) -> String {
    let name = Path::new(program)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    if !cfg!(windows) {
        return name.to_string();
    }
    let name = name.to_ascii_lowercase();
    [".exe", ".cmd", ".bat"]
        .iter()
        .find_map(|end| name.strip_suffix(end))
        .map_or(name.clone(), str::to_string)
}

/// Added to `--help` on Windows.
pub const WINDOWS_HELP: &str = "
ON WINDOWS: Code scans, `zwei paths`, `zwei diff` and --report. `zwei` without a command scans
the git repo of this folder. Use WSL for `zwei coding-agents` and `zwei host`.
";

/// Why `command` cannot run on this platform; the exit code is 2.
pub fn unavailable(command: &Command) -> Option<&'static str> {
    if cfg!(windows) {
        unavailable_on_windows(command, crate::scan::in_git_repo(Path::new(".")))
    } else {
        None
    }
}

/// [`unavailable`] on Windows, where only Area Code is supported.
pub fn unavailable_on_windows(command: &Command, in_git_repo: bool) -> Option<&'static str> {
    const AGENTS: &str = "`zwei coding-agents` is not available on Windows yet. Run it in WSL, \
                          or scan code with `zwei code <PATH>`.";
    match command.mode {
        Mode::Host => Some(
            "`zwei host` checks Linux hosts and is not available on Windows. Run it on the \
             host or in WSL.",
        ),
        Mode::CodingAgents => Some(AGENTS),
        Mode::Default if command.shell_history => Some(AGENTS),
        Mode::Default if !in_git_repo => {
            Some("This folder is not in a git repo. Scan a folder with `zwei code <PATH>`.")
        }
        Mode::Default
        | Mode::Code { .. }
        | Mode::Report { .. }
        | Mode::Paths { .. }
        | Mode::Diff { .. } => None,
    }
}
