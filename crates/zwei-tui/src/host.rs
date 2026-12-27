//! `zwei host`: find the Host Scanner, check who owns it, run it (with
//! `sudo` when allowed) and read its JSON Lines.
//!
//! The Host Scanner is looked up only at fixed paths ([`candidates`]), never
//! through `$PATH`. Before it runs, the binary and every directory above it
//! up to `/` must be owned by root and not writable by group or other
//! ([`check_tree`]). There is no flag or environment variable to skip this;
//! only the library takes a [`Trust`] so tests can build trees in temp dirs.

use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use zwei_core::text::escape_invisible;
use zwei_core::{REPORT_VERSION, Report, ScanEvent};

/// Fixed places of the Host Scanner, in lookup order after `--host-scanner`.
pub const DEFAULT_PATHS: [&str; 2] = ["/usr/local/bin/zwei-host", "/usr/bin/zwei-host"];
/// The only `sudo` `zwei` runs.
pub const SUDO: &str = "/usr/bin/sudo";
/// Groups `--only` accepts (the Host Scanner's `--only`).
pub const GROUPS: [&str; 7] = [
    "accounts", "ssh", "fs", "network", "kernel", "firewall", "deploy",
];
/// Longest JSON line read from the Host Scanner.
pub const MAX_LINE: u64 = 4 * 1024 * 1024;
/// Most stderr text kept for an error message.
const MAX_STDERR: u64 = 8 * 1024;

/// How to install the Host Scanner so it passes [`check_tree`].
pub const INSTALL_STEPS: &str = "\
Install the Host Scanner owned by root, in a folder only root can write:
    cargo build --release -p zwei-host
    sudo install -o root -g root -m 0755 target/release/zwei-host /usr/local/bin/
Or scan without zwei and open the result:
    sudo ./target/release/zwei-host scan --format json > r.json
    zwei --report r.json";

/// Who counts as root, and where the directory walk stops.
///
/// [`Trust::system`] is the only one `zwei` uses: uid 0, up to `/`.
#[derive(Clone, Copy)]
pub struct Trust<'a> {
    /// True when `uid` counts as root.
    pub is_root: &'a dyn Fn(u32) -> bool,
    /// The last directory checked; it must be an ancestor of the binary.
    pub top: &'a Path,
}

fn uid_is_zero(uid: u32) -> bool {
    uid == 0
}

impl Trust<'static> {
    /// uid 0 is root, and every directory up to `/` is checked.
    pub fn system() -> Trust<'static> {
        Trust {
            is_root: &uid_is_zero,
            top: Path::new("/"),
        }
    }
}

/// The machine as `zwei` without a subcommand sees it.
///
/// [`Machine::system`] is the only one the `zwei` binary uses: no flag or
/// environment variable changes it. Only tests build another one, with a fake
/// Host Scanner and a fake `sudo`.
pub struct Machine<'a> {
    /// `linux`, `wsl` or `macos`; Host is part of the scan on `linux` only.
    pub platform: &'a str,
    /// Look only here for the Host Scanner instead of at [`DEFAULT_PATHS`].
    pub scanner: Option<&'a Path>,
    pub trust: Trust<'a>,
    /// The `sudo` to run.
    pub sudo: &'a Path,
}

impl Machine<'static> {
    pub fn system() -> Machine<'static> {
        Machine {
            platform: zwei_coding_agent::platform::detect(),
            scanner: None,
            trust: Trust::system(),
            sudo: Path::new(SUDO),
        }
    }
}

/// Why the Host Scanner cannot be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FindError {
    /// None of the paths exists.
    NotFound { tried: Vec<PathBuf> },
    /// `path` exists but fails the ownership check.
    Unsafe { path: PathBuf, why: String },
}

impl std::fmt::Display for FindError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FindError::NotFound { tried } => {
                let list: Vec<String> = tried
                    .iter()
                    .map(|p| escape_invisible(&p.display().to_string()))
                    .collect();
                write!(
                    f,
                    "Host Scanner not found (looked at {})\n{INSTALL_STEPS}",
                    list.join(", ")
                )
            }
            FindError::Unsafe { path, why } => write!(
                f,
                "refusing to run Host Scanner {}: {}\n{INSTALL_STEPS}",
                escape_invisible(&path.display().to_string()),
                escape_invisible(why)
            ),
        }
    }
}

impl std::error::Error for FindError {}

/// The paths to look at: only `flag` when given, else [`DEFAULT_PATHS`].
/// `$PATH` is never read.
pub fn candidates(flag: Option<&Path>) -> Vec<PathBuf> {
    match flag {
        Some(path) => vec![path.to_path_buf()],
        None => DEFAULT_PATHS.iter().map(PathBuf::from).collect(),
    }
}

/// The first of [`candidates`] that exists, after [`check_tree`]. The
/// returned path is canonical (no symlinks), so it is the file checked.
pub fn find_scanner(flag: Option<&Path>, trust: Trust<'_>) -> Result<PathBuf, FindError> {
    let tried = candidates(flag);
    let Some(path) = tried
        .iter()
        .find(|p| std::fs::symlink_metadata(p).is_ok())
        .cloned()
    else {
        return Err(FindError::NotFound { tried });
    };
    check_tree(&path, trust).map_err(|why| FindError::Unsafe {
        path: path.clone(),
        why,
    })
}

/// Check `path` and its directories; returns the canonical path to run.
///
/// The binary must be an absolute path to a regular file. The real file
/// (after symlinks) and every directory above it up to `trust.top` must be
/// owned by root and not writable by group or other. When `path` itself is a
/// symlink, the directory holding the link is checked the same way.
pub fn check_tree(path: &Path, trust: Trust<'_>) -> Result<PathBuf, String> {
    if !path.is_absolute() {
        return Err("the path must be absolute".into());
    }
    let real = std::fs::canonicalize(path).map_err(|e| format!("cannot resolve the path: {e}"))?;
    let meta = std::fs::metadata(&real).map_err(|e| format!("{}: {e}", real.display()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", real.display()));
    }
    check_entry(&real, &meta, trust)?;
    check_parents(&real, trust)?;
    if let Some(dir) = path.parent()
        && let Ok(dir) = std::fs::canonicalize(dir)
        && !real.starts_with(&dir)
    {
        check_dir_chain(&dir, trust)?;
    }
    Ok(real)
}

fn check_parents(real: &Path, trust: Trust<'_>) -> Result<(), String> {
    match real.parent() {
        Some(dir) => check_dir_chain(dir, trust),
        None => Err(format!("{} has no parent directory", real.display())),
    }
}

/// `dir` and every ancestor up to `trust.top`.
fn check_dir_chain(dir: &Path, trust: Trust<'_>) -> Result<(), String> {
    if !dir.starts_with(trust.top) {
        return Err(format!(
            "{} is outside {}",
            dir.display(),
            trust.top.display()
        ));
    }
    for d in dir.ancestors() {
        let meta = std::fs::metadata(d).map_err(|e| format!("{}: {e}", d.display()))?;
        if !meta.is_dir() {
            return Err(format!("{} is not a directory", d.display()));
        }
        check_entry(d, &meta, trust)?;
        if d == trust.top {
            break;
        }
    }
    Ok(())
}

fn check_entry(p: &Path, meta: &std::fs::Metadata, trust: Trust<'_>) -> Result<(), String> {
    if !(trust.is_root)(meta.uid()) {
        return Err(format!(
            "{} is owned by uid {}, not root",
            p.display(),
            meta.uid()
        ));
    }
    let mode = meta.mode();
    if mode & 0o020 != 0 {
        return Err(format!("{} is writable by group", p.display()));
    }
    if mode & 0o002 != 0 {
        return Err(format!("{} is writable by other users", p.display()));
    }
    Ok(())
}

// ------------------------------------------------------------------ running

/// How the Host Scanner runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    /// The checked, canonical Host Scanner.
    pub scanner: PathBuf,
    /// Through `sudo -n`; otherwise as this user.
    pub sudo: bool,
    /// `--only` groups (already checked against [`GROUPS`]).
    pub only: Vec<String>,
}

impl Run {
    /// Program and arguments: `/usr/bin/sudo -n <scanner> scan --format jsonl`
    /// with sudo, `<scanner> scan --format jsonl` without.
    pub fn argv(&self) -> (PathBuf, Vec<String>) {
        let mut args = Vec::new();
        let program = if self.sudo {
            args.push("-n".to_string());
            args.push(self.scanner.display().to_string());
            PathBuf::from(SUDO)
        } else {
            self.scanner.clone()
        };
        args.extend(["scan", "--format", "jsonl"].map(String::from));
        if !self.only.is_empty() {
            args.push("--only".into());
            args.push(self.only.join(","));
        }
        (program, args)
    }
}

/// Run `sudo -v` so the password prompt shows on the normal screen. With
/// `interactive` false, `sudo -n -v` only checks for cached credentials.
/// True when sudo is ready.
pub fn sudo_validate(interactive: bool) -> bool {
    sudo_validate_with(Path::new(SUDO), interactive)
}

/// [`sudo_validate`] with the `sudo` of a [`Machine`].
pub(crate) fn sudo_validate_with(sudo: &Path, interactive: bool) -> bool {
    let mut cmd = Command::new(sudo);
    if !interactive {
        cmd.arg("-n");
    }
    cmd.arg("-v")
        .env_clear()
        .status()
        .is_ok_and(|s| s.success())
}

/// Spawn the Host Scanner, send every [`ScanEvent`] to `emit`, and return
/// the Report built from them. stdout is read on this thread, stderr on
/// another one (kept for the error message).
pub fn run_scanner(run: &Run, emit: &mut dyn FnMut(ScanEvent)) -> Result<Report, String> {
    run_scanner_with(Path::new(SUDO), run, emit)
}

/// [`run_scanner`] with the `sudo` of a [`Machine`].
pub(crate) fn run_scanner_with(
    sudo: &Path,
    run: &Run,
    emit: &mut dyn FnMut(ScanEvent),
) -> Result<Report, String> {
    let (mut program, args) = run.argv();
    if run.sudo {
        program = sudo.to_path_buf();
    }
    let mut child = Command::new(&program)
        .args(&args)
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot run {}: {e}", program.display()))?;
    let stderr = child.stderr.take().map(|err| {
        std::thread::spawn(move || {
            let mut text = String::new();
            let _ = err.take(MAX_STDERR).read_to_string(&mut text);
            text
        })
    });
    let result = match child.stdout.take() {
        Some(out) => read_jsonl(BufReader::new(out), emit),
        None => Err("no stdout from the Host Scanner".into()),
    };
    if result.is_err() {
        let _ = child.kill();
    }
    let status = child.wait().map_err(|e| e.to_string())?;
    let err_text = stderr
        .and_then(|h| h.join().ok())
        .map(|t| escape_invisible(t.trim()))
        .unwrap_or_default();
    match (result, status.success()) {
        (Ok(report), true) => Ok(report),
        (Ok(_), false) if err_text.is_empty() => Err(format!("Host Scanner exited with {status}")),
        (Ok(_), false) => Err(format!("Host Scanner exited with {status}: {err_text}")),
        (Err(e), _) if err_text.is_empty() => Err(e),
        (Err(e), _) => Err(format!("{e} ({err_text})")),
    }
}

/// Parse one JSON line. A trailing `\r` (and `\n`) is ignored; a blank line
/// is `None`.
pub fn parse_line(line: &str) -> Result<Option<ScanEvent>, String> {
    let line = line.trim_end_matches(['\n', '\r']);
    if line.trim().is_empty() {
        return Ok(None);
    }
    serde_json::from_str(line)
        .map(Some)
        .map_err(|e| format!("bad line from the Host Scanner: {e}"))
}

/// Read JSON Lines of [`ScanEvent`]s, send each to `emit`, and build the
/// Report. The stream must start with `started` and end with `finished`;
/// a line longer than [`MAX_LINE`] is an error.
pub fn read_jsonl(
    mut reader: impl BufRead,
    emit: &mut dyn FnMut(ScanEvent),
) -> Result<Report, String> {
    let mut report = Report {
        version: REPORT_VERSION,
        zwei_version: String::new(),
        targets: Vec::new(),
        started_at: 0,
        finished_at: 0,
        findings: Vec::new(),
        attack_paths: Vec::new(),
        baseline_hidden: None,
        applied_context: Vec::new(),
        suppressed: Vec::new(),
    };
    let mut started = false;
    let mut finished = false;
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let n = (&mut reader)
            .take(MAX_LINE + 1)
            .read_until(b'\n', &mut buf)
            .map_err(|e| format!("read from the Host Scanner: {e}"))?;
        if n == 0 {
            break;
        }
        if n as u64 > MAX_LINE {
            return Err("line from the Host Scanner is too long".into());
        }
        let text = std::str::from_utf8(&buf)
            .map_err(|_| "line from the Host Scanner is not UTF-8".to_string())?;
        let Some(event) = parse_line(text)? else {
            continue;
        };
        if finished {
            return Err("Host Scanner sent data after `finished`".into());
        }
        match &event {
            ScanEvent::Started {
                target,
                started_at,
                zwei_version,
                ..
            } => {
                if started {
                    return Err("Host Scanner sent `started` twice".into());
                }
                started = true;
                report.targets.push(target.clone());
                report.started_at = *started_at;
                report.zwei_version = zwei_version.clone();
            }
            _ if !started => return Err("Host Scanner did not start with `started`".into()),
            ScanEvent::Progress { .. } => {}
            ScanEvent::Finding { finding } => report.findings.push(finding.clone()),
            ScanEvent::Finished { finished_at } => {
                finished = true;
                report.finished_at = *finished_at;
            }
        }
        emit(event);
    }
    if !finished {
        return Err("Host Scanner ended before `finished`".into());
    }
    Ok(report)
}

/// The effective uid of this process, from `/proc/self/status`.
pub fn euid() -> Option<u32> {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|text| zwei_code::euid_from_status(&text))
}

/// Decide how to run: already root → no sudo; `--no-sudo` → no sudo;
/// otherwise `sudo -v` (prompting when `interactive`) decides.
pub fn plan(scanner: PathBuf, no_sudo: bool, only: Vec<String>, interactive: bool) -> Run {
    let sudo = !no_sudo && euid() != Some(0) && sudo_validate(interactive);
    Run {
        scanner,
        sudo,
        only,
    }
}
