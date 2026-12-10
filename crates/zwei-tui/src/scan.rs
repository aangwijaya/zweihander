//! Running scans and reading saved Reports.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use zwei_code::rules::{Rule, load_rules};
use zwei_code::{ScanError, ScanOpts, scan_codebase};
use zwei_coding_agent::{ScanOpts as AgentOpts, platform, scan_home};
use zwei_core::safe_read::{ReadOpts, safe_read};
use zwei_core::{Lang, REPORT_VERSION, Report};

use crate::context;
use crate::{EXIT_ARG, EXIT_ERROR};

/// Largest Report file `--report` and `--baseline` read.
pub const MAX_REPORT_BYTES: u64 = 64 * 1024 * 1024;

/// A failed scan or file read, with the exit code to use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub exit: u8,
    pub message: String,
}

impl Failure {
    fn new(exit: u8, message: impl Into<String>) -> Failure {
        Failure {
            exit,
            message: message.into(),
        }
    }
}

fn scan_failure(err: &ScanError) -> Failure {
    let exit = if matches!(err, ScanError::Root) {
        EXIT_ARG
    } else {
        EXIT_ERROR
    };
    Failure::new(exit, err.to_string())
}

/// Scan the codebase at `path`, then apply `[context]` from its `zwei.toml`.
pub fn scan_code(
    path: &Path,
    lang: Lang,
    allow_root: bool,
    rules: Option<&Path>,
) -> Result<Report, Failure> {
    let context = context::load(path).map_err(|err| {
        let exit = match &err {
            context::ContextError::InvalidVisibility(_) => EXIT_ARG,
            _ => EXIT_ERROR,
        };
        Failure::new(exit, err.to_string())
    })?;
    let extra_rules = load_extra_rules(rules).map_err(|m| Failure::new(EXIT_ERROR, m))?;
    let opts = ScanOpts {
        allow_root,
        lang,
        extra_rules,
        ..ScanOpts::default()
    };
    let mut report = scan_codebase(path, &opts, &mut |_| {}).map_err(|e| scan_failure(&e))?;
    context::apply(&mut report, context);
    Ok(report)
}

/// Reads `--rules FILE` and loads its Rules. No `--rules` means no extra Rules.
fn load_extra_rules(path: Option<&Path>) -> Result<Vec<Rule>, String> {
    let Some(path) = path else {
        return Ok(Vec::new());
    };
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("--rules {}: {e}", path.display()))?;
    load_rules(&text, &path.display().to_string())
        .map_err(|e| format!("--rules {}: {e}", path.display()))
}

/// Scan the Coding Agents in `$HOME`.
pub fn scan_coding_agents(
    lang: Lang,
    shell_history: bool,
    allow_root: bool,
) -> Result<Report, Failure> {
    let euid = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|text| zwei_code::euid_from_status(&text));
    zwei_code::check_root(euid, allow_root).map_err(|e| scan_failure(&e))?;

    let home = match std::env::var_os("HOME").map(PathBuf::from) {
        Some(home) if home.is_absolute() => home,
        _ => {
            return Err(Failure::new(
                EXIT_ERROR,
                "$HOME must be set to an absolute path",
            ));
        }
    };
    let meta = match std::fs::metadata(&home) {
        Ok(meta) if meta.is_dir() => meta,
        _ => {
            return Err(Failure::new(
                EXIT_ERROR,
                format!("$HOME {} is not a directory", home.display()),
            ));
        }
    };
    let user = home
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();

    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let platform = platform::platform_from(std::env::consts::OS, &release);
    let container = Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists();

    let opts = AgentOpts {
        user: Some(user),
        platform: platform.to_string(),
        container,
        lang,
        shell_history,
    };
    Ok(scan_home(&home, meta.uid(), &opts, &mut |_| {}))
}

/// Combine Reports: Targets and Findings are joined, the earliest start and
/// latest finish are kept, `applied_context` and `suppressed` are joined.
pub fn merge(reports: Vec<Report>) -> Report {
    let mut merged = Report {
        version: REPORT_VERSION,
        zwei_version: env!("CARGO_PKG_VERSION").to_string(),
        targets: Vec::new(),
        started_at: 0,
        finished_at: 0,
        findings: Vec::new(),
        attack_paths: Vec::new(),
        applied_context: Vec::new(),
        suppressed: Vec::new(),
    };
    let mut first = true;
    for r in reports {
        if first {
            merged.started_at = r.started_at;
            merged.finished_at = r.finished_at;
            merged.zwei_version = r.zwei_version;
            first = false;
        } else {
            merged.started_at = merged.started_at.min(r.started_at);
            merged.finished_at = merged.finished_at.max(r.finished_at);
        }
        merged.targets.extend(r.targets);
        merged.findings.extend(r.findings);
        merged.attack_paths.extend(r.attack_paths);
        merged.applied_context.extend(r.applied_context);
        merged.suppressed.extend(r.suppressed);
    }
    merged
}

/// True when `dir` or one of its parents holds `.git` (a folder or a file).
pub fn in_git_repo(dir: &Path) -> bool {
    let start = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    start.ancestors().any(|d| {
        std::fs::symlink_metadata(d.join(".git"))
            .map(|m| m.is_dir() || m.is_file())
            .unwrap_or(false)
    })
}

/// Read a JSON [`Report`] from `path` (`--report`, `--baseline`).
///
/// Only a regular file of at most [`MAX_REPORT_BYTES`]; a newer `version`,
/// broken JSON, or an unreadable file is a [`Failure`] with exit code 3. The
/// message never holds file contents.
pub fn read_report(path: &Path) -> Result<Report, Failure> {
    let shown = path.display();
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| Failure::new(EXIT_ERROR, format!("{shown}: {}", e.kind())))?;
    let opts = ReadOpts {
        owner: meta.uid(),
        max_bytes: MAX_REPORT_BYTES,
    };
    let bytes = safe_read(path, &opts)
        .map_err(|e| Failure::new(EXIT_ERROR, format!("{shown}: cannot read report: {e}")))?;

    let bad = |why: &str| Failure::new(EXIT_ERROR, format!("{shown}: not a valid report: {why}"));
    let value: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|e| bad(&format!("invalid JSON at line {}", e.line())))?;
    if let Some(version) = value.get("version").and_then(serde_json::Value::as_u64)
        && version > u64::from(REPORT_VERSION)
    {
        return Err(Failure::new(
            EXIT_ERROR,
            format!(
                "{shown}: report version {version} is newer than supported version {REPORT_VERSION}"
            ),
        ));
    }
    serde_json::from_value(value).map_err(|_| bad("unexpected structure"))
}
