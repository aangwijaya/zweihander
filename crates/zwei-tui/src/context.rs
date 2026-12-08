//! Project context from `<PATH>/zwei.toml`, the `[context]` section only.
//!
//! `repo_visibility = "private"` corrects the `"repo is public"` Assumption:
//! the Exposure `internet` becomes `repo`, the Assumption is removed, and the
//! confidence rises one level (never above `high`; `confirmed` only comes from
//! a Probe). The correction is always recorded in `Report.applied_context`,
//! because `zwei.toml` comes from the scanned repo, which is untrusted.
//!
//! For the same reason the file is read only through
//! [`zwei_core::safe_read`]: a symlink, a FIFO or any other non-regular file,
//! a file owned by someone else, or one over [`MAX_BYTES`] is refused.

use std::fmt;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use zwei_core::safe_read::{ReadOpts, SafeReadError, safe_read};
use zwei_core::{Confidence, Exposure, Report};

/// Largest `zwei.toml` read; a `[context]` section needs a few lines.
pub const MAX_BYTES: u64 = 64 * 1024;

/// The Assumption every `secrets` Rule adds by default.
pub const REPO_IS_PUBLIC: &str = "repo is public";
/// Recorded in `Report.applied_context` when `repo_visibility = "private"`.
pub const APPLIED_PRIVATE: &str = "repo_visibility = private (zwei.toml)";

/// What `[context].repo_visibility` says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Context {
    /// No `zwei.toml`, no `repo_visibility`, or `"public"`: no change.
    None,
    /// `"private"`: correct the `"repo is public"` Assumption.
    Private,
}

/// Why `zwei.toml` could not be read or applied.
#[derive(Debug)]
pub enum ContextError {
    /// The file exists but was refused or could not be read.
    Read(SafeReadError),
    /// The file is not UTF-8.
    NotUtf8,
    /// The file is not valid TOML.
    Parse(toml::de::Error),
    /// `repo_visibility` has a value other than `public` or `private`.
    InvalidVisibility(String),
}

impl fmt::Display for ContextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ContextError::Read(e) => write!(f, "zwei.toml refused: {e}"),
            ContextError::NotUtf8 => f.write_str("zwei.toml: not UTF-8"),
            ContextError::Parse(e) => write!(f, "zwei.toml: invalid TOML: {}", e.message()),
            ContextError::InvalidVisibility(v) => {
                write!(f, "zwei.toml: invalid repo_visibility `{v}`")
            }
        }
    }
}

impl std::error::Error for ContextError {}

/// Reads `<root>/zwei.toml` and returns only the `[context].repo_visibility`
/// decision. A missing file is [`Context::None`]; any other section or key is
/// ignored.
pub fn load(root: &Path) -> Result<Context, ContextError> {
    let opts = ReadOpts {
        owner: owner(root),
        max_bytes: MAX_BYTES,
    };
    let bytes = match safe_read(&root.join("zwei.toml"), &opts) {
        Ok(bytes) => bytes,
        Err(SafeReadError::Io(ErrorKind::NotFound)) => return Ok(Context::None),
        Err(e) => return Err(ContextError::Read(e)),
    };
    let text = String::from_utf8(bytes).map_err(|_| ContextError::NotUtf8)?;

    let table: toml::Table = text.parse().map_err(ContextError::Parse)?;
    let visibility = table
        .get("context")
        .and_then(|context| context.get("repo_visibility"));

    match visibility {
        None => Ok(Context::None),
        Some(toml::Value::String(s)) => match s.as_str() {
            "public" => Ok(Context::None),
            "private" => Ok(Context::Private),
            other => Err(ContextError::InvalidVisibility(other.to_string())),
        },
        Some(_) => Err(ContextError::InvalidVisibility(
            "(not a string)".to_string(),
        )),
    }
}

/// The uid `zwei.toml` must belong to (root always passes): the effective
/// uid from `/proc/self/status`, else the owner of the repo root.
fn owner(root: &Path) -> u32 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| zwei_code::euid_from_status(&status))
        .or_else(|| std::fs::metadata(root).ok().map(|m| m.uid()))
        .unwrap_or(0)
}

/// Applies `context` to every Finding and records the correction.
pub fn apply(report: &mut Report, context: Context) {
    if context != Context::Private {
        return;
    }
    for finding in &mut report.findings {
        if finding.assumptions.iter().any(|a| a == REPO_IS_PUBLIC) {
            finding.assumptions.retain(|a| a != REPO_IS_PUBLIC);
            if finding.exposure == Exposure::Internet {
                finding.exposure = Exposure::Repo;
            }
            finding.confidence = upgrade(finding.confidence);
        }
    }
    report.applied_context.push(APPLIED_PRIVATE.to_string());
}

/// One level higher: Low → Medium → High; `confirmed` only comes from a Probe,
/// so it and `high` are left alone.
fn upgrade(confidence: Confidence) -> Confidence {
    match confidence {
        Confidence::Low => Confidence::Medium,
        Confidence::Medium => Confidence::High,
        Confidence::High | Confidence::Confirmed => confidence,
    }
}
