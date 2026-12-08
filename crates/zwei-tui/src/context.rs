//! Project context from `<PATH>/zwei.toml`, the `[context]` section only.
//!
//! `repo_visibility = "private"` corrects the `"repo is public"` Assumption:
//! the Exposure `internet` becomes `repo`, the Assumption is removed, and the
//! confidence rises one level (never above `high`; `confirmed` only comes from
//! a Probe). The correction is always recorded in `Report.applied_context`,
//! because `zwei.toml` comes from the scanned repo, which is untrusted.

use std::fmt;
use std::path::Path;

use zwei_core::{Confidence, Exposure, Report};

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
    /// The file exists but could not be read.
    Read(std::io::Error),
    /// The file is not valid TOML.
    Parse(toml::de::Error),
    /// `repo_visibility` has a value other than `public` or `private`.
    InvalidVisibility(String),
}

impl fmt::Display for ContextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ContextError::Read(e) => write!(f, "zwei.toml: {e}"),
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
    let text = match std::fs::read_to_string(root.join("zwei.toml")) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Context::None),
        Err(e) => return Err(ContextError::Read(e)),
    };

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
