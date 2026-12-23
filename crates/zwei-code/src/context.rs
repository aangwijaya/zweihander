//! Project context from `<PATH>/zwei.toml`, the `[context]` section only.
//!
//! Shared by the CLI (`zwei-tui`) and the web build (`zwei-wasm`), so both
//! read the same values from the same bytes and apply the same corrections.
//!
//! `repo_visibility = "private"` corrects the `"repo is public"` Assumption:
//! the Exposure `internet` becomes `repo`, the Assumption is removed, and the
//! confidence rises one level (never above `high`; `confirmed` only comes from
//! a Probe).
//!
//! `crypto_lifetime = "long"` raises every `crypto.pq_` Finding by one
//! severity; it never lowers anything. The default is `"short"`, because not
//! every application needs post-quantum resistance.
//!
//! Each correction is always recorded in `Report.applied_context`, because
//! `zwei.toml` comes from the scanned repo, which is untrusted.
//!
//! This module has no filesystem access and is built without the `fs` feature.
//! The CLI reads `zwei.toml` through [`zwei_core::safe_read`] before calling
//! [`parse`]; both sides enforce the same 64 KiB limit and UTF-8 check.

use std::fmt;

use zwei_core::safe_read::SafeReadError;
use zwei_core::{Confidence, Exposure, Report, Severity};

/// Largest `zwei.toml` read; a `[context]` section needs a few lines.
pub const MAX_BYTES: u64 = 64 * 1024;

/// The Assumption every `secrets` Rule adds by default.
pub const REPO_IS_PUBLIC: &str = "repo is public";
/// Recorded in `Report.applied_context` when `repo_visibility = "private"`.
pub const APPLIED_PRIVATE: &str = "repo_visibility = private (zwei.toml)";
/// Recorded in `Report.applied_context` when `crypto_lifetime = "long"`.
pub const APPLIED_CRYPTO_LONG: &str = "crypto_lifetime = long (zwei.toml)";

/// How long data protected by a key must stay secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CryptoLifetime {
    /// No `zwei.toml` value, or `"short"`: no change.
    #[default]
    Short,
    /// `"long"`: raise every `crypto.pq_` Finding one level.
    Long,
}

/// The `[context]` decisions from `zwei.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Context {
    /// `repo_visibility = "private"`.
    private: bool,
    crypto_lifetime: CryptoLifetime,
}

impl Context {
    /// The context of `repo_visibility = "private"` with a short crypto lifetime.
    pub fn private() -> Context {
        Context {
            private: true,
            crypto_lifetime: CryptoLifetime::Short,
        }
    }

    /// The context of `crypto_lifetime = "long"` with a public repo.
    pub fn crypto_long() -> Context {
        Context {
            private: false,
            crypto_lifetime: CryptoLifetime::Long,
        }
    }

    /// True when no `[context]` value changes a Finding.
    pub fn is_none(&self) -> bool {
        !self.private && self.crypto_lifetime == CryptoLifetime::Short
    }

    /// Parses the `[context]` section from the raw bytes of `zwei.toml`.
    pub fn parse(bytes: &[u8]) -> Result<Context, ContextError> {
        parse(bytes)
    }
}

/// Why `zwei.toml` could not be read or applied.
#[derive(Debug)]
pub enum ContextError {
    /// The file exists but was refused or could not be read.
    Read(SafeReadError),
    /// The bytes are larger than [`MAX_BYTES`].
    TooLarge,
    /// The file is not UTF-8.
    NotUtf8,
    /// The file is not valid TOML.
    Parse(toml::de::Error),
    /// `repo_visibility` has a value other than `public` or `private`.
    InvalidVisibility(String),
    /// `crypto_lifetime` has a value other than `short` or `long`.
    InvalidLifetime(String),
}

impl fmt::Display for ContextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ContextError::Read(e) => write!(f, "zwei.toml refused: {e}"),
            ContextError::TooLarge => {
                f.write_str("zwei.toml refused: file is larger than the read limit")
            }
            ContextError::NotUtf8 => f.write_str("zwei.toml: not UTF-8"),
            ContextError::Parse(e) => write!(f, "zwei.toml: invalid TOML: {}", e.message()),
            ContextError::InvalidVisibility(v) => {
                write!(f, "zwei.toml: invalid repo_visibility `{v}`")
            }
            ContextError::InvalidLifetime(v) => {
                write!(f, "zwei.toml: invalid crypto_lifetime `{v}`")
            }
        }
    }
}

impl std::error::Error for ContextError {}

/// Parses the `[context]` section from the raw bytes of `zwei.toml`.
///
/// Bytes over [`MAX_BYTES`] are [`ContextError::TooLarge`], invalid UTF-8 is
/// [`ContextError::NotUtf8`], and any other section or key is ignored.
pub fn parse(bytes: &[u8]) -> Result<Context, ContextError> {
    if bytes.len() as u64 > MAX_BYTES {
        return Err(ContextError::TooLarge);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| ContextError::NotUtf8)?;

    let table: toml::Table = text.parse().map_err(ContextError::Parse)?;
    let context = table.get("context");

    let private = match context.and_then(|c| c.get("repo_visibility")) {
        None => false,
        Some(toml::Value::String(s)) => match s.as_str() {
            "public" => false,
            "private" => true,
            other => return Err(ContextError::InvalidVisibility(other.to_string())),
        },
        Some(_) => {
            return Err(ContextError::InvalidVisibility(
                "(not a string)".to_string(),
            ));
        }
    };

    let crypto_lifetime = match context.and_then(|c| c.get("crypto_lifetime")) {
        None => CryptoLifetime::Short,
        Some(toml::Value::String(s)) => match s.as_str() {
            "short" => CryptoLifetime::Short,
            "long" => CryptoLifetime::Long,
            other => return Err(ContextError::InvalidLifetime(other.to_string())),
        },
        Some(_) => return Err(ContextError::InvalidLifetime("(not a string)".to_string())),
    };

    Ok(Context {
        private,
        crypto_lifetime,
    })
}

/// Applies `context` to every Finding and records the corrections.
pub fn apply(report: &mut Report, context: Context) {
    if context.private {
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
    if context.crypto_lifetime == CryptoLifetime::Long {
        for finding in &mut report.findings {
            if finding.rule_id.starts_with("crypto.pq_") {
                finding.severity = raise_severity(finding.severity);
            }
        }
        report.applied_context.push(APPLIED_CRYPTO_LONG.to_string());
    }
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

/// One severity level higher, capped at `critical`. It never lowers anything.
fn raise_severity(severity: Severity) -> Severity {
    match severity {
        Severity::Info => Severity::Low,
        Severity::Low => Severity::Medium,
        Severity::Medium => Severity::High,
        Severity::High | Severity::Critical => Severity::Critical,
    }
}
