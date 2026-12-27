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
//! `[context.host."<hostname>"] runs_this_repo = true|false` answers whether a
//! repo runs on that host. Both values are recorded in `applied_context`;
//! Attack Paths use them to drop the `"this repo runs on this host"`
//! Assumption or the repo-host path.
//!
//! Each correction is always recorded in `Report.applied_context`, because
//! `zwei.toml` comes from the scanned repo, which is untrusted.
//!
//! This module has no filesystem access and is built without the `fs` feature.
//! The CLI reads `zwei.toml` through `zwei_core::safe_read` before calling
//! [`parse`]; both sides enforce the same 64 KiB limit and UTF-8 check.

use std::fmt;

use zwei_core::{Confidence, Exposure, Report, Severity, Target};

/// Largest `zwei.toml` read; a `[context]` section needs a few lines.
pub const MAX_BYTES: u64 = 64 * 1024;

/// The Assumption every `secrets` Rule adds by default.
pub const REPO_IS_PUBLIC: &str = "repo is public";
/// The Assumption a repo-host Attack Path adds when `runs_this_repo` is unset.
pub const RUNS_THIS_REPO_ASSUMPTION: &str = "this repo runs on this host";
/// Recorded in `Report.applied_context` when `repo_visibility = "private"`.
pub const APPLIED_PRIVATE: &str = "repo_visibility = private (zwei.toml)";
/// Recorded in `Report.applied_context` when `crypto_lifetime = "long"`.
pub const APPLIED_CRYPTO_LONG: &str = "crypto_lifetime = long (zwei.toml)";

/// Most `[context.host."<hostname>"]` entries kept; `Context` is [`Copy`]
/// because the TUI scan jobs copy it into their threads.
pub const MAX_HOSTS: usize = 16;
/// Longest hostname key stored in [`Context`], in bytes.
pub const MAX_HOSTNAME_BYTES: usize = 128;

/// How long data protected by a key must stay secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CryptoLifetime {
    /// No `zwei.toml` value, or `"short"`: no change.
    #[default]
    Short,
    /// `"long"`: raise every `crypto.pq_` Finding one level.
    Long,
}

/// One `runs_this_repo` setting, stored inline so [`Context`] stays [`Copy`].
#[derive(Clone, Copy, PartialEq, Eq)]
struct HostSetting {
    name_len: u8,
    name: [u8; MAX_HOSTNAME_BYTES],
    runs_this_repo: bool,
}

impl HostSetting {
    const EMPTY: HostSetting = HostSetting {
        name_len: 0,
        name: [0; MAX_HOSTNAME_BYTES],
        runs_this_repo: false,
    };

    fn new(hostname: &str, runs_this_repo: bool) -> Option<HostSetting> {
        let len = u8::try_from(hostname.len()).ok()?;
        if hostname.len() > MAX_HOSTNAME_BYTES {
            return None;
        }
        let mut name = [0; MAX_HOSTNAME_BYTES];
        name[..hostname.len()].copy_from_slice(hostname.as_bytes());
        Some(HostSetting {
            name_len: len,
            name,
            runs_this_repo,
        })
    }

    fn hostname(&self) -> &str {
        std::str::from_utf8(&self.name[..usize::from(self.name_len)]).unwrap_or("")
    }
}

/// The `[context]` decisions from `zwei.toml`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Context {
    /// `repo_visibility = "private"`.
    private: bool,
    crypto_lifetime: CryptoLifetime,
    host_count: u8,
    hosts: [HostSetting; MAX_HOSTS],
}

impl fmt::Debug for Context {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Context")
            .field("private", &self.private)
            .field("crypto_lifetime", &self.crypto_lifetime)
            .field("hosts", &self.hosts().collect::<Vec<_>>())
            .finish()
    }
}

impl Default for Context {
    fn default() -> Context {
        Context {
            private: false,
            crypto_lifetime: CryptoLifetime::Short,
            host_count: 0,
            hosts: [HostSetting::EMPTY; MAX_HOSTS],
        }
    }
}

impl Context {
    /// The context of `repo_visibility = "private"` with a short crypto lifetime.
    pub fn private() -> Context {
        Context {
            private: true,
            ..Context::default()
        }
    }

    /// The context of `crypto_lifetime = "long"` with a public repo.
    pub fn crypto_long() -> Context {
        Context {
            crypto_lifetime: CryptoLifetime::Long,
            ..Context::default()
        }
    }

    /// True when no `[context]` value changes a Finding or an Attack Path.
    pub fn is_none(&self) -> bool {
        !self.private && self.crypto_lifetime == CryptoLifetime::Short && self.host_count == 0
    }

    /// The `runs_this_repo` value for `hostname`, if `zwei.toml` sets one.
    pub fn runs_this_repo(&self, hostname: &str) -> Option<bool> {
        self.hosts()
            .find(|(name, _)| *name == hostname)
            .map(|(_, value)| value)
    }

    /// Every `(hostname, runs_this_repo)` pair from `[context.host]`, sorted by
    /// hostname.
    pub fn hosts(&self) -> impl Iterator<Item = (&str, bool)> + '_ {
        self.hosts[..usize::from(self.host_count)]
            .iter()
            .map(|setting| (setting.hostname(), setting.runs_this_repo))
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
    Read(String),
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
    /// `runs_this_repo` is not a boolean.
    InvalidRunsThisRepo(String),
    /// A `[context.host]` hostname is longer than [`MAX_HOSTNAME_BYTES`].
    HostnameTooLong(String),
    /// There are more than [`MAX_HOSTS`] host sections.
    TooManyHosts,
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
            ContextError::InvalidRunsThisRepo(detail) => {
                write!(f, "zwei.toml: invalid runs_this_repo: {detail}")
            }
            ContextError::HostnameTooLong(host) => {
                write!(f, "zwei.toml: host name `{host}` is too long")
            }
            ContextError::TooManyHosts => {
                write!(f, "zwei.toml: more than {MAX_HOSTS} host sections")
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

    let mut host_settings: Vec<(String, bool)> = Vec::new();
    if let Some(context) = context
        && let Some(toml::Value::Table(hosts)) = context.get("host")
    {
        for (hostname, value) in hosts {
            let Some(settings) = value.as_table() else {
                continue;
            };
            let Some(runs_this_repo) = settings.get("runs_this_repo") else {
                continue;
            };
            match runs_this_repo {
                toml::Value::Boolean(value) => {
                    host_settings.push((hostname.clone(), *value));
                }
                _ => {
                    return Err(ContextError::InvalidRunsThisRepo(format!(
                        "host `{hostname}`: expected true or false"
                    )));
                }
            }
        }
    }
    host_settings.sort_by(|a, b| a.0.cmp(&b.0));
    if host_settings.len() > MAX_HOSTS {
        return Err(ContextError::TooManyHosts);
    }

    let mut hosts = [HostSetting::EMPTY; MAX_HOSTS];
    for (index, (hostname, runs_this_repo)) in host_settings.iter().enumerate() {
        let Some(setting) = HostSetting::new(hostname, *runs_this_repo) else {
            return Err(ContextError::HostnameTooLong(hostname.clone()));
        };
        hosts[index] = setting;
    }

    Ok(Context {
        private,
        crypto_lifetime,
        host_count: host_settings.len() as u8,
        hosts,
    })
}

/// The `applied_context` line for one `[context.host."<hostname>"]` decision.
pub fn applied_runs_this_repo(hostname: &str, value: bool) -> String {
    let shown = zwei_core::text::escape_invisible(hostname).replace('"', "\\\"");
    format!("host.\"{shown}\".runs_this_repo = {value} (zwei.toml)")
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
    if context.host_count > 0 {
        let hostnames: Vec<String> = report
            .targets
            .iter()
            .filter_map(|target| match target {
                Target::Host(info) => Some(info.hostname.clone()),
                _ => None,
            })
            .collect();
        for (hostname, value) in context.hosts() {
            if hostnames.iter().any(|name| name == hostname) {
                report
                    .applied_context
                    .push(applied_runs_this_repo(hostname, value));
            }
        }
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
