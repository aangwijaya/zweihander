//! Shared types and helpers for Zweihander.
//!
//! This crate holds the data model shared by `zwei`, the Host Scanner, and
//! report files: `Finding`, `Exposure`, `Fingerprint`, Hardening Score, and
//! `safe_read`. See `docs/SPEC.md`.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

/// Version of the report / scan-event wire format.
///
/// Any change to the report or scan-event format must bump this number.
/// Version 2 added [`Coverage`] to [`Target::Codebase`]. Version 3 added
/// [`Finding::service`], [`Report::baseline_hidden`], and the text and
/// Assumptions of an [`AttackPath`].
pub const REPORT_VERSION: u32 = 3;

pub mod attack;
pub mod command;
pub mod coverage;
pub mod exposure;
pub mod fingerprint;
pub mod jsonc;
pub mod report;
#[cfg(any(unix, windows))]
pub mod safe_read;
pub mod score;
pub mod summary;
pub mod text;
pub mod verify;
#[cfg(windows)]
pub mod windows;

pub use coverage::{Coverage, CoverageState, MissedFile, SkippedFiles};
pub use exposure::Exposure;

/// Report language (`--lang en|id`, default `en`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Lang {
    #[default]
    En,
    Id,
}

/// Severity of a Finding. Ordered `Info < Low < Medium < High < Critical`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

/// Outcome of a Rule for one Finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Pass,
    Fail,
    Info,
    Skipped,
    Error,
}

/// Confidence in a Finding. Ordered `Low < Medium < High < Confirmed`.
///
/// `Confirmed` means proven by a safe Probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Low,
    Medium,
    High,
    Confirmed,
}

impl Confidence {
    /// One level lower: Confirmed → High → Medium → Low; Low stays Low.
    pub fn downgrade(self) -> Confidence {
        match self {
            Confidence::Confirmed => Confidence::High,
            Confidence::High => Confidence::Medium,
            Confidence::Medium | Confidence::Low => Confidence::Low,
        }
    }
}

/// Area scanned by Zweihander.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Area {
    Code,
    CodingAgents,
    Host,
    Web,
    CloudAccount,
}

/// Category of a Rule within an Area.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    // Code
    Secrets,
    ClientExposure,
    Config,
    AiLeak,
    LlmApp,
    Cost,
    Auth,
    Crypto,
    Injection,
    Dependencies,
    SupplyChain,
    // Coding Agents
    Inventory,
    Sandbox,
    Permissions,
    Mcp,
    Hooks,
    Credentials,
    LethalTrifecta,
    // Host
    Accounts,
    Ssh,
    Filesystem,
    Network,
    Kernel,
    Firewall,
    Deploy,
    // Web (Injection is shared)
    Headers,
    Tls,
    ExposedFiles,
    Recon,
    Baas,
    Api,
    // Cloud Account uses Cost
}

/// Place of a Code Finding in a file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Location {
    /// Relative to the repo root.
    pub file: String,
    pub line: u32,
    pub column: u32,
    /// ±2 lines, secrets already masked.
    pub snippet: Vec<String>,
}

/// One result of one Rule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    /// Fingerprint of this Finding, hex.
    pub fingerprint: String,
    pub area: Area,
    pub category: Category,
    pub severity: Severity,
    pub status: Status,
    pub confidence: Confidence,
    pub exposure: Exposure,
    /// Empty when the Exposure is certain.
    pub assumptions: Vec<String>,
    pub title: String,
    pub description: String,
    pub evidence: Vec<String>,
    pub remediation: String,
    /// Code Findings.
    pub location: Option<Location>,
    /// Web Findings: truncated, masked request/response.
    pub http: Option<HttpEvidence>,
    /// At least one CWE, e.g. `["CWE-798"]`.
    pub cwe: Vec<String>,
    pub owasp: Vec<String>,
    /// CVSS v3.1 base vector, always shown as an estimate.
    pub cvss: Option<String>,
    pub needs_root: bool,
    /// The service this Finding is about, a fixed word set by the Rule:
    /// `postgres`, `mysql`, `redis`, `mongodb`, `elasticsearch`, `memcached`,
    /// `docker_api` or `ollama`. Not part of the Fingerprint. An older Host
    /// Scanner or Report does not send it.
    #[serde(default)]
    pub service: Option<String>,
}

/// Longest [`HttpEvidence::body_excerpt`] in bytes.
const MAX_BODY_EXCERPT: usize = 2048;

/// Truncated, masked HTTP exchange for a Web Finding.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HttpEvidence {
    pub method: String,
    pub url: String,
    pub status: u16,
    pub request_headers: Vec<String>,
    pub response_headers: Vec<String>,
    /// At most 2 KB, secrets masked.
    pub body_excerpt: String,
}

/// Identity of the host the Host Scanner ran on.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostInfo {
    pub hostname: String,
    pub os: String,
    pub kernel: String,
    pub euid: u32,
}

/// What was scanned.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Target {
    Codebase {
        path: String,
        git_commit: Option<String>,
        files_scanned: usize,
        /// Unknown when the Report does not record it.
        #[serde(default)]
        coverage: Coverage,
    },
    CodingAgents {
        users: Vec<String>,
        /// linux | macos | wsl
        platform: String,
    },
    Host(HostInfo),
    Web {
        targets: Vec<String>,
        mode: String,
    },
    CloudAccount {
        provider: String,
        /// Masked.
        account: String,
    },
}

/// One step of an AttackPath.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AttackStep {
    /// Supporting Findings.
    pub fingerprints: Vec<String>,
    /// Capability gained, e.g. `"cred.db"`.
    pub gains: String,
    /// MITRE ATT&CK technique, e.g. `"T1552.001"`.
    pub technique: String,
    /// One sentence for people.
    #[serde(default)]
    pub text: String,
}

/// A chain of Findings from an entry Exposure to a target asset.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AttackPath {
    pub id: String,
    pub entry: Exposure,
    pub target_asset: String,
    #[serde(default)]
    pub title: String,
    /// Who can walk this path.
    #[serde(default)]
    pub attacker: String,
    /// The control whose absence makes the path possible.
    #[serde(default)]
    pub missing_control: String,
    /// What the attacker gets at the end.
    #[serde(default)]
    pub impact: String,
    pub steps: Vec<AttackStep>,
    pub score: u8,
    pub confidence: Confidence,
    /// Cheapest step that breaks the path.
    pub break_here: String,
    /// Relations between Findings that cannot be verified.
    #[serde(default)]
    pub assumptions: Vec<String>,
    pub needs_manual_pentest: bool,
}

/// A suppressed Finding, still recorded in the Report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Suppression {
    pub fingerprint: String,
    pub rule_id: String,
    /// e.g. `"zwei-ignore src/x.ts:12"`, `".zweiignore: fixtures/**"`.
    pub source: String,
    pub reason: String,
}

/// A full scan report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub version: u32,
    pub zwei_version: String,
    /// A combined report may hold several Targets.
    pub targets: Vec<Target>,
    /// Unix seconds.
    pub started_at: u64,
    /// Unix seconds.
    pub finished_at: u64,
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub attack_paths: Vec<AttackPath>,
    /// Findings removed by `--baseline`; `None` when no baseline was used or
    /// the Report is too old to say.
    #[serde(default)]
    pub baseline_hidden: Option<usize>,
    /// Assumption corrections from `zwei.toml`.
    #[serde(default)]
    pub applied_context: Vec<String>,
    #[serde(default)]
    pub suppressed: Vec<Suppression>,
}

impl Report {
    /// A Report read from a file, brought to [`REPORT_VERSION`]. Version 1
    /// did not record Coverage, so whatever such a file says about it is
    /// dropped and the state is [`CoverageState::Unknown`]. Versions 1 and 2
    /// had neither the parts of an Attack Path nor the use of `--baseline`, so
    /// `attack_paths` is emptied and `baseline_hidden` is `None`. Everything
    /// else is kept, and a Report of a newer version is left as it is.
    pub fn upgraded(mut self) -> Report {
        if self.version < 3 {
            self.attack_paths.clear();
            self.baseline_hidden = None;
        }
        if self.version < 2 {
            for target in &mut self.targets {
                if let Target::Codebase { coverage, .. } = target {
                    *coverage = Coverage::default();
                }
            }
        }
        self.version = self.version.max(REPORT_VERSION);
        self
    }
}

/// Streamed scan progress.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
// SPEC fixes `Finding { finding: Finding }`; boxing would diverge from the model.
#[allow(clippy::large_enum_variant)]
pub enum ScanEvent {
    Started {
        target: Target,
        total_rules: usize,
        started_at: u64,
        zwei_version: String,
    },
    Progress {
        index: usize,
        rule_id: String,
        rule_name: String,
    },
    Finding {
        finding: Finding,
    },
    Finished {
        finished_at: u64,
    },
}

impl Finding {
    /// Start building a [`Finding`] with the fields every Rule knows up front.
    ///
    /// Confidence defaults to [`Confidence::High`]. Finish the builder with
    /// [`FindingBuilder::pass`], [`FindingBuilder::fail`],
    /// [`FindingBuilder::info`], [`FindingBuilder::skipped`] or
    /// [`FindingBuilder::error`]. The Fingerprint is computed when the Finding
    /// is finalized.
    #[allow(clippy::too_many_arguments, clippy::new_ret_no_self)]
    pub fn new(
        rule_id: &str,
        area: Area,
        category: Category,
        severity: Severity,
        exposure: Exposure,
        title: &str,
    ) -> FindingBuilder {
        FindingBuilder {
            rule_id: rule_id.to_string(),
            area,
            category,
            severity,
            exposure,
            title: title.to_string(),
            description: String::new(),
            remediation: String::new(),
            evidence: Vec::new(),
            location: None,
            matched: None,
            user: None,
            key_or_path: None,
            web_place: None,
            http: None,
            assumptions: Vec::new(),
            has_assumption: false,
            confidence: Confidence::High,
            cwe: Vec::new(),
            owasp: Vec::new(),
            cvss: None,
            needs_root: false,
            service: None,
        }
    }
}

/// Builder for a [`Finding`], so Rule code stays terse.
///
/// Use it as `Finding::new(rule_id, area, category, severity, exposure, title)`
/// followed by any of the `describe`, `fix`, `evidence`, `place`, `matched`,
/// `subject`, `web`, `http`, `assume`, `confidence`, `cwe`, `owasp`, `cvss`,
/// `root` and `service` setters in any order, then a finalizing call to `pass`, `fail`,
/// `info`, `skipped` or `error`.
pub struct FindingBuilder {
    rule_id: String,
    area: Area,
    category: Category,
    severity: Severity,
    exposure: Exposure,
    title: String,
    description: String,
    remediation: String,
    evidence: Vec<String>,
    location: Option<Location>,
    matched: Option<MatchedText>,
    user: Option<String>,
    key_or_path: Option<String>,
    /// Host and URL path.
    web_place: Option<(String, String)>,
    http: Option<HttpEvidence>,
    assumptions: Vec<String>,
    has_assumption: bool,
    confidence: Confidence,
    cwe: Vec<String>,
    owasp: Vec<String>,
    cvss: Option<String>,
    needs_root: bool,
    service: Option<String>,
}

/// Owned form of [`fingerprint::Matched`], so the builder needs no lifetime.
enum MatchedText {
    Secret(String),
    Plain(String),
}

impl MatchedText {
    fn as_matched(&self) -> fingerprint::Matched<'_> {
        match self {
            MatchedText::Secret(s) => fingerprint::Matched::Secret(s),
            MatchedText::Plain(s) => fingerprint::Matched::Plain(s),
        }
    }
}

impl FindingBuilder {
    /// Set the description (why this matters).
    pub fn describe(mut self, text: &str) -> Self {
        self.description = text.to_string();
        self
    }

    /// Set the remediation steps.
    pub fn fix(mut self, text: &str) -> Self {
        self.remediation = text.to_string();
        self
    }

    /// Append one line of evidence.
    pub fn evidence(mut self, line: &str) -> Self {
        self.evidence.push(line.to_string());
        self
    }

    /// Attach a Code [`Location`].
    pub fn place(mut self, location: Location) -> Self {
        self.location = Some(location);
        self
    }

    /// Attach the matched content of a Code Rule.
    pub fn matched(mut self, matched: fingerprint::Matched<'_>) -> Self {
        self.matched = Some(match matched {
            fingerprint::Matched::Secret(s) => MatchedText::Secret(s.to_string()),
            fingerprint::Matched::Plain(s) => MatchedText::Plain(s.to_string()),
        });
        self
    }

    /// Attach the subject of a Host or Coding Agents Rule: the user (when
    /// there is one) and the config key or path.
    pub fn subject(mut self, user: Option<&str>, key_or_path: &str) -> Self {
        self.user = user.map(str::to_string);
        self.key_or_path = Some(key_or_path.to_string());
        self
    }

    /// Attach the place of a Web Rule: the host, with the port when it is not
    /// the default one, and the URL path. A query is not part of the place.
    pub fn web(mut self, host: &str, url_path: &str) -> Self {
        self.web_place = Some((host.to_string(), url_path.to_string()));
        self
    }

    /// Attach the request and the answer of a Web Rule, with secrets already
    /// masked. The query of the URL is dropped and the body is cut to 2 KB.
    pub fn http(mut self, mut evidence: HttpEvidence) -> Self {
        if let Some(end) = evidence.url.find(['?', '#']) {
            evidence.url.truncate(end);
        }
        let end = evidence.body_excerpt.floor_char_boundary(MAX_BODY_EXCERPT);
        evidence.body_excerpt.truncate(end);
        self.http = Some(evidence);
        self
    }

    /// Record an Assumption. The first call lowers confidence one level; later
    /// calls only add text.
    pub fn assume(mut self, assumption: &str) -> Self {
        self.assumptions.push(assumption.to_string());
        if !self.has_assumption {
            self.confidence = self.confidence.downgrade();
            self.has_assumption = true;
        }
        self
    }

    /// Override the confidence explicitly.
    pub fn confidence(mut self, confidence: Confidence) -> Self {
        self.confidence = confidence;
        self
    }

    /// Append a CWE, e.g. `"CWE-798"`.
    pub fn cwe(mut self, cwe: &str) -> Self {
        self.cwe.push(cwe.to_string());
        self
    }

    /// Append an OWASP entry, e.g. `"A07:2021"`.
    pub fn owasp(mut self, owasp: &str) -> Self {
        self.owasp.push(owasp.to_string());
        self
    }

    /// Set the CVSS v3.1 base vector.
    pub fn cvss(mut self, cvss: &str) -> Self {
        self.cvss = Some(cvss.to_string());
        self
    }

    /// Mark the Finding as needing root.
    pub fn root(mut self) -> Self {
        self.needs_root = true;
        self
    }

    /// Set the service the Finding is about; see [`Finding::service`] for the
    /// fixed words.
    pub fn service(mut self, service: &str) -> Self {
        self.service = Some(service.to_string());
        self
    }

    /// Finish with status `pass`.
    pub fn pass(self) -> Finding {
        self.finish(Status::Pass)
    }

    /// Finish with status `fail`.
    pub fn fail(self) -> Finding {
        self.finish(Status::Fail)
    }

    /// Finish with status `info`.
    pub fn info(self) -> Finding {
        self.finish(Status::Info)
    }

    /// Finish with status `skipped`; the reason becomes the first evidence line.
    pub fn skipped(mut self, reason: &str) -> Finding {
        self.evidence.insert(0, reason.to_string());
        self.finish(Status::Skipped)
    }

    /// Finish with status `error`; the message becomes the first evidence line.
    pub fn error(mut self, message: &str) -> Finding {
        self.evidence.insert(0, message.to_string());
        self.finish(Status::Error)
    }

    fn fingerprint(&self) -> String {
        match self.area {
            Area::Code => match (&self.location, &self.matched) {
                (Some(location), Some(matched)) => {
                    fingerprint::code(&self.rule_id, &location.file, matched.as_matched())
                }
                _ => fingerprint::rule(&self.rule_id),
            },
            Area::CodingAgents | Area::Host => match &self.key_or_path {
                Some(key) => fingerprint::host(&self.rule_id, self.user.as_deref(), key),
                None => fingerprint::rule(&self.rule_id),
            },
            Area::Web => match &self.web_place {
                Some((host, path)) => fingerprint::web(&self.rule_id, host, path),
                None => fingerprint::rule(&self.rule_id),
            },
            Area::CloudAccount => fingerprint::rule(&self.rule_id),
        }
    }

    fn finish(self, status: Status) -> Finding {
        let fingerprint = self.fingerprint();
        Finding {
            rule_id: self.rule_id,
            fingerprint,
            area: self.area,
            category: self.category,
            severity: self.severity,
            status,
            confidence: self.confidence,
            exposure: self.exposure,
            assumptions: self.assumptions,
            title: self.title,
            description: self.description,
            evidence: self.evidence,
            remediation: self.remediation,
            location: self.location,
            http: self.http,
            cwe: self.cwe,
            owasp: self.owasp,
            cvss: self.cvss,
            needs_root: self.needs_root,
            service: self.service,
        }
    }
}

/// Counts of Findings for the executive summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Counts {
    /// Findings per Status, across all Findings.
    pub status: StatusCounts,
    /// Counts among Findings with status `fail` only.
    pub failed: FailedCounts,
}

/// Findings per [`Status`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StatusCounts {
    pub pass: usize,
    pub fail: usize,
    pub info: usize,
    pub skipped: usize,
    pub error: usize,
}

/// Counts among failed Findings only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FailedCounts {
    /// Failed Findings per Severity.
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
    /// Failed Findings whose Exposure is Outside.
    pub outside: usize,
    /// Failed Findings whose Exposure is Inside.
    pub inside: usize,
}

/// Summarize `findings`: per Status across all of them, and per Severity and
/// per Outside/Inside among the `fail` ones only.
pub fn counts(findings: &[Finding]) -> Counts {
    let mut counts = Counts::default();
    for finding in findings {
        match finding.status {
            Status::Pass => counts.status.pass += 1,
            Status::Fail => {
                counts.status.fail += 1;
                match finding.severity {
                    Severity::Critical => counts.failed.critical += 1,
                    Severity::High => counts.failed.high += 1,
                    Severity::Medium => counts.failed.medium += 1,
                    Severity::Low => counts.failed.low += 1,
                    Severity::Info => counts.failed.info += 1,
                }
                if finding.exposure.is_outside() {
                    counts.failed.outside += 1;
                } else {
                    counts.failed.inside += 1;
                }
            }
            Status::Info => counts.status.info += 1,
            Status::Skipped => counts.status.skipped += 1,
            Status::Error => counts.status.error += 1,
        }
    }
    counts
}

/// Format a Unix timestamp (seconds) as an RFC 3339 UTC string, without a date
/// crate: `1970-01-01T00:00:00Z`.
pub fn format_utc(ts: u64) -> String {
    let days = (ts / 86_400) as i64;
    let secs = (ts % 86_400) as u32;
    let (year, month, day) = civil_from_days(days);
    let hour = secs / 3_600;
    let minute = (secs % 3_600) / 60;
    let second = secs % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Days since 1970-01-01 to a proleptic Gregorian (year, month, day), via
/// Howard Hinnant's `civil_from_days`.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = (if z >= 0 { z } else { z - 146_096 }) / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    (y + (m <= 2) as i64, m, d)
}
