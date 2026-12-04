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
pub const REPORT_VERSION: u32 = 1;

pub mod exposure;
pub mod fingerprint;
pub mod safe_read;
pub mod score;

pub use exposure::Exposure;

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
}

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
}

/// A chain of Findings from an entry Exposure to a target asset.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AttackPath {
    pub id: String,
    pub entry: Exposure,
    pub target_asset: String,
    pub steps: Vec<AttackStep>,
    pub score: u8,
    pub confidence: Confidence,
    /// Cheapest step that breaks the path.
    pub break_here: String,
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
    /// Assumption corrections from `zwei.toml`.
    #[serde(default)]
    pub applied_context: Vec<String>,
    #[serde(default)]
    pub suppressed: Vec<Suppression>,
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
