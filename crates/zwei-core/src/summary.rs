//! Summaries of Findings shared by the TUI and the reports.

use std::cmp::{Ordering, Reverse};

use crate::score::hardening_score;
use crate::{Area, Category, Exposure, Finding, Severity, Status};

/// Severities from most to least severe.
pub const SEVERITIES: [Severity; 5] = [
    Severity::Critical,
    Severity::High,
    Severity::Medium,
    Severity::Low,
    Severity::Info,
];

/// Exposures from most to least open.
pub const EXPOSURES: [Exposure; 5] = [
    Exposure::Internet,
    Exposure::Repo,
    Exposure::Content,
    Exposure::Network,
    Exposure::Local,
];

/// Count of `fail` Findings: rows follow [`EXPOSURES`], columns [`SEVERITIES`].
pub fn matrix(findings: &[Finding]) -> [[usize; 5]; 5] {
    let mut m = [[0usize; 5]; 5];
    for f in findings.iter().filter(|f| f.status == Status::Fail) {
        let row = EXPOSURES.iter().position(|e| *e == f.exposure);
        let col = SEVERITIES.iter().position(|s| *s == f.severity);
        if let (Some(row), Some(col)) = (row, col) {
            m[row][col] += 1;
        }
    }
    m
}

fn place(f: &Finding) -> (&str, u32) {
    f.location
        .as_ref()
        .map_or(("", 0), |l| (l.file.as_str(), l.line))
}

/// The first `n` `fail` Findings with Outside Exposure: severity descending,
/// then confidence descending, rule id, path and line.
pub fn top_outside(findings: &[Finding], n: usize) -> Vec<&Finding> {
    let mut out: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.status == Status::Fail && f.exposure.is_outside())
        .collect();
    out.sort_by(|a, b| {
        (
            Reverse(a.severity),
            Reverse(a.confidence),
            &a.rule_id,
            place(a),
        )
            .cmp(&(
                Reverse(b.severity),
                Reverse(b.confidence),
                &b.rule_id,
                place(b),
            ))
    });
    out.truncate(n);
    out
}

fn status_rank(s: Status) -> u8 {
    match s {
        Status::Fail => 0,
        Status::Error => 1,
        Status::Skipped => 2,
        Status::Info => 3,
        Status::Pass => 4,
    }
}

/// Display order: Outside before Inside; status Fail, Error, Skipped, Info,
/// Pass; severity descending; confidence descending; Area; rule id; path; line.
pub fn display_order(a: &Finding, b: &Finding) -> Ordering {
    (
        !a.exposure.is_outside(),
        status_rank(a.status),
        Reverse(a.severity),
        Reverse(a.confidence),
        a.area,
        &a.rule_id,
        place(a),
    )
        .cmp(&(
            !b.exposure.is_outside(),
            status_rank(b.status),
            Reverse(b.severity),
            Reverse(b.confidence),
            b.area,
            &b.rule_id,
            place(b),
        ))
}

/// Hardening Score per Area, only for Areas that have one.
pub fn scores(findings: &[Finding]) -> Vec<(Area, u8)> {
    [
        Area::Code,
        Area::CodingAgents,
        Area::Host,
        Area::Web,
        Area::CloudAccount,
    ]
    .into_iter()
    .filter_map(|a| hardening_score(findings, a).map(|s| (a, s)))
    .collect()
}

/// English label of an Area.
pub fn area_name(area: Area) -> &'static str {
    match area {
        Area::Code => "Code",
        Area::CodingAgents => "Coding Agents",
        Area::Host => "Host",
        Area::Web => "Web",
        Area::CloudAccount => "Cloud Account",
    }
}

/// English label of a Category.
pub fn category_name(category: Category) -> &'static str {
    match category {
        Category::Secrets => "Secrets",
        Category::ClientExposure => "Client exposure",
        Category::Config => "Config",
        Category::AiLeak => "AI leak",
        Category::LlmApp => "LLM App",
        Category::Cost => "Cost",
        Category::Auth => "Auth",
        Category::Crypto => "Crypto",
        Category::Injection => "Injection",
        Category::Dependencies => "Dependencies",
        Category::SupplyChain => "Supply chain",
        Category::Inventory => "Inventory",
        Category::Sandbox => "Sandbox",
        Category::Permissions => "Permissions",
        Category::Mcp => "MCP",
        Category::Hooks => "Hooks",
        Category::Credentials => "Credentials",
        Category::LethalTrifecta => "Lethal Trifecta",
        Category::Accounts => "Accounts",
        Category::Ssh => "SSH",
        Category::Filesystem => "Filesystem",
        Category::Network => "Network",
        Category::Kernel => "Kernel",
        Category::Firewall => "Firewall",
        Category::Deploy => "Deploy",
        Category::Headers => "Headers",
        Category::Tls => "TLS",
        Category::ExposedFiles => "Exposed files",
        Category::Recon => "Recon",
        Category::Baas => "BaaS",
        Category::Api => "API",
    }
}
