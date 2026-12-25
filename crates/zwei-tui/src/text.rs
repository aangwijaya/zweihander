//! The plain `text` format.

use zwei_core::coverage::not_checked;
use zwei_core::score::hardening_score;
use zwei_core::text::escape_invisible;
use zwei_core::{Area, Exposure, Finding, Lang, Report, Severity, Status, Target, counts};

/// Render `report` as text. A Report with Targets of several Areas gets one
/// section per Area (Code, Coding Agents, Host) with only the Findings of that
/// Area; otherwise one section holds every Finding.
pub fn render(report: &Report, lang: Lang) -> String {
    type Section = (Area, fn(&Report, Lang) -> String);
    let has = |is: fn(&Target) -> bool| report.targets.iter().any(is);
    let mut sections: Vec<Section> = Vec::new();
    if has(|t| matches!(t, Target::Codebase { .. })) {
        sections.push((Area::Code, render_code));
    }
    if has(|t| matches!(t, Target::CodingAgents { .. })) {
        sections.push((Area::CodingAgents, render_coding_agents));
    }
    if has(|t| matches!(t, Target::Host(_))) {
        sections.push((Area::Host, render_host));
    }
    match sections.as_slice() {
        [] => render_code(report, lang),
        [(_, section)] => section(report, lang),
        many => many
            .iter()
            .map(|(area, section)| section(&only_area(report, *area), lang))
            .collect(),
    }
}

fn only_area(report: &Report, area: Area) -> Report {
    let mut r = report.clone();
    r.findings.retain(|f| f.area == area);
    r
}

/// A title line, the Coverage with one line per missed file, one line per
/// failed Finding, then a summary of [`counts`], the number of suppressions,
/// and any applied context.
pub fn render_code(report: &Report, lang: Lang) -> String {
    let mut lines = Vec::new();

    let (path, files, coverage) = report
        .targets
        .iter()
        .find_map(|t| match t {
            Target::Codebase {
                path,
                files_scanned,
                coverage,
                ..
            } => Some((path.as_str(), *files_scanned, Some(coverage))),
            _ => None,
        })
        .unwrap_or_default();
    lines.push(format!("{path} ({files} files)"));
    if let Some(coverage) = coverage {
        lines.push(format!("coverage: {}", coverage.describe(lang)));
        for m in &coverage.missed {
            lines.push(format!(
                "  {}: {} ({})",
                not_checked(lang),
                m.path,
                m.reason_text(lang)
            ));
        }
    }

    for finding in &report.findings {
        if finding.status != Status::Fail {
            continue;
        }
        let place = match &finding.location {
            Some(location) => format!("{}:{}", location.file, location.line),
            None => String::from("-"),
        };
        let evidence = finding.evidence.join(" ");
        lines.push(
            format!(
                "{} {} {} {} {}",
                severity_name(finding.severity),
                exposure_name(finding.exposure),
                finding.rule_id,
                place,
                evidence,
            ) + &assumptions(finding),
        );
    }

    lines.push(counts_line(&report.findings));
    lines.push(format!("suppressed: {}", report.suppressed.len()));
    for applied in &report.applied_context {
        lines.push(format!("applied context: {applied}"));
    }

    finish(&lines)
}

/// Title, failed Findings (highest Severity first), `info` and `skipped`
/// lines, the Hardening Score, then the same counts as Code.
pub fn render_coding_agents(report: &Report, lang: Lang) -> String {
    let (title, score_label) = match lang {
        Lang::En => ("Coding Agents of", "Hardening Score"),
        Lang::Id => ("Coding Agent milik", "Skor Hardening"),
    };
    let (user, platform) = report
        .targets
        .iter()
        .find_map(|t| match t {
            Target::CodingAgents { users, platform } => {
                Some((users.first().cloned().unwrap_or_default(), platform.clone()))
            }
            _ => None,
        })
        .unwrap_or_default();
    let mut lines = vec![format!("{title} {user} ({platform})")];

    let mut failed: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.status == Status::Fail)
        .collect();
    failed.sort_by_key(|f| std::cmp::Reverse(f.severity));
    for f in failed {
        lines.push(
            format!(
                "{} {} {} {} {}",
                severity_name(f.severity),
                exposure_name(f.exposure),
                f.rule_id,
                f.title,
                evidence(f),
            ) + &assumptions(f),
        );
    }
    for f in &report.findings {
        let label = match f.status {
            Status::Info => "info",
            Status::Skipped => "skipped",
            _ => continue,
        };
        lines.push(format!("{label} {} {}", f.rule_id, evidence(f)));
    }

    let score = hardening_score(&report.findings, Area::CodingAgents)
        .map_or_else(|| "-".to_string(), |s| s.to_string());
    lines.push(format!("{score_label}: {score}"));
    lines.push(counts_line(&report.findings));
    finish(&lines)
}

/// `hostname (OS, kernel, root|unprivileged)`, then failed Findings (highest
/// Severity first), `info` and `skipped` lines, the Host Hardening Score and
/// the counts.
pub fn render_host(report: &Report, lang: Lang) -> String {
    let (title, score_label) = match lang {
        Lang::En => ("Host", "Hardening Score"),
        Lang::Id => ("Host", "Skor Hardening"),
    };
    let mut lines = Vec::new();
    for t in &report.targets {
        if let Target::Host(info) = t {
            let privs = if info.euid == 0 {
                "root"
            } else {
                "unprivileged"
            };
            lines.push(format!(
                "{title} {} ({}, {}, {privs})",
                info.hostname, info.os, info.kernel
            ));
        }
    }
    let mut failed: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.status == Status::Fail)
        .collect();
    failed.sort_by_key(|f| std::cmp::Reverse(f.severity));
    for f in failed {
        lines.push(
            format!(
                "{} {} {} {} {}",
                severity_name(f.severity),
                exposure_name(f.exposure),
                f.rule_id,
                f.title,
                evidence(f),
            ) + &assumptions(f),
        );
    }
    for f in &report.findings {
        let label = match f.status {
            Status::Info => "info",
            Status::Skipped => "skipped",
            Status::Error => "error",
            _ => continue,
        };
        lines.push(format!("{label} {} {}", f.rule_id, evidence(f)));
    }
    let score = hardening_score(&report.findings, Area::Host)
        .map_or_else(|| "-".to_string(), |s| s.to_string());
    lines.push(format!("{score_label}: {score}"));
    lines.push(counts_line(&report.findings));
    finish(&lines)
}

/// The evidence on one line.
fn evidence(f: &Finding) -> String {
    f.evidence.join("; ")
}

/// What the Finding takes for granted, so a guess does not read as a fact.
fn assumptions(f: &Finding) -> String {
    match f.assumptions.as_slice() {
        [] => String::new(),
        list => format!(" (Assumption: {})", list.join("; ")),
    }
}

/// Join the lines. Paths, names and evidence come from the Target, so control
/// characters are escaped before anything reaches the terminal.
fn finish(lines: &[String]) -> String {
    lines.iter().map(|l| escape_invisible(l) + "\n").collect()
}

/// The `fail: N (critical …)` summary line.
pub fn counts_line(findings: &[Finding]) -> String {
    let counts = counts(findings);
    format!(
        "fail: {} (critical {}, high {}, medium {}, low {}, info {})",
        counts.status.fail,
        counts.failed.critical,
        counts.failed.high,
        counts.failed.medium,
        counts.failed.low,
        counts.failed.info,
    )
}

pub fn severity_name(severity: Severity) -> &'static str {
    match severity {
        Severity::Info => "info",
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

pub fn exposure_name(exposure: Exposure) -> &'static str {
    match exposure {
        Exposure::Internet => "internet",
        Exposure::Repo => "repo",
        Exposure::Content => "content",
        Exposure::Network => "network",
        Exposure::Local => "local",
    }
}
