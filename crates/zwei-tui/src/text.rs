//! The plain `text` format.

use zwei_core::attack::{SHOWN_FINDINGS, SHOWN_PATHS, evidence_place, supporting};
use zwei_core::coverage::not_checked;
use zwei_core::score::hardening_score;
use zwei_core::text::escape_invisible;
use zwei_core::{
    Area, Confidence, Exposure, Finding, Lang, Report, Severity, Status, Target, counts,
};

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
    let body = match sections.as_slice() {
        [] => render_code(report, lang),
        [(_, section)] => section(report, lang),
        many => many
            .iter()
            .map(|(area, section)| section(&only_area(report, *area), lang))
            .collect::<Vec<String>>()
            .concat(),
    };
    body + &render_shared(report, lang)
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
    assumption_suffix(&f.assumptions)
}

fn assumption_suffix(assumptions: &[String]) -> String {
    match assumptions {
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

fn confidence_name(confidence: Confidence) -> &'static str {
    match confidence {
        Confidence::Low => "low",
        Confidence::Medium => "medium",
        Confidence::High => "high",
        Confidence::Confirmed => "confirmed",
    }
}

fn place_of(f: &Finding) -> String {
    match &f.location {
        Some(l) => format!("{}:{}", l.file, l.line),
        None => evidence_place(f).unwrap_or("-").to_string(),
    }
}

/// The Attack Paths and owner questions, once for the whole Report, for the
/// language `lang`.
fn render_shared(report: &Report, lang: Lang) -> String {
    let mut lines = Vec::new();
    let words = SharedWords::new(lang);
    if !report.attack_paths.is_empty() {
        lines.push(format!(
            "{} ({}; {})",
            words.heading,
            report.attack_paths.len(),
            words.disclaimer
        ));
        for (index, path) in report.attack_paths.iter().take(SHOWN_PATHS).enumerate() {
            lines.push(format!(
                "{}. {} [{}; {} {}; {} {}{}]",
                index + 1,
                path.title,
                path.id,
                words.score,
                path.score,
                words.confidence,
                confidence_name(path.confidence),
                assumption_suffix(&path.assumptions),
            ));
            lines.push(format!("   {}: {}", words.attacker, path.attacker));
            lines.push(format!("   {}:", words.steps));
            for step in &path.steps {
                lines.push(format!(
                    "     - {} [{}; {} {}]",
                    step.text, step.technique, words.gains, step.gains
                ));
                for fingerprint in step.fingerprints.iter().take(SHOWN_FINDINGS) {
                    match supporting(report, path, fingerprint) {
                        Some(finding) => lines.push(format!(
                            "       {}: {} at {}{}",
                            words.finding,
                            finding.title,
                            place_of(finding),
                            assumptions(finding)
                        )),
                        None => lines.push(format!("       {}: {}", words.finding, words.hidden)),
                    }
                }
                let more = step.fingerprints.len().saturating_sub(SHOWN_FINDINGS);
                if more > 0 {
                    lines.push(format!("       {} {more} {}", words.and, words.more));
                }
            }
            lines.push(format!(
                "   {}: {}",
                words.missing_control, path.missing_control
            ));
            lines.push(format!("   {}: {}", words.impact, path.impact));
            lines.push(format!("   {}: {}", words.break_here, path.break_here));
        }
        let more = report.attack_paths.len().saturating_sub(SHOWN_PATHS);
        if more > 0 {
            lines.push(format!("{} {more} {}", words.and, words.more));
        }
    }

    let questions = crate::paths::questions(report, lang);
    if !questions.is_empty() {
        lines.push(format!("{}:", words.questions));
        for question in questions {
            let setting = match question.setting {
                Some(name) => format!("; {}: {name} (zwei.toml)", words.setting),
                None => String::new(),
            };
            lines.push(format!(
                "- {} [Assumption: {}; {} {}{}]",
                question.text, question.assumption, question.count, words.dependents, setting
            ));
        }
    }

    if lines.is_empty() {
        String::new()
    } else {
        finish(&lines)
    }
}

struct SharedWords {
    heading: &'static str,
    disclaimer: &'static str,
    attacker: &'static str,
    steps: &'static str,
    finding: &'static str,
    hidden: &'static str,
    missing_control: &'static str,
    impact: &'static str,
    break_here: &'static str,
    score: &'static str,
    confidence: &'static str,
    gains: &'static str,
    and: &'static str,
    more: &'static str,
    questions: &'static str,
    dependents: &'static str,
    setting: &'static str,
}

impl SharedWords {
    fn new(lang: Lang) -> SharedWords {
        match lang {
            Lang::En => SharedWords {
                heading: "Attack paths",
                disclaimer: "a path is a conclusion from Findings, not proof of an attack",
                attacker: "attacker",
                steps: "steps",
                finding: "supporting Finding",
                hidden: "hidden by baseline",
                missing_control: "missing control",
                impact: "impact",
                break_here: "break here",
                score: "score",
                confidence: "confidence",
                gains: "gains",
                and: "and",
                more: "more",
                questions: "Questions for the owner",
                dependents: "depend on it",
                setting: "setting",
            },
            Lang::Id => SharedWords {
                heading: "Jalur serangan",
                disclaimer: "jalur adalah kesimpulan dari Finding, bukan bukti serangan",
                attacker: "penyerang",
                steps: "langkah",
                finding: "Finding pendukung",
                hidden: "disembunyikan baseline",
                missing_control: "kontrol yang hilang",
                impact: "dampak",
                break_here: "putus di sini",
                score: "skor",
                confidence: "confidence",
                gains: "gains",
                and: "dan",
                more: "lainnya",
                questions: "Pertanyaan untuk pemilik",
                dependents: "bergantung padanya",
                setting: "setelan",
            },
        }
    }
}
