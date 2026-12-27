//! Markdown report.
//!
//! The report is shared outside the team and part of its content comes from
//! untrusted repos, so every Target-derived string passes through
//! [`escape_invisible`] and is then either written as inline code, put in a
//! fenced code block, or escaped as prose. Fingerprints are never written
//! (ADR 0009).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::coverage::not_checked;
use crate::summary::{
    EXPOSURES, SEVERITIES, area_name, display_order, matrix, scores, top_outside,
};
use crate::text::escape_invisible;
use crate::{Area, Confidence, Exposure, Finding, Lang, Report, Severity, Status, Target};

/// Render `report` as Markdown.
pub fn to_markdown(report: &Report, lang: Lang) -> String {
    let t = Words::new(lang);
    let mut out = String::new();

    out.push_str("# Zweihander report\n\n");

    // Targets.
    let _ = writeln!(out, "## {}\n", t.targets);
    for target in &report.targets {
        let _ = writeln!(out, "- {}", target_line(target, &t));
        if let Target::Codebase { coverage, .. } = target {
            let _ = writeln!(out, "  - coverage: {}", coverage.describe(lang));
            for m in &coverage.missed {
                let _ = writeln!(
                    out,
                    "  - {}: {} ({})",
                    not_checked(lang),
                    code(&m.path),
                    prose(m.reason_text(lang))
                );
            }
        }
    }
    if report.targets.is_empty() {
        let _ = writeln!(out, "- {}", t.none);
    }
    let _ = writeln!(
        out,
        "- {}: {}",
        t.finished,
        code(&crate::format_utc(report.finished_at))
    );
    let _ = writeln!(out, "- {}: {}\n", t.version, code(&report.zwei_version));

    // Executive summary.
    let _ = writeln!(out, "## {}\n", t.summary);
    let _ = writeln!(out, "### {}\n", t.matrix);
    let _ = write!(out, "| {} / {} |", t.exposure, t.severity);
    for s in SEVERITIES {
        let _ = write!(out, " {} |", t.severity_name(s));
    }
    out.push_str("\n|---|");
    for _ in SEVERITIES {
        out.push_str("---:|");
    }
    out.push('\n');
    let m = matrix(&report.findings);
    for (row, e) in EXPOSURES.iter().enumerate() {
        let _ = write!(out, "| {} |", exposure_name(*e));
        for count in m[row] {
            let _ = write!(out, " {count} |");
        }
        out.push('\n');
    }
    out.push('\n');

    let _ = writeln!(out, "### {}\n", t.top_outside);
    let top = top_outside(&report.findings, 5);
    if top.is_empty() {
        let _ = writeln!(out, "{}\n", t.none);
    } else {
        for f in top {
            let loc = location_inline(f).unwrap_or_else(|| t.no_location.to_string());
            let _ = writeln!(
                out,
                "- {} ({}) — {}",
                prose(&f.title),
                t.severity_name(f.severity),
                loc
            );
        }
        out.push('\n');
    }

    let _ = writeln!(out, "### {}\n", t.scores);
    let sc = scores(&report.findings);
    if sc.is_empty() {
        let _ = writeln!(out, "{}\n", t.none);
    } else {
        for (area, score) in sc {
            let _ = writeln!(out, "- {}: {score}/100", area_name(area));
        }
        out.push('\n');
    }

    // Findings per Area.
    let _ = writeln!(out, "## {}\n", t.findings);
    let mut shown: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| matches!(f.status, Status::Fail | Status::Error))
        .collect();
    shown.sort_by(|a, b| display_order(a, b));
    if shown.is_empty() {
        let _ = writeln!(out, "{}\n", t.none);
    }
    let mut areas: Vec<Area> = Vec::new();
    for f in &shown {
        if !areas.contains(&f.area) {
            areas.push(f.area);
        }
    }
    for area in areas {
        let _ = writeln!(out, "### {}\n", area_name(area));
        for f in shown.iter().filter(|f| f.area == area) {
            finding_block(&mut out, f, &t);
        }
    }

    attack_paths_section(&mut out, report, &t);
    questions_section(&mut out, report, &t);

    // Skipped and info.
    let _ = writeln!(out, "## {}\n", t.skipped_info);
    let mut rest: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| matches!(f.status, Status::Skipped | Status::Info))
        .collect();
    rest.sort_by(|a, b| display_order(a, b));
    if rest.is_empty() {
        let _ = writeln!(out, "{}\n", t.none);
    } else {
        for f in rest {
            let label = if f.status == Status::Skipped {
                t.skipped
            } else {
                t.info
            };
            let _ = write!(out, "- {label}: {} — {}", code(&f.rule_id), prose(&f.title));
            // `skipped` puts the reason first; the rest says what was skipped.
            if let (Status::Skipped, [reason, rest @ ..]) = (f.status, f.evidence.as_slice()) {
                let _ = write!(out, " ({}: {})", t.reason, code(reason));
                if !rest.is_empty() {
                    let _ = write!(out, ": {}", join_code(rest));
                }
            }
            out.push('\n');
        }
        out.push('\n');
    }

    // Context and suppressions.
    let _ = writeln!(out, "## {}\n", t.context);
    let _ = writeln!(out, "### {}\n", t.applied_context);
    if report.applied_context.is_empty() {
        let _ = writeln!(out, "{}\n", t.none);
    } else {
        for c in &report.applied_context {
            let _ = writeln!(out, "- {}", code(c));
        }
        out.push('\n');
    }
    let _ = writeln!(out, "### {}\n", t.suppressed);
    if report.suppressed.is_empty() {
        let _ = writeln!(out, "{}\n", t.none);
    } else {
        for s in &report.suppressed {
            let _ = writeln!(
                out,
                "- {} — {}: {} — {}: {}",
                code(&s.rule_id),
                t.source,
                code(&s.source),
                t.reason,
                code(&s.reason)
            );
        }
        out.push('\n');
    }

    // Closing note.
    let _ = writeln!(out, "## {}\n", t.notes);
    let _ = writeln!(out, "{}", t.closing);
    out
}

fn finding_for<'a>(report: &'a Report, fingerprint: &str) -> Option<&'a Finding> {
    report
        .findings
        .iter()
        .find(|f| f.status == Status::Fail && f.fingerprint == fingerprint)
}

fn question_text(assumption: &str, lang: Lang) -> String {
    match (assumption, lang) {
        ("repo is public", Lang::En) => "Is the repository public?".into(),
        ("repo is public", Lang::Id) => "Apakah repo ini publik?".into(),
        ("this repo runs on this host", Lang::En) => "Does this repo run on this host?".into(),
        ("this repo runs on this host", Lang::Id) => "Apakah repo ini berjalan di host ini?".into(),
        (other, Lang::En) => format!("Is this assumption correct: {other}?"),
        (other, Lang::Id) => format!("Apakah asumsi ini benar: {other}?"),
    }
}

fn question_setting(assumption: &str) -> Option<&'static str> {
    match assumption {
        "repo is public" => Some("repo_visibility"),
        "this repo runs on this host" => Some("runs_this_repo"),
        _ => None,
    }
}

fn attack_paths_section(out: &mut String, report: &Report, t: &Words) {
    if report.attack_paths.is_empty() {
        return;
    }
    let _ = writeln!(out, "## {}\n", t.attack_paths);
    let _ = writeln!(out, "{}\n", prose(t.paths_disclaimer));
    for (index, path) in report.attack_paths.iter().take(5).enumerate() {
        let _ = writeln!(out, "### {}. {}\n", index + 1, prose(&path.title));
        let _ = writeln!(out, "- {}: {}", t.attack_path, code(&path.id));
        let _ = writeln!(out, "- {}: {}", t.score, path.score);
        let _ = writeln!(
            out,
            "- {}: {}",
            t.confidence,
            confidence_name(path.confidence)
        );
        let _ = writeln!(out, "- {}: {}", t.attacker, prose(&path.attacker));
        let _ = writeln!(out, "- {}:", t.steps);
        for step in &path.steps {
            let _ = writeln!(out, "  - {}", prose(&step.text));
            let _ = writeln!(
                out,
                "    - {}: {}, {}: {}",
                t.technique,
                code(&step.technique),
                t.gains,
                code(&step.gains)
            );
            for fingerprint in &step.fingerprints {
                match finding_for(report, fingerprint) {
                    Some(finding) => {
                        let place =
                            location_inline(finding).unwrap_or_else(|| t.no_location.to_string());
                        let _ = writeln!(out, "    - {} — {}", prose(&finding.title), place);
                    }
                    None => {
                        let _ = writeln!(out, "    - {}", prose(t.hidden_by_baseline));
                    }
                }
            }
        }
        let _ = writeln!(
            out,
            "- {}: {}",
            t.missing_control,
            prose(&path.missing_control)
        );
        let _ = writeln!(out, "- {}: {}", t.impact, prose(&path.impact));
        let _ = writeln!(out, "- {}: {}", t.break_here, prose(&path.break_here));
        if !path.assumptions.is_empty() {
            let _ = writeln!(out, "- {}:", t.assumptions);
            for assumption in &path.assumptions {
                let _ = writeln!(out, "  - {}", code(assumption));
            }
        }
        out.push('\n');
    }
    let more = report.attack_paths.len().saturating_sub(5);
    if more > 0 {
        let _ = writeln!(out, "{} {more} {}\n", t.and, t.more);
    }
}

fn questions_section(out: &mut String, report: &Report, t: &Words) {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for finding in report.findings.iter().filter(|f| f.status == Status::Fail) {
        let distinct: BTreeSet<&str> = finding.assumptions.iter().map(String::as_str).collect();
        for assumption in distinct {
            *counts.entry(assumption.to_string()).or_insert(0) += 1;
        }
    }
    for path in &report.attack_paths {
        let distinct: BTreeSet<&str> = path.assumptions.iter().map(String::as_str).collect();
        for assumption in distinct {
            *counts.entry(assumption.to_string()).or_insert(0) += 1;
        }
    }
    if counts.is_empty() {
        return;
    }
    let mut list: Vec<(String, usize)> = counts.into_iter().collect();
    list.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let _ = writeln!(out, "## {}\n", t.questions);
    for (assumption, count) in list {
        let question = question_text(&assumption, t.lang);
        let setting = match question_setting(&assumption) {
            Some(name) => format!("; {}: {} (zwei.toml)", t.setting, code(name)),
            None => String::new(),
        };
        let _ = writeln!(
            out,
            "- {} — {}: {} ({} {}{})",
            prose(&question),
            t.assumption_label,
            code(&assumption),
            count,
            t.dependents,
            setting
        );
    }
    out.push('\n');
}

fn finding_block(out: &mut String, f: &Finding, t: &Words) {
    let _ = writeln!(out, "#### {}\n", prose(&f.title));
    let _ = writeln!(out, "- {}: {}", t.severity, t.severity_name(f.severity));
    let _ = writeln!(out, "- {}: {}", t.status, t.status_name(f.status));
    let _ = writeln!(out, "- {}: {}", t.exposure, exposure_name(f.exposure));
    let _ = writeln!(out, "- {}: {}", t.confidence, confidence_name(f.confidence));
    let _ = writeln!(out, "- {}: {}", t.rule, code(&f.rule_id));
    if let Some(loc) = location_inline(f) {
        let _ = writeln!(out, "- {}: {loc}", t.location);
    }
    if !f.cwe.is_empty() {
        let _ = writeln!(out, "- CWE: {}", join_code(&f.cwe));
    }
    if !f.owasp.is_empty() {
        let _ = writeln!(out, "- OWASP: {}", join_code(&f.owasp));
    }
    if let Some(cvss) = &f.cvss {
        let _ = writeln!(out, "- CVSS ({}): {}", t.estimate, code(cvss));
    }
    out.push('\n');

    if !f.description.is_empty() {
        let _ = writeln!(out, "{}\n", prose(&f.description));
    }
    if !f.evidence.is_empty() {
        let _ = writeln!(out, "**{}**\n", t.evidence);
        block(out, &f.evidence);
    }
    if let Some(l) = &f.location
        && !l.snippet.is_empty()
    {
        let _ = writeln!(out, "**{}**\n", t.snippet);
        block(out, &l.snippet);
    }
    if let Some(h) = &f.http {
        let _ = writeln!(out, "**HTTP**\n");
        let mut lines = vec![format!("{} {} {}", h.method, h.url, h.status)];
        lines.extend(h.body_excerpt.lines().map(str::to_string));
        block(out, &lines);
    }
    if !f.assumptions.is_empty() {
        let _ = writeln!(out, "**{}**\n", t.assumptions);
        for a in &f.assumptions {
            // An Assumption can name a file of the Target.
            let _ = writeln!(out, "- {}", code(a));
        }
        out.push('\n');
    }
    if !f.remediation.is_empty() {
        let _ = writeln!(out, "**{}**\n", t.remediation);
        let _ = writeln!(out, "{}\n", prose(&f.remediation));
    }
}

fn target_line(target: &Target, t: &Words) -> String {
    match target {
        Target::Codebase {
            path, git_commit, ..
        } => {
            let mut s = format!("{}: {}", t.codebase, code(path));
            if let Some(c) = git_commit {
                let _ = write!(s, ", {}: {}", t.commit, code(c));
            }
            s
        }
        Target::CodingAgents { users, platform } => format!(
            "{}: {}, {}: {}",
            t.coding_agents,
            join_code(users),
            t.platform,
            code(platform)
        ),
        Target::Host(h) => format!(
            "Host: {}, {}, {}",
            code(&h.hostname),
            code(&h.os),
            code(&h.kernel)
        ),
        Target::Web { targets, mode } => {
            format!("Web: {}, {}: {}", join_code(targets), t.mode, code(mode))
        }
        Target::CloudAccount { provider, account } => {
            format!("Cloud Account: {}, {}", code(provider), code(account))
        }
    }
}

fn location_inline(f: &Finding) -> Option<String> {
    f.location
        .as_ref()
        .map(|l| code(&format!("{}:{}:{}", l.file, l.line, l.column)))
}

fn join_code(items: &[String]) -> String {
    items.iter().map(|i| code(i)).collect::<Vec<_>>().join(", ")
}

/// Longest run of consecutive backticks in `s`.
fn longest_backtick_run(s: &str) -> usize {
    let mut best = 0;
    let mut run = 0;
    for c in s.chars() {
        if c == '`' {
            run += 1;
            best = best.max(run);
        } else {
            run = 0;
        }
    }
    best
}

/// Untrusted single-line value as inline code. Not for table cells, where `|`
/// would need a backslash that shows up everywhere else.
fn code(s: &str) -> String {
    let s = escape_invisible(s);
    let fence = "`".repeat(longest_backtick_run(&s) + 1);
    if s.starts_with('`') || s.ends_with('`') {
        format!("{fence} {s} {fence}")
    } else if s.is_empty() {
        "` `".to_string()
    } else {
        format!("{fence}{s}{fence}")
    }
}

/// Untrusted lines as a fenced code block, longer fence than any backtick run.
fn block(out: &mut String, lines: &[String]) {
    let lines: Vec<String> = lines.iter().map(|l| escape_invisible(l)).collect();
    let longest = lines
        .iter()
        .map(|l| longest_backtick_run(l))
        .max()
        .unwrap_or(0);
    let fence = "`".repeat((longest + 1).max(3));
    let _ = writeln!(out, "{fence}");
    for l in &lines {
        let _ = writeln!(out, "{l}");
    }
    let _ = writeln!(out, "{fence}\n");
}

/// Text as a single prose line with Markdown/HTML-significant characters
/// neutralised so it cannot become HTML, an image, a link or a heading. Bare
/// URLs and `@names`, which GitHub turns into links on its own, are broken up.
fn prose(s: &str) -> String {
    let s = escape_invisible(s);
    let mut out = String::with_capacity(s.len());
    for (i, c) in s.char_indices() {
        match c {
            ':' if s[i..].starts_with("://") => out.push_str("\\:"),
            '.' if s[..i].to_ascii_lowercase().ends_with("www") => out.push_str("\\."),
            '@' => out.push_str("@<!-- -->"),
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\\' | '[' | ']' | '(' | ')' | '!' | '*' | '_' | '#' | '`' | '|' | '~' => {
                out.push('\\');
                out.push(c);
            }
            c => out.push(c),
        }
    }
    out
}

fn exposure_name(e: Exposure) -> &'static str {
    match e {
        Exposure::Internet => "internet",
        Exposure::Repo => "repo",
        Exposure::Content => "content",
        Exposure::Network => "network",
        Exposure::Local => "local",
    }
}

fn confidence_name(c: Confidence) -> &'static str {
    match c {
        Confidence::Low => "low",
        Confidence::Medium => "medium",
        Confidence::High => "high",
        Confidence::Confirmed => "confirmed",
    }
}

/// Section titles and labels in one language.
struct Words {
    lang: Lang,
    targets: &'static str,
    finished: &'static str,
    version: &'static str,
    codebase: &'static str,
    commit: &'static str,
    coding_agents: &'static str,
    platform: &'static str,
    mode: &'static str,
    summary: &'static str,
    matrix: &'static str,
    top_outside: &'static str,
    scores: &'static str,
    findings: &'static str,
    skipped_info: &'static str,
    context: &'static str,
    applied_context: &'static str,
    suppressed: &'static str,
    notes: &'static str,
    closing: &'static str,
    none: &'static str,
    no_location: &'static str,
    severity: &'static str,
    status: &'static str,
    exposure: &'static str,
    confidence: &'static str,
    rule: &'static str,
    location: &'static str,
    estimate: &'static str,
    evidence: &'static str,
    snippet: &'static str,
    assumptions: &'static str,
    remediation: &'static str,
    skipped: &'static str,
    info: &'static str,
    reason: &'static str,
    source: &'static str,
    attack_paths: &'static str,
    paths_disclaimer: &'static str,
    attack_path: &'static str,
    score: &'static str,
    attacker: &'static str,
    steps: &'static str,
    technique: &'static str,
    gains: &'static str,
    missing_control: &'static str,
    impact: &'static str,
    break_here: &'static str,
    hidden_by_baseline: &'static str,
    and: &'static str,
    more: &'static str,
    questions: &'static str,
    assumption_label: &'static str,
    dependents: &'static str,
    setting: &'static str,
}

impl Words {
    fn new(lang: Lang) -> Words {
        match lang {
            Lang::En => Words {
                lang,
                targets: "Target and time",
                finished: "Finished",
                version: "Version",
                codebase: "Codebase",
                commit: "commit",
                coding_agents: "Coding Agents",
                platform: "platform",
                mode: "mode",
                summary: "Executive summary",
                matrix: "Exposure × Severity (failed Findings)",
                top_outside: "Top Outside Findings",
                scores: "Hardening Score per Area",
                findings: "Findings",
                skipped_info: "Skipped and info",
                context: "Context and suppressions",
                applied_context: "Applied context",
                suppressed: "Suppressed Findings",
                notes: "Notes",
                closing: "This analysis is static, and severity here is not a CVSS score.",
                none: "none",
                no_location: "no location",
                severity: "Severity",
                status: "Status",
                exposure: "Exposure",
                confidence: "Confidence",
                rule: "Rule",
                location: "Location",
                estimate: "estimate",
                evidence: "Evidence",
                snippet: "Snippet",
                assumptions: "Assumptions",
                remediation: "Remediation",
                skipped: "Skipped",
                info: "Info",
                reason: "reason",
                source: "source",
                attack_paths: "Attack paths",
                paths_disclaimer: "Attack paths are conclusions from Findings, not proof of an attack.",
                attack_path: "Attack Path",
                score: "Score",
                attacker: "Attacker",
                steps: "Steps",
                technique: "Technique",
                gains: "Gains",
                missing_control: "Missing control",
                impact: "Impact",
                break_here: "Break here",
                hidden_by_baseline: "hidden by baseline",
                and: "and",
                more: "more",
                questions: "Questions for the owner",
                assumption_label: "Assumption",
                dependents: "dependents",
                setting: "setting",
            },
            Lang::Id => Words {
                lang,
                targets: "Target dan waktu",
                finished: "Selesai",
                version: "Versi",
                codebase: "Codebase",
                commit: "commit",
                coding_agents: "Coding Agents",
                platform: "platform",
                mode: "mode",
                summary: "Ringkasan eksekutif",
                matrix: "Exposure × Severity (Finding gagal)",
                top_outside: "Outside Finding teratas",
                scores: "Hardening Score tiap Area",
                findings: "Finding per Area",
                skipped_info: "Dilewati dan info",
                context: "Konteks dan supresi",
                applied_context: "Konteks yang diterapkan",
                suppressed: "Finding yang disupresi",
                notes: "Catatan",
                closing: "Analisis ini bersifat statis, dan severity di sini bukan skor CVSS.",
                none: "tidak ada",
                no_location: "tanpa lokasi",
                severity: "Severity",
                status: "Status",
                exposure: "Exposure",
                confidence: "Confidence",
                rule: "Rule",
                location: "Lokasi",
                estimate: "estimasi",
                evidence: "Evidence",
                snippet: "Snippet",
                assumptions: "Assumption",
                remediation: "Perbaikan",
                skipped: "Dilewati",
                info: "Info",
                reason: "alasan",
                source: "sumber",
                attack_paths: "Jalur serangan",
                paths_disclaimer: "Jalur serangan adalah kesimpulan dari Finding, bukan bukti serangan.",
                attack_path: "Attack Path",
                score: "Skor",
                attacker: "Penyerang",
                steps: "Langkah",
                technique: "Teknik",
                gains: "Gains",
                missing_control: "Kontrol yang hilang",
                impact: "Dampak",
                break_here: "Putus di sini",
                hidden_by_baseline: "disembunyikan baseline",
                and: "dan",
                more: "lainnya",
                questions: "Pertanyaan untuk pemilik",
                assumption_label: "Assumption",
                dependents: "bergantung",
                setting: "setelan",
            },
        }
    }

    /// The same in both languages: severities are fixed terms (GLOSSARY.md).
    fn severity_name(&self, s: Severity) -> &'static str {
        match s {
            Severity::Critical => "Critical",
            Severity::High => "High",
            Severity::Medium => "Medium",
            Severity::Low => "Low",
            Severity::Info => "Info",
        }
    }

    fn status_name(&self, s: Status) -> &'static str {
        match (self.lang, s) {
            (Lang::En, Status::Fail) => "fail",
            (Lang::Id, Status::Fail) => "gagal",
            (_, Status::Error) => "error",
            (Lang::En, Status::Pass) => "pass",
            (Lang::Id, Status::Pass) => "lulus",
            (_, Status::Info) => "info",
            (Lang::En, Status::Skipped) => "skipped",
            (Lang::Id, Status::Skipped) => "dilewati",
        }
    }
}
