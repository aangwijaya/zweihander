use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;

use serde::Serialize;
use zwei_core::coverage::MAX_MISSED;
use zwei_core::text::escape_invisible;
use zwei_core::{
    Area, AttackPath, Category, Confidence, Coverage, CoverageState, Exposure, Finding, Lang,
    Report, Severity, Status, Target,
};

use crate::cli::{Command, Format};
use crate::scan::{self, Failure};
use crate::text::{exposure_name, severity_name};
use crate::{EXIT_ARG, EXIT_ERROR, EXIT_OK};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    New,
    Open,
    Unknown,
    Closed,
}

impl State {
    fn name(self) -> &'static str {
        match self {
            State::New => "new",
            State::Open => "open",
            State::Unknown => "unknown",
            State::Closed => "closed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    AreaNotScanned,
    FileMissed,
    MissedListIncomplete,
    RuleSkippedOrError,
    SuppressedInNew,
    NewUsedBaseline,
    BaselineNotRecorded,
    VersionsDiffer,
    CoverageUnknown,
    NotRebuilt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub struct Summary {
    pub new: usize,
    pub open: usize,
    pub unknown: usize,
    pub closed: usize,
}

impl Summary {
    fn add(&mut self, state: State) {
        match state {
            State::New => self.new += 1,
            State::Open => self.open += 1,
            State::Unknown => self.unknown += 1,
            State::Closed => self.closed += 1,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiffFinding {
    pub state: State,
    pub reason: Option<Reason>,
    pub reason_text: Option<String>,
    pub rule_id: String,
    pub fingerprint: String,
    pub area: Area,
    pub category: Category,
    pub severity: Severity,
    pub exposure: Exposure,
    pub confidence: Confidence,
    pub service: Option<String>,
    pub place: String,
    pub rotate: bool,
    pub reminder: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiffPath {
    pub state: State,
    pub reason: Option<Reason>,
    pub reason_text: Option<String>,
    pub id: String,
    pub entry: Exposure,
    pub target_asset: String,
    pub score: u8,
    pub confidence: Confidence,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Diff {
    pub summary: Summary,
    pub notes: Vec<String>,
    pub findings: Vec<DiffFinding>,
    pub paths: Vec<DiffPath>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mismatch(pub String);

impl fmt::Display for Mismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Mismatch {}

#[derive(Debug, Clone, Copy)]
struct Outcome {
    state: State,
    reason: Option<Reason>,
}

fn target_area(target: &Target) -> Area {
    match target {
        Target::Codebase { .. } => Area::Code,
        Target::CodingAgents { .. } => Area::CodingAgents,
        Target::Host(_) => Area::Host,
        Target::Web { .. } => Area::Web,
        Target::CloudAccount { .. } => Area::CloudAccount,
    }
}

fn has_area(report: &Report, area: Area) -> bool {
    report.targets.iter().any(|t| target_area(t) == area)
}

fn hostnames(report: &Report) -> BTreeSet<&str> {
    report
        .targets
        .iter()
        .filter_map(|t| match t {
            Target::Host(info) => Some(info.hostname.as_str()),
            _ => None,
        })
        .collect()
}

fn users(report: &Report) -> BTreeSet<&str> {
    report
        .targets
        .iter()
        .filter_map(|t| match t {
            Target::CodingAgents { users, .. } => Some(users.iter().map(String::as_str)),
            _ => None,
        })
        .flatten()
        .collect()
}

fn accounts(report: &Report) -> BTreeSet<(&str, &str)> {
    report
        .targets
        .iter()
        .filter_map(|t| match t {
            Target::CloudAccount { provider, account } => {
                Some((provider.as_str(), account.as_str()))
            }
            _ => None,
        })
        .collect()
}

fn repo_paths(report: &Report) -> BTreeSet<&str> {
    report
        .targets
        .iter()
        .filter_map(|t| match t {
            Target::Codebase { path, .. } => Some(path.as_str()),
            _ => None,
        })
        .collect()
}

fn join_set(set: &BTreeSet<&str>) -> String {
    set.iter().copied().collect::<Vec<_>>().join(", ")
}

fn join_accounts(set: &BTreeSet<(&str, &str)>) -> String {
    set.iter()
        .map(|(provider, account)| format!("{provider}:{account}"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn check_targets(old: &Report, new: &Report) -> Result<(), Mismatch> {
    let old_kinds: BTreeSet<Area> = old.targets.iter().map(target_area).collect();
    let new_kinds: BTreeSet<Area> = new.targets.iter().map(target_area).collect();
    if old_kinds.is_disjoint(&new_kinds) {
        return Err(Mismatch("no kind of Target is in both Reports".to_string()));
    }
    if old_kinds.contains(&Area::Host) && new_kinds.contains(&Area::Host) {
        let old_hosts = hostnames(old);
        let new_hosts = hostnames(new);
        if old_hosts != new_hosts {
            return Err(Mismatch(format!(
                "hostname differs: OLD {}, NEW {}",
                join_set(&old_hosts),
                join_set(&new_hosts)
            )));
        }
    }
    if old_kinds.contains(&Area::CodingAgents) && new_kinds.contains(&Area::CodingAgents) {
        let old_users = users(old);
        let new_users = users(new);
        if old_users != new_users {
            return Err(Mismatch(format!(
                "Coding Agents users differ: OLD {}, NEW {}",
                join_set(&old_users),
                join_set(&new_users)
            )));
        }
    }
    if old_kinds.contains(&Area::CloudAccount) && new_kinds.contains(&Area::CloudAccount) {
        let old_accounts = accounts(old);
        let new_accounts = accounts(new);
        if old_accounts != new_accounts {
            return Err(Mismatch(format!(
                "Cloud Account provider or account differs: OLD {}, NEW {}",
                join_accounts(&old_accounts),
                join_accounts(&new_accounts)
            )));
        }
    }
    Ok(())
}

fn repo_note(old: &str, new: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!("repo path differs: OLD {old}, NEW {new}"),
        Lang::Id => format!("path repo berbeda: OLD {old}, NEW {new}"),
    }
}

fn old_version_note(version: u32, lang: Lang) -> String {
    match lang {
        Lang::En => format!(
            "OLD is a version {version} Report: it did not record --baseline; Attack Paths are not compared."
        ),
        Lang::Id => format!(
            "OLD adalah Report versi {version}: tidak mencatat pemakaian --baseline; Attack Path tidak dibandingkan."
        ),
    }
}

fn new_version_note(version: u32, lang: Lang) -> String {
    match lang {
        Lang::En => format!(
            "NEW is a version {version} Report: it did not record --baseline; Attack Paths are not recorded, so paths are not compared."
        ),
        Lang::Id => format!(
            "NEW adalah Report versi {version}: tidak mencatat pemakaian --baseline; Attack Path tidak dicatat, jadi jalur tidak dibandingkan."
        ),
    }
}

fn old_baseline_note(hidden: usize, lang: Lang) -> String {
    match lang {
        Lang::En => format!(
            "OLD was made with --baseline ({hidden} hidden): Findings it hid can appear as new."
        ),
        Lang::Id => format!(
            "OLD dibuat dengan --baseline ({hidden} disembunyikan): Finding yang disembunyikannya bisa muncul sebagai new."
        ),
    }
}

pub fn reason_text(reason: Reason, lang: Lang) -> &'static str {
    match (reason, lang) {
        (Reason::AreaNotScanned, Lang::En) => "Area not scanned",
        (Reason::AreaNotScanned, Lang::Id) => "Area tidak dipindai",
        (Reason::FileMissed, Lang::En) => "file in the missed list",
        (Reason::FileMissed, Lang::Id) => "file ada di daftar yang terlewat",
        (Reason::MissedListIncomplete, Lang::En) => {
            "missed list not complete (over 20, an entry or depth limit, or more minified files or symlinks than OLD)"
        }
        (Reason::MissedListIncomplete, Lang::Id) => {
            "daftar yang terlewat tidak lengkap (lebih dari 20, batas entri atau kedalaman, atau file minified atau symlink lebih banyak dari OLD)"
        }
        (Reason::RuleSkippedOrError, Lang::En) => "Rule `skipped` or `error`",
        (Reason::RuleSkippedOrError, Lang::Id) => "Rule `skipped` atau `error`",
        (Reason::SuppressedInNew, Lang::En) => "suppressed in NEW",
        (Reason::SuppressedInNew, Lang::Id) => "disupresi di NEW",
        (Reason::NewUsedBaseline, Lang::En) => "NEW made with `--baseline`",
        (Reason::NewUsedBaseline, Lang::Id) => "NEW dibuat dengan `--baseline`",
        (Reason::BaselineNotRecorded, Lang::En) => "NEW did not record `--baseline`",
        (Reason::BaselineNotRecorded, Lang::Id) => "NEW tidak mencatat pemakaian `--baseline`",
        (Reason::VersionsDiffer, Lang::En) => "the two `zwei` versions differ",
        (Reason::VersionsDiffer, Lang::Id) => "versi `zwei` kedua Report berbeda",
        (Reason::CoverageUnknown, Lang::En) => "Coverage unknown",
        (Reason::CoverageUnknown, Lang::Id) => "Coverage tidak diketahui",
        (Reason::NotRebuilt, Lang::En) => "Attack Path was not rebuilt",
        (Reason::NotRebuilt, Lang::Id) => "Attack Path tidak dirangkai lagi",
    }
}

fn rotation_reminder(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "rotate this secret: the value can still be in git history",
        Lang::Id => "rotasi secret ini: nilainya bisa masih ada di riwayat git",
    }
}

fn place(finding: &Finding) -> String {
    match &finding.location {
        Some(location) => format!("{}:{}", location.file, location.line),
        None => zwei_core::attack::evidence_place(finding)
            .unwrap_or("-")
            .to_string(),
    }
}

fn finding_entry(
    finding: &Finding,
    state: State,
    reason: Option<Reason>,
    lang: Lang,
) -> DiffFinding {
    let rotate = state == State::Closed
        && (finding.category == Category::Secrets || finding.rule_id.starts_with("secrets."));
    DiffFinding {
        state,
        reason,
        reason_text: reason.map(|r| reason_text(r, lang).to_string()),
        rule_id: finding.rule_id.clone(),
        fingerprint: finding.fingerprint.clone(),
        area: finding.area,
        category: finding.category,
        severity: finding.severity,
        exposure: finding.exposure,
        confidence: finding.confidence,
        service: finding.service.clone(),
        place: place(finding),
        rotate,
        reminder: rotate.then(|| rotation_reminder(lang).to_string()),
    }
}

fn path_entry(path: &AttackPath, state: State, reason: Option<Reason>, lang: Lang) -> DiffPath {
    DiffPath {
        state,
        reason,
        reason_text: reason.map(|r| reason_text(r, lang).to_string()),
        id: path.id.clone(),
        entry: path.entry,
        target_asset: path.target_asset.clone(),
        score: path.score,
        confidence: path.confidence,
    }
}

fn codebases(report: &Report) -> Vec<&Coverage> {
    report
        .targets
        .iter()
        .filter_map(|t| match t {
            Target::Codebase { coverage, .. } => Some(coverage),
            _ => None,
        })
        .collect()
}

fn coverage_incomplete(coverage: &Coverage) -> bool {
    let missed_total = coverage
        .skipped
        .too_large
        .saturating_add(coverage.skipped.unreadable)
        .saturating_add(coverage.skipped.duplicate)
        .saturating_add(coverage.skipped.archive);
    coverage.entry_limit
        || coverage.depth_limit
        || coverage.missed.len() > MAX_MISSED
        || missed_total > MAX_MISSED as u64
        || missed_total > coverage.missed.len() as u64
}

/// Minified files and symlinks are only counted, never listed in `missed`.
/// More of them than in OLD: a file with a Finding may have become one.
fn more_unlisted(old: &Report, new: &Report) -> bool {
    let count = |report: &Report| {
        codebases(report).iter().fold((0u64, 0u64), |sum, cov| {
            (
                sum.0.saturating_add(cov.skipped.minified),
                sum.1.saturating_add(cov.skipped.symlink),
            )
        })
    };
    let (old, new) = (count(old), count(new));
    new.0 > old.0 || new.1 > old.1
}

/// One Report scanned a folder inside the folder of the other, so they did not
/// see the same files.
fn scans_nested_folders(old: &Report, new: &Report) -> bool {
    let nested = |outer: &str, inner: &str| {
        let outer = outer.replace('\\', "/");
        let inner = inner.replace('\\', "/");
        let (outer, inner) = (normalize_report_path(&outer), normalize_report_path(&inner));
        // `.` says nothing about an absolute path or a folder next to it.
        let elsewhere = inner.starts_with('/') || inner.starts_with("..") || inner.contains(':');
        outer != inner && path_within(inner, outer) && !(outer == "." && elsewhere)
    };
    repo_paths(old)
        .iter()
        .any(|o| repo_paths(new).iter().any(|n| nested(o, n) || nested(n, o)))
}

const CODING_AGENTS_CONFIG_UNREADABLE: &str = "coding_agents.config_unreadable";
const CODING_AGENTS_SHELL_FILE_UNREADABLE: &str = "coding_agents.shell.file_unreadable";

fn normalize_report_path(path: &str) -> &str {
    let mut path = path.trim();
    while let Some(rest) = path.strip_prefix("./") {
        path = rest;
    }
    let path = path.trim_end_matches('/');
    if path.is_empty() { "." } else { path }
}

fn path_within(child: &str, parent: &str) -> bool {
    let child = normalize_report_path(child);
    let parent = normalize_report_path(parent);
    if parent == "." {
        return true;
    }
    child == parent
        || child
            .strip_prefix(parent)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn evidence_mentions(line: &str, path: &str) -> bool {
    let path = normalize_report_path(path);
    if path == "." {
        return true;
    }
    line.match_indices(path).any(|(at, _)| {
        let before = line[..at].chars().next_back();
        let after = line[at + path.len()..].chars().next();
        let before_ok = before
            .is_none_or(|c| matches!(c, '/' | ' ' | ':' | '=' | '(' | '[' | '`' | '"' | '\''));
        let after_ok = after.is_none_or(|c| {
            matches!(
                c,
                '/' | ' ' | ':' | ';' | ',' | '=' | ')' | ']' | '`' | '"' | '\''
            )
        });
        before_ok && after_ok
    })
}

fn path_like(text: &str) -> bool {
    text.contains('/') || text.contains('\\') || text.starts_with('.')
}

fn config_unreadable_covers(skipped: &Finding, old: &Finding) -> bool {
    if old.area != Area::CodingAgents {
        return false;
    }
    let rest = skipped.evidence.get(1..).unwrap_or_default();
    let Some(rel) = rest.iter().find(|e| path_like(e)) else {
        return false;
    };
    if old
        .evidence
        .iter()
        .any(|line| evidence_mentions(line, rel.as_str()))
    {
        return true;
    }
    let tool = rest.iter().find(|e| !path_like(e)).map(String::as_str);
    let Some(tool) = tool else {
        return false;
    };
    if old.evidence.iter().any(|line| line.contains(tool)) {
        return true;
    }
    let tool_key = tool
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    !tool_key.is_empty()
        && old
            .rule_id
            .starts_with(&format!("coding_agents.{tool_key}."))
}

fn skip_covers(skipped: &Finding, old: &Finding) -> bool {
    if !matches!(skipped.status, Status::Skipped | Status::Error) {
        return false;
    }
    if skipped.rule_id == old.rule_id {
        return true;
    }
    let open_command_ids = zwei_code::open_commands::OPEN_COMMAND_RULE_IDS;
    if open_command_ids.contains(&skipped.rule_id.as_str())
        && open_command_ids.contains(&old.rule_id.as_str())
    {
        let (Some(skipped_location), Some(old_location)) = (&skipped.location, &old.location)
        else {
            return false;
        };
        return normalize_report_path(&skipped_location.file)
            == normalize_report_path(&old_location.file);
    }
    if skipped.rule_id == zwei_code::NESTED_GIT_REPOSITORY_ID {
        let (Some(location), Some(old_location)) = (&skipped.location, &old.location) else {
            return false;
        };
        return path_within(&old_location.file, &location.file);
    }
    if skipped.rule_id == CODING_AGENTS_CONFIG_UNREADABLE {
        return config_unreadable_covers(skipped, old);
    }
    if skipped.rule_id == CODING_AGENTS_SHELL_FILE_UNREADABLE {
        if old.area != Area::CodingAgents {
            return false;
        }
        let Some(file) = skipped.evidence.get(1) else {
            return false;
        };
        return old
            .evidence
            .iter()
            .any(|line| evidence_mentions(line, file.as_str()));
    }
    false
}

fn host_group_scanned(new: &Report, finding: &Finding) -> bool {
    let Some(group) = finding.rule_id.split('.').next() else {
        return false;
    };
    new.findings
        .iter()
        .any(|f| f.area == Area::Host && f.rule_id.split('.').next() == Some(group))
}

fn unknown_reason(
    old: &Report,
    new: &Report,
    new_version: u32,
    finding: &Finding,
) -> Option<Reason> {
    if !has_area(new, finding.area)
        || (finding.area == Area::Host && !host_group_scanned(new, finding))
        || (finding.area == Area::Code && scans_nested_folders(old, new))
    {
        return Some(Reason::AreaNotScanned);
    }
    let code_coverage = codebases(new);
    if finding.area == Area::Code {
        if let Some(location) = &finding.location
            && code_coverage.iter().any(|cov| {
                cov.missed
                    .iter()
                    .any(|m| path_within(&location.file, &m.path))
            })
        {
            return Some(Reason::FileMissed);
        }
        if code_coverage.iter().any(|cov| coverage_incomplete(cov)) || more_unlisted(old, new) {
            return Some(Reason::MissedListIncomplete);
        }
    }
    if new.findings.iter().any(|n| skip_covers(n, finding)) {
        return Some(Reason::RuleSkippedOrError);
    }
    if new
        .suppressed
        .iter()
        .any(|s| s.fingerprint == finding.fingerprint)
    {
        return Some(Reason::SuppressedInNew);
    }
    if new.baseline_hidden.is_some() {
        return Some(Reason::NewUsedBaseline);
    }
    if new_version < 3 {
        return Some(Reason::BaselineNotRecorded);
    }
    if old.zwei_version != new.zwei_version {
        return Some(Reason::VersionsDiffer);
    }
    if finding.area == Area::Code
        && code_coverage
            .iter()
            .any(|cov| cov.state == CoverageState::Unknown)
    {
        return Some(Reason::CoverageUnknown);
    }
    None
}

fn finding_key(finding: &Finding) -> (Option<&str>, &str, u32, u32) {
    let (file, line, column) = finding.location.as_ref().map_or(("", 0, 0), |location| {
        (location.file.as_str(), location.line, location.column)
    });
    (finding.service.as_deref(), file, line, column)
}

/// Take one Finding of each side that passes `wanted`: two at the same place
/// when there are any, else the first of both.
fn take_pair(
    old: &Report,
    new: &Report,
    old_left: &mut Vec<usize>,
    new_left: &mut Vec<usize>,
    wanted: impl Fn(&Finding) -> bool,
) -> Option<(usize, usize)> {
    let at = |f: &Finding| (place(f), f.location.as_ref().map(|l| l.column));
    let of = |report: &Report, left: &[usize]| -> Vec<usize> {
        left.iter()
            .copied()
            .filter(|&i| wanted(&report.findings[i]))
            .collect()
    };
    let (olds, news) = (of(old, old_left), of(new, new_left));
    let same_place = olds.iter().find_map(|&o| {
        news.iter()
            .find(|&&n| at(&old.findings[o]) == at(&new.findings[n]))
            .map(|&n| (o, n))
    });
    let pair = same_place.or_else(|| Some((*olds.first()?, *news.first()?)))?;
    old_left.retain(|&i| i != pair.0);
    new_left.retain(|&i| i != pair.1);
    Some(pair)
}

fn supporting_outcome(
    old: &Report,
    outcomes: &[Option<Outcome>],
    path: &AttackPath,
    fingerprint: &str,
) -> Option<Outcome> {
    let candidates: Vec<usize> = old
        .findings
        .iter()
        .enumerate()
        .filter(|(_, f)| f.status == Status::Fail && f.fingerprint == fingerprint)
        .map(|(i, _)| i)
        .collect();
    let chosen = candidates
        .iter()
        .copied()
        .find(|&i| old.findings[i].service.as_deref() == Some(path.target_asset.as_str()))
        .or_else(|| candidates.first().copied())?;
    outcomes[chosen]
}

fn gone_path_state(
    old: &Report,
    new: &Report,
    path: &AttackPath,
    outcomes: &[Option<Outcome>],
) -> (State, Option<Reason>) {
    let mut closed = false;
    let mut reason: Option<Reason> = None;
    let mut seen = BTreeSet::new();
    for step in &path.steps {
        for fingerprint in &step.fingerprints {
            if !seen.insert(fingerprint.as_str()) {
                continue;
            }
            let Some(outcome) = supporting_outcome(old, outcomes, path, fingerprint) else {
                continue;
            };
            match outcome.state {
                State::Closed => closed = true,
                State::Unknown => {
                    if let Some(r) = outcome.reason {
                        reason = Some(reason.map_or(r, |current| current.min(r)));
                    }
                }
                State::New | State::Open => {}
            }
        }
    }
    if closed {
        return (State::Closed, None);
    }
    if let Some(r) = reason {
        return (State::Unknown, Some(r));
    }
    let fallback = if old.zwei_version != new.zwei_version {
        Reason::VersionsDiffer
    } else if new.baseline_hidden.is_some() {
        Reason::NewUsedBaseline
    } else if new
        .targets
        .iter()
        .any(|t| matches!(t, Target::Codebase { coverage, .. } if coverage.state == CoverageState::Unknown))
    {
        Reason::CoverageUnknown
    } else {
        Reason::NotRebuilt
    };
    (State::Unknown, Some(fallback))
}

pub fn compare(
    old: &Report,
    old_version: u32,
    new: &Report,
    new_version: u32,
    lang: Lang,
) -> Result<Diff, Mismatch> {
    check_targets(old, new)?;

    let mut notes = Vec::new();
    if old_version < 3 {
        notes.push(old_version_note(old_version, lang));
    }
    if new_version < 3 {
        notes.push(new_version_note(new_version, lang));
    }
    if let Some(hidden) = old.baseline_hidden {
        notes.push(old_baseline_note(hidden, lang));
    }
    if has_area(old, Area::Code) && has_area(new, Area::Code) {
        let old_paths = repo_paths(old);
        let new_paths = repo_paths(new);
        if old_paths != new_paths {
            notes.push(repo_note(
                &join_set(&old_paths),
                &join_set(&new_paths),
                lang,
            ));
        }
    }

    let mut old_groups: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (i, finding) in old.findings.iter().enumerate() {
        if finding.status == Status::Fail {
            old_groups
                .entry(finding.fingerprint.as_str())
                .or_default()
                .push(i);
        }
    }
    let mut new_groups: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (i, finding) in new.findings.iter().enumerate() {
        if finding.status == Status::Fail {
            new_groups
                .entry(finding.fingerprint.as_str())
                .or_default()
                .push(i);
        }
    }

    let mut old_outcomes: Vec<Option<Outcome>> = vec![None; old.findings.len()];
    let mut findings = Vec::new();
    let keys: BTreeSet<&str> = old_groups
        .keys()
        .chain(new_groups.keys())
        .copied()
        .collect();

    for key in keys {
        let mut old_left = old_groups.get(key).cloned().unwrap_or_default();
        let mut new_left = new_groups.get(key).cloned().unwrap_or_default();
        old_left.sort_by(|&a, &b| {
            finding_key(&old.findings[a])
                .cmp(&finding_key(&old.findings[b]))
                .then_with(|| a.cmp(&b))
        });
        new_left.sort_by(|&a, &b| {
            finding_key(&new.findings[a])
                .cmp(&finding_key(&new.findings[b]))
                .then_with(|| a.cmp(&b))
        });

        let old_services: BTreeSet<Option<&str>> = old_left
            .iter()
            .map(|&i| old.findings[i].service.as_deref())
            .collect();
        let new_services: BTreeSet<Option<&str>> = new_left
            .iter()
            .map(|&i| new.findings[i].service.as_deref())
            .collect();
        let common: Vec<Option<&str>> = old_services.intersection(&new_services).copied().collect();
        let mut pairs = Vec::new();
        for service in common {
            while let Some(pair) = take_pair(old, new, &mut old_left, &mut new_left, |f| {
                f.service.as_deref() == service
            }) {
                pairs.push(pair);
            }
        }
        while let Some(pair) = take_pair(old, new, &mut old_left, &mut new_left, |_| true) {
            pairs.push(pair);
        }
        for (old_index, new_index) in pairs {
            old_outcomes[old_index] = Some(Outcome {
                state: State::Open,
                reason: None,
            });
            findings.push(finding_entry(
                &new.findings[new_index],
                State::Open,
                None,
                lang,
            ));
        }
        for old_index in old_left {
            let reason = unknown_reason(old, new, new_version, &old.findings[old_index]);
            let state = if reason.is_some() {
                State::Unknown
            } else {
                State::Closed
            };
            old_outcomes[old_index] = Some(Outcome { state, reason });
            findings.push(finding_entry(&old.findings[old_index], state, reason, lang));
        }
        for new_index in new_left {
            findings.push(finding_entry(
                &new.findings[new_index],
                State::New,
                None,
                lang,
            ));
        }
    }

    findings.sort_by(|a, b| {
        (
            a.state,
            !a.exposure.is_outside(),
            Reverse(a.severity),
            Reverse(a.confidence),
            a.area,
            &a.rule_id,
            &a.place,
            &a.service,
        )
            .cmp(&(
                b.state,
                !b.exposure.is_outside(),
                Reverse(b.severity),
                Reverse(b.confidence),
                b.area,
                &b.rule_id,
                &b.place,
                &b.service,
            ))
    });

    let mut paths = Vec::new();
    if old_version >= 3 && new_version >= 3 {
        let old_ids: BTreeSet<&str> = old.attack_paths.iter().map(|p| p.id.as_str()).collect();
        let new_ids: BTreeSet<&str> = new.attack_paths.iter().map(|p| p.id.as_str()).collect();
        for path in &new.attack_paths {
            let state = if old_ids.contains(path.id.as_str()) {
                State::Open
            } else {
                State::New
            };
            paths.push(path_entry(path, state, None, lang));
        }
        for path in &old.attack_paths {
            if new_ids.contains(path.id.as_str()) {
                continue;
            }
            let (state, reason) = gone_path_state(old, new, path, &old_outcomes);
            paths.push(path_entry(path, state, reason, lang));
        }
    }
    paths.sort_by(|a, b| {
        (
            a.state,
            !a.entry.is_outside(),
            Reverse(a.score),
            Reverse(a.confidence),
            &a.id,
        )
            .cmp(&(
                b.state,
                !b.entry.is_outside(),
                Reverse(b.score),
                Reverse(b.confidence),
                &b.id,
            ))
    });

    let mut summary = Summary::default();
    for finding in &findings {
        summary.add(finding.state);
    }
    for path in &paths {
        summary.add(path.state);
    }

    Ok(Diff {
        summary,
        notes,
        findings,
        paths,
    })
}

fn summary_line(diff: &Diff) -> String {
    format!(
        "new: {}, open: {}, unknown: {}, closed: {}",
        diff.summary.new, diff.summary.open, diff.summary.unknown, diff.summary.closed
    )
}

fn finding_line_text(finding: &DiffFinding) -> String {
    let mut line = format!(
        "{} {} {} {} {}",
        finding.state.name(),
        severity_name(finding.severity),
        exposure_name(finding.exposure),
        finding.rule_id,
        finding.place
    );
    if let Some(service) = &finding.service {
        line.push_str(&format!(" ({service})"));
    }
    if let Some(reason) = &finding.reason_text {
        line.push_str(": ");
        line.push_str(reason);
    }
    if let Some(reminder) = &finding.reminder {
        line.push_str("; ");
        line.push_str(reminder);
    }
    line
}

fn path_line_text(path: &DiffPath) -> String {
    let mut line = format!("{} path {}", path.state.name(), path.id);
    if let Some(reason) = &path.reason_text {
        line.push_str(": ");
        line.push_str(reason);
    }
    line
}

pub fn render_text(diff: &Diff) -> String {
    let mut lines = vec![summary_line(diff)];
    for note in &diff.notes {
        lines.push(note.clone());
    }
    for state in [State::New, State::Open, State::Unknown, State::Closed] {
        for finding in diff.findings.iter().filter(|f| f.state == state) {
            lines.push(finding_line_text(finding));
        }
        for path in diff.paths.iter().filter(|p| p.state == state) {
            lines.push(path_line_text(path));
        }
    }
    lines
        .iter()
        .map(|line| escape_invisible(line) + "\n")
        .collect()
}

fn md_prose(s: &str) -> String {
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

fn md_code(s: &str) -> String {
    // No HTML entities: a code span shows them as they are.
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

fn md_finding_line(finding: &DiffFinding) -> String {
    let mut line = format!(
        "{} {} {} {} {}",
        finding.state.name(),
        severity_name(finding.severity),
        exposure_name(finding.exposure),
        md_code(&finding.rule_id),
        md_code(&finding.place)
    );
    if let Some(service) = &finding.service {
        line.push_str(&format!(" ({})", md_code(service)));
    }
    if let Some(reason) = &finding.reason_text {
        line.push_str(": ");
        line.push_str(&md_prose(reason));
    }
    if let Some(reminder) = &finding.reminder {
        line.push_str("; ");
        line.push_str(&md_prose(reminder));
    }
    line
}

fn md_path_line(path: &DiffPath) -> String {
    let mut line = format!("{} path {}", path.state.name(), md_code(&path.id));
    if let Some(reason) = &path.reason_text {
        line.push_str(": ");
        line.push_str(&md_prose(reason));
    }
    line
}

pub fn render_markdown(diff: &Diff) -> String {
    let mut out = String::new();
    out.push_str(&summary_line(diff));
    out.push_str("\n\n");
    for note in &diff.notes {
        out.push_str(&md_prose(note));
        out.push_str("\n\n");
    }
    for state in [State::New, State::Open, State::Unknown, State::Closed] {
        let findings: Vec<&DiffFinding> =
            diff.findings.iter().filter(|f| f.state == state).collect();
        let paths: Vec<&DiffPath> = diff.paths.iter().filter(|p| p.state == state).collect();
        if findings.is_empty() && paths.is_empty() {
            continue;
        }
        out.push_str(&format!("## {}\n\n", state.name()));
        for finding in findings {
            out.push_str("- ");
            out.push_str(&md_finding_line(finding));
            out.push('\n');
        }
        for path in paths {
            out.push_str("- ");
            out.push_str(&md_path_line(path));
            out.push('\n');
        }
        out.push('\n');
    }
    out
}

pub fn run(old: &Path, new: &Path, command: &Command) -> Result<u8, Failure> {
    let (old_report, old_version) = scan::read_report_with_version(old)?;
    let (new_report, new_version) = scan::read_report_with_version(new)?;
    let diff = match compare(
        &old_report,
        old_version,
        &new_report,
        new_version,
        command.lang,
    ) {
        Ok(diff) => diff,
        Err(mismatch) => {
            eprintln!("{}", escape_invisible(&mismatch.0));
            return Ok(EXIT_ARG);
        }
    };
    let output = match command.format.unwrap_or(Format::Text) {
        Format::Text => render_text(&diff),
        Format::Json => serde_json::to_string_pretty(&diff).map_err(|e| Failure {
            exit: EXIT_ERROR,
            message: format!("serialize diff: {e}"),
        })?,
        Format::Md => render_markdown(&diff),
        Format::Sarif => {
            return Err(Failure {
                exit: EXIT_ARG,
                message: "--format sarif applies only to Code".to_string(),
            });
        }
    };
    match &command.output {
        Some(path) => std::fs::write(path, &output).map_err(|e| Failure {
            exit: EXIT_ERROR,
            message: format!("write {}: {e}", path.display()),
        })?,
        None => {
            crate::write_stdout(&(output + "\n")).map_err(|e| Failure {
                exit: EXIT_ERROR,
                message: format!("write stdout: {e}"),
            })?;
        }
    }
    Ok(EXIT_OK)
}
