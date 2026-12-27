//! Attack Paths and "Questions for the owner", built from a Report.
//!
//! The correlation rules live in `rules/attack-paths.toml`; this module is
//! pure: it reads only Reports, the `[context]` decisions and the embedded
//! rule file, with no filesystem, network, or process access.
//!
//! It takes the Reports before they are merged: a merged Report does not say
//! which Host a Finding belongs to, and which Findings share one repo.
//!
//! One path exists per kind and asset (`secret_to_provider:github`,
//! `db_password_to_data:postgres`, `docker_api_to_root:<hostname>`). A path
//! lists every supporting Fingerprint in its step once. Only Findings with
//! status `fail` are used. A suppressed Finding is no longer in
//! `Report.findings`; its Fingerprint is not looked at, because an active
//! Finding can have the same one.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use serde::Deserialize;

use zwei_core::{
    Area, AttackPath, AttackStep, Confidence, Exposure, Finding, Lang, Report, Severity, Status,
    Target,
};

use crate::context::{Context, RUNS_THIS_REPO_ASSUMPTION, applied_runs_this_repo};

/// The Assumption of a path to one Host of a Report that holds several: such
/// a Report does not say which Host its Findings belong to.
pub const FINDING_OF_HOST_ASSUMPTION: &str = "the Host Finding belongs to this host";

/// The embedded Attack Path rule file.
pub const RULES_TOML: &str = include_str!("../rules/attack-paths.toml");

/// The six Attack Path kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    SecretToProvider,
    DbPasswordToData,
    ContentToCredentials,
    RepoOpenToMachine,
    DockerApiToRoot,
    ContributorToCiSecrets,
}

impl Kind {
    /// The snake_case name used in path ids and the rule file.
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::SecretToProvider => "secret_to_provider",
            Kind::DbPasswordToData => "db_password_to_data",
            Kind::ContentToCredentials => "content_to_credentials",
            Kind::RepoOpenToMachine => "repo_open_to_machine",
            Kind::DockerApiToRoot => "docker_api_to_root",
            Kind::ContributorToCiSecrets => "contributor_to_ci_secrets",
        }
    }
}

/// Text in both Report languages.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Localized {
    pub en: String,
    pub id: String,
}

impl Localized {
    /// The text in `lang`.
    pub fn get(&self, lang: Lang) -> &str {
        match lang {
            Lang::En => &self.en,
            Lang::Id => &self.id,
        }
    }
}

/// One step of an Attack Path rule.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathStep {
    /// MITRE ATT&CK technique id.
    pub technique: String,
    /// Capability gained, e.g. `cred.db`.
    pub gains: String,
    /// `primary` or `exposure`; `None` means a narrative step without
    /// supporting Fingerprints.
    #[serde(default)]
    pub source: Option<String>,
    pub text: Localized,
}

/// One Attack Path correlation rule.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathRule {
    pub kind: Kind,
    #[serde(default)]
    pub asset: Option<String>,
    #[serde(default)]
    pub asset_from: Option<String>,
    /// Impact score, 1–10.
    pub impact: u8,
    /// Ease score, 1–10; the path score is `impact * ease`.
    pub ease: u8,
    pub title: Localized,
    pub attacker: Localized,
    pub missing_control: Localized,
    pub impact_text: Localized,
    pub break_here: Localized,
    /// Required Finding Rule ids.
    #[serde(default)]
    pub needs: Vec<String>,
    /// Optional Finding Rule ids added to the primary step.
    #[serde(default)]
    pub supports: Vec<String>,
    /// Finding Rule ids on the other side of a service correlation.
    #[serde(default)]
    pub exposures: Vec<String>,
    /// Minimum severity of the primary Findings.
    #[serde(default)]
    pub min_severity: Option<Severity>,
    /// Fixed `Finding.service` required on the primary findings.
    #[serde(default)]
    pub service: Option<String>,
    pub steps: Vec<PathStep>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RulesFile {
    rule: Vec<PathRule>,
}

/// Parse and validate an Attack Path rule file.
pub fn load_rules(text: &str) -> Result<Vec<PathRule>, String> {
    let file: RulesFile =
        toml::from_str(text).map_err(|e| format!("attack-paths.toml: {}", e.message()))?;
    let rules = file.rule;
    if rules.is_empty() {
        return Err("attack-paths.toml: no [[rule]] entries".into());
    }
    let mut seen = BTreeSet::new();
    for rule in &rules {
        validate(rule)?;
        let identity = format!(
            "{}:{}:{}",
            rule.kind.as_str(),
            rule.asset
                .as_deref()
                .or(rule.asset_from.as_deref())
                .unwrap_or(""),
            rule.service.as_deref().unwrap_or("")
        );
        if !seen.insert(identity.clone()) {
            return Err(format!("attack-paths.toml: duplicate rule for {identity}"));
        }
    }
    Ok(rules)
}

fn text_ok(name: &str, text: &Localized) -> Result<(), String> {
    if text.en.trim().is_empty() || text.id.trim().is_empty() {
        return Err(format!("attack-paths.toml: `{name}` needs en and id text"));
    }
    Ok(())
}

fn validate(rule: &PathRule) -> Result<(), String> {
    let label = rule.kind.as_str();
    if !(1..=10).contains(&rule.impact) || !(1..=10).contains(&rule.ease) {
        return Err(format!(
            "attack-paths.toml: {label}: impact and ease must be 1..=10"
        ));
    }
    for (name, text) in [
        ("title", &rule.title),
        ("attacker", &rule.attacker),
        ("missing_control", &rule.missing_control),
        ("impact_text", &rule.impact_text),
        ("break_here", &rule.break_here),
    ] {
        text_ok(&format!("{label}.{name}"), text)?;
    }
    if rule.needs.is_empty() {
        return Err(format!("attack-paths.toml: {label}: `needs` is empty"));
    }
    if rule.needs.iter().any(|id| id.trim().is_empty())
        || rule.supports.iter().any(|id| id.trim().is_empty())
        || rule.exposures.iter().any(|id| id.trim().is_empty())
    {
        return Err(format!("attack-paths.toml: {label}: empty Finding Rule id"));
    }
    match rule.kind {
        Kind::DbPasswordToData => {
            if rule.asset.is_some() || rule.asset_from.as_deref() != Some("service") {
                return Err(format!(
                    "attack-paths.toml: {label}: needs asset_from = \"service\""
                ));
            }
            if rule.exposures.is_empty() {
                return Err(format!("attack-paths.toml: {label}: `exposures` is empty"));
            }
        }
        Kind::DockerApiToRoot => {
            if rule.asset.is_some() || rule.asset_from.as_deref() != Some("hostname") {
                return Err(format!(
                    "attack-paths.toml: {label}: needs asset_from = \"hostname\""
                ));
            }
            if rule.service.is_none() || rule.min_severity.is_none() {
                return Err(format!(
                    "attack-paths.toml: {label}: needs `service` and `min_severity`"
                ));
            }
            if !rule.exposures.is_empty() {
                return Err(format!(
                    "attack-paths.toml: {label}: `exposures` is only for db_password_to_data"
                ));
            }
        }
        _ => {
            let asset = rule.asset.as_deref().unwrap_or("");
            if asset.trim().is_empty() || rule.asset_from.is_some() {
                return Err(format!("attack-paths.toml: {label}: needs a fixed `asset`"));
            }
            if !rule.exposures.is_empty() {
                return Err(format!(
                    "attack-paths.toml: {label}: `exposures` is only for db_password_to_data"
                ));
            }
            if rule.kind == Kind::ContributorToCiSecrets && rule.min_severity.is_none() {
                return Err(format!("attack-paths.toml: {label}: needs `min_severity`"));
            }
        }
    }
    let mut primary_steps = 0;
    let mut exposure_steps = 0;
    for step in &rule.steps {
        if step.technique.trim().is_empty() || step.gains.trim().is_empty() {
            return Err(format!(
                "attack-paths.toml: {label}: a step needs technique and gains"
            ));
        }
        text_ok(&format!("{label}.steps.text"), &step.text)?;
        match step.source.as_deref() {
            None => {}
            Some("primary") => primary_steps += 1,
            Some("exposure") => exposure_steps += 1,
            Some(other) => {
                return Err(format!(
                    "attack-paths.toml: {label}: unknown step source `{other}`"
                ));
            }
        }
    }
    if primary_steps != 1 {
        return Err(format!(
            "attack-paths.toml: {label}: exactly one step needs source = \"primary\""
        ));
    }
    let want_exposure = if rule.exposures.is_empty() { 0 } else { 1 };
    if exposure_steps != want_exposure {
        return Err(format!(
            "attack-paths.toml: {label}: `exposures` needs exactly one exposure step"
        ));
    }
    Ok(())
}

/// The validated embedded Attack Path rules.
pub fn rules() -> &'static [PathRule] {
    static RULES: OnceLock<Vec<PathRule>> = OnceLock::new();
    RULES.get_or_init(|| load_rules(RULES_TOML).expect("embedded attack-paths.toml is valid"))
}

/// Every Finding Rule id referenced by the Attack Path rules, sorted.
pub fn referenced_rule_ids() -> Vec<String> {
    let mut ids = BTreeSet::new();
    for rule in rules() {
        ids.extend(rule.needs.iter().cloned());
        ids.extend(rule.supports.iter().cloned());
        ids.extend(rule.exposures.iter().cloned());
    }
    ids.into_iter().collect()
}

/// The Host Findings of one Host.
struct HostFindings<'a> {
    findings: Vec<&'a Finding>,
    /// False when they come from a Report with several Hosts.
    certain: bool,
}

fn hostnames(report: &Report) -> BTreeSet<&str> {
    report
        .targets
        .iter()
        .filter_map(|target| match target {
            Target::Host(info) => Some(info.hostname.as_str()),
            _ => None,
        })
        .collect()
}

/// The failed Findings of `report` that `keep` accepts.
fn failed<'a>(report: &'a Report, keep: &impl Fn(&Finding) -> bool) -> Vec<&'a Finding> {
    report
        .findings
        .iter()
        .filter(|f| f.status == Status::Fail && keep(f))
        .collect()
}

/// The failed Host Findings that `keep` accepts, by hostname. A Report of one
/// Host is certain and wins over a Report that holds several.
fn by_host<'a>(
    reports: &'a [Report],
    keep: impl Fn(&Finding) -> bool,
) -> BTreeMap<&'a str, HostFindings<'a>> {
    let mut out: BTreeMap<&str, HostFindings> = BTreeMap::new();
    for report in reports {
        let findings = failed(report, &|f| f.area == Area::Host && keep(f));
        if findings.is_empty() {
            continue;
        }
        let hosts = hostnames(report);
        let certain = hosts.len() == 1;
        for host in hosts {
            let entry = out.entry(host).or_insert_with(|| HostFindings {
                findings: Vec::new(),
                certain,
            });
            if certain && !entry.certain {
                entry.findings.clear();
                entry.certain = true;
            }
            if certain == entry.certain {
                entry.findings.extend(&findings);
            }
        }
    }
    out
}

fn matches_rule(finding: &Finding, ids: &[String]) -> bool {
    ids.iter().any(|id| id == &finding.rule_id)
}

fn meets_min(finding: &Finding, min: Option<Severity>) -> bool {
    match min {
        Some(min) => finding.severity >= min,
        None => true,
    }
}

fn service_ok(finding: &Finding, service: Option<&str>) -> bool {
    match service {
        Some(service) => finding.service.as_deref() == Some(service),
        None => true,
    }
}

fn make_steps(
    rule: &PathRule,
    lang: Lang,
    primary: &[&Finding],
    exposure: &[&Finding],
    supports: &[&Finding],
) -> Vec<AttackStep> {
    rule.steps
        .iter()
        .map(|spec| {
            let mut fingerprints = BTreeSet::new();
            match spec.source.as_deref() {
                Some("primary") => {
                    for finding in primary.iter().chain(supports.iter()) {
                        fingerprints.insert(finding.fingerprint.clone());
                    }
                }
                Some("exposure") => {
                    for finding in exposure {
                        fingerprints.insert(finding.fingerprint.clone());
                    }
                }
                _ => {}
            }
            AttackStep {
                fingerprints: fingerprints.into_iter().collect(),
                gains: spec.gains.clone(),
                technique: spec.technique.clone(),
                text: spec.text.get(lang).to_string(),
            }
        })
        .collect()
}

fn path_confidence(
    rule: &PathRule,
    primary: &[&Finding],
    exposure: &[&Finding],
    supports: &[&Finding],
    downgrade: bool,
) -> Confidence {
    let mut step_confidences = Vec::new();
    for spec in &rule.steps {
        let findings: Vec<&Finding> = match spec.source.as_deref() {
            Some("primary") => primary.iter().chain(supports.iter()).copied().collect(),
            Some("exposure") => exposure.to_vec(),
            _ => Vec::new(),
        };
        if let Some(highest) = findings.iter().map(|f| f.confidence).max() {
            step_confidences.push(highest);
        }
    }
    let mut confidence = step_confidences
        .into_iter()
        .min()
        .unwrap_or(Confidence::Low);
    if downgrade {
        confidence = confidence.downgrade();
    }
    confidence
}

fn entry_exposure(primary: &[&Finding]) -> Exposure {
    primary
        .iter()
        .map(|f| f.exposure)
        .min()
        .unwrap_or(Exposure::Internet)
}

#[allow(clippy::too_many_arguments)]
fn assemble(
    rule: &PathRule,
    id: String,
    target_asset: String,
    lang: Lang,
    primary: &[&Finding],
    exposure: &[&Finding],
    supports: &[&Finding],
    assumptions: Vec<String>,
) -> AttackPath {
    let steps = make_steps(rule, lang, primary, exposure, supports);
    let confidence = path_confidence(rule, primary, exposure, supports, !assumptions.is_empty());
    AttackPath {
        id,
        entry: entry_exposure(primary),
        target_asset,
        title: rule.title.get(lang).to_string(),
        attacker: rule.attacker.get(lang).to_string(),
        missing_control: rule.missing_control.get(lang).to_string(),
        impact: rule.impact_text.get(lang).to_string(),
        steps,
        score: rule.impact.saturating_mul(rule.ease),
        confidence,
        break_here: rule.break_here.get(lang).to_string(),
        assumptions,
        needs_manual_pentest: false,
    }
}

/// The lines for `Report.applied_context`: every `runs_this_repo` answer in
/// `context` for a Host of `reports` that they do not already record.
///
/// Not part of [`crate::context::apply`], which sees one Report at a time and
/// never the repo together with the Host.
pub fn applied(reports: &[Report], context: &Context) -> Vec<String> {
    let hosts: BTreeSet<&str> = reports.iter().flat_map(hostnames).collect();
    context
        .hosts()
        .filter(|(host, _)| hosts.contains(host))
        .map(|(host, value)| applied_runs_this_repo(host, value))
        .filter(|line| !reports.iter().any(|r| r.applied_context.contains(line)))
        .collect()
}

/// Build the Attack Paths of `reports` for `lang`, applying `context`.
///
/// `reports` are the Reports of the single scans, before they are merged.
/// Only failed Findings are used. The result is sorted by score (highest
/// first), then confidence (highest first), then id (ascending).
pub fn build(reports: &[Report], context: &Context, lang: Lang) -> Vec<AttackPath> {
    let mut paths = Vec::new();
    for rule in rules() {
        let needed = |f: &Finding| {
            matches_rule(f, &rule.needs)
                && meets_min(f, rule.min_severity)
                && service_ok(f, rule.service.as_deref())
        };
        match rule.kind {
            Kind::DbPasswordToData => db_paths(rule, reports, context, lang, &mut paths),
            Kind::DockerApiToRoot => {
                for (host, found) in by_host(reports, needed) {
                    paths.push(assemble(
                        rule,
                        format!("{}:{host}", rule.kind.as_str()),
                        host.to_string(),
                        lang,
                        &found.findings,
                        &[],
                        &[],
                        host_assumption(&found),
                    ));
                }
            }
            Kind::SecretToProvider
            | Kind::ContentToCredentials
            | Kind::RepoOpenToMachine
            | Kind::ContributorToCiSecrets => {
                let of_all = |keep: &dyn Fn(&Finding) -> bool| -> Vec<&Finding> {
                    reports.iter().flat_map(|r| failed(r, &keep)).collect()
                };
                let primary = of_all(&needed);
                if primary.is_empty() {
                    continue;
                }
                let supports = of_all(&|f| matches_rule(f, &rule.supports));
                // `validate` refuses these kinds without a fixed asset.
                let asset = rule.asset.as_deref().unwrap_or_default();
                paths.push(assemble(
                    rule,
                    format!("{}:{asset}", rule.kind.as_str()),
                    asset.to_string(),
                    lang,
                    &primary,
                    &[],
                    &supports,
                    Vec::new(),
                ));
            }
        }
    }

    paths.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| b.confidence.cmp(&a.confidence))
            .then_with(|| a.id.cmp(&b.id))
    });
    paths
}

fn host_assumption(found: &HostFindings) -> Vec<String> {
    if found.certain {
        Vec::new()
    } else {
        vec![FINDING_OF_HOST_ASSUMPTION.to_string()]
    }
}

/// `db_password_to_data`: one path per service for a password and an open port
/// in the same repo, and one per service and Host for an open port on a Host.
fn db_paths(
    rule: &PathRule,
    reports: &[Report],
    context: &Context,
    lang: Lang,
    paths: &mut Vec<AttackPath>,
) {
    let services: BTreeSet<&str> = reports
        .iter()
        .flat_map(|r| failed(r, &|f| matches_rule(f, &rule.needs)))
        .filter_map(|f| f.service.as_deref())
        .collect();
    for service in services {
        let is_login = |f: &Finding| matches_rule(f, &rule.needs) && service_ok(f, Some(service));
        let is_open =
            |f: &Finding| matches_rule(f, &rule.exposures) && service_ok(f, Some(service));

        let mut repo_logins = Vec::new();
        let mut repo_ports = Vec::new();
        for report in reports {
            let logins = failed(report, &is_login);
            let ports = failed(report, &|f| f.area != Area::Host && is_open(f));
            if !logins.is_empty() && !ports.is_empty() {
                repo_logins.extend(logins);
                repo_ports.extend(ports);
            }
        }
        if !repo_logins.is_empty() {
            paths.push(assemble(
                rule,
                format!("{}:{service}", rule.kind.as_str()),
                service.to_string(),
                lang,
                &repo_logins,
                &repo_ports,
                &[],
                Vec::new(),
            ));
        }

        let logins: Vec<&Finding> = reports.iter().flat_map(|r| failed(r, &is_login)).collect();
        for (host, found) in by_host(reports, is_open) {
            let mut assumptions = host_assumption(&found);
            match context.runs_this_repo(host) {
                Some(false) => continue,
                Some(true) => {}
                None => assumptions.insert(0, RUNS_THIS_REPO_ASSUMPTION.to_string()),
            }
            paths.push(assemble(
                rule,
                format!("{}:{service}:{host}", rule.kind.as_str()),
                service.to_string(),
                lang,
                &logins,
                &found.findings,
                &[],
                assumptions,
            ));
        }
    }
}

/// One "Question for the owner": a distinct Assumption from failed Findings
/// and Attack Paths, with how many entities depend on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    /// The Assumption text exactly as stored in Findings and paths.
    pub assumption: String,
    /// How many failed Findings and Attack Paths carry the Assumption.
    pub count: usize,
    /// The `zwei.toml` setting that answers it, when one exists today.
    pub setting: Option<&'static str>,
    /// The question in the requested language.
    pub text: String,
}

impl Question {
    /// Alias for [`Question::count`].
    pub fn dependents(&self) -> usize {
        self.count
    }
}

fn setting_for(assumption: &str) -> Option<&'static str> {
    match assumption {
        "repo is public" => Some("repo_visibility"),
        RUNS_THIS_REPO_ASSUMPTION => Some("runs_this_repo"),
        _ => None,
    }
}

fn question_text(assumption: &str, lang: Lang) -> String {
    match (assumption, lang) {
        ("repo is public", Lang::En) => "Is the repository public?".into(),
        ("repo is public", Lang::Id) => "Apakah repo ini publik?".into(),
        (RUNS_THIS_REPO_ASSUMPTION, Lang::En) => "Does this repo run on this host?".into(),
        (RUNS_THIS_REPO_ASSUMPTION, Lang::Id) => "Apakah repo ini berjalan di host ini?".into(),
        (other, Lang::En) => format!("Is this assumption correct: {other}?"),
        (other, Lang::Id) => format!("Apakah asumsi ini benar: {other}?"),
    }
}

/// Every distinct Assumption of failed Findings and Attack Paths, once.
///
/// The count is the number of failed Findings and Attack Paths carrying the
/// Assumption. `setting` is present only when
/// `zwei.toml` can answer it today (`repo_visibility` or `runs_this_repo`).
/// Questions are sorted by count (highest first), then Assumption text.
pub fn questions(report: &Report, lang: Lang) -> Vec<Question> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for finding in &report.findings {
        if finding.status != Status::Fail {
            continue;
        }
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
    let mut questions: Vec<Question> = counts
        .into_iter()
        .map(|(assumption, count)| Question {
            setting: setting_for(&assumption),
            text: question_text(&assumption, lang),
            assumption,
            count,
        })
        .collect();
    questions.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| a.assumption.cmp(&b.assumption))
    });
    questions
}
