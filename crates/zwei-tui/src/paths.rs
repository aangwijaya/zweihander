//! Attack Paths and "Questions for the owner", built from a Report.
//!
//! The correlation rules live in `rules/attack-paths.toml`; this module is
//! pure: it reads only the Report, the `[context]` decisions and the embedded
//! rule file, with no filesystem, network, or process access.
//!
//! One path exists per kind and asset (`secret_to_provider:github`,
//! `db_password_to_data:postgres`, `docker_api_to_root:<hostname>`). A path
//! lists every supporting Fingerprint in its step once. Only Findings with
//! status `fail` that are not suppressed are used.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::OnceLock;

use serde::Deserialize;

use zwei_core::{
    Area, AttackPath, AttackStep, Confidence, Exposure, Finding, Lang, Report, Severity, Status,
    Target,
};

use crate::context::{Context, RUNS_THIS_REPO_ASSUMPTION};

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

fn active_findings(report: &Report) -> Vec<&Finding> {
    let suppressed: HashSet<&str> = report
        .suppressed
        .iter()
        .map(|s| s.fingerprint.as_str())
        .collect();
    let mut out: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| f.status == Status::Fail && !suppressed.contains(f.fingerprint.as_str()))
        .collect();
    out.sort_by(|a, b| {
        a.fingerprint
            .cmp(&b.fingerprint)
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.service.cmp(&b.service))
            .then_with(|| a.area.cmp(&b.area))
            .then_with(|| a.severity.cmp(&b.severity))
            .then_with(|| a.confidence.cmp(&b.confidence))
            .then_with(|| a.exposure.cmp(&b.exposure))
    });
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
    own_assumption: bool,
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
    if own_assumption {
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
    own_assumption: bool,
) -> AttackPath {
    let steps = make_steps(rule, lang, primary, exposure, supports);
    let assumptions = if own_assumption {
        vec![RUNS_THIS_REPO_ASSUMPTION.to_string()]
    } else {
        Vec::new()
    };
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
        confidence: path_confidence(rule, primary, exposure, supports, own_assumption),
        break_here: rule.break_here.get(lang).to_string(),
        assumptions,
        needs_manual_pentest: false,
    }
}

/// Build the Attack Paths of `report` for `lang`, applying `context`.
///
/// Only failed, unsuppressed Findings are used. The result is sorted by score
/// (highest first), then confidence (highest first), then id (ascending).
pub fn build(report: &Report, context: &Context, lang: Lang) -> Vec<AttackPath> {
    let active = active_findings(report);
    let host_targets: BTreeSet<String> = report
        .targets
        .iter()
        .filter_map(|target| match target {
            Target::Host(info) => Some(info.hostname.clone()),
            _ => None,
        })
        .collect();
    let mut paths = Vec::new();

    for rule in rules() {
        match rule.kind {
            Kind::SecretToProvider => {
                let primary: Vec<&Finding> = active
                    .iter()
                    .copied()
                    .filter(|f| matches_rule(f, &rule.needs) && meets_min(f, rule.min_severity))
                    .collect();
                if primary.is_empty() {
                    continue;
                }
                let asset = rule.asset.as_deref().unwrap_or("provider");
                let id = format!("{}:{asset}", rule.kind.as_str());
                paths.push(assemble(
                    rule,
                    id,
                    asset.to_string(),
                    lang,
                    &primary,
                    &[],
                    &[],
                    false,
                ));
            }
            Kind::DbPasswordToData => {
                let credentials: Vec<&Finding> = active
                    .iter()
                    .copied()
                    .filter(|f| {
                        matches_rule(f, &rule.needs)
                            && f.service.is_some()
                            && meets_min(f, rule.min_severity)
                            && service_ok(f, rule.service.as_deref())
                    })
                    .collect();
                let exposures: Vec<&Finding> = active
                    .iter()
                    .copied()
                    .filter(|f| {
                        matches_rule(f, &rule.exposures)
                            && f.service.is_some()
                            && service_ok(f, rule.service.as_deref())
                    })
                    .collect();
                if credentials.is_empty() || exposures.is_empty() {
                    continue;
                }
                let mut services = BTreeSet::new();
                services.extend(credentials.iter().filter_map(|f| f.service.clone()));
                services.extend(exposures.iter().filter_map(|f| f.service.clone()));
                for service in services {
                    let creds: Vec<&Finding> = credentials
                        .iter()
                        .copied()
                        .filter(|f| f.service.as_deref() == Some(service.as_str()))
                        .collect();
                    if creds.is_empty() {
                        continue;
                    }
                    let matching: Vec<&Finding> = exposures
                        .iter()
                        .copied()
                        .filter(|f| f.service.as_deref() == Some(service.as_str()))
                        .collect();
                    if matching.is_empty() {
                        continue;
                    }
                    let code_exposures: Vec<&Finding> = matching
                        .iter()
                        .copied()
                        .filter(|f| f.area != Area::Host)
                        .collect();
                    let host_exposures: Vec<&Finding> = matching
                        .iter()
                        .copied()
                        .filter(|f| f.area == Area::Host)
                        .collect();
                    if host_targets.is_empty() {
                        let own_assumption = !host_exposures.is_empty();
                        let id = format!("{}:{service}", rule.kind.as_str());
                        paths.push(assemble(
                            rule,
                            id,
                            service.clone(),
                            lang,
                            &creds,
                            &matching,
                            &[],
                            own_assumption,
                        ));
                        continue;
                    }
                    if !code_exposures.is_empty() {
                        let id = format!("{}:{service}", rule.kind.as_str());
                        paths.push(assemble(
                            rule,
                            id,
                            service.clone(),
                            lang,
                            &creds,
                            &code_exposures,
                            &[],
                            false,
                        ));
                    }
                    if !host_exposures.is_empty() {
                        for hostname in &host_targets {
                            let own_assumption = match context.runs_this_repo(hostname) {
                                Some(false) => continue,
                                Some(true) => false,
                                None => true,
                            };
                            let id = format!("{}:{service}:{hostname}", rule.kind.as_str());
                            paths.push(assemble(
                                rule,
                                id,
                                service.clone(),
                                lang,
                                &creds,
                                &host_exposures,
                                &[],
                                own_assumption,
                            ));
                        }
                    }
                }
            }
            Kind::ContentToCredentials => {
                let primary: Vec<&Finding> = active
                    .iter()
                    .copied()
                    .filter(|f| matches_rule(f, &rule.needs) && meets_min(f, rule.min_severity))
                    .collect();
                if primary.is_empty() {
                    continue;
                }
                let supports: Vec<&Finding> = active
                    .iter()
                    .copied()
                    .filter(|f| matches_rule(f, &rule.supports))
                    .collect();
                let asset = rule.asset.as_deref().unwrap_or("developer");
                let id = format!("{}:{asset}", rule.kind.as_str());
                paths.push(assemble(
                    rule,
                    id,
                    asset.to_string(),
                    lang,
                    &primary,
                    &[],
                    &supports,
                    false,
                ));
            }
            Kind::RepoOpenToMachine => {
                let primary: Vec<&Finding> = active
                    .iter()
                    .copied()
                    .filter(|f| matches_rule(f, &rule.needs) && meets_min(f, rule.min_severity))
                    .collect();
                if primary.is_empty() {
                    continue;
                }
                let asset = rule.asset.as_deref().unwrap_or("developer");
                let id = format!("{}:{asset}", rule.kind.as_str());
                paths.push(assemble(
                    rule,
                    id,
                    asset.to_string(),
                    lang,
                    &primary,
                    &[],
                    &[],
                    false,
                ));
            }
            Kind::DockerApiToRoot => {
                let primary: Vec<&Finding> = active
                    .iter()
                    .copied()
                    .filter(|f| {
                        matches_rule(f, &rule.needs)
                            && meets_min(f, rule.min_severity)
                            && service_ok(f, rule.service.as_deref())
                    })
                    .collect();
                if primary.is_empty() {
                    continue;
                }
                for hostname in &host_targets {
                    let id = format!("{}:{hostname}", rule.kind.as_str());
                    paths.push(assemble(
                        rule,
                        id,
                        hostname.clone(),
                        lang,
                        &primary,
                        &[],
                        &[],
                        false,
                    ));
                }
            }
            Kind::ContributorToCiSecrets => {
                let primary: Vec<&Finding> = active
                    .iter()
                    .copied()
                    .filter(|f| matches_rule(f, &rule.needs) && meets_min(f, rule.min_severity))
                    .collect();
                if primary.is_empty() {
                    continue;
                }
                let asset = rule.asset.as_deref().unwrap_or("ci");
                let id = format!("{}:{asset}", rule.kind.as_str());
                paths.push(assemble(
                    rule,
                    id,
                    asset.to_string(),
                    lang,
                    &primary,
                    &[],
                    &[],
                    false,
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
/// The count is the number of failed Findings (that are not suppressed) and
/// Attack Paths carrying the Assumption. `setting` is present only when
/// `zwei.toml` can answer it today (`repo_visibility` or `runs_this_repo`).
/// Questions are sorted by count (highest first), then Assumption text.
pub fn questions(report: &Report, lang: Lang) -> Vec<Question> {
    let suppressed: HashSet<&str> = report
        .suppressed
        .iter()
        .map(|s| s.fingerprint.as_str())
        .collect();
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for finding in &report.findings {
        if finding.status != Status::Fail || suppressed.contains(finding.fingerprint.as_str()) {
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
