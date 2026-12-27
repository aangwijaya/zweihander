//! What every output of a Report shows about its Attack Paths: the supporting
//! Findings and the "Questions for the owner".

use std::collections::{BTreeMap, BTreeSet};

use crate::{AttackPath, Finding, Lang, Report, Status};

/// The Assumption of a Finding in a repo whose visibility is not known.
pub const REPO_IS_PUBLIC: &str = "repo is public";
/// The Assumption of a repo-host Attack Path when `runs_this_repo` is unset.
pub const RUNS_THIS_REPO: &str = "this repo runs on this host";

/// Attack Paths a text or Markdown Report shows in full.
pub const SHOWN_PATHS: usize = 5;
/// Supporting Findings shown for one step.
pub const SHOWN_FINDINGS: usize = 5;

/// The failed Finding behind `fingerprint` in a step of `path`; `None` when a
/// baseline removed it.
///
/// Findings can share a Fingerprint (one password for two databases in one
/// file), so the one about the service of the path comes first.
pub fn supporting<'a>(
    report: &'a Report,
    path: &AttackPath,
    fingerprint: &str,
) -> Option<&'a Finding> {
    let mut same = report
        .findings
        .iter()
        .filter(|f| f.status == Status::Fail && f.fingerprint == fingerprint);
    let first = same.clone().next();
    same.find(|f| f.service.as_deref() == Some(path.target_asset.as_str()))
        .or(first)
}

/// Where a Finding without a [`crate::Location`] is: the first part of its
/// evidence, such as `tcp 0.0.0.0:5432 (PostgreSQL): …`.
pub fn evidence_place(finding: &Finding) -> Option<&str> {
    let line = finding.evidence.first()?;
    let place = line.split("; ").next().unwrap_or(line).trim();
    (!place.is_empty()).then_some(place)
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
        REPO_IS_PUBLIC => Some("repo_visibility"),
        RUNS_THIS_REPO => Some("runs_this_repo"),
        _ => None,
    }
}

fn question_text(assumption: &str, lang: Lang) -> String {
    match (assumption, lang) {
        (REPO_IS_PUBLIC, Lang::En) => "Is the repository public?".into(),
        (REPO_IS_PUBLIC, Lang::Id) => "Apakah repo ini publik?".into(),
        (RUNS_THIS_REPO, Lang::En) => "Does this repo run on this host?".into(),
        (RUNS_THIS_REPO, Lang::Id) => "Apakah repo ini berjalan di host ini?".into(),
        (other, Lang::En) => format!("Is this assumption correct: {other}?"),
        (other, Lang::Id) => format!("Apakah asumsi ini benar: {other}?"),
    }
}

/// Every distinct Assumption of failed Findings and Attack Paths, once.
///
/// The count is the number of failed Findings and Attack Paths carrying the
/// Assumption. `setting` is present only when `zwei.toml` can answer it today
/// (`repo_visibility` or `runs_this_repo`).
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
