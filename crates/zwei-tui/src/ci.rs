//! CI behaviour: `--baseline` and `--fail-on`.

use std::collections::HashSet;

use zwei_core::{Report, Severity, Status};

/// Drop Findings of `report` that are in `baseline`; returns how many.
///
/// A Finding is known when it has status `fail` here and its Fingerprint also
/// has status `fail` in `baseline`. A Finding that passed in `baseline` stays.
///
/// The number is recorded in [`Report::baseline_hidden`], also when it is 0,
/// and added to what an earlier baseline already hid from a saved Report.
pub fn apply_baseline(report: &mut Report, baseline: &Report) -> usize {
    let known: HashSet<&str> = baseline
        .findings
        .iter()
        .filter(|f| f.status == Status::Fail)
        .map(|f| f.fingerprint.as_str())
        .collect();
    let before = report.findings.len();
    report
        .findings
        .retain(|f| !(f.status == Status::Fail && known.contains(f.fingerprint.as_str())));
    let hidden = before - report.findings.len();
    let remaining: HashSet<String> = report
        .findings
        .iter()
        .filter(|f| f.status == Status::Fail)
        .map(|f| f.fingerprint.clone())
        .collect();
    report.attack_paths.retain(|path| {
        path.steps
            .iter()
            .flat_map(|step| step.fingerprints.iter())
            .any(|fingerprint| remaining.contains(fingerprint))
    });
    *report.baseline_hidden.get_or_insert(0) += hidden;
    hidden
}

/// True when `report` has a failed Finding at or above `threshold`.
pub fn fails(report: &Report, threshold: Severity) -> bool {
    report
        .findings
        .iter()
        .any(|f| f.status == Status::Fail && f.severity >= threshold)
}
