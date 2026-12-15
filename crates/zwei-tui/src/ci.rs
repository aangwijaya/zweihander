//! CI behaviour: `--baseline` and `--fail-on`.

use std::collections::HashSet;

use zwei_core::{Report, Severity, Status};

/// Drop Findings of `report` that are in `baseline`; returns how many.
///
/// A Finding is known when it has status `fail` here and its Fingerprint also
/// has status `fail` in `baseline`. A Finding that passed in `baseline` stays.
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
    before - report.findings.len()
}

/// True when `report` has a failed Finding at or above `threshold`.
pub fn fails(report: &Report, threshold: Severity) -> bool {
    report
        .findings
        .iter()
        .any(|f| f.status == Status::Fail && f.severity >= threshold)
}
