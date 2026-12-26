//! Acceptance tests for M6.1: `zwei code . --fail-on high` passes on this
//! repository.
//!
//! Scans the workspace root (two levels above `CARGO_MANIFEST_DIR`) through
//! `zwei_code::scan_codebase`, the same public API the CLI uses, so the test
//! proves the acceptance criteria without the release binary.

use std::path::Path;

use zwei_code::{ScanOpts, scan_codebase};
use zwei_core::{Finding, Report, Severity, Status};

/// The repo root: `crates/zwei-tui` up to its parent's parent.
fn workspace_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("CARGO_MANIFEST_DIR has two parent levels")
}

fn scan() -> Report {
    scan_codebase(workspace_root(), &ScanOpts::default(), &mut |_| {})
        .expect("scan the workspace root")
}

/// A Finding whose location is under `crates/*/tests/`.
fn under_tests(f: &Finding) -> bool {
    f.location
        .as_ref()
        .is_some_and(|l| l.file.starts_with("crates/") && l.file.contains("/tests/"))
}

#[test]
fn no_fail_finding_is_high_or_critical() {
    let report = scan();
    let bad: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| {
            f.status == Status::Fail
                && (f.severity == Severity::High || f.severity == Severity::Critical)
        })
        .collect();
    assert!(
        bad.is_empty(),
        "High/Critical fail Findings must be absent: {bad:#?}"
    );
}

#[test]
fn repo_workflows_give_no_high_finding() {
    let report = scan();
    let bad: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| {
            f.rule_id.starts_with("supply_chain.")
                && f.status == Status::Fail
                && (f.severity == Severity::High || f.severity == Severity::Critical)
        })
        .collect();
    assert!(
        bad.is_empty(),
        "workflow High Findings must be absent from this repo: {bad:#?}"
    );
}

#[test]
fn no_fail_finding_from_gitignore_rules() {
    let report = scan();
    for rule in ["ai_leak.gitignore_env", "ai_leak.gitignore_agent_history"] {
        let hits: Vec<&Finding> = report
            .findings
            .iter()
            .filter(|f| f.status == Status::Fail && f.rule_id == rule)
            .collect();
        assert!(hits.is_empty(), "{rule} must not fail: {hits:#?}");
    }
}

#[test]
fn test_findings_are_suppressed_not_reported() {
    let report = scan();
    let leaked: Vec<&Finding> = report.findings.iter().filter(|f| under_tests(f)).collect();
    assert!(
        leaked.is_empty(),
        "Findings under crates/*/tests/ must be suppressed: {leaked:#?}"
    );
    assert!(
        !report.suppressed.is_empty(),
        "suppressed test Findings must be recorded"
    );
    assert!(
        report
            .suppressed
            .iter()
            .any(|s| s.source == ".zweiignore: crates/*/tests/**"),
        "the .zweiignore glob must be the source of the suppression: {:?}",
        report
            .suppressed
            .iter()
            .map(|s| &s.source)
            .collect::<Vec<_>>()
    );
}
