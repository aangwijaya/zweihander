//! Acceptance tests for M7B.5: supply chain install Rules.

use std::path::{Path, PathBuf};

use zwei_code::rules::{Rule, embedded_rules};
use zwei_code::secrets::{Lang, scan_text};
use zwei_code::{ScanOpts, scan_files};
use zwei_core::{Category, Confidence, Exposure, Finding, Report, Severity, Target};

const INSTALL: &str = "supply_chain.install_can_change_versions";

fn fixture(name: &str) -> String {
    let path: PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "tests",
        "fixtures",
        "supply_chain",
        name,
    ]
    .iter()
    .collect();
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn rules() -> Vec<Rule> {
    embedded_rules().expect("embedded rules load")
}

fn scan(name: &str, path: &str) -> Vec<Finding> {
    scan_text(&rules(), path, &fixture(name), Lang::En)
}

fn count(findings: &[Finding], rule: &str) -> usize {
    findings.iter().filter(|f| f.rule_id == rule).count()
}

#[track_caller]
fn assert_fires(rule: &str, name: &str, path: &str) {
    let findings = scan(name, path);
    assert!(
        count(&findings, rule) > 0,
        "{name} at {path} must produce `{rule}`: {findings:#?}"
    );
}

#[track_caller]
fn assert_clean(rule: &str, name: &str, path: &str) {
    let findings = scan(name, path);
    assert_eq!(
        count(&findings, rule),
        0,
        "{name} at {path} must not produce `{rule}`: {findings:#?}"
    );
}

#[test]
fn supply_chain_rules_have_expected_metadata() {
    let rules = rules();
    let rule = rules
        .iter()
        .find(|rule| rule.id == INSTALL)
        .unwrap_or_else(|| panic!("missing embedded rule `{INSTALL}`"));
    assert_eq!(rule.category, Category::SupplyChain);
    assert_eq!(rule.severity, Severity::Low);
    assert_eq!(rule.confidence, Confidence::Medium);
    assert_eq!(rule.exposure, Exposure::Repo);
    assert_eq!(rule.cwe, vec!["CWE-829"]);
    assert_eq!(rule.allow.len(), 1);
    assert!(rule.source.is_some());
    assert!(!rule.message.en.is_empty() && !rule.message.id.is_empty());
    assert!(!rule.remediation.en.is_empty() && !rule.remediation.id.is_empty());
    let description = rule.description.as_ref().expect("description");
    assert!(!description.en.is_empty() && !description.id.is_empty());
}

#[test]
fn install_can_change_versions_fires_on_ci_and_dockerfile() {
    for (name, path) in [
        (
            "install_can_change_versions/Dockerfile.npm-install",
            "Dockerfile",
        ),
        (
            "install_can_change_versions/Dockerfile.npm-i",
            "Dockerfile.dev",
        ),
        (
            "install_can_change_versions/Dockerfile.yarn-install",
            "app.Dockerfile",
        ),
        (
            "install_can_change_versions/Dockerfile.npm-install-flags",
            "Dockerfile",
        ),
        // npm ignores the flag, so the versions can still change.
        (
            "install_can_change_versions/Dockerfile.npm-frozen",
            "Dockerfile",
        ),
        (
            "install_can_change_versions/Dockerfile.yarn-bare",
            "Dockerfile",
        ),
        (
            "install_can_change_versions/Dockerfile.after-and",
            "Dockerfile",
        ),
        (
            "install_can_change_versions/Dockerfile.mount-cache",
            "Dockerfile",
        ),
        (
            "install_can_change_versions/ci.yml",
            ".github/workflows/ci.yml",
        ),
        (
            "install_can_change_versions/gitlab-ci.yml",
            ".gitlab-ci.yml",
        ),
    ] {
        assert_fires(INSTALL, name, path);
    }
}

#[test]
fn install_can_change_versions_ignores_safe_forms() {
    for (name, path) in [
        (
            "install_can_change_versions/Dockerfile.npm-ci",
            "Dockerfile",
        ),
        (
            "install_can_change_versions/Dockerfile.npm-global",
            "Dockerfile",
        ),
        (
            "install_can_change_versions/Dockerfile.npm-versioned",
            "Dockerfile",
        ),
        (
            "install_can_change_versions/Dockerfile.not-an-install",
            "Dockerfile",
        ),
        (
            "install_can_change_versions/setup_node_cache.yml",
            ".github/workflows/ci.yml",
        ),
        (
            "install_can_change_versions/Dockerfile.yarn-immutable",
            "Dockerfile",
        ),
    ] {
        assert_clean(INSTALL, name, path);
    }
}

#[test]
fn install_can_change_versions_respects_the_workflow_globs() {
    assert_fires(
        INSTALL,
        "install_can_change_versions/ci.yml",
        ".github/workflows/deploy.yaml",
    );
    assert_clean(INSTALL, "install_can_change_versions/ci.yml", "docs/ci.yml");
    assert_clean(
        INSTALL,
        "install_can_change_versions/gitlab-ci.yml",
        "docs/gitlab-ci.yml",
    );
}

fn scan_report(files: &[(String, String)]) -> Report {
    let target = Target::Codebase {
        path: ".".into(),
        git_commit: None,
        files_scanned: 0,
        coverage: zwei_core::Coverage::default(),
    };
    scan_files(
        files.to_vec(),
        target,
        None,
        &ScanOpts::default(),
        &mut |_| {},
    )
    .expect("scan_files")
}

fn fixture_files(dir: &Path, base: &Path, out: &mut Vec<(String, String)>) {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("read {}: {e}", dir.display()))
        .map(|entry| entry.expect("fixture entry").path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            fixture_files(&path, base, out);
        } else {
            let rel = path
                .strip_prefix(base)
                .expect("under fixture root")
                .to_string_lossy()
                .replace('\\', "/");
            let text = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
            out.push((rel, text));
        }
    }
}

/// Every supply chain fixture gives the same Findings with LF and CRLF line
/// endings.
#[test]
fn crlf_gives_the_same_result_as_lf() {
    let base: PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "tests",
        "fixtures",
        "supply_chain",
    ]
    .iter()
    .collect();
    let mut files = Vec::new();
    fixture_files(&base, &base, &mut files);
    assert!(!files.is_empty(), "no supply_chain fixtures");

    let lf_files: Vec<(String, String)> = files
        .iter()
        .map(|(path, text)| (path.clone(), text.replace("\r\n", "\n")))
        .collect();
    let crlf_files: Vec<(String, String)> = lf_files
        .iter()
        .map(|(path, text)| (path.clone(), text.replace('\n', "\r\n")))
        .collect();

    let lf = scan_report(&lf_files);
    let crlf = scan_report(&crlf_files);
    assert!(lf.findings.iter().any(|f| f.rule_id == INSTALL));
    assert_eq!(lf.findings, crlf.findings, "Findings differ");
    assert_eq!(lf.suppressed, crlf.suppressed, "Suppressions differ");
}
