//! Acceptance tests for M3.2: `.gitignore` must exclude `.env*` and the
//! history files of Coding Agents.

use zwei_code::repo_checks::{GITIGNORE_RULE_IDS, check_gitignore};
use zwei_code::rules::{Lang, embedded_rules};
use zwei_code::{ScanOpts, scan_files};
use zwei_core::{Confidence, Finding, Target};

const ENV: &str = "ai_leak.gitignore_env";
const HISTORY: &str = "ai_leak.gitignore_agent_history";

fn fixture(name: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/repo_checks")
        .join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn gitignore(name: &str) -> Vec<(String, String)> {
    vec![(".gitignore".to_string(), fixture(name))]
}

fn ids(findings: &[Finding]) -> Vec<&str> {
    findings.iter().map(|f| f.rule_id.as_str()).collect()
}

fn scan(files: Vec<(String, String)>) -> zwei_core::Report {
    let target = Target::Codebase {
        path: ".".into(),
        git_commit: None,
        files_scanned: 0,
        coverage: zwei_core::Coverage::default(),
    };
    scan_files(files, target, None, &ScanOpts::default(), &mut |_| {}).unwrap()
}

#[test]
fn safe_gitignore_has_no_findings() {
    assert!(check_gitignore(&gitignore("safe.gitignore"), Lang::En).is_empty());
    let report = scan(gitignore("safe.gitignore"));
    assert!(
        report
            .findings
            .iter()
            .all(|f| !GITIGNORE_RULE_IDS.contains(&f.rule_id.as_str()))
    );
}

#[test]
fn missing_env_rule_fails() {
    let found = check_gitignore(&gitignore("no_env.gitignore"), Lang::En);
    assert_eq!(ids(&found), [ENV]);
    let f = &found[0];
    assert!(f.evidence.iter().any(|e| e.contains(".env")));
    assert_eq!(f.cwe, ["CWE-538"]);
    assert_eq!(f.assumptions, ["repo is public"]);
    // Exposure assumed, so confidence drops one level from high.
    assert_eq!(f.confidence, Confidence::Medium);
    let loc = f.location.as_ref().unwrap();
    assert_eq!((loc.file.as_str(), loc.line), (".gitignore", 1));
}

#[test]
fn missing_aider_rule_fails() {
    let found = check_gitignore(&gitignore("no_aider.gitignore"), Lang::En);
    assert_eq!(ids(&found), [HISTORY]);
    assert_eq!(found[0].confidence, Confidence::Medium);
    let ev = &found[0].evidence;
    assert!(ev.iter().any(|e| e.contains(".aider.chat.history.md")));
    assert!(ev.iter().any(|e| e.contains(".aider.input.history")));
    assert!(ev.iter().all(|e| !e.contains(".specstory")));
}

#[test]
fn missing_specstory_rule_fails() {
    let found = check_gitignore(&gitignore("no_specstory.gitignore"), Lang::En);
    assert_eq!(ids(&found), [HISTORY]);
    let ev = &found[0].evidence;
    assert!(ev.iter().any(|e| e.contains(".specstory/history")));
    assert!(ev.iter().all(|e| !e.contains(".aider")));
}

#[test]
fn negation_is_respected() {
    let found = check_gitignore(&gitignore("negated.gitignore"), Lang::En);
    assert_eq!(ids(&found), [ENV]);
    assert!(found[0].evidence.iter().any(|e| e.contains(".env.local")));
}

#[test]
fn missing_gitignore_fails_both_without_location() {
    let found = check_gitignore(&[("src/main.rs".into(), "fn main() {}".into())], Lang::En);
    let mut got = ids(&found);
    got.sort();
    assert_eq!(got, [HISTORY, ENV]);
    assert!(found.iter().all(|f| f.location.is_none()));
}

#[test]
fn subfolder_gitignore_does_not_count() {
    let files = vec![("sub/.gitignore".to_string(), fixture("safe.gitignore"))];
    assert_eq!(check_gitignore(&files, Lang::En).len(), 2);
}

#[test]
fn indonesian_text() {
    let en = check_gitignore(&[], Lang::En);
    let id = check_gitignore(&[], Lang::Id);
    assert_ne!(en[0].title, id[0].title);
    assert_ne!(en[0].remediation, id[0].remediation);
}

#[test]
fn inline_suppression_moves_finding() {
    let report = scan(gitignore("suppressed.gitignore"));
    assert!(report.findings.iter().all(|f| f.rule_id != ENV));
    assert!(report.suppressed.iter().any(|s| s.rule_id == ENV));
}

#[test]
fn inline_suppression_works_below_line_one() {
    let report = scan(gitignore("suppressed_later.gitignore"));
    assert!(report.findings.iter().all(|f| f.rule_id != ENV));
    assert!(report.suppressed.iter().any(|s| s.rule_id == ENV));
    // The other Rule is not suppressed by a marker for a different id.
    assert!(report.findings.iter().any(|f| f.rule_id == HISTORY));
}

#[test]
fn scan_files_reports_findings() {
    let report = scan(gitignore("no_env.gitignore"));
    assert!(report.findings.iter().any(|f| f.rule_id == ENV));
}

#[test]
fn ids_do_not_clash_with_toml_rules() {
    let rules = embedded_rules().unwrap();
    for id in GITIGNORE_RULE_IDS {
        assert!(rules.iter().all(|r| r.id != id));
    }
}
