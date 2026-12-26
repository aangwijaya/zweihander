//! Acceptance tests for M3.2 and M7B.1: `.gitignore` must exclude `.env*`
//! and the history files of Coding Agents, only at the root of a git repo,
//! and the history Rule is Info unless the repo has an aider or SpecStory
//! trace.

use zwei_code::repo_checks::{GITIGNORE_RULE_IDS, check_gitignore};
use zwei_code::rules::{Lang, embedded_rules};
use zwei_code::{ScanOpts, scan_files};
use zwei_core::{Confidence, Finding, Severity, Status, Target};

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

fn with_trace(mut files: Vec<(String, String)>, path: &str, name: &str) -> Vec<(String, String)> {
    files.push((path.to_string(), fixture(name)));
    files
}

fn git_root(files: &mut Vec<(String, String)>) {
    files.push((
        ".git".to_string(),
        "gitdir: /nowhere/.git/worktrees/x\n".to_string(),
    ));
}

fn ids(findings: &[Finding]) -> Vec<&str> {
    findings.iter().map(|f| f.rule_id.as_str()).collect()
}

fn of_rule<'a>(findings: &'a [Finding], id: &str) -> Vec<&'a Finding> {
    findings.iter().filter(|f| f.rule_id == id).collect()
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
fn missing_aider_without_trace_is_info() {
    let found = check_gitignore(&gitignore("no_aider.gitignore"), Lang::En);
    assert_eq!(ids(&found), [HISTORY]);
    let f = &found[0];
    assert_eq!(f.status, Status::Info);
    assert_eq!(f.severity, Severity::Medium);
    assert_eq!(f.confidence, Confidence::Medium);
    let ev = &f.evidence;
    assert!(ev.iter().any(|e| e.contains(".aider.chat.history.md")));
    assert!(ev.iter().any(|e| e.contains(".aider.input.history")));
    assert!(ev.iter().all(|e| !e.contains(".specstory")));
}

#[test]
fn missing_specstory_without_trace_is_info() {
    let found = check_gitignore(&gitignore("no_specstory.gitignore"), Lang::En);
    assert_eq!(ids(&found), [HISTORY]);
    let f = &found[0];
    assert_eq!(f.status, Status::Info);
    assert_eq!(f.severity, Severity::Medium);
    let ev = &f.evidence;
    assert!(ev.iter().any(|e| e.contains(".specstory/history")));
    assert!(ev.iter().all(|e| !e.contains(".aider")));
}

#[test]
fn aider_trace_turns_history_fail_without_changing_fingerprint() {
    let info = check_gitignore(&gitignore("no_aider.gitignore"), Lang::En);
    let info = of_rule(&info, HISTORY)[0].clone();
    let traced = with_trace(
        gitignore("no_aider.gitignore"),
        ".aider.conf.yml",
        "trace_aider.conf.yml",
    );
    let found = check_gitignore(&traced, Lang::En);
    assert_eq!(ids(&found), [HISTORY]);
    let f = &found[0];
    assert_eq!(f.status, Status::Fail);
    assert_eq!(f.severity, Severity::Medium);
    assert_eq!(f.confidence, Confidence::Medium);
    assert_eq!(f.fingerprint, info.fingerprint);
}

#[test]
fn specstory_trace_turns_history_fail_without_changing_fingerprint() {
    let info = check_gitignore(&gitignore("no_specstory.gitignore"), Lang::En);
    let info = of_rule(&info, HISTORY)[0].clone();
    let traced = with_trace(
        gitignore("no_specstory.gitignore"),
        ".specstory/x.md",
        "trace_specstory.md",
    );
    let found = check_gitignore(&traced, Lang::En);
    assert_eq!(ids(&found), [HISTORY]);
    let f = &found[0];
    assert_eq!(f.status, Status::Fail);
    assert_eq!(f.severity, Severity::Medium);
    assert_eq!(f.fingerprint, info.fingerprint);
}

#[test]
fn trace_must_be_in_the_root() {
    let files = with_trace(
        gitignore("no_history.gitignore"),
        "sub/.aider.conf.yml",
        "trace_aider.conf.yml",
    );
    let found = check_gitignore(&files, Lang::En);
    assert_eq!(ids(&found), [HISTORY]);
    assert_eq!(found[0].status, Status::Info);
}

#[test]
fn specstory_trace_requires_the_slash() {
    let files = with_trace(
        gitignore("no_history.gitignore"),
        ".specstory-note",
        "trace_specstory.md",
    );
    let found = check_gitignore(&files, Lang::En);
    assert_eq!(ids(&found), [HISTORY]);
    assert_eq!(found[0].status, Status::Info);
}

#[test]
fn negation_is_respected() {
    let found = check_gitignore(&gitignore("negated.gitignore"), Lang::En);
    assert_eq!(ids(&found), [ENV]);
    assert!(found[0].evidence.iter().any(|e| e.contains(".env.local")));
}

#[test]
fn missing_gitignore_at_git_root_fails_env_and_info_history_without_location() {
    let mut files = vec![("src/main.rs".into(), "fn main() {}".into())];
    git_root(&mut files);
    let found = check_gitignore(&files, Lang::En);
    assert_eq!(ids(&found), [ENV, HISTORY]);
    assert_eq!(found[0].status, Status::Fail);
    assert_eq!(found[1].status, Status::Info);
    assert!(found.iter().all(|f| f.location.is_none()));
}

#[test]
fn dot_git_dir_in_input_marks_the_root_as_a_repo() {
    let files = vec![(".git/HEAD".into(), "ref: refs/heads/main\n".into())];
    let found = check_gitignore(&files, Lang::En);
    assert_eq!(ids(&found), [ENV, HISTORY]);
}

#[test]
fn no_git_or_root_gitignore_has_no_findings() {
    let found = check_gitignore(&[("src/main.rs".into(), "fn main() {}".into())], Lang::En);
    assert!(found.is_empty(), "{found:#?}");
    let report = scan(vec![("src/main.rs".into(), "fn main() {}".into())]);
    assert!(
        report
            .findings
            .iter()
            .all(|f| !GITIGNORE_RULE_IDS.contains(&f.rule_id.as_str()))
    );
}

#[test]
fn dot_git_below_the_root_does_not_mark_the_root_as_a_repo() {
    let files = vec![("sub/.git".into(), "gitdir: ../.git/modules/sub\n".into())];
    assert!(check_gitignore(&files, Lang::En).is_empty());
}

#[test]
fn root_gitignore_counts_as_a_repo_for_web_input() {
    let found = check_gitignore(&gitignore("empty.gitignore"), Lang::En);
    assert_eq!(ids(&found), [ENV, HISTORY]);
    assert_eq!(found[0].status, Status::Fail);
    assert_eq!(found[1].status, Status::Info);
}

#[test]
fn subfolder_gitignore_does_not_count() {
    let mut files = vec![("sub/.gitignore".to_string(), fixture("safe.gitignore"))];
    git_root(&mut files);
    let found = check_gitignore(&files, Lang::En);
    assert_eq!(ids(&found), [ENV, HISTORY]);
    assert!(found.iter().all(|f| f.location.is_none()));
}

#[test]
fn indonesian_text() {
    let files = gitignore("no_env.gitignore");
    let en = check_gitignore(&files, Lang::En);
    let id = check_gitignore(&files, Lang::Id);
    assert_eq!(en.len(), 1);
    assert_eq!(id.len(), 1);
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
    let history = report
        .findings
        .iter()
        .find(|f| f.rule_id == HISTORY)
        .unwrap_or_else(|| panic!("history Finding missing: {:#?}", report.findings));
    assert_eq!(history.status, Status::Info);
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
