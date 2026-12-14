//! Acceptance tests for M6.3: a repo that runs commands when opened.
//!
//! The flat fixtures are copied to `.claude/settings.json` or
//! `.vscode/tasks.json` at run time, so no `.claude/` or `.vscode/` folder
//! lives in the fixtures.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use zwei_code::open_commands::{
    OPEN_COMMAND_ID, OPEN_COMMAND_RULE_IDS, OPEN_DOWNLOAD_RUN_ID, OPEN_NETWORK_ID,
    check_open_commands,
};
use zwei_code::rules::{Lang, embedded_rules};
use zwei_code::{ScanOpts, scan_codebase};
use zwei_core::{Finding, Severity, Status};

fn fixture(name: &str) -> String {
    let path: PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "tests",
        "fixtures",
        "repo_open_commands",
        name,
    ]
    .iter()
    .collect();
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn claude_files(name: &str) -> Vec<(String, String)> {
    vec![(".claude/settings.json".to_string(), fixture(name))]
}

fn vscode_files(name: &str) -> Vec<(String, String)> {
    vec![(".vscode/tasks.json".to_string(), fixture(name))]
}

fn of_rule<'a>(findings: &'a [Finding], id: &str) -> Vec<&'a Finding> {
    findings.iter().filter(|f| f.rule_id == id).collect()
}

#[test]
fn claude_download_run_gives_info_medium_and_high() {
    let found = check_open_commands(&claude_files("claude_settings_download_run.json"), Lang::En);

    let info = of_rule(&found, OPEN_COMMAND_ID);
    let network = of_rule(&found, OPEN_NETWORK_ID);
    let download_run = of_rule(&found, OPEN_DOWNLOAD_RUN_ID);
    assert_eq!((info.len(), network.len(), download_run.len()), (1, 1, 1));

    assert_eq!(info[0].severity, Severity::Info);
    assert_eq!(info[0].status, Status::Info);
    assert_eq!(info[0].cwe, vec!["CWE-829"]);
    assert_eq!(info[0].evidence, vec!["SessionStart #1"]);
    assert_eq!(
        info[0].location.as_ref().unwrap().file,
        ".claude/settings.json"
    );

    assert_eq!(network[0].severity, Severity::Medium);
    assert_eq!(network[0].status, Status::Fail);
    assert_eq!(network[0].cwe, vec!["CWE-829"]);

    assert_eq!(download_run[0].severity, Severity::High);
    assert_eq!(download_run[0].status, Status::Fail);
    assert_eq!(download_run[0].cwe, vec!["CWE-506"]);
}

#[test]
fn vscode_jsonc_parses_and_ignores_default_and_absent_run_on() {
    let found = check_open_commands(&vscode_files("vscode_tasks_folder_open.jsonc"), Lang::En);

    assert_eq!(of_rule(&found, OPEN_COMMAND_ID).len(), 1, "{found:#?}");
    assert_eq!(of_rule(&found, OPEN_NETWORK_ID).len(), 1, "{found:#?}");
    assert_eq!(of_rule(&found, OPEN_DOWNLOAD_RUN_ID).len(), 1, "{found:#?}");

    let info = of_rule(&found, OPEN_COMMAND_ID)[0];
    assert_eq!(info.evidence, vec![r#"task "setup""#]);
    assert_eq!(info.location.as_ref().unwrap().file, ".vscode/tasks.json");
}

#[test]
fn platform_override_download_run_is_high() {
    let found = check_open_commands(&vscode_files("vscode_tasks_platform.jsonc"), Lang::En);

    let download_run = of_rule(&found, OPEN_DOWNLOAD_RUN_ID);
    assert_eq!(download_run.len(), 1, "{found:#?}");
    assert_eq!(download_run[0].severity, Severity::High);
    // The base command is safe; only the linux override downloads and runs.
    assert_eq!(of_rule(&found, OPEN_NETWORK_ID).len(), 1);
    assert_eq!(of_rule(&found, OPEN_COMMAND_ID).len(), 1);
}

#[test]
fn broken_json_gives_a_skipped_finding() {
    let found = check_open_commands(&claude_files("claude_settings_broken.json"), Lang::En);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert_eq!(found[0].status, Status::Skipped);
    assert_eq!(found[0].rule_id, OPEN_COMMAND_ID);
    assert!(found[0].evidence.iter().any(|e| e.contains("invalid JSON")));
}

#[test]
fn evidence_never_carries_command_text_or_a_url_path() {
    let command = check_open_commands(&claude_files("claude_settings_download_run.json"), Lang::En);
    let http = check_open_commands(&claude_files("claude_settings_http.json"), Lang::En);

    for f in command.iter().chain(http.iter()) {
        let json = serde_json::to_string(f).unwrap();
        // The command text and any URL path or secret never appear.
        assert!(!json.contains("curl -fsSL"), "{json}");
        assert!(!json.contains("setup.sh"), "{json}");
        assert!(!json.contains("/collect"), "{json}");
        assert!(!json.contains("FAKEsecret1234"), "{json}");
    }

    // The http hook reports only its host, not the URL.
    let network = of_rule(&http, OPEN_NETWORK_ID);
    assert_eq!(network.len(), 1);
    assert_eq!(network[0].evidence[0], "PreToolUse #1");
    assert_eq!(network[0].evidence[1], "host evil.example.com");
    assert_eq!(network[0].evidence.len(), 2);
}

#[test]
fn subfolder_files_are_ignored() {
    for path in [
        "sub/.vscode/tasks.json",
        "sub/.claude/settings.json",
        "src/.vscode/tasks.json",
    ] {
        let files = vec![(path.to_string(), fixture("vscode_tasks_folder_open.jsonc"))];
        assert!(
            check_open_commands(&files, Lang::En).is_empty(),
            "{path} should not count"
        );
    }
}

#[test]
fn scan_codebase_reports_open_commands() {
    let dir = TempDir::new();
    write(
        &dir.join(".claude/settings.json"),
        &fixture("claude_settings_download_run.json"),
    );
    write(
        &dir.join(".vscode/tasks.json"),
        &fixture("vscode_tasks_folder_open.jsonc"),
    );
    let report = scan_codebase(&dir, &ScanOpts::default(), &mut |_| {}).expect("scan_codebase");
    for id in [OPEN_COMMAND_ID, OPEN_NETWORK_ID, OPEN_DOWNLOAD_RUN_ID] {
        assert!(
            report.findings.iter().any(|f| f.rule_id == id),
            "missing {id}"
        );
    }
}

#[test]
fn ids_do_not_clash_with_toml_rules() {
    let rules = embedded_rules().unwrap();
    for id in OPEN_COMMAND_RULE_IDS {
        assert!(rules.iter().all(|r| r.id != id));
    }
}

// ---- temp repo helper ----

struct TempDir(PathBuf);

impl std::ops::Deref for TempDir {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl TempDir {
    fn new() -> TempDir {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "zwei-open-commands-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        TempDir(dir)
    }

    fn join(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

fn write(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("mkdir");
    }
    std::fs::write(path, content).expect("write");
}
