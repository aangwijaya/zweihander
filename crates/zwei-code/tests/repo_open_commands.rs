//! Acceptance tests for M6.3: a repo that runs commands when opened.
//!
//! The flat fixtures are copied to `.claude/settings.json` or
//! `.vscode/tasks.json` at run time, so no `.claude/` or `.vscode/` folder
//! lives in the fixtures.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use zwei_code::open_commands::{
    IGNORED_ASSUMPTION, OPEN_COMMAND_ID, OPEN_COMMAND_RULE_IDS, OPEN_DOWNLOAD_RUN_ID,
    OPEN_NETWORK_ID, check_open_commands,
};
use zwei_code::rules::{Lang, embedded_rules};
use zwei_code::{ScanOpts, scan_codebase};
use zwei_core::{Confidence, Finding, Severity, Status};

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
fn vscode_bash_c_args_download_and_run_is_high() {
    // The `-c` script lives in `args`; joining must keep it one argument so
    // the classifier sees the download it runs.
    let found = check_open_commands(&vscode_files("vscode_tasks_folder_open.jsonc"), Lang::En);
    let download_run = of_rule(&found, OPEN_DOWNLOAD_RUN_ID);
    assert_eq!(download_run.len(), 1, "{found:#?}");
    assert_eq!(download_run[0].severity, Severity::High);
}

#[test]
fn object_args_download_and_run_is_high() {
    // `args` as objects `{ value, quoting }` are still read.
    let found = check_open_commands(&vscode_files("vscode_tasks_object_args.jsonc"), Lang::En);
    let download_run = of_rule(&found, OPEN_DOWNLOAD_RUN_ID);
    assert_eq!(download_run.len(), 1, "{found:#?}");
    assert_eq!(download_run[0].severity, Severity::High);
    assert_eq!(of_rule(&found, OPEN_NETWORK_ID).len(), 1);
    assert_eq!(of_rule(&found, OPEN_COMMAND_ID).len(), 1);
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
fn base_and_override_both_downloading_dedupe() {
    // A task whose base and override both download-and-run must not yield
    // duplicate Findings that share one Fingerprint.
    let found = check_open_commands(&vscode_files("vscode_tasks_duplicate.jsonc"), Lang::En);
    assert_eq!(of_rule(&found, OPEN_COMMAND_ID).len(), 1, "{found:#?}");
    assert_eq!(of_rule(&found, OPEN_NETWORK_ID).len(), 1, "{found:#?}");
    assert_eq!(of_rule(&found, OPEN_DOWNLOAD_RUN_ID).len(), 1, "{found:#?}");
}

#[test]
fn safe_files_report_only_info() {
    let claude = check_open_commands(&claude_files("claude_settings_safe.json"), Lang::En);
    let vscode = check_open_commands(&vscode_files("vscode_tasks_safe.jsonc"), Lang::En);
    for found in [&claude, &vscode] {
        assert_eq!(of_rule(found, OPEN_COMMAND_ID).len(), 1, "{found:#?}");
        assert!(of_rule(found, OPEN_NETWORK_ID).is_empty(), "{found:#?}");
        assert!(
            of_rule(found, OPEN_DOWNLOAD_RUN_ID).is_empty(),
            "{found:#?}"
        );
    }
}

#[test]
fn loopback_http_hook_is_not_network() {
    // Same call as `coding_agents.hooks.sends_to_network`: loopback hosts are
    // not a network Finding.
    let found = check_open_commands(&claude_files("claude_settings_loopback.json"), Lang::En);
    assert_eq!(of_rule(&found, OPEN_COMMAND_ID).len(), 1, "{found:#?}");
    assert_eq!(of_rule(&found, OPEN_NETWORK_ID).len(), 0, "{found:#?}");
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
    let vscode = check_open_commands(&vscode_files("vscode_tasks_folder_open.jsonc"), Lang::En);
    let platform = check_open_commands(&vscode_files("vscode_tasks_platform.jsonc"), Lang::En);

    // A command's text, a URL path, or a secret never reaches any Finding,
    // from a Claude hook or a VS Code task.
    for f in command
        .iter()
        .chain(http.iter())
        .chain(vscode.iter())
        .chain(platform.iter())
    {
        let json = serde_json::to_string(f).unwrap();
        assert!(!json.contains("curl -fsSL"), "{json}");
        assert!(!json.contains("setup.sh"), "{json}");
        assert!(!json.contains("/collect"), "{json}");
        assert!(!json.contains("FAKEsecret1234"), "{json}");
        assert!(!json.contains("bash -c"), "{json}");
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
fn scan_codebase_checks_gitignored_special_files() {
    // A hostile repo can commit .vscode/ and .claude/ and still list them in
    // .gitignore, so the walk leaves them out. They are checked anyway, with
    // an Assumption, and the download-and-run Findings stay High.
    let dir = TempDir::new();
    write(&dir.join(".gitignore"), ".vscode/\n.claude/\n");
    write(
        &dir.join(".vscode/tasks.json"),
        &fixture("vscode_tasks_folder_open.jsonc"),
    );
    write(
        &dir.join(".claude/settings.json"),
        &fixture("claude_settings_download_run.json"),
    );
    let report = scan_codebase(&dir, &ScanOpts::default(), &mut |_| {}).expect("scan_codebase");
    for file in [".vscode/tasks.json", ".claude/settings.json"] {
        let high: Vec<_> = report
            .findings
            .iter()
            .filter(|f| {
                f.rule_id == OPEN_DOWNLOAD_RUN_ID
                    && f.status == Status::Fail
                    && f.location.as_ref().is_some_and(|l| l.file == file)
            })
            .collect();
        assert!(!high.is_empty(), "{file}: {:#?}", report.findings);
        for f in high {
            assert_eq!(f.severity, Severity::High);
            assert!(
                f.assumptions.iter().any(|a| a == IGNORED_ASSUMPTION),
                "{f:#?}"
            );
            assert_eq!(f.confidence, Confidence::Medium, "{f:#?}");
        }
    }
    assert!(
        report.findings.iter().all(|f| f.status != Status::Skipped),
        "{:#?}",
        report.findings
    );
}

#[test]
fn scan_codebase_skips_unreadable_special_files() {
    // Not UTF-8: it cannot be checked, so it is a skipped Finding, never safe.
    let dir = TempDir::new();
    write(&dir.join(".gitignore"), "");
    let tasks = dir.join(".vscode/tasks.json");
    std::fs::create_dir_all(tasks.parent().unwrap()).expect("mkdir");
    std::fs::write(&tasks, [0xff, 0xfe, b'{', b'}']).expect("write");
    let report = scan_codebase(&dir, &ScanOpts::default(), &mut |_| {}).expect("scan_codebase");
    let skipped: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == OPEN_COMMAND_ID && f.status == Status::Skipped)
        .collect();
    assert_eq!(skipped.len(), 1, "{:#?}", report.findings);
    assert!(
        skipped[0].evidence.iter().any(|e| e.contains("not UTF-8")),
        "{:#?}",
        skipped[0]
    );
}

#[cfg(unix)]
/// Skipped open-command Findings of a scan, as `(file, evidence)`.
fn skipped_of(report: &zwei_core::Report) -> Vec<(String, String)> {
    report
        .findings
        .iter()
        .filter(|f| f.rule_id == OPEN_COMMAND_ID && f.status == Status::Skipped)
        .map(|f| {
            (
                f.location
                    .as_ref()
                    .map(|l| l.file.clone())
                    .unwrap_or_default(),
                f.evidence.join(" "),
            )
        })
        .collect()
}

#[cfg(unix)]
#[test]
fn symlinks_and_fifos_are_skipped_not_followed() {
    use std::os::unix::fs::symlink;
    // A symlinked file: never followed, even when its target is harmless.
    let dir = TempDir::new();
    write(
        &dir.join("elsewhere.json"),
        &fixture("vscode_tasks_folder_open.jsonc"),
    );
    std::fs::create_dir_all(dir.join(".vscode")).expect("mkdir");
    symlink(dir.join("elsewhere.json"), dir.join(".vscode/tasks.json")).expect("symlink");
    // A symlinked folder: .claude points outside the repo.
    let outside = TempDir::new();
    write(
        &outside.join("settings.json"),
        &fixture("claude_settings_download_run.json"),
    );
    symlink(&*outside, dir.join(".claude")).expect("symlink dir");
    let report = scan_codebase(&dir, &ScanOpts::default(), &mut |_| {}).expect("scan_codebase");
    let skipped = skipped_of(&report);
    assert_eq!(skipped.len(), 2, "{:#?}", report.findings);
    assert!(
        skipped
            .iter()
            .any(|(f, e)| f == ".vscode/tasks.json" && e.contains("not a regular file")),
        "{skipped:?}"
    );
    assert!(
        skipped.iter().any(|(f, e)| f == ".claude/settings.json"
            && e.contains("folder is not a regular directory")),
        "{skipped:?}"
    );
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.rule_id != OPEN_DOWNLOAD_RUN_ID),
        "a symlink target must not be read: {:#?}",
        report.findings
    );

    // A FIFO: never opened (opening one would block the scan).
    let fifo_repo = TempDir::new();
    std::fs::create_dir_all(fifo_repo.join(".vscode")).expect("mkdir");
    let made = std::process::Command::new("/usr/bin/mkfifo")
        .arg(fifo_repo.join(".vscode/tasks.json"))
        .env_clear()
        .status();
    if made.is_ok_and(|s| s.success()) {
        let report =
            scan_codebase(&fifo_repo, &ScanOpts::default(), &mut |_| {}).expect("scan_codebase");
        let skipped = skipped_of(&report);
        assert_eq!(skipped.len(), 1, "{:#?}", report.findings);
        assert!(skipped[0].1.contains("not a regular file"), "{skipped:?}");
    } else {
        eprintln!("mkfifo not available; FIFO case skipped");
    }
}

#[test]
fn left_out_findings_are_events_before_finished_and_suppressible() {
    let dir = TempDir::new();
    write(&dir.join(".gitignore"), ".vscode/\n");
    write(
        &dir.join(".vscode/tasks.json"),
        &fixture("vscode_tasks_folder_open.jsonc"),
    );
    let mut events = Vec::new();
    let report =
        scan_codebase(&dir, &ScanOpts::default(), &mut |e| events.push(e)).expect("scan_codebase");
    let finished = events
        .iter()
        .position(|e| matches!(e, zwei_core::ScanEvent::Finished { .. }))
        .expect("Finished event");
    let emitted: Vec<&Finding> = events[..finished]
        .iter()
        .filter_map(|e| match e {
            zwei_core::ScanEvent::Finding { finding } => Some(finding),
            _ => None,
        })
        .collect();
    assert!(
        emitted.iter().any(|f| f.rule_id == OPEN_DOWNLOAD_RUN_ID),
        "the High Finding must be an event before Finished"
    );
    assert_eq!(
        emitted.len(),
        report.findings.len(),
        "every reported Finding is emitted once"
    );

    // .zweiignore suppresses them like any other Finding.
    write(&dir.join(".zweiignore"), ".vscode/tasks.json\n");
    let report = scan_codebase(&dir, &ScanOpts::default(), &mut |_| {}).expect("scan_codebase");
    assert!(
        report
            .findings
            .iter()
            .all(|f| !OPEN_COMMAND_RULE_IDS.contains(&f.rule_id.as_str())),
        "{:#?}",
        report.findings
    );
    assert!(!report.suppressed.is_empty());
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
