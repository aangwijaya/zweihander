//! Acceptance tests for M2.9: `zwei code <PATH> --format text|json` with
//! `[context]` from `zwei.toml`, `--lang`, `-o`, and `--rules`.
//!
//! The binary is run through `env!("CARGO_BIN_EXE_zwei")` against the fixture
//! repo `fixtures/code_repo/`, which holds a fake AWS access key (`FAKE`
//! inside, not ending in `EXAMPLE`, which the AWS Rule allowlists). Tests that
//! need a `zwei.toml` copy the fixture into a unique directory under
//! `std::env::temp_dir()`.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use zwei_core::{Confidence, Exposure, Finding, Report};

/// The full fake AWS access key the fixture must never leak, read from the
/// fixture so the test file itself carries no secret-shaped value.
fn aws_secret() -> String {
    std::fs::read_to_string(code_repo().join("app.js"))
        .expect("read app.js")
        .trim()
        .to_string()
}

fn fixtures() -> PathBuf {
    [env!("CARGO_MANIFEST_DIR"), "tests", "fixtures"]
        .iter()
        .collect()
}

fn code_repo() -> PathBuf {
    fixtures().join("code_repo")
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_zwei"))
        .args(args)
        .output()
        .expect("failed to run zwei")
}

fn stdout(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).expect("stdout is not utf-8")
}

/// Runs `zwei code …` and parses the JSON stdout as a [`Report`], asserting
/// exit code 0 first.
fn scan_json(args: &[&str]) -> Report {
    let out = run(args);
    assert_eq!(
        out.status.code(),
        Some(0),
        "expected exit 0, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("stdout is not a Report")
}

fn finding<'a>(report: &'a Report, rule_id: &str) -> &'a Finding {
    report
        .findings
        .iter()
        .find(|f| f.rule_id == rule_id)
        .unwrap_or_else(|| panic!("no finding `{rule_id}` in report: {report:#?}"))
}

/// A fresh, unique directory under the system temp dir, removed on drop.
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

fn temp_dir(name: &str) -> TempDir {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "zwei-cli-{}-{name}-{nanos}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    TempDir(dir)
}

/// Copies the `code_repo/` fixture files into `dir`, so a test can add its own
/// `zwei.toml` without mutating the fixture.
fn copy_code_repo(dir: &Path) {
    for entry in std::fs::read_dir(code_repo()).expect("read code_repo") {
        let entry = entry.expect("entry");
        if entry.file_type().expect("file type").is_file() {
            std::fs::copy(entry.path(), dir.join(entry.file_name())).expect("copy");
        }
    }
}

fn to_str(path: &Path) -> &str {
    path.to_str().expect("non-utf-8 path")
}

#[test]
fn json_format_round_trips_and_contains_aws_finding() {
    let report = scan_json(&["code", to_str(&code_repo()), "--format", "json"]);

    let json = serde_json::to_string(&report).expect("serialize");
    let back: Report = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(back, report);

    let aws = finding(&report, "secrets.aws_access_token");
    assert_eq!(aws.status, zwei_core::Status::Fail);
}

#[test]
fn stdout_text_and_json_never_leak_the_secret() {
    for format in ["text", "json"] {
        let out = run(&["code", to_str(&code_repo()), "--format", format]);
        assert_eq!(out.status.code(), Some(0), "{format}: {out:?}");
        let stdout = stdout(&out);
        assert!(
            !stdout.contains(&aws_secret()),
            "{format} output leaks the full secret: {stdout}"
        );
    }
}

#[test]
fn text_format_shows_masked_evidence_and_summary() {
    let out = run(&["code", to_str(&code_repo()), "--format", "text"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let stdout = stdout(&out);

    assert!(stdout.contains("secrets.aws_access_token"), "{stdout}");
    assert!(stdout.contains("AKIA…(20)"), "evidence is masked: {stdout}");
    assert!(
        stdout.contains("secrets.aws_access_token app.js:1 AKIA…(20)"),
        "the path appears once, next to the mask: {stdout}"
    );
    assert!(
        !stdout.contains("app.js:1 app.js:1"),
        "the path must not be doubled: {stdout}"
    );
    assert!(stdout.contains("fail: 1"), "one failed finding: {stdout}");
    assert!(stdout.contains("suppressed: 0"), "{stdout}");
    assert!(!stdout.contains(&aws_secret()), "{stdout}");
}

#[test]
fn context_without_zwei_toml_is_internet_with_assumption() {
    let report = scan_json(&["code", to_str(&code_repo()), "--format", "json"]);
    let aws = finding(&report, "secrets.aws_access_token");

    assert_eq!(aws.exposure, Exposure::Internet);
    assert!(aws.assumptions.iter().any(|a| a == "repo is public"));
    assert_eq!(aws.confidence, Confidence::Medium);
    assert!(report.applied_context.is_empty());
}

#[test]
fn context_private_corrects_exposure_and_records_applied_context() {
    let dir = temp_dir("private");
    copy_code_repo(&dir);
    std::fs::write(
        dir.join("zwei.toml"),
        "[context]\nrepo_visibility = \"private\"\n",
    )
    .expect("write zwei.toml");

    let report = scan_json(&["code", to_str(&dir), "--format", "json"]);
    let aws = finding(&report, "secrets.aws_access_token");

    assert_eq!(aws.exposure, Exposure::Repo);
    assert!(!aws.assumptions.iter().any(|a| a == "repo is public"));
    assert_eq!(aws.confidence, Confidence::High);
    assert_eq!(
        report.applied_context,
        vec!["repo_visibility = private (zwei.toml)".to_string()]
    );
}

#[test]
fn context_invalid_visibility_exits_two() {
    let dir = temp_dir("invalid");
    copy_code_repo(&dir);
    std::fs::write(
        dir.join("zwei.toml"),
        "[context]\nrepo_visibility = \"bogus\"\n",
    )
    .expect("write zwei.toml");

    let out = run(&["code", to_str(&dir), "--format", "json"]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("bogus"),
        "stderr names the invalid value: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn context_invalid_runs_this_repo_exits_two() {
    let dir = temp_dir("invalid-host");
    copy_code_repo(&dir);
    let long = "h".repeat(129);
    let many: String = (0..17)
        .map(|i| format!("[context.host.h{i}]\nruns_this_repo = true\n"))
        .collect();
    for text in [
        "[context.host.web]\nruns_this_repo = \"yes\"\n".to_string(),
        format!("[context.host.{long}]\nruns_this_repo = true\n"),
        many,
    ] {
        std::fs::write(dir.join("zwei.toml"), &text).expect("write zwei.toml");
        let out = run(&["code", to_str(&dir), "--format", "json"]);
        assert_eq!(out.status.code(), Some(2), "{text}: {out:?}");
    }
}

#[test]
fn lang_id_uses_indonesian_rule_text() {
    let report = scan_json(&[
        "code",
        to_str(&code_repo()),
        "--format",
        "json",
        "--lang",
        "id",
    ]);
    let aws = finding(&report, "secrets.aws_access_token");
    assert_eq!(aws.title, "Access key ID AWS tertulis langsung di kode");
}

#[test]
fn output_flag_writes_the_report_file() {
    let dir = temp_dir("out");
    let file = dir.join("report.json");

    let out = run(&[
        "code",
        to_str(&code_repo()),
        "--format",
        "json",
        "-o",
        to_str(&file),
    ]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(out.stdout.is_empty(), "stdout is empty when -o is given");

    let text = std::fs::read_to_string(&file).expect("read report.json");
    let report: Report = serde_json::from_str(&text).expect("parse report.json");
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "secrets.aws_access_token")
    );
}

#[test]
fn output_to_missing_directory_exits_three() {
    let dir = temp_dir("missing");
    let file = dir.join("no-such-dir").join("report.json");

    let out = run(&[
        "code",
        to_str(&code_repo()),
        "--format",
        "json",
        "-o",
        to_str(&file),
    ]);
    assert_eq!(out.status.code(), Some(3), "{out:?}");
}

#[test]
fn default_format_is_text() {
    let out = run(&["code", to_str(&code_repo())]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let stdout = stdout(&out);
    assert!(stdout.contains("secrets.aws_access_token"), "{stdout}");
    assert!(!stdout.contains(&aws_secret()), "{stdout}");
}

#[test]
fn allow_root_flag_is_accepted() {
    let out = run(&[
        "code",
        to_str(&code_repo()),
        "--format",
        "json",
        "--allow-root",
    ]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
}

#[test]
fn unknown_argument_exits_two() {
    let out = run(&["code", to_str(&code_repo()), "--not-a-real-flag"]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");

    let out = run(&["code"]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
}

#[test]
fn version_still_works() {
    let out = run(&["--version"]);
    assert_eq!(out.status.code(), Some(0));
    let stdout = stdout(&out);
    assert_eq!(stdout.trim(), format!("zwei {}", env!("CARGO_PKG_VERSION")));
}

#[test]
fn extra_rules_file_adds_a_rule() {
    let repo = fixtures().join("extra_repo");
    let rules = fixtures().join("extra_rules.toml");

    let with = scan_json(&[
        "code",
        to_str(&repo),
        "--format",
        "json",
        "--rules",
        to_str(&rules),
    ]);
    let custom = finding(&with, "secrets.custom_token");
    assert_eq!(custom.severity, zwei_core::Severity::High);

    let without = scan_json(&["code", to_str(&repo), "--format", "json"]);
    assert!(
        !without
            .findings
            .iter()
            .any(|f| f.rule_id == "secrets.custom_token"),
        "the custom Rule must come from --rules"
    );
}

#[test]
fn context_public_changes_nothing() {
    let dir = temp_dir("public");
    copy_code_repo(&dir);
    std::fs::write(
        dir.join("zwei.toml"),
        "[context]\nrepo_visibility = \"public\"\n",
    )
    .expect("write zwei.toml");

    let report = scan_json(&["code", to_str(&dir), "--format", "json"]);
    let aws = finding(&report, "secrets.aws_access_token");
    assert_eq!(aws.exposure, Exposure::Internet);
    assert!(aws.assumptions.iter().any(|a| a == "repo is public"));
    assert_eq!(aws.confidence, Confidence::Medium);
    assert!(report.applied_context.is_empty());
}

/// A Finding that is already `high` stays `high` under `private`:
/// `confirmed` only comes from a Probe.
#[test]
fn context_private_never_raises_confidence_above_high() {
    let dir = temp_dir("cap");
    for entry in std::fs::read_dir(fixtures().join("extra_repo")).expect("read extra_repo") {
        let entry = entry.expect("entry");
        std::fs::copy(entry.path(), dir.join(entry.file_name())).expect("copy");
    }
    std::fs::write(
        dir.join("zwei.toml"),
        "[context]\nrepo_visibility = \"private\"\n",
    )
    .expect("write zwei.toml");
    let rules = fixtures().join("extra_rules.toml");

    let report = scan_json(&[
        "code",
        to_str(&dir),
        "--format",
        "json",
        "--rules",
        to_str(&rules),
    ]);
    let custom = finding(&report, "secrets.custom_token");
    assert!(!custom.assumptions.iter().any(|a| a == "repo is public"));
    assert_eq!(custom.confidence, Confidence::High);
    assert_eq!(
        report.applied_context,
        vec!["repo_visibility = private (zwei.toml)".to_string()]
    );
}

/// `zwei.toml` comes from the untrusted repo: a symlink to a file outside the
/// repo is refused (exit 3), never followed and applied.
#[cfg(unix)]
#[test]
fn context_symlinked_zwei_toml_is_refused() {
    let dir = temp_dir("symlink");
    let repo = dir.join("repo");
    std::fs::create_dir(&repo).expect("mkdir repo");
    copy_code_repo(&repo);
    let outside = dir.join("outside.toml");
    std::fs::write(&outside, "[context]\nrepo_visibility = \"private\"\n").expect("write");
    std::os::unix::fs::symlink(&outside, repo.join("zwei.toml")).expect("symlink");

    let out = run(&["code", to_str(&repo), "--format", "json"]);
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    assert!(out.stdout.is_empty(), "no report on a refused zwei.toml");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("symlink"),
        "stderr says why: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A FIFO named `zwei.toml` is refused at once instead of blocking the scan.
#[cfg(unix)]
#[test]
fn context_fifo_zwei_toml_does_not_hang() {
    let dir = temp_dir("fifo");
    copy_code_repo(&dir);
    let fifo = dir.join("zwei.toml");
    let made = Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("run mkfifo");
    assert!(made.success(), "mkfifo failed");

    let mut child = Command::new(env!("CARGO_BIN_EXE_zwei"))
        .args(["code", to_str(&dir), "--format", "json"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn zwei");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    let status = loop {
        if let Some(status) = child.try_wait().expect("wait") {
            break status;
        }
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("zwei hung on a FIFO zwei.toml");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    assert_eq!(status.code(), Some(3));
}

#[test]
fn context_both_keys_apply_to_cli_report() {
    use zwei_code::context::{self, APPLIED_CRYPTO_LONG, APPLIED_PRIVATE, REPO_IS_PUBLIC};
    use zwei_core::Severity;

    let dir = temp_dir("both");
    copy_code_repo(&dir);
    std::fs::write(
        dir.join("nginx.conf"),
        "server {\n    listen 443 ssl;\n    ssl_ecdh_curve prime256v1;\n}\n",
    )
    .expect("write nginx.conf");
    let toml_text = "[context]\nrepo_visibility = \"private\"\ncrypto_lifetime = \"long\"\n";
    std::fs::write(dir.join("zwei.toml"), toml_text).expect("write zwei.toml");

    let parsed = context::parse(toml_text.as_bytes()).expect("shared parser reads both keys");
    assert!(!parsed.is_none());

    let report = scan_json(&["code", to_str(&dir), "--format", "json"]);
    let aws = finding(&report, "secrets.aws_access_token");
    assert_eq!(aws.exposure, Exposure::Repo);
    assert!(!aws.assumptions.iter().any(|a| a == REPO_IS_PUBLIC));
    assert_eq!(aws.confidence, Confidence::High);

    let pq = finding(&report, "crypto.pq_tls_groups_without_hybrid");
    assert_eq!(pq.severity, Severity::Medium);

    assert_eq!(
        report.applied_context,
        [APPLIED_PRIVATE.to_string(), APPLIED_CRYPTO_LONG.to_string()]
    );
}
