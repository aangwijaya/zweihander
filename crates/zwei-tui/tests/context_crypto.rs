//! Acceptance tests for M6.7: `[context] crypto_lifetime` in `zwei.toml`.
//!
//! `short` (the default) changes nothing. `long` raises every `crypto.pq_`
//! Finding one severity and records the applied context; it never lowers
//! anything and never touches other Rules. An unknown value is an argument
//! error (exit 2).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use zwei_core::{
    Area, Category, Exposure, Finding, Location, REPORT_VERSION, Report, Severity, Target,
};
use zwei_tui::context::{self, APPLIED_CRYPTO_LONG, APPLIED_PRIVATE, REPO_IS_PUBLIC};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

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
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "zwei-context-crypto-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    TempDir(std::fs::canonicalize(dir).unwrap())
}

fn finding(rule_id: &str, severity: Severity, exposure: Exposure) -> Finding {
    Finding::new(
        rule_id,
        Area::Code,
        Category::Crypto,
        severity,
        exposure,
        "title",
    )
    .fix("fix it")
    .place(Location {
        file: "src/app.ts".into(),
        line: 1,
        column: 1,
        snippet: vec!["x".into()],
    })
    .fail()
}

/// Two `crypto.pq_` Findings and two from other Rules, at the severities the
/// Rules actually use.
fn report() -> Report {
    Report {
        version: REPORT_VERSION,
        zwei_version: "test".into(),
        targets: vec![Target::Codebase {
            path: ".".into(),
            git_commit: None,
            files_scanned: 1,
            coverage: zwei_core::Coverage::default(),
        }],
        started_at: 0,
        finished_at: 0,
        findings: vec![
            finding(
                "crypto.pq_tls_groups_without_hybrid",
                Severity::Low,
                Exposure::Network,
            ),
            finding(
                "crypto.pq_classical_keygen",
                Severity::Info,
                Exposure::Network,
            ),
            finding(
                "secrets.aws_access_token",
                Severity::Low,
                Exposure::Internet,
            ),
            finding("ai_leak.log_env_dump", Severity::Info, Exposure::Internet),
        ],
        attack_paths: vec![],
        baseline_hidden: None,
        applied_context: vec![],
        suppressed: vec![],
    }
}

fn secp_finding() -> Finding {
    let mut f = finding(
        "crypto.pq_secp256k1_key",
        Severity::Info,
        Exposure::Internet,
    );
    f.assumptions.push(REPO_IS_PUBLIC.to_string());
    f
}

fn with_config(name: &str, config: Option<&str>) -> (TempDir, Report) {
    let dir = temp_dir(name);
    if let Some(text) = config {
        std::fs::write(dir.join("zwei.toml"), text).expect("write zwei.toml");
    }
    let context = context::load(&dir).expect("load context");
    let mut report = report();
    context::apply(&mut report, context);
    (dir, report)
}

fn severity(report: &Report, rule_id: &str) -> Severity {
    report
        .findings
        .iter()
        .find(|f| f.rule_id == rule_id)
        .unwrap_or_else(|| panic!("no Finding `{rule_id}`"))
        .severity
}

#[test]
fn without_zwei_toml_severities_are_unchanged() {
    let (_dir, report) = with_config("none", None);
    assert_eq!(
        severity(&report, "crypto.pq_tls_groups_without_hybrid"),
        Severity::Low
    );
    assert_eq!(
        severity(&report, "crypto.pq_classical_keygen"),
        Severity::Info
    );
    assert!(report.applied_context.is_empty());
}

#[test]
fn short_lifetime_changes_nothing() {
    let (_dir, report) = with_config("short", Some("[context]\ncrypto_lifetime = \"short\"\n"));
    assert_eq!(
        severity(&report, "crypto.pq_tls_groups_without_hybrid"),
        Severity::Low
    );
    assert_eq!(
        severity(&report, "crypto.pq_classical_keygen"),
        Severity::Info
    );
    assert!(report.applied_context.is_empty());
}

#[test]
fn long_lifetime_raises_only_crypto_pq_findings_one_level() {
    let (_dir, report) = with_config("long", Some("[context]\ncrypto_lifetime = \"long\"\n"));

    assert_eq!(
        severity(&report, "crypto.pq_tls_groups_without_hybrid"),
        Severity::Medium
    );
    assert_eq!(
        severity(&report, "crypto.pq_classical_keygen"),
        Severity::Low
    );

    assert_eq!(
        severity(&report, "secrets.aws_access_token"),
        Severity::Low,
        "non-crypto Rules must not change"
    );
    assert_eq!(
        severity(&report, "ai_leak.log_env_dump"),
        Severity::Info,
        "non-crypto Rules must not change"
    );

    assert_eq!(
        report.applied_context,
        vec![APPLIED_CRYPTO_LONG.to_string()]
    );
}

#[test]
fn long_lifetime_next_to_private_applies_both() {
    let dir = temp_dir("both");
    std::fs::write(
        dir.join("zwei.toml"),
        "[context]\nrepo_visibility = \"private\"\ncrypto_lifetime = \"long\"\n",
    )
    .expect("write zwei.toml");
    let context = context::load(&dir).expect("load context");
    let mut report = report();
    report.findings.push(secp_finding());
    // Give the secrets Finding the Assumption `repo_visibility` corrects.
    let secrets = report
        .findings
        .iter_mut()
        .find(|f| f.rule_id == "secrets.aws_access_token")
        .expect("secrets Finding");
    secrets.assumptions.push(REPO_IS_PUBLIC.to_string());

    context::apply(&mut report, context);

    assert_eq!(
        severity(&report, "crypto.pq_secp256k1_key"),
        Severity::Low,
        "Info is raised to Low even with a private repo"
    );
    let secrets = report
        .findings
        .iter()
        .find(|f| f.rule_id == "secrets.aws_access_token")
        .expect("secrets Finding");
    assert_eq!(secrets.exposure, Exposure::Repo);
    assert!(!secrets.assumptions.iter().any(|a| a == REPO_IS_PUBLIC));

    assert_eq!(
        report.applied_context,
        vec![APPLIED_PRIVATE.to_string(), APPLIED_CRYPTO_LONG.to_string()]
    );
}

#[test]
fn invalid_crypto_lifetime_exits_two() {
    let dir = temp_dir("invalid");
    std::fs::write(
        dir.join("zwei.toml"),
        "[context]\ncrypto_lifetime = \"forever\"\n",
    )
    .expect("write zwei.toml");

    let args = vec![
        "code".to_string(),
        dir.to_string_lossy().into_owned(),
        "--format".to_string(),
        "json".to_string(),
        "--allow-root".to_string(),
    ];
    assert_eq!(
        zwei_tui::run(&args),
        2,
        "an unknown crypto_lifetime is exit 2"
    );
}

#[test]
fn load_reports_the_invalid_value() {
    let dir = temp_dir("load-invalid");
    std::fs::write(
        dir.join("zwei.toml"),
        "[context]\ncrypto_lifetime = \"forever\"\n",
    )
    .expect("write zwei.toml");

    match context::load(&dir) {
        Err(err) => assert!(
            err.to_string().contains("forever"),
            "error names the value: {err}"
        ),
        Ok(_) => panic!("an unknown crypto_lifetime must be refused"),
    }
}

#[test]
fn load_reads_runs_this_repo_and_applies_it_to_matching_host() {
    let dir = temp_dir("runs-this-repo");
    std::fs::write(
        dir.join("zwei.toml"),
        "[context.host.\"web-01\"]\nruns_this_repo = true\ncloud_firewall = true\n",
    )
    .expect("write zwei.toml");
    let context = context::load(&dir).expect("load context");
    assert_eq!(context.runs_this_repo("web-01"), Some(true));
    assert!(context.runs_this_repo("web-02").is_none());

    let mut report = report();
    report
        .targets
        .push(zwei_core::Target::Host(zwei_core::HostInfo {
            hostname: "web-01".into(),
            os: "Linux".into(),
            kernel: "6.1".into(),
            euid: 0,
        }));
    context::apply(&mut report, context);
    assert_eq!(
        report.applied_context,
        [context::applied_runs_this_repo("web-01", true)]
    );
}

#[test]
fn load_reports_invalid_runs_this_repo() {
    let dir = temp_dir("runs-this-repo-invalid");
    std::fs::write(
        dir.join("zwei.toml"),
        "[context.host.\"web-01\"]\nruns_this_repo = \"sometimes\"\n",
    )
    .expect("write zwei.toml");
    match context::load(&dir) {
        Err(err) => {
            let message = err.to_string();
            assert!(message.contains("runs_this_repo"), "{message}");
            assert!(message.contains("web-01"), "{message}");
        }
        Ok(_) => panic!("a non-boolean runs_this_repo must be refused"),
    }
}
