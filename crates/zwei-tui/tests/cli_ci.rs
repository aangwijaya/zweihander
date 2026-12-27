//! Acceptance tests for M5.3: `--fail-on`, `--baseline` and `--format sarif`.
//!
//! `apply_baseline` and `fails` are tested through `zwei_tui::ci`; the CLI is
//! run against the fixture repo `fixtures/code_repo/` (one fake AWS key).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use zwei_core::fingerprint::Matched;
use zwei_core::{
    Area, AttackPath, AttackStep, Category, Confidence, Exposure, Finding, Location,
    REPORT_VERSION, Report, Severity, Target,
};
use zwei_tui::ci::{apply_baseline, fails};

fn report(findings: Vec<Finding>) -> Report {
    Report {
        version: REPORT_VERSION,
        zwei_version: "0.0.0".to_string(),
        targets: vec![Target::Codebase {
            path: ".".to_string(),
            git_commit: None,
            files_scanned: 1,
            coverage: zwei_core::Coverage::default(),
        }],
        started_at: 0,
        finished_at: 1,
        findings,
        attack_paths: vec![],
        baseline_hidden: None,
        applied_context: vec![],
        suppressed: vec![],
    }
}

fn builder(sev: Severity, file: &str) -> zwei_core::FindingBuilder {
    Finding::new(
        "r.x",
        Area::Code,
        Category::Secrets,
        sev,
        Exposure::Repo,
        "T",
    )
    .place(Location {
        file: file.to_string(),
        line: 1,
        column: 1,
        snippet: vec![],
    })
}

fn plain(sev: Severity, file: &str, matched: &str) -> zwei_core::FindingBuilder {
    builder(sev, file).matched(Matched::Plain(matched))
}

#[test]
fn baseline_hides_old_keeps_new() {
    let old = plain(Severity::High, "a.js", "old").fail();
    let new = plain(Severity::High, "b.js", "new").fail();
    let mut r = report(vec![old.clone(), new.clone()]);
    let hidden = apply_baseline(&mut r, &report(vec![old]));
    assert_eq!(hidden, 1);
    assert_eq!(r.findings, vec![new]);
}

#[test]
fn baseline_pass_then_fail_is_still_reported() {
    let was_pass = plain(Severity::High, "a.js", "same").pass();
    let now_fail = plain(Severity::High, "a.js", "same").fail();
    assert_eq!(was_pass.fingerprint, now_fail.fingerprint);
    let mut r = report(vec![now_fail.clone()]);
    assert_eq!(apply_baseline(&mut r, &report(vec![was_pass])), 0);
    assert_eq!(r.findings, vec![now_fail]);
}

#[test]
fn baseline_keeps_only_paths_with_a_new_finding() {
    let old = plain(Severity::High, "a.js", "old").fail();
    let new = plain(Severity::High, "b.js", "new").fail();
    let path = |id: &str, fingerprints: Vec<String>| AttackPath {
        id: id.into(),
        entry: Exposure::Internet,
        target_asset: "db".into(),
        title: "path".into(),
        attacker: "attacker".into(),
        missing_control: "control".into(),
        impact: "impact".into(),
        steps: vec![AttackStep {
            fingerprints,
            gains: "g".into(),
            technique: "T1".into(),
            text: "step".into(),
        }],
        score: 1,
        confidence: Confidence::High,
        break_here: "break".into(),
        assumptions: vec![],
        needs_manual_pentest: false,
    };
    let mut r = report(vec![old.clone(), new.clone()]);
    r.attack_paths = vec![
        path("all-old", vec![old.fingerprint.clone()]),
        path(
            "has-new",
            vec![old.fingerprint.clone(), new.fingerprint.clone()],
        ),
    ];
    assert_eq!(apply_baseline(&mut r, &report(vec![old])), 1);
    assert_eq!(
        r.attack_paths
            .iter()
            .map(|p| p.id.as_str())
            .collect::<Vec<_>>(),
        ["has-new"]
    );
}

#[test]
fn baseline_leaves_other_statuses_alone() {
    let fail = plain(Severity::High, "a.js", "same").fail();
    let info = plain(Severity::High, "a.js", "same").info();
    let mut r = report(vec![info.clone()]);
    assert_eq!(apply_baseline(&mut r, &report(vec![fail])), 0);
    assert_eq!(r.findings, vec![info]);
}

#[test]
fn baseline_renamed_file_counts_as_new() {
    let before = plain(Severity::High, "old/a.js", "same").fail();
    let after = plain(Severity::High, "new/a.js", "same").fail();
    let mut r = report(vec![after.clone()]);
    assert_eq!(apply_baseline(&mut r, &report(vec![before])), 0);
    assert_eq!(r.findings, vec![after]);
}

#[test]
fn baseline_low_entropy_secret_with_same_prefix_and_length_is_old() {
    // Same first 4 characters and length, different tail (ADR 0009).
    let before = builder(Severity::High, "a.env")
        .matched(Matched::Secret("FAKEaaaaaaaaaaaa"))
        .fail();
    let after = builder(Severity::High, "a.env")
        .matched(Matched::Secret("FAKEbbbbbbbbbbbb"))
        .fail();
    assert_eq!(before.fingerprint, after.fingerprint);
    let mut r = report(vec![after]);
    assert_eq!(apply_baseline(&mut r, &report(vec![before])), 1);
    assert!(r.findings.is_empty());
}

#[test]
fn fails_compares_severity_of_failed_findings() {
    let r = report(vec![plain(Severity::Medium, "a.js", "m").fail()]);
    assert!(fails(&r, Severity::Info));
    assert!(fails(&r, Severity::Low));
    assert!(fails(&r, Severity::Medium));
    assert!(!fails(&r, Severity::High));
    assert!(!fails(&r, Severity::Critical));

    let not_failed = report(vec![plain(Severity::Critical, "a.js", "m").pass()]);
    assert!(!fails(&not_failed, Severity::Info));
    assert!(!fails(&report(vec![]), Severity::Info));
}

// ---- CLI ----

fn code_repo() -> PathBuf {
    [env!("CARGO_MANIFEST_DIR"), "tests", "fixtures", "code_repo"]
        .iter()
        .collect()
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_zwei"))
        .args(args)
        .output()
        .expect("failed to run zwei")
}

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir() -> TempDir {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "zwei-ci-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    TempDir(dir)
}

fn s(p: &Path) -> &str {
    p.to_str().expect("utf-8 path")
}

fn scan() -> Report {
    let repo = code_repo();
    let out = run(&["code", s(&repo), "--format", "json"]);
    assert_eq!(out.status.code(), Some(0));
    serde_json::from_slice(&out.stdout).expect("report")
}

fn top_severity(r: &Report) -> Severity {
    r.findings
        .iter()
        .filter(|f| f.status == zwei_core::Status::Fail)
        .map(|f| f.severity)
        .max()
        .expect("fixture has a failed Finding")
}

#[test]
fn fail_on_below_equal_and_above() {
    let top = top_severity(&scan());
    let repo = code_repo();
    let all = [
        (Severity::Info, "info"),
        (Severity::Low, "low"),
        (Severity::Medium, "medium"),
        (Severity::High, "high"),
        (Severity::Critical, "critical"),
    ];
    for (sev, name) in all {
        let out = run(&["code", s(&repo), "--format", "json", "--fail-on", name]);
        let want = if sev <= top { 1 } else { 0 };
        assert_eq!(
            out.status.code(),
            Some(want),
            "--fail-on {name} with top severity {top:?}"
        );
    }
}

#[test]
fn fail_on_with_baseline_exits_by_new_findings() {
    let top = top_severity(&scan());
    let level = match top {
        Severity::Critical => "critical",
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
        Severity::Info => "info",
    };
    let repo = code_repo();
    let dir = temp_dir();

    // Baseline holds every current Finding: nothing is new → exit 0.
    let full = dir.0.join("full.json");
    std::fs::write(&full, serde_json::to_string(&scan()).unwrap()).unwrap();
    let out = run(&[
        "code",
        s(&repo),
        "--format",
        "json",
        "--fail-on",
        level,
        "--baseline",
        s(&full),
    ]);
    assert_eq!(out.status.code(), Some(0));
    let err = String::from_utf8_lossy(&out.stderr);
    let failed = scan()
        .findings
        .iter()
        .filter(|f| f.status == zwei_core::Status::Fail)
        .count();
    assert!(
        err.contains(&format!("baseline: {failed} known Findings hidden")),
        "stderr: {err}"
    );
    let shown: Report = serde_json::from_slice(&out.stdout).unwrap();
    assert!(!fails(&shown, Severity::Info));
    assert_eq!(shown.baseline_hidden, Some(failed));
    assert_eq!(scan().baseline_hidden, None, "no --baseline");

    // Empty baseline: everything is new → exit 1, output file still written.
    let empty = dir.0.join("empty.json");
    let mut base = scan();
    base.findings.clear();
    std::fs::write(&empty, serde_json::to_string(&base).unwrap()).unwrap();
    let outfile = dir.0.join("out.json");
    let out = run(&[
        "code",
        s(&repo),
        "--format",
        "json",
        "--fail-on",
        level,
        "--baseline",
        s(&empty),
        "-o",
        s(&outfile),
    ]);
    assert_eq!(out.status.code(), Some(1));
    let written: Report =
        serde_json::from_slice(&std::fs::read(&outfile).expect("output file written"))
            .expect("report");
    assert!(fails(&written, top));
    assert_eq!(written.baseline_hidden, Some(0), "0 is recorded too");
}

#[test]
fn baseline_records_how_many_findings_it_hid() {
    let old = plain(Severity::High, "a.js", "old").fail();
    let older = plain(Severity::Low, "b.js", "older").fail();
    let new = plain(Severity::High, "c.js", "new").fail();
    let mut r = report(vec![old.clone(), older.clone(), new.clone()]);
    assert_eq!(apply_baseline(&mut r, &report(vec![old])), 1);
    assert_eq!(r.baseline_hidden, Some(1));
    // A saved Report that a baseline already shortened (`--report` with
    // `--baseline`) keeps what was hidden before.
    assert_eq!(apply_baseline(&mut r, &report(vec![older])), 1);
    assert_eq!(r.baseline_hidden, Some(2));
    assert_eq!(apply_baseline(&mut r, &report(vec![])), 0);
    assert_eq!(r.baseline_hidden, Some(2));
    assert_eq!(r.findings, vec![new.clone()]);

    let mut r = report(vec![new]);
    assert_eq!(apply_baseline(&mut r, &report(vec![])), 0);
    assert_eq!(r.baseline_hidden, Some(0));
}

#[test]
fn merge_adds_up_what_baselines_hid() {
    let hidden = |n: Option<usize>| {
        let mut r = report(vec![]);
        r.baseline_hidden = n;
        r
    };
    let merged = |list: &[Option<usize>]| {
        zwei_tui::scan::merge(list.iter().map(|n| hidden(*n)).collect()).baseline_hidden
    };
    assert_eq!(merged(&[None, None]), None);
    assert_eq!(merged(&[None, Some(0)]), Some(0));
    assert_eq!(merged(&[Some(2), None, Some(3)]), Some(5));
}

#[test]
fn versions_1_to_3_open_and_version_4_exits_3() {
    let dir = temp_dir();
    let current = dir.0.join("current.json");
    let mut report = scan();
    assert_eq!(report.version, 3);
    std::fs::write(&current, serde_json::to_string(&report).unwrap()).unwrap();
    for version in 1..=4 {
        report.version = version;
        let file = dir.0.join(format!("v{version}.json"));
        std::fs::write(&file, serde_json::to_string(&report).unwrap()).unwrap();
        let as_report = run(&["--report", s(&file), "--format", "json"]);
        let as_baseline = run(&[
            "--report",
            s(&current),
            "--baseline",
            s(&file),
            "--format",
            "json",
        ]);
        for out in [as_report, as_baseline] {
            if version == 4 {
                assert_eq!(out.status.code(), Some(3), "{out:?}");
                assert!(out.stdout.is_empty(), "{out:?}");
                let err = String::from_utf8_lossy(&out.stderr);
                assert!(
                    err.contains("report version 4 is newer than supported version 3"),
                    "{err}"
                );
            } else {
                assert_eq!(out.status.code(), Some(0), "version {version}: {out:?}");
                let shown: Report = serde_json::from_slice(&out.stdout).unwrap();
                assert_eq!(shown.version, 3, "version {version}");
            }
        }
    }
}

#[test]
fn sarif_with_fail_on_writes_output_and_exits_1() {
    let top = top_severity(&scan());
    let repo = code_repo();
    let dir = temp_dir();
    let outfile = dir.0.join("out.sarif");
    let level = if top >= Severity::High {
        "high"
    } else {
        "info"
    };
    let out = run(&[
        "code",
        s(&repo),
        "--format",
        "sarif",
        "--fail-on",
        level,
        "-o",
        s(&outfile),
    ]);
    assert_eq!(out.status.code(), Some(1));
    let v: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&outfile).expect("sarif written")).expect("json");
    assert_eq!(v["version"], "2.1.0");
    assert!(!v["runs"][0]["results"].as_array().unwrap().is_empty());
}

fn temp_repo_with_credentials(content: &str) -> TempDir {
    let dir = temp_dir();
    std::fs::create_dir_all(dir.0.join(".git")).unwrap();
    std::fs::write(
        dir.0.join(".git/HEAD"),
        "0123456789abcdef0123456789abcdef01234567\n",
    )
    .unwrap();
    let creds = dir.0.join("public/.claude");
    std::fs::create_dir_all(&creds).unwrap();
    std::fs::write(creds.join(".credentials.json"), content).unwrap();
    dir
}

#[test]
fn credentials_file_in_web_root_fails_only_with_a_token() {
    let no_token = temp_repo_with_credentials("{}\n");
    let out = run(&[
        "code",
        s(&no_token.0),
        "--format",
        "json",
        "--fail-on",
        "critical",
    ]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let report: Report = serde_json::from_slice(&out.stdout).expect("report");
    let high: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "ai_leak.agent_credentials_file_in_web_root")
        .collect();
    assert_eq!(high.len(), 1, "{report:#?}");
    assert_eq!(high[0].severity, Severity::High);
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.rule_id == "ai_leak.agent_credentials_in_web_root"),
        "{report:#?}"
    );

    let token_prefix = ["sk", "ant", "oat01", "FAKE"].join("-");
    let token = format!(
        "{{\"claudeAiOauth\":{{\"accessToken\":\"{token_prefix}{}\"}}}}",
        "t".repeat(16)
    );
    let with_token = temp_repo_with_credentials(&token);
    let out = run(&[
        "code",
        s(&with_token.0),
        "--format",
        "json",
        "--fail-on",
        "critical",
    ]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let report: Report = serde_json::from_slice(&out.stdout).expect("report");
    let critical: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "ai_leak.agent_credentials_in_web_root")
        .collect();
    assert_eq!(critical.len(), 1, "{report:#?}");
    assert_eq!(critical[0].severity, Severity::Critical);
}

fn temp_repo_with_web_mcp(content: &str) -> TempDir {
    let dir = temp_dir();
    std::fs::create_dir_all(dir.0.join(".git")).unwrap();
    std::fs::write(
        dir.0.join(".git/HEAD"),
        "0123456789abcdef0123456789abcdef01234567\n",
    )
    .unwrap();
    let public = dir.0.join("public");
    std::fs::create_dir_all(&public).unwrap();
    std::fs::write(public.join(".mcp.json"), content).unwrap();
    dir
}

fn temp_repo_with_file(path: &str, content: &str) -> TempDir {
    temp_repo_with_files(&[(path, content)])
}

fn temp_repo_with_files(files: &[(&str, &str)]) -> TempDir {
    let dir = temp_dir();
    std::fs::create_dir_all(dir.0.join(".git")).unwrap();
    std::fs::write(
        dir.0.join(".git/HEAD"),
        "0123456789abcdef0123456789abcdef01234567\n",
    )
    .unwrap();
    for (path, content) in files {
        let file = dir.0.join(path);
        if let Some(parent) = file.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(file, content).unwrap();
    }
    dir
}

#[test]
fn client_rules_need_a_value_for_critical_in_cli() {
    let v = format!("FAKE{}", "AbCd1234EfGh5678");
    let j = [
        "eyJ",
        "FAKEheader",
        ".",
        "eyJ",
        "FAKEpayload",
        ".",
        "FAKEsignature",
    ]
    .concat();
    let client_rules = [
        "client_exposure.public_env_secret",
        "client_exposure.public_env_secret_reference",
        "client_exposure.supabase_service_role_client",
        "client_exposure.supabase_service_role_reference",
    ];

    let passes = [
        (
            "README mention",
            "README.md",
            "Never set NEXT_PUBLIC_SECRET in a browser.".to_string(),
        ),
        (
            "config private mode name",
            "config.env",
            "VITE_PRIVATE_MODE=false".to_string(),
        ),
        (
            "client comment mention",
            "components/panel.tsx",
            "// never use service_role here".to_string(),
        ),
        (
            "low env reference",
            "src/config.ts",
            "const key = process.env.NEXT_PUBLIC_SECRET_KEY;".to_string(),
        ),
    ];
    for (name, path, content) in passes {
        let repo = temp_repo_with_file(path, &content);
        let out = run(&[
            "code",
            s(&repo.0),
            "--format",
            "json",
            "--fail-on",
            "critical",
        ]);
        assert_eq!(out.status.code(), Some(0), "case `{name}`: exit code");
        let report: Report = serde_json::from_slice(&out.stdout).expect("report");
        let client: Vec<_> = report
            .findings
            .iter()
            .filter(|f| client_rules.contains(&f.rule_id.as_str()))
            .collect();
        if name == "low env reference" {
            assert_eq!(client.len(), 1, "case `{name}`: one Low Finding");
            assert_eq!(client[0].severity, Severity::Low, "case `{name}`: severity");
        } else {
            assert!(
                client.is_empty(),
                "case `{name}`: no Finding from the client Rules"
            );
        }
    }

    let failing = [
        (
            "public env secret value",
            ".env",
            format!("NEXT_PUBLIC_SECRET_KEY={v}"),
            "client_exposure.public_env_secret",
        ),
        (
            "client service role value",
            "src/App.tsx",
            format!("const options = {{ service_role: \"{j}\" }};"),
            "client_exposure.supabase_service_role_client",
        ),
    ];
    for (name, path, content, want_rule) in failing {
        let repo = temp_repo_with_file(path, &content);
        let out = run(&[
            "code",
            s(&repo.0),
            "--format",
            "json",
            "--fail-on",
            "critical",
        ]);
        assert_eq!(out.status.code(), Some(1), "case `{name}`: exit code");
        let report: Report = serde_json::from_slice(&out.stdout).expect("report");
        let critical: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.rule_id == want_rule)
            .collect();
        assert_eq!(critical.len(), 1, "case `{name}`: one Critical Finding");
        assert_eq!(
            critical[0].severity,
            Severity::Critical,
            "case `{name}`: severity"
        );
    }
}

#[test]
fn rls_findings_drive_exit_codes_with_fail_on_high() {
    let spaced = format!(
        "create table public.c (id int);\n{}alter table public.c enable row level security;\n",
        "\n".repeat(21)
    );
    let cases = vec![
        (
            "only b of a and b enabled",
            vec![(
                "supabase/migrations/01_x.sql",
                "create table public.a (id int);\ncreate table public.b (id int);\nalter table public.b enable row level security;\n",
            )],
            1,
        ),
        (
            "21 empty lines between create and enable",
            vec![("supabase/migrations/01_x.sql", spaced.as_str())],
            0,
        ),
        (
            "created in one file, enabled later",
            vec![
                (
                    "supabase/migrations/01_x.sql",
                    "create table public.e (id int);\n",
                ),
                (
                    "supabase/migrations/02_y.sql",
                    "alter table public.e enable row level security;\n",
                ),
            ],
            0,
        ),
        (
            "enabled then disabled later",
            vec![
                (
                    "supabase/migrations/01_x.sql",
                    "create table public.f (id int);\nalter table public.f enable row level security;\n",
                ),
                (
                    "supabase/migrations/02_y.sql",
                    "alter table public.f disable row level security;\n",
                ),
            ],
            1,
        ),
        (
            "enable only in a comment",
            vec![(
                "supabase/migrations/01_x.sql",
                "create table public.i (id int);\n-- enable row level security later\n",
            )],
            1,
        ),
        (
            "nested apps/web migrations",
            vec![(
                "apps/web/supabase/migrations/01_x.sql",
                "create table public.j (id int);\n",
            )],
            1,
        ),
    ];
    for (name, files, want) in cases {
        let repo = temp_repo_with_files(&files);
        let out = run(&["code", s(&repo.0), "--format", "json", "--fail-on", "high"]);
        assert_eq!(out.status.code(), Some(want), "case `{name}`: {out:?}");
        let _report: Report = serde_json::from_slice(&out.stdout).expect("report");
    }
}

#[test]
fn mcp_token_in_web_root_still_fails_after_adding_a_hard_link_name() {
    let value = ["FAKE", "value", "abcdef1"].join("_");
    let content = format!("{{\"env\":{{\"API_TOKEN\":\"{value}\"}}}}\n");
    let repo = temp_repo_with_web_mcp(&content);
    let source = repo.0.join("public/.mcp.json");
    let extra = repo.0.join("a.txt");
    std::fs::hard_link(&source, &extra).unwrap_or_else(|e| {
        panic!(
            "cannot create hard link {} -> {}: {e}",
            source.display(),
            extra.display()
        )
    });

    let out = run(&[
        "code",
        s(&repo.0),
        "--format",
        "json",
        "--fail-on",
        "critical",
    ]);

    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let report: Report = serde_json::from_slice(&out.stdout).expect("report");
    assert!(
        report.findings.iter().any(|f| {
            f.rule_id == "ai_leak.agent_token_in_web_root" && f.severity == Severity::Critical
        }),
        "expect the Critical web-root Finding: {report:#?}"
    );
}

#[test]
fn mcp_metadata_is_not_a_token_and_leading_punctuation_is() {
    let v = ["FAKE", "value", "abcdef1"].join("_");
    let rows = [
        (
            "TOKEN_TYPE metadata",
            r#"{"env":{"TOKEN_TYPE":"application"}}"#.to_string(),
            0,
        ),
        (
            "API_TOKEN with leading underscore",
            format!("{{\"env\":{{\"API_TOKEN\":\"_{v}\"}}}}"),
            1,
        ),
        (
            "API_TOKEN plain",
            format!("{{\"env\":{{\"API_TOKEN\":\"{v}\"}}}}"),
            1,
        ),
    ];
    for (name, content, want) in rows {
        let repo = temp_repo_with_web_mcp(&content);
        let out = run(&[
            "code",
            s(&repo.0),
            "--format",
            "json",
            "--fail-on",
            "critical",
        ]);
        assert_eq!(out.status.code(), Some(want), "exit for {name}");
        let report: Report = serde_json::from_slice(&out.stdout).expect("report");
        let config: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.rule_id == "ai_leak.agent_config_in_web_root")
            .collect();
        assert_eq!(config.len(), 1, "config Finding for {name}");
        let token: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.rule_id == "ai_leak.agent_token_in_web_root")
            .collect();
        let mcp: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.rule_id == "ai_leak.mcp_plaintext_token")
            .collect();
        if want == 0 {
            assert!(token.is_empty(), "no Critical token Finding for {name}");
            assert!(mcp.is_empty(), "no MCP token Finding for {name}");
        } else {
            assert_eq!(token.len(), 1, "Critical token Finding for {name}");
            assert_eq!(mcp.len(), 1, "MCP token Finding for {name}");
        }
    }
}

#[test]
fn fail_on_medium_does_not_trip_on_gitignore_history_info() {
    let info_repo = temp_repo_with_files(&[(".gitignore", ".env*\n!.env.example\n")]);
    let out = run(&[
        "code",
        s(&info_repo.0),
        "--format",
        "json",
        "--fail-on",
        "medium",
    ]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let report: Report = serde_json::from_slice(&out.stdout).expect("report");
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.rule_id == "ai_leak.gitignore_env"),
        "{:#?}",
        report.findings
    );
    let history = report
        .findings
        .iter()
        .find(|f| f.rule_id == "ai_leak.gitignore_agent_history")
        .unwrap_or_else(|| panic!("history Finding missing: {:#?}", report.findings));
    assert_eq!(history.status, zwei_core::Status::Info);
    assert_eq!(history.severity, Severity::Medium);

    let trace_repo = temp_repo_with_files(&[
        (".gitignore", ".env*\n!.env.example\n"),
        (".aider.conf.yml", "model: EXAMPLE\n"),
    ]);
    let out = run(&[
        "code",
        s(&trace_repo.0),
        "--format",
        "json",
        "--fail-on",
        "medium",
    ]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
}
