use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use zwei_code::dependencies::{
    DEPENDENCY_FROM_URL_ID, DEPENDENCY_RULE_IDS, DependencyFacts, LOCKFILE_MISSING_ID,
    check_dependencies, check_dependencies_with_facts,
};
use zwei_code::rules::{Lang, embedded_rules};
use zwei_code::walk::WalkOpts;
use zwei_code::{ScanOpts, scan_codebase, scan_files};
use zwei_core::report::markdown::to_markdown;
use zwei_core::report::sarif::to_sarif;
use zwei_core::{Area, Category, Exposure, Finding, Report, Severity, Status, Target};

fn fixture(name: &str) -> String {
    let path: PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "tests",
        "fixtures",
        "dependencies",
        name,
    ]
    .iter()
    .collect();
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn of<'a>(findings: &'a [Finding], rule_id: &str) -> Vec<&'a Finding> {
    findings.iter().filter(|f| f.rule_id == rule_id).collect()
}

fn scan_files_report(files: Vec<(String, String)>, zweiignore: Option<&str>) -> Report {
    let target = Target::Codebase {
        path: ".".into(),
        git_commit: None,
        files_scanned: 0,
        coverage: zwei_core::Coverage::default(),
    };
    scan_files(files, target, zweiignore, &ScanOpts::default(), &mut |_| {}).expect("scan_files")
}

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct Tmp(PathBuf);

impl Tmp {
    fn new() -> Tmp {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("zwei-deps-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("create repo");
        Tmp(root)
    }

    fn write(&self, rel: &str, content: impl AsRef<[u8]>) {
        let path = self.0.join(rel);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("create folder");
        std::fs::write(path, content).expect("write file");
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn scan_codebase_at(root: &Path, opts: &ScanOpts) -> Report {
    let opts = ScanOpts {
        allow_root: true,
        ..opts.clone()
    };
    scan_codebase(root, &opts, &mut |_| {}).expect("scan_codebase")
}

#[test]
fn rules_have_expected_metadata_and_both_languages() {
    let package = fixture("package_lockfile_missing.json");
    let findings = check_dependencies(
        &[
            (
                "package.json".to_string(),
                fixture("package_from_url_vulnerable.json"),
            ),
            ("app/package.json".to_string(), package),
        ],
        Lang::En,
    );
    let from_url = of(&findings, DEPENDENCY_FROM_URL_ID);
    assert!(!from_url.is_empty(), "{findings:#?}");
    for finding in &from_url {
        assert_eq!(finding.area, Area::Code);
        assert_eq!(finding.category, Category::SupplyChain);
        assert_eq!(finding.severity, Severity::Medium);
        assert_eq!(finding.exposure, Exposure::Repo);
        assert_eq!(finding.status, Status::Fail);
        assert_eq!(finding.cwe, vec!["CWE-829"]);
        assert!(!finding.title.is_empty());
        assert!(!finding.description.is_empty());
        assert!(!finding.remediation.is_empty());
        assert!(
            finding
                .location
                .as_ref()
                .is_some_and(|l| l.snippet.is_empty())
        );
    }

    let missing = of(&findings, LOCKFILE_MISSING_ID);
    let finding = missing.first().expect("lockfile_missing Finding");
    assert_eq!(finding.area, Area::Code);
    assert_eq!(finding.category, Category::SupplyChain);
    assert_eq!(finding.severity, Severity::Low);
    assert_eq!(finding.exposure, Exposure::Repo);
    assert_eq!(finding.status, Status::Fail);
    assert_eq!(finding.cwe, vec!["CWE-1357"]);
    assert_eq!(
        finding.location.as_ref().map(|l| l.file.as_str()),
        Some("app/package.json")
    );
    assert!(!finding.title.is_empty());
    assert!(!finding.description.is_empty());
    assert!(!finding.remediation.is_empty());

    let en = check_dependencies(
        &[(
            "package.json".to_string(),
            fixture("package_from_url_vulnerable.json"),
        )],
        Lang::En,
    );
    let id = check_dependencies(
        &[(
            "package.json".to_string(),
            fixture("package_from_url_vulnerable.json"),
        )],
        Lang::Id,
    );
    let en_first = of(&en, DEPENDENCY_FROM_URL_ID)[0];
    let id_first = of(&id, DEPENDENCY_FROM_URL_ID)[0];
    assert_eq!(en_first.rule_id, id_first.rule_id);
    assert_ne!(en_first.title, id_first.title);
    assert_ne!(en_first.description, id_first.description);
    assert_ne!(en_first.remediation, id_first.remediation);

    let rules = embedded_rules().expect("embedded rules");
    for rule_id in DEPENDENCY_RULE_IDS {
        assert!(
            rules.iter().all(|rule| rule.id != rule_id),
            "{rule_id} clashes with a TOML Rule"
        );
    }
}

#[test]
fn every_package_json_url_form_is_reported() {
    let findings = check_dependencies(
        &[(
            "package.json".to_string(),
            fixture("package_from_url_vulnerable.json"),
        )],
        Lang::En,
    );
    let found = of(&findings, DEPENDENCY_FROM_URL_ID);
    assert_eq!(found.len(), 12, "{findings:#?}");
    let evidence: Vec<&str> = found
        .iter()
        .flat_map(|f| f.evidence.iter().map(String::as_str))
        .collect();
    for name in [
        "from-git-https",
        "from-git-protocol",
        "from-github",
        "from-gitlab",
        "from-bitbucket",
        "from-shorthand",
        "from-http-tarball",
        "from-https-tarball",
        "from-short-sha",
        "from-branch",
        "dev-git",
        "optional-github",
    ] {
        assert!(
            evidence.iter().any(|line| line.contains(name)),
            "{name} missing from evidence: {evidence:#?}"
        );
    }
}

#[test]
fn safe_package_json_forms_are_not_reported() {
    let findings = check_dependencies(
        &[(
            "package.json".to_string(),
            fixture("package_from_url_safe.json"),
        )],
        Lang::En,
    );
    assert!(
        of(&findings, DEPENDENCY_FROM_URL_ID).is_empty(),
        "{findings:#?}"
    );
}

#[test]
fn every_requirements_url_form_is_reported() {
    let findings = check_dependencies(
        &[(
            "requirements-dev.txt".to_string(),
            fixture("requirements_from_url_vulnerable.txt"),
        )],
        Lang::En,
    );
    let found = of(&findings, DEPENDENCY_FROM_URL_ID);
    assert_eq!(found.len(), 11, "{findings:#?}");
    let evidence: Vec<&str> = found
        .iter()
        .flat_map(|f| f.evidence.iter().map(String::as_str))
        .collect();
    assert!(
        evidence
            .iter()
            .any(|line| line.contains("short-sha-repo") && line.contains("@abc1234")),
        "{evidence:#?}"
    );
    assert!(
        evidence
            .iter()
            .any(|line| line.contains("branch-ref") && line.contains("@main")),
        "{evidence:#?}"
    );
    assert!(
        evidence
            .iter()
            .any(|line| line.contains("editable-equals-repo")),
        "{evidence:#?}"
    );
    for finding in &found {
        assert!(
            finding
                .location
                .as_ref()
                .is_some_and(|l| l.file == "requirements-dev.txt" && l.line > 0),
            "{finding:#?}"
        );
        assert!(
            finding.evidence.iter().any(|e| e.contains("://")),
            "{finding:#?}"
        );
    }
}

#[test]
fn safe_requirements_forms_are_not_reported() {
    let findings = check_dependencies(
        &[(
            "requirements.txt".to_string(),
            fixture("requirements_from_url_safe.txt"),
        )],
        Lang::En,
    );
    assert!(
        of(&findings, DEPENDENCY_FROM_URL_ID).is_empty(),
        "{findings:#?}"
    );
}

#[test]
fn invalid_json_and_other_types_give_no_findings_and_no_panic() {
    for name in ["package_invalid.json", "package_other_types.json"] {
        let findings = check_dependencies(&[("package.json".to_string(), fixture(name))], Lang::En);
        assert!(findings.is_empty(), "{name}: {findings:#?}");
    }
    for text in [
        r#"{"dependencies":{"x":1,"y":true},"devDependencies":{"z":null}}"#,
        r#"{"dependencies":"git+https://example.invalid/x.git"}"#,
        "null",
        "[]",
    ] {
        let findings =
            check_dependencies(&[("package.json".to_string(), text.to_string())], Lang::En);
        assert!(findings.is_empty(), "{text}: {findings:#?}");
    }
}

#[test]
fn package_json_in_node_modules_is_not_looked_at() {
    let vulnerable = fixture("package_from_url_vulnerable.json");
    let missing = fixture("package_lockfile_missing.json");
    for path in [
        "node_modules/pkg/package.json",
        "packages/a/node_modules/dep/package.json",
    ] {
        let findings = check_dependencies(&[(path.to_string(), vulnerable.clone())], Lang::En);
        assert!(findings.is_empty(), "{path}: {findings:#?}");
        let findings = check_dependencies(&[(path.to_string(), missing.clone())], Lang::En);
        assert!(findings.is_empty(), "{path}: {findings:#?}");
    }
    let report = scan_files_report(
        vec![
            ("node_modules/pkg/package.json".to_string(), missing.clone()),
            ("packages/a/package.json".to_string(), missing),
        ],
        None,
    );
    let missing_findings = of(&report.findings, LOCKFILE_MISSING_ID);
    assert_eq!(missing_findings.len(), 1, "{:#?}", report.findings);
    assert_eq!(
        missing_findings[0]
            .location
            .as_ref()
            .map(|l| l.file.as_str()),
        Some("packages/a/package.json")
    );
}

#[test]
fn lockfile_missing_needs_a_dependency_entry() {
    let base = r#"{"dependencies":{"x":"^1.0.0"}}"#;
    let dev = r#"{"devDependencies":{"x":"^1.0.0"}}"#;
    let optional = r#"{"optionalDependencies":{"x":"^1.0.0"}}"#;
    let empty = r#"{"dependencies":{}}"#;
    for (text, expected) in [(base, 1), (dev, 1), (optional, 0), (empty, 0)] {
        let findings =
            check_dependencies(&[("package.json".to_string(), text.to_string())], Lang::En);
        assert_eq!(
            of(&findings, LOCKFILE_MISSING_ID).len(),
            expected,
            "{text}: {findings:#?}"
        );
    }
}

#[test]
fn package_json_findings_report_the_line_in_the_right_section() {
    let findings = check_dependencies(
        &[(
            "package.json".to_string(),
            fixture("package_from_url_vulnerable.json"),
        )],
        Lang::En,
    );
    let line_of = |name: &str| {
        of(&findings, DEPENDENCY_FROM_URL_ID)
            .into_iter()
            .find(|f| f.evidence.iter().any(|e| e.contains(name)))
            .and_then(|f| f.location.as_ref().map(|l| l.line))
    };
    assert_eq!(line_of("from-git-https"), Some(4));
    assert_eq!(line_of("from-branch"), Some(13));
    assert_eq!(line_of("dev-git"), Some(16));

    let duplicate = check_dependencies(
        &[(
            "package.json".to_string(),
            fixture("package_duplicate_sections.json"),
        )],
        Lang::En,
    );
    let found = of(&duplicate, DEPENDENCY_FROM_URL_ID);
    assert_eq!(found.len(), 2, "{duplicate:#?}");
    let line_of = |needle: &str| {
        found
            .iter()
            .find(|f| f.evidence.iter().any(|e| e.contains(needle)))
            .and_then(|f| f.location.as_ref().map(|l| l.line))
    };
    assert_eq!(line_of("/real.git"), Some(10));
    assert_eq!(line_of("/dev.git"), Some(13));
}

#[test]
fn every_lockfile_name_covers_the_package_and_parent_folders() {
    let package = fixture("package_lockfile_missing.json");
    for lockfile in [
        "package-lock.json",
        "npm-shrinkwrap.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "bun.lock",
        "bun.lockb",
    ] {
        for lock_path in [
            format!("packages/a/{lockfile}"),
            format!("packages/{lockfile}"),
            lockfile.to_string(),
        ] {
            let files = vec![
                ("packages/a/package.json".to_string(), package.clone()),
                (lock_path.clone(), String::new()),
            ];
            let findings = check_dependencies(&files, Lang::En);
            assert!(
                of(&findings, LOCKFILE_MISSING_ID).is_empty(),
                "{lock_path}: {findings:#?}"
            );
        }
        let files = vec![
            ("packages/a/package.json".to_string(), package.clone()),
            (format!("other/{lockfile}"), String::new()),
        ];
        let findings = check_dependencies(&files, Lang::En);
        assert_eq!(
            of(&findings, LOCKFILE_MISSING_ID).len(),
            1,
            "sibling {lockfile}: {findings:#?}"
        );
    }
}

#[test]
fn workspace_root_lockfile_and_left_out_lockfile_count_as_present() {
    let package = fixture("package_lockfile_missing.json");
    let files = vec![
        ("packages/a/package.json".to_string(), package.clone()),
        (
            "package-lock.json".to_string(),
            fixture("package-lock.json"),
        ),
    ];
    let findings = check_dependencies(&files, Lang::En);
    assert!(
        of(&findings, LOCKFILE_MISSING_ID).is_empty(),
        "{findings:#?}"
    );

    let files = vec![("packages/a/package.json".to_string(), package)];
    let facts = DependencyFacts {
        left_out_paths: vec!["yarn.lock".to_string()],
        limit_reached: false,
    };
    let findings = check_dependencies_with_facts(&files, &facts, Lang::En);
    assert!(
        of(&findings, LOCKFILE_MISSING_ID).is_empty(),
        "{findings:#?}"
    );

    let facts = DependencyFacts {
        left_out_paths: Vec::new(),
        limit_reached: true,
    };
    let dirty = check_dependencies_with_facts(
        &[(
            "package.json".to_string(),
            fixture("package_from_url_vulnerable.json"),
        )],
        &facts,
        Lang::En,
    );
    assert!(
        of(&dirty, LOCKFILE_MISSING_ID).is_empty(),
        "limit hit must hide lockfile_missing: {dirty:#?}"
    );
    assert!(
        !of(&dirty, DEPENDENCY_FROM_URL_ID).is_empty(),
        "limit hit must keep dependency_from_url: {dirty:#?}"
    );
}

#[test]
fn scan_codebase_accepts_large_and_binary_lockfiles() {
    let package = fixture("package_lockfile_missing.json");

    let large = Tmp::new();
    large.write("package.json", &package);
    let mut lock = vec![b' '; 2 * 1024 * 1024];
    lock[0] = b'{';
    lock[1] = b'}';
    large.write("package-lock.json", &lock);
    let report = scan_codebase_at(&large.0, &ScanOpts::default());
    assert!(
        of(&report.findings, LOCKFILE_MISSING_ID).is_empty(),
        "{:#?}",
        report.findings
    );

    let binary = Tmp::new();
    binary.write("package.json", &package);
    binary.write("bun.lockb", b"bun-lockb\0FAKE-binary-fixture");
    let report = scan_codebase_at(&binary.0, &ScanOpts::default());
    assert!(
        of(&report.findings, LOCKFILE_MISSING_ID).is_empty(),
        "{:#?}",
        report.findings
    );

    let missing = Tmp::new();
    missing.write("package.json", &package);
    let report = scan_codebase_at(&missing.0, &ScanOpts::default());
    assert_eq!(
        of(&report.findings, LOCKFILE_MISSING_ID).len(),
        1,
        "{:#?}",
        report.findings
    );
}

#[cfg(unix)]
#[test]
fn scan_codebase_counts_a_symlinked_lockfile_as_present() {
    let package = fixture("package_lockfile_missing.json");
    let tmp = Tmp::new();
    tmp.write("package.json", &package);
    tmp.write("real-lock.json", "{\n  \"lockfileVersion\": 3\n}\n");
    std::os::unix::fs::symlink("real-lock.json", tmp.0.join("package-lock.json"))
        .expect("create symlink");
    let report = scan_codebase_at(&tmp.0, &ScanOpts::default());
    assert!(
        of(&report.findings, LOCKFILE_MISSING_ID).is_empty(),
        "{:#?}",
        report.findings
    );
}

#[test]
fn scan_codebase_walk_limits_hide_lockfile_missing() {
    let package = fixture("package_lockfile_missing.json");

    let depth = Tmp::new();
    depth.write("package.json", &package);
    depth.write("a/b/c/deep.txt", "deep\n");
    let opts = ScanOpts {
        walk: WalkOpts {
            max_depth: 2,
            ..WalkOpts::default()
        },
        ..ScanOpts::default()
    };
    let report = scan_codebase_at(&depth.0, &opts);
    assert!(
        of(&report.findings, LOCKFILE_MISSING_ID).is_empty(),
        "depth limit: {:#?}",
        report.findings
    );

    let entries = Tmp::new();
    entries.write("package.json", &package);
    entries.write("z.txt", "last\n");
    let opts = ScanOpts {
        walk: WalkOpts {
            max_entries: 2,
            ..WalkOpts::default()
        },
        ..ScanOpts::default()
    };
    let report = scan_codebase_at(&entries.0, &opts);
    assert!(
        of(&report.findings, LOCKFILE_MISSING_ID).is_empty(),
        "entry limit: {:#?}",
        report.findings
    );
}

/// Unusual places for a token: an unescaped password, the path and the
/// fragment. Ordinary parts of the URL stay readable.
#[test]
fn tokens_in_the_path_fragment_or_a_broken_url_are_masked() {
    let evidence_of = |file: &str, text: String| -> Vec<String> {
        check_dependencies(&[(file.to_string(), text)], Lang::En)
            .into_iter()
            .filter(|f| f.rule_id == DEPENDENCY_FROM_URL_ID)
            .flat_map(|f| f.evidence)
            .collect()
    };
    let mixed = "FAKEtokEXAMPLE123";
    let lower = "fake0example0fake0example";
    let uuid = "00000000-fa4e-fa4e-fa4e-00000000fa4e";
    for (spec, want) in [
        (
            format!("git+https://user:ab/{mixed}@example.invalid/o/r.git"),
            "git+https://***@example.invalid/o/r.git",
        ),
        (
            format!("git+https://user:ab#{mixed}@example.invalid/o/r.git"),
            "git+https://***@example.invalid/o/r.git",
        ),
        (
            format!("git+https://user:12/{mixed}.x@example.invalid/o/r.git"),
            "git+https://***@example.invalid/o/r.git",
        ),
        (
            format!("https://example.invalid/{mixed}/o/x.tgz"),
            "https://example.invalid/***/o/x.tgz",
        ),
        (
            format!("https://example.invalid/{lower}/o/x.tgz"),
            "https://example.invalid/***/o/x.tgz",
        ),
        (
            format!("https://example.invalid/{uuid}/o/x.tgz"),
            "https://example.invalid/***/o/x.tgz",
        ),
        (
            format!("https://example.invalid/x.tgz#access_token={mixed}"),
            "https://example.invalid/x.tgz",
        ),
        (
            format!("https://example.invalid/x.tgz#{mixed}"),
            "https://example.invalid/x.tgz",
        ),
        (
            "git+https://example.invalid:8443/o/r.git@main".to_string(),
            "git+https://example.invalid:8443/o/r.git@main",
        ),
        (
            "git+https://example.invalid/o/my-library-v2-2024.git#main".to_string(),
            "git+https://example.invalid/o/my-library-v2-2024.git#main",
        ),
        (
            "my-company-2024/my-library-v2-2024#semver:^1.0".to_string(),
            "my-company-2024/my-library-v2-2024#semver:^1.0",
        ),
    ] {
        let text = serde_json::json!({"dependencies": {"dep": spec}}).to_string();
        assert_eq!(
            evidence_of("package.json", text),
            [format!("dep: {want}")],
            "{spec}"
        );
    }

    // Without a name, requirements take it from the URL.
    assert_eq!(
        evidence_of(
            "requirements.txt",
            format!(
                "https://example.invalid/{mixed}\n\
                 git+https://example.invalid/o/r.git#egg=pkg&token={mixed}\n"
            ),
        ),
        [
            "***: https://example.invalid/***",
            "pkg: git+https://example.invalid/o/r.git#egg=pkg",
        ]
    );
}

#[test]
fn url_tokens_never_reach_evidence_snippet_json_sarif_or_markdown() {
    let files = vec![
        (
            "package.json".to_string(),
            fixture("package_url_token.json"),
        ),
        (
            "requirements.txt".to_string(),
            fixture("requirements_url_token.txt"),
        ),
        ("package-lock.json".to_string(), String::new()),
    ];
    let report = scan_files_report(files, None);
    let found = of(&report.findings, DEPENDENCY_FROM_URL_ID);
    assert_eq!(found.len(), 9, "{:#?}", report.findings);

    let evidence: Vec<&str> = found
        .iter()
        .flat_map(|f| f.evidence.iter().map(String::as_str))
        .collect();
    for line in &evidence {
        assert!(!line.contains("FAKE_TOKEN"), "{line}");
        assert!(!line.contains("token="), "{line}");
        assert!(!line.contains("access_token="), "{line}");
        assert!(!line.contains("user:"), "{line}");
    }
    assert!(
        evidence.iter().any(|line| line.contains("token-package")
            && line.contains("git+https://example.invalid/org/repo.git")),
        "{evidence:#?}"
    );
    assert!(
        evidence.iter().any(|line| line.contains("tarball-token")
            && line.contains("https://example.invalid/pkg-1.0.0.tgz")),
        "{evidence:#?}"
    );
    assert!(
        evidence
            .iter()
            .any(|line| line.contains("github-token") && line.contains("github:owner/repo")),
        "{evidence:#?}"
    );
    assert!(
        evidence
            .iter()
            .any(|line| line.contains("gitlab-token") && line.contains("gitlab:owner/repo")),
        "{evidence:#?}"
    );
    assert!(
        evidence
            .iter()
            .any(|line| line.contains("bitbucket-token") && line.contains("bitbucket:owner/repo")),
        "{evidence:#?}"
    );
    assert!(
        evidence.iter().any(|line| line.contains("git-colon-token")
            && line.contains("git+ssh:example.invalid/org/repo.git")),
        "{evidence:#?}"
    );
    assert!(
        evidence.iter().any(|line| line.contains("token-req")
            && line.contains("git+https://example.invalid/org/repo.git")),
        "{evidence:#?}"
    );
    assert!(
        evidence.iter().any(|line| line.contains("token-editable")
            && line.contains("https://example.invalid/pkg-1.0.0.tgz")),
        "{evidence:#?}"
    );
    assert!(
        evidence.iter().any(|line| line.contains("later-token")
            && line.contains("https://example.invalid/first-1.0.0.tgz")
            && !line.contains("second.tgz")),
        "{evidence:#?}"
    );

    for finding in found {
        let location = finding.location.as_ref().expect("location");
        assert!(location.snippet.is_empty(), "{location:?}");
        assert!(
            location
                .snippet
                .iter()
                .all(|line| !line.contains("FAKE_TOKEN")),
            "{location:?}"
        );
    }

    let json = serde_json::to_string(&report).expect("json");
    assert!(!json.contains("FAKE_TOKEN"), "{json}");
    let sarif = to_sarif(&report);
    assert!(!sarif.contains("FAKE_TOKEN"), "{sarif}");
    let markdown = to_markdown(&report, Lang::En);
    assert!(!markdown.contains("FAKE_TOKEN"), "{markdown}");
}

#[test]
fn dependency_findings_are_suppressible() {
    let files = vec![
        (
            "package.json".to_string(),
            fixture("package_from_url_vulnerable.json"),
        ),
        (
            "requirements.txt".to_string(),
            fixture("requirements_from_url_vulnerable.txt"),
        ),
    ];
    let report = scan_files_report(
        files.clone(),
        Some("# reviewed\npackage.json\nrequirements.txt\n"),
    );
    assert!(
        report
            .findings
            .iter()
            .all(|f| !DEPENDENCY_RULE_IDS.contains(&f.rule_id.as_str())),
        "{:#?}",
        report.findings
    );
    assert!(
        report
            .suppressed
            .iter()
            .any(|s| s.rule_id == DEPENDENCY_FROM_URL_ID),
        "{:#?}",
        report.suppressed
    );

    let requirements = "# zwei-ignore: supply_chain.dependency_from_url reviewed\ngit+https://example.invalid/repo.git\n";
    let report = scan_files_report(
        vec![("requirements.txt".to_string(), requirements.to_string())],
        None,
    );
    assert!(
        of(&report.findings, DEPENDENCY_FROM_URL_ID).is_empty(),
        "{:#?}",
        report.findings
    );
    assert!(
        report
            .suppressed
            .iter()
            .any(|s| s.rule_id == DEPENDENCY_FROM_URL_ID),
        "{:#?}",
        report.suppressed
    );
}

#[test]
fn crlf_gives_the_same_dependency_findings_as_lf() {
    let package = fixture("package_from_url_vulnerable.json");
    let requirements = fixture("requirements_from_url_vulnerable.txt");
    let files = [
        ("package.json".to_string(), package),
        ("requirements.txt".to_string(), requirements),
    ];
    let lf = scan_files_report(files.to_vec(), None);
    let crlf_files: Vec<(String, String)> = files
        .iter()
        .map(|(path, text)| (path.clone(), text.replace('\n', "\r\n")))
        .collect();
    let crlf = scan_files_report(crlf_files, None);
    assert_eq!(lf.findings, crlf.findings);
    assert_eq!(lf.suppressed, crlf.suppressed);
}
