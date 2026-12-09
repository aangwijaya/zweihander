//! Acceptance tests for M3.3: secrets in "safe" locations are at least High,
//! and `secrets.env_example_value` flags real-looking values in `.env.example`.

use std::path::PathBuf;

use zwei_code::rules::load_rules;
use zwei_code::{RISKY_SECRET_PATHS, ScanOpts, scan_files};
use zwei_core::{Finding, Severity, Target};

const ENV_EXAMPLE_VALUE: &str = "secrets.env_example_value";
const MARK: &str = "location often assumed safe";

fn fixture(name: &str) -> String {
    let path: PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "tests",
        "fixtures",
        "secrets_risky_paths",
        name,
    ]
    .iter()
    .collect();
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn scan(files: Vec<(&str, String)>) -> Vec<Finding> {
    let opts = ScanOpts {
        extra_rules: load_rules(&fixture("rules.toml"), "rules.toml").expect("load rules"),
        ..ScanOpts::default()
    };
    let target = Target::Codebase {
        path: "x".into(),
        git_commit: None,
        files_scanned: 0,
    };
    let files = files.into_iter().map(|(p, t)| (p.to_string(), t));
    scan_files(files, target, None, &opts, &mut |_| {})
        .expect("scan")
        .findings
}

fn of<'a>(findings: &'a [Finding], rule: &str, path: &str) -> Vec<&'a Finding> {
    findings
        .iter()
        .filter(|f| f.rule_id == rule && f.location.as_ref().is_some_and(|l| l.file == path))
        .collect()
}

#[test]
fn medium_secret_in_risky_paths_becomes_high_with_evidence() {
    let text = fixture("medium.txt");
    let paths = ["tests/fixtures/x.ts", "scratch.py", ".env.example"];
    let findings = scan(paths.iter().map(|p| (*p, text.clone())).collect());
    for path in paths {
        let hits = of(&findings, "secrets.risky_medium", path);
        assert_eq!(hits.len(), 1, "{path}");
        assert_eq!(hits[0].severity, Severity::High, "{path}");
        assert!(
            hits[0].evidence.iter().any(|e| e.contains(MARK)),
            "{path}: {:?}",
            hits[0].evidence
        );
    }
}

#[test]
fn medium_secret_elsewhere_keeps_its_severity() {
    let findings = scan(vec![("src/app.ts", fixture("medium.txt"))]);
    let hits = of(&findings, "secrets.risky_medium", "src/app.ts");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].severity, Severity::Medium);
    assert!(!hits[0].evidence.iter().any(|e| e.contains(MARK)));
}

#[test]
fn critical_secret_in_risky_path_stays_critical() {
    let findings = scan(vec![("tests/fixtures/x.ts", fixture("critical.txt"))]);
    let hits = of(&findings, "secrets.risky_critical", "tests/fixtures/x.ts");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].severity, Severity::Critical);
}

#[test]
fn risky_paths_list_is_exposed() {
    assert_eq!(RISKY_SECRET_PATHS.len(), 19);
    assert!(RISKY_SECRET_PATHS.contains(&"**/.env.example"));
    assert!(RISKY_SECRET_PATHS.contains(&"**/*.ipynb"));
}

#[test]
fn env_example_value_is_found_and_masked() {
    let value = "q8Zx3Lm9FAKEv2Kd7Rt5Wp1Y";
    let findings = scan(vec![(".env.example", fixture("env_value.txt"))]);
    let hits = of(&findings, ENV_EXAMPLE_VALUE, ".env.example");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].severity, Severity::High);
    let shown = format!("{:?}", hits[0]);
    assert!(!shown.contains(value), "secret must be masked: {shown}");
}

#[test]
fn placeholders_are_not_found() {
    let findings = scan(vec![(".env.example", fixture("placeholders.txt"))]);
    assert!(
        of(&findings, ENV_EXAMPLE_VALUE, ".env.example").is_empty(),
        "{findings:?}"
    );
}

#[test]
fn same_value_in_dotenv_does_not_trigger_the_rule() {
    let findings = scan(vec![(".env", fixture("env_value.txt"))]);
    assert!(findings.iter().all(|f| f.rule_id != ENV_EXAMPLE_VALUE));
}
