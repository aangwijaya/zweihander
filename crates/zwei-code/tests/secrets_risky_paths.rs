//! Acceptance tests for M3.3: secrets in "safe" locations are at least High,
//! and `secrets.env_example_value` flags real-looking values in `.env.example`.

use std::path::PathBuf;

use zwei_code::rules::load_rules;
use zwei_code::{RISKY_SECRET_PATHS, ScanOpts, scan_files};
use zwei_core::fingerprint::shannon_entropy;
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
        coverage: zwei_core::Coverage::default(),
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

/// One path per glob, matched by that glob only.
const GLOB_PATHS: &[(&str, &str)] = &[
    ("**/.env.example", "a/.env.example"),
    ("**/.env.sample", ".env.sample"),
    ("**/.env.template", "a/.env.template"),
    ("**/test/**", "src/test/java/A.java"),
    ("**/tests/**", "tests/a.ts"),
    ("**/__tests__/**", "src/__tests__/a.ts"),
    ("**/spec/**", "spec/a.rb"),
    ("**/fixtures/**", "fixtures/a.json"),
    ("**/scratch/**", "scratch/a.py"),
    ("**/playground/**", "playground/a.ts"),
    ("**/sandbox/**", "sandbox/a.ts"),
    ("**/tmp/**", "tmp/a.ts"),
    ("**/scratch.*", "a/scratch.py"),
    ("**/try.*", "try.py"),
    ("**/test.*", "test.js"),
    ("**/*_test.*", "pkg/a_test.go"),
    ("**/*.test.*", "a/b.test.ts"),
    ("**/*.spec.*", "a.spec.ts"),
    ("**/*.ipynb", "nb/x.ipynb"),
];

#[test]
fn every_risky_glob_raises_and_names_itself() {
    let globs: Vec<&str> = GLOB_PATHS.iter().map(|(g, _)| *g).collect();
    assert_eq!(globs, RISKY_SECRET_PATHS);
    let text = fixture("medium.txt");
    let findings = scan(GLOB_PATHS.iter().map(|(_, p)| (*p, text.clone())).collect());
    for (glob, path) in GLOB_PATHS {
        let hits = of(&findings, "secrets.risky_medium", path);
        assert_eq!(hits.len(), 1, "{path}");
        assert_eq!(hits[0].severity, Severity::High, "{path}");
        let want = format!("{MARK}: {glob}");
        assert!(hits[0].evidence.contains(&want), "{path}: want {want}");
    }
}

#[test]
fn similar_names_are_not_risky() {
    let paths = ["src/latest.ts", "src/contest/a.ts", "src/retry.ts"];
    let findings = scan(paths.map(|p| (p, fixture("medium.txt"))).to_vec());
    for path in paths {
        let hits = of(&findings, "secrets.risky_medium", path);
        assert_eq!(hits.len(), 1, "{path}");
        assert_eq!(hits[0].severity, Severity::Medium, "{path}");
    }
}

#[test]
fn only_secrets_are_raised() {
    let path = "tests/a.ts";
    let text = format!("{}// rnote_abcdefgh\n", fixture("medium.txt"));
    let findings = scan(vec![(path, text)]);
    let secret = of(&findings, "secrets.risky_medium", path);
    assert_eq!(secret[0].severity, Severity::High);
    let note = of(&findings, "ai_leak.risky_note", path);
    assert_eq!(note.len(), 1);
    assert_eq!(note[0].severity, Severity::Medium);
    assert!(!note[0].evidence.iter().any(|e| e.contains(MARK)));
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

/// Scans each line as its own `.env.example`, in one scan. Returns the number
/// of `secrets.env_example_value` Findings per line.
fn env_example_hits(lines: &[String]) -> Vec<usize> {
    let paths: Vec<String> = (0..lines.len())
        .map(|i| format!("d{i}/.env.example"))
        .collect();
    let files = paths.iter().zip(lines);
    let findings = scan(files.map(|(p, l)| (p.as_str(), l.clone())).collect());
    for (path, line) in paths.iter().zip(lines) {
        let value = line.split_once('=').expect("KEY=value").1;
        for hit in of(&findings, ENV_EXAMPLE_VALUE, path) {
            assert!(!format!("{hit:?}").contains(value), "not masked: {line}");
        }
    }
    let hits = |p: &String| of(&findings, ENV_EXAMPLE_VALUE, p).len();
    paths.iter().map(hits).collect()
}

/// Each value passes the length and entropy checks, so only `allow` drops it.
#[test]
fn harmless_values_are_dropped_by_allow() {
    let lines: Vec<String> = fixture("allowed.txt").lines().map(String::from).collect();
    for line in &lines {
        let value = line.split_once('=').expect("KEY=value").1;
        assert!(value.len() >= 12, "{line}: too short to test allow");
        assert!(shannon_entropy(value) > 3.5, "{line}: entropy too low");
    }
    for (line, hits) in lines.iter().zip(env_example_hits(&lines)) {
        assert_eq!(hits, 0, "{line}");
    }
}

#[test]
fn secrets_shaped_like_harmless_values_are_found() {
    let text = fixture("not_allowed.txt");
    let lines: Vec<String> = text.lines().map(|v| format!("KEY={v}")).collect();
    for (line, hits) in lines.iter().zip(env_example_hits(&lines)) {
        assert_eq!(hits, 1, "{line}");
    }
}

#[test]
fn every_example_file_and_export_is_covered() {
    let paths = [".env.example", "a/.env.sample", ".env.template"];
    let text = format!("export {}", fixture("env_value.txt"));
    let findings = scan(paths.map(|p| (p, text.clone())).to_vec());
    for path in paths {
        assert_eq!(of(&findings, ENV_EXAMPLE_VALUE, path).len(), 1, "{path}");
    }
}
