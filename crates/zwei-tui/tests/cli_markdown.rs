//! M5.2: `zwei code <PATH> --format md`, run as a binary against the fixture
//! repo `fixtures/code_repo/`, which holds a fake AWS access key.

use std::path::PathBuf;
use std::process::{Command, Output};

fn code_repo() -> PathBuf {
    [env!("CARGO_MANIFEST_DIR"), "tests", "fixtures", "code_repo"]
        .iter()
        .collect()
}

/// The full fake key, read from the fixture so this file holds no secret.
fn aws_secret() -> String {
    std::fs::read_to_string(code_repo().join("app.js"))
        .expect("read app.js")
        .trim()
        .to_string()
}

fn run(args: &[&str]) -> Output {
    let repo = code_repo();
    Command::new(env!("CARGO_BIN_EXE_zwei"))
        .arg("code")
        .arg(&repo)
        .args(args)
        .output()
        .expect("failed to run zwei")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).expect("not utf-8")
}

fn check(md: &str) {
    assert!(md.starts_with("# Zweihander report\n"), "{md}");
    for h in [
        "## Target and time",
        "## Executive summary",
        "## Findings",
        "## Skipped and info",
        "## Context and suppressions",
        "## Notes",
    ] {
        assert!(md.contains(h), "missing {h}:\n{md}");
    }
    let secret = aws_secret();
    assert!(!secret.is_empty());
    assert!(!md.contains(&secret), "secret leaked:\n{md}");
    // The evidence is the mask only; the location line carries the path once.
    assert!(md.contains("AKIA…(20)"), "mask missing:\n{md}");
    assert!(
        !md.contains("app.js:1 AKIA…(20)"),
        "evidence must not repeat the path:\n{md}"
    );
    // No Fingerprint (64 hex characters).
    let mut run = 0;
    for c in md.chars() {
        run = if c.is_ascii_hexdigit() { run + 1 } else { 0 };
        assert!(run < 64, "fingerprint-like hex in output:\n{md}");
    }
}

#[test]
fn md_to_stdout() {
    let out = run(&["--format", "md"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let md = text(&out.stdout);
    check(&md);
    assert!(
        md.contains("app.js"),
        "the fixture Finding is missing:\n{md}"
    );
}

#[test]
fn md_to_file_matches_stdout() {
    let dir = std::env::temp_dir().join(format!("zwei-cli-md-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("report.md");
    let out = run(&["--format", "md", "-o", file.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(out.stdout.is_empty());
    let md = std::fs::read_to_string(&file).expect("report file");
    let _ = std::fs::remove_dir_all(&dir);
    check(&md);
    let stdout = text(&run(&["--format", "md"]).stdout);
    // The finish time may differ between two runs; compare the rest.
    let strip = |s: &str| -> Vec<String> {
        s.lines()
            .filter(|l| !l.starts_with("- Finished"))
            .map(str::to_string)
            .collect()
    };
    assert_eq!(strip(&md), strip(stdout.trim_end_matches('\n')));
}

#[test]
fn exit_code_matches_other_formats() {
    for threshold in ["critical", "high", "info"] {
        let codes: Vec<Option<i32>> = ["md", "text", "json"]
            .iter()
            .map(|f| run(&["--format", f, "--fail-on", threshold]).status.code())
            .collect();
        assert!(
            codes.iter().all(|c| *c == codes[0]),
            "exit codes differ for {threshold}: {codes:?}"
        );
    }
}

#[test]
fn lang_id_changes_headings() {
    let out = run(&["--format", "md", "--lang", "id"]);
    assert_eq!(out.status.code(), Some(0));
    let md = text(&out.stdout);
    assert!(md.contains("## Ringkasan eksekutif"), "{md}");
    assert!(!md.contains("## Executive summary"));
}
