//! M5.2: `zwei code <PATH> --format md`, run as a binary against the fixture
//! repo `fixtures/code_repo/`, which holds a fake AWS access key.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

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

fn temp_git_repo() -> TempDir {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "zwei-cli-md-secret-{}-{nanos}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(dir.join(".git")).expect("create git dir");
    std::fs::create_dir_all(dir.join("static")).expect("create static dir");
    std::fs::write(
        dir.join(".git/HEAD"),
        "0123456789abcdef0123456789abcdef01234567",
    )
    .expect("write HEAD");
    let fixture: PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "..",
        "zwei-code",
        "tests",
        "fixtures",
        "snippet_sanitize",
        "static",
        ".mcp.json",
    ]
    .iter()
    .collect();
    let content = std::fs::read_to_string(&fixture).expect("read reproduction fixture");
    std::fs::write(dir.join("static/.mcp.json"), content).expect("write .mcp.json");
    TempDir(dir)
}

/// Reproduction 1: the agent-config Finding's snippet covers both sensitive
/// values, which no token Rule matched. Markdown and JSON must still not
/// carry them in full, and the Finding must stay listed.
#[test]
fn md_and_json_mask_unmatched_sensitive_values_in_snippets() {
    let repo = temp_git_repo();
    let path = repo.to_str().expect("utf-8 repo path");
    for format in ["md", "json"] {
        let out = Command::new(env!("CARGO_BIN_EXE_zwei"))
            .args(["code", path, "--format", format])
            .output()
            .expect("failed to run zwei");
        assert_eq!(
            out.status.code(),
            Some(0),
            "{format}: {}",
            text(&out.stderr)
        );
        let stdout = text(&out.stdout);
        for (name, value) in [
            ("first value", "_FAKE_mcp_value_one"),
            ("second value", "_FAKE_mcp_value_two"),
        ] {
            assert!(
                !stdout.contains(value),
                "{format}: reproduction 1 {name} leaked in stdout"
            );
        }
        assert!(
            stdout.contains("ai_leak.agent_config_in_web_root"),
            "{format}: the agent-config Finding is missing"
        );
    }
}
