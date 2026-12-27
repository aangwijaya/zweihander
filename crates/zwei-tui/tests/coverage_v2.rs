//! Acceptance tests for Report v2: a Code scan records its Coverage.
//!
//! Only the `zwei` binary and its JSON are used, so this file also compiles
//! against a version without Coverage and fails there by assertion. Files are
//! made at runtime; `fixtures/coverage_v2/version_1.json` is a real version 1
//! Report of `fixtures/code_repo/` (one fake AWS key).

#![cfg(unix)]

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

use serde_json::{Value, json};

static COUNTER: AtomicU32 = AtomicU32::new(0);
const MIB: usize = 1024 * 1024;
/// Latin-1 `é`: text for a human, not UTF-8.
const LATIN1: &[u8] = b"name = 'caf\xe9'\n";

struct Tmp(PathBuf);

impl Tmp {
    fn new() -> Tmp {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("zwei-cov-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("repo")).unwrap();
        std::fs::create_dir_all(root.join("home")).unwrap();
        Tmp(root)
    }

    /// A repo with one normal file, so every scan has something to check.
    fn repo() -> Tmp {
        let tmp = Tmp::new();
        tmp.write("ok.txt", b"hello\n");
        tmp
    }

    fn root(&self) -> PathBuf {
        self.0.join("repo")
    }

    fn path(&self, rel: impl AsRef<Path>) -> PathBuf {
        self.root().join(rel)
    }

    fn write(&self, rel: impl AsRef<Path>, content: &[u8]) {
        let path = self.path(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    /// A file next to the repo, not in it.
    fn save(&self, name: &str, content: &str) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, content).unwrap();
        path
    }

    fn zwei(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_zwei"))
            .args(args)
            .arg("--allow-root")
            .env("HOME", self.0.join("home"))
            .current_dir(self.root())
            .stdin(Stdio::null())
            .output()
            .expect("run zwei")
    }

    fn stdout(&self, args: &[&str]) -> String {
        let out = self.zwei(args);
        assert_eq!(out.status.code(), Some(0), "{args:?}: {out:?}");
        String::from_utf8(out.stdout).expect("stdout is UTF-8")
    }

    fn json(&self, args: &[&str]) -> Value {
        let mut all = args.to_vec();
        all.extend(["--format", "json"]);
        serde_json::from_str(&self.stdout(&all)).expect("stdout is JSON")
    }

    /// The Coverage of `zwei code .`.
    fn scan(&self) -> Value {
        coverage(&self.json(&["code", "."]))
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn codebase(report: &Value) -> &Value {
    report["targets"]
        .as_array()
        .expect("targets")
        .iter()
        .find(|t| t["kind"] == "codebase")
        .expect("a codebase Target")
}

fn coverage(report: &Value) -> Value {
    codebase(report)["coverage"].clone()
}

/// The JSON of a Coverage with only the given counts above zero.
fn expected(state: &str, counts: &[(&str, u64)], limits: (bool, bool), missed: Value) -> Value {
    let mut skipped = json!({
        "binary": 0, "minified": 0, "symlink": 0, "too_large": 0,
        "unreadable": 0, "duplicate": 0, "archive": 0
    });
    for (name, count) in counts {
        skipped[*name] = json!(count);
    }
    json!({
        "state": state,
        "skipped": skipped,
        "entry_limit": limits.0,
        "depth_limit": limits.1,
        "missed": missed,
    })
}

fn partial(count: &str, path: &str, reason: &str) -> Value {
    expected(
        "partial",
        &[(count, 1)],
        (false, false),
        json!([{"path": path, "reason": reason}]),
    )
}

fn complete(counts: &[(&str, u64)]) -> Value {
    expected("complete", counts, (false, false), json!([]))
}

fn text_over_1_mib() -> Vec<u8> {
    b"some words\n".repeat(MIB / 11 + 1)
}

fn lock(path: &Path) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o000)).unwrap();
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn version_1() -> Value {
    let path = fixtures().join("coverage_v2/version_1.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// The contents of `fixtures/code_repo/` in a new repo.
fn code_repo() -> Tmp {
    let tmp = Tmp::new();
    for name in [".gitignore", "app.js"] {
        let from = fixtures().join("code_repo").join(name);
        std::fs::copy(from, tmp.path(name)).unwrap();
    }
    tmp
}

// ------------------------------------------------------------------ states

#[test]
fn a_clean_repo_is_complete() {
    let tmp = Tmp::repo();
    let report = tmp.json(&["code", "."]);
    assert_eq!(report["version"], 3);
    assert_eq!(coverage(&report), complete(&[]));
    assert!(
        tmp.stdout(&["code", "."])
            .contains("\ncoverage: complete\n")
    );
}

#[test]
fn text_over_1_mib_is_partial() {
    let tmp = Tmp::repo();
    tmp.write("data/big.js", &text_over_1_mib());
    assert_eq!(
        tmp.scan(),
        partial("too_large", "data/big.js", "larger than 1 MiB")
    );
}

#[test]
fn a_file_that_is_not_utf8_is_partial() {
    let tmp = Tmp::repo();
    tmp.write("latin.py", LATIN1);
    assert_eq!(tmp.scan(), partial("unreadable", "latin.py", "not UTF-8"));
}

#[test]
fn a_file_name_that_is_not_utf8_is_partial() {
    let tmp = Tmp::repo();
    tmp.write(OsStr::from_bytes(b"caf\xe9.txt"), b"hello\n");
    let report = tmp.json(&["code", "."]);
    assert_eq!(codebase(&report)["files_scanned"], 1);
    assert_eq!(
        coverage(&report),
        partial("unreadable", "caf\u{fffd}.txt", "not UTF-8")
    );
}

#[test]
fn a_file_without_permission_is_partial() {
    let tmp = Tmp::repo();
    tmp.write("locked.txt", b"hello\n");
    lock(&tmp.path("locked.txt"));
    if std::fs::read(tmp.path("locked.txt")).is_ok() {
        return; // root reads everything
    }
    assert_eq!(
        tmp.scan(),
        partial("unreadable", "locked.txt", "unreadable")
    );
}

#[test]
fn a_folder_without_permission_is_partial() {
    let tmp = Tmp::repo();
    tmp.write("sub/locked/a.txt", b"hello\n");
    let folder = tmp.path("sub/locked");
    lock(&folder);
    let root = std::fs::read_dir(&folder).is_ok();
    let found = tmp.scan();
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o755)).unwrap();
    if root {
        return;
    }
    assert_eq!(found, partial("unreadable", "sub/locked", "unreadable"));
}

#[test]
fn more_than_100_names_for_one_file_is_partial() {
    let tmp = Tmp::repo();
    tmp.write("link-000.txt", b"same\n");
    for i in 1..101 {
        std::fs::hard_link(
            tmp.path("link-000.txt"),
            tmp.path(format!("link-{i:03}.txt")),
        )
        .unwrap();
    }
    assert_eq!(
        tmp.scan(),
        partial("duplicate", "link-100.txt", "over 100 names for one file")
    );
}

#[test]
fn a_folder_below_the_depth_limit_is_partial() {
    let tmp = Tmp::repo();
    tmp.write(format!("{}deep.txt", "d/".repeat(65)), b"hello\n");
    assert_eq!(
        tmp.scan(),
        expected("partial", &[], (false, true), json!([]))
    );
    assert!(
        tmp.stdout(&["code", "."])
            .contains("coverage: partial (depth limit reached)")
    );
}

#[test]
fn files_that_are_only_counted_stay_complete() {
    let big_binary = {
        let mut bytes = text_over_1_mib();
        bytes[100] = 0;
        bytes
    };
    let minified = "a".repeat(2000);

    let tmp = Tmp::repo();
    tmp.write("a.bin", b"abc\0def");
    assert_eq!(tmp.scan(), complete(&[("binary", 1)]));

    let tmp = Tmp::repo();
    tmp.write("video.mp4", &big_binary);
    assert_eq!(tmp.scan(), complete(&[("binary", 1)]));

    let tmp = Tmp::repo();
    tmp.write("app.min.js", minified.as_bytes());
    assert_eq!(tmp.scan(), complete(&[("minified", 1)]));

    let tmp = Tmp::repo();
    std::os::unix::fs::symlink("ok.txt", tmp.path("link.txt")).unwrap();
    std::os::unix::fs::symlink("/nowhere", tmp.path("dangling")).unwrap();
    assert_eq!(tmp.scan(), complete(&[("symlink", 2)]));
}

#[test]
fn files_left_out_from_the_start_are_not_counted() {
    let tmp = Tmp::repo();
    tmp.write(".gitignore", b"ignored/\n");
    tmp.write("ignored/latin.py", LATIN1);
    tmp.write("node_modules/x/latin.py", LATIN1);
    tmp.write("inner/.git/HEAD", b"ref: refs/heads/main\n");
    tmp.write("inner/latin.py", LATIN1);
    let report = tmp.json(&["code", "."]);
    assert_eq!(coverage(&report), complete(&[]));
    let nested = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule_id"] == "config.nested_git_repository" && f["status"] == "skipped")
        .count();
    assert_eq!(nested, 1, "the nested repository keeps its own Finding");
}

#[test]
fn at_most_20_missed_files_are_listed_sorted() {
    let tmp = Tmp::repo();
    for i in (0..25).rev() {
        tmp.write(format!("f{i:02}.py"), LATIN1);
    }
    let missed: Vec<Value> = (0..20)
        .map(|i| json!({"path": format!("f{i:02}.py"), "reason": "not UTF-8"}))
        .collect();
    assert_eq!(
        tmp.scan(),
        expected(
            "partial",
            &[("unreadable", 25)],
            (false, false),
            json!(missed)
        )
    );
}

// ---------------------------------------------------------------- versions

#[test]
fn a_version_1_report_is_unknown() {
    let tmp = Tmp::new();
    let mut claims_complete = version_1();
    claims_complete["targets"][0]["coverage"] = complete(&[("binary", 3)]);
    for (name, value) in [("v1.json", version_1()), ("claims.json", claims_complete)] {
        let file = tmp.save(name, &value.to_string());
        let file = file.to_str().unwrap();
        let report = tmp.json(&["--report", file]);
        assert_eq!(report["version"], 3, "{name}");
        assert_eq!(codebase(&report)["files_scanned"], 2, "{name}");
        let mut findings = version_1()["findings"].clone();
        for finding in findings.as_array_mut().unwrap() {
            finding["service"] = Value::Null;
        }
        assert_eq!(report["findings"], findings, "{name}");
        assert_eq!(
            coverage(&report),
            expected("unknown", &[], (false, false), json!([])),
            "{name}"
        );
        for format in ["text", "md"] {
            let text = tmp.stdout(&["--report", file, "--format", format]);
            assert!(text.contains("coverage: unknown"), "{name}: {text}");
        }
    }
}

#[test]
fn a_version_1_baseline_hides_only_known_findings() {
    let tmp = code_repo();
    let baseline = tmp.save("v1.json", &version_1().to_string());
    let baseline = baseline.to_str().unwrap();
    let args = [
        "code",
        ".",
        "--baseline",
        baseline,
        "--fail-on",
        "high",
        "--format",
        "json",
    ];

    let out = tmp.zwei(&args);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(coverage(&report), complete(&[]), "from the scan itself");
    assert_eq!(failed(&report), Vec::<String>::new());

    std::fs::copy(tmp.path("app.js"), tmp.path("new.js")).unwrap();
    let out = tmp.zwei(&args);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(failed(&report), ["new.js"]);
}

/// Files of the failed Findings.
fn failed(report: &Value) -> Vec<String> {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["status"] == "fail")
        .map(|f| f["location"]["file"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn version_4_and_broken_json_are_exit_3() {
    let tmp = Tmp::repo();
    let mut newer = version_1();
    newer["version"] = json!(4);
    let newer = tmp.save("v4.json", &newer.to_string());
    let broken = tmp.save("broken.json", "{\"version\": 2,");
    for file in [&newer, &broken] {
        let file = file.to_str().unwrap();
        for args in [&["--report", file][..], &["code", ".", "--baseline", file]] {
            let out = tmp.zwei(args);
            assert_eq!(out.status.code(), Some(3), "{args:?}: {out:?}");
        }
    }
    let out = tmp.zwei(&["--report", newer.to_str().unwrap()]);
    let message = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        message.contains("newer than supported version 3"),
        "{message}"
    );
}

#[test]
fn a_current_report_survives_unchanged() {
    let tmp = code_repo();
    tmp.write("latin.py", LATIN1);
    tmp.write("a.bin", b"\0");
    let written = tmp.json(&["code", "."]);
    assert_eq!(coverage(&written)["state"], "partial");
    let file = tmp.save("saved.json", &written.to_string());
    assert_eq!(tmp.json(&["--report", file.to_str().unwrap()]), written);
}

#[test]
fn default_mode_keeps_the_coverage() {
    let tmp = Tmp::repo();
    std::fs::create_dir_all(tmp.path(".git")).unwrap();
    tmp.write("latin.py", LATIN1);
    let report = tmp.json(&["--no-host"]);
    assert_eq!(report["targets"].as_array().unwrap().len(), 2);
    assert_eq!(
        coverage(&report),
        partial("unreadable", "latin.py", "not UTF-8")
    );
    assert!(
        tmp.stdout(&["--format", "text", "--no-host"])
            .contains("\n  not checked: latin.py (not UTF-8)\n")
    );
}

// ------------------------------------------------------------------ output

#[test]
fn text_and_markdown_name_every_missed_file() {
    let tmp = Tmp::repo();
    tmp.write("a.bin", b"\0");
    tmp.write("big.js", &text_over_1_mib());
    tmp.write("latin.py", LATIN1);

    let text = tmp.stdout(&["code", "."]);
    let lines: Vec<&str> = text.lines().take(4).collect();
    assert_eq!(
        lines,
        [
            ". (1 files)",
            "coverage: partial (1 larger than 1 MiB, 1 unreadable or not UTF-8, 1 binary)",
            "  not checked: big.js (larger than 1 MiB)",
            "  not checked: latin.py (not UTF-8)",
        ],
        "{text}"
    );

    let md = tmp.stdout(&["code", ".", "--format", "md"]);
    assert!(
        md.contains(
            "- Codebase: `.`\n  \
             - coverage: partial (1 larger than 1 MiB, 1 unreadable or not UTF-8, 1 binary)\n  \
             - not checked: `big.js` (larger than 1 MiB)\n  \
             - not checked: `latin.py` (not UTF-8)\n"
        ),
        "{md}"
    );

    let id = tmp.stdout(&["code", ".", "--lang", "id"]);
    assert!(
        id.contains("\n  tidak diperiksa: latin.py (bukan UTF-8)\n"),
        "{id}"
    );
}

#[test]
fn file_names_cannot_add_lines_or_markup() {
    let tmp = Tmp::repo();
    tmp.write("a\n# fake ` \u{1b}[31m\u{200f}<b>.py", LATIN1);
    let shown = "a\\u{A}# fake ` \\u{1B}[31m\\u{200F}<b>.py";

    let text = tmp.stdout(&["code", "."]);
    assert!(
        text.contains(&format!("\n  not checked: {shown} (not UTF-8)\n")),
        "{text}"
    );
    let md = tmp.stdout(&["code", ".", "--format", "md"]);
    assert!(
        md.contains(&format!("\n  - not checked: ``{shown}`` (not UTF-8)\n")),
        "{md}"
    );
    for out in [text, md] {
        assert!(!out.contains(['\u{1b}', '\u{200f}']), "{out:?}");
        assert!(!out.lines().any(|l| l.starts_with("# fake")), "{out}");
    }

    // A Report file can hold any text as reason.
    let mut report = tmp.json(&["code", "."]);
    report["targets"][0]["coverage"]["missed"][0]["reason"] = json!("x)\n# fake <img> \u{1b}[31m");
    let file = tmp.save("reason.json", &report.to_string());
    for format in ["text", "md"] {
        let out = tmp.stdout(&["--report", file.to_str().unwrap(), "--format", format]);
        assert!(!out.contains('\u{1b}'), "{out:?}");
        assert!(!out.lines().any(|l| l.starts_with("# fake")), "{out}");
        assert!(format == "text" || !out.contains("<img>"), "{out}");
    }
}

#[test]
fn coverage_does_not_change_the_exit_code() {
    for (repo, code) in [(Tmp::repo(), 0), (code_repo(), 1)] {
        let args = ["code", ".", "--fail-on", "low", "--format", "json"];
        repo.write(
            ".gitignore",
            b".env*\n!.env.example\n.aider*\n.specstory/\n",
        );
        let before = repo.zwei(&args);
        repo.write("latin.py", LATIN1);
        let after = repo.zwei(&args);
        let states: Vec<Value> = [&before, &after]
            .map(|o| serde_json::from_slice(&o.stdout).unwrap())
            .iter()
            .map(|r| coverage(r)["state"].clone())
            .collect();
        assert_eq!(states, ["complete", "partial"]);
        assert_eq!(before.status.code(), Some(code), "{before:?}");
        assert_eq!(after.status.code(), Some(code), "{after:?}");
    }
}
