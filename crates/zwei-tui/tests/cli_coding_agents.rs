//! Acceptance tests for M4.8: `zwei coding-agents`, run as a binary with
//! `HOME` pointing at a fake home made under `std::env::temp_dir()`.

// Coding Agents are not available on Windows.
#![cfg(unix)]

use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use zwei_core::{Report, Status, Target};

static COUNTER: AtomicU32 = AtomicU32::new(0);
const SECRET: &str = "FAKEsecret1234";

struct Home(PathBuf);

impl Home {
    fn new(files: &[(&str, &str)]) -> Home {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("zwei-cli-ca-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let home = Home(root);
        for (path, contents) in files {
            home.write(path, contents);
        }
        home
    }

    fn write(&self, path: &str, contents: &str) {
        let full = self.0.join(path);
        std::fs::create_dir_all(full.parent().unwrap()).unwrap();
        std::fs::write(full, contents).unwrap();
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run_with(home: &str, args: &[&str]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_zwei"))
        .arg("coding-agents")
        .args(args)
        .arg("--allow-root")
        .env("HOME", home)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn zwei");
    let start = Instant::now();
    loop {
        if child.try_wait().unwrap().is_some() {
            return child.wait_with_output().unwrap();
        }
        if start.elapsed() > Duration::from_secs(30) {
            let _ = child.kill();
            panic!("zwei coding-agents hung");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn run(home: &Home, args: &[&str]) -> Output {
    run_with(home.0.to_str().unwrap(), args)
}

fn text(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn json(home: &Home, args: &[&str]) -> Report {
    let mut all = vec!["--format", "json"];
    all.extend_from_slice(args);
    let out = run(home, &all);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("stdout is not a Report")
}

const ALL_TOOLS: [(&str, &str); 5] = [
    (".claude/keep", ""),
    (".codex/keep", ""),
    (".gemini/settings.json", "{}"),
    (".config/opencode/keep", ""),
    (".jcode/keep", ""),
];

#[test]
fn five_coding_agents_each_with_a_trifecta() {
    let home = Home::new(&ALL_TOOLS);
    let out = run(&home, &[]);
    assert_eq!(out.status.code(), Some(0));
    let t = text(&out);
    for name in [
        "Claude Code",
        "Codex CLI",
        "Gemini CLI",
        "OpenCode",
        "Jcode",
    ] {
        assert!(t.contains(name), "{name} missing in:\n{t}");
        assert!(
            t.contains(&format!("Lethal Trifecta: {name}")),
            "no trifecta for {name} in:\n{t}"
        );
    }
    assert!(t.contains("Coding Agents of zwei-cli-ca-"), "{t}");
    let score = t.lines().find_map(|l| l.strip_prefix("Hardening Score: "));
    let score: u8 = score.unwrap().parse().expect("a score, not `-`");
    assert!((1..100).contains(&score), "{t}");
    assert!(t.contains("fail: "), "{t}");

    // With a key in reach the trifecta stays High in a container too.
    home.write(".ssh/id_ed25519", "FAKE EXAMPLE key\n");
    let report = json(&home, &[]);
    assert!(matches!(report.targets[0], Target::CodingAgents { .. }));
    let trifectas = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "coding_agents.lethal_trifecta")
        .count();
    assert_eq!(trifectas, 5);
    let paths: Vec<&str> = report.attack_paths.iter().map(|p| p.id.as_str()).collect();
    assert_eq!(paths, ["content_to_credentials:developer"]);
    let value: serde_json::Value = serde_json::to_value(&report).unwrap();
    assert_eq!(value["targets"][0]["kind"], "coding_agents");
}

#[test]
fn empty_home_exits_zero_without_failures() {
    let home = Home::new(&[]);
    let out = run(&home, &[]);
    assert_eq!(out.status.code(), Some(0));
    let report = json(&home, &[]);

    // The Inventory also looks in the fixed system directories
    // (`/usr/local/bin`, ...), so a Coding Agent installed on the machine
    // running this test is legitimately found even in an empty home. Only
    // those may fail; nothing else.
    let system: Vec<&str> = [
        ("claude", "Claude Code"),
        ("codex", "Codex CLI"),
        ("gemini", "Gemini CLI"),
        ("opencode", "OpenCode"),
        ("jcode", "Jcode"),
    ]
    .into_iter()
    .filter(|(bin, _)| {
        ["/usr/local/bin", "/usr/bin", "/opt/homebrew/bin"]
            .iter()
            .any(|dir| std::fs::symlink_metadata(Path::new(dir).join(bin)).is_ok())
    })
    .map(|(_, name)| name)
    .collect();
    for f in report.findings.iter().filter(|f| f.status == Status::Fail) {
        let about = format!("{} {}", f.title, f.evidence.join(" "));
        assert!(
            system.iter().any(|name| about.contains(name)),
            "unexpected failure in an empty home: {about}"
        );
    }
    if system.is_empty() {
        assert!(text(&out).contains("fail: 0 "), "{}", text(&out));
    }
}

#[test]
fn lang_shell_history_and_output_file() {
    let home = Home::new(&[
        (".claude/keep", ""),
        (
            ".bash_history",
            "claude --dangerously-skip-permissions\nls\n",
        ),
    ]);
    let en = text(&run(&home, &[]));
    assert!(en.contains("Hardening Score"));
    let id = text(&run(&home, &["--lang", "id"]));
    assert!(id.contains("Coding Agent milik"), "{id}");
    assert!(id.contains("Skor Hardening"), "{id}");
    assert!(!id.contains("Hardening Score"));
    // The Findings follow the language too, not only the labels.
    let title = |r: &Report| {
        let f = r.findings.iter();
        f.filter(|f| f.rule_id == "coding_agents.inventory")
            .map(|f| f.title.clone())
            .next()
            .unwrap()
    };
    assert_eq!(title(&json(&home, &[])), "Coding Agent installed");
    assert_eq!(
        title(&json(&home, &["--lang", "id"])),
        "Coding Agent terpasang"
    );

    let has_history = |r: &Report| {
        r.findings
            .iter()
            .any(|f| f.rule_id == "coding_agents.shell.history")
    };
    assert!(!has_history(&json(&home, &[])));
    assert!(has_history(&json(&home, &["--shell-history"])));

    let file = std::env::temp_dir().join(format!("zwei-cli-ca-out-{}.txt", std::process::id()));
    let _ = std::fs::remove_file(&file);
    let out = run(&home, &["-o", file.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stdout.is_empty());
    let written = std::fs::read_to_string(&file).unwrap();
    assert!(written.contains("Coding Agents of"));
    let _ = std::fs::remove_file(&file);
}

#[test]
fn bad_arguments_and_home() {
    let home = Home::new(&[]);
    assert_eq!(run(&home, &["--format", "sarif"]).status.code(), Some(2));
    assert_eq!(run(&home, &["--bogus"]).status.code(), Some(2));
    assert_eq!(run(&home, &["extra"]).status.code(), Some(2));
    // `.` exists, so only the absolute-path check can refuse it.
    for relative in ["relative/home", ".", ""] {
        assert_eq!(run_with(relative, &[]).status.code(), Some(3));
    }
    for incomplete in ["--format", "-o", "--lang"] {
        let out = Command::new(env!("CARGO_BIN_EXE_zwei"))
            .args(["coding-agents", incomplete])
            .env("HOME", &home.0)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{incomplete}");
    }
    assert_eq!(run(&home, &["--lang", "fr"]).status.code(), Some(2));
    let file = home.0.join("file");
    std::fs::write(&file, "").unwrap();
    assert_eq!(run_with(file.to_str().unwrap(), &[]).status.code(), Some(3));
    assert_eq!(
        run(&home, &["-o", "/nonexistent-zwei/out"]).status.code(),
        Some(3)
    );
}

#[test]
fn failures_are_sorted_by_severity() {
    let home = Home::new(&ALL_TOOLS);
    home.write(".ssh/id_ed25519", "FAKE EXAMPLE key\n");
    let t = text(&run(&home, &[]));
    let rank = |l: &&str| {
        ["critical ", "high ", "medium ", "low ", "info "]
            .iter()
            .position(|s| l.starts_with(s))
    };
    let failed: Vec<usize> = t
        .lines()
        .filter(|l| l.contains(" content ") || l.contains(" local "))
        .filter_map(|l| rank(&l))
        .collect();
    assert!(failed.len() >= 5, "{t}");
    assert!(failed.is_sorted(), "{t}");
    // Inside a container (/.dockerenv or /run/.containerenv) the Lethal
    // Trifecta drops from critical to high, so the top may be either.
    assert!(failed[0] <= 1, "{t}");
    assert!(*failed.last().unwrap() >= 3, "{t}");
}

#[test]
fn control_characters_in_config_names_are_escaped() {
    let home = Home::new(&[(
        ".claude.json",
        r#"{"mcpServers":{"a\u001b[2Jb\nfake line\u202e":{"command":"node"}}}"#,
    )]);
    let t = text(&run(&home, &[]));
    assert!(t.contains("[2Jb"), "{t}");
    assert!(!t.contains('\u{1b}') && !t.contains('\u{202e}'), "{t:?}");
    assert!(!t.lines().any(|l| l.starts_with("fake line")), "{t}");
}

/// Only root can exercise this; the test container runs as root.
#[test]
fn root_is_refused_without_allow_root() {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let is_root = zwei_code::euid_from_status(&status) == Some(0);
    let home = Home::new(&[]);
    let out = Command::new(env!("CARGO_BIN_EXE_zwei"))
        .arg("coding-agents")
        .env("HOME", &home.0)
        .output()
        .unwrap();
    let want = if is_root { Some(2) } else { Some(0) };
    assert_eq!(out.status.code(), want);
    assert_eq!(
        run_with("/nonexistent-zwei-home", &[]).status.code(),
        Some(3)
    );
}

#[test]
fn secrets_never_appear() {
    let home = Home::new(&[
        (
            ".claude.json",
            &format!(
                r#"{{"mcpServers":{{
                  "a":{{"command":"node","args":["s.js"],"env":{{"API_KEY":"{SECRET}"}}}},
                  "b":{{"type":"http","url":"https://example.com/mcp","headers":{{"Authorization":"Bearer {SECRET}"}}}}
                }}}}"#
            ),
        ),
        (".codex/keep", ""),
        (
            ".bashrc",
            &format!("alias c='claude --dangerously-skip-permissions {SECRET}'\n"),
        ),
        (
            ".bash_history",
            &format!("export TOKEN={SECRET}\nclaude --dangerously-skip-permissions {SECRET}\n"),
        ),
        (".ssh/id_ed25519", &format!("{SECRET}\n")),
        (
            ".aws/credentials",
            &format!("aws_secret_access_key = {SECRET}\n"),
        ),
    ]);
    for args in [
        &["--shell-history"][..],
        &["--shell-history", "--format", "json"],
    ] {
        let out = run(&home, args);
        assert_eq!(out.status.code(), Some(0));
        assert!(
            !text(&out).contains(SECRET),
            "leaked with {args:?}:\n{}",
            text(&out)
        );
    }
}

type Snapshot = BTreeMap<PathBuf, (u32, i64, i64, Vec<u8>)>;

fn snapshot(root: &Path) -> Snapshot {
    let mut map = Snapshot::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let meta = std::fs::symlink_metadata(&path).unwrap();
            let body = if meta.is_file() {
                std::fs::read(&path).unwrap()
            } else {
                Vec::new()
            };
            map.insert(
                path.clone(),
                (meta.mode(), meta.mtime(), meta.mtime_nsec(), body),
            );
            if meta.is_dir() {
                stack.push(path);
            }
        }
    }
    map
}

#[test]
fn scan_is_read_only() {
    let home = Home::new(&ALL_TOOLS);
    home.write(".bashrc", "alias c='codex --yolo'\n");
    home.write(".bash_history", "codex --yolo\n");
    home.write(".ssh/id_ed25519", "FAKE EXAMPLE key\n");
    let before = snapshot(&home.0);
    let out = run(&home, &["--shell-history"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(before, snapshot(&home.0));
}

#[test]
fn symlinked_and_fifo_configs_are_skipped_without_hanging() {
    let home = Home::new(&[(".claude/keep", ""), (".codex/keep", ""), (".real", "{}")]);
    std::os::unix::fs::symlink(".real", home.0.join(".claude/settings.json")).unwrap();
    let fifo = home.0.join(".codex/config.toml");
    let status = Command::new("mkfifo").arg(&fifo).status().expect("mkfifo");
    assert!(status.success());

    let report = json(&home, &[]);
    let skipped: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.status == Status::Skipped)
        .collect();
    for path in [".claude/settings.json", ".codex/config.toml"] {
        let hits = skipped
            .iter()
            .filter(|f| f.rule_id == "coding_agents.config_unreadable")
            .filter(|f| f.evidence.iter().any(|e| e == path));
        assert_eq!(hits.count(), 1, "{path}: {skipped:?}");
    }
    let t = text(&run(&home, &[]));
    assert!(t.lines().any(|l| l.starts_with("skipped ")), "{t}");
}
