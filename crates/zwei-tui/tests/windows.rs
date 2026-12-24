//! M7W.3: `zwei.exe` as a user runs it.

#![cfg(windows)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

use zwei_tui::os::{home, plain, program_name};
use zwei_tui::tui::editor_command;
use zwei_tui::ui::home_relative;

static COUNTER: AtomicU32 = AtomicU32::new(0);

struct Tmp(PathBuf);

impl Tmp {
    fn new() -> Tmp {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("zwei-exe-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("src")).unwrap();
        let token = format!("ghp_{}", "FAKEa1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6");
        std::fs::write(
            root.join("src").join("app.js"),
            format!("const t = \"{token}\";\r\n"),
        )
        .unwrap();
        Tmp(root)
    }

    fn zwei(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_zwei"))
            .args(args)
            .current_dir(&self.0)
            .stdin(Stdio::null())
            .output()
            .expect("run zwei")
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).expect("UTF-8")
}

#[test]
fn code_scan_report_and_baseline() {
    let tmp = Tmp::new();
    let out = tmp.zwei(&["code", ".", "--fail-on", "critical"]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(
        text(&out.stdout).contains("secrets.github_pat src/app.js:1 "),
        "{}",
        text(&out.stdout)
    );

    let out = tmp.zwei(&["code", ".", "--format", "json", "-o", "r.json"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let out = tmp.zwei(&["--report", "r.json"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(text(&out.stdout).contains("secrets.github_pat"));
    std::fs::rename(tmp.0.join("r.json"), tmp.0.join("src").join("r.json")).unwrap();
    let out = tmp.zwei(&["code", ".", "--baseline", r"src\r.json", "--fail-on", "low"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
}

#[test]
fn without_a_command_only_the_repo_is_scanned() {
    let tmp = Tmp::new();
    let out = tmp.zwei(&["--format", "json"]);
    // The temp folder of a CI runner is not in a git repo.
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(out.stdout.is_empty());
    assert!(text(&out.stderr).contains("zwei code <PATH>"));

    std::fs::create_dir(tmp.0.join(".git")).unwrap();
    let out = tmp.zwei(&["--format", "json"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let kinds: Vec<_> = report["targets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["kind"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, ["codebase"]);
}

#[test]
fn host_and_coding_agents_are_exit_2_with_one_line() {
    let tmp = Tmp::new();
    for args in [&["host"][..], &["coding-agents"], &["host", "--no-sudo"]] {
        let out = tmp.zwei(args);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {out:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
        let why = text(&out.stderr);
        assert!(why.contains("WSL"), "{why}");
        assert_eq!(why.trim_end().lines().count(), 1, "{why}");
    }
    let help = text(&tmp.zwei(&["--help"]).stdout);
    assert!(help.contains("ON WINDOWS"), "{help}");
}

#[test]
fn paths_have_no_verbatim_prefix() {
    let tmp = Tmp::new();
    let real = std::fs::canonicalize(&tmp.0).unwrap();
    assert!(real.to_str().unwrap().starts_with(r"\\?\"));
    let shown = plain(real);
    assert!(!shown.to_str().unwrap().contains(r"\\?\"), "{shown:?}");
    assert!(shown.join("src").join("app.js").is_file());

    for (path, want) in [
        (r"\\?\UNC\server\share\x", r"\\server\share\x"),
        (
            r"\\?\Volume{0f}\x", // no other name
            r"\\?\Volume{0f}\x",
        ),
        (r"C:\x", r"C:\x"),
    ] {
        assert_eq!(plain(PathBuf::from(path)), Path::new(want));
    }
}

#[test]
fn editors_are_recognised_with_their_windows_names() {
    assert_eq!(program_name(r"C:\Apps\Code.cmd"), "code");
    assert_eq!(program_name("hx.EXE"), "hx");
    let tmp = Tmp::new();
    let home = home().expect("USERPROFILE");
    let cmd = editor_command(None, Some("code.cmd"), &home, &tmp.0, "src/app.js", 3).unwrap();
    assert_eq!(cmd.program, "code.cmd");
    assert_eq!(cmd.args[0], "-g");
    let file = cmd.args[1].to_str().unwrap();
    assert!(file.ends_with(r"\src\app.js:3"), "{file}");
    assert!(!file.contains(r"\\?\"), "{file}");
    assert!(editor_command(None, Some("vim"), &home, &tmp.0, r"..\x", 1).is_err());
}

#[test]
fn the_header_shortens_the_home_folder() {
    let home = Path::new(r"C:\Users\demo");
    let show = |path: &str| home_relative(Path::new(path), Some(home));
    assert_eq!(show(r"C:\Users\demo\projects\toko"), r"~\projects\toko");
    assert_eq!(show(r"C:\Users\demo"), "~");
    assert_eq!(show(r"C:\Users\demo2\x"), r"C:\Users\demo2\x");
    assert_eq!(show(r"D:\work"), r"D:\work");
}
