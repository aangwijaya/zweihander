//! Acceptance tests for M5.6: running the TUI. Export, editor command,
//! threaded scans with generations, text fallback, and a real pty run.

use std::ffi::OsString;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use zwei_core::fingerprint::Matched;
use zwei_core::report::markdown::to_markdown;
use zwei_core::{
    Area, AttackPath, AttackStep, Category, Confidence, Exposure, Finding, HostInfo, Lang,
    Location, Report, ScanEvent, Severity, Status, Target,
};
use zwei_tui::app::{App, ExportFormat, ViewKind};
use zwei_tui::context::{APPLIED_CRYPTO_LONG, Context, REPO_IS_PUBLIC};
use zwei_tui::scan::{Job, Scans};
use zwei_tui::tui::{EditorCommand, editor_command, export, export_path, safe_name};

static COUNTER: AtomicU32 = AtomicU32::new(0);

/// A fresh directory under the system temp dir, removed on drop.
struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("zwei-tui-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        Dir(zwei_tui::os::plain(std::fs::canonicalize(root).unwrap()))
    }

    fn write(&self, rel: &str, contents: &str) -> PathBuf {
        let full = self.0.join(rel);
        std::fs::create_dir_all(full.parent().unwrap()).unwrap();
        std::fs::write(&full, contents).unwrap();
        full
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        #[cfg(unix)]
        let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755));
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn finding(i: usize, area: Area) -> Finding {
    Finding {
        rule_id: format!("rule.r{i}"),
        fingerprint: format!("fp{i}"),
        area,
        category: if area == Area::Code {
            Category::Secrets
        } else {
            Category::Mcp
        },
        severity: Severity::High,
        status: Status::Fail,
        confidence: Confidence::Medium,
        exposure: Exposure::Internet,
        assumptions: vec![REPO_IS_PUBLIC.to_string()],
        title: format!("Title {i}"),
        description: "desc".into(),
        evidence: vec!["ghp_EXAMPLE****".into()],
        remediation: "fix it".into(),
        location: Some(Location {
            file: format!("src/f{i}.ts"),
            line: 3,
            column: 1,
            snippet: vec!["x".into()],
        }),
        http: None,
        cwe: vec!["CWE-798".into()],
        owasp: vec![],
        cvss: None,
        needs_root: false,
        service: None,
    }
}

fn report(findings: Vec<Finding>, target: Target) -> Report {
    Report {
        version: zwei_core::REPORT_VERSION,
        zwei_version: "0".into(),
        targets: vec![target],
        started_at: 1,
        finished_at: 2,
        findings,
        attack_paths: vec![],
        baseline_hidden: None,
        applied_context: vec![],
        suppressed: vec![],
    }
}

fn code_target() -> Target {
    Target::Codebase {
        path: ".".into(),
        git_commit: None,
        files_scanned: 1,
        coverage: zwei_core::Coverage::default(),
    }
}

fn agents_target() -> Target {
    Target::CodingAgents {
        users: vec!["u".into()],
        platform: "linux".into(),
    }
}

fn started(target: Target) -> ScanEvent {
    started_total(target, 1)
}

fn started_total(target: Target, total_rules: usize) -> ScanEvent {
    ScanEvent::Started {
        target,
        total_rules,
        started_at: 1,
        zwei_version: "0".into(),
    }
}

fn host_target() -> Target {
    Target::Host(HostInfo {
        hostname: "EXAMPLE-host".into(),
        os: "linux".into(),
        kernel: "6.0".into(),
        euid: 1000,
    })
}

// ------------------------------------------------------------------ export

#[test]
fn export_json_equals_report_and_markdown_equals_to_markdown() {
    let dir = Dir::new("export");
    let r = report(vec![finding(1, Area::Code)], code_target());

    let json = export(
        &dir.0,
        "toko",
        1_764_655_260,
        &r,
        ExportFormat::Json,
        Lang::En,
    )
    .unwrap();
    assert_eq!(json, dir.0.join("zwei-toko-1764655260.json"));
    let back: Report = serde_json::from_str(&std::fs::read_to_string(&json).unwrap()).unwrap();
    assert_eq!(back, r);
    #[cfg(unix)]
    assert_eq!(
        std::fs::metadata(&json).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let md = export(
        &dir.0,
        "toko",
        1_764_655_260,
        &r,
        ExportFormat::Markdown,
        Lang::Id,
    )
    .unwrap();
    assert_eq!(md, dir.0.join("zwei-toko-1764655260.md"));
    assert_eq!(
        std::fs::read_to_string(&md).unwrap(),
        to_markdown(&r, Lang::Id)
    );
    #[cfg(unix)]
    assert_eq!(
        std::fs::metadata(&md).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn export_path_is_in_dir() {
    let p = export_path(Path::new("/w"), "toko", 7, ExportFormat::Markdown);
    assert_eq!(p, PathBuf::from("/w/zwei-toko-7.md"));
    let p = export_path(Path::new("/w"), "toko", 7, ExportFormat::Json);
    assert_eq!(p, PathBuf::from("/w/zwei-toko-7.json"));
}

#[cfg(unix)]
#[test]
fn export_never_overwrites_files_or_symlinks() {
    let dir = Dir::new("export-exist");
    let r = report(vec![], code_target());
    let first = dir.write("zwei-a-5.json", "KEEP");
    let victim = dir.write("victim.txt", "VICTIM");
    symlink(&victim, dir.0.join("zwei-a-5-2.json")).unwrap();
    symlink(dir.0.join("missing"), dir.0.join("zwei-a-5-3.json")).unwrap();

    let got = export(&dir.0, "a", 5, &r, ExportFormat::Json, Lang::En).unwrap();
    assert_eq!(got, dir.0.join("zwei-a-5-4.json"));
    assert_eq!(std::fs::read_to_string(first).unwrap(), "KEEP");
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "VICTIM");
    assert!(!dir.0.join("missing").exists());

    for n in 5..=9 {
        dir.write(&format!("zwei-a-5-{n}.json"), "KEEP");
    }
    let err = export(&dir.0, "a", 5, &r, ExportFormat::Json, Lang::En);
    assert!(err.is_err(), "all names taken must be an error");
    for n in 4..=9 {
        let text = std::fs::read_to_string(dir.0.join(format!("zwei-a-5-{n}.json"))).unwrap();
        assert!(n == 4 || text == "KEEP");
    }
}

#[test]
fn odd_folder_names_become_safe() {
    for raw in [
        "../x", "my repo", "toko🦀", "-rf", "", ".hidden", "🦀", "a/b\nc",
    ] {
        let name = safe_name(raw);
        assert!(!name.is_empty(), "{raw:?}");
        assert!(name.chars().count() <= 40, "{raw:?}");
        assert!(
            name.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')),
            "{raw:?} -> {name:?}"
        );
        assert!(!name.starts_with('.') && !name.starts_with('-'), "{name:?}");
    }
    assert_eq!(safe_name("../x"), "x");
    assert_eq!(safe_name("my repo"), "my-repo");
    assert_eq!(safe_name("-rf"), "rf");
    assert_eq!(safe_name(&"a".repeat(100)).len(), 40);

    // The odd name is used as is in the exported file name.
    let dir = Dir::new("export-odd");
    let r = report(vec![], code_target());
    let p = export(&dir.0, "../x", 1, &r, ExportFormat::Json, Lang::En).unwrap();
    assert_eq!(p.parent().unwrap(), dir.0);
    assert_eq!(p.file_name().unwrap(), "zwei-x-1.json");
}

#[test]
fn export_to_unwritable_dir_is_an_error() {
    let dir = Dir::new("export-ro");
    let r = report(vec![], code_target());
    let missing = dir.0.join("does-not-exist");
    assert!(export(&missing, "a", 1, &r, ExportFormat::Json, Lang::En).is_err());

    #[cfg(unix)]
    {
        std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(0o500)).unwrap();
        // root can write anyway; then only the missing-dir case above applies.
        let probe = std::fs::File::create(dir.0.join("probe"));
        if probe.is_err() {
            assert!(export(&dir.0, "a", 1, &r, ExportFormat::Markdown, Lang::En).is_err());
        }
    }
}

// ------------------------------------------------------------------ editor

fn editor_repo() -> (Dir, Dir) {
    let home = Dir::new("home");
    let root = Dir::new("repo");
    root.write("src/app.ts", "let x = 1;\n");
    (home, root)
}

fn os(args: &[String]) -> Vec<OsString> {
    args.iter().map(OsString::from).collect()
}

#[test]
fn editor_table() {
    let (home, root) = editor_repo();
    let file = root.0.join("src").join("app.ts");
    let f = file.display().to_string();
    for (ed, args) in [
        ("code", vec!["-g".to_string(), format!("{f}:12")]),
        ("code-insiders", vec!["-g".into(), format!("{f}:12")]),
        ("codium", vec!["-g".into(), format!("{f}:12")]),
        ("cursor", vec!["-g".into(), format!("{f}:12")]),
        ("hx", vec![format!("{f}:12")]),
        ("vim", vec!["+12".into(), f.clone()]),
        ("nano", vec!["+12".into(), f.clone()]),
    ] {
        let cmd = editor_command(None, Some(ed), &home.0, &root.0, "src/app.ts", 12).unwrap();
        assert_eq!(
            cmd,
            EditorCommand {
                program: ed.into(),
                args: os(&args),
                cwd: home.0.clone(),
            },
            "{ed}"
        );
    }
}

#[test]
fn visual_wins_and_editor_args_are_kept() {
    let (home, root) = editor_repo();
    let f = root.0.join("src").join("app.ts").display().to_string();
    let cmd = editor_command(
        Some("code -w"),
        Some("vim"),
        &home.0,
        &root.0,
        "src/app.ts",
        2,
    )
    .unwrap();
    assert_eq!(cmd.program, "code");
    assert_eq!(cmd.args, os(&["-w".into(), "-g".into(), format!("{f}:2")]));

    let cmd = editor_command(Some("  "), Some("vim"), &home.0, &root.0, "src/app.ts", 2).unwrap();
    assert_eq!(cmd.program, "vim");

    let err = editor_command(None, None, &home.0, &root.0, "src/app.ts", 2);
    assert!(err.is_err());
    let err = editor_command(Some(""), Some(""), &home.0, &root.0, "src/app.ts", 2);
    assert!(err.is_err());
}

#[test]
fn no_shell_args_are_literal() {
    let (home, root) = editor_repo();
    let f = root.0.join("src").join("app.ts").display().to_string();
    let cmd = editor_command(
        None,
        Some("vim; rm -rf x"),
        &home.0,
        &root.0,
        "src/app.ts",
        4,
    )
    .unwrap();
    assert_eq!(cmd.program, "vim;");
    assert_eq!(
        cmd.args,
        os(&["rm".into(), "-rf".into(), "x".into(), "+4".into(), f])
    );
    assert_eq!(cmd.cwd, home.0);
}

#[cfg(unix)]
#[test]
fn refuses_outside_symlink_fifo_missing() {
    let (home, root) = editor_repo();
    let outside = Dir::new("outside");
    outside.write("secret.txt", "x");
    symlink(outside.0.join("secret.txt"), root.0.join("link.txt")).unwrap();
    symlink(&outside.0, root.0.join("linkdir")).unwrap();
    symlink(root.0.join("src"), root.0.join("insidelink")).unwrap();
    std::fs::create_dir_all(root.0.join("dir")).unwrap();
    let fifo = Command::new("/usr/bin/mkfifo")
        .arg(root.0.join("pipe"))
        .status();
    let have_fifo = fifo.map(|s| s.success()).unwrap_or(false);

    let outside_abs = outside.0.join("secret.txt").display().to_string();
    let mut bad = vec![
        "../outside/secret.txt",
        outside_abs.as_str(),
        "link.txt",
        "linkdir/secret.txt",
        "insidelink/app.ts",
        "dir",
        "missing.ts",
        "src/../../x",
    ];
    if have_fifo {
        bad.push("pipe");
    }
    for file in bad {
        let r = editor_command(None, Some("vim"), &home.0, &root.0, file, 1);
        assert!(r.is_err(), "{file} must be refused, got {r:?}");
    }
}

#[test]
fn odd_file_names_are_safe_absolute_paths() {
    let (home, root) = editor_repo();
    for name in ["-rf", "+1", "with space.ts", "new\nline.ts"] {
        if cfg!(windows) && name.contains('\n') {
            continue; // not a valid name there
        }
        root.write(name, "x");
        let cmd = editor_command(None, Some("vim"), &home.0, &root.0, name, 9).unwrap();
        let path = root.0.join(name);
        assert_eq!(cmd.args, vec![OsString::from("+9"), path.clone().into()]);
        assert!(path.is_absolute());
        let cmd = editor_command(None, Some("code"), &home.0, &root.0, name, 9).unwrap();
        let mut joined = path.into_os_string();
        joined.push(":9");
        assert_eq!(cmd.args, vec![OsString::from("-g"), joined]);
        assert!(Path::new(&cmd.args[1]).is_absolute());
    }
}

// ------------------------------------------------------------------- scans

fn wait(scans: &mut Scans, app: &mut App) {
    let start = Instant::now();
    while scans.is_running() {
        scans.poll(app);
        assert!(start.elapsed() < Duration::from_secs(10), "scan hung");
        std::thread::sleep(Duration::from_millis(5));
    }
    scans.poll(app);
}

fn job(area: Area, ids: Vec<usize>) -> Job {
    let target = if area == Area::Code {
        code_target()
    } else {
        agents_target()
    };
    Job::new(area, Context::default(), move |emit| {
        emit(started(target.clone()));
        let fs: Vec<Finding> = ids.iter().map(|&i| finding(i, area)).collect();
        for f in &fs {
            emit(ScanEvent::Finding { finding: f.clone() });
        }
        Ok(report(fs, target))
    })
}

#[test]
fn host_progress_counts_for_the_host_area() {
    let mut app = App::new();
    let mut scans = Scans::new();
    let (sent_tx, sent_rx) = mpsc::channel::<()>();
    let (end_tx, end_rx) = mpsc::channel::<()>();
    let host = Job::new(Area::Host, Context::default(), move |emit| {
        emit(started_total(host_target(), 40));
        emit(ScanEvent::Progress {
            index: 10,
            rule_id: "host.ssh_config".into(),
            rule_name: "SSH".into(),
        });
        sent_tx.send(()).unwrap();
        end_rx.recv().unwrap();
        Ok(report(vec![], host_target()))
    });
    app.start_scan();
    scans.start(vec![host]);
    sent_rx.recv().unwrap();
    scans.poll(&mut app);
    assert_eq!(app.area_progress(Area::Host), (10, 40));
    assert_eq!(app.area_progress(Area::CodingAgents), (0, 0));
    assert_eq!(app.progress(), (10, 40));
    assert_eq!(app.progress_label(), "SSH");
    end_tx.send(()).unwrap();
    wait(&mut scans, &mut app);
    assert!(!app.is_scanning());
}

#[test]
fn host_and_coding_agents_progress_keep_their_areas() {
    let mut app = App::new();
    let mut scans = Scans::new();
    let (host_go_tx, host_go_rx) = mpsc::channel::<()>();
    let (host_sent_tx, host_sent_rx) = mpsc::channel::<()>();
    let (host_end_tx, host_end_rx) = mpsc::channel::<()>();
    let (agents_sent_tx, agents_sent_rx) = mpsc::channel::<()>();
    let (agents_end_tx, agents_end_rx) = mpsc::channel::<()>();
    let host = Job::new(Area::Host, Context::default(), move |emit| {
        emit(started_total(host_target(), 40));
        host_go_rx.recv().unwrap();
        emit(ScanEvent::Progress {
            index: 30,
            rule_id: "host.ssh_config".into(),
            rule_name: "SSH".into(),
        });
        host_sent_tx.send(()).unwrap();
        host_end_rx.recv().unwrap();
        Ok(report(vec![], host_target()))
    });
    let agents = Job::new(Area::CodingAgents, Context::default(), move |emit| {
        emit(started_total(agents_target(), 18));
        emit(ScanEvent::Progress {
            index: 5,
            rule_id: "claude_code".into(),
            rule_name: "Claude Code".into(),
        });
        agents_sent_tx.send(()).unwrap();
        agents_end_rx.recv().unwrap();
        Ok(report(vec![], agents_target()))
    });
    app.start_scan();
    scans.start(vec![host, agents]);
    agents_sent_rx.recv().unwrap();
    host_go_tx.send(()).unwrap();
    host_sent_rx.recv().unwrap();
    scans.poll(&mut app);
    assert_eq!(app.area_progress(Area::Host), (30, 40));
    assert_eq!(app.area_progress(Area::CodingAgents), (5, 18));
    assert_eq!(app.progress(), (35, 58));
    let (host_done, host_total) = app.area_progress(Area::Host);
    let (agents_done, agents_total) = app.area_progress(Area::CodingAgents);
    assert!(host_done <= host_total && agents_done <= agents_total);
    host_end_tx.send(()).unwrap();
    agents_end_tx.send(()).unwrap();
    wait(&mut scans, &mut app);
}

#[test]
fn rescan_drops_old_host_progress_when_it_arrives_late() {
    let mut app = App::new();
    let mut scans = Scans::new();
    let (old_ready_tx, old_ready_rx) = mpsc::channel::<()>();
    let (old_go_tx, old_go_rx) = mpsc::channel::<()>();
    let (old_late_tx, old_late_rx) = mpsc::channel::<()>();
    let (old_end_tx, old_end_rx) = mpsc::channel::<()>();
    let old = Job::new(Area::Host, Context::default(), move |emit| {
        emit(started_total(host_target(), 40));
        emit(ScanEvent::Progress {
            index: 10,
            rule_id: "host.ssh_config".into(),
            rule_name: "SSH".into(),
        });
        old_ready_tx.send(()).unwrap();
        old_go_rx.recv().unwrap();
        emit(ScanEvent::Progress {
            index: 30,
            rule_id: "host.ssh_config".into(),
            rule_name: "SSH".into(),
        });
        old_late_tx.send(()).unwrap();
        old_end_rx.recv().unwrap();
        Ok(report(vec![], host_target()))
    });
    app.start_scan();
    scans.start(vec![old]);
    old_ready_rx.recv().unwrap();
    scans.poll(&mut app);
    assert_eq!(app.area_progress(Area::Host), (10, 40));

    let (new_sent_tx, new_sent_rx) = mpsc::channel::<()>();
    let (new_end_tx, new_end_rx) = mpsc::channel::<()>();
    let new = Job::new(Area::Code, Context::default(), move |emit| {
        emit(started_total(code_target(), 60));
        emit(ScanEvent::Progress {
            index: 1,
            rule_id: "code.file".into(),
            rule_name: "src/a.ts".into(),
        });
        new_sent_tx.send(()).unwrap();
        new_end_rx.recv().unwrap();
        Ok(report(vec![], code_target()))
    });
    app.start_scan();
    scans.start(vec![new]);
    old_go_tx.send(()).unwrap();
    old_late_rx.recv().unwrap();
    new_sent_rx.recv().unwrap();
    scans.poll(&mut app);
    assert_eq!(app.area_progress(Area::Host), (0, 0));
    assert_eq!(app.area_progress(Area::Code), (1, 60));
    assert_eq!(app.progress(), (1, 60));
    old_end_tx.send(()).unwrap();
    new_end_tx.send(()).unwrap();
    wait(&mut scans, &mut app);
    assert_eq!(app.report().unwrap().targets.len(), 1);
}

#[test]
fn two_scans_finish_and_merge() {
    let mut app = App::new();
    let mut scans = Scans::new();
    app.start_scan();
    scans.start(vec![
        job(Area::Code, vec![1, 2]),
        job(Area::CodingAgents, vec![3]),
    ]);
    wait(&mut scans, &mut app);
    assert!(!app.is_scanning());
    let r = app.report().expect("merged report");
    assert_eq!(r.findings.len(), 3);
    assert_eq!(r.targets.len(), 2);
    assert_eq!(app.findings().len(), 3);
}

#[test]
fn one_scan_fails_the_other_finishes() {
    for panic in [false, true] {
        let mut app = App::new();
        let mut scans = Scans::new();
        app.start_scan();
        let bad = Job::new(Area::Code, Context::default(), move |_emit| {
            if panic {
                panic!("boom in scan");
            }
            Err("walk failed".to_string())
        });
        scans.start(vec![bad, job(Area::CodingAgents, vec![3, 4])]);
        wait(&mut scans, &mut app);
        let r = app.report().expect("the good scan still finishes");
        assert_eq!(r.findings.len(), 2);
        let toast = app.toast().expect("failure is a toast");
        assert!(
            toast.contains(if panic { "boom" } else { "walk failed" }),
            "{toast}"
        );
    }
}

#[test]
fn all_scans_fail_is_a_toast_not_a_report() {
    let mut app = App::new();
    let mut scans = Scans::new();
    app.start_scan();
    scans.start(vec![Job::new(Area::Code, Context::default(), |_| {
        Err("nope".into())
    })]);
    wait(&mut scans, &mut app);
    assert!(app.report().is_none());
    assert!(!app.is_scanning());
    assert!(app.toast().unwrap().contains("nope"));
}

#[test]
fn rescan_drops_old_events() {
    let mut app = App::new();
    let mut scans = Scans::new();
    let (go_tx, go_rx) = mpsc::channel::<()>();
    let (ready_tx, ready_rx) = mpsc::channel::<()>();
    let slow = Job::new(Area::Code, Context::default(), move |emit| {
        emit(started(code_target()));
        ready_tx.send(()).unwrap();
        go_rx.recv().unwrap();
        let fs: Vec<Finding> = (100..110).map(|i| finding(i, Area::Code)).collect();
        for f in &fs {
            emit(ScanEvent::Finding { finding: f.clone() });
        }
        Ok(report(fs, code_target()))
    });
    app.start_scan();
    let g1 = scans.start(vec![slow]);
    ready_rx.recv().unwrap();
    scans.poll(&mut app);

    app.start_scan();
    let g2 = scans.start(vec![job(Area::Code, vec![1])]);
    assert!(g2 > g1);
    go_tx.send(()).unwrap();
    wait(&mut scans, &mut app);
    // Give the old thread time to send everything, then drain again.
    std::thread::sleep(Duration::from_millis(100));
    scans.poll(&mut app);

    assert_eq!(app.findings().len(), 1);
    assert_eq!(app.report().unwrap().findings.len(), 1);
    assert_eq!(app.findings()[0].rule_id, "rule.r1");
}

/// The old generation sends its events while the new one is still running,
/// so `App::finish` cannot hide them: only the generation guard can.
#[test]
fn stale_events_are_dropped_while_the_new_scan_runs() {
    let mut app = App::new();
    let mut scans = Scans::new();
    let (go_tx, go_rx) = mpsc::channel::<()>();
    let (old_sent_tx, old_sent_rx) = mpsc::channel::<()>();
    let old = Job::new(Area::Code, Context::default(), move |emit| {
        go_rx.recv().unwrap();
        for i in 100..110 {
            emit(ScanEvent::Finding {
                finding: finding(i, Area::Code),
            });
        }
        old_sent_tx.send(()).unwrap();
        Ok(report(vec![], code_target()))
    });
    app.start_scan();
    scans.start(vec![old]);

    let (new_sent_tx, new_sent_rx) = mpsc::channel::<()>();
    let (end_tx, end_rx) = mpsc::channel::<()>();
    let new = Job::new(Area::Code, Context::default(), move |emit| {
        emit(started(code_target()));
        emit(ScanEvent::Finding {
            finding: finding(1, Area::Code),
        });
        new_sent_tx.send(()).unwrap();
        end_rx.recv().unwrap();
        Ok(report(vec![finding(1, Area::Code)], code_target()))
    });
    app.start_scan();
    scans.start(vec![new]);
    go_tx.send(()).unwrap();
    old_sent_rx.recv().unwrap();
    new_sent_rx.recv().unwrap();
    std::thread::sleep(Duration::from_millis(50));
    scans.poll(&mut app);
    assert!(scans.is_running());
    assert!(app.is_scanning());
    let ids: Vec<&str> = app.findings().iter().map(|f| f.rule_id.as_str()).collect();
    assert_eq!(ids, ["rule.r1"], "old generation events leaked");

    end_tx.send(()).unwrap();
    wait(&mut scans, &mut app);
    assert_eq!(app.findings().len(), 1);
}

#[test]
fn context_changes_exposure_of_live_findings_and_report() {
    let mut app = App::new();
    let mut scans = Scans::new();
    let (go_tx, go_rx) = mpsc::channel::<()>();
    let (seen_tx, seen_rx) = mpsc::channel::<()>();
    let j = Job::new(Area::Code, Context::private(), move |emit| {
        emit(started(code_target()));
        emit(ScanEvent::Finding {
            finding: finding(1, Area::Code),
        });
        seen_tx.send(()).unwrap();
        go_rx.recv().unwrap();
        Ok(report(vec![finding(1, Area::Code)], code_target()))
    });
    app.start_scan();
    scans.start(vec![j]);
    seen_rx.recv().unwrap();
    let start = Instant::now();
    while app.findings().is_empty() {
        scans.poll(&mut app);
        assert!(start.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(app.is_scanning());
    let live = &app.findings()[0];
    assert_eq!(live.exposure, Exposure::Repo);
    assert!(live.assumptions.is_empty());
    assert_eq!(live.confidence, Confidence::High);

    go_tx.send(()).unwrap();
    wait(&mut scans, &mut app);
    let r = app.report().unwrap();
    assert_eq!(r.findings[0].exposure, Exposure::Repo);
    assert_eq!(
        r.applied_context,
        vec![zwei_tui::context::APPLIED_PRIVATE.to_string()]
    );
}

/// The live event path (`apply_to_finding`) applies `crypto_lifetime = "long"`
/// too, not only the finished Report.
#[test]
fn crypto_lifetime_raises_severity_of_live_findings_and_report() {
    let mut app = App::new();
    let mut scans = Scans::new();
    let (go_tx, go_rx) = mpsc::channel::<()>();
    let (seen_tx, seen_rx) = mpsc::channel::<()>();
    let crypto = {
        let mut f = finding(1, Area::Code);
        f.rule_id = "crypto.pq_tls_groups_without_hybrid".into();
        f.category = Category::Crypto;
        f.severity = Severity::Low;
        f
    };
    let secret = {
        let mut f = finding(2, Area::Code);
        f.severity = Severity::Low;
        f
    };
    let j = Job::new(Area::Code, Context::crypto_long(), move |emit| {
        emit(started(code_target()));
        emit(ScanEvent::Finding {
            finding: crypto.clone(),
        });
        emit(ScanEvent::Finding {
            finding: secret.clone(),
        });
        seen_tx.send(()).unwrap();
        go_rx.recv().unwrap();
        Ok(report(vec![crypto, secret], code_target()))
    });
    app.start_scan();
    scans.start(vec![j]);
    seen_rx.recv().unwrap();
    let start = Instant::now();
    while app.findings().len() < 2 {
        scans.poll(&mut app);
        assert!(start.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(app.is_scanning());
    let live_crypto = app
        .findings()
        .iter()
        .find(|f| f.rule_id.starts_with("crypto.pq_"))
        .expect("live crypto Finding");
    assert_eq!(live_crypto.severity, Severity::Medium);
    let live_secret = app
        .findings()
        .iter()
        .find(|f| f.rule_id == "rule.r2")
        .expect("live secrets Finding");
    assert_eq!(live_secret.severity, Severity::Low);

    go_tx.send(()).unwrap();
    wait(&mut scans, &mut app);
    let r = app.report().unwrap();
    let crypto = r
        .findings
        .iter()
        .find(|f| f.rule_id.starts_with("crypto.pq_"))
        .expect("crypto Finding in report");
    assert_eq!(crypto.severity, Severity::Medium);
    let secret = r
        .findings
        .iter()
        .find(|f| f.rule_id == "rule.r2")
        .expect("secrets Finding in report");
    assert_eq!(secret.severity, Severity::Low);
    assert_eq!(r.applied_context, vec![APPLIED_CRYPTO_LONG.to_string()]);
}

// --------------------------------------------------------- text and pty

fn fake_repo() -> (Dir, Dir) {
    let home = Dir::new("pty-home");
    let repo = Dir::new("pty-repo");
    std::fs::create_dir_all(repo.0.join(".git")).unwrap();
    repo.write("app.js", "console.log(1);\n");
    (home, repo)
}

#[test]
fn piped_stdout_is_text_without_escape_codes() {
    let (home, repo) = fake_repo();
    let out = Command::new(env!("CARGO_BIN_EXE_zwei"))
        .args(["--allow-root", "--no-host"])
        .current_dir(&repo.0)
        .env(zwei_tui::os::HOME, &home.0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(!out.stdout.is_empty());
    assert!(
        !out.stdout.contains(&0x1b),
        "escape codes in piped output: {}",
        String::from_utf8_lossy(&out.stdout)
    );
}

const ALT_ON: &str = "\x1b[?1049h";
const ALT_OFF: &str = "\x1b[?1049l";
const MOUSE_ON: &str = "\x1b[?1000h";
const MOUSE_OFF: &str = "\x1b[?1000l";

fn run_in_pty(extra: &str) -> Option<(Option<i32>, String)> {
    let script = Path::new("/usr/bin/script");
    if !script.exists() {
        eprintln!("skipped: /usr/bin/script (util-linux) not found");
        return None;
    }
    let (home, repo) = fake_repo();
    let cmd = format!(
        "stty rows 30 cols 100; exec '{}' --allow-root --no-host{extra}",
        env!("CARGO_BIN_EXE_zwei")
    );
    let mut child = Command::new(script)
        .args(["-q", "-e", "-c", &cmd, "/dev/null"])
        .current_dir(&repo.0)
        .env(zwei_tui::os::HOME, &home.0)
        .env("SHELL", "/bin/sh")
        .env("TERM", "xterm-256color")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    std::thread::sleep(Duration::from_millis(1500));
    stdin.write_all(b"q").unwrap();
    stdin.flush().unwrap();
    let start = Instant::now();
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        if start.elapsed() > Duration::from_secs(20) {
            let _ = child.kill();
            panic!("zwei in pty did not exit after q");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    Some((
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    ))
}

#[test]
fn real_tui_in_pty_enters_and_leaves() {
    let Some((code, out)) = run_in_pty("") else {
        return;
    };
    assert_eq!(code, Some(0), "{out:?}");
    let on = out.find(ALT_ON).expect("enters alternate screen");
    let off = out.rfind(ALT_OFF).expect("leaves alternate screen");
    assert!(on < off);
    let m_on = out.find(MOUSE_ON).expect("mouse capture on");
    let m_off = out.rfind(MOUSE_OFF).expect("mouse capture off");
    assert!(m_on < m_off);
}

#[test]
fn real_tui_in_pty_no_mouse() {
    let Some((code, out)) = run_in_pty(" --no-mouse") else {
        return;
    };
    assert_eq!(code, Some(0), "{out:?}");
    assert!(out.contains(ALT_ON) && out.contains(ALT_OFF));
    assert!(!out.contains(MOUSE_ON), "mouse capture turned on");
}

// ------------------------------------------------------- M7P.4 paths

#[test]
fn finished_report_builds_attack_paths_and_rebuilds_on_rescan() {
    let token = Finding::new(
        "secrets.github_pat",
        Area::Code,
        Category::Secrets,
        Severity::Critical,
        Exposure::Internet,
        "GitHub token in source",
    )
    .describe("desc")
    .fix("fix")
    .place(Location {
        file: "src/app.ts".into(),
        line: 1,
        column: 1,
        snippet: vec!["FAKE".into()],
    })
    .matched(Matched::Plain("ghp_EXAMPLE_token"))
    .fail();
    let with_path = report(vec![token], code_target());
    let mut app = App::new();
    let mut scans = Scans::new();
    app.start_scan();
    scans.start(vec![Job::new(
        Area::Code,
        Context::default(),
        move |_emit| Ok(with_path.clone()),
    )]);
    wait(&mut scans, &mut app);
    let r = app.report().unwrap();
    assert_eq!(
        r.attack_paths
            .iter()
            .map(|p| p.id.as_str())
            .collect::<Vec<_>>(),
        ["secret_to_provider:github"]
    );
    assert!(r.applied_context.is_empty(), "{:?}", r.applied_context);
    app.on_key(ratatui::crossterm::event::KeyEvent::new(
        ratatui::crossterm::event::KeyCode::Char('4'),
        ratatui::crossterm::event::KeyModifiers::NONE,
    ));
    let row = app
        .view_rows()
        .into_iter()
        .find(|row| row.kind == ViewKind::AttackPaths)
        .unwrap();
    assert_eq!(row.fail, 1);

    let empty = report(vec![], code_target());
    app.start_scan();
    scans.start(vec![Job::new(
        Area::Code,
        Context::default(),
        move |_emit| Ok(empty.clone()),
    )]);
    wait(&mut scans, &mut app);
    let r = app.report().unwrap();
    assert!(r.attack_paths.is_empty());
    assert_eq!(
        app.view_rows()
            .into_iter()
            .find(|row| row.kind == ViewKind::AttackPaths)
            .unwrap()
            .fail,
        0
    );
}

fn postgres_host_report(hostname: &str) -> Report {
    let target = Target::Host(HostInfo {
        hostname: hostname.into(),
        os: "Linux".into(),
        kernel: "6.1".into(),
        euid: 0,
    });
    let finding = Finding::new(
        "network.exposed_services",
        Area::Host,
        Category::Network,
        Severity::High,
        Exposure::Internet,
        "PostgreSQL listens on all interfaces",
    )
    .subject(None, "tcp 0.0.0.0:5432")
    .service("postgres")
    .cwe("CWE-1327")
    .fail();
    report(vec![finding], target)
}

#[test]
fn code_and_host_jobs_combine_with_code_context_like_scan_combine() {
    for value in [true, false] {
        let dir = Dir::new(&format!("ctx-{value}"));
        dir.write(
            "docker-compose.yml",
            "services:\n  db:\n    environment:\n      - POSTGRES_PASSWORD=example # FAKE\n",
        );
        dir.write(
            "zwei.toml",
            &format!("[context.host.\"web-01\"]\nruns_this_repo = {value}\n"),
        );
        let (code_report, context) =
            zwei_tui::scan::scan_code_with(&dir.0, Lang::En, true, None).expect("scan code");
        assert!(
            code_report
                .findings
                .iter()
                .any(|f| f.rule_id == "config.default_credentials"),
            "{:?}",
            code_report.findings
        );
        let host_report = postgres_host_report("web-01");
        let expected = zwei_tui::scan::combine(
            vec![code_report.clone(), host_report.clone()],
            &context,
            Lang::En,
        );

        let mut app = App::new();
        let mut scans = Scans::new();
        app.start_scan();
        let code_job = Job::code(&dir.0, Lang::En, true, None).expect("code job");
        let host = host_report.clone();
        let host_job = Job::new(Area::Host, Context::default(), move |emit| {
            emit(ScanEvent::Started {
                target: host.targets[0].clone(),
                total_rules: 1,
                started_at: 1,
                zwei_version: "0".into(),
            });
            for finding in &host.findings {
                emit(ScanEvent::Finding {
                    finding: finding.clone(),
                });
            }
            Ok(host.clone())
        });
        scans.start(vec![code_job, host_job]);
        wait(&mut scans, &mut app);

        let got = app.report().expect("finished Report");
        assert_eq!(
            got.attack_paths, expected.attack_paths,
            "runs_this_repo = {value}"
        );
        assert_eq!(
            got.applied_context, expected.applied_context,
            "runs_this_repo = {value}"
        );
        let line = format!("host.\"web-01\".runs_this_repo = {value} (zwei.toml)");
        assert_eq!(
            got.applied_context.iter().filter(|l| *l == &line).count(),
            1,
            "{:?}",
            got.applied_context
        );
        if value {
            let path = got
                .attack_paths
                .iter()
                .find(|p| p.id == "db_password_to_data:postgres:web-01")
                .unwrap_or_else(|| panic!("{:?}", got.attack_paths));
            assert!(
                !path
                    .assumptions
                    .contains(&zwei_tui::context::RUNS_THIS_REPO_ASSUMPTION.to_string())
            );
        } else {
            assert!(got.attack_paths.is_empty(), "{:?}", got.attack_paths);
        }
    }
}

#[test]
fn read_report_shows_stored_attack_paths_without_rebuilding() {
    let dir = Dir::new("stored");
    let mut r = report(vec![], code_target());
    r.attack_paths = vec![AttackPath {
        id: "secret_to_provider:github".into(),
        entry: Exposure::Internet,
        target_asset: "github".into(),
        title: "Stored path title".into(),
        attacker: "Stored attacker".into(),
        missing_control: "Stored control".into(),
        impact: "Stored impact".into(),
        steps: vec![AttackStep {
            fingerprints: vec![],
            gains: "cred.secret".into(),
            technique: "T1552.001".into(),
            text: "Stored step".into(),
        }],
        score: 72,
        confidence: Confidence::Medium,
        break_here: "Stored break".into(),
        assumptions: vec![],
        needs_manual_pentest: false,
    }];
    dir.write("report.json", &serde_json::to_string_pretty(&r).unwrap());
    let read = zwei_tui::scan::read_report(&dir.0.join("report.json")).expect("read report");
    assert_eq!(read.attack_paths, r.attack_paths);
    let mut app = App::new();
    app.finish(read);
    app.on_key(ratatui::crossterm::event::KeyEvent::new(
        ratatui::crossterm::event::KeyCode::Char('4'),
        ratatui::crossterm::event::KeyModifiers::NONE,
    ));
    assert_eq!(app.view(), ViewKind::AttackPaths);
    assert_eq!(app.attack_paths().len(), 1);
    assert_eq!(app.attack_paths()[0].title, "Stored path title");
    assert!(
        app.detail_lines()
            .iter()
            .any(|l| l.contains("Stored path title"))
    );
}
