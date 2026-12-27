//! M5.1: the argument parser (through the library) and the CLI behaviour
//! (through the binary): `zwei` without subcommand, `--report`, closed pipes.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use zwei_core::{
    Area, Category, Exposure, Finding, Lang, Location, REPORT_VERSION, Report, Severity, Target,
};
use zwei_tui::cli::{self, Format, Mode, Parsed};

static COUNTER: AtomicU32 = AtomicU32::new(0);

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

fn parse(list: &[&str]) -> Result<Parsed, cli::CliError> {
    cli::parse(&args(list))
}

fn command(list: &[&str]) -> cli::Command {
    match parse(list) {
        Ok(Parsed::Run(c)) => c,
        other => panic!("expected a command for {list:?}, got {other:?}"),
    }
}

fn rejected(list: &[&str]) {
    assert!(parse(list).is_err(), "{list:?} must be rejected");
}

// ---- parser -------------------------------------------------------------

#[test]
fn parses_every_option_for_code() {
    let c = command(&[
        "code",
        "some/dir",
        "--format",
        "sarif",
        "-o",
        "out.sarif",
        "--fail-on",
        "high",
        "--baseline",
        "base.json",
        "--lang",
        "id",
        "--no-mouse",
        "--allow-root",
        "--rules",
        "r.toml",
    ]);
    assert_eq!(
        c.mode,
        Mode::Code {
            path: PathBuf::from("some/dir")
        }
    );
    assert_eq!(c.format, Some(Format::Sarif));
    assert_eq!(c.output, Some(PathBuf::from("out.sarif")));
    assert_eq!(c.fail_on, Some(Severity::High));
    assert_eq!(c.baseline, Some(PathBuf::from("base.json")));
    assert_eq!(c.lang, Lang::Id);
    assert!(c.no_mouse && c.allow_root);
    assert_eq!(c.rules, Some(PathBuf::from("r.toml")));
    assert!(!c.shell_history);
    // PATH may come after the options.
    let c = command(&["code", "--lang", "en", "p"]);
    assert_eq!(c.mode, Mode::Code { path: "p".into() });
}

#[test]
fn parses_every_option_for_coding_agents_and_default() {
    for prefix in [&["coding-agents"][..], &[][..]] {
        let mut list: Vec<&str> = prefix.to_vec();
        list.extend([
            "--format",
            "md",
            "-o",
            "o.md",
            "--fail-on",
            "info",
            "--baseline",
            "b.json",
            "--lang",
            "en",
            "--no-mouse",
            "--allow-root",
            "--shell-history",
        ]);
        let c = command(&list);
        assert_eq!(
            c.mode,
            if prefix.is_empty() {
                Mode::Default
            } else {
                Mode::CodingAgents
            }
        );
        assert_eq!(c.format, Some(Format::Md));
        assert_eq!(c.fail_on, Some(Severity::Info));
        assert_eq!(c.lang, Lang::En);
        assert!(c.no_mouse && c.allow_root && c.shell_history);
        assert!(c.rules.is_none());
    }
    for (name, fmt) in [("text", Format::Text), ("json", Format::Json)] {
        assert_eq!(command(&["--format", name]).format, Some(fmt));
    }
    for (name, sev) in [
        ("critical", Severity::Critical),
        ("medium", Severity::Medium),
        ("low", Severity::Low),
    ] {
        assert_eq!(command(&["--fail-on", name]).fail_on, Some(sev));
    }
}

#[test]
fn parses_report_help_and_version() {
    let c = command(&["--report", "r.json", "--format", "json", "--lang", "id"]);
    assert_eq!(
        c.mode,
        Mode::Report {
            file: "r.json".into()
        }
    );
    assert!(!c.wants_tui() || c.format.is_none());
    assert_eq!(parse(&["-h"]).unwrap(), Parsed::Help);
    assert_eq!(parse(&["--help"]).unwrap(), Parsed::Help);
    assert_eq!(parse(&["-V"]).unwrap(), Parsed::Version);
    assert_eq!(parse(&["--version"]).unwrap(), Parsed::Version);
    assert!(command(&[]).wants_tui());
    assert!(!command(&["--fail-on", "low"]).wants_tui());
}

#[test]
fn parses_paths_files_and_options() {
    let c = command(&[
        "paths",
        "a.json",
        "b.json",
        "--format",
        "md",
        "--lang",
        "id",
        "-o",
        "out.md",
        "--baseline",
        "base.json",
    ]);
    let files = |names: &[&str]| Mode::Paths {
        files: names.iter().map(PathBuf::from).collect(),
    };
    assert_eq!(c.mode, files(&["a.json", "b.json"]));
    assert_eq!(c.format, Some(Format::Md));
    assert_eq!(c.lang, Lang::Id);
    assert_eq!(c.output, Some(PathBuf::from("out.md")));
    assert_eq!(c.baseline, Some(PathBuf::from("base.json")));
    assert!(!c.wants_tui());
    // Options may come before the files.
    let c = command(&["paths", "--format", "json", "a.json"]);
    assert_eq!(c.mode, files(&["a.json"]));
    assert_eq!(c.format, Some(Format::Json));
    assert!(!command(&["paths", "a.json"]).wants_tui());
}

#[test]
fn parses_diff_reports_and_options() {
    let c = command(&[
        "diff", "old.json", "new.json", "--format", "md", "--lang", "id", "-o", "out.md",
    ]);
    assert_eq!(c.format, Some(Format::Md));
    assert_eq!(c.lang, Lang::Id);
    assert_eq!(c.output, Some(PathBuf::from("out.md")));
    assert!(!c.wants_tui());
    let mode = format!("{:?}", c.mode);
    assert!(
        mode.contains("Diff") && mode.contains("old.json") && mode.contains("new.json"),
        "{mode}"
    );
    let c = command(&["diff", "--format", "json", "old.json", "new.json"]);
    assert_eq!(c.format, Some(Format::Json));

    rejected(&["diff"]);
    rejected(&["diff", "old.json"]);
    rejected(&["diff", "old.json", "new.json", "extra.json"]);
    rejected(&["diff", "old.json", "new.json", "--format", "sarif"]);
    rejected(&["diff", "old.json", "new.json", "--rules", "r.toml"]);
    rejected(&["diff", "old.json", "new.json", "--shell-history"]);
    rejected(&["diff", "old.json", "new.json", "--no-host"]);
    rejected(&["diff", "old.json", "new.json", "--baseline", "b.json"]);
    rejected(&["diff", "old.json", "new.json", "--fail-on", "high"]);
    assert!(cli::HELP.contains("diff OLD NEW"));
}

#[test]
fn windows_help_names_paths_and_diff() {
    let help = zwei_tui::os::WINDOWS_HELP;
    assert!(help.contains("`zwei paths`"), "{help}");
    assert!(help.contains("`zwei diff`"), "{help}");
    assert!(help.contains("--report"), "{help}");
}

#[test]
fn no_host_is_only_for_zwei_without_a_command() {
    assert!(!command(&[]).no_host);
    let c = command(&["--no-host"]);
    assert_eq!(c.mode, Mode::Default);
    assert!(c.no_host && c.wants_tui());
    rejected(&["code", ".", "--no-host"]);
    rejected(&["coding-agents", "--no-host"]);
    rejected(&["host", "--no-host"]);
    rejected(&["--report", "r.json", "--no-host"]);
    assert!(cli::HELP.contains("--no-host"));
}

#[test]
fn rejects_bad_arguments() {
    // Option without a value.
    for opt in [
        "--format",
        "-o",
        "--fail-on",
        "--baseline",
        "--lang",
        "--report",
    ] {
        rejected(&[opt]);
    }
    rejected(&["code", ".", "--rules"]);
    // Unknown values.
    rejected(&["--format", "yaml"]);
    rejected(&["--fail-on", "urgent"]);
    rejected(&["--lang", "fr"]);
    rejected(&["--bogus"]);
    rejected(&["frobnicate"]);
    // Conflicting or repeated.
    rejected(&["code", "a", "b"]);
    rejected(&["code"]);
    rejected(&["--format", "json", "--format", "text"]);
    rejected(&["coding-agents", "extra"]);
    rejected(&["extra"]);
    // Options of another subcommand.
    rejected(&["--rules", "r.toml"]);
    rejected(&["coding-agents", "--rules", "r.toml"]);
    rejected(&["code", ".", "--shell-history"]);
    rejected(&["coding-agents", "--format", "sarif"]);
    rejected(&["code", ".", "--report", "r.json"]);
    rejected(&["--report", "r.json", "--shell-history"]);
    // Not available yet.
    rejected(&["--format", "html"]);
    rejected(&["--history"]);
    rejected(&["--online"]);
    // `zwei host` exists since M7.9; `--ssh` (M8) does not.
    assert!(
        parse(&["host", "--ssh", "u@h"])
            .unwrap_err()
            .to_string()
            .contains("not available")
    );
    for sub in ["web", "attack"] {
        let err = parse(&[sub]).unwrap_err().to_string();
        assert!(err.contains("not available"), "{sub}: {err}");
    }
    // `zwei paths` needs at least one FILE and cannot write SARIF.
    rejected(&["paths"]);
    rejected(&["paths", "a.json", "--format", "sarif"]);
    rejected(&["paths", "a.json", "--rules", "r.toml"]);
    rejected(&["paths", "a.json", "--shell-history"]);
    rejected(&["paths", "a.json", "--no-host"]);
    // SARIF is allowed for Code and for bare `zwei`.
    assert!(parse(&["code", ".", "--format", "sarif"]).is_ok());
    assert!(parse(&["--format", "sarif"]).is_ok());
}

// ---- binary -------------------------------------------------------------

struct Dir(PathBuf);

impl Dir {
    fn new() -> Dir {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("zwei-args-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        Dir(root)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    #[cfg(unix)]
    fn sub(&self, name: &str) -> PathBuf {
        let p = self.0.join(name);
        std::fs::create_dir_all(&p).unwrap();
        p
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn zwei(list: &[&str], home: &Path, cwd: &Path) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_zwei"))
        .args(list)
        .arg("--allow-root")
        .env(zwei_tui::os::HOME, home)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn zwei");
    let start = Instant::now();
    loop {
        if child.try_wait().unwrap().is_some() {
            return child.wait_with_output().unwrap();
        }
        if start.elapsed() > Duration::from_secs(60) {
            let _ = child.kill();
            panic!("zwei did not finish: {list:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn fixture_repo() -> PathBuf {
    [env!("CARGO_MANIFEST_DIR"), "tests", "fixtures", "code_repo"]
        .iter()
        .collect()
}

#[cfg(unix)]
fn kinds(report: &Report) -> Vec<&'static str> {
    report
        .targets
        .iter()
        .map(|t| match t {
            Target::Codebase { .. } => "codebase",
            Target::CodingAgents { .. } => "coding_agents",
            _ => "other",
        })
        .collect()
}

#[cfg(unix)]
fn json_report(out: &Output) -> Report {
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    serde_json::from_slice(&out.stdout).expect("stdout is a Report")
}

#[cfg(unix)]
#[test]
fn default_scans_code_only_inside_a_git_repo() {
    let tmp = Dir::new();
    let home = tmp.sub("home");

    let plain = tmp.sub("plain");
    let report = json_report(&zwei(&["--no-host", "--format", "json"], &home, &plain));
    assert_eq!(kinds(&report), ["coding_agents"]);

    let repo = tmp.sub("repo");
    std::fs::create_dir_all(repo.join(".git")).unwrap();
    let report = json_report(&zwei(&["--no-host", "--format", "json"], &home, &repo));
    assert_eq!(kinds(&report), ["coding_agents", "codebase"]);

    let nested = repo.join("a").join("b");
    std::fs::create_dir_all(&nested).unwrap();
    let report = json_report(&zwei(&["--no-host", "--format", "json"], &home, &nested));
    assert_eq!(kinds(&report), ["coding_agents", "codebase"]);

    let worktree = tmp.sub("worktree");
    std::fs::write(worktree.join(".git"), "gitdir: /elsewhere\n").unwrap();
    let report = json_report(&zwei(&["--no-host", "--format", "json"], &home, &worktree));
    assert_eq!(kinds(&report), ["coding_agents", "codebase"]);

    // Text output has a section per Target.
    let out = zwei(&["--no-host"], &home, &repo);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("Coding Agents of"), "{text}");
    assert!(text.contains("files)"), "{text}");
}

#[test]
fn unavailable_things_exit_two() {
    let tmp = Dir::new();
    for list in [
        &["--format", "html"][..],
        &["--history"][..],
        &["--online"][..],
        &["host", "--ssh", "u@h"][..],
        &["web"][..],
        &["coding-agents", "--format", "sarif"][..],
        &["--rules", "x"][..],
    ] {
        let out = zwei(list, tmp.path(), tmp.path());
        assert_eq!(out.status.code(), Some(2), "{list:?}: {out:?}");
        assert!(out.stdout.is_empty());
    }
}

#[test]
fn report_round_trips() {
    let tmp = Dir::new();
    let repo = fixture_repo();
    let file = tmp.path().join("r.json");
    let out = zwei(
        &[
            "code",
            repo.to_str().unwrap(),
            "--format",
            "json",
            "-o",
            file.to_str().unwrap(),
        ],
        tmp.path(),
        tmp.path(),
    );
    assert_eq!(out.status.code(), Some(0), "{out:?}");

    let back = zwei(
        &["--report", file.to_str().unwrap(), "--format", "json"],
        tmp.path(),
        tmp.path(),
    );
    assert_eq!(back.status.code(), Some(0), "{back:?}");
    // Stdout ends the last line; the file holds the report exactly.
    let saved = std::fs::read_to_string(&file).unwrap();
    assert_eq!(
        String::from_utf8(back.stdout).unwrap(),
        saved.clone() + "\n"
    );
    let report: Report = serde_json::from_str(&saved).unwrap();
    assert_eq!(saved, serde_json::to_string_pretty(&report).unwrap());
}

/// A Report that is fine except for what `change` does to it.
fn saved_report(dir: &Dir, change: impl FnOnce(&mut Report)) -> PathBuf {
    let finding = Finding::new(
        "secrets.x",
        Area::Code,
        Category::Secrets,
        Severity::High,
        Exposure::Internet,
        "title",
    )
    .cwe("CWE-798")
    .evidence("ev\u{1b}[2Jidence")
    .place(Location {
        file: "a\u{1b}]0;x\u{7}\u{202e}b\nfake line.ts".into(),
        line: 3,
        column: 1,
        snippet: vec![],
    })
    .fail();
    let mut report = Report {
        version: REPORT_VERSION,
        zwei_version: "0".into(),
        targets: vec![Target::Codebase {
            path: "re\u{1b}[31mpo".into(),
            git_commit: None,
            files_scanned: 1,
            coverage: zwei_core::Coverage::default(),
        }],
        started_at: 1,
        finished_at: 2,
        findings: vec![finding],
        attack_paths: vec![],
        baseline_hidden: None,
        applied_context: vec!["con\u{1b}text".into()],
        suppressed: vec![],
    };
    change(&mut report);
    let file = dir.path().join("saved.json");
    std::fs::write(&file, serde_json::to_string(&report).unwrap()).unwrap();
    file
}

#[test]
fn a_valid_but_newer_report_is_refused() {
    let tmp = Dir::new();
    let run = |file: &Path| {
        zwei(
            &["--report", file.to_str().unwrap()],
            tmp.path(),
            tmp.path(),
        )
    };
    let file = saved_report(&tmp, |_| {});
    assert_eq!(run(&file).status.code(), Some(0));
    let file = saved_report(&tmp, |r| r.version = REPORT_VERSION + 1);
    let out = run(&file);
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains("newer"));
}

#[test]
fn text_output_escapes_everything_from_the_target() {
    let tmp = Dir::new();
    let agents = |r: &mut Report| {
        r.targets.push(Target::CodingAgents {
            users: vec!["us\u{1b}er".into()],
            platform: "linux".into(),
        });
    };
    for file in [saved_report(&tmp, |_| {}), saved_report(&tmp, agents)] {
        let out = zwei(
            &["--report", file.to_str().unwrap()],
            tmp.path(),
            tmp.path(),
        );
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(text.contains("[2Jidence"), "{text:?}");
        assert!(text.contains("context"), "{text:?}");
        assert!(!text.contains(['\u{1b}', '\u{7}', '\u{202e}']), "{text:?}");
        assert!(
            !text.lines().any(|l| l.starts_with("fake line")),
            "{text:?}"
        );
    }
}

#[test]
fn baseline_says_how_many_findings_it_hides() {
    let tmp = Dir::new();
    let file = saved_report(&tmp, |_| {});
    let file = file.to_str().unwrap();
    let out = zwei(
        &["--report", file, "--baseline", file, "--format", "json"],
        tmp.path(),
        tmp.path(),
    );
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.starts_with("baseline: "), "{stderr}");
    assert!(stderr.contains(" known Findings hidden"), "{stderr}");
    let out = zwei(&["--report", file], tmp.path(), tmp.path());
    assert!(out.stderr.is_empty(), "{out:?}");
}

#[test]
fn baseline_errors_exit_three() {
    let tmp = Dir::new();
    let file = saved_report(&tmp, |_| {});
    let out = zwei(
        &[
            "--report",
            file.to_str().unwrap(),
            "--baseline",
            "missing.json",
        ],
        tmp.path(),
        tmp.path(),
    );
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    assert!(out.stdout.is_empty());
}

#[test]
fn report_errors_exit_three_without_leaking_contents() {
    let tmp = Dir::new();
    let secret = "FAKE-CONTENT-MARKER";
    let run = |p: &Path| zwei(&["--report", p.to_str().unwrap()], tmp.path(), tmp.path());
    let check = |p: &Path, what: &str| {
        let out = run(p);
        assert_eq!(out.status.code(), Some(3), "{what}: {out:?}");
        assert!(out.stdout.is_empty(), "{what}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!stderr.is_empty(), "{what}: needs a message");
        assert!(!stderr.contains(secret), "{what}: leaked: {stderr}");
    };

    let too_new = tmp.path().join("new.json");
    std::fs::write(
        &too_new,
        format!(
            "{{\"version\": {}, \"note\": \"{secret}\"}}",
            REPORT_VERSION + 1
        ),
    )
    .unwrap();
    check(&too_new, "version too new");

    let broken = tmp.path().join("broken.json");
    std::fs::write(
        &broken,
        format!("{{\"version\": 1, \"x\": \"{secret}\" oops"),
    )
    .unwrap();
    check(&broken, "broken json");

    let wrong_shape = tmp.path().join("shape.json");
    std::fs::write(&wrong_shape, format!("{{\"version\": \"{secret}\"}}")).unwrap();
    check(&wrong_shape, "wrong shape");

    #[cfg(unix)]
    {
        let target = tmp.path().join("target.json");
        std::fs::write(&target, secret).unwrap();
        let link = tmp.path().join("link.json");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        check(&link, "symlink");

        let fifo = tmp.path().join("fifo.json");
        let made = Command::new("mkfifo").arg(&fifo).status().expect("mkfifo");
        assert!(made.success());
        check(&fifo, "fifo");
    }
    check(tmp.path(), "folder");

    check(&tmp.path().join("missing.json"), "missing");

    // --baseline reads files the same way.
    let out = zwei(
        &[
            "--baseline",
            too_new.to_str().unwrap(),
            "--report",
            too_new.to_str().unwrap(),
        ],
        tmp.path(),
        tmp.path(),
    );
    assert_eq!(out.status.code(), Some(3));
}

#[test]
fn closed_stdout_does_not_panic() {
    let tmp = Dir::new();
    let repo = fixture_repo();
    let mut child = Command::new(env!("CARGO_BIN_EXE_zwei"))
        .args(["code", repo.to_str().unwrap(), "--allow-root"])
        .env(zwei_tui::os::HOME, tmp.path())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn zwei");
    drop(child.stdout.take());
    let out = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("panicked"), "{stderr}");
    assert_eq!(out.status.code(), Some(0), "{out:?}");
}

#[test]
fn only_a_plain_command_wants_the_tui() {
    for mode in [&["code", "."][..], &["coding-agents"], &[]] {
        let with = |more: &[&str]| command(&[mode, more].concat()).wants_tui();
        assert!(with(&[]), "{mode:?}");
        assert!(with(&["--lang", "id", "--no-mouse"]), "{mode:?}");
        for machine in [
            ["--format", "text"],
            ["-o", "f"],
            ["--fail-on", "high"],
            ["--baseline", "f"],
        ] {
            assert!(!with(&machine), "{mode:?} {machine:?}");
        }
    }
}

#[test]
fn merge_joins_every_part_of_the_reports() {
    let tmp = Dir::new();
    let load = |start: u64, end: u64, name: &str| {
        let file = saved_report(&tmp, |r| {
            r.started_at = start;
            r.finished_at = end;
            r.findings[0].rule_id = name.into();
            r.applied_context = vec![name.into()];
            r.suppressed = vec![zwei_core::Suppression {
                fingerprint: name.into(),
                rule_id: name.into(),
                source: name.into(),
                reason: name.into(),
            }];
        });
        zwei_tui::scan::read_report(&file).unwrap()
    };
    let (a, b) = (load(5, 9, "a"), load(3, 7, "b"));
    let m = zwei_tui::scan::merge(vec![a.clone(), b.clone()]);
    assert_eq!((m.started_at, m.finished_at), (3, 9));
    assert_eq!(m.targets, [a.targets, b.targets].concat());
    assert_eq!(m.findings, [a.findings, b.findings].concat());
    assert_eq!(m.suppressed, [a.suppressed, b.suppressed].concat());
    assert_eq!(m.applied_context, ["a", "b"]);
    assert_eq!(m.version, REPORT_VERSION);
}

#[test]
fn text_output_shows_assumptions() {
    let tmp = Dir::new();
    let text = |change: fn(&mut Report)| {
        let file = saved_report(&tmp, change);
        let out = zwei(
            &["--report", file.to_str().unwrap()],
            tmp.path(),
            tmp.path(),
        );
        String::from_utf8(out.stdout).unwrap()
    };
    let none = text(|r| r.findings[0].assumptions.clear());
    assert!(!none.contains("Assumption"), "{none}");
    let two = |r: &mut Report| {
        r.findings[0].assumptions = vec!["one".into(), "t\u{1b}wo".into()];
    };
    let code = text(two);
    assert!(code.contains(" (Assumption: one; t"), "{code}");
    assert!(!code.contains('\u{1b}'), "{code:?}");
    let agents = text(|r| {
        r.targets = vec![Target::CodingAgents {
            users: vec!["u".into()],
            platform: "linux".into(),
        }];
        r.findings[0].area = Area::CodingAgents;
        r.findings[0].assumptions = vec!["one".into()];
    });
    assert!(agents.contains(" (Assumption: one)"), "{agents}");
}
