//! M7A: `zwei` without a subcommand also scans Host, with a fake Host Scanner
//! and a fake `sudo` that records its calls.
//!
//! `$HOME` and the current folder belong to the whole process, so each case
//! runs this test binary again: [`child`] calls the public API there and its
//! exit code is the one `zwei` would give.

// Host is not scanned on Windows.
#![cfg(unix)]

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use zwei_core::{Area, Report, Target};
use zwei_tui::app::{Action, App};
use zwei_tui::cli::{self, Parsed};
use zwei_tui::host::{Machine, Trust};
use zwei_tui::scan::Scans;
use zwei_tui::tui::Live;
use zwei_tui::ui;

static COUNTER: AtomicU32 = AtomicU32::new(0);

const HOST_RULE: &str = "ssh.password_auth";
const INSTALL: &str = "curl -fsSL https://github.com/aangwijaya/zweihander/releases/latest/download/install.sh | sh -s -- --host";

/// A machine in a temp folder: `sbin/zwei-host`, `sudo`, a home with a Coding
/// Agent, a git repo with a fake secret, and a folder outside any repo.
struct Fake(PathBuf);

impl Fake {
    fn new() -> Fake {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let p = std::env::temp_dir().join(format!("zwei-default-host-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        let f = Fake(fs::canonicalize(&p).unwrap());
        chmod(&f.0, 0o755);
        for dir in ["sbin", "home/.claude", "repo/.git", "plain"] {
            fs::create_dir_all(f.path(dir)).unwrap();
        }
        chmod(&f.path("sbin"), 0o755);
        fs::write(f.path("home/.claude/settings.json"), "{}").unwrap();
        fs::copy(fixture("code_repo/app.js"), f.path("repo/app.js")).unwrap();

        // The fake Host Scanner records its arguments too.
        f.scanner(&format!(
            "printf '%s\\n' \"$*\" >> '{}'\nexec /bin/cat '{}'",
            f.path("scanner.log").display(),
            fixture("host/scan.jsonl").display()
        ));
        // `sudo -n <command>` runs the command; `sudo -v` only succeeds.
        f.script(
            "sudo",
            &format!(
                "printf '%s\\n' \"$*\" >> '{}'\n[ \"$1\" = -v ] && exit 0\nshift\nexec \"$@\"",
                f.path("sudo.log").display()
            ),
        );
        f
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }

    fn script(&self, rel: &str, body: &str) {
        fs::write(self.path(rel), format!("#!/bin/sh\n{body}\n")).unwrap();
        chmod(&self.path(rel), 0o755);
    }

    fn scanner(&self, body: &str) {
        self.script("sbin/zwei-host", body);
    }

    fn log(&self, name: &str) -> Vec<String> {
        fs::read_to_string(self.path(name))
            .unwrap_or_default()
            .lines()
            .map(String::from)
            .collect()
    }

    /// This test binary again, running only the test `name`.
    fn command(&self, name: &str, cwd: &str, platform: &str, args: &[&str]) -> Command {
        let mut c = Command::new(std::env::current_exe().unwrap());
        c.args(["--exact", name, "--nocapture", "--test-threads=1"]);
        self.env(&mut c, cwd, platform, args);
        c
    }

    fn env(&self, c: &mut Command, cwd: &str, platform: &str, args: &[&str]) {
        c.env("ZWEI_TEST_FAKE", &self.0)
            .env("ZWEI_TEST_PLATFORM", platform)
            .env("ZWEI_TEST_ARGS", args.join("\n"))
            .env("HOME", self.path("home"))
            .current_dir(self.path(cwd));
    }

    /// Run `zwei <args> --format json` in `cwd`.
    fn zwei(&self, cwd: &str, platform: &str, args: &[&str]) -> Outcome {
        let file = self.path("report.json");
        let _ = fs::remove_file(&file);
        let mut all = vec!["--allow-root", "--format", "json", "-o"];
        all.push(file.to_str().unwrap());
        all.extend(args);
        let out = self
            .command("child", cwd, platform, &all)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let report = fs::read(&file)
            .ok()
            .map(|b| serde_json::from_slice(&b).unwrap());
        Outcome { out, report }
    }
}

impl Drop for Fake {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Outcome {
    out: Output,
    report: Option<Report>,
}

impl Outcome {
    fn code(&self) -> Option<i32> {
        self.out.status.code()
    }
    fn stderr(&self) -> String {
        String::from_utf8_lossy(&self.out.stderr).into_owned()
    }
    fn report(&self) -> &Report {
        self.report
            .as_ref()
            .unwrap_or_else(|| panic!("no Report: {:?}", self.out))
    }
}

fn chmod(p: &Path, mode: u32) {
    fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
}

fn fixture(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(rel)
}

fn kinds(targets: &[Target]) -> Vec<&'static str> {
    let mut kinds: Vec<_> = targets
        .iter()
        .map(|t| match t {
            Target::Codebase { .. } => "code",
            Target::CodingAgents { .. } => "coding_agents",
            Target::Host(_) => "host",
            _ => "other",
        })
        .collect();
    kinds.sort_unstable();
    kinds
}

/// The Areas with at least one Finding.
fn areas(report: &Report) -> Vec<Area> {
    let mut areas: Vec<_> = report.findings.iter().map(|f| f.area).collect();
    areas.sort();
    areas.dedup();
    areas
}

fn sorted(mut areas: Vec<Area>) -> Vec<Area> {
    areas.sort();
    areas
}

fn without_host() -> Vec<Area> {
    sorted(vec![Area::Code, Area::CodingAgents])
}

// ---- inside the child process ---------------------------------------------

/// The fake machine and arguments the parent asked for; `None` in the parent.
fn asked() -> Option<(PathBuf, String, Vec<String>)> {
    let root = PathBuf::from(std::env::var_os("ZWEI_TEST_FAKE")?);
    let args = std::env::var("ZWEI_TEST_ARGS").unwrap();
    Some((
        root,
        std::env::var("ZWEI_TEST_PLATFORM").unwrap(),
        args.split('\n')
            .filter(|a| !a.is_empty())
            .map(String::from)
            .collect(),
    ))
}

fn on_machine<T>(root: &Path, platform: &str, f: impl FnOnce(&Machine) -> T) -> T {
    // The test user stands in for root.
    let me = fs::metadata(root).unwrap().uid();
    let is_root = move |uid: u32| uid == me;
    f(&Machine {
        platform,
        scanner: Some(&root.join("sbin/zwei-host")),
        trust: Trust {
            is_root: &is_root,
            top: root,
        },
        sudo: &root.join("sudo"),
    })
}

/// `zwei` itself; does nothing unless a parent test started it.
#[test]
fn child() {
    if let Some((root, platform, args)) = asked() {
        let code = on_machine(&root, &platform, |m| zwei_tui::run_on(&args, m));
        std::process::exit(i32::from(code));
    }
}

fn wait(app: &mut App, scans: &mut Scans) {
    let start = Instant::now();
    while scans.is_running() {
        assert!(start.elapsed() < Duration::from_secs(60), "scan hangs");
        scans.poll(app);
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn read_log(root: &Path) -> Vec<String> {
    fs::read_to_string(root.join("sudo.log"))
        .unwrap_or_default()
        .lines()
        .map(String::from)
        .collect()
}

/// The scans of a TUI session, without its terminal.
#[test]
fn child_live() {
    let Some((root, platform, args)) = asked() else {
        return;
    };
    let Ok(Parsed::Run(command)) = cli::parse(&args) else {
        panic!("bad arguments: {args:?}");
    };
    on_machine(&root, &platform, |machine| {
        let mut live = Live::new(&command, machine).unwrap();
        let (mut app, mut scans) = (App::new(), Scans::new());
        live.start(&mut app, &mut scans);
        app.set_sudo_rescan(live.can_sudo());
        wait(&mut app, &mut scans);
        assert_eq!(
            kinds(&app.report().unwrap().targets),
            ["code", "coding_agents", "host"]
        );
        // One progress over all Areas, complete at the end.
        let (_, host_total) = app.area_progress(Area::Host);
        let (done, total) = app.progress();
        assert_eq!(host_total, 2);
        assert!(done == total && total > host_total, "{done}/{total}");
        assert_eq!(live.end(&scans), (0, None));

        // `r` does not call sudo either.
        live.start(&mut app, &mut scans);
        wait(&mut app, &mut scans);
        assert!(read_log(&root).is_empty(), "sudo without R");

        let r = KeyEvent::new(KeyCode::Char('R'), KeyModifiers::SHIFT);
        assert_eq!(app.on_key(r), Action::SudoRescan);
        live.sudo_rescan(&mut app, &mut scans, |validate| Ok(validate()))
            .unwrap();
        wait(&mut app, &mut scans);
        let scanner = root.join("sbin/zwei-host");
        assert_eq!(
            read_log(&root),
            [
                "-v".to_string(),
                format!("-n {} scan --format jsonl", scanner.display())
            ]
        );
        assert_eq!(
            kinds(&app.report().unwrap().targets),
            ["code", "coding_agents", "host"]
        );
    });
}

#[test]
fn child_root_path() {
    let Some((root, platform, args)) = asked() else {
        return;
    };
    let Ok(Parsed::Run(command)) = cli::parse(&args) else {
        panic!("bad arguments: {args:?}");
    };
    on_machine(&root, &platform, |machine| {
        let mut live = Live::new(&command, machine).unwrap();
        let mut app = App::new();
        let mut scans = Scans::new();
        live.start(&mut app, &mut scans);
        app.set_sudo_rescan(live.can_sudo());
        wait(&mut app, &mut scans);
        let ids = |app: &App| -> Vec<String> {
            app.report()
                .unwrap()
                .attack_paths
                .iter()
                .map(|p| p.id.clone())
                .collect()
        };
        let before = ids(&app);
        assert!(
            !before.iter().any(|id| id.starts_with("docker_api_to_root")),
            "{before:?}"
        );

        let key = |c| KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE);
        assert_eq!(app.on_key(key('4')), Action::None);
        let screen = |terminal: &Terminal<TestBackend>| {
            let buf = terminal.backend().buffer();
            let mut out = String::new();
            for y in 0..buf.area.height {
                for x in 0..buf.area.width {
                    out.push(buf[(x, y)].symbol().chars().next().unwrap_or(' '));
                }
                out.push('\n');
            }
            out
        };
        let mut terminal = Terminal::new(TestBackend::new(120, 34)).unwrap();
        terminal
            .draw(|f| {
                let _ = ui::draw(f, &app);
            })
            .unwrap();
        let before_screen = screen(&terminal);
        assert!(
            !before_screen.contains("Open Docker API gives root on the host"),
            "{before_screen}"
        );

        let r = KeyEvent::new(KeyCode::Char('R'), KeyModifiers::SHIFT);
        assert_eq!(app.on_key(r), Action::SudoRescan);
        live.sudo_rescan(&mut app, &mut scans, |validate| Ok(validate()))
            .unwrap();
        wait(&mut app, &mut scans);
        let after = ids(&app);
        assert!(
            after.iter().any(|id| id == "docker_api_to_root:web-01"),
            "{after:?}"
        );
        terminal
            .draw(|f| {
                let _ = ui::draw(f, &app);
            })
            .unwrap();
        let after_screen = screen(&terminal);
        assert!(
            after_screen.contains("Open Docker API gives root on the host"),
            "{after_screen}"
        );
        assert!(
            after_screen.contains("Secret in repo opens the"),
            "{after_screen}"
        );
        assert!(
            !after_screen.contains("Anyone who can read the repository"),
            "old Detail rows left on screen:\n{after_screen}"
        );
        assert_eq!(
            app.report().unwrap().attack_paths.len(),
            after.len(),
            "old paths left in the Report"
        );
    });
}

#[test]
fn root_rescan_shows_the_root_only_attack_path() {
    let f = Fake::new();
    let events = fs::read_to_string(fixture("host/scan.jsonl")).unwrap();
    let docker = r#"{"type":"finding","finding":{"rule_id":"network.exposed_services","fingerprint":"zwei-fp-v1:EXAMPLE0003","area":"host","category":"network","severity":"critical","status":"fail","confidence":"high","exposure":"internet","assumptions":["no cloud firewall"],"title":"Docker API listens without TLS","description":"Docker API on TCP 2375 without TLS.","evidence":["tcp 0.0.0.0:2375 (Docker API): exposed"],"remediation":"Disable the TCP Docker API.","location":null,"http":null,"cwe":["CWE-1327"],"owasp":[],"cvss":null,"needs_root":true,"service":"docker_api"}}"#;
    let root = events.replacen(
        "{\"type\":\"finished\"",
        &format!("{docker}\n{{\"type\":\"finished\""),
        1,
    );
    assert!(root.contains("docker_api"));
    fs::write(f.path("root.jsonl"), root).unwrap();
    f.scanner(&format!(
        "if [ \"$ZWEI_TEST_SUDO\" = 1 ]; then exec /bin/cat '{}'; fi\nexec /bin/cat '{}'",
        f.path("root.jsonl").display(),
        fixture("host/scan.jsonl").display()
    ));
    f.script(
        "sudo",
        &format!(
            "printf '%s\\n' \"$*\" >> '{}'\n[ \"$1\" = -v ] && exit 0\nshift\nexport ZWEI_TEST_SUDO=1\nexec \"$@\"",
            f.path("sudo.log").display()
        ),
    );
    let out = f
        .command("child_root_path", "repo", "linux", &["--allow-root"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let scanner = f.path("sbin/zwei-host");
    assert_eq!(
        f.log("sudo.log"),
        [
            "-v".to_string(),
            format!("-n {} scan --format jsonl", scanner.display())
        ]
    );
}

// ---- one Report -------------------------------------------------------------

#[test]
fn all_three_areas_are_in_one_report() {
    let f = Fake::new();
    let o = f.zwei("repo", "linux", &[]);
    assert_eq!(o.code(), Some(0), "{:?}", o.out);
    assert_eq!(
        kinds(&o.report().targets),
        ["code", "coding_agents", "host"]
    );
    assert_eq!(
        areas(o.report()),
        sorted(vec![Area::Code, Area::CodingAgents, Area::Host])
    );
    assert_eq!(f.log("scanner.log"), ["scan --format jsonl"]);
    assert!(f.log("sudo.log").is_empty(), "sudo was called");
}

#[test]
fn outside_a_repo_coding_agents_and_host() {
    let f = Fake::new();
    let o = f.zwei("plain", "linux", &[]);
    assert_eq!(o.code(), Some(0), "{:?}", o.out);
    assert_eq!(kinds(&o.report().targets), ["coding_agents", "host"]);
    assert_eq!(
        areas(o.report()),
        sorted(vec![Area::CodingAgents, Area::Host])
    );
}

/// The text `zwei` prints, cut into the sections that start with `titles`.
fn text_sections(f: &Fake, cwd: &str, titles: &[&str]) -> Vec<String> {
    let file = f.path("report.txt");
    let mut args = vec!["--allow-root", "--format", "text", "-o"];
    args.push(file.to_str().unwrap());
    let out = f.command("child", cwd, "linux", &args).output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let text = fs::read_to_string(&file).unwrap();
    let starts: Vec<usize> = titles
        .iter()
        .map(|title| {
            if text.starts_with(title) {
                return 0;
            }
            text.find(&format!("\n{title}"))
                .unwrap_or_else(|| panic!("no section {title:?}: {text}"))
                + 1
        })
        .collect();
    assert!(starts.is_sorted() && starts[0] == 0, "{starts:?}: {text}");
    let ends = starts.iter().skip(1).copied().chain([text.len()]);
    starts
        .iter()
        .zip(ends)
        .map(|(&start, end)| text[start..end].to_string())
        .collect()
}

#[test]
fn text_has_a_host_section_with_only_the_host_findings() {
    let f = Fake::new();
    for (cwd, titles) in [
        ("repo", &["", "Coding Agents of ", "Host "][..]),
        ("plain", &["Coding Agents of ", "Host "]),
    ] {
        let sections = text_sections(&f, cwd, titles);
        let (host, others) = sections.split_last().unwrap();
        assert!(host.contains(HOST_RULE), "{cwd}: {host}");
        assert!(host.contains("Hardening Score: "), "{cwd}: {host}");
        assert!(!host.contains("coding_agents."), "{cwd}: {host}");
        for section in &sections {
            // Each section counts its own Findings.
            assert_eq!(section.matches("\nfail: ").count(), 1, "{cwd}: {section}");
        }
        for other in others {
            assert!(!other.contains(HOST_RULE), "{cwd}: {other}");
        }
    }
}

// ---- sudo -------------------------------------------------------------------

#[test]
fn sudo_runs_only_after_r() {
    let f = Fake::new();
    let out = f
        .command("child_live", "repo", "linux", &["--allow-root"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    // The child really ran: it got as far as the root rescan.
    assert_eq!(f.log("sudo.log").len(), 2);
}

// ---- Host Scanner missing, refused, failing -----------------------------------

#[test]
fn missing_host_scanner_is_one_line_and_no_error() {
    let f = Fake::new();
    fs::remove_file(f.path("sbin/zwei-host")).unwrap();
    let o = f.zwei("repo", "linux", &[]);
    assert_eq!(o.code(), Some(0), "{:?}", o.out);
    assert_eq!(areas(o.report()), without_host());
    assert_eq!(kinds(&o.report().targets), ["code", "coding_agents"]);
    let err = o.stderr();
    assert_eq!(err.trim_end().lines().count(), 1, "{err}");
    assert!(err.contains(INSTALL), "{err}");

    // The exit code is still the one of `--fail-on`.
    let o = f.zwei("repo", "linux", &["--fail-on", "info"]);
    assert_eq!(o.code(), Some(1), "{:?}", o.out);
}

#[test]
fn refused_host_scanner_is_exit_three_with_the_other_areas() {
    let f = Fake::new();
    chmod(&f.path("sbin/zwei-host"), 0o775);
    for args in [&[][..], &["--fail-on", "info"]] {
        let o = f.zwei("repo", "linux", args);
        assert_eq!(o.code(), Some(3), "{args:?} {:?}", o.out);
        assert_eq!(areas(o.report()), without_host());
        let err = o.stderr();
        assert!(err.contains("writable by group"), "{err}");
    }
    assert!(f.log("scanner.log").is_empty(), "a refused binary ran");
}

#[test]
fn failing_host_scanner_is_exit_three_with_the_other_areas() {
    let f = Fake::new();
    f.scanner("echo 'FAKE reason' >&2\nexit 4");
    let o = f.zwei("repo", "linux", &[]);
    assert_eq!(o.code(), Some(3), "{:?}", o.out);
    assert_eq!(areas(o.report()), without_host());
    assert!(o.stderr().contains("FAKE reason"), "{}", o.stderr());

    // Findings of a run that breaks off are not reported as if it were done.
    f.scanner(&format!(
        "/usr/bin/head -n 3 '{}'",
        fixture("host/scan.jsonl").display()
    ));
    let o = f.zwei("repo", "linux", &[]);
    assert_eq!(o.code(), Some(3), "{:?}", o.out);
    assert_eq!(areas(o.report()), without_host());
}

// ---- not started ----------------------------------------------------------------

#[test]
fn wsl_macos_and_no_host_do_not_start_the_host_scanner() {
    let f = Fake::new();
    for (platform, args) in [("wsl", &[][..]), ("macos", &[]), ("linux", &["--no-host"])] {
        let o = f.zwei("repo", platform, args);
        assert_eq!(o.code(), Some(0), "{platform} {:?}", o.out);
        assert_eq!(kinds(&o.report().targets), ["code", "coding_agents"]);
        assert_eq!(o.stderr(), "", "{platform}: same output as before");
    }
    // Not even looked at: a refused one changes nothing.
    chmod(&f.path("sbin/zwei-host"), 0o775);
    assert_eq!(f.zwei("repo", "wsl", &[]).code(), Some(0));
    assert_eq!(f.zwei("repo", "linux", &["--no-host"]).code(), Some(0));
    assert!(f.log("scanner.log").is_empty());
    assert!(f.log("sudo.log").is_empty());
}

#[test]
fn code_and_coding_agents_stay_without_host() {
    let f = Fake::new();
    for (args, want) in [
        (&["code", "."][..], "code"),
        (&["coding-agents"], "coding_agents"),
    ] {
        let file = f.path("one.json");
        let mut all = args.to_vec();
        all.extend(["--allow-root", "--format", "json", "-o"]);
        all.push(file.to_str().unwrap());
        let out = f.command("child", "repo", "linux", &all).output().unwrap();
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        let report: Report = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
        assert_eq!(kinds(&report.targets), [want]);
    }
    assert!(f.log("scanner.log").is_empty());
}

// ---- --fail-on --------------------------------------------------------------------

#[test]
fn fail_on_counts_host_findings() {
    let f = Fake::new();
    // Critical, because Coding Agents installed system-wide on the test
    // machine can add a High Finding of their own.
    let events = fs::read_to_string(fixture("host/scan.jsonl")).unwrap();
    let critical = events.replacen("\"severity\":\"high\"", "\"severity\":\"critical\"", 1);
    assert_ne!(events, critical);
    fs::write(f.path("scan.jsonl"), critical).unwrap();
    f.scanner(&format!(
        "exec /bin/cat '{}'",
        f.path("scan.jsonl").display()
    ));

    let o = f.zwei("plain", "linux", &["--fail-on", "critical"]);
    assert_eq!(o.code(), Some(1), "{:?}", o.out);
    assert!(o.report().findings.iter().any(|x| x.rule_id == HOST_RULE));
    let o = f.zwei("plain", "linux", &["--fail-on", "critical", "--no-host"]);
    assert_eq!(o.code(), Some(0), "{:?}", o.out);
}

#[test]
fn changelog_says_fail_on_counts_host() {
    let log = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../CHANGELOG.md"))
        .unwrap();
    assert!(
        log.lines()
            .any(|l| l.contains("--fail-on") && l.contains("Finding Host")),
        "CHANGELOG.md must say that --fail-on counts Host Findings"
    );
}

// ---- the real TUI -------------------------------------------------------------------

/// When to type (checked with the fake machine and the output so far), and
/// what to type then.
type Step<'a> = (&'a dyn Fn(&Fake, &str) -> bool, &'a [u8]);

/// Run `zwei` in a pty; the exit code and everything it printed.
fn in_pty(f: &Fake, steps: &[Step<'_>]) -> Option<(Option<i32>, String)> {
    let script = Path::new("/usr/bin/script");
    if !script.exists() {
        eprintln!("skipped: /usr/bin/script (util-linux) not found");
        return None;
    }
    let line = format!(
        "stty rows 30 cols 160; exec '{}' --exact child --nocapture --test-threads=1",
        std::env::current_exe().unwrap().display()
    );
    let mut c = Command::new(script);
    c.args(["-q", "-e", "-c", &line, "/dev/null"])
        .env("SHELL", "/bin/sh")
        .env("TERM", "xterm-256color")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    f.env(&mut c, "repo", "linux", &["--allow-root"]);
    let mut child = c.spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok(n) = stdout.read(&mut buf) {
            if n == 0 || tx.send(buf[..n].to_vec()).is_err() {
                break;
            }
        }
    });
    let mut seen = Vec::new();
    let mut answered = 0;
    let start = Instant::now();
    let mut steps = steps.iter().peekable();
    loop {
        while let Ok(more) = rx.try_recv() {
            seen.extend(more);
        }
        let text = String::from_utf8_lossy(&seen).into_owned();
        // A terminal answers when asked where the cursor is; ratatui asks
        // after the `sudo -v` prompt.
        if text.matches("\x1b[6n").count() > answered {
            stdin.write_all(b"\x1b[1;1R").unwrap();
            stdin.flush().unwrap();
            answered += 1;
        }
        if let Some((ready, keys)) = steps.peek()
            && ready(f, &text)
        {
            stdin.write_all(keys).unwrap();
            stdin.flush().unwrap();
            steps.next();
        }
        if let Some(status) = child.try_wait().unwrap() {
            while let Ok(more) = rx.recv_timeout(Duration::from_secs(2)) {
                seen.extend(more);
            }
            return Some((status.code(), String::from_utf8_lossy(&seen).into_owned()));
        }
        if start.elapsed() > Duration::from_secs(20) {
            let _ = child.kill();
            panic!("zwei in a pty did not finish: {text:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// What `zwei` printed after it closed the TUI.
fn after_tui(out: &str) -> &str {
    &out[out.rfind("\x1b[?1049l").expect("leaves the TUI")..]
}

#[test]
fn tui_asks_sudo_once_when_r_is_pressed() {
    let f = Fake::new();
    // The footer lists `R` only when no scan is running.
    let scanned = |_: &Fake, out: &str| out.contains("press R") && out.contains("rescan as root");
    let rescanned = |f: &Fake, _: &str| f.log("scanner.log").len() == 2;
    let Some((code, out)) = in_pty(&f, &[(&scanned, b"R"), (&rescanned, b"q")]) else {
        return;
    };
    assert_eq!(code, Some(0), "{:?}", after_tui(&out));
    let log = f.log("sudo.log");
    assert_eq!(log.iter().filter(|l| *l == "-v").count(), 1, "{log:?}");
    assert_eq!(log.len(), 2, "{log:?}");
}

#[test]
fn tui_with_a_refused_host_scanner_ends_with_the_reason_and_exit_three() {
    let f = Fake::new();
    chmod(&f.path("sbin/zwei-host"), 0o775);
    let up = |_: &Fake, out: &str| out.contains("ZWEIHANDER");
    let Some((code, out)) = in_pty(&f, &[(&up, b"q")]) else {
        return;
    };
    let after = after_tui(&out);
    assert_eq!(code, Some(3), "{after:?}");
    assert!(after.contains("writable by group"), "{after:?}");
}

/// A scan is over when the footer lists `R`.
fn scan_over(_: &Fake, out: &str) -> bool {
    out.contains("rescan as root")
}

#[test]
fn tui_with_a_failing_host_scanner_ends_with_the_reason_and_exit_three() {
    let f = Fake::new();
    f.scanner("echo 'FAKE reason' >&2\nexit 4");
    let Some((code, out)) = in_pty(&f, &[(&scan_over, b"q")]) else {
        return;
    };
    let after = after_tui(&out);
    assert_eq!(code, Some(3), "{after:?}");
    assert!(after.contains("FAKE reason"), "{after:?}");
}

#[test]
fn tui_without_a_host_scanner_says_how_to_add_it_and_ends_with_zero() {
    let f = Fake::new();
    fs::remove_file(f.path("sbin/zwei-host")).unwrap();
    let up = |_: &Fake, out: &str| out.contains("ZWEIHANDER");
    let Some((code, out)) = in_pty(&f, &[(&up, b"q")]) else {
        return;
    };
    let after = after_tui(&out);
    assert_eq!(code, Some(0), "{after:?}");
    assert!(after.contains(INSTALL), "{after:?}");
}

#[test]
fn tui_does_not_rescan_when_sudo_is_refused() {
    let f = Fake::new();
    f.script(
        "sudo",
        &format!(
            "printf '%s\\n' \"$*\" >> '{}'\nexit 1",
            f.path("sudo.log").display()
        ),
    );
    let refused = |_: &Fake, out: &str| out.contains("still unprivileged");
    let Some((code, out)) = in_pty(&f, &[(&scan_over, b"R"), (&refused, b"q")]) else {
        return;
    };
    assert_eq!(code, Some(0), "{:?}", after_tui(&out));
    assert_eq!(f.log("sudo.log"), ["-v"]);
    assert_eq!(f.log("scanner.log").len(), 1);
}
