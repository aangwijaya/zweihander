//! M7.9: `zwei host`: finding the Host Scanner only at fixed paths, the
//! root-ownership check, reading its JSON Lines (also with `\r\n`), and the
//! header and `R` key of the TUI.

// `zwei host` is not available on Windows.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use zwei_core::{Area, ScanEvent, Status, Target};
use zwei_tui::app::{Action, App};
use zwei_tui::cli::{self, Mode, Parsed};
use zwei_tui::host::{self, FindError, Run, Trust};
use zwei_tui::{theme, ui};

static COUNTER: AtomicU32 = AtomicU32::new(0);

/// A temp folder removed on drop.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Dir {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let p = std::env::temp_dir().join(format!("zwei-host-test-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Dir(fs::canonicalize(&p).unwrap())
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn chmod(p: &Path, mode: u32) {
    fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
}

fn my_uid() -> u32 {
    use std::os::unix::fs::MetadataExt;
    let d = Dir::new();
    fs::metadata(d.path()).unwrap().uid()
}

/// `top/sbin/zwei-host`, everything `0755`, owned by the test user.
fn tree() -> (Dir, PathBuf) {
    let d = Dir::new();
    chmod(d.path(), 0o755);
    let bin = d.path().join("sbin");
    fs::create_dir(&bin).unwrap();
    chmod(&bin, 0o755);
    let exe = bin.join("zwei-host");
    fs::write(&exe, "#!/bin/sh\nexit 0\n").unwrap();
    chmod(&exe, 0o755);
    (d, exe)
}

fn check(path: &Path, top: &Path, root_uid: u32) -> Result<PathBuf, String> {
    let is_root = move |uid: u32| uid == root_uid;
    host::check_tree(
        path,
        Trust {
            is_root: &is_root,
            top,
        },
    )
}

// ---- ownership ------------------------------------------------------------

#[test]
fn root_owned_tree_is_accepted() {
    let (d, exe) = tree();
    assert_eq!(check(&exe, d.path(), my_uid()), Ok(exe.clone()));
}

#[test]
fn group_writable_binary_is_refused() {
    let (d, exe) = tree();
    chmod(&exe, 0o775);
    let err = check(&exe, d.path(), my_uid()).unwrap_err();
    assert!(err.contains("writable by group"), "{err}");
}

#[test]
fn other_writable_binary_is_refused() {
    let (d, exe) = tree();
    chmod(&exe, 0o757);
    let err = check(&exe, d.path(), my_uid()).unwrap_err();
    assert!(err.contains("writable by other"), "{err}");
}

#[test]
fn writable_parent_is_refused() {
    let (d, exe) = tree();
    chmod(exe.parent().unwrap(), 0o777);
    let err = check(&exe, d.path(), my_uid()).unwrap_err();
    assert!(err.contains("sbin"), "{err}");
    chmod(exe.parent().unwrap(), 0o755);

    // The top folder counts too.
    chmod(d.path(), 0o775);
    let err = check(&exe, d.path(), my_uid()).unwrap_err();
    assert!(err.contains("writable by group"), "{err}");
    chmod(d.path(), 0o755);
}

#[test]
fn non_root_owner_is_refused() {
    let (d, exe) = tree();
    let err = check(&exe, d.path(), my_uid().wrapping_add(1)).unwrap_err();
    assert!(err.contains("not root"), "{err}");
}

#[test]
fn symlink_into_a_writable_folder_is_refused() {
    let (d, exe) = tree();
    let open = d.path().join("open");
    fs::create_dir(&open).unwrap();
    chmod(&open, 0o777);
    let real = open.join("zwei-host");
    fs::write(&real, "#!/bin/sh\n").unwrap();
    chmod(&real, 0o755);
    fs::remove_file(&exe).unwrap();
    symlink(&real, &exe).unwrap();
    let err = check(&exe, d.path(), my_uid()).unwrap_err();
    assert!(err.contains("open"), "{err}");
}

#[test]
fn relative_path_folder_and_outside_top_are_refused() {
    let (d, exe) = tree();
    assert!(check(Path::new("sbin/zwei-host"), d.path(), my_uid()).is_err());
    assert!(check(exe.parent().unwrap(), d.path(), my_uid()).is_err());
    let (other, _) = tree();
    assert!(check(&exe, &other.path().join("sbin"), my_uid()).is_err());
}

#[test]
fn system_trust_refuses_a_binary_in_a_temp_dir() {
    // Owned by the test user, or (as root) under the world-writable temp dir.
    let (_d, exe) = tree();
    match host::find_scanner(Some(&exe), Trust::system()) {
        Err(FindError::Unsafe { path, why }) => {
            assert_eq!(path, exe);
            assert!(!why.is_empty());
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
    let msg = host::find_scanner(Some(&exe), Trust::system())
        .unwrap_err()
        .to_string();
    assert!(msg.contains("sudo install -o root"), "{msg}");
}

#[test]
fn missing_scanner_names_the_paths_and_install_steps() {
    let d = Dir::new();
    let missing = d.path().join("zwei-host");
    let err = host::find_scanner(Some(&missing), Trust::system()).unwrap_err();
    assert_eq!(
        err,
        FindError::NotFound {
            tried: vec![missing.clone()]
        }
    );
    let msg = err.to_string();
    assert!(msg.contains("not found"), "{msg}");
    assert!(msg.contains("/usr/local/bin/"), "{msg}");
}

// ---- no $PATH ---------------------------------------------------------------

#[test]
fn candidates_are_fixed_paths_only() {
    assert_eq!(
        host::candidates(None),
        vec![
            PathBuf::from("/usr/local/bin/zwei-host"),
            PathBuf::from("/usr/bin/zwei-host")
        ]
    );
    let flag = Path::new("/opt/zwei/zwei-host");
    assert_eq!(host::candidates(Some(flag)), vec![flag.to_path_buf()]);
}

#[test]
fn fake_zwei_host_on_path_is_never_run() {
    let d = Dir::new();
    let bin = d.path().join("bin");
    fs::create_dir(&bin).unwrap();
    let marker = d.path().join("ran");
    let fake = bin.join("zwei-host");
    fs::write(
        &fake,
        format!("#!/bin/sh\n: > '{}'\nexit 0\n", marker.display()),
    )
    .unwrap();
    chmod(&fake, 0o755);

    let out = Command::new(env!("CARGO_BIN_EXE_zwei"))
        .args(["host", "--no-sudo", "--format", "json"])
        .env_clear()
        .env("PATH", &bin)
        .env("HOME", d.path())
        .current_dir(d.path())
        .output()
        .unwrap();
    assert!(!marker.exists(), "the zwei-host on $PATH ran: {out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains(&bin.display().to_string()),
        "the $PATH folder is not even looked at: {stderr}"
    );
    if !out.status.success() {
        assert_eq!(out.status.code(), Some(3), "{out:?}");
        assert!(stderr.contains("Host Scanner"), "{stderr}");
    }
}

#[test]
fn unsafe_host_scanner_flag_exits_three_with_install_steps() {
    let (_d, exe) = tree();
    let out = Command::new(env!("CARGO_BIN_EXE_zwei"))
        .args(["host", "--no-sudo", "--format", "json", "--host-scanner"])
        .arg(&exe)
        .env_clear()
        .env("HOME", std::env::temp_dir())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("refusing"), "{stderr}");
    assert!(stderr.contains("sudo install -o root"), "{stderr}");
}

// ---- JSON Lines ---------------------------------------------------------------

fn fixture() -> String {
    fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/host/scan.jsonl"
    ))
    .unwrap()
}

fn check_report(text: &str) {
    let mut events = Vec::new();
    let report = host::read_jsonl(text.as_bytes(), &mut |e| events.push(e)).unwrap();
    assert_eq!(events.len(), 6);
    assert!(matches!(events[0], ScanEvent::Started { .. }));
    assert!(matches!(events[5], ScanEvent::Finished { .. }));
    let Target::Host(info) = &report.targets[0] else {
        panic!("not a Host Target: {:?}", report.targets);
    };
    assert_eq!(info.hostname, "web-01");
    assert_eq!(info.euid, 1000);
    assert_eq!(report.started_at, 1765000000);
    assert_eq!(report.finished_at, 1765000002);
    assert_eq!(report.findings.len(), 2);
    assert!(report.findings.iter().all(|f| f.area == Area::Host));
    assert_eq!(report.findings[1].status, Status::Skipped);
}

#[test]
fn jsonl_is_read_into_events_and_a_report() {
    check_report(&fixture());
}

#[test]
fn events_of_an_older_host_scanner_have_no_service() {
    let old = fixture();
    assert!(!old.contains("service\""), "the fixture is the old format");
    let report = host::read_jsonl(old.as_bytes(), &mut |_| {}).unwrap();
    assert_eq!(report.version, 3);
    assert!(report.findings.iter().all(|f| f.service.is_none()));

    let new = old.replacen("\"finding\":{", "\"finding\":{\"service\":\"postgres\",", 1);
    let report = host::read_jsonl(new.as_bytes(), &mut |_| {}).unwrap();
    assert_eq!(report.findings[0].service.as_deref(), Some("postgres"));
    assert_eq!(report.findings[1].service, None);
}

#[test]
fn jsonl_with_crlf_is_read() {
    let crlf = fixture().replace('\n', "\r\n");
    assert!(crlf.contains("}\r\n"));
    check_report(&crlf);
}

#[test]
fn parse_line_ignores_cr_and_blank_lines() {
    assert_eq!(host::parse_line("\r\n"), Ok(None));
    assert_eq!(host::parse_line(""), Ok(None));
    let e = host::parse_line("{\"type\":\"finished\",\"finished_at\":5}\r").unwrap();
    assert_eq!(e, Some(ScanEvent::Finished { finished_at: 5 }));
    assert!(host::parse_line("not json\r").is_err());
}

#[test]
fn broken_streams_are_errors() {
    let text = fixture();
    let lines: Vec<&str> = text.lines().collect();
    let read = |s: String| host::read_jsonl(s.as_bytes(), &mut |_| {});

    let no_finish = lines[..lines.len() - 1].join("\n");
    assert!(read(no_finish).unwrap_err().contains("finished"));

    let no_start = lines[1..].join("\n");
    assert!(read(no_start).is_err());

    let after_finish = format!("{text}{}\n", lines[1]);
    assert!(read(after_finish).is_err());

    let garbage = format!("{}\nnot json\n", lines[0]);
    assert!(read(garbage).is_err());

    let long = format!(
        "{}\n{}\n",
        lines[0],
        "x".repeat(host::MAX_LINE as usize + 10)
    );
    assert!(read(long).unwrap_err().contains("too long"));
}

#[test]
fn scanner_process_output_is_read() {
    let d = Dir::new();
    let data = d.path().join("scan.jsonl");
    fs::write(&data, fixture().replace('\n', "\r\n")).unwrap();
    let script = d.path().join("zwei-host");
    fs::write(
        &script,
        format!("#!/bin/sh\nexec /bin/cat '{}'\n", data.display()),
    )
    .unwrap();
    chmod(&script, 0o755);
    let run = Run {
        scanner: script.clone(),
        sudo: false,
        only: vec![],
    };
    let mut n = 0;
    let report = host::run_scanner(&run, &mut |_| n += 1).unwrap();
    assert_eq!(n, 6);
    assert_eq!(report.findings.len(), 2);

    fs::write(&script, "#!/bin/sh\necho 'cannot read FAKE' >&2\nexit 4\n").unwrap();
    let err = host::run_scanner(&run, &mut |_| {}).unwrap_err();
    assert!(err.contains("cannot read FAKE"), "{err}");
}

#[test]
fn argv_uses_fixed_sudo_and_jsonl() {
    let mut run = Run {
        scanner: PathBuf::from("/usr/local/bin/zwei-host"),
        sudo: true,
        only: vec!["ssh".into(), "fs".into()],
    };
    let (program, args) = run.argv();
    assert_eq!(program, PathBuf::from("/usr/bin/sudo"));
    assert_eq!(
        args,
        [
            "-n",
            "/usr/local/bin/zwei-host",
            "scan",
            "--format",
            "jsonl",
            "--only",
            "ssh,fs"
        ]
    );
    run.sudo = false;
    run.only.clear();
    let (program, args) = run.argv();
    assert_eq!(program, PathBuf::from("/usr/local/bin/zwei-host"));
    assert_eq!(args, ["scan", "--format", "jsonl"]);
}

// ---- CLI ----------------------------------------------------------------------

fn parse(list: &[&str]) -> Result<Parsed, cli::CliError> {
    cli::parse(&list.iter().map(|s| s.to_string()).collect::<Vec<_>>())
}

fn command(list: &[&str]) -> cli::Command {
    match parse(list) {
        Ok(Parsed::Run(c)) => c,
        other => panic!("expected a command for {list:?}, got {other:?}"),
    }
}

#[test]
fn host_command_line() {
    let c = command(&[
        "host",
        "--host-scanner",
        "/opt/zwei-host",
        "--only",
        "ssh,fs,ssh",
        "--no-sudo",
        "--format",
        "json",
    ]);
    assert_eq!(c.mode, Mode::Host);
    assert_eq!(c.host_scanner, Some(PathBuf::from("/opt/zwei-host")));
    assert_eq!(c.only, ["ssh", "fs"]);
    assert!(c.no_sudo);
    assert!(!c.wants_tui());

    let c = command(&["host", "--report", "r.json"]);
    assert_eq!(
        c.mode,
        Mode::Report {
            file: PathBuf::from("r.json")
        }
    );

    for bad in [
        &["host", "--host-scanner", "zwei-host"][..],
        &["host", "--only", "ssh,bogus"],
        &["host", "--format", "sarif"],
        &["host", "--rules", "r.toml"],
        &["host", "--shell-history"],
        &["host", "--report", "r.json", "--no-sudo"],
        &["host", "--ssh", "u@h"],
        &["code", ".", "--no-sudo"],
        &["--host-scanner", "/usr/local/bin/zwei-host"],
        &["coding-agents", "--only", "ssh"],
    ] {
        assert!(parse(bad).is_err(), "{bad:?} must be rejected");
    }
    assert!(cli::HELP.contains("zwei host"));
}

#[test]
fn host_report_is_shown_as_text() {
    let d = Dir::new();
    let report = host::read_jsonl(fixture().as_bytes(), &mut |_| {}).unwrap();
    let file = d.path().join("r.json");
    fs::write(&file, serde_json::to_string(&report).unwrap()).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_zwei"))
        .args(["host", "--report"])
        .arg(&file)
        .args(["--format", "text"])
        .env("HOME", d.path())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("Host web-01"), "{text}");
    assert!(text.contains("unprivileged"), "{text}");
    assert!(text.contains("high internet ssh.password_auth"), "{text}");
    assert!(text.contains("skipped accounts.shadow_perms"), "{text}");
}

// ---- TUI ----------------------------------------------------------------------

fn loaded(sudo_rescan: bool) -> App {
    let mut app = App::new();
    app.set_sudo_rescan(sudo_rescan);
    app.finish(host::read_jsonl(fixture().as_bytes(), &mut |_| {}).unwrap());
    app
}

fn header(app: &App) -> (String, Vec<(char, Option<ratatui::style::Color>)>) {
    let mut term = Terminal::new(TestBackend::new(140, 30)).unwrap();
    term.draw(|f| {
        ui::draw(f, app);
    })
    .unwrap();
    let buf = term.backend().buffer();
    let cells: Vec<_> = (0..buf.area.width)
        .map(|x| {
            let c = &buf[(x, 0)];
            (c.symbol().chars().next().unwrap_or(' '), Some(c.fg))
        })
        .collect();
    (cells.iter().map(|(c, _)| *c).collect(), cells)
}

fn color_of(
    cells: &[(char, Option<ratatui::style::Color>)],
    line: &str,
    needle: &str,
) -> Option<ratatui::style::Color> {
    let byte = line.find(needle)?;
    let x = line[..byte].chars().count();
    cells[x].1
}

#[test]
fn header_shows_host_and_unprivileged_press_r_in_yellow() {
    let app = loaded(true);
    let (line, cells) = header(&app);
    for part in ["web-01", "Debian GNU/Linux 12", "6.1.0-FAKE"] {
        assert!(line.contains(part), "{line}");
    }
    assert!(line.contains("unprivileged — press R"), "{line}");
    assert_eq!(color_of(&cells, &line, "unprivileged"), Some(theme::WARN));
    assert_eq!(theme::WARN, theme::MEDIUM_FG, "yellow");

    // A saved Report cannot rescan: no hint, still yellow.
    let app = loaded(false);
    let (line, cells) = header(&app);
    assert!(line.contains("unprivileged"), "{line}");
    assert!(!line.contains("press R"), "{line}");
    assert_eq!(color_of(&cells, &line, "unprivileged"), Some(theme::WARN));
}

#[test]
fn capital_r_asks_for_a_sudo_rescan_only_in_zwei_host() {
    let r = KeyEvent::new(KeyCode::Char('R'), KeyModifiers::SHIFT);
    assert_eq!(loaded(true).on_key(r), Action::SudoRescan);
    assert_eq!(loaded(false).on_key(r), Action::None);

    let mut scanning = loaded(true);
    scanning.start_scan();
    assert_eq!(scanning.on_key(r), Action::None);
    assert!(scanning.toast().is_some());
}

#[test]
fn a_link_in_a_writable_folder_is_refused_even_when_its_target_is_safe() {
    // The link's own folder is checked too: anyone who can write there could
    // repoint the link at another binary.
    let (d, exe) = tree();
    let open = d.path().join("open");
    fs::create_dir(&open).unwrap();
    chmod(&open, 0o777);
    let link = open.join("zwei-host");
    symlink(&exe, &link).unwrap();
    let err = check(&link, d.path(), my_uid()).unwrap_err();
    assert!(err.contains("open"), "{err}");
}

/// The Host Scanner and `sudo` run with an empty environment, so `LD_PRELOAD`,
/// `PATH` and the like from the user's shell never reach a root process.
#[test]
fn scanner_and_sudo_run_with_a_cleared_environment() {
    let src =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/host.rs")).unwrap();
    for func in ["pub fn run_scanner(", "pub fn sudo_validate("] {
        let body = src.split(func).nth(1).expect(func);
        let body = body.split("\npub fn ").next().unwrap();
        assert!(body.contains(".env_clear()"), "{func} must call env_clear");
    }
}

#[test]
fn footer_lists_shift_r_only_when_sudo_rescan_is_on() {
    let keys = |a: &App| a.key_hints().iter().map(|h| h.0).collect::<Vec<_>>();
    assert!(
        keys(&loaded(true)).contains(&"R"),
        "{:?}",
        keys(&loaded(true))
    );
    assert!(
        !keys(&loaded(false)).contains(&"R"),
        "{:?}",
        keys(&loaded(false))
    );
}
