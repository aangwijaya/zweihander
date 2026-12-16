//! M7.1 acceptance: the `zwei-host` CLI.

mod common;

use std::io::{self, BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use common::{fixture, my_uid, temp_dir};
use zwei_core::{Report, ScanEvent, Status, Target};
use zwei_host::cli::{self, Io};
use zwei_host::runner::CannedRunner;
use zwei_host::{Ctx, rules};

fn bin() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_zwei-host"));
    c.env_clear();
    c
}

fn run(args: &[&str]) -> (i32, String, String) {
    let out = bin().args(args).output().expect("run zwei-host");
    (
        out.status.code().expect("exit code"),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Run the CLI through the library on a fixture root.
fn run_lib(args: &[&str], root: &str) -> (i32, String, String) {
    let runner = CannedRunner::new();
    let ctx = Ctx::for_test(fixture(root), my_uid(), &runner);
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = cli::run(
        &args,
        &ctx,
        &rules::all(),
        &mut Io {
            stdout: &mut out,
            stderr: &mut err,
            color: false,
            stderr_tty: false,
        },
    );
    (
        code,
        String::from_utf8_lossy(&out).into_owned(),
        String::from_utf8_lossy(&err).into_owned(),
    )
}

#[test]
fn list_prints_the_rule_ids() {
    let (code, out, _) = run(&["list"]);
    assert_eq!(code, 0);
    for r in rules::all() {
        assert!(out.contains(r.def.id), "{out}");
    }
    assert!(out.contains("accounts.uid0"));
}

#[test]
fn version_and_help_exit_0() {
    let (code, out, _) = run(&["--version"]);
    assert_eq!(code, 0);
    assert!(out.starts_with("zwei-host "), "{out}");
    assert!(out.contains(env!("CARGO_PKG_VERSION")));
    let (code, out, _) = run(&["--help"]);
    assert_eq!(code, 0);
    assert!(out.contains("scan"), "{out}");
    assert!(out.contains("list"), "{out}");
}

#[test]
fn bad_arguments_exit_2() {
    for args in [
        &[][..],
        &["bogus"][..],
        &["scan", "--format"][..],
        &["scan", "--format", "xml"][..],
        &["scan", "--only", "nope"][..],
        &["scan", "--only"][..],
        &["scan", "-o"][..],
        &["scan", "--root", "/tmp"][..],
        &["scan", "extra"][..],
        &["list", "extra"][..],
    ] {
        let (code, out, err) = run(args);
        assert_eq!(code, 2, "{args:?}: {out} {err}");
        assert!(
            out.is_empty(),
            "{args:?}: stdout must stay data only: {out}"
        );
        assert!(!err.is_empty(), "{args:?}: expected a message on stderr");
    }
}

#[test]
fn unwritable_output_exits_3() {
    let dir = temp_dir("cli-unwritable");
    let target = dir.join("missing-dir/report.json");
    let (code, out, err) = run(&["scan", "--format", "json", "-o", target.to_str().unwrap()]);
    assert_eq!(code, 3, "{out} {err}");
    assert!(!err.contains("panicked"), "{err}");
}

#[test]
fn jsonl_into_head_1_exits_0_without_panic() {
    let mut child = bin()
        .args(["scan", "--format", "jsonl"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let mut first = String::new();
    {
        let stdout = child.stdout.take().unwrap();
        BufReader::new(stdout).read_line(&mut first).unwrap();
        // stdout is dropped here, like `head -1` exiting.
    }
    let out = child.wait_with_output().expect("wait");
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{err}");
    assert!(!err.contains("panicked"), "{err}");
    let ev: ScanEvent = serde_json::from_str(first.trim()).expect("first line is a ScanEvent");
    assert!(matches!(ev, ScanEvent::Started { .. }), "{first}");
}

/// A writer that accepts one line and then reports a broken pipe.
struct OneLine {
    buf: Vec<u8>,
}

impl Write for OneLine {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.buf.contains(&b'\n') {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn broken_pipe_ends_output_quietly() {
    let runner = CannedRunner::new();
    let ctx = Ctx::for_test(fixture("uid0_pass"), my_uid(), &runner);
    for format in ["jsonl", "json", "text"] {
        let args: Vec<String> = ["scan", "--format", format]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let mut out = OneLine { buf: Vec::new() };
        let mut err = Vec::new();
        let code = cli::run(
            &args,
            &ctx,
            &rules::all(),
            &mut Io {
                stdout: &mut out,
                stderr: &mut err,
                color: false,
                stderr_tty: false,
            },
        );
        assert_eq!(code, 0, "{format}");
        let err = String::from_utf8_lossy(&err);
        assert!(
            !err.to_lowercase().contains("broken pipe"),
            "{format}: {err}"
        );
    }
}

#[test]
fn jsonl_writes_one_scan_event_per_line() {
    let (code, out, _) = run_lib(&["scan", "--format", "jsonl"], "uid0_fail");
    assert_eq!(code, 0);
    let events: Vec<ScanEvent> = out
        .lines()
        .map(|l| serde_json::from_str(l).expect("ScanEvent line"))
        .collect();
    assert!(matches!(events.first(), Some(ScanEvent::Started { .. })));
    assert!(matches!(events.last(), Some(ScanEvent::Finished { .. })));
    assert!(events.iter().any(|e| matches!(
        e,
        ScanEvent::Finding { finding } if finding.rule_id == "accounts.uid0" && finding.status == Status::Fail
    )));
}

#[test]
fn json_writes_one_report_to_a_file() {
    let dir = temp_dir("cli-json");
    let path = dir.join("report.json");
    let (code, out, err) = run_lib(
        &["scan", "--format", "json", "-o", path.to_str().unwrap()],
        "uid0_fail",
    );
    assert_eq!(code, 0, "{err}");
    assert!(out.is_empty(), "with -o, stdout stays empty: {out}");
    let report: Report =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).expect("Report");
    assert!(matches!(report.targets.as_slice(), [Target::Host(_)]));
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "accounts.uid0" && f.status == Status::Fail)
    );
}

#[test]
fn only_filters_rules() {
    let (code, out, _) = run_lib(
        &["scan", "--format", "jsonl", "--only", "ssh,kernel"],
        "uid0_fail",
    );
    assert_eq!(code, 0);
    assert!(!out.contains("accounts.uid0"), "{out}");

    let (code, out, _) = run_lib(
        &["scan", "--format", "jsonl", "--only", "accounts"],
        "uid0_fail",
    );
    assert_eq!(code, 0);
    assert!(out.contains("accounts.uid0"), "{out}");
}

#[test]
fn text_shows_findings_without_ansi_off_tty_and_progress_on_stderr() {
    let (code, out, err) = run_lib(&["scan"], "uid0_fail");
    assert_eq!(code, 0);
    assert!(
        out.contains("accounts.uid0") || out.contains("UID 0"),
        "{out}"
    );
    assert!(!out.contains('\u{1b}'), "no ANSI off a TTY: {out:?}");
    assert!(err.contains("[1/"), "progress on stderr: {err}");
}

/// Run the library CLI with `-o` on the `uid0_fail` fixture.
fn scan_to(path: &std::path::Path) -> (i32, String) {
    let (code, _, err) = run_lib(
        &["scan", "--format", "json", "-o", path.to_str().unwrap()],
        "uid0_fail",
    );
    (code, err)
}

#[test]
fn output_never_writes_through_a_symlink() {
    use std::os::unix::fs::PermissionsExt;
    let dir = temp_dir("cli-symlink");
    let victim = dir.join("victim");
    std::fs::write(&victim, "FAKE-victim-content").unwrap();
    let link = dir.join("report.json");
    std::os::unix::fs::symlink(&victim, &link).unwrap();

    let (code, err) = scan_to(&link);
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        std::fs::read_to_string(&victim).unwrap(),
        "FAKE-victim-content",
        "the symlink target must not be touched"
    );
    let meta = std::fs::symlink_metadata(&link).unwrap();
    assert!(
        meta.file_type().is_file(),
        "the link is replaced by the report"
    );
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    let _: Report = serde_json::from_str(&std::fs::read_to_string(&link).unwrap()).expect("Report");
    let left: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned()))
        .filter(|n| n.ends_with(".tmp"))
        .collect();
    assert!(left.is_empty(), "temporary files left: {left:?}");
}

#[test]
fn output_replaces_an_existing_file() {
    let dir = temp_dir("cli-replace");
    let path = dir.join("report.json");
    std::fs::write(&path, "old content").unwrap();
    let (code, err) = scan_to(&path);
    assert_eq!(code, 0, "{err}");
    let _: Report = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).expect("Report");
}

#[test]
fn output_to_a_directory_exits_3_and_leaves_no_temp_file() {
    let dir = temp_dir("cli-dir");
    let target = dir.join("is-a-dir");
    std::fs::create_dir(&target).unwrap();
    let (code, _) = scan_to(&target);
    assert_eq!(code, 3);
    let left: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned()))
        .filter(|n| n.ends_with(".tmp"))
        .collect();
    assert!(left.is_empty(), "temporary files left: {left:?}");
}
