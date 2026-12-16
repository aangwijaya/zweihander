//! The `zwei-host` command line, parsed by hand (no `clap`).
//!
//! ```text
//! zwei-host scan [--format text|json|jsonl] [--only LIST] [-o FILE]
//! zwei-host list
//! zwei-host --version | --help
//! ```
//!
//! stdout carries data only; diagnostics go to stderr. Exit codes: 0 success,
//! 2 bad arguments, 3 cannot open or write the output. A broken pipe ends the
//! output quietly with exit 0.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use zwei_core::score::hardening_score;
use zwei_core::text::escape_invisible;
use zwei_core::{Area, Finding, Report, ScanEvent, Status, Target, counts};

use crate::ctx::Ctx;
use crate::engine::{self, Rule};
use crate::rules::GROUPS;

/// Success.
pub const EXIT_OK: i32 = 0;
/// Bad arguments.
pub const EXIT_USAGE: i32 = 2;
/// The output could not be opened or written.
pub const EXIT_WRITE: i32 = 3;

const USAGE: &str = "\
zwei-host: Zweihander Host Scanner (read-only, no network)

Usage:
  zwei-host scan [--format text|json|jsonl] [--only LIST] [-o FILE]
  zwei-host list
  zwei-host --version | --help

  --format   text (default), json (one Report) or jsonl (one ScanEvent per line)
  --only     comma-separated groups: accounts,ssh,fs,network,kernel,firewall,deploy
  -o FILE    write to FILE (mode 0600) instead of stdout; a symlink at FILE
             is replaced, never followed

Run with sudo for the Rules that need root; without root they are skipped.
";

/// Where the CLI writes, and what the terminal supports.
pub struct Io<'a> {
    pub stdout: &'a mut dyn Write,
    pub stderr: &'a mut dyn Write,
    /// stdout is a TTY: ANSI colours in `text` output.
    pub color: bool,
    /// stderr is a TTY: progress is redrawn on one line.
    pub stderr_tty: bool,
}

/// Output format of `scan`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Text,
    Json,
    Jsonl,
}

/// A parsed command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Scan {
        format: Format,
        only: Vec<String>,
        output: Option<PathBuf>,
    },
    List,
    Version,
    Help,
}

/// Parse the arguments (without the program name).
pub fn parse(args: &[String]) -> Result<Command, String> {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        return Ok(Command::Help);
    }
    let Some((first, rest)) = args.split_first() else {
        return Err("missing command".into());
    };
    match first.as_str() {
        "--version" | "-V" if rest.is_empty() => Ok(Command::Version),
        "list" => match rest.first() {
            None => Ok(Command::List),
            Some(a) => Err(format!("unexpected argument to list: {a}")),
        },
        "scan" => parse_scan(rest),
        other => Err(format!("unknown command or option: {other}")),
    }
}

fn parse_scan(args: &[String]) -> Result<Command, String> {
    let mut format = Format::Text;
    let mut only = Vec::new();
    let mut output = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f, Some(v.to_string())),
            _ => (arg.as_str(), None),
        };
        let mut value = |name: &str| {
            inline
                .clone()
                .or_else(|| it.next().cloned())
                .ok_or_else(|| format!("{name} needs a value"))
        };
        match flag {
            "--format" => {
                format = match value("--format")?.as_str() {
                    "text" => Format::Text,
                    "json" => Format::Json,
                    "jsonl" => Format::Jsonl,
                    f => return Err(format!("unknown format: {f} (text, json or jsonl)")),
                }
            }
            "--only" => {
                only.clear();
                for g in value("--only")?.split(',').map(str::trim) {
                    if !GROUPS.contains(&g) {
                        return Err(format!(
                            "unknown group in --only: {g:?} (one of {})",
                            GROUPS.join(",")
                        ));
                    }
                    if !only.iter().any(|o| o == g) {
                        only.push(g.to_string());
                    }
                }
            }
            "-o" | "--output" => {
                let v = value(flag)?;
                if v.is_empty() {
                    return Err(format!("{flag} needs a file name"));
                }
                output = Some(PathBuf::from(v));
            }
            other => return Err(format!("unknown option for scan: {other}")),
        }
    }
    Ok(Command::Scan {
        format,
        only,
        output,
    })
}

/// Run the CLI with `args` (without the program name) and return the exit code.
pub fn run(args: &[String], ctx: &Ctx<'_>, rules: &[Rule], io: &mut Io<'_>) -> i32 {
    let cmd = match parse(args) {
        Ok(c) => c,
        Err(msg) => {
            let _ = writeln!(io.stderr, "zwei-host: {msg}\n\n{USAGE}");
            return EXIT_USAGE;
        }
    };
    match cmd {
        Command::Help => finish(io.stdout.write_all(USAGE.as_bytes()), io.stderr),
        Command::Version => finish(
            writeln!(io.stdout, "zwei-host {}", env!("CARGO_PKG_VERSION")),
            io.stderr,
        ),
        Command::List => {
            let r = (|| {
                for r in rules {
                    writeln!(
                        io.stdout,
                        "{}\t{}\t{}",
                        r.def.id,
                        r.def.group(),
                        r.def.text(ctx, r.def.title)
                    )?;
                }
                io.stdout.flush()
            })();
            finish(r, io.stderr)
        }
        Command::Scan {
            format,
            only,
            output,
        } => scan(ctx, &engine::select(rules, &only), format, output, io),
    }
}

/// Map a write result to an exit code: a broken pipe is a quiet success.
fn finish(r: io::Result<()>, stderr: &mut dyn Write) -> i32 {
    match r {
        Ok(()) => EXIT_OK,
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => EXIT_OK,
        Err(e) => {
            let _ = writeln!(stderr, "zwei-host: cannot write output: {e}");
            EXIT_WRITE
        }
    }
}

/// The `-o` file, written in full to a new temporary file next to it and then
/// renamed into place. `create_new` never follows a symlink and `rename`
/// replaces a symlink at the destination instead of writing through it, so a
/// planted link cannot make root overwrite another file.
struct OutFile {
    tmp: PathBuf,
    dest: PathBuf,
    w: BufWriter<File>,
}

impl OutFile {
    fn create(dest: &Path) -> io::Result<OutFile> {
        let name = dest.file_name().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "the output is not a file name")
        })?;
        let dir = dest
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let tmp = dir.join(format!(
            ".{}.zwei-host-{}.tmp",
            name.to_string_lossy(),
            std::process::id()
        ));
        let f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        Ok(OutFile {
            tmp,
            dest: dest.to_path_buf(),
            w: BufWriter::new(f),
        })
    }

    /// Flush and move the finished file into place.
    fn commit(self) -> io::Result<()> {
        let OutFile { tmp, dest, w } = self;
        let done = w
            .into_inner()
            .map_err(|e| e.into_error())
            .and_then(|f| f.sync_all())
            .and_then(|()| fs::rename(&tmp, &dest));
        if done.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        done
    }

    /// Drop the unfinished file.
    fn abort(self) {
        let OutFile { tmp, w, .. } = self;
        drop(w);
        let _ = fs::remove_file(&tmp);
    }
}

fn scan(
    ctx: &Ctx<'_>,
    rules: &[Rule],
    format: Format,
    output: Option<PathBuf>,
    io: &mut Io<'_>,
) -> i32 {
    let mut file = match &output {
        Some(path) => match OutFile::create(path) {
            Ok(f) => Some(f),
            Err(e) => {
                let _ = writeln!(io.stderr, "zwei-host: cannot open {}: {e}", path.display());
                return EXIT_WRITE;
            }
        },
        None => None,
    };
    let color = io.color && output.is_none();
    let out: &mut dyn Write = match file.as_mut() {
        Some(f) => &mut f.w,
        None => &mut *io.stdout,
    };
    let stderr = &mut *io.stderr;
    let r = match format {
        Format::Jsonl => engine::scan(ctx, rules, |ev| {
            serde_json::to_writer(&mut *out, ev)?;
            out.write_all(b"\n")?;
            out.flush()
        })
        .map(|_| ()),
        Format::Json => engine::scan(ctx, rules, |_| Ok(())).and_then(|report| {
            serde_json::to_writer_pretty(&mut *out, &report)?;
            out.write_all(b"\n")?;
            out.flush()
        }),
        Format::Text => {
            let tty = io.stderr_tty;
            let mut total = 0;
            let report = engine::scan(ctx, rules, |ev| {
                // Progress is best effort: a closed stderr never stops the scan.
                match ev {
                    ScanEvent::Started { total_rules, .. } => total = *total_rules,
                    ScanEvent::Progress {
                        index, rule_name, ..
                    } => {
                        let _ = if tty {
                            write!(stderr, "\r[{index}/{total}] {rule_name}\x1b[K")
                        } else {
                            writeln!(stderr, "[{index}/{total}] {rule_name}")
                        };
                    }
                    ScanEvent::Finished { .. } if tty => {
                        let _ = write!(stderr, "\r\x1b[K");
                    }
                    _ => {}
                }
                Ok(())
            });
            report.and_then(|report| {
                write_text(&mut *out, &report, color)?;
                out.flush()
            })
        }
    };
    let r = match file {
        Some(f) => match r {
            Ok(()) => f.commit(),
            Err(e) => {
                f.abort();
                Err(e)
            }
        },
        None => r,
    };
    finish(r, stderr)
}

fn paint(color: bool, code: &str, s: &str) -> String {
    if color {
        format!("\x1b[{code}m{s}\x1b[0m")
    } else {
        s.to_string()
    }
}

fn status_label(color: bool, s: Status) -> String {
    let (text, code) = match s {
        Status::Pass => ("PASS ", "32"),
        Status::Fail => ("FAIL ", "1;31"),
        Status::Info => ("INFO ", "36"),
        Status::Skipped => ("SKIP ", "33"),
        Status::Error => ("ERROR", "35"),
    };
    paint(color, code, text)
}

fn group_of(f: &Finding) -> &str {
    f.rule_id.split('.').next().unwrap_or(&f.rule_id)
}

/// The human summary: host, Findings per group, counts and Hardening Score.
fn write_text(out: &mut dyn Write, report: &Report, color: bool) -> io::Result<()> {
    for t in &report.targets {
        if let Target::Host(h) = t {
            writeln!(
                out,
                "{} {} | {} | kernel {}",
                paint(color, "1", "Host"),
                escape_invisible(&h.hostname),
                escape_invisible(&h.os),
                escape_invisible(&h.kernel)
            )?;
            if h.euid != 0 {
                writeln!(
                    out,
                    "Not running as root: Rules that need root are skipped (run with sudo)."
                )?;
            }
        }
    }
    for group in GROUPS {
        let in_group: Vec<&Finding> = report
            .findings
            .iter()
            .filter(|f| group_of(f) == group)
            .collect();
        if in_group.is_empty() {
            continue;
        }
        writeln!(out, "\n{}", paint(color, "1", group))?;
        for f in in_group {
            writeln!(
                out,
                "  {} {:<8} {} ({})",
                status_label(color, f.status),
                format!("{:?}", f.severity).to_lowercase(),
                escape_invisible(&f.title),
                f.rule_id
            )?;
            for e in &f.evidence {
                writeln!(out, "         {}", escape_invisible(e))?;
            }
        }
    }
    let c = counts(&report.findings).status;
    writeln!(
        out,
        "\n{} pass, {} fail, {} info, {} skipped, {} error",
        c.pass, c.fail, c.info, c.skipped, c.error
    )?;
    match hardening_score(&report.findings, Area::Host) {
        Some(s) => writeln!(out, "Hardening Score: {s}/100"),
        None => writeln!(out, "Hardening Score: n/a"),
    }
}
