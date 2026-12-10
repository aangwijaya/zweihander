//! `zwei coding-agents`: scans the home of the current user for Coding Agents.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use zwei_code::ScanError;
use zwei_code::secrets::escape_invisible;
use zwei_coding_agent::{ScanOpts, platform, scan_home};
use zwei_core::score::hardening_score;
use zwei_core::{Area, Finding, Lang, Report, Status};

use crate::{EXIT_ARG, EXIT_ERROR, EXIT_OK, Format, counts_line, exposure_name, severity_name};

struct Args {
    format: Format,
    output: Option<PathBuf>,
    lang: Lang,
    shell_history: bool,
    allow_root: bool,
}

/// Parses everything after `coding-agents`.
fn parse(rest: &[String]) -> Result<Args, String> {
    let mut args = Args {
        format: Format::Text,
        output: None,
        lang: Lang::En,
        shell_history: false,
        allow_root: false,
    };
    let mut i = 0;
    while i < rest.len() {
        let arg = rest[i].as_str();
        match arg {
            "--format" => {
                let value = rest.get(i + 1).ok_or("--format needs text or json")?;
                args.format = match value.as_str() {
                    "text" => Format::Text,
                    "json" => Format::Json,
                    other => return Err(format!("unknown --format `{other}`")),
                };
                i += 2;
            }
            "-o" => {
                let value = rest.get(i + 1).ok_or("-o needs a file path")?;
                args.output = Some(PathBuf::from(value));
                i += 2;
            }
            "--lang" => {
                let value = rest.get(i + 1).ok_or("--lang needs en or id")?;
                args.lang = match value.as_str() {
                    "en" => Lang::En,
                    "id" => Lang::Id,
                    other => return Err(format!("unknown --lang `{other}`")),
                };
                i += 2;
            }
            "--shell-history" => {
                args.shell_history = true;
                i += 1;
            }
            "--allow-root" => {
                args.allow_root = true;
                i += 1;
            }
            _ if arg.starts_with('-') => return Err(format!("unknown argument `{arg}`")),
            _ => return Err(format!("unexpected extra argument `{arg}`")),
        }
    }
    Ok(args)
}

pub fn run(rest: &[String]) -> u8 {
    let args = match parse(rest) {
        Ok(args) => args,
        Err(message) => {
            eprintln!("{message}");
            return EXIT_ARG;
        }
    };

    let euid = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|text| zwei_code::euid_from_status(&text));
    if let Err(err) = zwei_code::check_root(euid, args.allow_root) {
        eprintln!("{err}");
        return if matches!(err, ScanError::Root) {
            EXIT_ARG
        } else {
            EXIT_ERROR
        };
    }

    let home = match std::env::var_os("HOME").map(PathBuf::from) {
        Some(home) if home.is_absolute() => home,
        _ => {
            eprintln!("$HOME must be set to an absolute path");
            return EXIT_ERROR;
        }
    };
    let meta = match std::fs::metadata(&home) {
        Ok(meta) if meta.is_dir() => meta,
        _ => {
            eprintln!("$HOME {} is not a directory", home.display());
            return EXIT_ERROR;
        }
    };
    let user = home
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();

    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let platform = platform::platform_from(std::env::consts::OS, &release);
    let container = Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists();

    let opts = ScanOpts {
        user: Some(user.clone()),
        platform: platform.to_string(),
        container,
        lang: args.lang,
        shell_history: args.shell_history,
    };
    let report = scan_home(&home, meta.uid(), &opts, &mut |_| {});

    let output = match args.format {
        Format::Text => render_text(&report, &user, platform, args.lang),
        Format::Json => match serde_json::to_string_pretty(&report) {
            Ok(json) => json,
            Err(err) => {
                eprintln!("serialize report: {err}");
                return EXIT_ERROR;
            }
        },
    };

    match &args.output {
        Some(path) => {
            if let Err(err) = std::fs::write(path, output) {
                eprintln!("write {}: {err}", path.display());
                return EXIT_ERROR;
            }
        }
        None => println!("{output}"),
    }
    EXIT_OK
}

/// Title, failed Findings (highest Severity first), `info` and `skipped`
/// lines, the Hardening Score, then the same counts as `zwei code`.
fn render_text(report: &Report, user: &str, platform: &str, lang: Lang) -> String {
    let (title, score_label) = match lang {
        Lang::En => ("Coding Agents of", "Hardening Score"),
        Lang::Id => ("Coding Agent milik", "Skor Hardening"),
    };
    let mut lines = vec![format!("{title} {user} ({platform})")];

    let mut failed: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.status == Status::Fail)
        .collect();
    failed.sort_by_key(|f| std::cmp::Reverse(f.severity));
    for f in failed {
        lines.push(format!(
            "{} {} {} {} {}",
            severity_name(f.severity),
            exposure_name(f.exposure),
            f.rule_id,
            f.title,
            evidence(f),
        ));
    }
    for f in &report.findings {
        let label = match f.status {
            Status::Info => "info",
            Status::Skipped => "skipped",
            _ => continue,
        };
        lines.push(format!("{label} {} {}", f.rule_id, evidence(f)));
    }

    let score = hardening_score(&report.findings, Area::CodingAgents)
        .map_or_else(|| "-".to_string(), |s| s.to_string());
    lines.push(format!("{score_label}: {score}"));
    lines.push(counts_line(&report.findings));
    lines.join("\n") + "\n"
}

/// The evidence on one line. Server and event names come from config files, so
/// control characters in them are escaped before they reach the terminal.
fn evidence(f: &Finding) -> String {
    escape_invisible(&f.evidence.join("; "))
}
