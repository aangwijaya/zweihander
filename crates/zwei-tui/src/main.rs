//! Entry point for the `zwei` CLI.
//!
//! `zwei code <PATH>` runs [`zwei_code::scan_codebase`], applies `[context]`
//! from `zwei.toml`, and prints `text` or `json`. `zwei coding-agents` scans
//! the user's home (see [`coding_agents`]). `--version` works too. The TUI and
//! every other subcommand arrive in M5, so anything else exits with code 2,
//! matching the CLI section of `docs/SPEC.md`.

#![forbid(unsafe_code)]

mod coding_agents;
mod context;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use zwei_code::rules::{Lang, Rule, load_rules};
use zwei_code::{ScanError, ScanOpts, scan_codebase};
use zwei_core::{Exposure, Finding, Report, Severity, Status, Target, counts};

pub(crate) const EXIT_OK: u8 = 0;
pub(crate) const EXIT_ARG: u8 = 2;
pub(crate) const EXIT_ERROR: u8 = 3;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    ExitCode::from(run(&args))
}

fn run(args: &[String]) -> u8 {
    if args.len() == 1 && args[0] == "--version" {
        println!("zwei {}", env!("CARGO_PKG_VERSION"));
        return EXIT_OK;
    }

    if args.first().map(String::as_str) == Some("coding-agents") {
        return coding_agents::run(&args[1..]);
    }

    let code = match parse_code(args) {
        Ok(code) => code,
        Err(message) => {
            eprintln!("{message}");
            return EXIT_ARG;
        }
    };

    let context = match context::load(&code.path) {
        Ok(context) => context,
        Err(err) => {
            let exit = match &err {
                context::ContextError::InvalidVisibility(_) => EXIT_ARG,
                _ => EXIT_ERROR,
            };
            eprintln!("{err}");
            return exit;
        }
    };

    let extra_rules = match load_extra_rules(code.rules.as_deref()) {
        Ok(rules) => rules,
        Err(message) => {
            eprintln!("{message}");
            return EXIT_ERROR;
        }
    };

    let opts = ScanOpts {
        allow_root: code.allow_root,
        lang: code.lang,
        extra_rules,
        ..ScanOpts::default()
    };

    let mut report = match scan_codebase(&code.path, &opts, &mut |_| {}) {
        Ok(report) => report,
        Err(err) => {
            let exit = if matches!(&err, ScanError::Root) {
                EXIT_ARG
            } else {
                EXIT_ERROR
            };
            eprintln!("{err}");
            return exit;
        }
    };

    context::apply(&mut report, context);

    let output = match code.format {
        Format::Text => render_text(&report),
        Format::Json => match serde_json::to_string_pretty(&report) {
            Ok(json) => json,
            Err(err) => {
                eprintln!("serialize report: {err}");
                return EXIT_ERROR;
            }
        },
    };

    match &code.output {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Format {
    Text,
    Json,
}

struct CodeArgs {
    path: PathBuf,
    format: Format,
    output: Option<PathBuf>,
    rules: Option<PathBuf>,
    allow_root: bool,
    lang: Lang,
}

/// Parses `code <PATH> [--format text|json] [-o FILE] [--rules FILE]
/// [--allow-root] [--lang en|id]`. Any other command or argument is an error.
fn parse_code(args: &[String]) -> Result<CodeArgs, String> {
    if args.first().map(String::as_str) != Some("code") {
        return Err("belum diimplementasikan".to_string());
    }

    let mut path = None;
    let mut format = Format::Text;
    let mut output = None;
    let mut rules = None;
    let mut allow_root = false;
    let mut lang = Lang::En;

    let rest = &args[1..];
    let mut i = 0;
    while i < rest.len() {
        let arg = rest[i].as_str();
        match arg {
            "--format" => {
                let value = rest.get(i + 1).ok_or("--format needs text or json")?;
                format = match value.as_str() {
                    "text" => Format::Text,
                    "json" => Format::Json,
                    other => return Err(format!("unknown --format `{other}`")),
                };
                i += 2;
            }
            "-o" => {
                let value = rest.get(i + 1).ok_or("-o needs a file path")?;
                output = Some(PathBuf::from(value));
                i += 2;
            }
            "--rules" => {
                let value = rest.get(i + 1).ok_or("--rules needs a file path")?;
                rules = Some(PathBuf::from(value));
                i += 2;
            }
            "--allow-root" => {
                allow_root = true;
                i += 1;
            }
            "--lang" => {
                let value = rest.get(i + 1).ok_or("--lang needs en or id")?;
                lang = match value.as_str() {
                    "en" => Lang::En,
                    "id" => Lang::Id,
                    other => return Err(format!("unknown --lang `{other}`")),
                };
                i += 2;
            }
            _ if arg.starts_with('-') => return Err(format!("unknown argument `{arg}`")),
            _ => {
                if path.is_some() {
                    return Err(format!("unexpected extra argument `{arg}`"));
                }
                path = Some(PathBuf::from(arg));
                i += 1;
            }
        }
    }

    let path = path.ok_or("zwei code needs a PATH")?;
    Ok(CodeArgs {
        path,
        format,
        output,
        rules,
        allow_root,
        lang,
    })
}

/// Reads `--rules FILE` and loads its Rules. No `--rules` means no extra Rules.
fn load_extra_rules(path: Option<&Path>) -> Result<Vec<Rule>, String> {
    let Some(path) = path else {
        return Ok(Vec::new());
    };
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("--rules {}: {e}", path.display()))?;
    load_rules(&text, &path.display().to_string())
        .map_err(|e| format!("--rules {}: {e}", path.display()))
}

/// The `text` format: a title line, one line per failed Finding, then a
/// summary of [`counts`], the number of suppressions, and any applied context.
fn render_text(report: &Report) -> String {
    let mut lines = Vec::new();

    let (path, files) = match report.targets.first() {
        Some(Target::Codebase {
            path,
            files_scanned,
            ..
        }) => (path.clone(), *files_scanned),
        _ => (String::new(), 0),
    };
    lines.push(format!("{path} ({files} files)"));

    for finding in &report.findings {
        if finding.status != Status::Fail {
            continue;
        }
        let place = match &finding.location {
            Some(location) => format!("{}:{}", location.file, location.line),
            None => String::from("-"),
        };
        let evidence = finding.evidence.join(" ");
        lines.push(format!(
            "{} {} {} {} {}",
            severity_name(finding.severity),
            exposure_name(finding.exposure),
            finding.rule_id,
            place,
            evidence,
        ));
    }

    lines.push(counts_line(&report.findings));
    lines.push(format!("suppressed: {}", report.suppressed.len()));
    for applied in &report.applied_context {
        lines.push(format!("applied context: {applied}"));
    }

    lines.join("\n") + "\n"
}

/// The `fail: N (critical …)` summary line shared by `zwei code` and
/// `zwei coding-agents`.
pub(crate) fn counts_line(findings: &[Finding]) -> String {
    let counts = counts(findings);
    format!(
        "fail: {} (critical {}, high {}, medium {}, low {}, info {})",
        counts.status.fail,
        counts.failed.critical,
        counts.failed.high,
        counts.failed.medium,
        counts.failed.low,
        counts.failed.info,
    )
}

pub(crate) fn severity_name(severity: Severity) -> &'static str {
    match severity {
        Severity::Info => "info",
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

pub(crate) fn exposure_name(exposure: Exposure) -> &'static str {
    match exposure {
        Exposure::Internet => "internet",
        Exposure::Repo => "repo",
        Exposure::Content => "content",
        Exposure::Network => "network",
        Exposure::Local => "local",
    }
}
