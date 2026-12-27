//! The `zwei` command line, as a library so it can be tested.
//!
//! [`run`] takes the arguments after the program name and returns the exit
//! code: `0` ok, `1` `--fail-on` met, `2` bad arguments, `3` scan or file error.

#![forbid(unsafe_code)]

pub mod app;
pub mod ci;
pub mod cli;
pub mod context;
#[cfg_attr(windows, path = "host_windows.rs")]
pub mod host;
pub mod os;
pub mod paths;
pub mod scan;
pub mod text;
pub mod theme;
pub mod tui;
pub mod ui;

use std::io::{self, IsTerminal, Write};
use std::path::Path;

use zwei_core::Report;
use zwei_core::report::{markdown::to_markdown, sarif::to_sarif};
use zwei_core::{Area, Target};

use cli::{Command, Format, Mode, Parsed};
use scan::{Failure, HostScan};

pub const EXIT_OK: u8 = 0;
pub const EXIT_FAIL_ON: u8 = 1;
pub const EXIT_ARG: u8 = 2;
pub const EXIT_ERROR: u8 = 3;

/// Run `zwei` with `args` (without the program name); returns the exit code.
pub fn run(args: &[String]) -> u8 {
    run_on(args, &host::Machine::system())
}

/// [`run`] with another [`host::Machine`] for the Host part of `zwei` without
/// a subcommand; only tests need it.
pub fn run_on(args: &[String], machine: &host::Machine) -> u8 {
    let command = match cli::parse(args) {
        Ok(Parsed::Run(command)) => command,
        Ok(Parsed::Help) => {
            let more = if cfg!(windows) { os::WINDOWS_HELP } else { "" };
            return print_stdout(&format!("{}{more}", cli::HELP));
        }
        Ok(Parsed::Version) => {
            return print_stdout(&format!("zwei {}\n", env!("CARGO_PKG_VERSION")));
        }
        Err(err) => {
            eprintln!("{err}");
            return EXIT_ARG;
        }
    };

    if let Some(why) = os::unavailable(&command) {
        eprintln!("{why}");
        return EXIT_ARG;
    }

    let interactive =
        command.wants_tui() && io::stdout().is_terminal() && io::stdin().is_terminal();
    if interactive && let Some(code) = tui::run(&command, machine) {
        return code;
    }

    match run_text(&command, machine) {
        Ok(code) => code,
        Err(failure) => {
            eprintln!("{}", failure.message);
            failure.exit
        }
    }
}

fn run_text(command: &Command, machine: &host::Machine) -> Result<u8, Failure> {
    let mut incomplete = false;
    let mut report = if !command.paths.is_empty() {
        scan::join_paths(&command.paths, command.lang)?
    } else {
        match &command.mode {
            Mode::Report { file } => scan::read_report(file)?,
            Mode::Code { path } => scan::scan_code(
                path,
                command.lang,
                command.allow_root,
                command.rules.as_deref(),
            )?,
            Mode::CodingAgents => {
                scan::scan_coding_agents(command.lang, command.shell_history, command.allow_root)?
            }
            Mode::Host => scan::scan_host(command, io::stdin().is_terminal())?,
            Mode::Default => {
                let mut reports = Vec::new();
                if cfg!(unix) {
                    reports.push(scan::scan_coding_agents(
                        command.lang,
                        command.shell_history,
                        command.allow_root,
                    )?);
                }
                let here = Path::new(".");
                let mut context = crate::context::Context::default();
                if scan::in_git_repo(here) {
                    let (code, ctx) =
                        scan::scan_code_with(here, command.lang, command.allow_root, None)?;
                    context = ctx;
                    reports.push(code);
                }
                match default_host(command, machine) {
                    Ok(report) => reports.extend(report),
                    Err(why) => {
                        eprintln!("{why}");
                        incomplete = true;
                    }
                }
                let built = paths::build(&reports, &context, command.lang);
                let applied = paths::applied(&reports, &context);
                let mut merged = scan::merge(reports);
                merged.attack_paths = built;
                for line in applied {
                    if !merged.applied_context.contains(&line) {
                        merged.applied_context.push(line);
                    }
                }
                merged
            }
        }
    };

    if let Some(file) = &command.baseline {
        let baseline = scan::read_report(file)?;
        let hidden = ci::apply_baseline(&mut report, &baseline);
        eprintln!("baseline: {hidden} known Findings hidden");
    }

    let output = match command.format.unwrap_or(Format::Text) {
        Format::Text => text::render(&report, command.lang),
        Format::Json => serde_json::to_string_pretty(&report).map_err(|e| Failure {
            exit: EXIT_ERROR,
            message: format!("serialize report: {e}"),
        })?,
        Format::Md => to_markdown(&report, command.lang),
        Format::Sarif => to_sarif(&code_only(&report)),
    };

    match &command.output {
        Some(path) => std::fs::write(path, output).map_err(|e| Failure {
            exit: EXIT_ERROR,
            message: format!("write {}: {e}", path.display()),
        })?,
        None => {
            write_stdout(&(output + "\n")).map_err(|e| Failure {
                exit: EXIT_ERROR,
                message: format!("write stdout: {e}"),
            })?;
        }
    }

    // Before --fail-on: a scan without its Host part must not look finished.
    if incomplete {
        return Ok(EXIT_ERROR);
    }
    if let Some(threshold) = command.fail_on
        && ci::fails(&report, threshold)
    {
        return Ok(EXIT_FAIL_ON);
    }
    Ok(EXIT_OK)
}

/// Host for `zwei` without a subcommand: `None` when it is not part of the
/// scan, an error message when it should have been.
fn default_host(command: &Command, machine: &host::Machine) -> Result<Option<Report>, String> {
    match scan::default_host(command, machine) {
        HostScan::Out => Ok(None),
        HostScan::NotInstalled => {
            eprintln!("{}", scan::HOST_NOT_INSTALLED);
            Ok(None)
        }
        HostScan::Refused(why) => Err(why),
        HostScan::Ready(run) => host::run_scanner_with(machine.sudo, &run, &mut |_| {})
            .map(Some)
            .map_err(|m| scan::failed(Area::Host, &m)),
    }
}

/// The Code part of `report`: SARIF only holds Code Findings.
fn code_only(report: &Report) -> Report {
    let mut r = report.clone();
    r.findings.retain(|f| f.area == Area::Code);
    r.targets.retain(|t| matches!(t, Target::Codebase { .. }));
    r
}

/// Write to stdout; a closed pipe (`| head -1`) is not an error.
fn write_stdout(text: &str) -> io::Result<()> {
    let mut out = io::stdout().lock();
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        other => other,
    }
}

fn print_stdout(text: &str) -> u8 {
    match write_stdout(text) {
        Ok(()) => EXIT_OK,
        Err(_) => EXIT_ERROR,
    }
}
