//! Argument parser for `zwei`: one [`Command`] for every mode.

use std::fmt;
use std::path::PathBuf;

use zwei_core::{Lang, Severity};

/// Output format (`--format`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Text,
    Json,
    Md,
    Sarif,
}

/// What `zwei` was asked to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    /// No subcommand: Coding Agents, plus Code when the folder is in a git repo.
    Default,
    /// `zwei code <PATH>`.
    Code { path: PathBuf },
    /// `zwei coding-agents`.
    CodingAgents,
    /// `zwei --report FILE`: show a saved Report, no scan.
    Report { file: PathBuf },
}

/// A parsed command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    pub mode: Mode,
    pub format: Option<Format>,
    pub output: Option<PathBuf>,
    pub fail_on: Option<Severity>,
    pub baseline: Option<PathBuf>,
    pub lang: Lang,
    pub no_mouse: bool,
    pub allow_root: bool,
    /// `zwei code` only.
    pub rules: Option<PathBuf>,
    /// `zwei coding-agents` and `zwei` without subcommand.
    pub shell_history: bool,
}

impl Command {
    /// True when no option asks for machine output (`--format`, `-o`,
    /// `--fail-on`, `--baseline`). The caller also checks for a terminal.
    pub fn wants_tui(&self) -> bool {
        self.format.is_none()
            && self.output.is_none()
            && self.fail_on.is_none()
            && self.baseline.is_none()
    }
}

/// Result of a successful parse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parsed {
    Run(Command),
    Help,
    Version,
}

/// A bad command line (exit code 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliError(pub String);

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CliError {}

fn err<T>(message: impl Into<String>) -> Result<T, CliError> {
    Err(CliError(message.into()))
}

/// Text of `--help`.
pub const HELP: &str = "\
zwei: security scanner for code, Coding Agents and hosts

USAGE:
    zwei [OPTIONS]                     scan Coding Agents (and Code in a git repo)
    zwei code <PATH> [OPTIONS]         scan a codebase
    zwei coding-agents [OPTIONS]       scan Coding Agents of this user
    zwei --report FILE [OPTIONS]       show a saved JSON report

OPTIONS:
    --format text|json|md|sarif        output format (sarif: Code only)
    -o FILE                            write the report to FILE
    --fail-on <severity>               exit 1 at or above critical|high|medium|low|info
    --baseline FILE                    ignore Findings present in this report
    --lang en|id                       report language (default en)
    --no-mouse                         do not capture the mouse in the TUI
    --allow-root                       allow running as root
    --rules FILE                       extra Rules (zwei code only)
    --shell-history                    also scan shell history (not for zwei code)
    -h, --help                         print this help
    -V, --version                      print the version

EXIT CODES: 0 ok, 1 --fail-on met, 2 bad arguments, 3 scan or file error
";

const UNAVAILABLE_COMMANDS: [&str; 4] = ["host", "web", "paths", "attack"];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Default,
    Code,
    CodingAgents,
}

fn set_once<T>(slot: &mut Option<T>, name: &str, value: T) -> Result<(), CliError> {
    if slot.is_some() {
        return err(format!("{name} given more than once"));
    }
    *slot = Some(value);
    Ok(())
}

fn parse_severity(value: &str) -> Result<Severity, CliError> {
    match value {
        "critical" => Ok(Severity::Critical),
        "high" => Ok(Severity::High),
        "medium" => Ok(Severity::Medium),
        "low" => Ok(Severity::Low),
        "info" => Ok(Severity::Info),
        other => err(format!("unknown --fail-on `{other}`")),
    }
}

/// Parse the arguments after the program name.
pub fn parse(args: &[String]) -> Result<Parsed, CliError> {
    let mut rest = args;
    let mut kind = Kind::Default;
    if let Some(first) = rest.first().map(String::as_str)
        && !first.starts_with('-')
    {
        kind = match first {
            "code" => Kind::Code,
            "coding-agents" => Kind::CodingAgents,
            c if UNAVAILABLE_COMMANDS.contains(&c) => {
                return err(format!("`zwei {c}` is not available yet"));
            }
            other => return err(format!("unknown command `{other}`")),
        };
        rest = &rest[1..];
    }

    let mut path: Option<PathBuf> = None;
    let mut report: Option<PathBuf> = None;
    let mut format = None;
    let mut output = None;
    let mut fail_on = None;
    let mut baseline = None;
    let mut lang = None;
    let mut rules = None;
    let mut no_mouse = false;
    let mut allow_root = false;
    let mut shell_history = false;

    let mut i = 0;
    while i < rest.len() {
        let arg = rest[i].as_str();
        let mut value = |name: &str, what: &str| -> Result<String, CliError> {
            i += 1;
            match rest.get(i) {
                Some(v) => Ok(v.clone()),
                None => err(format!("{name} needs {what}")),
            }
        };
        match arg {
            "-h" | "--help" => return Ok(Parsed::Help),
            "-V" | "--version" => return Ok(Parsed::Version),
            "--format" => {
                let v = value("--format", "text, json, md or sarif")?;
                let f = match v.as_str() {
                    "text" => Format::Text,
                    "json" => Format::Json,
                    "md" => Format::Md,
                    "sarif" => Format::Sarif,
                    "html" => return err("--format html is not available yet"),
                    other => return err(format!("unknown --format `{other}`")),
                };
                set_once(&mut format, "--format", f)?;
            }
            "-o" => {
                let v = value("-o", "a file path")?;
                set_once(&mut output, "-o", PathBuf::from(v))?;
            }
            "--fail-on" => {
                let v = value("--fail-on", "a severity")?;
                set_once(&mut fail_on, "--fail-on", parse_severity(&v)?)?;
            }
            "--baseline" => {
                let v = value("--baseline", "a file path")?;
                set_once(&mut baseline, "--baseline", PathBuf::from(v))?;
            }
            "--lang" => {
                let v = value("--lang", "en or id")?;
                let l = match v.as_str() {
                    "en" => Lang::En,
                    "id" => Lang::Id,
                    other => return err(format!("unknown --lang `{other}`")),
                };
                set_once(&mut lang, "--lang", l)?;
            }
            "--rules" => {
                let v = value("--rules", "a file path")?;
                set_once(&mut rules, "--rules", PathBuf::from(v))?;
            }
            "--report" => {
                let v = value("--report", "a file path")?;
                set_once(&mut report, "--report", PathBuf::from(v))?;
            }
            "--no-mouse" => no_mouse = true,
            "--allow-root" => allow_root = true,
            "--shell-history" => shell_history = true,
            "--history" | "--online" => {
                return err(format!("{arg} is not available yet"));
            }
            _ if arg.starts_with('-') => return err(format!("unknown argument `{arg}`")),
            _ => {
                if kind != Kind::Code {
                    return err(format!("unexpected argument `{arg}`"));
                }
                set_once(&mut path, "PATH", PathBuf::from(arg))?;
            }
        }
        i += 1;
    }

    let mode = match (kind, report) {
        (Kind::Default, Some(file)) => {
            if rules.is_some() {
                return err("--rules applies only to `zwei code`");
            }
            if shell_history {
                return err("--shell-history does not apply to --report");
            }
            Mode::Report { file }
        }
        (_, Some(_)) => return err("--report cannot be combined with a command"),
        (Kind::Default, None) => {
            if rules.is_some() {
                return err("--rules applies only to `zwei code`");
            }
            Mode::Default
        }
        (Kind::Code, None) => {
            if shell_history {
                return err("--shell-history does not apply to `zwei code`");
            }
            match path {
                Some(path) => Mode::Code { path },
                None => return err("zwei code needs a PATH"),
            }
        }
        (Kind::CodingAgents, None) => {
            if rules.is_some() {
                return err("--rules applies only to `zwei code`");
            }
            if format == Some(Format::Sarif) {
                return err("--format sarif applies only to Code");
            }
            Mode::CodingAgents
        }
    };

    Ok(Parsed::Run(Command {
        mode,
        format,
        output,
        fail_on,
        baseline,
        lang: lang.unwrap_or_default(),
        no_mouse,
        allow_root,
        rules,
        shell_history,
    }))
}
