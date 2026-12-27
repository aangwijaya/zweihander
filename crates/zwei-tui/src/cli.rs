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
    /// No subcommand: Coding Agents, Code when the folder is in a git repo, and
    /// Host when the Host Scanner is installed (Linux, not WSL).
    Default,
    /// `zwei code <PATH>`.
    Code { path: PathBuf },
    /// `zwei coding-agents`.
    CodingAgents,
    /// `zwei --report FILE` (or `zwei host --report FILE`): show a saved
    /// Report, no scan.
    Report { file: PathBuf },
    /// `zwei host`: run the local Host Scanner.
    Host,
    /// `zwei paths FILE...`: the JSON Reports to join, in order.
    Paths { files: Vec<PathBuf> },
    /// `zwei diff OLD NEW`: compare two saved Reports.
    Diff { old: PathBuf, new: PathBuf },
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
    /// `zwei host` only: `--host-scanner PATH`.
    pub host_scanner: Option<PathBuf>,
    /// `zwei host` only: run the Host Scanner without sudo.
    pub no_sudo: bool,
    /// `zwei` without subcommand only: leave Host out.
    pub no_host: bool,
    /// `zwei host` only: `--only` groups, checked against [`crate::host::GROUPS`].
    pub only: Vec<String>,
}

impl Command {
    /// True when no option asks for machine output (`--format`, `-o`,
    /// `--fail-on`, `--baseline`). The caller also checks for a terminal.
    pub fn wants_tui(&self) -> bool {
        !matches!(self.mode, Mode::Paths { .. } | Mode::Diff { .. })
            && self.format.is_none()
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
    zwei [OPTIONS]                     scan Coding Agents, Code in a git repo, and
                                       Host when zwei-host is installed
    zwei code <PATH> [OPTIONS]         scan a codebase
    zwei coding-agents [OPTIONS]       scan Coding Agents of this user
    zwei host [OPTIONS]                scan this host with the Host Scanner
    zwei --report FILE [OPTIONS]       show a saved JSON report
    zwei paths FILE... [OPTIONS]       join JSON Reports and build Attack Paths
    zwei diff OLD NEW [OPTIONS]        compare two saved Reports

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
    --host-scanner PATH                Host Scanner to run (zwei host); it and its
                                       folders must be owned by root
    --only LIST                        Host groups: accounts,ssh,fs,network,
                                       kernel,firewall,deploy (zwei host)
    --no-sudo                          run the Host Scanner without root
    --no-host                          leave Host out (zwei without a command)
    -h, --help                         print this help
    -V, --version                      print the version

EXIT CODES: 0 ok, 1 --fail-on met, 2 bad arguments, 3 scan or file error
";

const UNAVAILABLE_COMMANDS: [&str; 2] = ["web", "attack"];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Default,
    Code,
    CodingAgents,
    Host,
    Paths,
    Diff,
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
            "host" => Kind::Host,
            "paths" => Kind::Paths,
            "diff" => Kind::Diff,
            c if UNAVAILABLE_COMMANDS.contains(&c) => {
                return err(format!("`zwei {c}` is not available yet"));
            }
            other => return err(format!("unknown command `{other}`")),
        };
        rest = &rest[1..];
    }

    let mut path: Option<PathBuf> = None;
    let mut report: Option<PathBuf> = None;
    let mut paths: Vec<PathBuf> = Vec::new();
    let mut diff_files: Vec<PathBuf> = Vec::new();
    let mut format = None;
    let mut output = None;
    let mut fail_on = None;
    let mut baseline = None;
    let mut lang = None;
    let mut rules = None;
    let mut no_mouse = false;
    let mut allow_root = false;
    let mut shell_history = false;
    let mut host_scanner: Option<PathBuf> = None;
    let mut only: Option<Vec<String>> = None;
    let mut no_sudo = false;
    let mut no_host = false;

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
            "--host-scanner" => {
                let p = PathBuf::from(value("--host-scanner", "a file path")?);
                if !p.is_absolute() {
                    return err("--host-scanner needs an absolute path");
                }
                set_once(&mut host_scanner, "--host-scanner", p)?;
            }
            "--only" => {
                let v = value("--only", "a list of groups")?;
                set_once(&mut only, "--only", parse_groups(&v)?)?;
            }
            "--no-sudo" => no_sudo = true,
            "--no-host" => no_host = true,
            "--ssh" | "--remote-path" => {
                return err(format!("{arg} is not available yet"));
            }
            "--no-mouse" => no_mouse = true,
            "--allow-root" => allow_root = true,
            "--shell-history" => shell_history = true,
            "--history" | "--online" => {
                return err(format!("{arg} is not available yet"));
            }
            _ if arg.starts_with('-') => return err(format!("unknown argument `{arg}`")),
            _ => match kind {
                Kind::Code => set_once(&mut path, "PATH", PathBuf::from(arg))?,
                Kind::Paths => paths.push(PathBuf::from(arg)),
                Kind::Diff => diff_files.push(PathBuf::from(arg)),
                _ => return err(format!("unexpected argument `{arg}`")),
            },
        }
        i += 1;
    }

    let host_options = host_scanner.is_some() || only.is_some() || no_sudo;
    if kind != Kind::Host && host_options {
        return err("--host-scanner, --only and --no-sudo apply only to `zwei host`");
    }
    if no_host && kind != Kind::Default {
        return err("--no-host applies only to `zwei` without a command");
    }
    if no_host && report.is_some() {
        return err("--no-host does not apply to --report");
    }
    if kind == Kind::Host {
        if rules.is_some() {
            return err("--rules applies only to `zwei code`");
        }
        if shell_history {
            return err("--shell-history does not apply to `zwei host`");
        }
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
        (Kind::Host, Some(file)) => {
            if host_options {
                return err("--report shows a saved Report; it does not run the Host Scanner");
            }
            Mode::Report { file }
        }
        (_, Some(_)) => return err("--report cannot be combined with a command"),
        (Kind::Host, None) => {
            if format == Some(Format::Sarif) {
                return err("--format sarif applies only to Code");
            }
            Mode::Host
        }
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
        (Kind::Paths, None) => {
            if rules.is_some() {
                return err("--rules applies only to `zwei code`");
            }
            if shell_history {
                return err("--shell-history does not apply to `zwei paths`");
            }
            if format == Some(Format::Sarif) {
                return err("--format sarif applies only to Code");
            }
            if paths.is_empty() {
                return err("zwei paths needs at least one FILE");
            }
            Mode::Paths { files: paths }
        }
        (Kind::Diff, None) => {
            if rules.is_some() {
                return err("--rules applies only to `zwei code`");
            }
            if shell_history {
                return err("--shell-history does not apply to `zwei diff`");
            }
            if baseline.is_some() {
                return err("--baseline does not apply to `zwei diff`");
            }
            if fail_on.is_some() {
                return err("--fail-on does not apply to `zwei diff`");
            }
            if format == Some(Format::Sarif) {
                return err("--format sarif applies only to Code");
            }
            if diff_files.len() < 2 {
                return err("zwei diff needs OLD and NEW Reports");
            }
            if diff_files.len() > 2 {
                return err("zwei diff takes exactly OLD and NEW");
            }
            let new = diff_files.pop().expect("two diff files");
            let old = diff_files.pop().expect("two diff files");
            Mode::Diff { old, new }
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
        host_scanner,
        no_sudo,
        no_host,
        only: only.unwrap_or_default(),
    }))
}

/// `--only accounts,ssh`: known groups only, duplicates dropped.
fn parse_groups(value: &str) -> Result<Vec<String>, CliError> {
    let mut groups: Vec<String> = Vec::new();
    for g in value.split(',').map(str::trim) {
        if !crate::host::GROUPS.contains(&g) {
            return err(format!(
                "unknown group in --only: `{g}` (one of {})",
                crate::host::GROUPS.join(",")
            ));
        }
        if !groups.iter().any(|o| o == g) {
            groups.push(g.to_string());
        }
    }
    Ok(groups)
}
