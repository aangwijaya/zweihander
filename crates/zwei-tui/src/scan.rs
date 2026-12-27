//! Running scans and reading saved Reports.

use std::collections::HashSet;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};

use zwei_code::rules::{Rule, load_rules};
use zwei_code::{ScanError, ScanOpts, scan_codebase};
#[cfg(unix)]
use zwei_coding_agent::{ScanOpts as AgentOpts, platform, scan_home};
use zwei_core::safe_read::{ReadOpts, safe_read};
use zwei_core::summary::area_name;
use zwei_core::{Area, Finding, Lang, REPORT_VERSION, Report, ScanEvent};

use crate::app::App;
use crate::cli::Command;
use crate::context::{self, Context};
use crate::host;
use crate::paths;
use crate::{EXIT_ARG, EXIT_ERROR};

/// Largest Report file `--report` and `--baseline` read.
pub const MAX_REPORT_BYTES: u64 = 64 * 1024 * 1024;

/// A failed scan or file read, with the exit code to use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub exit: u8,
    pub message: String,
}

impl Failure {
    fn new(exit: u8, message: impl Into<String>) -> Failure {
        Failure {
            exit,
            message: message.into(),
        }
    }
}

fn scan_failure(err: &ScanError) -> Failure {
    let exit = if matches!(err, ScanError::Root) {
        EXIT_ARG
    } else {
        EXIT_ERROR
    };
    Failure::new(exit, err.to_string())
}

/// Scan the codebase at `path`, then apply `[context]` from its `zwei.toml`.
pub fn scan_code(
    path: &Path,
    lang: Lang,
    allow_root: bool,
    rules: Option<&Path>,
) -> Result<Report, Failure> {
    let (report, context) = scan_code_with(path, lang, allow_root, rules)?;
    Ok(combine(vec![report], &context, lang))
}

/// Like [`scan_code`], but without Attack Paths, for [`combine`] with other
/// Reports. Also returns the `zwei.toml` context it used.
pub fn scan_code_with(
    path: &Path,
    lang: Lang,
    allow_root: bool,
    rules: Option<&Path>,
) -> Result<(Report, Context), Failure> {
    let (context, opts) = prepare_code(path, lang, allow_root, rules)?;
    let mut report = scan_codebase(path, &opts, &mut |_| {}).map_err(|e| scan_failure(&e))?;
    context::apply(&mut report, context);
    Ok((report, context))
}

/// [`merge`] the Reports of single scans, build their Attack Paths and record
/// what `context` decided. Each line of `applied_context` is kept once.
pub fn combine(reports: Vec<Report>, context: &Context, lang: Lang) -> Report {
    let attack_paths = paths::build(&reports, context, lang);
    let applied = paths::applied(&reports, context);
    let mut merged = merge(reports);
    merged.attack_paths = attack_paths;
    merged.applied_context.extend(applied);
    let mut seen = HashSet::new();
    merged
        .applied_context
        .retain(|line| seen.insert(line.clone()));
    merged
}

/// Why `zwei.toml` could not be read or applied, with its exit code.
fn context_failure(err: context::ContextError) -> Failure {
    let exit = match &err {
        context::ContextError::InvalidVisibility(_)
        | context::ContextError::InvalidLifetime(_)
        | context::ContextError::InvalidRunsThisRepo(_)
        | context::ContextError::HostnameTooLong
        | context::ContextError::TooManyHosts => EXIT_ARG,
        _ => EXIT_ERROR,
    };
    Failure::new(exit, err.to_string())
}

/// Read `zwei.toml` and `--rules` for a Code scan of `path`.
fn prepare_code(
    path: &Path,
    lang: Lang,
    allow_root: bool,
    rules: Option<&Path>,
) -> Result<(Context, ScanOpts), Failure> {
    let context = context::load(path).map_err(context_failure)?;
    let extra_rules = load_extra_rules(rules).map_err(|m| Failure::new(EXIT_ERROR, m))?;
    let opts = ScanOpts {
        allow_root,
        lang,
        extra_rules,
        ..ScanOpts::default()
    };
    Ok((context, opts))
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

/// Scan the Coding Agents in `$HOME`.
pub fn scan_coding_agents(
    lang: Lang,
    shell_history: bool,
    allow_root: bool,
) -> Result<Report, Failure> {
    let report = scan_coding_agents_with(lang, shell_history, allow_root, &mut |_| {})?;
    Ok(combine(vec![report], &Context::default(), lang))
}

/// Not available on Windows; `crate::run` refuses the modes that need it.
#[cfg(not(unix))]
fn scan_coding_agents_with(
    _lang: Lang,
    _shell_history: bool,
    _allow_root: bool,
    _emit: &mut dyn FnMut(ScanEvent),
) -> Result<Report, Failure> {
    Err(Failure::new(
        EXIT_ARG,
        "Coding Agents cannot be scanned on this platform yet",
    ))
}

/// Like [`scan_coding_agents`], sending [`ScanEvent`]s to `emit`.
#[cfg(unix)]
fn scan_coding_agents_with(
    lang: Lang,
    shell_history: bool,
    allow_root: bool,
    emit: &mut dyn FnMut(ScanEvent),
) -> Result<Report, Failure> {
    let euid = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|text| zwei_code::euid_from_status(&text));
    zwei_code::check_root(euid, allow_root).map_err(|e| scan_failure(&e))?;

    let home = crate::os::home()
        .ok_or_else(|| Failure::new(EXIT_ERROR, "$HOME must be set to an absolute path"))?;
    let meta = match std::fs::metadata(&home) {
        Ok(meta) if meta.is_dir() => meta,
        _ => {
            return Err(Failure::new(
                EXIT_ERROR,
                format!("$HOME {} is not a directory", home.display()),
            ));
        }
    };
    let user = home
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();

    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let platform = platform::platform_from(std::env::consts::OS, &release);
    let container = Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists();

    let opts = AgentOpts {
        user: Some(user),
        platform: platform.to_string(),
        container,
        lang,
        shell_history,
    };
    Ok(scan_home(&home, crate::os::uid(&meta), &opts, emit))
}

/// The Host Scanner is for Linux; `crate::run` refuses `zwei host` on Windows.
#[cfg(not(unix))]
pub fn find_host_scanner(_command: &Command) -> Result<PathBuf, Failure> {
    Err(Failure::new(EXIT_ARG, "zwei host is not available here"))
}

/// Find and check the Host Scanner for `zwei host`: refuses root without
/// `--allow-root`; a missing or unsafe binary is exit 3 with install steps.
#[cfg(unix)]
pub fn find_host_scanner(command: &Command) -> Result<PathBuf, Failure> {
    zwei_code::check_root(host::euid(), command.allow_root).map_err(|e| scan_failure(&e))?;
    host::find_scanner(command.host_scanner.as_deref(), host::Trust::system())
        .map_err(|e| Failure::new(EXIT_ERROR, e.to_string()))
}

/// `zwei host` without the TUI: `sudo -v` (only `sudo -n -v` when stdin is
/// not a terminal) unless `--no-sudo`, then run the Host Scanner.
pub fn scan_host(command: &Command, interactive: bool) -> Result<Report, Failure> {
    let scanner = find_host_scanner(command)?;
    let run = host::plan(scanner, command.no_sudo, command.only.clone(), interactive);
    let report = host::run_scanner(&run, &mut |_| {}).map_err(|m| Failure::new(EXIT_ERROR, m))?;
    Ok(combine(vec![report], &Context::default(), command.lang))
}

/// Host in `zwei` without a subcommand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostScan {
    /// Not part of this scan: `--no-host`, or not Linux, or WSL.
    Out,
    /// No Host Scanner here: a notice, not an error.
    NotInstalled,
    /// The path and owner checks refused the Host Scanner; holds the reason.
    Refused(String),
    /// The checked Host Scanner and how it runs.
    Ready(host::Run),
}

/// The one line shown for [`HostScan::NotInstalled`].
pub const HOST_NOT_INSTALLED: &str = "Host not scanned: Host Scanner not installed. To add it: \
     curl -fsSL https://github.com/aangwijaya/zweihander/releases/latest/download/install.sh \
     | sh -s -- --host";

/// Host is not scanned on Windows (ADR 0012).
#[cfg(not(unix))]
pub fn default_host(_command: &Command, _machine: &host::Machine) -> HostScan {
    HostScan::Out
}

/// Decide how Host takes part in `zwei` without a subcommand. Never runs
/// `sudo`, not even to look for cached credentials.
#[cfg(unix)]
pub fn default_host(command: &Command, machine: &host::Machine) -> HostScan {
    if command.no_host || machine.platform != "linux" {
        return HostScan::Out;
    }
    match host::find_scanner(machine.scanner, machine.trust) {
        Ok(scanner) => HostScan::Ready(host::Run {
            scanner,
            sudo: false,
            only: Vec::new(),
        }),
        Err(host::FindError::NotFound { .. }) => HostScan::NotInstalled,
        Err(e) => HostScan::Refused(e.to_string()),
    }
}

/// The message for a failed scan of `area`.
pub fn failed(area: Area, message: &str) -> String {
    format!("{} scan failed: {message}", area_name(area))
}

/// Combine Reports: Targets and Findings are joined, the earliest start and
/// latest finish are kept, `applied_context` and `suppressed` are joined, and
/// `baseline_hidden` is summed (`None` when no Report used a baseline).
pub fn merge(reports: Vec<Report>) -> Report {
    let mut merged = Report {
        version: REPORT_VERSION,
        zwei_version: env!("CARGO_PKG_VERSION").to_string(),
        targets: Vec::new(),
        started_at: 0,
        finished_at: 0,
        findings: Vec::new(),
        attack_paths: Vec::new(),
        baseline_hidden: None,
        applied_context: Vec::new(),
        suppressed: Vec::new(),
    };
    let mut first = true;
    for r in reports {
        if first {
            merged.started_at = r.started_at;
            merged.finished_at = r.finished_at;
            merged.zwei_version = r.zwei_version;
            first = false;
        } else {
            merged.started_at = merged.started_at.min(r.started_at);
            merged.finished_at = merged.finished_at.max(r.finished_at);
        }
        merged.targets.extend(r.targets);
        merged.findings.extend(r.findings);
        merged.attack_paths.extend(r.attack_paths);
        if let Some(hidden) = r.baseline_hidden {
            *merged.baseline_hidden.get_or_insert(0) += hidden;
        }
        merged.applied_context.extend(r.applied_context);
        merged.suppressed.extend(r.suppressed);
    }
    merged
}

/// True when `dir` or one of its parents holds `.git` (a folder or a file).
pub fn in_git_repo(dir: &Path) -> bool {
    let start = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    start.ancestors().any(|d| {
        std::fs::symlink_metadata(d.join(".git"))
            .map(|m| m.is_dir() || m.is_file())
            .unwrap_or(false)
    })
}

/// Read a JSON [`Report`] from `path` (`--report`, `--baseline`).
///
/// Only a regular file of at most [`MAX_REPORT_BYTES`]; a newer `version`,
/// broken JSON, or an unreadable file is a [`Failure`] with exit code 3. The
/// message never holds file contents. An older Report is brought to the
/// current version with [`Report::upgraded`].
pub fn read_report(path: &Path) -> Result<Report, Failure> {
    read_report_with_version(path).map(|(report, _)| report)
}

/// Like [`read_report`], but also returns the `version` written in the file
/// before [`Report::upgraded`] replaces it with [`REPORT_VERSION`].
pub fn read_report_with_version(path: &Path) -> Result<(Report, u32), Failure> {
    let shown = path.display();
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| Failure::new(EXIT_ERROR, format!("{shown}: {}", e.kind())))?;
    let opts = ReadOpts {
        owner: crate::os::uid(&meta),
        max_bytes: MAX_REPORT_BYTES,
    };
    let bytes = safe_read(path, &opts)
        .map_err(|e| Failure::new(EXIT_ERROR, format!("{shown}: cannot read report: {e}")))?;

    let bad = |why: &str| Failure::new(EXIT_ERROR, format!("{shown}: not a valid report: {why}"));
    let value: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|e| bad(&format!("invalid JSON at line {}", e.line())))?;
    if let Some(version) = value.get("version").and_then(serde_json::Value::as_u64)
        && version > u64::from(REPORT_VERSION)
    {
        return Err(Failure::new(
            EXIT_ERROR,
            format!(
                "{shown}: report version {version} is newer than supported version {REPORT_VERSION}"
            ),
        ));
    }
    let report: Report = serde_json::from_value(value).map_err(|_| bad("unexpected structure"))?;
    let version = report.version;
    Ok((report.upgraded(), version))
}

/// Join JSON Reports from `files` and build the Attack Paths again.
///
/// The same Report given twice counts once. The `zwei.toml` of the current
/// folder answers `[context]` for the paths when there is one.
pub fn join_paths(files: &[PathBuf], lang: Lang) -> Result<Report, Failure> {
    let mut reports: Vec<Report> = Vec::new();
    for file in files {
        let report = read_report(file)?;
        if !reports.contains(&report) {
            reports.push(report);
        }
    }
    let context = context::load(Path::new(".")).map_err(context_failure)?;
    Ok(combine(reports, &context, lang))
}

// ------------------------------------------------------- threaded scans

/// The body of a [`Job`]: sends events to `emit`, returns the Report.
type JobFn = Box<dyn FnOnce(&mut dyn FnMut(ScanEvent)) -> Result<Report, String> + Send>;

/// One scan to run on its own thread.
pub struct Job {
    area: Area,
    context: Context,
    lang: Lang,
    run: JobFn,
}

impl Job {
    /// A scan of `area`; `context` is applied to every Finding it sends and
    /// to its Report.
    pub fn new<F>(area: Area, context: Context, run: F) -> Job
    where
        F: FnOnce(&mut dyn FnMut(ScanEvent)) -> Result<Report, String> + Send + 'static,
    {
        Job {
            area,
            context,
            lang: Lang::En,
            run: Box::new(run),
        }
    }

    /// Set the language used when the Reports are combined.
    pub fn with_lang(mut self, lang: Lang) -> Job {
        self.lang = lang;
        self
    }

    /// Code scan of `path`. `zwei.toml` and `--rules` are read now, so their
    /// errors come back here.
    pub fn code(
        path: &Path,
        lang: Lang,
        allow_root: bool,
        rules: Option<&Path>,
    ) -> Result<Job, Failure> {
        let (context, opts) = prepare_code(path, lang, allow_root, rules)?;
        let path = path.to_path_buf();
        Ok(Job::new(Area::Code, context, move |emit| {
            scan_codebase(&path, &opts, emit).map_err(|e| e.to_string())
        })
        .with_lang(lang))
    }

    /// Coding Agents scan of `$HOME`.
    pub fn coding_agents(lang: Lang, shell_history: bool, allow_root: bool) -> Job {
        Job::new(Area::CodingAgents, Context::default(), move |emit| {
            scan_coding_agents_with(lang, shell_history, allow_root, emit).map_err(|f| f.message)
        })
        .with_lang(lang)
    }

    /// Host scan: run the checked Host Scanner as `run` says, through `sudo`
    /// when `run` asks for it.
    pub fn host(run: host::Run, sudo: &Path) -> Job {
        let sudo = sudo.to_path_buf();
        Job::new(Area::Host, Context::default(), move |emit| {
            host::run_scanner_with(&sudo, &run, emit)
        })
    }
}

/// What a scan thread sends back, tagged with its generation and Area.
enum Msg {
    Event(u64, Area, Box<ScanEvent>),
    Done(u64, Area, Result<Report, String>),
}

/// Prefix of scan thread names. The TUI panic hook leaves the terminal alone
/// for panics on these threads: they become a toast.
pub const THREAD_PREFIX: &str = "zwei-scan";

/// Runs [`Job`]s on threads and feeds their events into an [`App`].
///
/// Every [`Scans::start`] begins a new generation; messages from older
/// generations are dropped. When every Job of the generation has ended, the
/// successful Reports are merged and passed to [`App::finish`]; a failed or
/// panicking Job becomes a toast.
pub struct Scans {
    tx: Sender<Msg>,
    rx: Receiver<Msg>,
    generation: u64,
    pending: usize,
    reports: Vec<Report>,
    failures: Vec<(Area, String)>,
    /// The Code Job's `[context]`, or default when it has none.
    context: Context,
    lang: Lang,
}

impl Default for Scans {
    fn default() -> Self {
        Self::new()
    }
}

impl Scans {
    pub fn new() -> Scans {
        let (tx, rx) = mpsc::channel();
        Scans {
            tx,
            rx,
            generation: 0,
            pending: 0,
            reports: Vec::new(),
            failures: Vec::new(),
            context: Context::default(),
            lang: Lang::En,
        }
    }

    /// Start `jobs` as a new generation and return its number. Whatever an
    /// older generation still sends is ignored.
    pub fn start(&mut self, jobs: Vec<Job>) -> u64 {
        self.generation += 1;
        self.pending = jobs.len();
        self.reports.clear();
        self.failures.clear();
        self.context = Context::default();
        self.lang = Lang::En;
        for job in &jobs {
            if job.area == Area::Code {
                self.context = job.context;
                self.lang = job.lang;
            } else if self.lang == Lang::En {
                self.lang = job.lang;
            }
        }
        let generation = self.generation;
        for Job {
            area, context, run, ..
        } in jobs
        {
            let tx = self.tx.clone();
            let spawned = std::thread::Builder::new()
                .name(format!("{THREAD_PREFIX}-{}", area_name(area)))
                .spawn(move || {
                    let events = tx.clone();
                    let mut emit = move |mut event: ScanEvent| {
                        if let ScanEvent::Finding { finding } = &mut event {
                            apply_to_finding(finding, context);
                        }
                        let _ = events.send(Msg::Event(generation, area, Box::new(event)));
                    };
                    let result = match catch_unwind(AssertUnwindSafe(|| run(&mut emit))) {
                        Ok(Ok(mut report)) => {
                            context::apply(&mut report, context);
                            Ok(report)
                        }
                        Ok(Err(message)) => Err(message),
                        Err(payload) => Err(format!("crashed: {}", panic_text(&*payload))),
                    };
                    let _ = tx.send(Msg::Done(generation, area, result));
                });
            if let Err(e) = spawned {
                let _ = self.tx.send(Msg::Done(
                    generation,
                    area,
                    Err(format!("cannot start thread: {e}")),
                ));
            }
        }
        generation
    }

    /// The current generation (0 before the first [`Scans::start`]).
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// The message of the failed Job of `area` in the current generation.
    pub fn failure(&self, area: Area) -> Option<&str> {
        self.failures
            .iter()
            .find(|(a, _)| *a == area)
            .map(|(_, message)| message.as_str())
    }

    /// True while a Job of the current generation has not ended.
    pub fn is_running(&self) -> bool {
        self.pending > 0
    }

    /// Hand every queued message to `app` without blocking. Events go in
    /// batches (one sort per batch). Returns true if anything of the current
    /// generation arrived.
    pub fn poll(&mut self, app: &mut App) -> bool {
        let mut changed = false;
        let mut batch = Vec::new();
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                Msg::Event(g, area, event) if g == self.generation => batch.push((area, *event)),
                Msg::Done(g, area, result) if g == self.generation => {
                    if !batch.is_empty() {
                        app.on_area_events(std::mem::take(&mut batch));
                    }
                    self.done(app, area, result);
                    changed = true;
                }
                _ => {}
            }
        }
        if !batch.is_empty() {
            app.on_area_events(batch);
            changed = true;
        }
        changed
    }

    fn done(&mut self, app: &mut App, area: Area, result: Result<Report, String>) {
        self.pending = self.pending.saturating_sub(1);
        app.area_done(area);
        match result {
            Ok(report) => self.reports.push(report),
            Err(message) => {
                let message = failed(area, &message);
                if self.pending == 0 && self.reports.is_empty() {
                    app.fail(message.clone());
                } else {
                    app.notify(&message);
                }
                self.failures.push((area, message));
            }
        }
        if self.pending == 0 && !self.reports.is_empty() {
            let reports = std::mem::take(&mut self.reports);
            app.finish(combine(reports, &self.context, self.lang));
        }
    }
}

/// [`context::apply`] for one Finding, as it arrives during a scan.
fn apply_to_finding(finding: &mut Finding, context: Context) {
    if context.is_none() {
        return;
    }
    let mut one = merge(Vec::new());
    one.findings.push(finding.clone());
    context::apply(&mut one, context);
    if let Some(changed) = one.findings.pop() {
        *finding = changed;
    }
}

fn panic_text(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "panic".to_string()
    }
}
