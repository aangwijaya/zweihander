//! The interactive TUI: terminal setup, the event loop, live scans, export
//! and the `$EDITOR` suspend.
//!
//! Everything that can be tested without a terminal is public here or in
//! [`crate::scan`]: [`export`], [`export_path`], [`safe_name`],
//! [`editor_command`], [`Live`] and [`crate::scan::Scans`].

use std::cell::RefCell;
use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::{self, ErrorKind, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ratatui::DefaultTerminal;
use ratatui::crossterm::event::{
    self, DisableMouseCapture, EnableMouseCapture, Event, MouseButton, MouseEvent, MouseEventKind,
};
use ratatui::crossterm::execute;
use ratatui::crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use zwei_core::report::markdown::to_markdown;
use zwei_core::{Area, Lang, Report, Target};

use crate::app::{Action, App, ExportFormat, Panel};
use crate::cli::{Command, Mode};
use crate::host;
use crate::os;
use crate::scan::{self, HostScan, Job, Scans};
use crate::ui::{self, Areas, Hit};
use crate::{EXIT_ERROR, EXIT_OK};

/// Longest `<name>` in an export file name.
pub const MAX_NAME: usize = 40;
/// Longest wait for a terminal event; the spinner and toasts tick this often.
const POLL: Duration = Duration::from_millis(100);

// ------------------------------------------------------------------ export

/// `raw` as a safe file name part: only `[A-Za-z0-9._-]` (others become
/// `-`), no leading `.` or `-`, at most [`MAX_NAME`] characters, never empty.
pub fn safe_name(raw: &str) -> String {
    let mapped: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let cut: String = mapped
        .trim_start_matches(['.', '-'])
        .chars()
        .take(MAX_NAME)
        .collect();
    if cut.is_empty() {
        "report".to_string()
    } else {
        cut
    }
}

fn extension(format: ExportFormat) -> &'static str {
    match format {
        ExportFormat::Json => "json",
        ExportFormat::Markdown => "md",
    }
}

/// `<dir>/zwei-<name>-<unix>.json|md`, with `name` made safe.
pub fn export_path(dir: &Path, name: &str, unix: u64, format: ExportFormat) -> PathBuf {
    dir.join(format!(
        "zwei-{}-{unix}.{}",
        safe_name(name),
        extension(format)
    ))
}

/// Write `report` into a new file in `dir` and return its path.
///
/// The file is created with `create_new` and, except on Windows, mode `0600`, so an existing
/// file or symlink is never written through; when the name is taken,
/// `-2` … `-9` is added. JSON is the Report as is; Markdown is
/// [`to_markdown`].
pub fn export(
    dir: &Path,
    name: &str,
    unix: u64,
    report: &Report,
    format: ExportFormat,
    lang: Lang,
) -> Result<PathBuf, String> {
    let content = match format {
        ExportFormat::Json => serde_json::to_string_pretty(report)
            .map_err(|e| format!("Export failed: serialize report: {e}"))?,
        ExportFormat::Markdown => to_markdown(report, lang),
    };
    let base = export_path(dir, name, unix, format);
    let ext = extension(format);
    for n in 1..=9u8 {
        let path = if n == 1 {
            base.clone()
        } else {
            dir.join(format!("zwei-{}-{unix}-{n}.{ext}", safe_name(name)))
        };
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        let mut file = match os::private(&mut options).open(&path) {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("Export failed: {}: {e}", path.display())),
        };
        return match file
            .write_all(content.as_bytes())
            .and_then(|()| file.sync_all())
        {
            Ok(()) => Ok(path),
            Err(e) => {
                let _ = std::fs::remove_file(&path);
                Err(format!("Export failed: {}: {e}", path.display()))
            }
        };
    }
    Err(format!(
        "Export failed: {} and -2 … -9 already exist",
        base.display()
    ))
}

// ------------------------------------------------------------------ editor

/// The editor to run for `x`: no shell, `cwd` is `$HOME`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditorCommand {
    pub program: String,
    pub args: Vec<OsString>,
    pub cwd: PathBuf,
}

/// Build the command that opens `file` (relative to the scan `root`) at
/// `line`.
///
/// The editor is `visual`, else `editor` (`$VISUAL`, `$EDITOR`), split on
/// whitespace: the first word is the program, the rest are literal
/// arguments; no shell ever sees them. The file must be a regular file
/// inside `root`, reached without symlinks; it is passed as an absolute
/// path, so names like `-rf` or `+1` cannot be read as options.
pub fn editor_command(
    visual: Option<&str>,
    editor: Option<&str>,
    home: &Path,
    root: &Path,
    file: &str,
    line: u32,
) -> Result<EditorCommand, String> {
    let value = [visual, editor]
        .into_iter()
        .flatten()
        .find(|v| !v.trim().is_empty())
        .ok_or_else(|| "Set $VISUAL or $EDITOR to open files".to_string())?;
    let mut words = value.split_whitespace();
    let program = words.next().unwrap_or_default().to_string();
    let mut args: Vec<OsString> = words.map(OsString::from).collect();

    let path = checked_file(root, file)?;
    let line = line.max(1);
    let with_line = || {
        let mut s = path.clone().into_os_string();
        s.push(format!(":{line}"));
        s
    };
    match os::program_name(&program).as_str() {
        "code" | "code-insiders" | "codium" | "cursor" => {
            args.push("-g".into());
            args.push(with_line());
        }
        "hx" => args.push(with_line()),
        _ => {
            args.push(format!("+{line}").into());
            args.push(path.clone().into_os_string());
        }
    }
    Ok(EditorCommand {
        program,
        args,
        cwd: home.to_path_buf(),
    })
}

/// `root/file` as an absolute path, if it is a regular file inside `root`
/// and no part of the way is a symlink.
fn checked_file(root: &Path, file: &str) -> Result<PathBuf, String> {
    let refuse = |why: &str| format!("Cannot open {file}: {why}");
    let root = std::fs::canonicalize(root).map_err(|e| refuse(&format!("scan root: {e}")))?;
    let rel = Path::new(file);
    let mut path = root.clone();
    for component in rel.components() {
        let Component::Normal(part) = component else {
            return Err(refuse("not a path inside the scanned folder"));
        };
        path.push(part);
        let meta = std::fs::symlink_metadata(&path).map_err(|e| refuse(&e.kind().to_string()))?;
        if meta.file_type().is_symlink() {
            return Err(refuse("symlink"));
        }
    }
    let meta = std::fs::symlink_metadata(&path).map_err(|e| refuse(&e.kind().to_string()))?;
    if !meta.is_file() {
        return Err(refuse("not a regular file"));
    }
    let real = std::fs::canonicalize(&path).map_err(|e| refuse(&e.kind().to_string()))?;
    if real != path || !real.starts_with(&root) {
        return Err(refuse("outside the scanned folder"));
    }
    Ok(os::plain(real))
}

// ---------------------------------------------------------------- terminal

/// What the TUI needs besides the [`App`].
struct Session<'a> {
    command: &'a Command,
    /// The Report opened with `--report`; no scans, no `x`.
    saved: bool,
    /// Code scan root for `x`.
    root: Option<PathBuf>,
    /// `<name>` of export files.
    name: String,
    mouse: bool,
    live: RefCell<Live<'a>>,
}

/// Run the TUI. `None` means "not handled: print text instead" (the Report
/// cannot be read, root without `--allow-root`, or no terminal).
pub fn run(command: &Command, machine: &host::Machine) -> Option<u8> {
    let euid = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|text| zwei_code::euid_from_status(&text));
    if zwei_code::check_root(euid, command.allow_root).is_err() {
        return None;
    }

    let (saved, root) = match &command.mode {
        Mode::Report { file } => (Some(scan::read_report(file).ok()?), None),
        Mode::Code { path } => (None, std::fs::canonicalize(path).ok().map(os::plain)),
        Mode::CodingAgents | Mode::Host => (None, None),
        // Text only; `wants_tui` says so before this runs.
        Mode::Paths { .. } | Mode::Diff { .. } => return None,
        Mode::Default => {
            let here = Path::new(".");
            let root = scan::in_git_repo(here)
                .then(|| std::fs::canonicalize(here).ok())
                .flatten()
                .map(os::plain);
            (None, root)
        }
    };
    // Before the alternate screen, so the `sudo -v` prompt of `zwei host` is visible.
    let live = Live::new(command, machine)?;
    let session = Session {
        command,
        saved: saved.is_some(),
        name: if command.mode == Mode::Host {
            std::fs::read_to_string("/proc/sys/kernel/hostname")
                .map(|h| h.trim().to_string())
                .unwrap_or_else(|_| "host".into())
        } else {
            export_name(saved.as_ref(), root.as_deref())
        },
        root,
        mouse: !command.no_mouse,
        live: RefCell::new(live),
    };

    let mut terminal = match ratatui::try_init() {
        Ok(terminal) => terminal,
        Err(_) => {
            ratatui::restore();
            return None;
        }
    };
    install_panic_hook();
    let result = (|| {
        if session.mouse {
            execute!(io::stdout(), EnableMouseCapture)?;
        }
        event_loop(&mut terminal, &session, saved)
    })();
    let _ = execute!(io::stdout(), DisableMouseCapture);
    ratatui::restore();
    match result {
        Ok((code, note)) => {
            if let Some(note) = note {
                eprintln!("{note}");
            }
            Some(code)
        }
        Err(e) => {
            eprintln!("terminal error: {e}");
            Some(EXIT_ERROR)
        }
    }
}

/// Keep the panic hook from `ratatui::try_init` (it restores the terminal)
/// and also turn mouse capture off. Panics on scan threads are caught and
/// shown as a toast, so they must not touch the terminal.
fn install_panic_hook() {
    let restore = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let scan_thread = std::thread::current()
            .name()
            .is_some_and(|n| n.starts_with(scan::THREAD_PREFIX));
        if scan_thread {
            return;
        }
        let _ = execute!(io::stdout(), DisableMouseCapture);
        restore(info);
    }));
}

/// The repo folder name, the scanned user, or the saved Report's Target.
fn export_name(saved: Option<&Report>, root: Option<&Path>) -> String {
    if let Some(name) = root.and_then(Path::file_name) {
        return name.to_string_lossy().into_owned();
    }
    for target in saved.map(|r| r.targets.as_slice()).unwrap_or_default() {
        match target {
            Target::Codebase { path, .. } => {
                if let Some(name) = Path::new(path).file_name() {
                    return name.to_string_lossy().into_owned();
                }
            }
            Target::CodingAgents { users, .. } => {
                if let Some(user) = users.first() {
                    return user.clone();
                }
            }
            Target::Host(info) => return info.hostname.clone(),
            _ => {}
        }
    }
    std::env::var_os(os::HOME)
        .and_then(|h| PathBuf::from(h).file_name().map(|n| n.to_owned()))
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// The live scans of one TUI session: which Areas run, and how Host runs.
pub struct Live<'a> {
    command: &'a Command,
    host: HostScan,
    /// The `sudo` that `R` and the Host Scanner use.
    sudo: PathBuf,
}

impl<'a> Live<'a> {
    /// Look for the Host Scanner when the mode has Host. `zwei host` runs
    /// `sudo -v` here; `zwei` never does. `None` when `zwei host` cannot run.
    pub fn new(command: &'a Command, machine: &host::Machine) -> Option<Live<'a>> {
        let host = match &command.mode {
            Mode::Host => {
                // A missing or unsafe Host Scanner: the text path prints why.
                let scanner = scan::find_host_scanner(command).ok()?;
                HostScan::Ready(host::plan(
                    scanner,
                    command.no_sudo,
                    command.only.clone(),
                    true,
                ))
            }
            Mode::Default => scan::default_host(command, machine),
            _ => HostScan::Out,
        };
        Some(Live {
            command,
            host,
            sudo: machine.sudo.to_path_buf(),
        })
    }

    /// True when `R` can rescan with sudo.
    pub fn can_sudo(&self) -> bool {
        matches!(self.host, HostScan::Ready(_))
    }

    /// Start the Jobs for the command's mode; a Job that cannot start becomes
    /// a toast.
    pub fn start(&self, app: &mut App, scans: &mut Scans) {
        let command = self.command;
        let mut jobs = Vec::new();
        let mut errors = Vec::new();
        let code = |path: &Path, rules: Option<&Path>| {
            Job::code(path, command.lang, command.allow_root, rules).map_err(|f| f.message)
        };
        // First, so that an error of another Area replaces this toast; `end`
        // says it again.
        match &self.host {
            HostScan::Out => {}
            HostScan::NotInstalled => errors.push(scan::HOST_NOT_INSTALLED.to_string()),
            HostScan::Refused(why) => {
                errors.push(why.lines().next().unwrap_or_default().to_string());
            }
            HostScan::Ready(run) => {
                jobs.push(Job::host(run.clone(), &self.sudo).with_lang(command.lang));
            }
        }
        match &command.mode {
            Mode::Report { .. } | Mode::Paths { .. } | Mode::Diff { .. } => return,
            Mode::Host => {}
            Mode::Code { path } => match code(path, command.rules.as_deref()) {
                Ok(job) => jobs.push(job),
                Err(e) => errors.push(e),
            },
            Mode::CodingAgents => jobs.push(Job::coding_agents(
                command.lang,
                command.shell_history,
                command.allow_root,
            )),
            Mode::Default => {
                if cfg!(unix) {
                    jobs.push(Job::coding_agents(
                        command.lang,
                        command.shell_history,
                        command.allow_root,
                    ));
                }
                let here = Path::new(".");
                if scan::in_git_repo(here) {
                    match code(here, None) {
                        Ok(job) => jobs.push(job),
                        Err(e) => errors.push(e),
                    }
                }
            }
        }
        app.start_scan();
        for e in errors {
            if jobs.is_empty() {
                app.fail(e);
            } else {
                app.notify(&e);
            }
        }
        if !jobs.is_empty() {
            scans.start(jobs);
        }
    }

    /// `R`: `sudo -v`, then scan again with the Host Scanner as root.
    /// `suspend` runs the closure it gets while the normal screen is visible,
    /// so the password prompt can be seen.
    pub fn sudo_rescan(
        &mut self,
        app: &mut App,
        scans: &mut Scans,
        suspend: impl FnOnce(&dyn Fn() -> bool) -> io::Result<bool>,
    ) -> io::Result<()> {
        let HostScan::Ready(run) = &mut self.host else {
            app.notify("Host is not part of this scan");
            return Ok(());
        };
        let sudo = &self.sudo;
        if suspend(&|| host::sudo_validate_with(sudo, true))? {
            run.sudo = true;
            self.start(app, scans);
        } else {
            app.notify("sudo -v failed; still unprivileged");
        }
        Ok(())
    }

    /// The exit code when the user quits, and what to print then. In `zwei`
    /// without a subcommand, a refused or failed Host Scanner is exit 3; the
    /// toast is too short-lived to be the only place that says why.
    pub fn end(&self, scans: &Scans) -> (u8, Option<String>) {
        if self.command.mode != Mode::Default {
            return (EXIT_OK, None);
        }
        match &self.host {
            HostScan::Out => (EXIT_OK, None),
            HostScan::NotInstalled => (EXIT_OK, Some(scan::HOST_NOT_INSTALLED.to_string())),
            HostScan::Refused(why) => (EXIT_ERROR, Some(why.clone())),
            HostScan::Ready(_) => match scans.failure(Area::Host) {
                Some(why) => (EXIT_ERROR, Some(why.to_string())),
                None => (EXIT_OK, None),
            },
        }
    }
}

fn event_loop(
    terminal: &mut DefaultTerminal,
    session: &Session<'_>,
    saved: Option<Report>,
) -> io::Result<(u8, Option<String>)> {
    let mut app = App::new();
    app.set_lang(session.command.lang);
    if let Some(root) = &session.root {
        let home = os::home();
        app.set_code_root(ui::home_relative(root, home.as_deref()));
    }
    let mut scans = Scans::new();
    match saved {
        Some(report) => app.finish(report),
        None => session.live.borrow().start(&mut app, &mut scans),
    }
    app.set_sudo_rescan(session.live.borrow().can_sudo());
    let mut areas = Areas::default();
    let mut dirty = true;
    let mut was_scanning = scans.is_running();

    loop {
        if scans.poll(&mut app) {
            dirty = true;
        }
        if was_scanning && !scans.is_running() {
            dirty = true;
        }
        was_scanning = scans.is_running();
        let had_toast = app.toast().is_some();
        app.tick(Instant::now());
        if had_toast != app.toast().is_some() || app.is_scanning() {
            dirty = true;
        }
        if dirty {
            terminal.draw(|frame| areas = ui::draw(frame, &app))?;
            app.set_detail_layout(areas.detail_text_width(), areas.wide_detail_height);
            app.set_detail_height(areas.detail_inner().height);
            dirty = false;
        }

        if !event::poll(POLL)? {
            continue;
        }
        loop {
            match event::read()? {
                Event::Key(key) => {
                    dirty = true;
                    let action = app.on_key(key);
                    if act(terminal, session, &mut app, &mut scans, action)? {
                        // A scan that failed since the last draw still counts.
                        scans.poll(&mut app);
                        return Ok(session.live.borrow().end(&scans));
                    }
                }
                Event::Mouse(mouse) => {
                    if session.mouse && on_mouse(&mut app, &areas, mouse) {
                        dirty = true;
                    }
                }
                Event::Resize(..) => dirty = true,
                _ => {}
            }
            if !event::poll(Duration::ZERO)? {
                break;
            }
        }
    }
}

/// Carry out `action`; true means quit.
fn act(
    terminal: &mut DefaultTerminal,
    session: &Session<'_>,
    app: &mut App,
    scans: &mut Scans,
    action: Action,
) -> io::Result<bool> {
    match action {
        Action::None => {}
        Action::Quit => return Ok(true),
        Action::Rescan => {
            if session.saved {
                app.notify("Rescan is not available for a saved Report");
            } else {
                session.live.borrow().start(app, scans);
            }
        }
        Action::SudoRescan => {
            let mut live = session.live.borrow_mut();
            live.sudo_rescan(app, scans, |validate| {
                suspended(terminal, session.mouse, validate)
            })?;
        }
        Action::Export(format) => {
            if let Some(report) = app.report() {
                let unix = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let text = match export(
                    Path::new("."),
                    &session.name,
                    unix,
                    report,
                    format,
                    session.command.lang,
                ) {
                    Ok(path) => format!("Saved {}", path.display()),
                    Err(e) => e,
                };
                app.notify(&text);
            }
        }
        Action::Edit { file, line } => edit(terminal, session, app, &file, line)?,
    }
    Ok(false)
}

fn edit(
    terminal: &mut DefaultTerminal,
    session: &Session<'_>,
    app: &mut App,
    file: &str,
    line: u32,
) -> io::Result<()> {
    if session.saved {
        app.notify("x is not available for a saved Report");
        return Ok(());
    }
    if app.selected_finding().map(|f| f.area) != Some(Area::Code) {
        app.notify("x only opens Code Findings");
        return Ok(());
    }
    let Some(root) = &session.root else {
        app.notify("No scanned folder to open files from");
        return Ok(());
    };
    let Some(home) = os::home() else {
        app.notify(&format!("${} must be set to an absolute path", os::HOME));
        return Ok(());
    };
    let visual = std::env::var("VISUAL").ok();
    let editor = std::env::var("EDITOR").ok();
    let cmd = match editor_command(
        visual.as_deref(),
        editor.as_deref(),
        &home,
        root,
        file,
        line,
    ) {
        Ok(cmd) => cmd,
        Err(e) => {
            app.notify(&e);
            return Ok(());
        }
    };
    // The user's own editor, named by the user's own $VISUAL/$EDITOR, so it
    // keeps the user's environment (TERM, PATH, DISPLAY, locale) the way git
    // and less do: env_clear would break terminal and GUI editors alike.
    // Nothing from the scanned repo reaches the program name or the
    // environment; the file is an absolute, canonical path inside the root.
    let status = suspended(terminal, session.mouse, || {
        std::process::Command::new(&cmd.program)
            .args(&cmd.args)
            .current_dir(&cmd.cwd)
            .status()
    })?;
    match status {
        Ok(status) if status.success() => {}
        Ok(status) => app.notify(&format!("{} exited with {status}", cmd.program)),
        Err(e) => app.notify(&format!("Cannot run {}: {e}", cmd.program)),
    }
    Ok(())
}

/// Leave the TUI (mouse capture, raw mode, alternate screen), run `f`,
/// then come back and clear. `ratatui::try_init` is not called again.
fn suspended<T>(
    terminal: &mut DefaultTerminal,
    mouse: bool,
    f: impl FnOnce() -> T,
) -> io::Result<T> {
    execute!(io::stdout(), DisableMouseCapture, LeaveAlternateScreen)?;
    disable_raw_mode()?;
    let status = f();
    enable_raw_mode()?;
    execute!(io::stdout(), EnterAlternateScreen)?;
    if mouse {
        execute!(io::stdout(), EnableMouseCapture)?;
    }
    terminal.clear()?;
    Ok(status)
}

/// Wheel and left click; true if the screen must be redrawn.
fn on_mouse(app: &mut App, areas: &Areas, mouse: MouseEvent) -> bool {
    let hit = areas.hit(mouse.column, mouse.row);
    match mouse.kind {
        MouseEventKind::ScrollDown | MouseEventKind::ScrollUp => {
            let delta = if mouse.kind == MouseEventKind::ScrollDown {
                1
            } else {
                -1
            };
            let panel = match hit {
                None => None,
                Some(Hit::View(_)) => Some(Panel::View),
                Some(Hit::Path(_)) => Some(Panel::Findings),
                Some(Hit::Step(_)) => Some(Panel::Detail),
                Some(Hit::Finding(_)) => Some(Panel::Findings),
                Some(Hit::Detail) => Some(Panel::Detail),
                Some(Hit::Outside) => return false,
            };
            app.wheel(panel, delta);
            true
        }
        MouseEventKind::Down(MouseButton::Left) => {
            match hit {
                None => return false,
                Some(Hit::Outside) => return app.close_popup(),
                Some(Hit::View(row)) => app.click_view(row),
                Some(Hit::Path(row)) => app.click_path(row),
                Some(Hit::Step(row)) => app.click_step(row),
                Some(Hit::Finding(row)) => app.click_finding(row),
                Some(Hit::Detail) => app.click_detail(),
            }
            true
        }
        _ => false,
    }
}
