//! TUI state and key handling, with no terminal, thread or file access.
//!
//! [`App`] holds the Findings, the View, the filters and the selection, and
//! turns [`KeyEvent`]s into state changes and an [`Action`] for the caller.
//! Everything the screen shows as text (key hints, titles, the Detail lines)
//! comes from here, so `ui.rs` only draws.
//!
//! Display strings go through `display_text` once, when a Finding enters.
//! The Report kept for export is never touched.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use crate::ui::display_text;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use zwei_core::score::hardening_score;
use zwei_core::summary::{area_name, category_name, display_order};
use zwei_core::{
    Area, Category, Confidence, Exposure, Finding, Report, ScanEvent, Severity, Status, Target,
};

/// How long a toast stays on screen.
pub const TOAST_TTL: Duration = Duration::from_secs(3);
/// Rows moved by `PgUp` / `PgDn`.
pub const PAGE: usize = 10;
/// Longest search text.
const MAX_QUERY: usize = 256;

/// `rule_id` of Area Code progress events (see `zwei_code::FILE_PROGRESS_ID`).
const CODE_PROGRESS_ID: &str = "code.file";

/// What the caller must do after a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    None,
    Quit,
    Rescan,
    /// `R` when Host is scanned: leave the TUI, `sudo -v`, rescan as root.
    SudoRescan,
    Export(ExportFormat),
    /// Open `file` (the real path, not the escaped one) at `line`.
    Edit {
        file: String,
        line: u32,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    Markdown,
    Json,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Panel {
    View,
    Findings,
    Detail,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Normal,
    Search,
    DetailPopup,
    FilterMenu,
    ExportMenu,
    Help,
}

/// One entry of the View panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ViewKind {
    All,
    Outside,
    Inside,
    Area(Area),
    Category(Area, Category),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortMode {
    /// `summary::display_order`.
    Severity,
    /// Area first, then `display_order`.
    Area,
}

/// One row of the View panel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewRow {
    pub kind: ViewKind,
    /// 0 for All/Outside/Inside and Areas, 1 for Categories.
    pub depth: u8,
    pub label: String,
    /// Findings with status `fail` in this View; ignores the filters.
    pub fail: usize,
    /// Hardening Score, for Areas that have one.
    pub score: Option<u8>,
}

/// Rows of the FilterMenu.
pub const FILTER_ROWS: usize = 5;

const SEVERITIES: [Severity; 5] = [
    Severity::Info,
    Severity::Low,
    Severity::Medium,
    Severity::High,
    Severity::Critical,
];
const CONFIDENCES: [Confidence; 4] = [
    Confidence::Low,
    Confidence::Medium,
    Confidence::High,
    Confidence::Confirmed,
];

#[derive(Debug, Clone, PartialEq, Eq)]
struct Toast {
    text: String,
    /// Set by the first `tick` after the toast appeared.
    since: Option<Instant>,
}

/// Identity of a Finding for keeping the selection: Fingerprint and place.
type Key = (String, String, u32);

pub struct App {
    raw: Vec<Finding>,
    items: Vec<Finding>,
    hay: Vec<String>,
    report: Option<Report>,
    targets: Vec<Target>,

    scanning: bool,
    /// When the current scan started, for the elapsed-time readout.
    scan_started: Option<Instant>,
    totals: BTreeMap<Area, usize>,
    done: BTreeMap<Area, usize>,
    label: String,

    view: ViewKind,
    open: BTreeSet<Area>,
    min_severity: Severity,
    min_confidence: Confidence,
    show_pass: bool,
    query: String,
    sort: SortMode,

    visible: Vec<usize>,
    selected: Option<usize>,
    /// Identity of the selected Finding, so a refresh can find it again.
    sel_key: Option<Key>,
    detail_scroll: usize,
    /// Width the Detail text wraps at, from the last frame (0 before the first).
    detail_width: u16,
    wide_detail_height: Option<u16>,
    /// The scanned repo as the header shows it (resolved, `~` for home), when
    /// this session scanned one; a saved Report keeps its own path.
    code_root: Option<String>,
    /// A live session with the Host Scanner: `R` rescans with sudo.
    sudo_rescan: bool,

    panel: Panel,
    mode: Mode,
    menu_row: usize,
    export_row: usize,
    toast: Option<Toast>,
}

impl Default for App {
    fn default() -> Self {
        Self::new()
    }
}

impl App {
    pub fn new() -> App {
        App {
            raw: Vec::new(),
            items: Vec::new(),
            hay: Vec::new(),
            report: None,
            targets: Vec::new(),
            scanning: false,
            scan_started: None,
            totals: BTreeMap::new(),
            done: BTreeMap::new(),
            label: String::new(),
            view: ViewKind::All,
            open: BTreeSet::new(),
            min_severity: Severity::Info,
            min_confidence: Confidence::Low,
            show_pass: false,
            query: String::new(),
            sort: SortMode::Severity,
            visible: Vec::new(),
            selected: None,
            sel_key: None,
            detail_scroll: 0,
            detail_width: 0,
            wide_detail_height: None,
            code_root: None,
            sudo_rescan: false,
            panel: Panel::Findings,
            mode: Mode::Normal,
            menu_row: 0,
            export_row: 0,
            toast: None,
        }
    }

    // ---------------------------------------------------------------- data

    /// Forget the old results and wait for new events (a rescan).
    pub fn start_scan(&mut self) {
        self.raw.clear();
        self.items.clear();
        self.hay.clear();
        self.report = None;
        self.targets.clear();
        self.totals.clear();
        self.done.clear();
        self.label.clear();
        self.scanning = true;
        self.scan_started = Some(Instant::now());
        self.mode = Mode::Normal;
        self.refresh();
    }

    pub fn on_event(&mut self, event: ScanEvent) {
        self.on_events([event]);
    }

    /// Take several events at once. The table is sorted and filtered only
    /// once, so a burst of thousands of Findings stays fast.
    pub fn on_events(&mut self, events: impl IntoIterator<Item = ScanEvent>) {
        let before = self.items.len();
        for event in events {
            self.take(None, event);
        }
        if self.items.len() != before {
            self.refresh();
        }
    }

    /// Take events tagged with the Area of the scan that sent them.
    pub fn on_area_events(&mut self, events: impl IntoIterator<Item = (Area, ScanEvent)>) {
        let before = self.items.len();
        for (area, event) in events {
            self.take(Some(area), event);
        }
        if self.items.len() != before {
            self.refresh();
        }
    }

    /// The scan of one Area ended. Not every scan reports progress, so its
    /// share of the progress bar is filled here.
    pub fn area_done(&mut self, area: Area) {
        if let Some(total) = self.totals.get(&area) {
            self.done.insert(area, *total);
        }
    }

    fn take(&mut self, area: Option<Area>, event: ScanEvent) {
        match event {
            ScanEvent::Started {
                target,
                total_rules,
                ..
            } => {
                let area = area.unwrap_or_else(|| target_area(&target));
                self.scanning = true;
                if self.scan_started.is_none() {
                    self.scan_started = Some(Instant::now());
                }
                self.totals.insert(area, total_rules);
                self.done.insert(area, 0);
                self.targets.push(target);
            }
            ScanEvent::Progress {
                index,
                rule_id,
                rule_name,
            } => {
                let area = area.unwrap_or_else(|| {
                    if rule_id == CODE_PROGRESS_ID {
                        Area::Code
                    } else {
                        Area::CodingAgents
                    }
                });
                self.done.insert(area, index);
                self.label = display_text(if rule_name.is_empty() {
                    &rule_id
                } else {
                    &rule_name
                });
            }
            ScanEvent::Finding { finding } => self.push(finding),
            ScanEvent::Finished { .. } => {}
        }
    }

    /// Replace everything with the final, merged, suppressed Report.
    pub fn finish(&mut self, report: Report) {
        self.raw.clear();
        self.items.clear();
        self.hay.clear();
        for f in &report.findings {
            self.push(f.clone());
        }
        self.targets = report.targets.clone();
        self.report = Some(report);
        self.scanning = false;
        self.scan_started = None;
        self.refresh();
    }

    /// A scan failed: show the message and stop scanning.
    pub fn fail(&mut self, message: String) {
        self.scanning = false;
        self.scan_started = None;
        self.notify(&message);
    }

    fn push(&mut self, finding: Finding) {
        let shown = escape_finding(&finding);
        self.hay.push(haystack(&shown));
        self.items.push(shown);
        self.raw.push(finding);
    }

    /// The original Report, for export. `None` until [`App::finish`].
    pub fn report(&self) -> Option<&Report> {
        self.report.as_ref()
    }

    /// Show `text` as a toast (control characters escaped).
    pub fn notify(&mut self, text: &str) {
        self.toast = Some(Toast {
            text: display_text(text),
            since: None,
        });
    }

    /// Advance the clock: the toast disappears 3 seconds after the first tick
    /// that saw it.
    pub fn tick(&mut self, now: Instant) {
        if let Some(toast) = &mut self.toast {
            match toast.since {
                None => toast.since = Some(now),
                Some(since) if now.saturating_duration_since(since) >= TOAST_TTL => {
                    self.toast = None;
                }
                Some(_) => {}
            }
        }
    }

    // ------------------------------------------------------------- queries

    pub fn is_scanning(&self) -> bool {
        self.scanning
    }
    pub fn mode(&self) -> Mode {
        self.mode
    }
    pub fn panel(&self) -> Panel {
        self.panel
    }
    pub fn toast(&self) -> Option<&str> {
        self.toast.as_ref().map(|t| t.text.as_str())
    }
    pub fn targets(&self) -> &[Target] {
        &self.targets
    }
    /// Show `shown` as the repo path in the header (see [`crate::ui::home_relative`]).
    pub fn set_code_root(&mut self, shown: String) {
        self.code_root = Some(shown);
    }
    /// Turn on `R` (rescan with sudo); only a live session with the
    /// Host Scanner does.
    pub fn set_sudo_rescan(&mut self, on: bool) {
        self.sudo_rescan = on;
    }
    pub fn sudo_rescan(&self) -> bool {
        self.sudo_rescan
    }
    pub fn code_root(&self) -> Option<&str> {
        self.code_root.as_deref()
    }
    pub fn view(&self) -> ViewKind {
        self.view
    }
    pub fn query(&self) -> &str {
        &self.query
    }
    pub fn min_severity(&self) -> Severity {
        self.min_severity
    }
    pub fn min_confidence(&self) -> Confidence {
        self.min_confidence
    }
    pub fn show_pass(&self) -> bool {
        self.show_pass
    }
    pub fn sort(&self) -> SortMode {
        self.sort
    }
    pub fn menu_row(&self) -> usize {
        self.menu_row
    }
    pub fn export_row(&self) -> usize {
        self.export_row
    }
    pub fn detail_scroll(&self) -> usize {
        self.detail_scroll
    }
    /// Number of Findings the table shows.
    pub fn visible_count(&self) -> usize {
        self.visible.len()
    }
    /// The Findings the table shows, in order (display copies, escaped).
    pub fn visible(&self) -> impl Iterator<Item = &Finding> {
        self.visible.iter().map(|&i| &self.items[i])
    }
    /// Selected row of the table; always `< visible_count()`.
    pub fn selected(&self) -> Option<usize> {
        self.selected
    }
    pub fn selected_finding(&self) -> Option<&Finding> {
        self.selected_index().map(|i| &self.items[i])
    }
    /// Elapsed time since the current scan started, if it has.
    pub fn scan_elapsed(&self) -> Option<Duration> {
        self.scan_started.map(|s| s.elapsed())
    }
    /// Progress summed over Areas: (done, total).
    pub fn progress(&self) -> (usize, usize) {
        (self.done.values().sum(), self.totals.values().sum())
    }
    /// Progress of one Area: (done, total).
    pub fn area_progress(&self, area: Area) -> (usize, usize) {
        (
            self.done.get(&area).copied().unwrap_or(0),
            self.totals.get(&area).copied().unwrap_or(0),
        )
    }
    /// What is being scanned now (a path or Rule name), escaped.
    pub fn progress_label(&self) -> &str {
        &self.label
    }
    /// Escaped copies of every Finding, in arrival order.
    pub fn findings(&self) -> &[Finding] {
        &self.items
    }

    fn selected_index(&self) -> Option<usize> {
        self.selected.and_then(|r| self.visible.get(r).copied())
    }

    fn key_of(&self, i: usize) -> Key {
        let f = &self.items[i];
        let (file, line) = f
            .location
            .as_ref()
            .map_or((String::new(), 0), |l| (l.file.clone(), l.line));
        (f.fingerprint.clone(), file, line)
    }

    fn in_view(&self, view: ViewKind, f: &Finding) -> bool {
        match view {
            ViewKind::All => true,
            ViewKind::Outside => f.exposure.is_outside(),
            ViewKind::Inside => !f.exposure.is_outside(),
            ViewKind::Area(a) => f.area == a,
            ViewKind::Category(a, c) => f.area == a && f.category == c,
        }
    }

    fn passes(&self, i: usize) -> bool {
        let f = &self.items[i];
        if !self.in_view(self.view, f)
            || f.severity < self.min_severity
            || f.confidence < self.min_confidence
            || (!self.show_pass && f.status == Status::Pass)
        {
            return false;
        }
        self.query.is_empty() || self.hay[i].contains(&self.query.to_lowercase())
    }

    /// Rows of the View panel, with counts that ignore the filters.
    pub fn view_rows(&self) -> Vec<ViewRow> {
        let count = |v: ViewKind| {
            self.items
                .iter()
                .filter(|f| f.status == Status::Fail && self.in_view(v, f))
                .count()
        };
        let row = |kind, depth, label: String, score| ViewRow {
            kind,
            depth,
            label,
            fail: count(kind),
            score,
        };
        let mut rows = vec![
            row(ViewKind::All, 0, "All".into(), None),
            row(ViewKind::Outside, 0, "Outside".into(), None),
            row(ViewKind::Inside, 0, "Inside".into(), None),
        ];
        let areas: BTreeSet<Area> = self.items.iter().map(|f| f.area).collect();
        for area in areas {
            let score = hardening_score(&self.items, area);
            rows.push(row(ViewKind::Area(area), 0, area_name(area).into(), score));
            if self.open.contains(&area) {
                let cats: BTreeSet<Category> = self
                    .items
                    .iter()
                    .filter(|f| f.area == area)
                    .map(|f| f.category)
                    .collect();
                for c in cats {
                    rows.push(row(
                        ViewKind::Category(area, c),
                        1,
                        category_name(c).into(),
                        None,
                    ));
                }
            }
        }
        rows
    }

    pub fn is_open(&self, area: Area) -> bool {
        self.open.contains(&area)
    }

    // ------------------------------------------------------ recomputation

    /// Recompute the visible rows and fix the selection: stay on the same
    /// Finding when it is still shown, otherwise clamp the row.
    fn refresh(&mut self) {
        let old_key = self.sel_key.clone();
        let old_row = self.selected;

        self.fix_view();
        let mut idx: Vec<usize> = (0..self.items.len()).filter(|&i| self.passes(i)).collect();
        let items = &self.items;
        match self.sort {
            SortMode::Severity => idx.sort_by(|&a, &b| display_order(&items[a], &items[b])),
            SortMode::Area => idx.sort_by(|&a, &b| {
                items[a]
                    .area
                    .cmp(&items[b].area)
                    .then_with(|| display_order(&items[a], &items[b]))
            }),
        }
        self.visible = idx;

        let new_row = if self.visible.is_empty() {
            None
        } else {
            let kept = old_key
                .as_ref()
                .and_then(|k| self.visible.iter().position(|&i| &self.key_of(i) == k));
            match kept {
                Some(r) => Some(r),
                None => Some(old_row.unwrap_or(0).min(self.visible.len() - 1)),
            }
        };
        let new_key = new_row.map(|r| self.key_of(self.visible[r]));
        if new_key != old_key {
            self.detail_scroll = 0;
        }
        self.selected = new_row;
        self.sel_key = new_key;
        self.clamp_scroll();
        if self.visible.is_empty() && self.mode == Mode::DetailPopup {
            self.mode = Mode::Normal;
        }
    }

    /// The View must exist and, for a Category, its Area must be open.
    fn fix_view(&mut self) {
        let exists = |app: &App, f: &dyn Fn(&Finding) -> bool| app.items.iter().any(f);
        self.view = match self.view {
            ViewKind::Area(a) if !exists(self, &|f| f.area == a) => ViewKind::All,
            ViewKind::Category(a, c) => {
                if !exists(self, &|f| f.area == a && f.category == c) {
                    ViewKind::All
                } else if !self.open.contains(&a) {
                    ViewKind::Area(a)
                } else {
                    self.view
                }
            }
            v => v,
        };
    }

    fn clamp_scroll(&mut self) {
        let max = self.detail_rows().saturating_sub(1);
        self.detail_scroll = self.detail_scroll.min(max);
    }

    /// Rows the Detail text takes once wrapped at the last drawn width.
    fn detail_rows(&self) -> usize {
        if let Some(height) = self.wide_detail_height {
            return crate::ui::wide_detail(self, self.detail_width, height).len();
        }
        let width = usize::from(self.detail_width);
        self.detail_lines()
            .iter()
            .map(|l| crate::ui::wrap(l, width).len())
            .sum()
    }

    /// Record the width the Detail text was wrapped at (see
    /// [`crate::ui::Areas::detail_text_width`]), so scrolling reaches the last row.
    pub fn set_detail_width(&mut self, width: u16) {
        self.set_detail_layout(width, None);
    }

    pub(crate) fn set_detail_layout(&mut self, width: u16, wide_height: Option<u16>) {
        self.wide_detail_height = wide_height;
        self.detail_width = width;
        self.clamp_scroll();
    }

    fn set_selected(&mut self, row: usize) {
        if self.visible.is_empty() {
            return;
        }
        let row = row.min(self.visible.len() - 1);
        if self.selected != Some(row) {
            self.selected = Some(row);
            self.sel_key = Some(self.key_of(self.visible[row]));
            self.detail_scroll = 0;
        }
    }

    fn move_selected(&mut self, delta: isize) {
        if let Some(cur) = self.selected {
            self.set_selected(cur.saturating_add_signed(delta));
        }
    }

    fn set_view(&mut self, view: ViewKind) {
        self.view = view;
        self.refresh();
    }

    fn move_view(&mut self, target: impl FnOnce(usize, usize) -> usize) {
        let rows = self.view_rows();
        let cur = rows.iter().position(|r| r.kind == self.view).unwrap_or(0);
        let next = target(cur, rows.len()).min(rows.len() - 1);
        self.set_view(rows[next].kind);
    }

    // --------------------------------------------------------------- keys

    pub fn on_key(&mut self, key: KeyEvent) -> Action {
        if key.kind == KeyEventKind::Release {
            return Action::None;
        }
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        if ctrl && key.code == KeyCode::Char('c') {
            return Action::Quit;
        }
        match self.mode {
            Mode::Normal => self.key_normal(key, ctrl),
            Mode::Search => {
                self.key_search(key, ctrl);
                Action::None
            }
            Mode::DetailPopup => {
                self.key_popup(key);
                Action::None
            }
            Mode::FilterMenu => {
                self.key_filter(key);
                Action::None
            }
            Mode::ExportMenu => self.key_export(key),
            Mode::Help => {
                if matches!(
                    key.code,
                    KeyCode::Esc | KeyCode::Enter | KeyCode::Char('?' | 'q')
                ) {
                    self.mode = Mode::Normal;
                }
                Action::None
            }
        }
    }

    fn key_normal(&mut self, key: KeyEvent, ctrl: bool) -> Action {
        let alt = key.modifiers.contains(KeyModifiers::ALT);
        match key.code {
            KeyCode::Char(c) if ctrl || alt => {
                let _ = c;
            }
            KeyCode::Char('q') => return Action::Quit,
            KeyCode::Char('?') => self.mode = Mode::Help,
            KeyCode::Char('1') => self.set_view(ViewKind::All),
            KeyCode::Char('2') => self.set_view(ViewKind::Outside),
            KeyCode::Char('3') => self.set_view(ViewKind::Inside),
            KeyCode::Char('/') => self.mode = Mode::Search,
            KeyCode::Char('f') => {
                self.mode = Mode::FilterMenu;
                self.menu_row = 0;
            }
            KeyCode::Char('e') => {
                if self.report.is_some() {
                    self.mode = Mode::ExportMenu;
                    self.export_row = 0;
                } else {
                    self.notify("Nothing to export yet");
                }
            }
            KeyCode::Char('r') => {
                if self.scanning {
                    self.notify("Scan already running");
                } else {
                    return Action::Rescan;
                }
            }
            KeyCode::Char('R') if self.sudo_rescan => {
                if self.scanning {
                    self.notify("Scan already running");
                } else {
                    return Action::SudoRescan;
                }
            }
            KeyCode::Char('x') => return self.edit_action(),
            KeyCode::Up | KeyCode::Char('k') => self.step(-1),
            KeyCode::Down | KeyCode::Char('j') => self.step(1),
            KeyCode::PageUp => self.step(-(PAGE as isize)),
            KeyCode::PageDown => self.step(PAGE as isize),
            KeyCode::Char('g') => self.jump(false),
            KeyCode::Char('G') => self.jump(true),
            KeyCode::Left | KeyCode::Char('h') => self.panel_left(),
            KeyCode::Right | KeyCode::Char('l') => self.panel_right(),
            KeyCode::Tab => self.cycle_panel(true),
            KeyCode::BackTab => self.cycle_panel(false),
            KeyCode::Enter => self.enter(),
            KeyCode::Esc => {
                if !self.query.is_empty() {
                    self.query.clear();
                    self.refresh();
                } else {
                    self.panel_left();
                }
            }
            _ => {}
        }
        Action::None
    }

    fn edit_action(&mut self) -> Action {
        let loc = self
            .selected_index()
            .and_then(|i| self.raw[i].location.as_ref())
            .map(|l| (l.file.clone(), l.line));
        match loc {
            Some((file, line)) => Action::Edit { file, line },
            None => {
                self.notify("No file location for this Finding");
                Action::None
            }
        }
    }

    /// Up/down by `delta` in the focused panel.
    fn step(&mut self, delta: isize) {
        match self.panel {
            Panel::View => self.move_view(|cur, _| cur.saturating_add_signed(delta)),
            Panel::Findings => self.move_selected(delta),
            Panel::Detail => self.scroll(delta),
        }
    }

    fn jump(&mut self, end: bool) {
        match self.panel {
            Panel::View => self.move_view(|_, len| if end { len - 1 } else { 0 }),
            Panel::Findings => {
                let last = self.visible.len().saturating_sub(1);
                self.set_selected(if end { last } else { 0 });
            }
            Panel::Detail => {
                self.detail_scroll = if end {
                    self.detail_rows().saturating_sub(1)
                } else {
                    0
                };
            }
        }
    }

    fn scroll(&mut self, delta: isize) {
        self.detail_scroll = self.detail_scroll.saturating_add_signed(delta);
        self.clamp_scroll();
    }

    fn panel_left(&mut self) {
        self.panel = match self.panel {
            Panel::View | Panel::Findings => Panel::View,
            Panel::Detail => Panel::Findings,
        };
    }

    fn panel_right(&mut self) {
        self.panel = match self.panel {
            Panel::View => Panel::Findings,
            Panel::Findings | Panel::Detail => Panel::Detail,
        };
    }

    fn cycle_panel(&mut self, forward: bool) {
        self.panel = match (self.panel, forward) {
            (Panel::View, true) | (Panel::Detail, false) => Panel::Findings,
            (Panel::Findings, true) | (Panel::View, false) => Panel::Detail,
            (Panel::Detail, true) | (Panel::Findings, false) => Panel::View,
        };
    }

    fn enter(&mut self) {
        match self.panel {
            Panel::View => match self.view {
                ViewKind::Area(a) => {
                    if !self.open.remove(&a) {
                        self.open.insert(a);
                    }
                    self.refresh();
                }
                _ => self.panel = Panel::Findings,
            },
            Panel::Findings | Panel::Detail => {
                if self.selected.is_some() {
                    self.mode = Mode::DetailPopup;
                }
            }
        }
    }

    fn key_search(&mut self, key: KeyEvent, ctrl: bool) {
        let alt = key.modifiers.contains(KeyModifiers::ALT);
        match key.code {
            KeyCode::Enter => self.mode = Mode::Normal,
            KeyCode::Esc => {
                self.query.clear();
                self.mode = Mode::Normal;
                self.refresh();
            }
            KeyCode::Backspace => {
                self.query.pop();
                self.refresh();
            }
            KeyCode::Char(c)
                if !ctrl && !alt && !c.is_control() && self.query.chars().count() < MAX_QUERY =>
            {
                self.query.push(c);
                self.refresh();
            }
            _ => {}
        }
    }

    fn key_popup(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q') => self.mode = Mode::Normal,
            KeyCode::Up | KeyCode::Char('k') => self.scroll(-1),
            KeyCode::Down | KeyCode::Char('j') => self.scroll(1),
            KeyCode::PageUp => self.scroll(-(PAGE as isize)),
            KeyCode::PageDown => self.scroll(PAGE as isize),
            KeyCode::Char('n') => self.move_selected(1),
            KeyCode::Char('N') => self.move_selected(-1),
            _ => {}
        }
    }

    fn key_filter(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc | KeyCode::Char('f' | 'q') => self.mode = Mode::Normal,
            KeyCode::Up | KeyCode::Char('k') => {
                self.menu_row = (self.menu_row + FILTER_ROWS - 1) % FILTER_ROWS;
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.menu_row = (self.menu_row + 1) % FILTER_ROWS;
            }
            KeyCode::Left | KeyCode::Char('h') => self.change_filter(false),
            KeyCode::Right | KeyCode::Char('l') | KeyCode::Enter | KeyCode::Char(' ') => {
                self.change_filter(true);
            }
            _ => {}
        }
    }

    fn change_filter(&mut self, forward: bool) {
        fn cycle<T: Copy + PartialEq>(all: &[T], cur: T, forward: bool) -> T {
            let i = all.iter().position(|x| *x == cur).unwrap_or(0);
            let n = all.len();
            all[if forward {
                (i + 1) % n
            } else {
                (i + n - 1) % n
            }]
        }
        match self.menu_row {
            0 => self.min_severity = cycle(&SEVERITIES, self.min_severity, forward),
            1 => self.min_confidence = cycle(&CONFIDENCES, self.min_confidence, forward),
            2 => self.show_pass = !self.show_pass,
            3 => {
                self.sort = match self.sort {
                    SortMode::Severity => SortMode::Area,
                    SortMode::Area => SortMode::Severity,
                }
            }
            _ => {
                self.min_severity = Severity::Info;
                self.min_confidence = Confidence::Low;
                self.show_pass = false;
                self.sort = SortMode::Severity;
                self.query.clear();
            }
        }
        self.refresh();
    }

    fn key_export(&mut self, key: KeyEvent) -> Action {
        match key.code {
            KeyCode::Esc | KeyCode::Char('q' | 'e') => self.mode = Mode::Normal,
            KeyCode::Up
            | KeyCode::Down
            | KeyCode::Char('j' | 'k')
            | KeyCode::Left
            | KeyCode::Right
            | KeyCode::Char('h' | 'l')
            | KeyCode::Tab => self.export_row = 1 - self.export_row,
            KeyCode::Enter => {
                self.mode = Mode::Normal;
                return Action::Export(if self.export_row == 0 {
                    ExportFormat::Markdown
                } else {
                    ExportFormat::Json
                });
            }
            _ => {}
        }
        Action::None
    }

    // -------------------------------------------------------------- mouse

    /// Mouse wheel over `panel`, or over the open popup when `None`: moves
    /// the selection of that panel, or scrolls the Detail.
    pub fn wheel(&mut self, panel: Option<Panel>, delta: isize) {
        match (self.mode, panel) {
            (Mode::DetailPopup, None) => self.scroll(delta),
            (Mode::Normal | Mode::Search, Some(Panel::View)) => {
                self.move_view(|cur, _| cur.saturating_add_signed(delta));
            }
            (Mode::Normal | Mode::Search, Some(Panel::Findings)) => self.move_selected(delta),
            (Mode::Normal | Mode::Search, Some(Panel::Detail)) => self.scroll(delta),
            _ => {}
        }
    }

    /// Click on row `row` of the View panel.
    pub fn click_view(&mut self, row: usize) {
        if !matches!(self.mode, Mode::Normal | Mode::Search) {
            return;
        }
        self.panel = Panel::View;
        if let Some(r) = self.view_rows().get(row) {
            let kind = r.kind;
            self.set_view(kind);
        }
    }

    /// Click on row `row` of the Findings table; a click on the selected row
    /// opens the detail popup.
    pub fn click_finding(&mut self, row: usize) {
        if !matches!(self.mode, Mode::Normal | Mode::Search) || row >= self.visible.len() {
            return;
        }
        self.panel = Panel::Findings;
        if self.selected == Some(row) {
            self.mode = Mode::DetailPopup;
        } else {
            self.set_selected(row);
        }
    }

    /// Click inside the Detail panel.
    pub fn click_detail(&mut self) {
        if matches!(self.mode, Mode::Normal | Mode::Search) {
            self.panel = Panel::Detail;
        }
    }

    /// Click outside an open popup or menu: close it. True if one was open.
    pub fn close_popup(&mut self) -> bool {
        match self.mode {
            Mode::DetailPopup | Mode::FilterMenu | Mode::ExportMenu | Mode::Help => {
                self.mode = Mode::Normal;
                true
            }
            Mode::Normal | Mode::Search => false,
        }
    }

    // ---------------------------------------------------- text for ui.rs

    /// Keys for the bottom line: only those that apply now.
    pub fn key_hints(&self) -> Vec<(&'static str, &'static str)> {
        match self.mode {
            Mode::Search => vec![("Enter", "apply"), ("Esc", "clear"), ("Ctrl+C", "quit")],
            Mode::DetailPopup => vec![
                ("↑↓", "scroll"),
                ("n/N", "next/prev"),
                ("Esc", "close"),
                ("Ctrl+C", "quit"),
            ],
            Mode::FilterMenu => vec![
                ("↑↓", "select"),
                ("←→", "change"),
                ("Esc", "close"),
                ("Ctrl+C", "quit"),
            ],
            Mode::ExportMenu => vec![
                ("↑↓", "select"),
                ("Enter", "export"),
                ("Esc", "cancel"),
                ("Ctrl+C", "quit"),
            ],
            Mode::Help => vec![("Esc", "close"), ("Ctrl+C", "quit")],
            Mode::Normal => {
                let mut k = match self.panel {
                    Panel::View => vec![("↑↓", "move"), ("→", "findings"), ("Enter", "open")],
                    Panel::Findings => {
                        vec![("↑↓", "move"), ("←", "view"), ("Enter", "detail")]
                    }
                    Panel::Detail => vec![("↑↓", "scroll"), ("←", "findings"), ("Enter", "popup")],
                };
                if !self.query.is_empty() {
                    k.push(("Esc", "clear search"));
                }
                if self
                    .selected_index()
                    .is_some_and(|i| self.raw[i].location.is_some())
                {
                    k.push(("x", "edit"));
                }
                if !self.scanning {
                    k.push(("r", "rescan"));
                    // Shift+R: easy to miss when only `r` is listed (seen in
                    // the M7 acceptance run).
                    if self.sudo_rescan {
                        k.push(("R", "rescan as root"));
                    }
                }
                if self.report.is_some() {
                    k.push(("e", "export"));
                }
                k.extend([
                    ("/", "search"),
                    ("f", "filter"),
                    ("?", "help"),
                    ("q", "quit"),
                ]);
                k
            }
        }
    }

    /// `Findings 6/24`: shown / all in this View.
    pub fn findings_title(&self) -> String {
        let total = self
            .items
            .iter()
            .filter(|f| self.in_view(self.view, f))
            .count();
        format!("Findings {}/{}", self.visible.len(), total)
    }

    /// Name of a View as shown in the filter label.
    pub fn view_label(&self) -> String {
        match self.view {
            ViewKind::All => "All".into(),
            ViewKind::Outside => "Outside".into(),
            ViewKind::Inside => "Inside".into(),
            ViewKind::Area(a) => area_name(a).into(),
            ViewKind::Category(a, c) => format!("{} / {}", area_name(a), category_name(c)),
        }
    }

    /// `Outside · sev≥LOW · conf≥LOW`: the View and the filters that are on.
    pub fn filter_label(&self) -> String {
        let mut parts = vec![self.view_label()];
        if self.min_severity > Severity::Info {
            parts.push(format!("sev≥{}", severity_label(self.min_severity)));
        }
        if self.min_confidence > Confidence::Low {
            parts.push(format!("conf≥{}", confidence_label(self.min_confidence)));
        }
        if self.show_pass {
            parts.push("pass shown".into());
        }
        if !self.query.is_empty() {
            parts.push(format!("\"{}\"", display_text(&self.query)));
        }
        if self.sort == SortMode::Area {
            parts.push("by Area".into());
        }
        parts.join(" · ")
    }

    /// Why the table is empty, with the keys that help; `None` when it is not.
    pub fn empty_reason(&self) -> Option<String> {
        if !self.visible.is_empty() {
            return None;
        }
        if self.items.is_empty() {
            return Some(if self.scanning {
                "Waiting for results…".into()
            } else {
                "No Findings".into()
            });
        }
        if !self.items.iter().any(|f| self.in_view(self.view, f)) {
            return Some(format!("No Findings in {}", self.view_label()));
        }
        let mut hints = vec!["f filters"];
        if !self.query.is_empty() {
            hints.push("Esc clears search");
        }
        hints.push("1 shows All");
        Some(format!(
            "All Findings are filtered out · {}",
            hints.join(" · ")
        ))
    }

    /// Lines of the Detail panel for the selected Finding (escaped).
    pub fn detail_lines(&self) -> Vec<String> {
        let Some(i) = self.selected_index() else {
            return Vec::new();
        };
        let f = &self.items[i];
        let mut out = vec![format!(
            "{} · {} · {} / {} · confidence {}",
            severity_label(f.severity),
            exposure_label(f.exposure),
            area_name(f.area),
            category_name(f.category),
            confidence_label(f.confidence).to_lowercase(),
        )];
        if f.status != Status::Fail {
            out.push(format!("status {}", status_label(f.status)));
        }
        out.push(f.title.clone());
        out.push(String::new());
        out.extend(f.description.lines().map(str::to_string));
        if !f.evidence.is_empty() {
            out.push(String::new());
            out.push("Evidence".into());
            out.extend(f.evidence.iter().map(|e| format!("  {e}")));
        }
        if let Some(l) = &f.location {
            out.push(String::new());
            out.push(format!("{}:{}", l.file, l.line));
            out.extend(l.snippet.iter().map(|s| format!("  {s}")));
        }
        if let Some(h) = &f.http {
            out.push(String::new());
            out.push(format!("{} {} → {}", h.method, h.url, h.status));
            out.extend(h.request_headers.iter().map(|s| format!("  > {s}")));
            out.extend(h.response_headers.iter().map(|s| format!("  < {s}")));
            out.extend(h.body_excerpt.lines().map(|s| format!("  {s}")));
        }
        if !f.remediation.is_empty() {
            out.push(String::new());
            out.push("Remediation".into());
            out.extend(f.remediation.lines().map(str::to_string));
        }
        for a in &f.assumptions {
            out.push(String::new());
            out.push(format!("Assumption: {a}"));
        }
        out
    }

    /// The matched source line of the selected Code Finding, rendered exactly
    /// as it appears in [`Self::detail_lines`] (two-space indent included),
    /// for the snippet highlight. `None` when there is no Code location.
    ///
    /// The snippet is the ±2 lines around the match, so the matched line is
    /// the middle one — index `min(line - 1, 2)` once the clamp at the start
    /// of the file is accounted for.
    pub fn snippet_match_line(&self) -> Option<String> {
        let l = self.selected_finding()?.location.as_ref()?;
        let line0 = l.line.saturating_sub(1) as usize;
        let idx = line0.min(2);
        l.snippet.get(idx).map(|s| format!("  {s}"))
    }
}

fn target_area(t: &Target) -> Area {
    match t {
        Target::Codebase { .. } => Area::Code,
        Target::CodingAgents { .. } => Area::CodingAgents,
        Target::Host(_) => Area::Host,
        Target::Web { .. } => Area::Web,
        Target::CloudAccount { .. } => Area::CloudAccount,
    }
}

pub fn severity_label(s: Severity) -> &'static str {
    match s {
        Severity::Info => "INFO",
        Severity::Low => "LOW",
        Severity::Medium => "MEDIUM",
        Severity::High => "HIGH",
        Severity::Critical => "CRITICAL",
    }
}

pub fn confidence_label(c: Confidence) -> &'static str {
    match c {
        Confidence::Low => "LOW",
        Confidence::Medium => "MEDIUM",
        Confidence::High => "HIGH",
        Confidence::Confirmed => "CONFIRMED",
    }
}

pub fn exposure_label(e: Exposure) -> &'static str {
    match e {
        Exposure::Internet => "internet",
        Exposure::Repo => "repo",
        Exposure::Content => "content",
        Exposure::Network => "network",
        Exposure::Local => "local",
    }
}

pub fn status_label(s: Status) -> &'static str {
    match s {
        Status::Pass => "pass",
        Status::Fail => "fail",
        Status::Info => "info",
        Status::Skipped => "skipped",
        Status::Error => "error",
    }
}

fn haystack(f: &Finding) -> String {
    let mut s = format!("{}\n{}\n{}", f.rule_id, f.title, f.description);
    for e in &f.evidence {
        s.push('\n');
        s.push_str(e);
    }
    s.to_lowercase()
}

/// A copy of `f` for display: every string went through `display_text`.
fn escape_finding(f: &Finding) -> Finding {
    let e = |s: &String| display_text(s);
    // Line breaks stay in the texts the Detail panel shows line by line.
    let lines = |s: &String| s.lines().map(display_text).collect::<Vec<_>>().join("\n");
    let ev = |v: &Vec<String>| v.iter().map(|s| display_text(s)).collect::<Vec<_>>();
    let mut out = f.clone();
    out.rule_id = e(&f.rule_id);
    out.assumptions = ev(&f.assumptions);
    out.title = e(&f.title);
    out.description = lines(&f.description);
    out.evidence = ev(&f.evidence);
    out.remediation = lines(&f.remediation);
    if let Some(l) = &mut out.location {
        l.file = e(&l.file);
        l.snippet = ev(&l.snippet);
    }
    if let Some(h) = &mut out.http {
        h.method = e(&h.method);
        h.url = e(&h.url);
        h.request_headers = ev(&h.request_headers);
        h.response_headers = ev(&h.response_headers);
        h.body_excerpt = lines(&h.body_excerpt);
    }
    out
}
