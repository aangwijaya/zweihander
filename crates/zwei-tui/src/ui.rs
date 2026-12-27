//! Draws the `App` with ratatui and records the panel and row `Rect`s so the
//! caller can hit-test mouse clicks ([`Areas::hit`]).
//!
//! Only drawing: `App` state is left untouched. Everything that changes on a
//! key press lives in `app.rs`; everything the screen shows as text comes from
//! there too, so this module just lays it out and colours it.

use std::time::Duration;

use ratatui::Frame;
use ratatui::buffer::CellWidth;
use ratatui::layout::{Constraint, Layout, Position, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Cell, Clear, Gauge, HighlightSpacing, Paragraph, Row, Scrollbar,
    ScrollbarState, Table, TableState,
};

use zwei_core::summary::{area_name, category_name, scores};
use zwei_core::text::escape_invisible;
use zwei_core::{Coverage, CoverageState, Finding, Lang, Severity, Status, Target};

use crate::app::{
    App, Mode, Panel, PathLineKind, SortMode, ViewKind, ViewRow, confidence_label, exposure_label,
    path_target, severity_label, status_label,
};
use crate::theme;

/// Smallest terminal the panels are drawn for.
const MIN_WIDTH: u16 = 60;
const MIN_HEIGHT: u16 = 15;
/// Width of the View column.
const VIEW_WIDTH: u16 = 27;
/// Target, summary and spacing.
const HEADER_HEIGHT: u16 = 3;
/// Height of the Progress block while scanning.
const PROGRESS_HEIGHT: u16 = 3;
/// Width of the Findings table scrollbar column.
const SCROLLBAR_WIDTH: u16 = 1;

/// Where a click landed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hit {
    /// A row of the View panel, index into `App::view_rows()`.
    View(usize),
    /// A row of the Findings table, index into `App::visible()`.
    Finding(usize),
    /// A row of the Attack Path list, index into `App::attack_paths()`.
    Path(usize),
    /// A step of the open Attack Path, index into its steps.
    Step(usize),
    /// The Detail panel.
    Detail,
    /// Anywhere else: borders, header, gutters, the button bar.
    Outside,
}

/// The `Rect`s the last [`draw`] produced, for mouse hit-testing and border
/// checks. The panel rects include their border; `detail_inner` is the Detail
/// panel's content area.
#[derive(Debug, Clone, Default)]
pub struct Areas {
    header: Rect,
    view: Rect,
    findings: Rect,
    detail: Rect,
    detail_inner: Rect,
    /// Width the Detail text wraps at: the popup's when it is open.
    detail_text_width: u16,
    pub(crate) wide_detail_height: Option<u16>,
    view_offset: usize,
    view_rows: Vec<Rect>,
    path_offset: usize,
    path_rows: Vec<Rect>,
    step_rows: Vec<(usize, Rect)>,
    findings_offset: usize,
    findings_rows: Vec<Rect>,
    popup: Option<Rect>,
}

impl Areas {
    /// The Header panel, border included.
    pub fn header(&self) -> Rect {
        self.header
    }
    /// The View panel, border included.
    pub fn view_panel(&self) -> Rect {
        self.view
    }
    /// The Findings panel, border included.
    pub fn findings_panel(&self) -> Rect {
        self.findings
    }
    /// The Detail panel, border included.
    pub fn detail_panel(&self) -> Rect {
        self.detail
    }
    /// The Detail panel's content area (no border).
    pub fn detail_inner(&self) -> Rect {
        self.detail_inner
    }

    /// Width the Detail text wraps at; pass it to [`App::set_detail_width`].
    pub fn detail_text_width(&self) -> u16 {
        self.detail_text_width
    }

    /// What the mouse at `(col, row)` points at, accounting for table scroll.
    ///
    /// While a popup is open only the popup matters: a click inside it is
    /// `None`, outside it is [`Hit::Outside`].
    pub fn hit(&self, col: u16, row: u16) -> Option<Hit> {
        let pos = Position::new(col, row);
        if let Some(popup) = self.popup {
            return if popup.contains(pos) {
                None
            } else {
                Some(Hit::Outside)
            };
        }
        for (i, rect) in self.view_rows.iter().enumerate() {
            if rect.contains(pos) {
                return Some(Hit::View(self.view_offset + i));
            }
        }
        for (i, rect) in self.path_rows.iter().enumerate() {
            if rect.contains(pos) {
                return Some(Hit::Path(self.path_offset + i));
            }
        }
        for (i, rect) in self.findings_rows.iter().enumerate() {
            if rect.contains(pos) {
                return Some(Hit::Finding(self.findings_offset + i));
            }
        }
        for &(step, rect) in &self.step_rows {
            if rect.contains(pos) {
                return Some(Hit::Step(step));
            }
        }
        if self
            .detail
            .inner(ratatui::layout::Margin::new(1, 1))
            .contains(pos)
        {
            return Some(Hit::Detail);
        }
        Some(Hit::Outside)
    }
}

/// Render the whole screen into `frame` and return the areas for hit-testing.
pub fn draw(frame: &mut Frame, app: &App) -> Areas {
    let size = frame.area();
    if size.width < MIN_WIDTH || size.height < MIN_HEIGHT {
        let msg = format!(
            "Terminal too small ({}x{}, need {}x{})",
            size.width, size.height, MIN_WIDTH, MIN_HEIGHT
        );
        let line = Rect::new(size.x, size.y + size.height / 2, size.width, 1);
        frame.render_widget(
            Paragraph::new(msg).style(theme::muted_style()).centered(),
            line,
        );
        return Areas::default();
    }

    let wide = size.width >= 120;
    let key_height = if app.mode() == Mode::Normal && size.height >= 22 {
        2
    } else {
        1
    };
    let header_h = HEADER_HEIGHT + u16::from(wide && size.height >= 22);
    let (header, progress, main, keys) = if app.is_scanning() {
        let [header, progress, main, keys] = Layout::vertical([
            Constraint::Length(header_h),
            Constraint::Length(PROGRESS_HEIGHT),
            Constraint::Fill(1),
            Constraint::Length(key_height),
        ])
        .areas(size);
        (header, Some(progress), main, keys)
    } else {
        let [header, main, keys] = Layout::vertical([
            Constraint::Length(header_h),
            Constraint::Fill(1),
            Constraint::Length(key_height),
        ])
        .areas(size);
        (header, None, main, keys)
    };

    // Match the demo at 120 (24/52/44) and 160 (27/73/60) columns.
    let view_width = if wide && size.width < 160 {
        24
    } else {
        VIEW_WIDTH
    };
    let [view_area, right] =
        Layout::horizontal([Constraint::Length(view_width), Constraint::Fill(1)]).areas(main);
    let [findings_area, detail_area] = if wide {
        let table_width = 52 + (size.width - 120).min(40) * 21 / 40;
        Layout::horizontal([Constraint::Length(table_width), Constraint::Fill(1)]).areas(right)
    } else {
        Layout::vertical([Constraint::Length(right.height / 2), Constraint::Fill(1)]).areas(right)
    };

    render_header(frame, header, app);
    if let Some(progress) = progress {
        render_progress(frame, progress, app);
    }

    let show_area = findings_area.width >= 70;
    let (view_offset, view_row_rects) = render_view(frame, view_area, app);
    let (findings_offset, findings_row_rects, path_offset, path_row_rects) =
        if app.view() == ViewKind::AttackPaths {
            let (offset, rows) = render_paths(frame, findings_area, app);
            (0, Vec::new(), offset, rows)
        } else if wide {
            let (offset, rows) = render_wide_findings(frame, findings_area, app);
            (offset, rows, 0, Vec::new())
        } else {
            let (offset, rows) = render_findings(frame, findings_area, app, show_area);
            (offset, rows, 0, Vec::new())
        };
    let (detail_rect, step_rows) = render_detail(frame, detail_area, app, wide);
    render_key_bar(frame, keys, app);

    let popup = render_popup(frame, size, app);
    render_toast(frame, size, app);

    Areas {
        header,
        view: view_area,
        findings: findings_area,
        detail: detail_area,
        detail_inner: detail_rect,
        wide_detail_height: wide.then_some(match (app.mode(), popup) {
            (Mode::DetailPopup, Some(p)) => p.height,
            _ => detail_area.height,
        }),
        detail_text_width: match (app.mode(), popup) {
            (Mode::DetailPopup, Some(p)) => p.width.saturating_sub(if wide { 4 } else { 2 }),
            _ => detail_rect.width,
        },
        view_offset,
        view_rows: view_row_rects,
        path_offset,
        path_rows: path_row_rects,
        step_rows,
        findings_offset,
        findings_rows: findings_row_rects,
        popup,
    }
}

// -------------------------------------------------------------- helpers

fn border_style(focused: bool) -> Style {
    Style::new().fg(if focused {
        theme::ACCENT
    } else {
        theme::BORDER
    })
}

fn title_style(focused: bool) -> Style {
    if focused {
        Style::new()
            .fg(theme::INK)
            .bg(theme::TEXT)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::new().fg(theme::TEXT)
    }
}

/// A border title block with the shared look, plus the focus colour.
fn panel_block(title: &str, focused: bool) -> Block<'static> {
    Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(border_style(focused))
        .title_top(Line::styled(format!(" {title} "), title_style(focused)))
}

/// `path` for the header: `~` or `~/…` when it lies inside `home`, as is otherwise.
pub fn home_relative(path: &std::path::Path, home: Option<&std::path::Path>) -> String {
    if let Some(home) = home.filter(|h| h.is_absolute() && h.parent().is_some())
        && let Ok(rest) = path.strip_prefix(home)
    {
        return if rest.as_os_str().is_empty() {
            "~".to_string()
        } else {
            format!("~{}{}", std::path::MAIN_SEPARATOR, rest.display())
        };
    }
    path.display().to_string()
}

/// Core keeps tabs in reports. Ratatui needs printable cells before measuring
/// or wrapping lines, so expand tabs only in the terminal's display copy.
pub(crate) fn display_text(s: &str) -> String {
    let escaped = escape_invisible(s);
    if escaped.contains('\t') {
        escaped.replace('\t', "    ")
    } else {
        escaped
    }
}

/// Display width in terminal cells.
pub fn width_of(s: &str) -> usize {
    s.cell_width() as usize
}

/// `s` broken into rows of at most `width` cells, at the last space where
/// possible and mid-word otherwise. The Detail panel and popup render these
/// rows, and [`App`] counts them to bound scrolling, so both agree.
/// `width == 0` (not drawn yet) keeps `s` as one row.
pub fn wrap(s: &str, width: usize) -> Vec<String> {
    if width == 0 || width_of(s) <= width {
        return vec![s.to_string()];
    }
    let mut rows = Vec::new();
    let mut row = String::new();
    let mut used = 0;
    // Byte index of the last space in `row` that a row may break at.
    let mut space: Option<usize> = None;
    for c in s.chars() {
        let w = char_width(c);
        while used + w > width && !row.is_empty() {
            match space.take() {
                Some(at) => {
                    let rest = row[at + 1..].to_string();
                    row.truncate(at);
                    rows.push(std::mem::replace(&mut row, rest));
                }
                None => rows.push(std::mem::take(&mut row)),
            }
            used = width_of(&row);
        }
        if c == ' ' {
            if row.is_empty() && !rows.is_empty() {
                continue;
            }
            // Never break inside the leading indent: that would leave an empty row.
            if !row.trim_start().is_empty() {
                space = Some(row.len());
            }
        }
        row.push(c);
        used += w;
    }
    rows.push(row);
    rows
}

fn char_width(c: char) -> usize {
    let mut buf = [0u8; 4];
    c.encode_utf8(&mut buf).cell_width() as usize
}

/// `s` cut to at most `max` cells, with a trailing `…` when anything was cut.
/// Wide characters (CJK, emoji) count as two cells.
pub fn truncate(s: &str, max: usize) -> String {
    if max == 0 {
        return String::new();
    }
    if width_of(s) <= max {
        return s.to_string();
    }
    let mut out = String::new();
    let mut used = 0;
    for c in s.chars() {
        let w = char_width(c);
        if used + w + 1 > max {
            break;
        }
        out.push(c);
        used += w;
    }
    out.push('…');
    out
}

const SPINNER_FRAMES: [char; 10] = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];

/// Spinner frame for an elapsed time, advancing every 100 ms.
pub fn spinner_char(elapsed: Duration) -> char {
    SPINNER_FRAMES[(elapsed.as_millis() / 100) as usize % SPINNER_FRAMES.len()]
}

/// `3.4s`: elapsed time with one decimal, for the Progress label.
pub fn elapsed_label(elapsed: Duration) -> String {
    format!("{:.1}s", elapsed.as_secs_f64())
}

fn centered(area: Rect, width_pct: u16, height_pct: u16) -> Rect {
    let [_, mid, _] = Layout::vertical([
        Constraint::Percentage((100 - height_pct) / 2),
        Constraint::Percentage(height_pct),
        Constraint::Percentage((100 - height_pct) / 2),
    ])
    .areas::<3>(area);
    let [_, center, _] = Layout::horizontal([
        Constraint::Percentage((100 - width_pct) / 2),
        Constraint::Percentage(width_pct),
        Constraint::Percentage((100 - width_pct) / 2),
    ])
    .areas::<3>(mid);
    center
}

fn centered_fixed(area: Rect, width: u16, height: u16) -> Rect {
    let w = width.min(area.width);
    let h = height.min(area.height);
    Rect::new(
        area.x + (area.width - w) / 2,
        area.y + (area.height - h) / 2,
        w,
        h,
    )
}

/// The target summary `Header` shows after the name: repo path + commit, or
/// host + OS + privilege, and so on.
fn target_summary(targets: &[Target], code_root: Option<&str>) -> String {
    let mut parts = Vec::new();
    for target in targets {
        match target {
            Target::Codebase {
                path, git_commit, ..
            } => {
                let mut s = display_text(code_root.unwrap_or(path));
                if let Some(commit) = git_commit {
                    let short: String = display_text(commit).chars().take(7).collect();
                    s.push_str(&format!(" · git {short}"));
                }
                parts.push(s);
            }
            Target::CodingAgents { users, platform } => {
                if !users.is_empty() {
                    parts.push(display_text(&users.join(", ")));
                }
                if !platform.is_empty() {
                    parts.push(display_text(platform));
                }
            }
            // The privilege state follows as its own span (see `privilege_spans`).
            Target::Host(info) => {
                parts.push(format!(
                    "{} · {} · {}",
                    display_text(&info.hostname),
                    display_text(&info.os),
                    display_text(&info.kernel),
                ));
            }
            Target::Web { targets, .. } => {
                parts.push(format!("{} web target(s)", targets.len()));
            }
            Target::CloudAccount { provider, account } => {
                parts.push(format!(
                    "{} · {}",
                    display_text(provider),
                    display_text(account)
                ));
            }
        }
    }
    // Before the Code scan reports its Target, still show which repo is being scanned.
    if let Some(root) = code_root
        && !targets.iter().any(|t| matches!(t, Target::Codebase { .. }))
    {
        parts.insert(0, display_text(root));
    }
    parts.join(" · ")
}

const SEV_ORDER: [Severity; 5] = [
    Severity::Critical,
    Severity::High,
    Severity::Medium,
    Severity::Low,
    Severity::Info,
];

fn sev_short(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "crit",
        Severity::High => "high",
        Severity::Medium => "med",
        Severity::Low => "low",
        Severity::Info => "info",
    }
}

/// The Coverage of each Codebase Target.
fn coverages(app: &App) -> impl Iterator<Item = &Coverage> {
    app.targets().iter().filter_map(|t| match t {
        Target::Codebase { coverage, .. } => Some(coverage),
        _ => None,
    })
}

/// The Header content: `partial` when a Code scan missed text,
/// Outside/Inside fail counts per Severity, Hardening Scores, and the
/// `ctx`/`supp` marker when context or suppression is applied.
fn header_content(app: &App) -> Line<'static> {
    let findings = app.findings();
    let mut segments: Vec<Vec<Span<'static>>> = Vec::new();

    // First, so a narrow terminal does not cut it off.
    if coverages(app).any(|c| c.state == CoverageState::Partial) {
        segments.push(vec![Span::styled("partial", Style::new().fg(theme::WARN))]);
    }

    for outside in [true, false] {
        let mut counts = [0usize; 5];
        for f in findings
            .iter()
            .filter(|f| f.status == Status::Fail && f.exposure.is_outside() == outside)
        {
            if let Some(i) = SEV_ORDER.iter().position(|&s| s == f.severity) {
                counts[i] += 1;
            }
        }
        let mut seg = vec![Span::styled(
            format!(
                "{} {:02}",
                if outside { "Outside" } else { "Inside" },
                counts.iter().sum::<usize>()
            ),
            Style::new().fg(theme::TEXT),
        )];
        for (i, &severity) in SEV_ORDER.iter().enumerate() {
            if counts[i] > 0 {
                seg.push(Span::styled(
                    format!("  {} {}", counts[i], sev_short(severity)),
                    Style::new().fg(theme::TEXT),
                ));
            }
        }
        segments.push(seg);
    }

    for (area, score) in scores(findings) {
        segments.push(vec![
            Span::styled(area_name(area), Style::new().fg(theme::TEXT)),
            Span::styled(" hardening", Style::new().fg(theme::MUTED)),
            Span::raw(" "),
            Span::styled(score.to_string(), theme::score_style(score)),
        ]);
    }

    let (ctx, supp) = app
        .report()
        .map_or((0, 0), |r| (r.applied_context.len(), r.suppressed.len()));
    if ctx > 0 || supp > 0 {
        let mut parts = Vec::new();
        if ctx > 0 {
            parts.push(format!("ctx {ctx}"));
        }
        if supp > 0 {
            parts.push(format!("supp {supp}"));
        }
        segments.push(vec![Span::styled(parts.join(" · "), theme::muted_style())]);
    }

    let mut spans = Vec::new();
    for (i, seg) in segments.into_iter().enumerate() {
        if i > 0 {
            spans.push(Span::raw("  "));
        }
        spans.extend(seg);
    }
    Line::from(spans)
}

/// The privilege state of each Host Target: `root`, or `unprivileged` in
/// yellow, with `— press R` when `R` can rescan with sudo.
fn privilege_spans(app: &App) -> Vec<Span<'static>> {
    let mut spans = Vec::new();
    for target in app.targets() {
        let Target::Host(info) = target else {
            continue;
        };
        spans.push(Span::styled(" · ", Style::new().fg(theme::TEXT)));
        if info.euid == 0 {
            spans.push(Span::styled("root", Style::new().fg(theme::TEXT)));
        } else if app.sudo_rescan() {
            spans.push(Span::styled(
                "unprivileged — press R",
                Style::new().fg(theme::WARN),
            ));
        } else {
            spans.push(Span::styled("unprivileged", Style::new().fg(theme::WARN)));
        }
    }
    spans
}

fn render_header(frame: &mut Frame, area: Rect, app: &App) {
    let mut title = vec![
        Span::styled(" ZWEIHANDER ", title_style(true)),
        Span::styled(" / ", Style::new().fg(theme::MUTED)),
        Span::styled(
            target_summary(app.targets(), app.code_root()),
            Style::new().fg(theme::TEXT),
        ),
    ];
    title.extend(privilege_spans(app));
    frame.render_widget(Line::from(title), Rect::new(area.x, area.y, area.width, 1));
    frame.render_widget(
        header_content(app),
        Rect::new(area.x + 1, area.bottom() - 2, area.width - 2, 1),
    );
}

fn render_progress(frame: &mut Frame, area: Rect, app: &App) {
    let (done, total) = app.progress();
    let ratio = if total == 0 {
        0.0
    } else {
        (done.min(total) as f64 / total as f64).clamp(0.0, 1.0)
    };
    let elapsed = app.scan_elapsed().unwrap_or_default();
    let label = format!(
        "{} {done}/{total} · {} · {}",
        spinner_char(elapsed),
        app.progress_label(),
        elapsed_label(elapsed),
    );
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(theme::BORDER))
        .title_top(Line::styled("Scanning", Style::new().fg(theme::TEXT)));
    frame.render_widget(
        Gauge::default()
            .block(block)
            .ratio(ratio)
            .gauge_style(Style::new().fg(theme::TEXT))
            .label(Span::styled(label, Style::new().fg(theme::TEXT))),
        area,
    );
}

fn render_view(frame: &mut Frame, area: Rect, app: &App) -> (usize, Vec<Rect>) {
    let focused = app.panel() == Panel::View;
    let rows = app.view_rows();
    let selected = rows.iter().position(|r| r.kind == app.view()).unwrap_or(0);
    let block = panel_block("View", focused);
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let spaced = frame.area().width >= 120 && inner.height >= 10;
    let row_y = |i: usize| if spaced { 1 + i + i / 4 } else { i };
    let height = (0..inner.height as usize)
        .take_while(|&i| row_y(i) < inner.height as usize)
        .count();
    let offset = if height == 0 {
        0
    } else {
        selected.saturating_sub(height - 1)
    };
    let shown = rows.len().saturating_sub(offset).min(height);
    let mut rects = Vec::with_capacity(shown);
    for i in 0..shown {
        let y = inner.y + row_y(i) as u16;
        let rect = Rect::new(inner.x, y, inner.width, 1);
        frame.render_widget(
            view_row_line(
                &rows[offset + i],
                offset + i == selected,
                inner.width,
                spaced.then_some(app),
            ),
            rect,
        );
        rects.push(rect);
    }
    (offset, rects)
}

fn view_row_line(row: &ViewRow, selected: bool, width: u16, wide: Option<&App>) -> Line<'static> {
    if let Some(app) = wide {
        let prefix = match row.kind {
            ViewKind::All => "1 ",
            ViewKind::Outside => "2 ",
            ViewKind::Inside => "3 ",
            ViewKind::AttackPaths => "4 ",
            ViewKind::Area(a) if app.is_open(a) => "− ",
            ViewKind::Area(_) => "+ ",
            ViewKind::Category(_, _) => "  ",
        };
        let score = row.score.map(|n| format!(" {n}")).unwrap_or_default();
        let right = format!("{:02}{score} ", row.fail);
        let room = (width as usize).saturating_sub(right.len());
        let label = truncate(&format!(" {prefix}{}", row.label), room.saturating_sub(1));
        let pad = " ".repeat(room.saturating_sub(width_of(&label)));
        let style = if selected && app.panel() == Panel::View {
            title_style(true)
        } else if selected {
            theme::selected_style().fg(ratatui::style::Color::White)
        } else {
            theme::muted_style()
        };
        return Line::styled(format!("{label}{pad}{right}"), style);
    }
    let indent = if row.depth > 0 { "  " } else { "" };
    let prefix = match row.kind {
        ViewKind::All => "1 ",
        ViewKind::Outside => "2 ",
        ViewKind::Inside => "3 ",
        ViewKind::AttackPaths => "4 ",
        _ => "",
    };
    let count = row.fail.to_string();
    let score = row.score.map(|s| s.to_string());

    let right_width = width_of(&count) + score.as_ref().map_or(0, |s| 1 + width_of(s));
    let label_max = (width as usize)
        .saturating_sub(right_width)
        .saturating_sub(1);
    let label = truncate(&format!("{indent}{prefix}{}", row.label), label_max);
    let label_width = width_of(&label);
    let pad = (width as usize).saturating_sub(1 + label_width + right_width);

    let mut spans = vec![Span::raw(" ")];
    spans.push(Span::raw(label));
    spans.push(Span::raw(" ".repeat(pad)));
    spans.push(Span::styled(count, Style::new().fg(theme::TEXT)));
    if let Some(score) = score {
        spans.push(Span::raw(" "));
        spans.push(Span::styled(
            score,
            theme::score_style(row.score.unwrap_or(0)),
        ));
    }
    Line::from(spans).style(if selected {
        theme::selected_style()
    } else {
        Style::default()
    })
}

/// A one-cell gutter separates the cursor from the first column.
/// Only lay out visible rows, with the selection centred between the ends.
fn render_wide_findings(frame: &mut Frame, area: Rect, app: &App) -> (usize, Vec<Rect>) {
    let focused = app.panel() == Panel::Findings;
    let stride = if area.height >= 21 { 2 } else { 1 };
    let capacity = usize::from(area.height.saturating_sub(4) / stride);
    let count = app.visible_count();
    let pos = app.selected().unwrap_or(0);
    let offset = pos
        .saturating_sub(capacity / 2)
        .min(count.saturating_sub(capacity));
    let mut block = panel_block(&app.findings_title(), focused);
    if area.height < 16 && app.filter_label() != app.view_label() {
        block = block.title_top(
            Line::styled(
                truncate(&app.filter_label(), area.width as usize - 24),
                theme::muted_style(),
            )
            .right_aligned(),
        );
    }
    if count > capacity {
        block = block.title_bottom(
            Line::styled(
                format!(" {:02} / {count:02} ", pos + 1),
                theme::muted_style(),
            )
            .right_aligned(),
        );
    }
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let number_width = count.to_string().len().max(3);
    let title_width = usize::from(area.width) - 20 - number_width;
    let header = format!("  {:number_width$} Sev  Exposure  Finding", "#");
    frame.render_widget(Line::styled(header, theme::muted_style()), inner);
    if let Some(reason) = app.empty_reason() {
        frame.render_widget(
            Line::styled(reason, theme::muted_style()),
            Rect::new(inner.x + 1, inner.y + 2, inner.width - 1, 1),
        );
    }
    let mut hits = Vec::with_capacity(capacity.min(count));
    for (j, f) in app.visible().skip(offset).take(capacity).enumerate() {
        let index = offset + j;
        let selected = index == pos;
        let y = inner.y + 2 + j as u16 * stride;
        let rect = Rect::new(inner.x, y, inner.width, 1);
        let cursor = if selected && focused {
            Span::styled(
                ">",
                Style::new()
                    .fg(ratatui::style::Color::White)
                    .bg(theme::POINTER),
            )
        } else if selected {
            Span::styled(">", theme::muted_style())
        } else {
            Span::raw(" ")
        };
        let severity = if f.status == Status::Fail {
            sev_short(f.severity).to_uppercase()
        } else {
            match f.status {
                Status::Skipped => "SKIP".into(),
                Status::Error => "ERR".into(),
                _ => status_label(f.status).to_uppercase(),
            }
        };
        let meta = if selected {
            Style::new().fg(ratatui::style::Color::White)
        } else {
            theme::muted_style()
        };
        let number = format!("{:02}", index + 1);
        let line = Line::from(vec![
            cursor,
            Span::styled(format!(" {number:number_width$} "), meta),
            Span::styled(format!("{severity:4}"), meta),
            Span::styled(format!(" {:10}", exposure_label(f.exposure)), meta),
            Span::raw(truncate(&f.title, title_width - 1)),
        ]);
        let style = if selected {
            theme::selected_style().fg(ratatui::style::Color::White)
        } else {
            Style::new().fg(theme::TEXT)
        };
        frame.render_widget(Paragraph::new(line).style(style), rect);
        hits.push(rect);
    }
    (offset, hits)
}

fn render_paths(frame: &mut Frame, area: Rect, app: &App) -> (usize, Vec<Rect>) {
    let focused = app.panel() == Panel::Findings;
    let block = panel_block(&app.findings_title(), focused);
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height == 0 || inner.width == 0 {
        return (0, Vec::new());
    }
    if let Some(reason) = app.empty_reason() {
        frame.render_widget(
            Paragraph::new(reason).style(Style::new().fg(theme::MUTED)),
            inner,
        );
        return (0, Vec::new());
    }
    let paths = app.attack_paths();
    let count = paths.len();
    let selected = app
        .path_selected()
        .unwrap_or(0)
        .min(count.saturating_sub(1));
    let header = Line::styled(
        truncate(
            &format!("  {:>2}  Score  Confidence  Target · title", "#"),
            inner.width as usize,
        ),
        theme::muted_style(),
    );
    frame.render_widget(header, Rect::new(inner.x, inner.y, inner.width, 1));
    let capacity = usize::from(inner.height.saturating_sub(1));
    let offset = selected
        .saturating_sub(capacity / 2)
        .min(count.saturating_sub(capacity));
    let number_width = count.to_string().len().max(2);
    let mut rects = Vec::new();
    for (j, path) in paths.iter().skip(offset).take(capacity).enumerate() {
        let index = offset + j;
        let is_selected = index == selected;
        let y = inner.y + 1 + j as u16;
        let rect = Rect::new(inner.x, y, inner.width, 1);
        let marker = if is_selected { "▶" } else { " " };
        let confidence = confidence_label(path.confidence).to_lowercase();
        let prefix = format!(
            "{marker} {:>number_width$}  {:>5}  {:<10}  ",
            index + 1,
            path.score,
            confidence
        );
        let line = format!(
            "{prefix}{} · {}",
            display_text(path_target(path)),
            display_text(&path.title)
        );
        let style = if is_selected && focused {
            theme::selected_style().fg(ratatui::style::Color::White)
        } else if is_selected {
            theme::selected_style()
        } else {
            Style::new().fg(theme::TEXT)
        };
        frame.render_widget(
            Paragraph::new(Line::styled(truncate(&line, inner.width as usize), style)),
            rect,
        );
        rects.push(rect);
    }
    (offset, rects)
}

#[allow(clippy::too_many_lines)]
fn render_findings(
    frame: &mut Frame,
    area: Rect,
    app: &App,
    show_area: bool,
) -> (usize, Vec<Rect>) {
    let focused = app.panel() == Panel::Findings;
    let title = app.findings_title();
    let available = (area.width as usize).saturating_sub(width_of(&title) + 6);
    let filter = truncate(&app.filter_label(), available);
    let mut block = panel_block(&title, focused)
        .title_top(Line::styled(filter, theme::muted_style()).right_aligned());
    if let Some(index) = app.selected() {
        block = block.title_bottom(
            Line::styled(
                format!(" {:02} / {:02} ", index + 1, app.visible().count()),
                theme::muted_style(),
            )
            .right_aligned(),
        );
    }
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if let Some(reason) = app.empty_reason() {
        frame.render_widget(
            Paragraph::new(reason).style(Style::new().fg(theme::MUTED)),
            inner,
        );
        return (0, Vec::new());
    }

    let visible: Vec<&Finding> = app.visible().collect();
    let mut rects = Vec::new();
    let mut offset = 0;
    if visible.is_empty() {
        return (offset, rects);
    }

    let table_width = inner.width.saturating_sub(SCROLLBAR_WIDTH);
    // Leave room for the pointer, inter-column spaces and the Finding title.
    let numbered = table_width >= 44;
    let digits = visible.len().to_string().len().max(2);
    let mut columns = Vec::new();
    if numbered {
        columns.push(("#", digits as u16));
    }
    columns.extend([("Sev", 10), ("Exposure", 9)]);
    if show_area {
        columns.push(("Area", 13));
    }
    let fixed: u16 = columns.iter().map(|(_, width)| width + 1).sum();
    let title_width = table_width.saturating_sub(1 + fixed) as usize;
    let rows = visible.iter().enumerate().map(|(i, f)| {
        let ordinal = numbered.then(|| format!("{:02}", i + 1));
        finding_row(f, show_area, title_width, ordinal)
    });
    let header = Row::new(columns.iter().map(|&(name, _)| name).chain(["Finding"]))
        .style(theme::muted_style());
    let widths = columns
        .iter()
        .map(|&(_, w)| Constraint::Length(w))
        .chain([Constraint::Fill(1)]);
    let table = Table::new(rows, widths)
        .header(header)
        .highlight_symbol("▶")
        .highlight_spacing(HighlightSpacing::Always)
        .row_highlight_style(theme::selected_style())
        .column_spacing(1);

    let table_area = Rect::new(inner.x, inner.y, table_width, inner.height);
    let mut state = TableState::new().with_selected(app.selected());
    frame.render_stateful_widget(table, table_area, &mut state);
    offset = state.offset();

    let rows_height = inner.height.saturating_sub(1) as usize;
    let count = visible.len().saturating_sub(offset).min(rows_height);
    rects.reserve(count);
    let rows_y = inner.y + 1;
    for i in 0..count {
        let y = rows_y + i as u16;
        // Ratatui applies the row background over its highlight symbol.
        if app.selected() == Some(offset + i) {
            frame.buffer_mut()[(inner.x, y)]
                .set_fg(ratatui::style::Color::White)
                .set_bg(theme::POINTER);
        }
        rects.push(Rect::new(inner.x, y, table_width, 1));
    }

    let scroll_area = Rect::new(
        inner.x + table_width,
        inner.y,
        SCROLLBAR_WIDTH,
        inner.height,
    );
    frame.render_stateful_widget(
        Scrollbar::default().thumb_style(Style::new().fg(theme::BORDER)),
        scroll_area,
        &mut ScrollbarState::new(visible.len())
            .position(offset)
            .viewport_content_length(rows_height),
    );

    (offset, rects)
}

fn finding_row(
    f: &Finding,
    show_area: bool,
    title_width: usize,
    ordinal: Option<String>,
) -> Row<'static> {
    let (text, style) = if f.status == Status::Fail {
        (
            severity_label(f.severity),
            theme::severity_style(f.severity),
        )
    } else {
        (status_label(f.status), theme::status_style())
    };
    let severity = Cell::from(Span::styled(text.to_uppercase(), style));
    let exposure = Cell::from(exposure_label(f.exposure));
    let title = Cell::from(truncate(&f.title, title_width));
    let mut cells = Vec::new();
    if let Some(n) = ordinal {
        cells.push(Cell::from(n));
    }
    cells.extend([severity, exposure]);
    if show_area {
        cells.push(Cell::from(area_name(f.area)));
    }
    cells.push(title);
    Row::new(cells)
}

fn detail_text(app: &App, width: u16) -> Vec<Line<'static>> {
    let lines = app.detail_lines();
    let location_line = app
        .selected_finding()
        .and_then(|f| f.location.as_ref())
        .map(|l| format!("{}:{}", l.file, l.line));
    let matched = app.snippet_match_line();

    let mut out = Vec::with_capacity(lines.len());
    // The snippet block is the run of indented lines right after the
    // `file:line` line, until the next blank separator. Only the matched line
    // inside that run gets the snippet background; Evidence lines look alike
    // but come earlier, so they are never highlighted.
    let mut in_snippet = false;
    for s in lines {
        let style = if s == "Evidence" || s == "Remediation" {
            Style::new().fg(theme::ACCENT)
        } else if s.starts_with("Assumption:") {
            Style::new().fg(theme::MUTED)
        } else if in_snippet && matched.as_deref() == Some(s.as_str()) {
            Style::new().bg(theme::SNIPPET_BG)
        } else {
            Style::default()
        };
        if location_line.as_deref() == Some(s.as_str()) {
            in_snippet = true;
        } else if in_snippet && s.is_empty() {
            in_snippet = false;
        }
        for row in wrap(&s, width as usize) {
            out.push(Line::styled(row, style));
        }
    }
    out
}

fn add_text(lines: &mut Vec<Line<'static>>, text: &str, width: usize, style: Style) {
    for line in text.lines() {
        lines.extend(
            wrap(line, width)
                .into_iter()
                .map(|row| Line::styled(row, style)),
        );
    }
}

fn add_field(lines: &mut Vec<Line<'static>>, label: &str, value: &str, width: usize) {
    for (i, row) in wrap(value, width.saturating_sub(11))
        .into_iter()
        .enumerate()
    {
        let key = if i == 0 { label } else { "" };
        lines.push(Line::from(vec![
            Span::styled(format!("{key:11}"), theme::muted_style()),
            Span::raw(row),
        ]));
    }
}

fn section(lines: &mut Vec<Line<'static>>, name: &'static str, gap: usize) {
    lines.extend((0..gap).map(|_| Line::default()));
    lines.push(Line::styled(name, theme::muted_style()));
}

/// The report supplies an Exposure class, not an exact list of principals.
fn access_text(exposure: zwei_core::Exposure) -> &'static str {
    use zwei_core::Exposure;
    match exposure {
        Exposure::Internet => "Anyone on the internet.",
        Exposure::Repo => "Anyone with access to the repository.",
        Exposure::Content => "Anyone who can influence the content being processed.",
        Exposure::Network => "Anyone with access to the relevant network.",
        Exposure::Local => "Someone with local access to the host.",
    }
}

/// Use the same wrapped rows for drawing and keyboard scroll limits.
pub(crate) fn wide_detail(app: &App, width: u16, height: u16) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    let width = usize::from(width);
    let gap = match height {
        31.. => 3,
        26.. => 2,
        22.. => 1,
        _ => 0,
    };
    let Some(f) = app.selected_finding() else {
        return vec![
            Line::default(),
            Line::styled("No matching Findings", theme::muted_style()),
        ];
    };
    let bold = Style::new()
        .fg(ratatui::style::Color::White)
        .add_modifier(Modifier::BOLD);
    if height > 22 {
        lines.push(Line::default());
    }
    add_text(&mut lines, &f.title, width, bold);
    if height > 22 {
        lines.push(Line::default());
    }
    if f.status != Status::Fail {
        add_field(&mut lines, "Status", status_label(f.status), width);
    }
    add_field(&mut lines, "Severity", &format!("{:?}", f.severity), width);
    add_field(
        &mut lines,
        "Confidence",
        &format!("{:?}", f.confidence),
        width,
    );
    add_field(&mut lines, "Exposure", exposure_label(f.exposure), width);
    add_field(&mut lines, "Category", category_name(f.category), width);
    if let Some(l) = &f.location {
        add_field(
            &mut lines,
            "Location",
            &format!("{}:{}", l.file, l.line),
            width,
        );
    } else {
        add_field(&mut lines, "Area", area_name(f.area), width);
    }
    if !f.evidence.is_empty() {
        section(&mut lines, "EVIDENCE", gap);
        for e in &f.evidence {
            add_text(
                &mut lines,
                e,
                width,
                theme::selected_style().fg(ratatui::style::Color::White),
            );
        }
    }
    if f.status == Status::Fail {
        section(&mut lines, "WHO HAS ACCESS?", gap);
        add_text(&mut lines, access_text(f.exposure), width, Style::default());
    }
    if !f.assumptions.is_empty() {
        for a in &f.assumptions {
            add_text(
                &mut lines,
                &format!("Assumption: {a}"),
                width,
                theme::muted_style(),
            );
        }
    }
    if !f.remediation.is_empty() {
        section(&mut lines, "NEXT STEP", gap);
        add_text(&mut lines, &f.remediation, width, Style::default());
    }
    if !f.description.is_empty() {
        section(&mut lines, "DESCRIPTION", gap);
        add_text(&mut lines, &f.description, width, Style::default());
    }
    if let Some(l) = &f.location
        && !l.snippet.is_empty()
    {
        section(&mut lines, "SOURCE", gap);
        let matched = l.line.saturating_sub(1).min(2) as usize;
        for (i, row) in l.snippet.iter().enumerate() {
            let style = if i == matched {
                Style::new().bg(theme::SNIPPET_BG)
            } else {
                Style::default()
            };
            add_text(&mut lines, row, width, style);
        }
    }
    if let Some(h) = &f.http {
        section(&mut lines, "HTTP", gap);
        add_text(
            &mut lines,
            &format!("{} {} → {}", h.method, h.url, h.status),
            width,
            Style::default(),
        );
        for header in &h.request_headers {
            add_text(&mut lines, &format!("> {header}"), width, Style::default());
        }
        for header in &h.response_headers {
            add_text(&mut lines, &format!("< {header}"), width, Style::default());
        }
        add_text(&mut lines, &h.body_excerpt, width, Style::default());
    }
    lines
}

#[allow(clippy::too_many_lines)]
fn render_detail(
    frame: &mut Frame,
    area: Rect,
    app: &App,
    wide: bool,
) -> (Rect, Vec<(usize, Rect)>) {
    let focused = app.panel() == Panel::Detail;
    let title = if app.showing_path() {
        app.path_selected().map_or_else(
            || "Attack path".to_owned(),
            |i| format!("Path {:02}", i + 1),
        )
    } else {
        app.selected()
            .map_or_else(|| "Detail".to_owned(), |i| format!("Detail {:02}", i + 1))
    };
    let mut block = panel_block(&title, focused);
    if !app.showing_path()
        && let Some(assumption) = app.selected_finding().and_then(|f| f.assumptions.first())
    {
        block = block.title_bottom(
            Line::styled(
                format!("Assumption: {assumption}"),
                Style::new().fg(theme::MUTED),
            )
            .right_aligned(),
        );
    }
    let inner = block.inner(area);
    frame.render_widget(block, area);
    draw_detail_body(frame, inner, app, wide)
}

fn draw_detail_body(
    frame: &mut Frame,
    mut inner: Rect,
    app: &App,
    wide: bool,
) -> (Rect, Vec<(usize, Rect)>) {
    if app.showing_path() {
        if wide {
            inner.x += 1;
            inner.width = inner.width.saturating_sub(2);
        }
        return draw_path_detail(frame, inner, app);
    }
    let lines = if wide {
        inner.x += 1;
        inner.width -= 2;
        wide_detail(app, inner.width, inner.height + 2)
    } else {
        detail_text(app, inner.width)
    };
    let start = app.detail_scroll().min(lines.len().saturating_sub(1));
    frame.render_widget(
        Paragraph::new(
            lines
                .into_iter()
                .skip(start)
                .take(inner.height as usize)
                .collect::<Vec<_>>(),
        )
        .style(Style::new().fg(theme::TEXT)),
        inner,
    );
    (inner, Vec::new())
}

fn draw_path_detail(frame: &mut Frame, inner: Rect, app: &App) -> (Rect, Vec<(usize, Rect)>) {
    if inner.width == 0 || inner.height == 0 {
        return (inner, Vec::new());
    }
    let width = usize::from(inner.width);
    let selected_step = app.step_selected();
    let open = app.path_open();
    let mut rows: Vec<(Line<'static>, Option<usize>)> = Vec::new();
    for line in app.path_lines() {
        let style = match line.kind {
            PathLineKind::Heading => Style::new().fg(theme::ACCENT),
            PathLineKind::Step => {
                if line.step.is_none() {
                    Style::new().fg(theme::TEXT).add_modifier(Modifier::BOLD)
                } else if open && line.step == selected_step {
                    theme::selected_style().fg(ratatui::style::Color::White)
                } else {
                    Style::new().fg(theme::TEXT)
                }
            }
            PathLineKind::Finding => theme::muted_style(),
            PathLineKind::Normal => Style::new().fg(theme::TEXT),
        };
        for row in wrap(&line.text, width) {
            rows.push((Line::styled(row, style), line.step));
        }
    }
    let start = app.detail_scroll().min(rows.len().saturating_sub(1));
    let mut step_rects = Vec::new();
    for (offset, (line, step)) in rows
        .into_iter()
        .skip(start)
        .take(usize::from(inner.height))
        .enumerate()
    {
        let rect = Rect::new(inner.x, inner.y + offset as u16, inner.width, 1);
        frame.render_widget(line, rect);
        if let Some(step) = step {
            step_rects.push((step, rect));
        }
    }
    (inner, step_rects)
}

fn render_key_bar(frame: &mut Frame, area: Rect, app: &App) {
    if app.mode() == Mode::Search {
        let query = display_text(app.query());
        frame.render_widget(
            Line::from(vec![
                Span::styled("/", Style::new().fg(theme::TEXT)),
                Span::raw(query.clone()),
                Span::raw(" "),
            ]),
            area,
        );
        let cursor_x = area.x + 1 + width_of(&query) as u16;
        frame.set_cursor_position((cursor_x, area.y));
        return;
    }

    let hints = app.key_hints();
    if area.height == 2 {
        let [navigation, actions] = Layout::vertical([Constraint::Length(1); 2]).areas(area);
        let split = hints.len().min(3);
        if area.width >= 120 {
            let keys = hints[..split]
                .iter()
                .map(|(k, d)| format!("{k} {d}"))
                .collect::<Vec<_>>()
                .join("  ");
            let count = if app.view() == ViewKind::AttackPaths {
                app.attack_paths().len().to_string()
            } else {
                format!("{} Findings", app.visible_count())
            };
            let summary = format!("  {keys}   {} · {count}", app.filter_label());
            frame.render_widget(
                Paragraph::new(summary)
                    .style(theme::selected_style().fg(ratatui::style::Color::White)),
                navigation,
            );
        } else {
            frame.render_widget(
                key_line(&hints[..split]).style(theme::selected_style()),
                navigation,
            );
        }
        frame.render_widget(key_line(&hints[split..]), actions);
    } else {
        frame.render_widget(key_line(&hints), area);
    }
}

fn key_line(hints: &[(&'static str, &'static str)]) -> Line<'static> {
    let mut spans = Vec::new();
    for (i, &(key, desc)) in hints.iter().enumerate() {
        if i > 0 {
            spans.push(Span::raw("  "));
        }
        spans.push(Span::styled(
            format!("{key} "),
            Style::new().fg(theme::TEXT).add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::styled(
            desc.to_string(),
            Style::new().fg(theme::MUTED),
        ));
    }
    Line::from(spans)
}

fn render_popup(frame: &mut Frame, size: Rect, app: &App) -> Option<Rect> {
    match app.mode() {
        Mode::DetailPopup => Some(render_detail_popup(frame, size, app)),
        Mode::Help => Some(render_help(frame, size, app)),
        Mode::FilterMenu => Some(render_filter_menu(frame, size, app)),
        Mode::ExportMenu => Some(render_export_menu(frame, size, app)),
        Mode::Normal | Mode::Search => None,
    }
}

fn render_detail_popup(frame: &mut Frame, size: Rect, app: &App) -> Rect {
    let area = centered(size, 80, 85);
    frame.render_widget(Clear, area);
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(theme::ACCENT))
        .title_top(Line::styled("Detail", Style::new().fg(theme::ACCENT)));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let _ = draw_detail_body(frame, inner, app, size.width >= 120);
    area
}

fn render_help(frame: &mut Frame, size: Rect, app: &App) -> Rect {
    // The popup does not scroll, so it grows when the lists need more rows.
    let mut area = centered(size, 70, 80);
    let width = area.width.saturating_sub(2) as usize;
    let wanted = help_lines(app, width, usize::MAX).len() + 2;
    if wanted > area.height as usize {
        let height = wanted.min(size.height as usize) as u16;
        area = centered_fixed(size, area.width, height);
    }
    let lines = help_lines(app, width, area.height.saturating_sub(2) as usize);
    frame.render_widget(Clear, area);
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(theme::ACCENT))
        .title_top(Line::styled("Help", Style::new().fg(theme::ACCENT)));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    frame.render_widget(
        Paragraph::new(lines).style(Style::new().fg(theme::TEXT)),
        inner,
    );
    area
}

/// The Coverage of the Code scan: state and counts, then the missed files.
/// Files that are not listed, or do not fit in `height` rows, are replaced by
/// their number, so the list never looks complete when it is cut.
fn coverage_lines(app: &App, width: usize, height: usize) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    let text = |s: String| Line::styled(s, Style::new().fg(theme::TEXT));
    let muted = |s: String| Line::styled(s, Style::new().fg(theme::MUTED));
    for coverage in coverages(app) {
        lines.push(text("Coverage".to_string()));
        let state = format!("  {}", coverage.describe(Lang::En));
        lines.extend(wrap(&state, width).into_iter().map(text));
        let s = &coverage.skipped;
        let mut left = [s.unreadable, s.duplicate, s.archive]
            .iter()
            .fold(s.too_large, |sum, n| sum.saturating_add(*n))
            .max(coverage.missed.len() as u64);
        for m in &coverage.missed {
            let row = format!(
                "  {} ({})",
                display_text(&m.path),
                display_text(m.reason_text(Lang::En))
            );
            let rows = wrap(&row, width);
            // Unless this is the last one, keep a row for "… and N more".
            if lines.len() + rows.len() + usize::from(left > 1) > height {
                break;
            }
            lines.extend(rows.into_iter().map(muted));
            left -= 1;
        }
        if left > 0 {
            lines.push(muted(format!("  … and {left} more")));
        }
    }
    lines
}

/// The `?` overlay: keys, Coverage, applied context and suppressions.
fn help_lines(app: &App, width: usize, height: usize) -> Vec<Line<'static>> {
    let mut lines: Vec<Line<'static>> = Vec::new();
    let head = |s: &str| Line::styled(s.to_string(), Style::new().fg(theme::TEXT));
    lines.push(head("Keys"));
    let mut keys: Vec<(&str, &str)> = vec![
        ("↑↓/jk · PgUp PgDn · g G", "move selection"),
        ("←→/hl · Tab", "switch panel"),
        ("Enter", "detail / toggle area"),
        ("Esc", "back"),
        ("1 2 3 4", "All / Outside / Inside / Attack paths"),
        ("/  f  e  x  r", "search · filter · export · edit · rescan"),
        ("? · q / Ctrl+C", "help · quit"),
    ];
    if app.sudo_rescan() {
        keys.push(("R", "rescan with sudo"));
    }
    for (key, desc) in keys {
        lines.push(Line::from(vec![
            Span::styled(format!("  {key}"), Style::new().fg(theme::TEXT)),
            Span::styled(format!("  {desc}"), Style::new().fg(theme::MUTED)),
        ]));
    }
    let mut rest: Vec<Line<'static>> = Vec::new();
    if let Some(report) = app.report() {
        if !report.applied_context.is_empty() {
            rest.push(head("Applied context"));
            for c in &report.applied_context {
                rest.push(Line::styled(
                    format!("  {}", display_text(c)),
                    Style::new().fg(theme::TEXT),
                ));
            }
        }
        let questions = app.questions();
        if !questions.is_empty() {
            rest.push(head("Questions for the owner"));
            for q in questions {
                let answer = match q.setting {
                    Some(name) => format!("{} depend on it · set {name} in zwei.toml", q.count),
                    None => format!("{} depend on it", q.count),
                };
                let rows = |s: &str, color| {
                    wrap(&display_text(s), width.saturating_sub(4))
                        .into_iter()
                        .map(move |row| Line::styled(format!("  {row}"), Style::new().fg(color)))
                        .collect::<Vec<_>>()
                };
                rest.extend(rows(&q.text, theme::TEXT));
                rest.extend(rows(&format!("  {answer}"), theme::MUTED));
            }
        }
        if !report.suppressed.is_empty() {
            rest.push(head("Suppressed"));
            for s in &report.suppressed {
                rest.push(Line::styled(
                    format!("  {}: {}", display_text(&s.source), display_text(&s.reason)),
                    Style::new().fg(theme::MUTED),
                ));
            }
        }
    }
    let used = lines.len() + rest.len();
    lines.extend(coverage_lines(app, width, height.saturating_sub(used)));
    lines.extend(rest);
    lines
}

fn render_filter_menu(frame: &mut Frame, size: Rect, app: &App) -> Rect {
    let labels = [
        "Minimum severity",
        "Minimum confidence",
        "Show passed",
        "Sort",
        "Reset filters",
    ];
    let values: [Option<String>; 5] = [
        Some(format!("‹ {} ›", severity_label(app.min_severity()))),
        Some(format!("‹ {} ›", confidence_label(app.min_confidence()))),
        Some(if app.show_pass() {
            "on".to_string()
        } else {
            "off".to_string()
        }),
        Some(match app.sort() {
            SortMode::Severity => "Severity".to_string(),
            SortMode::Area => "by Area".to_string(),
        }),
        None,
    ];
    let area = centered_fixed(size, 40, 7);
    frame.render_widget(Clear, area);
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(theme::ACCENT))
        .title_top(Line::styled("Filter", Style::new().fg(theme::ACCENT)));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    for i in 0..5 {
        let rect = Rect::new(inner.x, inner.y + i as u16, inner.width, 1);
        frame.render_widget(
            menu_line(
                labels[i],
                values[i].as_deref(),
                inner.width,
                i == app.menu_row(),
            ),
            rect,
        );
    }
    area
}

fn render_export_menu(frame: &mut Frame, size: Rect, app: &App) -> Rect {
    let area = centered_fixed(size, 30, 4);
    frame.render_widget(Clear, area);
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(theme::ACCENT))
        .title_top(Line::styled("Export", Style::new().fg(theme::ACCENT)));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    for (i, label) in ["Markdown", "JSON"].into_iter().enumerate() {
        let rect = Rect::new(inner.x, inner.y + i as u16, inner.width, 1);
        frame.render_widget(
            menu_line(label, None, inner.width, i == app.export_row()),
            rect,
        );
    }
    area
}

fn menu_line(label: &str, value: Option<&str>, width: u16, selected: bool) -> Line<'static> {
    let value_text = value.unwrap_or("");
    let value_width = width_of(value_text);
    let label = truncate(label, width as usize);
    let label_width = width_of(&label);
    let pad = (width as usize).saturating_sub(label_width + value_width);
    let mut spans = vec![Span::styled(label, Style::new().fg(theme::TEXT))];
    spans.push(Span::raw(" ".repeat(pad)));
    if !value_text.is_empty() {
        spans.push(Span::styled(
            value_text.to_string(),
            Style::new().fg(if selected { theme::TEXT } else { theme::MUTED }),
        ));
    }
    Line::from(spans).style(if selected {
        theme::selected_style()
    } else {
        Style::default()
    })
}

fn render_toast(frame: &mut Frame, size: Rect, app: &App) {
    let Some(text) = app.toast() else {
        return;
    };
    let width = (width_of(text) as u16 + 2).min(size.width);
    let area = Rect::new(
        size.x + size.width.saturating_sub(width),
        size.y + size.height.saturating_sub(4),
        width,
        3,
    );
    frame.render_widget(Clear, area);
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(theme::BORDER));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    frame.render_widget(
        Paragraph::new(text.to_string()).style(Style::new().fg(theme::TEXT)),
        inner,
    );
}
