//! `ui::draw`: every panel, mode and size renders; `Areas::hit` maps clicks.

use std::time::Duration;

use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier};

use zwei_core::score::hardening_score;
use zwei_core::summary::area_name;
use zwei_core::{
    Area, AttackPath, AttackStep, Category, Confidence, Coverage, Exposure, Finding, HostInfo,
    Location, MissedFile, Report, ScanEvent, Severity, SkippedFiles, Status, Suppression, Target,
};
use zwei_tui::app::{App, Mode, Panel, ViewKind};
use zwei_tui::theme;
use zwei_tui::ui::{self, Areas, Hit};

const SEVERITIES: [Severity; 5] = [
    Severity::Critical,
    Severity::High,
    Severity::Medium,
    Severity::Low,
    Severity::Info,
];

fn mk(
    rule: &str,
    area: Area,
    category: Category,
    severity: Severity,
    status: Status,
    exposure: Exposure,
    title: &str,
) -> Finding {
    Finding {
        rule_id: rule.to_string(),
        fingerprint: rule.to_string(),
        area,
        category,
        severity,
        status,
        confidence: Confidence::High,
        exposure,
        assumptions: vec![],
        title: title.to_string(),
        description: String::new(),
        evidence: vec![],
        remediation: String::new(),
        location: None,
        http: None,
        cwe: vec![],
        owasp: vec![],
        cvss: None,
        needs_root: false,
        service: None,
    }
}

fn code(rule: &str, severity: Severity, status: Status, exposure: Exposure) -> Finding {
    mk(
        rule,
        Area::Code,
        Category::Secrets,
        severity,
        status,
        exposure,
        &format!("{rule} title"),
    )
}

fn report(findings: Vec<Finding>) -> Report {
    report_with(findings, Vec::new(), Vec::new())
}

fn report_with(
    findings: Vec<Finding>,
    applied: Vec<String>,
    suppressed: Vec<Suppression>,
) -> Report {
    Report {
        version: zwei_core::REPORT_VERSION,
        zwei_version: "0".into(),
        targets: vec![
            Target::Codebase {
                path: "~/projects/toko".into(),
                git_commit: Some("a1b2c3d4e5f6".into()),
                files_scanned: 10,
                coverage: zwei_core::Coverage::default(),
            },
            Target::CodingAgents {
                users: vec!["agni".into()],
                platform: "macOS".into(),
            },
        ],
        started_at: 1,
        finished_at: 2,
        findings,
        attack_paths: vec![],
        baseline_hidden: None,
        applied_context: applied,
        suppressed,
    }
}

fn loaded(findings: Vec<Finding>) -> App {
    let mut app = App::new();
    app.finish(report(findings));
    app
}

fn data(n: usize) -> Vec<Finding> {
    (0..n)
        .map(|i| {
            code(
                &format!("rule.f{i}"),
                SEVERITIES[i % 5],
                Status::Fail,
                [Exposure::Internet, Exposure::Local][i % 2],
            )
        })
        .collect()
}

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn press(app: &mut App, code: KeyCode) {
    app.on_key(key(code));
}

fn ch(app: &mut App, c: char) {
    app.on_key(key(KeyCode::Char(c)));
}

fn force_mode(app: &mut App, mode: Mode) {
    match mode {
        Mode::Normal => {}
        Mode::Search => ch(app, '/'),
        Mode::FilterMenu => ch(app, 'f'),
        Mode::ExportMenu => ch(app, 'e'),
        Mode::Help => ch(app, '?'),
        Mode::DetailPopup => press(app, KeyCode::Enter),
    }
}

fn render(width: u16, height: u16, app: &App) -> (Terminal<TestBackend>, Areas) {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).unwrap();
    let mut areas = Areas::default();
    terminal
        .draw(|f| areas = ui::draw(f, app))
        .expect("frame draws");
    (terminal, areas)
}

fn row_of(buf: &Buffer, y: u16) -> String {
    let mut s = String::new();
    for x in 0..buf.area.width {
        s.push(buf[(x, y)].symbol().chars().next().unwrap_or(' '));
    }
    s
}

fn screen(term: &Terminal<TestBackend>) -> String {
    let buf = term.backend().buffer();
    let mut out = String::new();
    for y in 0..buf.area.height {
        out.push_str(&row_of(buf, y));
        out.push('\n');
    }
    out
}

/// Find an ASCII needle in the buffer; returns its cell position.
fn find(buf: &Buffer, needle: &str) -> Option<(u16, u16)> {
    for y in 0..buf.area.height {
        let line = row_of(buf, y);
        if let Some(byte) = line.find(needle) {
            let x = line[..byte].chars().count() as u16;
            return Some((x, y));
        }
    }
    None
}

fn cell(buf: &Buffer, x: u16, y: u16) -> (Color, Color) {
    (buf[(x, y)].fg, buf[(x, y)].bg)
}

/// Whether `text` contains an elapsed-time token like `0.0s` or `3.4s`.
fn has_elapsed(text: &str) -> bool {
    let b = text.as_bytes();
    b.windows(4)
        .any(|w| w[0].is_ascii_digit() && w[1] == b'.' && w[2].is_ascii_digit() && w[3] == b's')
}

/// Every border cell of `rect` must still be a border glyph: the four corners
/// and, on every content row, the left and right edge.
fn assert_panel_borders(buf: &Buffer, rect: Rect) {
    let l = rect.x;
    let r = rect.x + rect.width - 1;
    let t = rect.y;
    let b = rect.y + rect.height - 1;
    assert_eq!(buf[(l, t)].symbol(), "╭", "top-left of {rect:?}");
    assert_eq!(buf[(r, t)].symbol(), "╮", "top-right of {rect:?}");
    assert_eq!(buf[(l, b)].symbol(), "╰", "bottom-left of {rect:?}");
    assert_eq!(buf[(r, b)].symbol(), "╯", "bottom-right of {rect:?}");
    for y in (t + 1)..b {
        assert_eq!(buf[(l, y)].symbol(), "│", "left border row {y} of {rect:?}");
        assert_eq!(
            buf[(r, y)].symbol(),
            "│",
            "right border row {y} of {rect:?}"
        );
    }
}

// ------------------------------------------------------------ 1: layout

#[test]
fn layout_panels_titles_counts_filter_and_score() {
    let mut fs = vec![
        code("f0", Severity::Critical, Status::Fail, Exposure::Internet),
        code("f1", Severity::High, Status::Fail, Exposure::Internet),
        code("f2", Severity::High, Status::Fail, Exposure::Internet),
        code("f3", Severity::Medium, Status::Fail, Exposure::Internet),
        code("f4", Severity::Medium, Status::Fail, Exposure::Internet),
        code("f5", Severity::Medium, Status::Fail, Exposure::Internet),
        code("f6", Severity::High, Status::Fail, Exposure::Local),
        code("f7", Severity::Low, Status::Fail, Exposure::Local),
        code("f8", Severity::Low, Status::Fail, Exposure::Local),
        code("f9", Severity::Low, Status::Fail, Exposure::Local),
        code("fa", Severity::Low, Status::Fail, Exposure::Local),
    ];
    fs.push(mk(
        "ca.fail",
        Area::CodingAgents,
        Category::Sandbox,
        Severity::High,
        Status::Fail,
        Exposure::Local,
        "ca fail",
    ));
    fs.push(mk(
        "ca.pass",
        Area::CodingAgents,
        Category::Sandbox,
        Severity::Medium,
        Status::Pass,
        Exposure::Local,
        "ca pass",
    ));

    let expects = [
        "Outside 06  1 crit  2 high  3 med",
        "Inside 06  2 high  4 low",
    ];
    let ca_score = hardening_score(&fs, Area::CodingAgents).unwrap();
    let score_text = format!("{} hardening {ca_score}", area_name(Area::CodingAgents));

    for (w, h) in [(100u16, 30u16), (140u16, 45u16)] {
        let mut app = loaded(fs.clone());
        let (term, _areas) = render(w, h, &app);
        let buf = term.backend().buffer();
        let text = screen(&term);

        assert!(text.contains("ZWEIHANDER"), "header name at {w}x{h}");
        assert!(text.contains("~/projects/toko"), "target path at {w}x{h}");
        assert!(text.contains("View"), "View panel at {w}x{h}");
        assert!(text.contains("Detail"), "Detail panel at {w}x{h}");
        assert!(text.contains("Findings 12/13"), "Findings title at {w}x{h}");
        assert!(text.contains("All"), "default filter label at {w}x{h}");

        let head = row_of(buf, if w >= 120 { 2 } else { 1 });
        for e in expects {
            assert!(head.contains(e), "{e:?} not in {head:?}");
        }
        assert!(head.contains(&score_text), "{score_text:?} not in {head:?}");

        ch(&mut app, 'f');
        press(&mut app, KeyCode::Right);
        press(&mut app, KeyCode::Right);
        press(&mut app, KeyCode::Esc);
        let (_t, _a) = render(w, h, &app);
        assert!(
            screen(&_t).contains("sev≥MEDIUM"),
            "active filter shown at {w}x{h}"
        );
    }
}

#[test]
fn severity_and_selection_colors_match_theme() {
    // Outside High first (selected), then Inside Critical (not selected).
    let app = loaded(vec![
        code("high", Severity::High, Status::Fail, Exposure::Internet),
        code("crit", Severity::Critical, Status::Fail, Exposure::Local),
    ]);
    let (term, _areas) = render(100, 30, &app);
    let buf = term.backend().buffer();

    let (cx, cy) = find(buf, "CRITICAL").expect("Critical badge");
    let (fg, bg) = cell(buf, cx, cy);
    assert_eq!(fg, theme::INK, "Critical text colour");
    assert_eq!(bg, theme::CRITICAL_BG, "Critical background");

    let (hx, hy) = find(buf, "HIGH").expect("High badge");
    let (_fg, bg) = cell(buf, hx, hy);
    assert_eq!(bg, theme::SELECTED_BG, "selected row background");
    let _ = (cy, hy);
}

#[test]
fn palette_has_no_red() {
    assert_eq!(theme::POINTER, Color::Rgb(0x71, 0x9A, 0xC4));
    assert_eq!(theme::ACCENT, Color::Rgb(0xA6, 0xC7, 0xE8));
    assert_eq!(theme::SNIPPET_BG, Color::Rgb(0x33, 0x4F, 0x73));
    assert_eq!(theme::CRITICAL_BG, Color::Rgb(0xA6, 0xC7, 0xE8));
}

#[test]
fn critical_badge_stays_readable_on_the_selected_row() {
    let app = loaded(vec![code(
        "demo",
        Severity::Critical,
        Status::Fail,
        Exposure::Internet,
    )]);
    let (term, _) = render(100, 30, &app);
    let buf = term.backend().buffer();
    let (x, y) = find(buf, "CRITICAL").expect("Critical badge");
    for col in x..x + 8 {
        assert_eq!(cell(buf, col, y), (theme::INK, theme::CRITICAL_BG));
        assert!(buf[(col, y)].modifier.contains(Modifier::BOLD));
    }
    let (tx, ty) = find(buf, "demo title").expect("Finding title");
    assert_eq!(ty, y);
    assert_eq!(buf[(tx, ty)].bg, theme::SELECTED_BG);
}

#[test]
fn pointer_glyph_is_ink_on_steel() {
    let mut app = loaded(vec![code(
        "demo",
        Severity::Critical,
        Status::Fail,
        Exposure::Internet,
    )]);
    for (width, glyph) in [(100, "\u{25b6}"), (140, "> 01")] {
        let (term, _) = render(width, 32, &app);
        let buf = term.backend().buffer();
        let (x, y) = find(buf, glyph).expect("focused pointer");
        assert_eq!(cell(buf, x, y), (theme::INK, theme::POINTER));
    }
    press(&mut app, KeyCode::Left);
    let (term, _) = render(140, 32, &app);
    let buf = term.backend().buffer();
    let (x, y) = find(buf, "> 01").expect("unfocused pointer");
    assert_eq!(cell(buf, x, y), (theme::MUTED, Color::Reset));
}

#[test]
fn labels_survive_without_colour() {
    for (severity, full, short) in [
        (Severity::Critical, "CRITICAL", "CRIT"),
        (Severity::High, "HIGH", "HIGH"),
        (Severity::Medium, "MEDIUM", "MED"),
        (Severity::Low, "LOW", "LOW"),
        (Severity::Info, "INFO", "INFO"),
    ] {
        let app = loaded(vec![code(
            "demo",
            severity,
            Status::Fail,
            Exposure::Internet,
        )]);
        for (width, glyph, label) in [(100, "\u{25b6}", full), (140, "> 01", short)] {
            let (term, _) = render(width, 32, &app);
            let text = screen(&term);
            assert!(
                text.lines().any(|line| line.contains(glyph)
                    && line.split_whitespace().any(|word| word == label)),
                "{label} at {width}"
            );
        }
    }
}

#[test]
fn non_fail_status_shows_muted_status() {
    let app = loaded(vec![code(
        "skip",
        Severity::High,
        Status::Skipped,
        Exposure::Internet,
    )]);
    let (term, _a) = render(100, 30, &app);
    let buf = term.backend().buffer();
    let (sx, sy) = find(buf, "SKIPPED").expect("skipped status cell");
    let (fg, bg) = cell(buf, sx, sy);
    assert_eq!(fg, theme::MUTED, "non-fail status is muted");
    assert_eq!(bg, theme::SELECTED_BG, "row is selected, so its backdrop");
}

// ---------------------------------------------------------- 2: progress

#[test]
fn progress_panel_only_while_scanning() {
    let mut app = App::new();
    app.start_scan();
    app.on_event(ScanEvent::Started {
        target: Target::Codebase {
            path: ".".into(),
            git_commit: None,
            files_scanned: 0,
            coverage: zwei_core::Coverage::default(),
        },
        total_rules: 10,
        started_at: 1,
        zwei_version: "0".into(),
    });
    app.on_event(ScanEvent::Progress {
        index: 4,
        rule_id: "code.file".into(),
        rule_name: "src/a.ts".into(),
    });
    app.on_event(ScanEvent::Finding {
        finding: code("live.f0", Severity::High, Status::Fail, Exposure::Internet),
    });

    let (term, _a) = render(100, 30, &app);
    let text = screen(&term);
    assert!(text.contains("Scanning"));
    assert!(text.contains("4/10"));
    assert!(text.contains("src/a.ts"));
    assert!(
        text.contains("live.f0 title"),
        "finding arrives during scan"
    );
    // Spinner and elapsed time are part of the Progress label.
    let spinner = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏";
    assert!(
        text.chars().any(|c| spinner.contains(c)),
        "a spinner frame is shown: {text:?}"
    );
    assert!(has_elapsed(&text), "elapsed time is shown: {text:?}");

    app.finish(report(vec![code(
        "done.f0",
        Severity::High,
        Status::Fail,
        Exposure::Internet,
    )]));
    let (term, _a) = render(100, 30, &app);
    let text = screen(&term);
    assert!(
        !text.contains("Scanning"),
        "progress panel gone after finish"
    );
    assert!(text.contains("done.f0 title"));
}

// --------------------------------------------------------- 3: modes etc.

#[test]
fn every_mode_toast_and_empty_reason_draw() {
    let data = data(6);

    let normal = loaded(data.clone());
    let (term, _a) = render(100, 30, &normal);
    assert!(screen(&term).contains("Findings"));

    let mut search = loaded(data.clone());
    ch(&mut search, '/');
    for c in "rule.f1".chars() {
        ch(&mut search, c);
    }
    let (term, _a) = render(100, 30, &search);
    assert!(
        screen(&term).contains("/rule.f1"),
        "search field with cursor"
    );

    let mut popup = loaded(data.clone());
    press(&mut popup, KeyCode::Enter);
    let (_term, areas) = render(100, 30, &popup);
    assert_eq!(areas.hit(50, 15), None, "click inside Detail popup");

    let mut filter = loaded(data.clone());
    ch(&mut filter, 'f');
    let (term, _a) = render(100, 30, &filter);
    let text = screen(&term);
    assert!(text.contains("Minimum severity"));
    assert!(text.contains("‹ INFO ›"));

    let mut export = loaded(data.clone());
    ch(&mut export, 'e');
    let (term, _a) = render(100, 30, &export);
    let text = screen(&term);
    assert!(text.contains("Markdown") && text.contains("JSON"));

    let mut help = loaded(data.clone());
    ch(&mut help, '?');
    let (term, _a) = render(100, 30, &help);
    assert!(screen(&term).contains("Keys"));

    let mut toast = loaded(data.clone());
    toast.notify("Saved ./zwei-toko-1764655260.md");
    let (term, _a) = render(100, 30, &toast);
    assert!(screen(&term).contains("Saved ./zwei-toko-1764655260.md"));

    let empty = loaded(vec![]);
    let (term, _a) = render(100, 30, &empty);
    assert!(screen(&term).contains("No Findings"));
}

// ---------------------------------------------------- 4: no panic sizes

#[test]
fn no_panic_across_sizes_and_modes() {
    let big = data(500);
    let mut apps: Vec<App> = vec![App::new()];
    let mut scanning = App::new();
    scanning.start_scan();
    apps.push(scanning);

    let modes = [
        Mode::Normal,
        Mode::Search,
        Mode::DetailPopup,
        Mode::FilterMenu,
        Mode::ExportMenu,
        Mode::Help,
    ];
    for mode in modes {
        let mut a = loaded(big.clone());
        force_mode(&mut a, mode);
        apps.push(a);
        let mut e = App::new();
        force_mode(&mut e, mode);
        apps.push(e);
    }

    let mut sizes: Vec<(u16, u16)> = vec![
        (1, 1),
        (59, 14),
        (59, 15),
        (60, 14),
        (60, 15),
        (61, 15),
        (99, 29),
        (99, 30),
        (100, 29),
        (100, 30),
        (139, 45),
        (140, 45),
        (159, 50),
        (160, 50),
    ];
    for w in (1..=160u16).step_by(2) {
        for h in (1..=50u16).step_by(4) {
            sizes.push((w, h));
        }
    }

    let mut terminal = Terminal::new(TestBackend::new(1, 1)).unwrap();
    for (w, h) in sizes {
        terminal.backend_mut().resize(w, h);
        for app in &apps {
            terminal
                .draw(|f| {
                    let _ = ui::draw(f, app);
                })
                .expect("draw at any size");
        }
    }
}

// ------------------------------------------------------ 5: borders safe

#[test]
fn long_titles_cjk_emoji_and_200_lines_keep_borders() {
    let mut f = code(
        "long.f0",
        Severity::Critical,
        Status::Fail,
        Exposure::Internet,
    );
    f.title = "LONG_".repeat(200) + "煎🧪";
    f.evidence = (0..200)
        .map(|i| format!("evidence line {i} with 煎 and 🧪"))
        .collect();
    f.location = Some(zwei_core::Location {
        file: "煎/file🧪.ts".into(),
        line: 7,
        column: 1,
        snippet: vec!["煎 secret 🧪".into()],
    });
    let app = loaded(vec![f]);

    for (w, h) in [(60u16, 15u16), (100u16, 30u16), (140u16, 45u16)] {
        let (term, areas) = render(w, h, &app);
        let buf = term.backend().buffer();
        let text = screen(&term);
        assert!(text.contains("…"), "long titles introduce an ellipsis");

        // The leftmost and rightmost column of every panel stays a border
        // glyph on every row, not just the corners.
        assert!(row_of(buf, areas.header().y).starts_with(" ZWEIHANDER "));
        assert_panel_borders(buf, areas.view_panel());
        assert_panel_borders(buf, areas.findings_panel());
        assert_panel_borders(buf, areas.detail_panel());
    }
}

// ------------------------------------------------- 6: scroll and hit

#[test]
fn scroll_to_400_from_500_is_visible_and_hits() {
    let mut app = loaded(data(500));
    assert_eq!(app.selected(), Some(0));
    ch(&mut app, 'G');
    assert_eq!(app.selected(), Some(499));
    for _ in 0..99 {
        ch(&mut app, 'k');
    }
    assert_eq!(app.selected(), Some(400));

    let (term, areas) = render(100, 30, &app);
    let buf = term.backend().buffer();
    let marker = (27..buf.area.width)
        .flat_map(|x| (0..buf.area.height).map(move |y| (x, y)))
        .find(|&(x, y)| buf[(x, y)].symbol() == "▶");
    let (mx, my) = marker.expect("selected row marker is on screen");
    assert_eq!(areas.hit(mx, my), Some(Hit::Finding(400)));
}

// ---------------------------------------------------- 7: hit each area

#[test]
fn hit_each_panel_border_and_popup() {
    let mut app = loaded(data(3));
    let (_t, areas) = render(100, 30, &app);

    assert_eq!(areas.hit(5, 4), Some(Hit::View(0)), "View row");
    assert_eq!(areas.hit(40, 5), Some(Hit::Finding(0)), "Findings data row");
    assert_eq!(areas.hit(50, 20), Some(Hit::Detail), "Detail panel");
    assert_eq!(areas.hit(5, 0), Some(Hit::Outside), "header is not a panel");
    assert_eq!(
        areas.hit(40, 3),
        Some(Hit::Outside),
        "Findings border selects nothing"
    );

    // With a popup open, only inside/outside the popup matters.
    press(&mut app, KeyCode::Enter);
    let (_t, areas) = render(100, 30, &app);
    assert_eq!(areas.hit(50, 15), None, "inside popup");
    assert_eq!(areas.hit(1, 1), Some(Hit::Outside), "outside popup");
}

// -------------------------------------------------- 8: ctx / supp marker

#[test]
fn context_suppression_marker_and_help() {
    let findings = data(2);
    let applied = vec!["repo_visibility = private (zwei.toml)".to_string()];
    let suppressed = vec![Suppression {
        fingerprint: "fp".into(),
        rule_id: "rule.f0".into(),
        source: ".zweiignore: fixtures/**".into(),
        reason: "test fixture".into(),
    }];
    let mut app = App::new();
    app.finish(report_with(findings, applied.clone(), suppressed.clone()));

    let (term, _a) = render(100, 30, &app);
    let head = row_of(term.backend().buffer(), 1);
    assert!(
        head.contains("ctx 1 · supp 1"),
        "marker in header: {head:?}"
    );

    ch(&mut app, '?');
    let (term, _a) = render(100, 30, &app);
    let text = screen(&term);
    assert!(text.contains("Applied context"));
    assert!(text.contains("repo_visibility = private (zwei.toml)"));
    assert!(text.contains("Suppressed"));
    assert!(text.contains(".zweiignore: fixtures/**: test fixture"));

    let no_ctx = loaded(data(2));
    let (term, _a) = render(100, 30, &no_ctx);
    let head = row_of(term.backend().buffer(), 1);
    assert!(!head.contains("ctx"), "no marker when empty: {head:?}");
    assert!(!head.contains("supp"));
}

// ------------------------------------------------------------- Coverage

/// Header line and `?` overlay of an app whose Code scan has `coverage`.
fn header_and_help(coverage: Coverage, width: u16, height: u16) -> (String, String) {
    let mut app = App::new();
    app.finish(report_with_targets(vec![Target::Codebase {
        path: "/r".into(),
        git_commit: None,
        files_scanned: 1,
        coverage,
    }]));
    let (term, _) = render(width, height, &app);
    let head = row_of(term.backend().buffer(), 1);
    ch(&mut app, '?');
    let (term, _) = render(width, height, &app);
    (head, screen(&term))
}

fn covered(unreadable: u64, binary: u64, missed: Vec<MissedFile>) -> Coverage {
    let skipped = SkippedFiles {
        unreadable,
        binary,
        ..SkippedFiles::default()
    };
    Coverage::new(skipped, false, false, missed)
}

fn latin1(count: u64) -> Coverage {
    let missed = (0..count)
        .map(|i| MissedFile {
            path: format!("src/f{i:02}.py"),
            reason: "not UTF-8".into(),
        })
        .collect();
    covered(count, 3, missed)
}

#[test]
fn header_and_help_show_the_three_coverage_states() {
    let (head, help) = header_and_help(latin1(2), 100, 30);
    assert!(head.contains("partial"), "{head:?}");
    assert!(help.contains("Coverage"), "{help}");
    assert!(
        help.contains("partial (2 unreadable or not UTF-8, 3 binary)"),
        "{help}"
    );
    assert!(help.contains("src/f00.py (not UTF-8)"), "{help}");
    assert!(help.contains("src/f01.py (not UTF-8)"), "{help}");
    assert!(!help.contains(" more"), "{help}");

    // The marker survives the smallest terminal.
    let (head, _) = header_and_help(latin1(2), 60, 15);
    assert!(head.contains("partial"), "{head:?}");

    let (head, help) = header_and_help(covered(0, 3, vec![]), 100, 30);
    assert!(!head.contains("partial"), "{head:?}");
    assert!(help.contains("complete (3 binary)"), "{help}");

    let (head, help) = header_and_help(Coverage::default(), 100, 30);
    assert!(!head.contains("partial"), "{head:?}");
    assert!(help.contains("unknown"), "{help}");
}

#[test]
fn help_says_how_many_missed_files_are_not_listed() {
    // Tall enough for all 20 paths of the Report, which leaves out 5.
    let (_, help) = header_and_help(latin1(25), 100, 40);
    assert!(help.contains("src/f19.py (not UTF-8)"), "{help}");
    assert!(help.contains("… and 5 more"), "{help}");

    for height in [15, 24, 30] {
        let (_, help) = header_and_help(latin1(25), 100, height);
        let shown = help.matches("(not UTF-8)").count();
        assert!(shown < 20, "{height}: {help}");
        assert!(
            help.contains(&format!("… and {} more", 25 - shown)),
            "{height}: {help}"
        );
    }
}

#[test]
fn help_escapes_missed_paths() {
    let missed = MissedFile {
        path: "a\n\u{1b}[31m\u{200f}\t.py".into(),
        reason: "x\u{1b}".into(),
    };
    let (_, help) = header_and_help(covered(1, 0, vec![missed]), 100, 30);
    assert!(
        help.contains("a\\u{A}\\u{1B}[31m\\u{200F}    .py (x\\u{1B})"),
        "{help}"
    );
}

// --------------------------------------------------- 9: verifier findings

fn report_with_targets(targets: Vec<Target>) -> Report {
    Report {
        version: zwei_core::REPORT_VERSION,
        zwei_version: "0".into(),
        targets,
        started_at: 1,
        finished_at: 2,
        findings: vec![],
        attack_paths: vec![],
        baseline_hidden: None,
        applied_context: vec![],
        suppressed: vec![],
    }
}

#[test]
fn spinner_and_elapsed_are_time_derived() {
    let frames: Vec<char> = (0..20)
        .map(|i| ui::spinner_char(Duration::from_millis(i * 100)))
        .collect();
    let set = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏";
    assert!(
        frames.iter().all(|c| set.contains(*c)),
        "every frame is a spinner glyph"
    );
    assert!(
        frames.windows(2).all(|w| w[0] != w[1]),
        "the spinner advances every 100 ms"
    );
    assert_eq!(ui::elapsed_label(Duration::from_millis(0)), "0.0s");
    assert_eq!(ui::elapsed_label(Duration::from_millis(3400)), "3.4s");
}

#[test]
fn truncate_counts_cjk_and_emoji_as_two_columns() {
    let cjk = "煎".repeat(10);
    assert_eq!(ui::width_of(&cjk), 20, "each CJK char is two cells");
    assert_eq!(ui::width_of("🧪"), 2, "an emoji is two cells");
    let cut = ui::truncate(&cjk, 7);
    assert_eq!(cut, "煎煎煎…", "3 CJK (6 cells) + ellipsis (1)");
    assert_eq!(ui::width_of(&cut), 7);
    assert_eq!(ui::truncate("abcd", 4), "abcd", "no ellipsis when it fits");
}

#[test]
fn score_colors_match_thresholds() {
    for score in [0, 10, 49] {
        assert_eq!(
            theme::score_style(score).fg,
            Some(theme::HIGH_FG),
            "orange at {score}"
        );
    }
    for score in [50, 79] {
        assert_eq!(
            theme::score_style(score).fg,
            Some(theme::MEDIUM_FG),
            "yellow at {score}"
        );
    }
    for score in [80, 100] {
        assert_eq!(
            theme::score_style(score).fg,
            Some(theme::TEXT),
            "plain at {score}"
        );
    }
}

#[test]
fn target_strings_are_escaped_in_header() {
    let mut app = App::new();
    app.finish(report_with_targets(vec![Target::Host(HostInfo {
        hostname: "web\u{202E}01".into(),
        os: "linux".into(),
        kernel: "6.1".into(),
        euid: 0,
    })]));
    let (term, _a) = render(100, 30, &app);
    let text = screen(&term);
    assert!(
        !text.contains('\u{202E}'),
        "raw bidi char must not reach the header"
    );
    assert!(text.contains("\\u{202E}"), "bidi char is escaped: {text:?}");
}

#[test]
fn only_the_matched_snippet_line_is_highlighted() {
    let mut f = code(
        "snippet.f0",
        Severity::Critical,
        Status::Fail,
        Exposure::Internet,
    );
    // Evidence repeats the matched snippet line's text: it must stay plain.
    f.evidence = vec!["secret-line".into()];
    f.location = Some(Location {
        file: "src/a.ts".into(),
        line: 3,
        column: 1,
        snippet: vec![
            "before-2".into(),
            "before-1".into(),
            "secret-line".into(),
            "after-1".into(),
            "after-2".into(),
        ],
    });
    let app = loaded(vec![f]);
    let (term, areas) = render(100, 30, &app);
    let buf = term.backend().buffer();

    let highlighted: Vec<u16> = (0..buf.area.height)
        .filter(|&y| (0..buf.area.width).any(|x| buf[(x, y)].bg == theme::SNIPPET_BG))
        .collect();

    assert_eq!(
        highlighted.len(),
        1,
        "only the matched snippet line is highlighted, not context or evidence"
    );

    let y = highlighted[0];
    let detail = areas.detail_panel();
    assert!(
        y > detail.y && y < detail.y + detail.height - 1,
        "the highlight is inside the Detail panel"
    );
    assert!(row_of(buf, y).contains("secret-line"));
}

#[test]
fn accent_is_reserved_for_focus_markers_and_titles() {
    let app = loaded(data(3));
    let (term, _a) = render(100, 30, &app);
    let buf = term.backend().buffer();
    let key_y = buf.area.height - 1;
    for x in 0..buf.area.width {
        assert_ne!(
            buf[(x, key_y)].fg,
            theme::ACCENT,
            "the key bar is neutral at column {x}"
        );
    }

    let mut search = loaded(data(3));
    ch(&mut search, '/');
    let (term, _a) = render(100, 30, &search);
    let buf = term.backend().buffer();
    assert_eq!(
        buf[(0, buf.area.height - 1)].fg,
        theme::TEXT,
        "the search '/' is not accent"
    );
}

#[test]
fn view_is_full_height_and_findings_sit_above_detail() {
    let app = loaded(data(20));
    for (w, h) in [(100, 30), (119, 45)] {
        let (_term, areas) = render(w, h, &app);
        let (view, findings, detail) = (
            areas.view_panel(),
            areas.findings_panel(),
            areas.detail_panel(),
        );
        assert_eq!(view.top(), findings.top(), "{w}x{h}");
        assert_eq!(view.bottom(), detail.bottom(), "View spans both");
        assert_eq!((findings.x, findings.width), (detail.x, detail.width));
        assert_eq!(findings.bottom(), detail.top());
        assert_eq!(findings.x, view.right());
        assert_eq!(findings.right(), w);
        assert!(
            findings.height.abs_diff(detail.height) <= 1,
            "half and half"
        );
    }
}

#[test]
fn compact_severity_badges_keep_their_theme_colours() {
    // The first (Outside) row is selected; the Inside rows below it are not.
    let app = loaded(vec![
        code("sel", Severity::Critical, Status::Fail, Exposure::Internet),
        code("h", Severity::High, Status::Fail, Exposure::Local),
        code("m", Severity::Medium, Status::Fail, Exposure::Local),
        code("l", Severity::Low, Status::Fail, Exposure::Local),
        code("i", Severity::Info, Status::Fail, Exposure::Local),
    ]);
    let (term, areas) = render(110, 45, &app);
    let buf = term.backend().buffer();
    let panel = areas.findings_panel();
    let badge = |label: &str| {
        (panel.top() + 1..panel.bottom())
            .find_map(|y| {
                let row = row_of(buf, y);
                let at = row.find(&format!(" {label} "))?;
                let x = row[..at + 1].chars().count() as u16;
                (x >= panel.x).then_some((x, y))
            })
            .unwrap_or_else(|| panic!("{label} badge"))
    };
    for (label, want) in [
        ("HIGH", theme::HIGH_FG),
        ("MEDIUM", theme::MEDIUM_FG),
        ("LOW", theme::LOW_FG),
        ("INFO", theme::MUTED),
    ] {
        let (x, y) = badge(label);
        assert_eq!(cell(buf, x, y).0, want, "{label} colour");
        assert_ne!(
            cell(buf, x, y).1,
            theme::SELECTED_BG,
            "{label} row is not selected"
        );
    }
}

// ---- Long text in Detail wraps instead of being cut at the border ----

fn long_finding() -> Finding {
    let mut f = code(
        "rule.long",
        Severity::High,
        Status::Fail,
        Exposure::Internet,
    );
    f.description = "word ".repeat(60) + "DESCEND";
    f.remediation = "step ".repeat(80) + "REMEND";
    f.assumptions = vec!["ASSUMEEND".into()];
    f
}

#[test]
fn wrap_keeps_every_row_within_the_width_and_loses_no_text() {
    let s = "Rotate or revoke the key in the OpenAI console, then store it in a secret manager.";
    for width in [1, 5, 12, 30, 80, 200] {
        let rows = ui::wrap(s, width);
        for r in &rows {
            assert!(
                ui::width_of(r) <= width.max(1),
                "row {r:?} wider than {width}"
            );
        }
        let joined: String = rows.concat();
        let squeezed: String = s.chars().filter(|c| *c != ' ').collect();
        assert_eq!(
            joined.replace(' ', ""),
            squeezed,
            "text lost at width {width}"
        );
    }
    assert_eq!(ui::wrap("alpha beta gamma", 11), ["alpha beta", "gamma"]);
    assert_eq!(ui::wrap("abcdefghij", 4), ["abcd", "efgh", "ij"]);
    assert_eq!(ui::wrap("    indented-long-token", 10)[0], "    indent");
    assert_eq!(ui::wrap("short", 0), ["short"]);
}

#[test]
fn detail_panel_wraps_long_lines() {
    let mut app = loaded(vec![long_finding()]);
    let (_, areas) = render(120, 60, &app);
    app.set_detail_width(areas.detail_text_width());
    let (term, areas) = render(120, 60, &app);
    let text = screen(&term);
    assert!(text.contains("DESCEND"), "description cut off:\n{text}");
    let inner = areas.detail_inner();
    assert_eq!(areas.detail_text_width(), inner.width);
    let buf = term.backend().buffer();
    let rows_with_step = (inner.y..inner.y + inner.height)
        .filter(|&y| row_of(buf, y).contains("step step"))
        .count();
    assert!(rows_with_step >= 2, "remediation is not wrapped:\n{text}");
}

#[test]
fn detail_popup_wraps_at_its_own_width() {
    let mut app = loaded(vec![long_finding()]);
    force_mode(&mut app, Mode::DetailPopup);
    let (_, areas) = render(120, 60, &app);
    assert!(
        areas.detail_text_width() > areas.detail_inner().width,
        "popup is wider than the panel"
    );
    app.set_detail_width(areas.detail_text_width());
    let (term, _) = render(120, 60, &app);
    let text = screen(&term);
    for end in ["DESCEND", "REMEND", "ASSUMEEND"] {
        assert!(text.contains(end), "{end} cut off in the popup:\n{text}");
    }
}

#[test]
fn detail_scrolls_to_the_last_wrapped_row() {
    // Far more wrapped rows than logical lines, so a limit counted in lines falls short.
    let mut f = long_finding();
    f.description = "word ".repeat(500) + "DESCEND";
    let mut app = loaded(vec![f]);
    let (_, areas) = render(100, 30, &app);
    app.set_detail_width(areas.detail_text_width());
    while app.panel() != zwei_tui::app::Panel::Detail {
        press(&mut app, KeyCode::Tab);
    }
    ch(&mut app, 'G');
    let (term, areas) = render(100, 30, &app);
    let inner = areas.detail_inner();
    let buf = term.backend().buffer();
    let body: Vec<String> = (inner.y..inner.y + inner.height)
        .map(|y| row_of(buf, y))
        .collect();
    assert!(
        body.iter().any(|r| r.contains("Assumption: ASSUMEEND")),
        "G must reach the last wrapped row:\n{}",
        body.join("\n")
    );
}

// ---- Header shows the scanned repo, not the path as typed ----

#[cfg(unix)]
#[test]
fn home_relative_shortens_only_paths_inside_home() {
    use std::path::Path;
    let home = Some(Path::new("/home/demo"));
    assert_eq!(
        ui::home_relative(Path::new("/home/demo/projects/toko"), home),
        "~/projects/toko"
    );
    assert_eq!(ui::home_relative(Path::new("/home/demo"), home), "~");
    assert_eq!(
        ui::home_relative(Path::new("/home/demolition/x"), home),
        "/home/demolition/x"
    );
    assert_eq!(ui::home_relative(Path::new("/srv/app"), home), "/srv/app");
    assert_eq!(ui::home_relative(Path::new("/srv/app"), None), "/srv/app");
    assert_eq!(
        ui::home_relative(Path::new("/srv/app"), Some(Path::new("/"))),
        "/srv/app"
    );
    assert_eq!(
        ui::home_relative(Path::new("/x/y"), Some(Path::new("rel"))),
        "/x/y"
    );
}

#[test]
fn header_shows_the_resolved_repo_instead_of_the_typed_path() {
    let mut r = report(data(3));
    r.targets = vec![Target::Codebase {
        path: ".".into(),
        git_commit: Some("a0866ba1234".into()),
        files_scanned: 3,
        coverage: zwei_core::Coverage::default(),
    }];
    let mut app = App::new();
    app.finish(r.clone());
    let (term, _) = render(120, 40, &app);
    let first = row_of(term.backend().buffer(), 0);
    assert!(
        first.contains("ZWEIHANDER  / . · git a0866ba"),
        "saved Report keeps its path: {first}"
    );

    let mut app = App::new();
    app.set_code_root("~/projects/toko".into());
    app.finish(r);
    let (term, _) = render(120, 40, &app);
    let first = row_of(term.backend().buffer(), 0);
    assert!(
        first.contains("ZWEIHANDER  / ~/projects/toko · git a0866ba"),
        "header: {first}"
    );
}

#[test]
fn header_names_the_repo_while_the_scan_has_no_target_yet() {
    let mut app = App::new();
    let (term, _) = render(120, 40, &app);
    let first = row_of(term.backend().buffer(), 0);
    assert!(!first.contains('~'), "nothing to show yet: {first}");
    app.set_code_root("~/projects/toko".into());
    let (term, _) = render(120, 40, &app);
    let first = row_of(term.backend().buffer(), 0);
    assert!(
        first.contains("ZWEIHANDER  / ~/projects/toko"),
        "header: {first}"
    );
}

#[test]
fn wide_layout_tracks_the_selected_finding_across_resize() {
    let mut app = loaded(data(500));
    ch(&mut app, 'G');
    for width in [120, 140, 180] {
        let (term, areas) = render(width, 32, &app);
        let buf = term.backend().buffer();
        let view = areas.view_panel();
        let findings = areas.findings_panel();
        let detail = areas.detail_panel();
        assert_eq!(view.right(), findings.left());
        assert_eq!(findings.right(), detail.left());
        assert_eq!(detail.right(), width);
        for panel in [view, findings, detail] {
            assert_eq!(panel.top(), view.top());
            assert_eq!(panel.bottom(), 30);
            assert_panel_borders(buf, panel);
        }
        let (x, y) = find(buf, "> 500").expect("pointer and visible ordinal");
        assert_eq!(areas.hit(x, y), Some(Hit::Finding(499)));
        assert_eq!(areas.hit(detail.x + 1, y), Some(Hit::Detail));
        assert_eq!(buf[(x, y)].bg, theme::POINTER);
        assert!(row_of(buf, findings.y).contains("Detail 500"));
        assert!(row_of(buf, 30).contains("Enter detail"));
        assert!(row_of(buf, 31).contains("q quit"));
    }
}

#[test]
fn neutral_badge_follows_focus() {
    let mut app = loaded(data(3));
    for label in ["Findings", "View"] {
        let (term, _) = render(120, 32, &app);
        let buf = term.backend().buffer();
        let pos = find(buf, label).unwrap();
        assert_eq!(cell(buf, pos.0, pos.1), (theme::INK, theme::TEXT));
        press(&mut app, KeyCode::Left);
    }
}

#[test]
fn demo_grid_matches_the_desktop_breakpoints() {
    let mut f = code(
        "example",
        Severity::Medium,
        Status::Fail,
        Exposure::Internet,
    );
    f.title = "Key in browser bundle".into();
    f.evidence = vec!["API_KEY=EXAMPLE••••".into()];
    f.location = Some(Location {
        file: "app.js".into(),
        line: 8,
        column: 1,
        snippet: vec![],
    });
    f.remediation = "Rotate the key.".into();
    let app = loaded(vec![f.clone(), f]);
    for (w, h, left, table) in [(120, 36, 24, 52), (160, 48, 27, 73)] {
        let (term, areas) = render(w, h, &app);
        let buf = term.backend().buffer();
        assert_eq!(areas.findings_panel(), Rect::new(left, 4, table, h - 6));
        assert_eq!(find(buf, "#   Sev  Exposure  Finding"), Some((left + 3, 5)));
        assert_eq!(find(buf, "> 01  MED  internet"), Some((left + 1, 7)));
        assert_eq!(areas.hit(left + 1, 8), Some(Hit::Outside));
        assert_eq!(areas.hit(left + 1, 9), Some(Hit::Finding(1)));
        assert_eq!(find(buf, "Severity   Medium"), Some((left + table + 2, 8)));
        assert_eq!(
            find(buf, "Location   app.js:8"),
            Some((left + table + 2, 12))
        );
        for heading in ["EVIDENCE", "WHO HAS ACCESS?", "NEXT STEP"] {
            assert!(find(buf, heading).is_some());
        }
        assert_eq!(buf[(left + 7, 9)].fg, theme::MUTED);
    }
}

#[test]
fn regression_tabs_in_source_render_without_changing_the_report() {
    let mut f = code("demo.tab", Severity::Low, Status::Fail, Exposure::Local);
    f.location = Some(Location {
        file: "server/tls.go".into(),
        line: 7,
        column: 3,
        snippet: vec![
            "func main() {".into(),
            "\tcfg := &tls.Config{".into(),
            "\t\tCurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},".into(),
            "\t}".into(),
            "\t_ = cfg".into(),
        ],
    });
    for w in [120, 100, 160] {
        for mode in [Mode::Normal, Mode::DetailPopup] {
            let mut app = loaded(vec![f.clone()]);
            force_mode(&mut app, mode);
            let (term, _) = render(w, 52, &app);
            let buf = term.backend().buffer();
            let (x, y) = find(buf, "CurvePreferences:").expect("source in Detail");
            assert_eq!(cell(buf, x, y), (theme::TEXT, theme::SNIPPET_BG));
            assert!(x >= 8);
        }
    }
    let app = loaded(vec![f]);
    assert_eq!(
        app.report().unwrap().findings[0]
            .location
            .as_ref()
            .unwrap()
            .snippet[2],
        "\t\tCurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},"
    );
    assert_eq!(
        app.selected_finding()
            .unwrap()
            .location
            .as_ref()
            .unwrap()
            .snippet[2],
        "        CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},"
    );
}

#[test]
fn regression_header_severity_uses_the_same_ink_as_totals() {
    let app = loaded(data(10));
    for w in [100, 120, 160] {
        let (term, _) = render(w, 36, &app);
        let buf = term.backend().buffer();
        let y = if w < 120 { 1 } else { 2 };
        let row = row_of(buf, y);
        for text in ["Outside", "crit", "high", "med", "low", "info", "Inside"] {
            let x = row.find(text).unwrap() as u16;
            assert_eq!(buf[(x, y)].fg, theme::TEXT, "{text} at {w}");
        }
    }
}

// ------------------------------------------------------- M7P.4 paths

fn display_path(i: usize) -> AttackPath {
    AttackPath {
        id: format!("kind:target-{i}"),
        entry: Exposure::Internet,
        target_asset: "asset".into(),
        title: format!("Attack path title {i}"),
        attacker: format!("Attacker {i}"),
        missing_control: format!("Missing control {i}"),
        impact: format!("Impact {i}"),
        steps: vec![
            AttackStep {
                fingerprints: vec![],
                gains: "cred.secret".into(),
                technique: "T1552.001".into(),
                text: format!("First step {i}"),
            },
            AttackStep {
                fingerprints: vec![],
                gains: "db.data".into(),
                technique: "T1213.006".into(),
                text: format!("Second step {i}"),
            },
        ],
        score: 80u8.saturating_sub(i as u8),
        confidence: if i.is_multiple_of(2) {
            Confidence::High
        } else {
            Confidence::Medium
        },
        break_here: format!("Break here {i}"),
        assumptions: vec![],
        needs_manual_pentest: false,
    }
}

fn report_with_paths(count: usize, findings: Vec<Finding>) -> Report {
    let mut r = report(findings);
    r.attack_paths = (0..count).map(display_path).collect();
    r
}

fn loaded_paths(count: usize) -> App {
    let mut app = App::new();
    app.finish(report_with_paths(count, data(4)));
    app
}

#[test]
fn attack_paths_draw_at_breakpoints_with_0_1_12_paths() {
    for count in [0usize, 1, 12] {
        for (w, h) in [(80u16, 24u16), (122, 31), (160, 40)] {
            for open in [false, true] {
                if open && count == 0 {
                    continue;
                }
                let mut app = loaded_paths(count);
                ch(&mut app, '4');
                if open {
                    let _ = drawn(&mut app, w, h);
                    press(&mut app, KeyCode::Enter);
                }
                let (term, areas) = render(w, h, &app);
                let buf = term.backend().buffer();
                assert_panel_borders(buf, areas.view_panel());
                assert_panel_borders(buf, areas.findings_panel());
                assert_panel_borders(buf, areas.detail_panel());
                let text = screen(&term);
                assert!(text.contains("Attack paths"), "{count} at {w}x{h}: {text}");
                if count == 0 {
                    assert!(text.contains("No Attack paths"), "{w}x{h}: {text}");
                } else {
                    assert!(
                        text.contains("target-0 · Attack path"),
                        "{count} at {w}x{h}: {text}"
                    );
                    if open {
                        assert!(text.contains("First step 0"), "{w}x{h}: {text}");
                    }
                }
            }
        }
        let mut app = loaded_paths(count);
        ch(&mut app, '4');
        let _ = render(20, 5, &app);
    }
}

#[test]
fn attack_paths_mouse_click_and_wheel_on_row_path_and_step() {
    let mut app = loaded_paths(2);
    let (term, areas) = render(122, 31, &app);
    let buf = term.backend().buffer();
    let (x, y) = find(buf, "Attack paths").expect("View row");
    assert_eq!(areas.hit(x, y), Some(Hit::View(3)));
    app.click_view(3);
    assert_eq!(app.view(), ViewKind::AttackPaths);
    assert_eq!(app.panel(), Panel::View);
    app.wheel(Some(Panel::View), -1);
    assert_eq!(app.view(), ViewKind::Inside);
    app.wheel(Some(Panel::View), 1);
    assert_eq!(app.view(), ViewKind::AttackPaths);

    let (term, areas) = render(122, 31, &app);
    let buf = term.backend().buffer();
    let (x, y) = find(buf, "target-1 · ").expect("path row");
    assert_eq!(areas.hit(x, y), Some(Hit::Path(1)));
    app.click_path(1);
    assert_eq!(app.path_selected(), Some(1));
    app.wheel(Some(Panel::Findings), -1);
    assert_eq!(app.path_selected(), Some(0));
    app.wheel(Some(Panel::Findings), 1);
    assert_eq!(app.path_selected(), Some(1));
    app.click_path(1);
    assert!(app.path_open());
    assert_eq!(app.panel(), Panel::Detail);

    let (term, areas) = render(122, 31, &app);
    let buf = term.backend().buffer();
    let (x, y) = find(buf, "Second step 1").expect("step row");
    assert_eq!(areas.hit(x, y), Some(Hit::Step(1)));
    app.click_step(1);
    assert_eq!(app.step_selected(), Some(1));
    app.wheel(Some(Panel::Detail), -1);
    assert_eq!(app.step_selected(), Some(0));
    app.wheel(Some(Panel::Detail), 1);
    assert_eq!(app.step_selected(), Some(1));
}

#[test]
fn path_row_shows_score_confidence_and_title() {
    let mut app = loaded_paths(2);
    ch(&mut app, '4');
    let (term, _areas) = render(160, 40, &app);
    let text = screen(&term);
    let row = text
        .lines()
        .find(|l| l.contains("Attack path title 0"))
        .expect("path row");
    assert!(row.contains("80"), "score in {row:?}");
    assert!(row.contains("high"), "confidence in {row:?}");
    assert!(row.contains("target-0 · Attack path title 0"), "{row:?}");
}

#[test]
fn help_lists_questions_for_the_owner_after_applied_context() {
    let mut f = code("rule.q", Severity::High, Status::Fail, Exposure::Internet);
    f.assumptions = vec!["repo is public".into()];
    let applied = vec![
        "host.\"web-01\".runs_this_repo = true (zwei.toml)".to_string(),
        "repo_visibility = private (zwei.toml)".to_string(),
    ];
    let mut app = App::new();
    app.finish(report_with(vec![f], applied, vec![]));
    ch(&mut app, '?');
    let (term, _areas) = render(100, 30, &app);
    let text = screen(&term);
    let context_at = text
        .find("Applied context")
        .expect("applied context heading");
    let questions_at = text
        .find("Questions for the owner")
        .expect("questions heading");
    assert!(
        questions_at > context_at,
        "questions must follow applied context:\n{text}"
    );
    assert!(text.contains("Is the repository public?"), "{text}");
    assert!(text.contains("repo_visibility"), "{text}");
}

#[test]
fn hostile_path_and_question_text_is_escaped_in_the_ui() {
    let bad = "a\u{1B}[31m\u{202E}b";
    let mut path = display_path(0);
    path.title = format!("T{bad}");
    path.attacker = format!("A{bad}");
    path.missing_control = format!("M{bad}");
    path.impact = format!("I{bad}");
    path.break_here = format!("B{bad}");
    path.steps[0].text = format!("S{bad}");
    path.assumptions = vec![format!("As{bad}")];
    let mut r = report_with_paths(0, data(2));
    r.attack_paths = vec![path];
    r.applied_context = vec![format!("ctx {bad}")];
    let original = r.clone();
    let mut app = App::new();
    app.finish(r);
    ch(&mut app, '4');
    press(&mut app, KeyCode::Enter);
    let (term, _areas) = render(122, 31, &app);
    let text = screen(&term);
    assert!(!text.contains('\u{1B}'), "raw ESC in screen:\n{text}");
    assert!(!text.contains('\u{202E}'), "raw bidi in screen:\n{text}");
    assert!(text.contains("\\u{1B}"), "escaped bad text shown:\n{text}");
    ch(&mut app, '?');
    let (term, _areas) = render(122, 31, &app);
    let text = screen(&term);
    assert!(!text.contains('\u{1B}'), "raw ESC in help:\n{text}");
    assert!(!text.contains('\u{202E}'), "raw bidi in help:\n{text}");
    assert!(text.contains("Questions for the owner"), "{text}");
    assert_eq!(app.report(), Some(&original), "Report stays untouched");
}

#[test]
fn redraw_after_finish_clears_old_path_rows() {
    let mut app = loaded_paths(1);
    ch(&mut app, '4');
    press(&mut app, KeyCode::Enter);
    let backend = TestBackend::new(100, 30);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal
        .draw(|f| {
            let _ = ui::draw(f, &app);
        })
        .unwrap();
    let before = screen(&terminal);
    assert!(before.contains("Attack path title 0"), "{before}");
    assert!(before.contains("First step 0"), "{before}");

    app.finish(report_with_paths(0, data(2)));
    terminal
        .draw(|f| {
            let _ = ui::draw(f, &app);
        })
        .unwrap();
    let after = screen(&terminal);
    assert!(!after.contains("Attack path title 0"), "{after}");
    assert!(!after.contains("First step 0"), "{after}");
    assert!(after.contains("No Attack paths"), "{after}");
}

/// `tui::run` tells the App the size of the Detail after every frame.
fn drawn(app: &mut App, width: u16, height: u16) -> String {
    let mut text = String::new();
    for _ in 0..2 {
        let (term, areas) = render(width, height, app);
        app.set_detail_width(areas.detail_text_width());
        app.set_detail_height(areas.detail_inner().height);
        text = screen(&term);
    }
    text
}

#[test]
fn the_chosen_step_stays_on_a_small_screen_and_the_end_can_be_reached() {
    let mut report = report_with_paths(1, data(4));
    let step = report.attack_paths[0].steps[1].clone();
    report.attack_paths[0].steps.push(AttackStep {
        text: "Third step 0".into(),
        ..step
    });
    report.attack_paths[0].attacker = "An attacker with a long description. ".repeat(4);
    let mut app = App::new();
    app.finish(report);
    ch(&mut app, '4');
    let _ = drawn(&mut app, 80, 24);
    press(&mut app, KeyCode::Enter);
    for step in ["First step 0", "Second step 0", "Third step 0"] {
        let text = drawn(&mut app, 80, 24);
        assert!(text.contains(&format!("▶ {}", step_number(step))), "{text}");
        assert!(text.contains(step), "{text}");
        press(&mut app, KeyCode::Down);
    }
    // Below the last step the keys scroll to the rest of the five parts.
    for _ in 0..20 {
        if drawn(&mut app, 80, 24).contains("Break here 0") {
            break;
        }
        press(&mut app, KeyCode::Down);
    }
    assert!(drawn(&mut app, 80, 24).contains("Break here 0"));
    assert_eq!(app.step_selected(), Some(2));
    // And back up to the first step and the top.
    for _ in 0..40 {
        press(&mut app, KeyCode::Up);
    }
    let text = drawn(&mut app, 80, 24);
    assert_eq!(app.step_selected(), Some(0));
    assert!(text.contains("Path 01 · score 80"), "{text}");

    ch(&mut app, 'G');
    let text = drawn(&mut app, 80, 24);
    assert_eq!(app.step_selected(), Some(2));
    assert!(text.contains("Break here 0"), "{text}");
}

fn step_number(step: &str) -> &'static str {
    match step.split(' ').next() {
        Some("First") => "1.",
        Some("Second") => "2.",
        _ => "3.",
    }
}

#[test]
fn a_step_that_is_on_the_screen_does_not_scroll() {
    let mut app = loaded_paths(1);
    ch(&mut app, '4');
    let _ = drawn(&mut app, 122, 31);
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Down);
    let text = drawn(&mut app, 122, 31);
    assert!(text.contains("▶ 2. Second step 0"), "{text}");
    assert!(text.contains("Path 01 · score 80"), "{text}");
}

#[test]
fn help_shows_the_whole_question_and_its_setting() {
    let mut f = code("rule.q", Severity::High, Status::Fail, Exposure::Internet);
    f.assumptions = vec![
        "repo is public".into(),
        "the service port is reachable from the network".into(),
    ];
    let mut app = App::new();
    app.finish(report_with(vec![f], vec![], vec![]));
    ch(&mut app, '?');
    let text = screen(&render(80, 30, &app).0);
    let rows: Vec<&str> = text
        .lines()
        .filter_map(|l| {
            l.split('│')
                .find(|c| !c.trim().is_empty() && c.starts_with("  "))
        })
        .map(str::trim)
        .collect();
    let help = rows.join(" ");
    assert!(help.contains("set repo_visibility in zwei.toml"), "{text}");
    assert!(help.contains("from the network?"), "{text}");
}

#[test]
fn a_long_step_lists_five_findings_and_counts_the_rest() {
    let findings: Vec<Finding> = (0..8)
        .map(|i| {
            code(
                &format!("rule.f{i}"),
                Severity::High,
                Status::Fail,
                Exposure::Internet,
            )
        })
        .collect();
    let mut report = report_with_paths(1, findings.clone());
    report.attack_paths[0].steps[0].fingerprints =
        findings.iter().map(|f| f.fingerprint.clone()).collect();
    let mut app = App::new();
    app.finish(report);
    ch(&mut app, '4');
    let text = app.detail_lines().join("\n");
    assert_eq!(text.matches("Finding: ").count(), 5, "{text}");
    assert!(text.contains("and 3 more: Enter, then n"), "{text}");
}
