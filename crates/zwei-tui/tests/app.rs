//! `App`: filters, selection, keys, scan events. No terminal involved.

use std::time::{Duration, Instant};

use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use zwei_core::fingerprint::Matched;
use zwei_core::summary::display_order;
use zwei_core::{
    Area, AttackPath, AttackStep, Category, Confidence, Exposure, Finding, HostInfo, HttpEvidence,
    Lang, Location, Report, ScanEvent, Severity, Status, Target,
};
use zwei_tui::app::{
    Action, App, ExportFormat, FILTER_ROWS, Mode, PAGE, Panel, SortMode, ViewKind,
};
use zwei_tui::context::Context;
use zwei_tui::paths;

const SEVS: [Severity; 5] = [
    Severity::Info,
    Severity::Low,
    Severity::Medium,
    Severity::High,
    Severity::Critical,
];
const CONFS: [Confidence; 4] = [
    Confidence::Low,
    Confidence::Medium,
    Confidence::High,
    Confidence::Confirmed,
];
const EXPS: [Exposure; 5] = [
    Exposure::Internet,
    Exposure::Repo,
    Exposure::Content,
    Exposure::Network,
    Exposure::Local,
];
const STATUSES: [Status; 5] = [
    Status::Fail,
    Status::Pass,
    Status::Info,
    Status::Skipped,
    Status::Error,
];

fn finding(i: usize) -> Finding {
    let code = !i.is_multiple_of(3);
    let (area, category) = if code {
        (
            Area::Code,
            if i.is_multiple_of(2) {
                Category::Secrets
            } else {
                Category::LlmApp
            },
        )
    } else {
        (Area::CodingAgents, Category::Mcp)
    };
    Finding {
        rule_id: format!("rule.r{i}"),
        fingerprint: format!("fp{i}"),
        area,
        category,
        severity: SEVS[i % 5],
        status: STATUSES[(i / 2) % 5],
        confidence: CONFS[(i / 3) % 4],
        exposure: EXPS[(i / 5 + i) % 5],
        assumptions: vec![],
        title: format!("Title {i}"),
        description: if i.is_multiple_of(7) {
            "has NeedLe inside".into()
        } else {
            format!("desc {i}")
        },
        evidence: if i.is_multiple_of(11) {
            vec!["evidence needle".into()]
        } else {
            vec![]
        },
        remediation: "fix it".into(),
        location: code.then(|| Location {
            file: format!("src/f{i}.ts"),
            line: i as u32 + 1,
            column: 1,
            snippet: vec![format!("line {i}")],
        }),
        http: None,
        cwe: vec!["CWE-1".into()],
        owasp: vec![],
        cvss: None,
        needs_root: false,
        service: None,
    }
}

fn report(findings: Vec<Finding>) -> Report {
    Report {
        version: zwei_core::REPORT_VERSION,
        zwei_version: "0".into(),
        targets: vec![Target::Codebase {
            path: ".".into(),
            git_commit: None,
            files_scanned: 1,
            coverage: zwei_core::Coverage::default(),
        }],
        started_at: 1,
        finished_at: 2,
        findings,
        attack_paths: vec![],
        baseline_hidden: None,
        applied_context: vec![],
        suppressed: vec![],
    }
}

fn data(n: usize) -> Vec<Finding> {
    (0..n).map(finding).collect()
}

fn loaded(findings: Vec<Finding>) -> App {
    let mut app = App::new();
    app.finish(report(findings));
    app
}

fn k(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}
fn press(app: &mut App, code: KeyCode) -> Action {
    app.on_key(k(code))
}
fn ch(app: &mut App, c: char) -> Action {
    press(app, KeyCode::Char(c))
}
fn type_str(app: &mut App, s: &str) {
    for c in s.chars() {
        ch(app, c);
    }
}
fn ctrl_c() -> KeyEvent {
    KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)
}
fn titles(app: &App) -> Vec<String> {
    app.visible().map(|f| f.title.clone()).collect()
}
fn selected_title(app: &App) -> Option<String> {
    app.selected_finding().map(|f| f.title.clone())
}
fn assert_valid(app: &App) {
    match app.selected() {
        None => assert_eq!(app.visible_count(), 0),
        Some(r) => assert!(r < app.visible_count()),
    }
    assert_eq!(app.selected_finding().is_some(), app.selected().is_some());
}

// ---------------------------------------------------------------- keys

#[test]
fn initial_state() {
    let app = loaded(data(10));
    assert_eq!(app.panel(), Panel::Findings);
    assert_eq!(app.mode(), Mode::Normal);
    assert_eq!(app.view(), ViewKind::All);
    assert_eq!(app.min_severity(), Severity::Info);
    assert_eq!(app.min_confidence(), Confidence::Low);
    assert!(!app.show_pass());
    assert_eq!(app.sort(), SortMode::Severity);
    assert!(app.visible().all(|f| f.status != Status::Pass));
}

#[test]
fn movement_keys_in_findings() {
    let mut app = loaded(data(30));
    let n = app.visible_count();
    assert!(n > 12);
    assert_eq!(app.selected(), Some(0));
    press(&mut app, KeyCode::Down);
    assert_eq!(app.selected(), Some(1));
    ch(&mut app, 'j');
    assert_eq!(app.selected(), Some(2));
    press(&mut app, KeyCode::Up);
    ch(&mut app, 'k');
    assert_eq!(app.selected(), Some(0));
    press(&mut app, KeyCode::Up);
    assert_eq!(app.selected(), Some(0));
    press(&mut app, KeyCode::PageDown);
    assert_eq!(app.selected(), Some(10));
    press(&mut app, KeyCode::PageUp);
    assert_eq!(app.selected(), Some(0));
    ch(&mut app, 'G');
    assert_eq!(app.selected(), Some(n - 1));
    press(&mut app, KeyCode::Down);
    assert_eq!(app.selected(), Some(n - 1));
    ch(&mut app, 'g');
    assert_eq!(app.selected(), Some(0));
}

#[test]
fn panel_keys() {
    let mut app = loaded(data(10));
    assert_eq!(app.panel(), Panel::Findings);
    press(&mut app, KeyCode::Right);
    assert_eq!(app.panel(), Panel::Detail);
    press(&mut app, KeyCode::Right);
    assert_eq!(app.panel(), Panel::Detail);
    ch(&mut app, 'l');
    assert_eq!(app.panel(), Panel::Detail);
    press(&mut app, KeyCode::Left);
    assert_eq!(app.panel(), Panel::Findings);
    ch(&mut app, 'h');
    assert_eq!(app.panel(), Panel::View);
    press(&mut app, KeyCode::Left);
    assert_eq!(app.panel(), Panel::View);
    ch(&mut app, 'h');
    assert_eq!(app.panel(), Panel::View);
    ch(&mut app, 'l');
    assert_eq!(app.panel(), Panel::Findings);
    // Tab cycles.
    press(&mut app, KeyCode::Tab);
    assert_eq!(app.panel(), Panel::Detail);
    press(&mut app, KeyCode::Tab);
    assert_eq!(app.panel(), Panel::View);
    press(&mut app, KeyCode::Tab);
    assert_eq!(app.panel(), Panel::Findings);
}

#[test]
fn view_panel_selects_view_and_toggles_areas() {
    let mut app = loaded(data(30));
    ch(&mut app, 'h');
    assert_eq!(app.panel(), Panel::View);
    press(&mut app, KeyCode::Down);
    assert_eq!(app.view(), ViewKind::Outside);
    ch(&mut app, 'j');
    assert_eq!(app.view(), ViewKind::Inside);
    ch(&mut app, 'k');
    assert_eq!(app.view(), ViewKind::Outside);
    press(&mut app, KeyCode::Up);
    assert_eq!(app.view(), ViewKind::All);
    press(&mut app, KeyCode::Up);
    assert_eq!(app.view(), ViewKind::All);
    ch(&mut app, '3');
    press(&mut app, KeyCode::Down);
    assert_eq!(app.view(), ViewKind::AttackPaths);
    press(&mut app, KeyCode::Down);
    assert_eq!(app.view(), ViewKind::Area(Area::Code));
    // Enter on an Area opens it, and shows its Categories.
    let before = app.view_rows().len();
    press(&mut app, KeyCode::Enter);
    assert!(app.is_open(Area::Code));
    assert!(app.view_rows().len() > before);
    assert_eq!(app.panel(), Panel::View);
    press(&mut app, KeyCode::Down);
    assert!(matches!(app.view(), ViewKind::Category(Area::Code, _)));
    assert!(app.visible().all(|f| f.area == Area::Code));
    // Enter on a Category goes to Findings.
    press(&mut app, KeyCode::Enter);
    assert_eq!(app.panel(), Panel::Findings);
    // Back and close the Area: the View falls back to the Area.
    ch(&mut app, 'h');
    press(&mut app, KeyCode::Up);
    press(&mut app, KeyCode::Enter);
    assert!(!app.is_open(Area::Code));
    // Enter on All goes to Findings.
    ch(&mut app, 'g');
    assert_eq!(app.view(), ViewKind::All);
    press(&mut app, KeyCode::Enter);
    assert_eq!(app.panel(), Panel::Findings);
    // G / PgDn / PgUp in View.
    ch(&mut app, 'h');
    ch(&mut app, 'G');
    assert_eq!(app.view(), ViewKind::Area(Area::CodingAgents));
    press(&mut app, KeyCode::PageUp);
    assert_eq!(app.view(), ViewKind::All);
    press(&mut app, KeyCode::PageDown);
    assert_eq!(app.view(), ViewKind::Area(Area::CodingAgents));
}

#[test]
fn view_counts_ignore_filters() {
    let mut app = loaded(data(30));
    let before: Vec<_> = app.view_rows().iter().map(|r| (r.kind, r.fail)).collect();
    ch(&mut app, '/');
    type_str(&mut app, "needle");
    press(&mut app, KeyCode::Enter);
    ch(&mut app, 'f');
    press(&mut app, KeyCode::Right); // severity ≥ Low
    press(&mut app, KeyCode::Esc);
    let after: Vec<_> = app.view_rows().iter().map(|r| (r.kind, r.fail)).collect();
    assert_eq!(before, after);
    let fails = |f: &dyn Fn(&Finding) -> bool| {
        data(30)
            .iter()
            .filter(|x| x.status == Status::Fail && f(x))
            .count()
    };
    let rows = app.view_rows();
    assert_eq!(rows[0].fail, fails(&|_| true));
    assert_eq!(rows[1].fail, fails(&|f| f.exposure.is_outside()));
    assert_eq!(rows[2].fail, fails(&|f| !f.exposure.is_outside()));
    let code = rows
        .iter()
        .find(|r| r.kind == ViewKind::Area(Area::Code))
        .unwrap();
    assert_eq!(code.fail, fails(&|f| f.area == Area::Code));
    assert_eq!(code.score, None);
    let agents = rows
        .iter()
        .find(|r| r.kind == ViewKind::Area(Area::CodingAgents))
        .unwrap();
    assert!(agents.score.is_some());
}

#[test]
fn number_keys_pick_view() {
    let mut app = loaded(data(30));
    ch(&mut app, '2');
    assert_eq!(app.view(), ViewKind::Outside);
    assert!(app.visible().all(|f| f.exposure.is_outside()));
    ch(&mut app, '3');
    assert_eq!(app.view(), ViewKind::Inside);
    assert!(app.visible().all(|f| !f.exposure.is_outside()));
    ch(&mut app, '1');
    assert_eq!(app.view(), ViewKind::All);
}

#[test]
fn enter_opens_popup_and_esc_closes_it() {
    let mut app = loaded(data(10));
    press(&mut app, KeyCode::Enter);
    assert_eq!(app.mode(), Mode::DetailPopup);
    press(&mut app, KeyCode::Esc);
    assert_eq!(app.mode(), Mode::Normal);
    // From Detail too.
    press(&mut app, KeyCode::Right);
    press(&mut app, KeyCode::Enter);
    assert_eq!(app.mode(), Mode::DetailPopup);
    press(&mut app, KeyCode::Esc);
    assert_eq!(app.mode(), Mode::Normal);
    // Esc in Normal leaves the popup alone and never quits.
    assert_eq!(press(&mut app, KeyCode::Esc), Action::None);
}

#[test]
fn popup_next_prev_and_scroll() {
    let mut app = loaded(data(10));
    press(&mut app, KeyCode::Enter);
    let first = selected_title(&app);
    ch(&mut app, 'n');
    assert_ne!(selected_title(&app), first);
    assert_eq!(app.selected(), Some(1));
    ch(&mut app, 'N');
    assert_eq!(selected_title(&app), first);
    ch(&mut app, 'N');
    assert_eq!(app.selected(), Some(0));
    press(&mut app, KeyCode::Down);
    assert_eq!(app.detail_scroll(), 1);
    press(&mut app, KeyCode::PageDown);
    assert!(app.detail_scroll() > 1);
    press(&mut app, KeyCode::PageUp);
    press(&mut app, KeyCode::Up);
    assert_eq!(app.detail_scroll(), 0);
    press(&mut app, KeyCode::Down);
    ch(&mut app, 'n');
    assert_eq!(app.detail_scroll(), 0, "scroll resets on a new Finding");
}

#[test]
fn detail_scroll_only_when_detail_has_focus() {
    let mut app = loaded(data(10));
    press(&mut app, KeyCode::Down);
    assert_eq!(app.selected(), Some(1));
    assert_eq!(app.detail_scroll(), 0);
    press(&mut app, KeyCode::Right);
    press(&mut app, KeyCode::Down);
    assert_eq!(app.selected(), Some(1));
    assert_eq!(app.detail_scroll(), 1);
    ch(&mut app, 'j');
    assert_eq!(app.detail_scroll(), 2);
    ch(&mut app, 'k');
    press(&mut app, KeyCode::Up);
    assert_eq!(app.detail_scroll(), 0);
    press(&mut app, KeyCode::Up);
    assert_eq!(app.detail_scroll(), 0);
    ch(&mut app, 'G');
    let last = app.detail_scroll();
    assert_eq!(last, app.detail_lines().len() - 1);
    press(&mut app, KeyCode::Down);
    assert_eq!(app.detail_scroll(), last, "scroll is clamped");
    ch(&mut app, 'g');
    assert_eq!(app.detail_scroll(), 0);
    // Scroll returns to the top when the selection changes.
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Left);
    press(&mut app, KeyCode::Down);
    assert_eq!(app.detail_scroll(), 0);
}

#[test]
fn esc_clears_search_then_moves_left_and_never_quits() {
    let mut app = loaded(data(30));
    ch(&mut app, '/');
    type_str(&mut app, "needle");
    press(&mut app, KeyCode::Enter);
    assert_eq!(app.mode(), Mode::Normal);
    assert_eq!(app.query(), "needle");
    press(&mut app, KeyCode::Right); // Detail
    assert_eq!(press(&mut app, KeyCode::Esc), Action::None);
    assert_eq!(app.query(), "");
    assert_eq!(app.panel(), Panel::Detail);
    assert_eq!(press(&mut app, KeyCode::Esc), Action::None);
    assert_eq!(app.panel(), Panel::Findings);
    press(&mut app, KeyCode::Esc);
    assert_eq!(app.panel(), Panel::View);
    assert_eq!(press(&mut app, KeyCode::Esc), Action::None);
    assert_eq!(app.panel(), Panel::View);
    assert_eq!(app.mode(), Mode::Normal);
}

#[test]
fn quit_keys() {
    let mut app = loaded(data(5));
    assert_eq!(ch(&mut app, 'q'), Action::Quit);
    assert_eq!(app.on_key(ctrl_c()), Action::Quit);
    for setup in ['/', 'f', 'e', '?'] {
        let mut app = loaded(data(5));
        ch(&mut app, setup);
        assert_eq!(app.on_key(ctrl_c()), Action::Quit, "Ctrl+C after {setup}");
    }
    let mut app = loaded(data(5));
    press(&mut app, KeyCode::Enter);
    assert_eq!(app.on_key(ctrl_c()), Action::Quit);
    // Ctrl+C also while scanning and with no data.
    let mut app = App::new();
    app.start_scan();
    assert_eq!(app.on_key(ctrl_c()), Action::Quit);
}

#[test]
fn release_events_are_ignored() {
    let mut app = loaded(data(5));
    let mut key = k(KeyCode::Char('q'));
    key.kind = KeyEventKind::Release;
    assert_eq!(app.on_key(key), Action::None);
    let mut c = ctrl_c();
    c.kind = KeyEventKind::Release;
    assert_eq!(app.on_key(c), Action::None);
    let mut down = k(KeyCode::Down);
    down.kind = KeyEventKind::Release;
    app.on_key(down);
    assert_eq!(app.selected(), Some(0));
    let mut repeat = k(KeyCode::Down);
    repeat.kind = KeyEventKind::Repeat;
    app.on_key(repeat);
    assert_eq!(app.selected(), Some(1));
}

#[test]
fn help_popup() {
    let mut app = loaded(data(5));
    ch(&mut app, '?');
    assert_eq!(app.mode(), Mode::Help);
    ch(&mut app, 'j');
    assert_eq!(app.selected(), Some(0), "keys do not leak out of Help");
    press(&mut app, KeyCode::Esc);
    assert_eq!(app.mode(), Mode::Normal);
    ch(&mut app, '?');
    ch(&mut app, '?');
    assert_eq!(app.mode(), Mode::Normal);
}

#[test]
fn unused_letters_do_nothing() {
    let mut app = loaded(data(30));
    ch(&mut app, '2');
    press(&mut app, KeyCode::Down);
    let sel = app.selected();
    let titles_before = titles(&app);
    for c in ['s', 'c', 'p', 'o', 'm', '[', ']', 'R', 'z'] {
        assert_eq!(ch(&mut app, c), Action::None);
        assert_eq!(app.mode(), Mode::Normal);
        assert_eq!(app.panel(), Panel::Findings);
        assert_eq!(app.selected(), sel);
        assert_eq!(titles(&app), titles_before);
        assert_eq!(app.view(), ViewKind::Outside);
        assert_eq!(app.toast(), None);
    }
}

#[test]
fn rescan_key_and_running_scan() {
    let mut app = loaded(data(5));
    assert_eq!(ch(&mut app, 'r'), Action::Rescan);
    app.start_scan();
    assert!(app.is_scanning());
    assert_eq!(ch(&mut app, 'r'), Action::None);
    assert!(app.toast().is_some());
    assert!(app.is_scanning());
}

#[test]
fn edit_key_uses_the_real_path() {
    let mut raw = finding(1); // has a Location
    raw.location.as_mut().unwrap().file = "src/a\u{202E}b\u{1B}.ts".into();
    raw.location.as_mut().unwrap().line = 42;
    raw.severity = Severity::Critical;
    raw.status = Status::Fail;
    raw.exposure = Exposure::Internet;
    let mut other = finding(3);
    other.location = None;
    other.severity = Severity::Low;
    other.status = Status::Fail;
    let mut app = loaded(vec![raw, other]);
    assert_eq!(
        ch(&mut app, 'x'),
        Action::Edit {
            file: "src/a\u{202E}b\u{1B}.ts".into(),
            line: 42
        }
    );
    assert!(
        !app.selected_finding()
            .unwrap()
            .location
            .as_ref()
            .unwrap()
            .file
            .contains('\u{202E}')
    );
    press(&mut app, KeyCode::Down);
    assert_eq!(ch(&mut app, 'x'), Action::None);
    assert!(app.toast().is_some());
    // Empty list: toast, no Action.
    let mut empty = loaded(vec![]);
    assert_eq!(ch(&mut empty, 'x'), Action::None);
    assert!(empty.toast().is_some());
}

#[test]
fn export_menu() {
    let mut app = loaded(data(5));
    ch(&mut app, 'e');
    assert_eq!(app.mode(), Mode::ExportMenu);
    assert_eq!(
        press(&mut app, KeyCode::Enter),
        Action::Export(ExportFormat::Markdown)
    );
    assert_eq!(app.mode(), Mode::Normal);
    ch(&mut app, 'e');
    press(&mut app, KeyCode::Down);
    assert_eq!(
        press(&mut app, KeyCode::Enter),
        Action::Export(ExportFormat::Json)
    );
    ch(&mut app, 'e');
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Up);
    assert_eq!(
        press(&mut app, KeyCode::Enter),
        Action::Export(ExportFormat::Markdown)
    );
    ch(&mut app, 'e');
    assert_eq!(press(&mut app, KeyCode::Esc), Action::None);
    assert_eq!(app.mode(), Mode::Normal);
    // No Report yet: no menu.
    let mut fresh = App::new();
    fresh.start_scan();
    ch(&mut fresh, 'e');
    assert_eq!(fresh.mode(), Mode::Normal);
    assert!(fresh.toast().is_some());
}

#[test]
fn filter_menu_keys() {
    let mut app = loaded(data(30));
    let all = app.visible_count();
    ch(&mut app, 'f');
    assert_eq!(app.mode(), Mode::FilterMenu);
    assert_eq!(app.menu_row(), 0);
    // Up wraps to the last row; Down wraps back.
    press(&mut app, KeyCode::Up);
    assert_eq!(app.menu_row(), FILTER_ROWS - 1);
    press(&mut app, KeyCode::Down);
    assert_eq!(app.menu_row(), 0);
    // Row 0: severity.
    press(&mut app, KeyCode::Right);
    assert_eq!(app.min_severity(), Severity::Low);
    press(&mut app, KeyCode::Enter);
    assert_eq!(app.min_severity(), Severity::Medium);
    ch(&mut app, ' ');
    assert_eq!(app.min_severity(), Severity::High);
    press(&mut app, KeyCode::Left);
    assert_eq!(app.min_severity(), Severity::Medium);
    for _ in 0..3 {
        press(&mut app, KeyCode::Left);
    }
    assert_eq!(app.min_severity(), Severity::Critical, "wraps");
    assert!(app.visible().all(|f| f.severity == Severity::Critical));
    // Row 1: confidence.
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Right);
    assert_eq!(app.min_confidence(), Confidence::Medium);
    press(&mut app, KeyCode::Left);
    press(&mut app, KeyCode::Left);
    assert_eq!(app.min_confidence(), Confidence::Confirmed);
    // Row 2: passed.
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Right);
    assert!(app.show_pass());
    press(&mut app, KeyCode::Left);
    assert!(!app.show_pass());
    // Row 3: sort.
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Right);
    assert_eq!(app.sort(), SortMode::Area);
    press(&mut app, KeyCode::Left);
    assert_eq!(app.sort(), SortMode::Severity);
    press(&mut app, KeyCode::Right);
    // Row 4: reset all.
    press(&mut app, KeyCode::Down);
    assert_eq!(app.menu_row(), 4);
    press(&mut app, KeyCode::Enter);
    assert_eq!(app.min_severity(), Severity::Info);
    assert_eq!(app.min_confidence(), Confidence::Low);
    assert!(!app.show_pass());
    assert_eq!(app.sort(), SortMode::Severity);
    assert_eq!(app.visible_count(), all);
    // Close with Esc, f and q.
    for close in [KeyCode::Esc, KeyCode::Char('f'), KeyCode::Char('q')] {
        ch(&mut app, 'f');
        assert_eq!(press(&mut app, close), Action::None);
        assert_eq!(app.mode(), Mode::Normal);
    }
    // j/k do not leak into the table.
    let sel = app.selected();
    ch(&mut app, 'f');
    ch(&mut app, 'j');
    assert_eq!(app.selected(), sel);
}

#[test]
fn reset_all_clears_search_too() {
    let mut app = loaded(data(30));
    ch(&mut app, '/');
    type_str(&mut app, "needle");
    press(&mut app, KeyCode::Enter);
    ch(&mut app, 'f');
    press(&mut app, KeyCode::Up);
    press(&mut app, KeyCode::Enter);
    assert_eq!(app.query(), "");
}

#[test]
fn filter_menu_applies_immediately_to_titles() {
    let mut app = loaded(data(30));
    ch(&mut app, 'f');
    press(&mut app, KeyCode::Right);
    press(&mut app, KeyCode::Right);
    press(&mut app, KeyCode::Right);
    press(&mut app, KeyCode::Right); // Critical
    assert!(app.filter_label().contains("sev≥CRITICAL"));
    assert_eq!(
        app.findings_title(),
        format!("Findings {}/{}", app.visible_count(), 30)
    );
}

// -------------------------------------------------------------- search

#[test]
fn search_mode_takes_letters_as_text() {
    let mut app = loaded(data(30));
    ch(&mut app, '/');
    assert_eq!(app.mode(), Mode::Search);
    for c in ['q', 'f', '/', 'e', 'x', '1', '?'] {
        assert_eq!(ch(&mut app, c), Action::None);
        assert_eq!(app.mode(), Mode::Search);
    }
    assert_eq!(app.query(), "qf/ex1?");
    assert_eq!(app.on_key(ctrl_c()), Action::Quit);
    press(&mut app, KeyCode::Backspace);
    assert_eq!(app.query(), "qf/ex1");
    press(&mut app, KeyCode::Esc);
    assert_eq!(app.query(), "");
    assert_eq!(app.mode(), Mode::Normal);
    // Backspace on empty text is fine; Enter applies.
    ch(&mut app, '/');
    press(&mut app, KeyCode::Backspace);
    type_str(&mut app, "NEEDLE");
    press(&mut app, KeyCode::Enter);
    assert_eq!(app.mode(), Mode::Normal);
    assert_eq!(app.query(), "NEEDLE");
    assert!(app.visible_count() > 0);
}

#[test]
fn search_is_live_and_case_insensitive_over_four_fields() {
    let mut f_rule = finding(0);
    f_rule.rule_id = "secrets.GitHub_PAT".into();
    let mut f_title = finding(1);
    f_title.title = "Tokens in Bundle".into();
    let mut f_desc = finding(2);
    f_desc.description = "Leaks to the CDN".into();
    let mut f_ev = finding(4);
    f_ev.evidence = vec!["key=Abc123".into()];
    let mut f_rem = finding(5);
    f_rem.remediation = "zzz-only-in-remediation".into();
    for f in [
        &mut f_rule,
        &mut f_title,
        &mut f_desc,
        &mut f_ev,
        &mut f_rem,
    ] {
        f.status = Status::Fail;
    }
    let mut app = loaded(vec![f_rule, f_title, f_desc, f_ev, f_rem]);
    ch(&mut app, '/');
    type_str(&mut app, "github");
    assert_eq!(app.visible_count(), 1, "live, before Enter");
    press(&mut app, KeyCode::Esc);
    type_str(&mut app, "x"); // Normal mode: not text
    ch(&mut app, '/');
    type_str(&mut app, "BUNDLE");
    assert_eq!(app.visible_count(), 1);
    for _ in 0..6 {
        press(&mut app, KeyCode::Backspace);
    }
    type_str(&mut app, "cdn");
    assert_eq!(app.visible_count(), 1);
    for _ in 0..3 {
        press(&mut app, KeyCode::Backspace);
    }
    type_str(&mut app, "abc123");
    assert_eq!(app.visible_count(), 1);
    for _ in 0..6 {
        press(&mut app, KeyCode::Backspace);
    }
    type_str(&mut app, "only-in-remediation");
    assert_eq!(app.visible_count(), 0, "remediation is not searched");
    assert!(app.empty_reason().unwrap().contains("filtered"));
}

// ------------------------------------------------------ filter oracle

fn drive_filters(app: &mut App, view: usize, sev: usize, conf: usize, pass: bool, q: &str) {
    ch(app, 'h');
    ch(app, 'g');
    for _ in 0..view {
        ch(app, 'j');
    }
    ch(app, 'l');
    ch(app, 'f');
    for _ in 0..sev {
        press(app, KeyCode::Right);
    }
    press(app, KeyCode::Down);
    for _ in 0..conf {
        press(app, KeyCode::Right);
    }
    if pass {
        press(app, KeyCode::Down);
        press(app, KeyCode::Right);
    }
    press(app, KeyCode::Esc);
    if !q.is_empty() {
        ch(app, '/');
        type_str(app, q);
        press(app, KeyCode::Enter);
    }
}

#[test]
fn every_filter_combination_matches_a_plain_filter() {
    let all = data(60);
    // View rows: All, Outside, Inside, Attack paths, Code, Coding Agents.
    type ViewPred = Box<dyn Fn(&Finding) -> bool>;
    let views: [ViewPred; 6] = [
        Box::new(|_| true),
        Box::new(|f| f.exposure.is_outside()),
        Box::new(|f| !f.exposure.is_outside()),
        Box::new(|_| false),
        Box::new(|f| f.area == Area::Code),
        Box::new(|f| f.area == Area::CodingAgents),
    ];
    let queries = ["", "needle", "RULE.R1", "title 2", "no-such-text"];
    let mut combos = 0;
    let mut nonempty = 0;
    for (vi, in_view) in views.iter().enumerate() {
        #[allow(clippy::needless_range_loop)]
        for sev in 0..5 {
            #[allow(clippy::needless_range_loop)]
            for conf in 0..4 {
                for pass in [false, true] {
                    for q in queries {
                        let mut app = loaded(all.clone());
                        drive_filters(&mut app, vi, sev, conf, pass, q);
                        let mut want: Vec<&Finding> = all
                            .iter()
                            .filter(|f| in_view(f))
                            .filter(|f| f.severity >= SEVS[sev] && f.confidence >= CONFS[conf])
                            .filter(|f| pass || f.status != Status::Pass)
                            .filter(|f| {
                                let q = q.to_lowercase();
                                [&f.rule_id, &f.title, &f.description]
                                    .into_iter()
                                    .chain(f.evidence.iter())
                                    .any(|s| s.to_lowercase().contains(&q))
                            })
                            .collect();
                        want.sort_by(|a, b| display_order(a, b));
                        let got: Vec<&str> = app.visible().map(|f| f.rule_id.as_str()).collect();
                        let want: Vec<&str> = want.iter().map(|f| f.rule_id.as_str()).collect();
                        assert_eq!(
                            got, want,
                            "view {vi} sev {sev} conf {conf} pass {pass} q {q:?}"
                        );
                        assert_valid(&app);
                        combos += 1;
                        nonempty += usize::from(!got.is_empty());
                    }
                }
            }
        }
    }
    assert_eq!(combos, 6 * 5 * 4 * 2 * 5);
    assert!(nonempty > 100, "the data must exercise non-empty results");
}

#[test]
fn sort_by_area_groups_areas() {
    let mut app = loaded(data(40));
    ch(&mut app, 'f');
    for _ in 0..3 {
        press(&mut app, KeyCode::Down);
    }
    press(&mut app, KeyCode::Right);
    assert_eq!(app.sort(), SortMode::Area);
    let areas: Vec<Area> = app.visible().map(|f| f.area).collect();
    let mut sorted = areas.clone();
    sorted.sort();
    assert_eq!(areas, sorted);
    // Within an Area the order is display_order.
    let v: Vec<&Finding> = app.visible().collect();
    for w in v.windows(2) {
        if w[0].area == w[1].area {
            assert_ne!(display_order(w[0], w[1]), std::cmp::Ordering::Greater);
        }
    }
}

// ---------------------------------------------------------- selection

#[test]
fn selection_sticks_to_finding_when_new_ones_arrive_above() {
    let mut app = App::new();
    app.start_scan();
    for i in [10, 11, 12, 13, 14, 15] {
        let mut f = finding(i);
        f.status = Status::Fail;
        f.severity = Severity::Medium;
        app.on_event(ScanEvent::Finding { finding: f });
    }
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Down);
    let title = selected_title(&app);
    let row = app.selected();
    let mut top = finding(20);
    top.status = Status::Fail;
    top.severity = Severity::Critical;
    top.exposure = Exposure::Internet;
    app.on_event(ScanEvent::Finding { finding: top });
    assert_eq!(selected_title(&app), title);
    assert_eq!(app.selected(), row.map(|r| r + 1));
    assert_valid(&app);
}

#[test]
fn selection_sticks_across_sort_and_filter_changes() {
    let mut app = loaded(data(40));
    for _ in 0..4 {
        press(&mut app, KeyCode::Down);
    }
    let title = selected_title(&app).unwrap();
    // Sort change.
    ch(&mut app, 'f');
    for _ in 0..3 {
        press(&mut app, KeyCode::Down);
    }
    press(&mut app, KeyCode::Right);
    assert_eq!(selected_title(&app).as_deref(), Some(title.as_str()));
    press(&mut app, KeyCode::Right);
    assert_eq!(selected_title(&app).as_deref(), Some(title.as_str()));
    // Filter change that keeps it.
    press(&mut app, KeyCode::Up);
    press(&mut app, KeyCode::Up);
    press(&mut app, KeyCode::Up); // severity row
    let sel = app.selected_finding().unwrap().clone();
    for _ in 0..4 {
        if app.min_severity() < sel.severity {
            press(&mut app, KeyCode::Right);
        }
    }
    assert_eq!(selected_title(&app).as_deref(), Some(title.as_str()));
    press(&mut app, KeyCode::Esc);
    // View change that keeps it.
    ch(&mut app, '1');
    assert_eq!(selected_title(&app).as_deref(), Some(title.as_str()));
}

#[test]
fn selection_is_clamped_when_the_finding_disappears() {
    let mut app = loaded(data(40));
    ch(&mut app, 'G');
    let last = app.visible_count() - 1;
    assert_eq!(app.selected(), Some(last));
    ch(&mut app, '/');
    type_str(&mut app, "needle");
    assert!(app.visible_count() < last + 1);
    assert_eq!(app.selected(), Some(app.visible_count() - 1));
    assert_valid(&app);
    // Nothing matches: no selection; clearing brings a valid one back.
    type_str(&mut app, "zzzz");
    assert_eq!(app.selected(), None);
    assert_eq!(app.selected_finding(), None);
    press(&mut app, KeyCode::Esc);
    assert_valid(&app);
    assert!(app.selected().is_some());
}

#[test]
fn popup_closes_when_the_list_becomes_empty() {
    let mut app = loaded(data(10));
    press(&mut app, KeyCode::Enter);
    assert_eq!(app.mode(), Mode::DetailPopup);
    app.finish(report(vec![]));
    assert_eq!(app.mode(), Mode::Normal);
}

#[test]
fn empty_list_survives_every_key_in_every_mode() {
    let keys = [
        KeyCode::Up,
        KeyCode::Down,
        KeyCode::Left,
        KeyCode::Right,
        KeyCode::PageUp,
        KeyCode::PageDown,
        KeyCode::Enter,
        KeyCode::Esc,
        KeyCode::Tab,
        KeyCode::BackTab,
        KeyCode::Backspace,
        KeyCode::Home,
        KeyCode::End,
        KeyCode::Delete,
        KeyCode::F(1),
    ];
    let mut codes: Vec<KeyCode> = keys.to_vec();
    codes.extend(
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/?[] "
            .chars()
            .map(KeyCode::Char),
    );
    for entry in ["", "/", "f", "e", "?"] {
        for code in &codes {
            for scanning in [false, true] {
                let mut app = if scanning { App::new() } else { loaded(vec![]) };
                if scanning {
                    app.start_scan();
                }
                for c in entry.chars() {
                    ch(&mut app, c);
                }
                let _ = press(&mut app, *code);
                assert_valid(&app);
                assert!(app.visible_count() == 0);
                let _ = app.detail_lines();
                let _ = app.key_hints();
                let _ = app.empty_reason();
                let _ = app.findings_title();
                let _ = app.filter_label();
            }
        }
    }
}

// ------------------------------------------------------- scan events

fn started(target: Target, total: usize) -> ScanEvent {
    ScanEvent::Started {
        target,
        total_rules: total,
        started_at: 1,
        zwei_version: "0".into(),
    }
}
fn progress(index: usize, rule_id: &str, name: &str) -> ScanEvent {
    ScanEvent::Progress {
        index,
        rule_id: rule_id.into(),
        rule_name: name.into(),
    }
}

#[test]
fn progress_is_summed_over_concurrent_scans() {
    let mut app = App::new();
    assert!(!app.is_scanning());
    assert_eq!(app.progress(), (0, 0));
    app.on_event(started(
        Target::Codebase {
            path: ".".into(),
            git_commit: None,
            files_scanned: 0,
            coverage: zwei_core::Coverage::default(),
        },
        40,
    ));
    app.on_event(started(
        Target::CodingAgents {
            users: vec![],
            platform: "linux".into(),
        },
        18,
    ));
    assert!(app.is_scanning());
    assert_eq!(app.progress(), (0, 58));
    app.on_event(progress(10, "code.file", "src/a.ts"));
    assert_eq!(app.progress(), (10, 58));
    app.on_event(progress(3, "claude_code", "Claude Code"));
    assert_eq!(app.progress(), (13, 58));
    assert_eq!(app.progress_label(), "Claude Code");
    app.on_event(progress(25, "code.file", "src/b.ts"));
    assert_eq!(app.progress(), (28, 58));
    assert_eq!(app.area_progress(Area::Code), (25, 40));
    assert_eq!(app.area_progress(Area::CodingAgents), (3, 18));
    app.on_event(ScanEvent::Finished { finished_at: 3 });
    app.finish(report(vec![]));
    assert!(!app.is_scanning());
}

fn host_started(total: usize) -> ScanEvent {
    started(
        Target::Host(HostInfo {
            hostname: "EXAMPLE-host".into(),
            os: "linux".into(),
            kernel: "6.0".into(),
            euid: 1000,
        }),
        total,
    )
}

fn code_started(total: usize) -> ScanEvent {
    started(
        Target::Codebase {
            path: ".".into(),
            git_commit: None,
            files_scanned: 0,
            coverage: zwei_core::Coverage::default(),
        },
        total,
    )
}

fn agents_started(total: usize) -> ScanEvent {
    started(
        Target::CodingAgents {
            users: vec![],
            platform: "linux".into(),
        },
        total,
    )
}

#[test]
fn area_tagged_events_count_for_their_own_area() {
    let mut app = App::new();
    app.start_scan();
    app.on_area_events([
        (Area::Host, host_started(40)),
        (Area::CodingAgents, agents_started(18)),
        (Area::Code, code_started(60)),
    ]);
    app.on_area_events([
        (Area::Host, progress(10, "host.ssh_config", "SSH config")),
        (Area::Code, progress(25, "code.file", "src/a.ts")),
        (
            Area::CodingAgents,
            progress(3, "claude_code", "Claude Code"),
        ),
        (Area::Host, progress(30, "host.sudoers", "sudoers")),
        (Area::CodingAgents, progress(5, "cursor", "Cursor")),
        (Area::Code, progress(50, "code.file", "src/b.ts")),
    ]);
    assert_eq!(app.area_progress(Area::Host), (30, 40));
    assert_eq!(app.area_progress(Area::CodingAgents), (5, 18));
    assert_eq!(app.area_progress(Area::Code), (50, 60));
    for area in [Area::Host, Area::CodingAgents, Area::Code] {
        let (done, total) = app.area_progress(area);
        assert!(done <= total, "{area:?}: {done} > {total}");
    }
    assert_eq!(app.progress(), (85, 118));
    // The passed Area wins over the rule_id fallback.
    app.on_area_events([(Area::Host, progress(35, "code.file", "not code"))]);
    assert_eq!(app.area_progress(Area::Host), (35, 40));
    assert_eq!(app.area_progress(Area::Code), (50, 60));
    // Finishing one Area fills only that Area.
    app.area_done(Area::Host);
    assert_eq!(app.area_progress(Area::Host), (40, 40));
    assert_eq!(app.area_progress(Area::CodingAgents), (5, 18));
    assert_eq!(app.area_progress(Area::Code), (50, 60));
    assert_eq!(app.progress(), (95, 118));
}

#[test]
fn start_scan_drops_area_progress_of_the_previous_scan() {
    let mut app = App::new();
    app.start_scan();
    app.on_area_events([
        (Area::Host, host_started(40)),
        (Area::Host, progress(10, "host.ssh_config", "SSH config")),
        (Area::CodingAgents, agents_started(18)),
        (
            Area::CodingAgents,
            progress(5, "claude_code", "Claude Code"),
        ),
    ]);
    assert_eq!(app.progress(), (15, 58));
    assert_eq!(app.progress_label(), "Claude Code");
    app.start_scan();
    assert_eq!(app.area_progress(Area::Host), (0, 0));
    assert_eq!(app.area_progress(Area::CodingAgents), (0, 0));
    assert_eq!(app.progress(), (0, 0));
    assert_eq!(app.progress_label(), "");
}

#[test]
fn progress_events_do_not_change_findings_report_or_order() {
    fn run(with_progress: bool) -> App {
        let mut app = App::new();
        app.start_scan();
        let mut fs = data(12);
        for f in &mut fs {
            f.status = Status::Fail;
        }
        let mut events = Vec::new();
        if with_progress {
            events.push((Area::Host, host_started(12)));
            events.push((Area::CodingAgents, agents_started(12)));
            events.push((Area::Code, code_started(12)));
        }
        for (i, f) in fs.iter().enumerate() {
            if with_progress {
                let area = match i % 3 {
                    0 => Area::Host,
                    1 => Area::CodingAgents,
                    _ => Area::Code,
                };
                let rule_id = match area {
                    Area::Host => "host.ssh_config",
                    Area::CodingAgents => "claude_code",
                    _ => "code.file",
                };
                events.push((area, progress(i + 1, rule_id, "step")));
            }
            events.push((f.area, ScanEvent::Finding { finding: f.clone() }));
        }
        app.on_area_events(events);
        app.finish(report(fs));
        app
    }

    let plain = run(false);
    let with = run(true);
    let ids =
        |app: &App| -> Vec<String> { app.findings().iter().map(|f| f.rule_id.clone()).collect() };
    assert_eq!(ids(&with), ids(&plain));
    assert_eq!(titles(&with), titles(&plain));
    assert_eq!(with.report(), plain.report());
    assert_eq!(
        with.report().unwrap().findings,
        plain.report().unwrap().findings
    );
    assert_valid(&with);
}

#[test]
fn findings_appear_during_scan_and_finish_replaces_them() {
    let mut app = App::new();
    app.start_scan();
    assert!(app.empty_reason().unwrap().contains("Waiting"));
    for i in 0..5 {
        let mut f = finding(i + 100);
        f.status = Status::Fail;
        app.on_event(ScanEvent::Finding { finding: f });
    }
    assert_eq!(app.visible_count(), 5);
    assert!(app.report().is_none());
    let mut kept = finding(1);
    kept.status = Status::Fail;
    let final_report = report(vec![kept.clone()]);
    app.finish(final_report.clone());
    assert_eq!(app.visible_count(), 1);
    assert_eq!(app.findings().len(), 1);
    assert!(!app.is_scanning());
    assert_eq!(app.report(), Some(&final_report));
    assert_valid(&app);
}

#[test]
fn context_moves_a_finding_from_outside_to_inside() {
    let mut f = finding(1);
    f.status = Status::Fail;
    f.exposure = Exposure::Internet;
    let mut app = App::new();
    app.start_scan();
    app.on_event(ScanEvent::Finding { finding: f.clone() });
    ch(&mut app, '2');
    assert_eq!(app.visible_count(), 1);
    let rows = app.view_rows();
    assert_eq!((rows[1].fail, rows[2].fail), (1, 0));
    f.exposure = Exposure::Repo; // still outside
    f.exposure = Exposure::Local; // context changed it
    app.finish(report(vec![f]));
    assert_eq!(app.visible_count(), 0);
    let rows = app.view_rows();
    assert_eq!((rows[1].fail, rows[2].fail), (0, 1));
    ch(&mut app, '3');
    assert_eq!(app.visible_count(), 1);
    assert_valid(&app);
}

#[test]
fn failed_scan_toasts_and_stops() {
    let mut app = App::new();
    app.start_scan();
    app.fail("scan failed: boom\u{1B}[31m".into());
    assert!(!app.is_scanning());
    let t = app.toast().unwrap();
    assert!(t.contains("boom"));
    assert!(!t.contains('\u{1B}'));
}

#[test]
fn start_scan_resets_and_area_view_falls_back() {
    let mut app = loaded(data(30));
    ch(&mut app, 'h');
    ch(&mut app, 'G');
    assert_eq!(app.view(), ViewKind::Area(Area::CodingAgents));
    app.start_scan();
    assert_eq!(app.view(), ViewKind::All);
    assert_eq!(app.visible_count(), 0);
    assert!(app.report().is_none());
}

// -------------------------------------------------------------- escape

const BAD: &str = "a\u{1B}[31m\u{202E}b\u{7}\u{0}";

fn is_clean(s: &str) -> bool {
    !s.chars()
        .any(|c| (c.is_control() && c != '\n' && c != '\t') || c == '\u{202E}')
}

#[test]
fn control_characters_never_reach_display_text_but_export_is_exact() {
    let mut f = finding(1);
    f.status = Status::Fail;
    f.title = format!("T{BAD}");
    f.description = format!("D{BAD}");
    f.evidence = vec![format!("E{BAD}")];
    f.remediation = format!("R{BAD}");
    f.assumptions = vec![format!("A{BAD}")];
    f.location = Some(Location {
        file: format!("p{BAD}.ts"),
        line: 3,
        column: 1,
        snippet: vec![format!("S{BAD}")],
    });
    f.http = Some(HttpEvidence {
        method: "GET".into(),
        url: format!("http://x/{BAD}"),
        status: 200,
        request_headers: vec![format!("H{BAD}")],
        response_headers: vec![format!("H{BAD}")],
        body_excerpt: format!("B{BAD}"),
    });
    let original = report(vec![f]);
    let mut app = App::new();
    app.finish(original.clone());
    let shown = app.selected_finding().unwrap();
    for s in [&shown.title, &shown.description, &shown.remediation]
        .into_iter()
        .chain(&shown.evidence)
        .chain(&shown.assumptions)
    {
        assert!(is_clean(s), "{s:?}");
    }
    let loc = shown.location.as_ref().unwrap();
    assert!(is_clean(&loc.file));
    assert!(loc.snippet.iter().all(|s| is_clean(s)));
    let http = shown.http.as_ref().unwrap();
    assert!(is_clean(&http.url) && is_clean(&http.body_excerpt));
    for line in app.detail_lines() {
        assert!(is_clean(&line), "{line:?}");
    }
    assert!(app.detail_lines().iter().any(|l| l.contains("\\u{202E}")));
    assert_eq!(app.report(), Some(&original), "export Report is untouched");
    // The same through scan events.
    let mut live = App::new();
    live.on_event(ScanEvent::Finding {
        finding: original.findings[0].clone(),
    });
    for line in live.detail_lines() {
        assert!(is_clean(&line), "{line:?}");
    }
    // Search text and toasts are escaped as well.
    ch(&mut app, '/');
    ch(&mut app, '\u{202E}');
    assert!(is_clean(&app.filter_label()));
    app.notify(BAD);
    assert!(is_clean(app.toast().unwrap()));
}

// --------------------------------------------------------------- toast

#[test]
fn toast_expires_after_three_seconds_of_given_time() {
    let mut app = loaded(data(3));
    let t0 = Instant::now();
    app.tick(t0);
    assert_eq!(app.toast(), None);
    app.notify("Saved ./x.md");
    assert_eq!(app.toast(), Some("Saved ./x.md"));
    app.tick(t0 + Duration::from_secs(10)); // first tick that sees it
    assert!(app.toast().is_some());
    app.tick(t0 + Duration::from_millis(12_900));
    assert!(app.toast().is_some());
    app.tick(t0 + Duration::from_millis(12_999));
    assert!(app.toast().is_some());
    app.tick(t0 + Duration::from_secs(13));
    assert_eq!(app.toast(), None);
    // A new toast gets its own three seconds.
    app.notify("again");
    assert!(app.toast().is_some());
    app.tick(t0 + Duration::from_secs(20));
    app.tick(t0 + Duration::from_secs(22));
    assert!(app.toast().is_some());
    app.tick(t0 + Duration::from_secs(23));
    assert_eq!(app.toast(), None);
}

// ------------------------------------------------------ text for ui.rs

#[test]
fn titles_labels_and_hints() {
    let mut app = App::new();
    app.start_scan();
    assert_eq!(app.findings_title(), "Findings 0/0");
    assert!(app.empty_reason().unwrap().contains("Waiting"));
    app.finish(report(vec![]));
    assert_eq!(app.empty_reason().as_deref(), Some("No Findings"));

    let mut app = loaded(data(30));
    let total = 30;
    assert_eq!(
        app.findings_title(),
        format!("Findings {}/{}", app.visible_count(), total)
    );
    assert_eq!(app.filter_label(), "All");
    ch(&mut app, '2');
    let in_view = data(30).iter().filter(|f| f.exposure.is_outside()).count();
    assert_eq!(
        app.findings_title(),
        format!("Findings {}/{}", app.visible_count(), in_view)
    );
    ch(&mut app, 'f');
    press(&mut app, KeyCode::Right);
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Right);
    press(&mut app, KeyCode::Esc);
    assert_eq!(app.filter_label(), "Outside · sev≥LOW · conf≥MEDIUM");
    assert!(app.empty_reason().is_none());
    ch(&mut app, '/');
    type_str(&mut app, "zzz");
    let reason = app.empty_reason().unwrap();
    assert!(reason.contains("filtered") && reason.contains('f') && reason.contains("Esc"));

    // Hints: only keys that apply.
    let mut app = loaded(data(10));
    let keys = |a: &App| a.key_hints().iter().map(|h| h.0).collect::<Vec<_>>();
    assert!(keys(&app).contains(&"Enter") && keys(&app).contains(&"q"));
    assert!(!keys(&app).contains(&"Ctrl+C"));
    app.start_scan();
    assert!(!keys(&app).contains(&"r"), "no rescan while scanning");
    ch(&mut app, '/');
    assert!(keys(&app).contains(&"Esc") && !keys(&app).contains(&"q"));
    press(&mut app, KeyCode::Esc);
    ch(&mut app, 'f');
    assert!(keys(&app).contains(&"←→"));
}

// -------------------------------------------------------------- random

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

#[test]
fn ten_thousand_random_keys_and_events() {
    let mut rng = Rng(0x2545_F491_4F6C_DD1D);
    let mut app = App::new();
    app.start_scan();
    let t0 = Instant::now();
    let codes = [
        KeyCode::Up,
        KeyCode::Down,
        KeyCode::Left,
        KeyCode::Right,
        KeyCode::PageUp,
        KeyCode::PageDown,
        KeyCode::Enter,
        KeyCode::Esc,
        KeyCode::Tab,
        KeyCode::BackTab,
        KeyCode::Backspace,
    ];
    let chars: Vec<char> = "qfe/?xrjkhlgGnN123abcdefghijklmnopqrstuvwxyz "
        .chars()
        .collect();
    let mut quits = 0;
    for step in 0..10_000u64 {
        match rng.below(20) {
            0..=11 => {
                let code = if rng.below(3) == 0 {
                    codes[rng.below(codes.len())]
                } else {
                    KeyCode::Char(chars[rng.below(chars.len())])
                };
                let mods = if rng.below(10) == 0 {
                    KeyModifiers::CONTROL
                } else {
                    KeyModifiers::NONE
                };
                let mut key = KeyEvent::new(code, mods);
                if rng.below(15) == 0 {
                    key.kind = KeyEventKind::Release;
                }
                if app.on_key(key) == Action::Quit {
                    quits += 1;
                }
            }
            12..=14 => {
                let mut f = finding(rng.below(200));
                f.fingerprint = format!("fp{}", rng.below(60));
                app.on_event(ScanEvent::Finding { finding: f });
            }
            15 => app.on_event(progress(
                rng.below(50),
                if rng.below(2) == 0 { "code.file" } else { "x" },
                "n",
            )),
            16 => app.on_event(started(
                Target::CodingAgents {
                    users: vec![],
                    platform: "linux".into(),
                },
                rng.below(30),
            )),
            17 => {
                let n = rng.below(60);
                app.finish(report((0..n).map(|_| finding(rng.below(200))).collect()));
            }
            18 => {
                if rng.below(3) == 0 {
                    app.fail("boom".into());
                } else {
                    app.start_scan();
                }
            }
            _ => app.tick(t0 + Duration::from_millis(step * 700)),
        }
        assert_valid(&app);
        let _ = app.detail_lines();
        let _ = app.view_rows();
        assert!(app.detail_scroll() <= app.detail_lines().len());
    }
    assert!(quits > 0);
}

#[test]
fn page_keys_scroll_detail_by_a_page() {
    let mut f = finding(1);
    f.evidence = (0..50).map(|i| format!("e{i}")).collect();
    let mut app = loaded(vec![f]);
    press(&mut app, KeyCode::Right);
    press(&mut app, KeyCode::PageDown);
    assert_eq!(app.detail_scroll(), PAGE);
    press(&mut app, KeyCode::PageDown);
    press(&mut app, KeyCode::PageUp);
    assert_eq!(app.detail_scroll(), PAGE);
    press(&mut app, KeyCode::PageUp);
    press(&mut app, KeyCode::PageUp);
    assert_eq!(app.detail_scroll(), 0);
}

#[test]
fn multi_line_text_stays_on_its_own_lines() {
    let mut f = finding(1);
    f.description = "first\nsecond\r\nth\u{1b}ird".into();
    f.remediation = "1. rotate\n2. remove".into();
    f.evidence = vec!["one\ntwo".into()];
    f.http = Some(HttpEvidence {
        method: "GET".into(),
        url: "http://x/".into(),
        status: 200,
        request_headers: vec![],
        response_headers: vec![],
        body_excerpt: "a\nb".into(),
    });
    let app = loaded(vec![f]);
    let lines = app.detail_lines();
    for want in [
        "first",
        "second",
        "th\\u{1B}ird",
        "1. rotate",
        "2. remove",
        "  a",
        "  b",
        // Evidence is one item per line, so its line break is made visible.
        "  one\\u{A}two",
    ] {
        assert!(lines.iter().any(|l| l == want), "{want:?} in {lines:?}");
    }
    assert!(lines.iter().all(|l| !l.contains('\n')));
}

#[test]
fn many_events_at_once_give_the_same_result() {
    let mut one = App::new();
    let mut all = App::new();
    let events = || {
        data(60)
            .into_iter()
            .map(|finding| ScanEvent::Finding { finding })
    };
    for e in events() {
        one.on_event(e);
    }
    all.on_events(events());
    assert_eq!(titles(&one), titles(&all));
    assert!(!titles(&all).is_empty());
    assert_valid(&all);
}

#[test]
fn a_finished_area_fills_its_share_of_the_progress() {
    let mut app = App::new();
    app.area_done(Area::CodingAgents);
    assert_eq!(app.progress(), (0, 0));
    app.on_event(started(
        Target::CodingAgents {
            users: vec![],
            platform: "linux".into(),
        },
        18,
    ));
    assert_eq!(app.progress(), (0, 18));
    app.area_done(Area::CodingAgents);
    assert_eq!(app.progress(), (18, 18));
    assert!(app.is_scanning(), "only finish() ends the scan");
}

// --------------------------------------------------------------- mouse

#[test]
fn wheel_moves_the_panel_under_the_cursor() {
    let mut app = loaded(data(10));
    app.wheel(Some(Panel::Findings), 1);
    assert_eq!(app.selected(), Some(1));
    app.wheel(Some(Panel::Findings), -1);
    assert_eq!(app.selected(), Some(0));
    app.wheel(Some(Panel::View), 1);
    assert_eq!(app.view(), ViewKind::Outside);
    app.wheel(Some(Panel::View), -1);
    assert_eq!(app.view(), ViewKind::All);
    app.wheel(Some(Panel::Detail), 1);
    assert_eq!(app.detail_scroll(), 1);
    assert_eq!(app.selected(), Some(0), "Detail wheel scrolls only");
    app.wheel(Some(Panel::Detail), -1);
    assert_eq!(app.detail_scroll(), 0);
    // Over the open popup: scroll the Detail; panel wheels are ignored.
    press(&mut app, KeyCode::Enter);
    assert_eq!(app.mode(), Mode::DetailPopup);
    app.wheel(None, 1);
    assert_eq!(app.detail_scroll(), 1);
    app.wheel(Some(Panel::Findings), 1);
    assert_eq!(app.selected(), Some(0));
    // No popup: a wheel outside every panel does nothing.
    let mut app = loaded(data(10));
    app.wheel(None, 1);
    assert_eq!(app.selected(), Some(0));
    assert_eq!(app.detail_scroll(), 0);
}

#[test]
fn click_selects_and_click_on_selected_opens_popup() {
    let mut app = loaded(data(10));
    app.click_finding(2);
    assert_eq!(app.selected(), Some(2));
    assert_eq!(app.mode(), Mode::Normal);
    app.click_finding(2);
    assert_eq!(app.mode(), Mode::DetailPopup);
    // Clicks behind the popup do nothing.
    app.click_finding(4);
    assert_eq!(app.selected(), Some(2));
    // Out of range rows are ignored.
    let mut app = loaded(data(3));
    let n = app.visible_count();
    app.click_finding(n + 5);
    assert_eq!(app.selected(), Some(0));
    assert_eq!(app.mode(), Mode::Normal);
}

#[test]
fn click_view_and_detail_move_focus() {
    let mut app = loaded(data(10));
    app.click_view(1);
    assert_eq!(app.panel(), Panel::View);
    assert_eq!(app.view(), ViewKind::Outside);
    app.click_view(99);
    assert_eq!(app.view(), ViewKind::Outside, "out of range keeps the View");
    app.click_detail();
    assert_eq!(app.panel(), Panel::Detail);
    app.click_finding(0);
    assert_eq!(app.panel(), Panel::Findings);
    ch(&mut app, '?');
    app.click_view(0);
    app.click_detail();
    assert_eq!(
        app.panel(),
        Panel::Findings,
        "clicks behind Help do nothing"
    );
    assert_eq!(app.view(), ViewKind::Outside);
}

#[test]
fn click_outside_closes_every_popup() {
    for key in ['?', 'e', 'f'] {
        let mut app = loaded(data(5));
        ch(&mut app, key);
        assert_ne!(app.mode(), Mode::Normal);
        assert!(app.close_popup(), "{key}");
        assert_eq!(app.mode(), Mode::Normal, "{key}");
        assert!(!app.close_popup(), "nothing left to close");
    }
    let mut app = loaded(data(5));
    press(&mut app, KeyCode::Enter);
    assert!(app.close_popup());
    assert_eq!(app.mode(), Mode::Normal);
    ch(&mut app, '/');
    assert_eq!(app.mode(), Mode::Search);
    assert!(!app.close_popup());
    assert_eq!(app.mode(), Mode::Search, "search is not a popup");
}

// ------------------------------------------------------- M7P.4 paths

fn path(i: usize) -> AttackPath {
    AttackPath {
        id: format!("path-{i}"),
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

fn paths_report(count: usize, findings: Vec<Finding>) -> Report {
    let mut r = report(findings);
    r.attack_paths = (0..count).map(path).collect();
    r
}

fn shown_paths(count: usize) -> App {
    let mut app = App::new();
    app.finish(paths_report(count, data(4)));
    app
}

#[test]
fn attack_paths_row_count_key_and_empty_reason() {
    let mut app = loaded(data(4));
    ch(&mut app, '4');
    assert_eq!(app.view(), ViewKind::AttackPaths);
    let row = app
        .view_rows()
        .into_iter()
        .find(|r| r.kind == ViewKind::AttackPaths)
        .expect("Attack paths row");
    assert_eq!(row.label, "Attack paths");
    assert_eq!(row.fail, 0);
    assert_eq!(app.attack_paths().len(), 0);
    let reason = app.empty_reason().expect("empty reason");
    assert!(reason.contains("No Attack paths"), "{reason}");

    app.finish(paths_report(3, data(2)));
    let row = app
        .view_rows()
        .into_iter()
        .find(|r| r.kind == ViewKind::AttackPaths)
        .unwrap();
    assert_eq!(row.fail, 3);
    assert_eq!(app.attack_paths().len(), 3);
    assert_eq!(app.empty_reason(), None);
    assert_eq!(app.path_selected(), Some(0));
}

#[test]
fn search_and_filters_do_not_hide_paths() {
    let mut app = shown_paths(2);
    ch(&mut app, '4');
    ch(&mut app, '/');
    type_str(&mut app, "no-such-text");
    press(&mut app, KeyCode::Enter);
    ch(&mut app, 'f');
    press(&mut app, KeyCode::Right);
    press(&mut app, KeyCode::Right);
    press(&mut app, KeyCode::Right);
    press(&mut app, KeyCode::Right);
    press(&mut app, KeyCode::Esc);
    assert_eq!(app.view(), ViewKind::AttackPaths);
    assert_eq!(app.visible_count(), 0);
    assert_eq!(app.attack_paths().len(), 2);
    assert_eq!(app.empty_reason(), None);
    assert_eq!(app.path_selected(), Some(0));
    let lines = app.detail_lines().join("\n");
    assert!(lines.contains("Attack path title 0"), "{lines}");
}

#[test]
fn path_enter_steps_popup_next_and_escape_levels() {
    let alpha = Finding::new(
        "secrets.github_pat",
        Area::Code,
        Category::Secrets,
        Severity::Critical,
        Exposure::Internet,
        "Alpha token",
    )
    .describe("desc")
    .fix("fix")
    .place(Location {
        file: "src/a.ts".into(),
        line: 2,
        column: 1,
        snippet: vec![],
    })
    .matched(Matched::Plain("alpha-key"))
    .fail();
    let beta = Finding::new(
        "secrets.github_pat",
        Area::Code,
        Category::Secrets,
        Severity::Critical,
        Exposure::Internet,
        "Beta token",
    )
    .describe("desc")
    .fix("fix")
    .place(Location {
        file: "src/b.ts".into(),
        line: 3,
        column: 1,
        snippet: vec![],
    })
    .matched(Matched::Plain("beta-key"))
    .fail();
    let mut r = report(vec![alpha, beta]);
    r.attack_paths = paths::build(std::slice::from_ref(&r), &Context::default(), Lang::En);
    assert_eq!(r.attack_paths.len(), 1);
    let mut app = App::new();
    app.finish(r);

    ch(&mut app, '4');
    assert_eq!(app.path_selected(), Some(0));
    assert!(!app.path_open());
    press(&mut app, KeyCode::Enter);
    assert_eq!(app.panel(), Panel::Detail);
    assert!(app.path_open());
    assert_eq!(app.step_selected(), Some(0));
    let detail = app.detail_lines().join("\n");
    assert!(detail.contains("Attacker"), "{detail}");
    assert!(detail.contains("Steps"), "{detail}");
    assert!(detail.contains("Missing control"), "{detail}");
    assert!(detail.contains("Impact"), "{detail}");
    assert!(detail.contains("Break here"), "{detail}");
    assert!(detail.contains("Alpha token"), "{detail}");
    assert!(detail.contains("Beta token"), "{detail}");
    assert!(detail.contains("src/a.ts:2"), "{detail}");
    assert!(detail.contains("src/b.ts:3"), "{detail}");

    press(&mut app, KeyCode::Down);
    assert_eq!(app.step_selected(), Some(1));
    press(&mut app, KeyCode::Up);
    assert_eq!(app.step_selected(), Some(0));

    press(&mut app, KeyCode::Enter);
    assert_eq!(app.mode(), Mode::DetailPopup);
    let first = selected_title(&app).expect("first supporting Finding");
    assert!(first == "Alpha token" || first == "Beta token", "{first}");
    ch(&mut app, 'n');
    let next = selected_title(&app).expect("next supporting Finding");
    assert_ne!(next, first);
    assert!(next == "Alpha token" || next == "Beta token", "{next}");
    ch(&mut app, 'N');
    assert_eq!(selected_title(&app).as_deref(), Some(first.as_str()));

    press(&mut app, KeyCode::Esc);
    assert_eq!(app.mode(), Mode::Normal);
    assert_eq!(app.panel(), Panel::Detail);
    assert!(app.path_open());
    press(&mut app, KeyCode::Esc);
    assert_eq!(app.panel(), Panel::Findings);
    assert!(!app.path_open());
    press(&mut app, KeyCode::Esc);
    assert_eq!(app.panel(), Panel::View);
    assert_eq!(app.view(), ViewKind::AttackPaths);

    // A narrative step without supporting Findings opens no popup.
    press(&mut app, KeyCode::Right);
    press(&mut app, KeyCode::Enter);
    assert!(app.path_open());
    press(&mut app, KeyCode::Down);
    assert_eq!(app.step_selected(), Some(1));
    press(&mut app, KeyCode::Enter);
    assert_eq!(app.mode(), Mode::Normal);
    assert!(app.toast().is_some());
}

#[test]
fn path_selection_moves_and_clamps() {
    let mut app = shown_paths(3);
    ch(&mut app, '4');
    assert_eq!(app.path_selected(), Some(0));
    press(&mut app, KeyCode::Down);
    assert_eq!(app.path_selected(), Some(1));
    ch(&mut app, 'j');
    assert_eq!(app.path_selected(), Some(2));
    press(&mut app, KeyCode::Down);
    assert_eq!(app.path_selected(), Some(2));
    ch(&mut app, 'g');
    assert_eq!(app.path_selected(), Some(0));
    ch(&mut app, 'G');
    assert_eq!(app.path_selected(), Some(2));
}

#[test]
fn host_path_uses_evidence_place_without_location() {
    let docker = Finding::new(
        "network.exposed_services",
        Area::Host,
        Category::Network,
        Severity::Critical,
        Exposure::Internet,
        "Docker API listens without TLS",
    )
    .subject(None, "tcp 0.0.0.0:2375")
    .evidence("tcp 0.0.0.0:2375 (Docker API): exposed")
    .service("docker_api")
    .fail();
    let mut r = report(vec![docker]);
    let host_target = Target::Host(HostInfo {
        hostname: "web-01".into(),
        os: "Linux".into(),
        kernel: "6.1".into(),
        euid: 0,
    });
    r.targets = vec![host_target];
    r.attack_paths = paths::build(std::slice::from_ref(&r), &Context::default(), Lang::En);
    assert_eq!(r.attack_paths.len(), 1);
    assert_eq!(r.attack_paths[0].id, "docker_api_to_root:web-01");
    let mut app = App::new();
    app.finish(r);
    ch(&mut app, '4');
    let detail = app.detail_lines().join("\n");
    assert!(
        detail.contains("tcp 0.0.0.0:2375 (Docker API): exposed"),
        "{detail}"
    );
    for want in [
        "Attacker",
        "Steps",
        "Missing control",
        "Impact",
        "Break here",
        "Connect to the Docker API without TLS verification.",
        "Mount the host filesystem in the container and take root on the host.",
    ] {
        assert!(detail.contains(want), "{want:?} missing from {detail}");
    }
    assert_eq!(
        app.selected_path().map(|p| p.id.as_str()),
        Some("docker_api_to_root:web-01")
    );
}

#[test]
fn two_databases_with_one_password_open_the_mongodb_finding() {
    let key = "example";
    let place = |line| Location {
        file: "docker-compose.yml".into(),
        line,
        column: 1,
        snippet: vec![],
    };
    let postgres = Finding::new(
        "config.default_credentials",
        Area::Code,
        Category::Config,
        Severity::High,
        Exposure::Internet,
        "Postgres default password",
    )
    .place(place(7))
    .matched(Matched::Plain(key))
    .service("postgres")
    .fail();
    let mongodb = Finding::new(
        "config.default_credentials",
        Area::Code,
        Category::Config,
        Severity::High,
        Exposure::Internet,
        "MongoDB default password",
    )
    .place(place(8))
    .matched(Matched::Plain(key))
    .service("mongodb")
    .fail();
    assert_eq!(postgres.fingerprint, mongodb.fingerprint);
    let port = Finding::new(
        "config.compose_db_port_public",
        Area::Code,
        Category::Config,
        Severity::Medium,
        Exposure::Internet,
        "MongoDB port public",
    )
    .place(place(2))
    .matched(Matched::Plain("27017:27017"))
    .service("mongodb")
    .fail();
    let mut r = report(vec![postgres, mongodb, port]);
    r.attack_paths = paths::build(std::slice::from_ref(&r), &Context::default(), Lang::En);
    assert_eq!(
        r.attack_paths
            .iter()
            .map(|p| p.id.as_str())
            .collect::<Vec<_>>(),
        ["db_password_to_data:mongodb"]
    );
    let mut app = App::new();
    app.finish(r);
    ch(&mut app, '4');
    press(&mut app, KeyCode::Enter);
    assert!(app.path_open());
    let detail = app.detail_lines().join("\n");
    assert!(detail.contains("MongoDB default password"), "{detail}");
    assert!(detail.contains("docker-compose.yml:8"), "{detail}");
    assert!(!detail.contains("Postgres default password"), "{detail}");
    press(&mut app, KeyCode::Enter);
    assert_eq!(app.mode(), Mode::DetailPopup);
    assert_eq!(
        selected_title(&app).as_deref(),
        Some("MongoDB default password")
    );
}

#[test]
fn stored_report_paths_are_shown_without_rebuilding() {
    let mut r = report(vec![]);
    r.attack_paths = vec![path(0)];
    let mut app = App::new();
    app.finish(r);
    ch(&mut app, '4');
    assert_eq!(app.attack_paths().len(), 1);
    assert_eq!(app.attack_paths()[0].title, "Attack path title 0");
    assert!(app.detail_lines().iter().any(|l| l.contains("Attacker 0")));
}

#[test]
fn path_text_from_a_hostile_report_is_escaped() {
    let mut hostile = path(0);
    hostile.title = format!("T{BAD}");
    hostile.attacker = format!("A{BAD}");
    hostile.missing_control = format!("M{BAD}");
    hostile.impact = format!("I{BAD}");
    hostile.break_here = format!("B{BAD}");
    hostile.steps[0].text = format!("S{BAD}");
    hostile.assumptions = vec![format!("As{BAD}")];
    let mut f = finding(1);
    f.title = format!("F{BAD}");
    f.status = Status::Fail;
    let original = paths_report(0, vec![f]);
    let mut original = original;
    original.attack_paths = vec![hostile];
    let mut app = App::new();
    app.finish(original.clone());
    ch(&mut app, '4');
    for line in app.detail_lines() {
        assert!(is_clean(&line), "{line:?}");
    }
    assert!(app.detail_lines().iter().any(|l| l.contains("\\u{1B}")));
    assert_eq!(app.report(), Some(&original), "Report stays untouched");
}

#[test]
fn footer_shows_only_keys_that_work_in_attack_paths() {
    let mut app = shown_paths(1);
    ch(&mut app, '4');
    let hints = |a: &App| {
        a.key_hints()
            .into_iter()
            .map(|(k, d)| format!("{k} {d}"))
            .collect::<Vec<_>>()
    };
    let list = hints(&app);
    assert!(list.iter().any(|h| h.contains("open path")), "{list:?}");
    assert!(!list.iter().any(|h| h.contains("detail")), "{list:?}");
    assert!(!list.iter().any(|h| h.contains("edit")), "{list:?}");
    press(&mut app, KeyCode::Enter);
    let steps = hints(&app);
    assert!(steps.iter().any(|h| h.contains("step")), "{steps:?}");
    assert!(steps.iter().any(|h| h.contains("finding")), "{steps:?}");
    assert!(steps.iter().any(|h| h.contains("back")), "{steps:?}");
    assert!(!steps.iter().any(|h| h.contains("detail")), "{steps:?}");
    assert!(!steps.iter().any(|h| h.contains("edit")), "{steps:?}");
}

#[test]
fn path_questions_come_from_the_shared_helper() {
    let mut c = finding(1);
    c.status = Status::Fail;
    c.assumptions = vec!["repo is public".into()];
    let mut r = paths_report(1, vec![c]);
    r.attack_paths[0].assumptions = vec!["this repo runs on this host".into()];
    let mut app = App::new();
    app.finish(r.clone());
    let got = app.questions();
    let want = zwei_core::attack::questions(&r, Lang::En);
    assert_eq!(got, want);
    assert!(got.iter().any(|q| q.assumption == "repo is public"));
    assert!(
        got.iter()
            .any(|q| q.assumption == "this repo runs on this host")
    );
}
