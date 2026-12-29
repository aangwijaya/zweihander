//! Steel focus accents, neutral selections and a Steel Finding pointer.
//! The terminal background stays transparent.

use ratatui::style::{Color, Modifier, Style};

use zwei_core::Severity;

/// Main text.
pub const TEXT: Color = Color::Rgb(0xDE, 0xDE, 0xDE);
/// Secondary text (labels, hints, `Info`, non-fail statuses).
pub const MUTED: Color = Color::Rgb(0xAA, 0xAA, 0xAA);
/// Panel borders.
pub const BORDER: Color = Color::Rgb(0x66, 0x66, 0x66);
/// Focused borders and Detail headings.
pub const ACCENT: Color = Color::Rgb(0xA6, 0xC7, 0xE8);
/// Ink on neutral tabs, the pointer and Critical badges.
pub const INK: Color = Color::Rgb(0x09, 0x09, 0x09);
/// Finding cursor, independent of Severity.
pub const POINTER: Color = Color::Rgb(0x71, 0x9A, 0xC4);
/// Background of the selected row.
pub const SELECTED_BG: Color = Color::Rgb(0x23, 0x23, 0x23);
/// Background of the matched snippet lines in Detail.
pub const SNIPPET_BG: Color = Color::Rgb(0x33, 0x4F, 0x73);

/// Critical badges use bold ink on Steel Light.
pub const CRITICAL_BG: Color = ACCENT;
/// High, orange.
pub const HIGH_FG: Color = Color::Rgb(0xF2, 0x93, 0x5C);
/// Medium, yellow.
pub const MEDIUM_FG: Color = Color::Rgb(0xDC, 0xB9, 0x57);
/// Low, green (the only green).
pub const LOW_FG: Color = Color::Rgb(0x5F, 0xCF, 0x9F);

/// Text colour of a `fail` Finding by Severity.
pub fn severity_fg(severity: Severity) -> Color {
    match severity {
        Severity::Critical => INK,
        Severity::High => HIGH_FG,
        Severity::Medium => MEDIUM_FG,
        Severity::Low => LOW_FG,
        Severity::Info => MUTED,
    }
}

/// Background of a `fail` Finding: only Critical has one.
pub fn severity_bg(severity: Severity) -> Color {
    match severity {
        Severity::Critical => CRITICAL_BG,
        _ => Color::Reset,
    }
}

/// Style of a `fail` Finding's Severity badge.
pub fn severity_style(severity: Severity) -> Style {
    let style = Style::new().fg(severity_fg(severity));
    if severity == Severity::Critical {
        style.bg(severity_bg(severity)).add_modifier(Modifier::BOLD)
    } else {
        // Inherit the row background, including selection.
        style
    }
}

/// The unfocused pointer is muted even on the selected row.
pub fn pointer_style(focused: bool) -> Style {
    if focused {
        Style::new().fg(INK).bg(POINTER)
    } else {
        muted_style().bg(Color::Reset)
    }
}

/// Keep source text legible on Steel Shadow.
pub fn snippet_style() -> Style {
    Style::new().fg(TEXT).bg(SNIPPET_BG)
}

/// Style of a non-fail Finding: its status shown muted.
pub fn status_style() -> Style {
    Style::new().fg(MUTED)
}

/// Style of the selected row: only a background, the cell colours stay.
pub fn selected_style() -> Style {
    Style::new().bg(SELECTED_BG)
}

/// Warnings in the header, e.g. `unprivileged — press R` (yellow).
pub const WARN: Color = MEDIUM_FG;

/// Style of a Hardening Score: orange < 50, yellow < 80, plain text ≥ 80.
pub fn score_style(score: u8) -> Style {
    let fg = match score {
        0..=49 => HIGH_FG,
        50..=79 => MEDIUM_FG,
        _ => TEXT,
    };
    Style::new().fg(fg)
}

/// Style of the `ctx`/`supp` marker, muted.
pub fn muted_style() -> Style {
    Style::new().fg(MUTED)
}
