//! The dark "steel and purple" truecolor palette (SPEC, "Warna").
//!
//! Everything neutral, so only Severity and focus carry colour. The terminal
//! background is never painted; `Low` is the only green.

use ratatui::style::{Color, Style};

use zwei_core::Severity;

/// Main text.
pub const TEXT: Color = Color::Rgb(0xDA, 0xDA, 0xDA);
/// Secondary text (labels, hints, `Info`, non-fail statuses).
pub const MUTED: Color = Color::Rgb(0x97, 0x98, 0x9A);
/// Panel borders.
pub const BORDER: Color = Color::Rgb(0x42, 0x43, 0x46);
/// Focus colour: borders, panel titles, `▶`, "ZWEIHANDER", Detail section
/// titles. Purple.
pub const ACCENT: Color = Color::Rgb(0xB5, 0xA0, 0xFA);
/// Background of the selected row.
pub const SELECTED_BG: Color = Color::Rgb(0x2B, 0x27, 0x40);
/// Background of the matched snippet lines in Detail.
pub const SNIPPET_BG: Color = Color::Rgb(0x3D, 0x1C, 0x1F);

/// Critical: white text on this red background.
pub const CRITICAL_BG: Color = Color::Rgb(0xCF, 0x20, 0x30);
/// High, orange.
pub const HIGH_FG: Color = Color::Rgb(0xF2, 0x93, 0x5C);
/// Medium, yellow.
pub const MEDIUM_FG: Color = Color::Rgb(0xDC, 0xB9, 0x57);
/// Low, green (the only green).
pub const LOW_FG: Color = Color::Rgb(0x5F, 0xCF, 0x9F);

/// Text colour of a `fail` Finding by Severity.
pub fn severity_fg(severity: Severity) -> Color {
    match severity {
        Severity::Critical => Color::White,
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
    Style::new()
        .fg(severity_fg(severity))
        .bg(severity_bg(severity))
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

/// Style of a Hardening Score: red < 50, yellow < 80, plain text ≥ 80.
pub fn score_style(score: u8) -> Style {
    let fg = match score {
        0..=49 => CRITICAL_BG,
        50..=79 => MEDIUM_FG,
        _ => TEXT,
    };
    Style::new().fg(fg)
}

/// Style of the `ctx`/`supp` marker, muted.
pub fn muted_style() -> Style {
    Style::new().fg(MUTED)
}
