//! Text helpers shared by every crate that prints untrusted strings.

/// `s` with every hidden or control character replaced by a visible
/// `\u{XXXX}` (uppercase hex, no leading zeros): C0 controls except tab,
/// DEL, C1 controls, zero-width characters, bidi controls and Unicode tags.
/// Untrusted text must pass through this before it reaches a terminal or a
/// report.
pub fn escape_invisible(s: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if is_invisible(c) {
            let _ = write!(out, "\\u{{{:X}}}", u32::from(c));
        } else {
            out.push(c);
        }
    }
    out
}

fn is_invisible(c: char) -> bool {
    matches!(u32::from(c),
        0x00..=0x08 | 0x0A..=0x1F | 0x7F | 0x80..=0x9F
        | 0x061C | 0x200B..=0x200F | 0x202A..=0x202E
        | 0x2060..=0x2064 | 0x2066..=0x2069 | 0xFEFF
        | 0xE0000..=0xE007F)
}
