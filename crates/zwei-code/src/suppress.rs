//! Suppress: applies `zwei-ignore` inline comments and a root `.zweiignore`.
//!
//! A suppressed Finding is removed from the report but recorded as a
//! [`Suppression`], so the repo can never hide Findings silently. See
//! "Konteks proyek (`zwei.toml`) dan supresi" in `docs/SPEC.md`.

use std::collections::HashMap;
use std::path::Path;

use ignore::Match;
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use zwei_core::{Finding, Location, Suppression};

/// The inline suppression marker: `zwei-ignore: <rule-id> <reason>`.
const INLINE_MARKER: &str = "zwei-ignore:";

/// Comment closers and openers that may trail a reason at the end of a line.
/// Listed longest-first so, e.g., `<!--` is stripped before `--`.
const REASON_SUFFIXES: &[&str] = &[
    "--%>", "<!--", "-->", "#}", "%>", "*/", "/*", "//", "--", "#",
];

/// Applies inline `zwei-ignore` comments and a root `.zweiignore` to
/// `findings`.
///
/// `text_of` returns the content of a file given its path relative to the
/// repo root; it is used only for inline suppression. `zweiignore` is the
/// content of the `.zweiignore` file at the repo root, or `None` when there
/// is none.
///
/// Returns the Findings that were not suppressed, and one [`Suppression`] for
/// every suppressed Finding. A Finding without a [`Location`] is never
/// suppressed, because neither suppression source can address it.
pub fn apply(
    findings: Vec<Finding>,
    text_of: impl Fn(&str) -> Option<String>,
    zweiignore: Option<&str>,
) -> (Vec<Finding>, Vec<Suppression>) {
    let (matcher, reasons) = match zweiignore {
        Some(content) => parse_zweiignore(content),
        None => (Gitignore::empty(), HashMap::new()),
    };

    let mut remaining = Vec::with_capacity(findings.len());
    let mut suppressed = Vec::new();

    for finding in findings {
        let Some(location) = finding.location.as_ref() else {
            remaining.push(finding);
            continue;
        };

        if let Some(suppression) = inline_suppression(&finding, location, &text_of) {
            suppressed.push(suppression);
            continue;
        }

        if let Some(suppression) = file_suppression(&finding, &location.file, &matcher, &reasons) {
            suppressed.push(suppression);
            continue;
        }

        remaining.push(finding);
    }

    (remaining, suppressed)
}

/// Inline `zwei-ignore: <rule-id> <reason>` on the Finding's own line or the
/// line directly above it. The `<rule-id>` must equal the Finding's Rule id
/// exactly; there are no wildcards. A marker without a reason suppresses
/// nothing.
fn inline_suppression(
    finding: &Finding,
    location: &Location,
    text_of: &impl Fn(&str) -> Option<String>,
) -> Option<Suppression> {
    let text = text_of(&location.file)?;
    let lines: Vec<&str> = text.lines().collect();

    // `Location::line` is 1-based. Check the Finding's own line first, then
    // the line directly above.
    let own = location.line as usize;
    for line_no in [own, own.saturating_sub(1)] {
        if line_no == 0 {
            continue;
        }
        let Some(&line) = lines.get(line_no - 1) else {
            continue;
        };
        if let Some((_, reason)) = parse_inline(line)
            .into_iter()
            .find(|(rule_id, _)| *rule_id == finding.rule_id)
        {
            return Some(Suppression {
                fingerprint: finding.fingerprint.clone(),
                rule_id: finding.rule_id.clone(),
                source: format!("zwei-ignore {}:{line_no}", location.file),
                reason,
            });
        }
    }
    None
}

/// A root `.zweiignore` in `.gitignore` format. The reason is the text of the
/// `# …` comment line directly above the pattern, when there is one.
fn file_suppression(
    finding: &Finding,
    file: &str,
    matcher: &Gitignore,
    reasons: &HashMap<String, String>,
) -> Option<Suppression> {
    let path = Path::new(file);
    // The matcher's root is the repo root; an absolute path is outside it.
    if path.has_root() {
        return None;
    }
    match matcher.matched_path_or_any_parents(path, false) {
        Match::Ignore(glob) => {
            let pattern = glob.original().to_string();
            let reason = reasons.get(&pattern).cloned().unwrap_or_default();
            Some(Suppression {
                fingerprint: finding.fingerprint.clone(),
                rule_id: finding.rule_id.clone(),
                source: format!(".zweiignore: {pattern}"),
                reason,
            })
        }
        _ => None,
    }
}

/// Parses every `zwei-ignore: <rule-id> <reason>` marker out of a line, using
/// any comment syntax. A marker's reason ends right before the next marker, or
/// at a trailing comment closer, opener, or whitespace at the end of the line.
/// Returns a `(rule_id, reason)` pair only when a reason is present.
fn parse_inline(line: &str) -> Vec<(String, String)> {
    let markers: Vec<usize> = line.match_indices(INLINE_MARKER).map(|(i, _)| i).collect();
    let mut parsed = Vec::with_capacity(markers.len());
    for (index, &marker) in markers.iter().enumerate() {
        let segment_start = marker + INLINE_MARKER.len();
        let segment_end = markers.get(index + 1).copied().unwrap_or(line.len());
        let segment = &line[segment_start..segment_end];
        let rest = segment.trim_start();
        let Some((rule_id, reason)) = rest.split_once(char::is_whitespace) else {
            continue;
        };
        let reason = trim_reason(reason);
        if reason.is_empty() {
            continue;
        }
        parsed.push((rule_id.to_string(), reason));
    }
    parsed
}

/// Strips trailing whitespace and any trailing comment closer or opener from a
/// raw reason, so `reason */`, `reason -->` or `reason //` all yield `reason`.
fn trim_reason(raw: &str) -> String {
    let mut reason = raw.trim().to_string();
    loop {
        let trimmed = reason.trim_end();
        let mut next: Option<String> = None;
        for suffix in REASON_SUFFIXES {
            if let Some(stripped) = trimmed.strip_suffix(suffix) {
                next = Some(stripped.trim_end().to_string());
                break;
            }
        }
        match next {
            Some(stripped) if stripped.len() < reason.len() => reason = stripped,
            _ => return reason,
        }
    }
}

/// Compiles `.zweiignore` content into a matcher plus a map from each pattern
/// to the reason taken from the `# …` comment line directly above it.
fn parse_zweiignore(content: &str) -> (Gitignore, HashMap<String, String>) {
    let mut builder = GitignoreBuilder::new("");
    let mut reasons: HashMap<String, String> = HashMap::new();
    let mut pending: Option<String> = None;

    for line in content.lines() {
        // Only a `#` in the first column starts a comment, exactly like
        // `.gitignore`. A leading-whitespace `#` is a pattern, not a comment.
        if let Some(comment) = line.strip_prefix('#') {
            pending = Some(comment.trim().to_string());
            continue;
        }
        if line.trim().is_empty() {
            pending = None;
            continue;
        }
        let pattern = line.trim_end();
        if pattern.is_empty() {
            pending = None;
            continue;
        }
        // The same trimmed string is the matcher glob and the reason key.
        let _ = builder.add_line(None, pattern);
        reasons.insert(pattern.to_string(), pending.take().unwrap_or_default());
        pending = None;
    }

    let matcher = builder.build().unwrap_or_else(|_| Gitignore::empty());
    (matcher, reasons)
}
