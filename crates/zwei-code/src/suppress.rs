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
        if let Some((rule_id, reason)) = parse_inline(line)
            && rule_id == finding.rule_id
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

/// Parses `zwei-ignore: <rule-id> <reason>` out of a line, using any comment
/// syntax. Returns `(rule_id, reason)` only when a reason is present.
fn parse_inline(line: &str) -> Option<(String, String)> {
    let rest = line.split_once(INLINE_MARKER)?.1.trim_start();
    let (rule_id, reason) = rest.split_once(char::is_whitespace)?;
    let reason = reason.trim();
    if reason.is_empty() {
        return None;
    }
    Some((rule_id.to_string(), reason.to_string()))
}

/// Compiles `.zweiignore` content into a matcher plus a map from each pattern
/// to the reason taken from the `# …` comment line directly above it.
fn parse_zweiignore(content: &str) -> (Gitignore, HashMap<String, String>) {
    let mut builder = GitignoreBuilder::new("");
    let mut reasons: HashMap<String, String> = HashMap::new();
    let mut pending: Option<String> = None;

    for line in content.lines() {
        let trimmed_start = line.trim_start();
        if trimmed_start.is_empty() {
            pending = None;
            continue;
        }
        if let Some(comment) = trimmed_start.strip_prefix('#') {
            pending = Some(comment.trim().to_string());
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
