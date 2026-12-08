//! Matcher: runs Rules over the content of one file and builds Findings with
//! every secret already masked.
//!
//! The order of checks per Rule follows gitleaks v8.30.1
//! (`detect/detect.go`): `files`, `keywords`, `pattern` (secret from
//! `secret_group`, else the first non-empty group, else the whole match),
//! `entropy`, `allow`, then `not_pattern` within ±20 lines.
//!
//! A secret never leaves this module in full: the snippet and evidence carry
//! [`mask`] instead, and the Fingerprint hashes or masks it in `zwei-core`.
//! Matching runs in two passes, so every snippet and evidence line masks
//! every secret found in the file by any Rule, not only its own.
//!
//! A Rule of any category that sets `secret_group` owns a secret when that
//! group matches non-empty text; a non-`secrets` Rule whose group is empty
//! is still reported as a plain match. `entropy` and `allow` test the
//! secret, so for such a Rule they apply only when the secret is present.

use zwei_core::fingerprint::{Matched, mask, shannon_entropy};
use zwei_core::{Area, Category, Finding, Location};

pub use crate::rules::Lang;
use crate::rules::Rule;

/// Lines before and after a match searched for `not_pattern`.
const NOT_PATTERN_WINDOW: usize = 20;
/// Lines before and after a match kept in the snippet.
const SNIPPET_CONTEXT: usize = 2;
/// Maximum characters per snippet line.
const SNIPPET_LINE_MAX: usize = 200;
/// Maximum characters of a non-secret match in evidence.
const EVIDENCE_MAX: usize = 120;

/// Runs `rules` over the whole content of one file at `rel_path` (relative
/// to the repo root) and returns the failing Findings, with Rule text in
/// `lang`. Patterns run on the whole text, so multi-line patterns work.
pub fn scan_text(rules: &[Rule], rel_path: &str, text: &str, lang: Lang) -> Vec<Finding> {
    let lines = LineIndex::new(text);
    let mut lowered: Option<String> = None;
    let mut hits: Vec<Hit<'_, '_>> = Vec::new();

    for rule in rules {
        if !rule.applies_to(rel_path) {
            continue;
        }
        if !rule.keywords.is_empty() {
            let lower = lowered.get_or_insert_with(|| text.to_lowercase());
            if !rule.keywords.iter().any(|k| lower.contains(k.as_str())) {
                continue;
            }
        }

        let is_secrets = rule.category == Category::Secrets;
        for caps in rule.pattern.captures_iter(text) {
            let Some(whole) = caps.get(0) else { continue };
            // `checked` is what `entropy` and `allow` test; `secret` is the
            // value masked and fingerprinted as the Finding's secret.
            let (checked, secret) = match rule.secret_group {
                // Any category: a non-empty `secret_group` is a secret.
                Some(g) => {
                    let s = caps.get(g).map(|m| m.as_str()).filter(|s| !s.is_empty());
                    (s, s)
                }
                None => {
                    let s = caps
                        .iter()
                        .skip(1)
                        .flatten()
                        .map(|m| m.as_str())
                        .find(|s| !s.is_empty())
                        .unwrap_or(whole.as_str());
                    let s = Some(s).filter(|s| !s.is_empty());
                    (s, s.filter(|_| is_secrets))
                }
            };
            match checked {
                // A non-secrets Rule whose `secret_group` did not match is
                // still reported, as a plain match.
                None if !is_secrets && rule.secret_group.is_some() => {}
                None => continue,
                Some(c) => {
                    if rule.entropy.is_some_and(|e| shannon_entropy(c) <= e) {
                        continue;
                    }
                    if rule.allow.iter().any(|a| a.is_match(c)) {
                        continue;
                    }
                }
            }

            let line = lines.line_of(whole.start());
            if let Some(not) = &rule.not_pattern {
                let lo = line.saturating_sub(NOT_PATTERN_WINDOW);
                let hi = (line + NOT_PATTERN_WINDOW).min(lines.last);
                if not.is_match(&text[lines.start(lo)..lines.end(hi)]) {
                    continue;
                }
            }

            hits.push(Hit {
                rule,
                line,
                whole,
                secret,
            });
        }
    }

    // Every secret in the file, longest first so a secret that contains
    // another is masked whole.
    let mut secrets: Vec<&str> = hits.iter().filter_map(|h| h.secret).collect();
    secrets.sort_unstable_by(|a, b| b.len().cmp(&a.len()).then(a.cmp(b)));
    secrets.dedup();

    hits.iter()
        .map(|h| build(h, rel_path, text, &lines, &secrets, lang))
        .collect()
}

/// One match that passed every filter, before it becomes a Finding.
struct Hit<'r, 't> {
    rule: &'r Rule,
    line: usize,
    whole: regex::Match<'t>,
    /// The Finding's secret: that of a `secrets` Rule, or the non-empty
    /// `secret_group` of a Rule of any category.
    secret: Option<&'t str>,
}

fn build(
    hit: &Hit<'_, '_>,
    rel_path: &str,
    text: &str,
    lines: &LineIndex,
    secrets: &[&str],
    lang: Lang,
) -> Finding {
    let Hit {
        rule,
        line,
        whole,
        secret,
    } = *hit;
    let column = text[lines.start(line)..whole.start()].chars().count() + 1;
    let snippet = masked_snippet(text, lines, line, secrets);
    let line_no = to_u32(line + 1);

    let mut b = Finding::new(
        &rule.id,
        Area::Code,
        rule.category,
        rule.severity,
        rule.exposure,
        rule.message.get(lang),
    )
    .fix(rule.remediation.get(lang))
    .confidence(rule.confidence)
    .place(Location {
        file: rel_path.to_string(),
        line: line_no,
        column: to_u32(column),
        snippet,
    });
    if let Some(d) = &rule.description {
        b = b.describe(d.get(lang));
    }
    for cwe in &rule.cwe {
        b = b.cwe(cwe);
    }
    for owasp in &rule.owasp {
        b = b.owasp(owasp);
    }
    if let Some(cvss) = &rule.cvss {
        b = b.cvss(cvss);
    }
    b = if let Some(secret) = secret {
        b.matched(Matched::Secret(secret))
            .evidence(&escape_invisible(&format!(
                "{rel_path}:{line_no} {}",
                mask(secret)
            )))
    } else {
        b.matched(Matched::Plain(whole.as_str()))
            .evidence(&truncate(
                &escape_invisible(&mask_all(whole.as_str(), secrets)),
                EVIDENCE_MAX,
            ))
    };
    if let Some(a) = &rule.assumption {
        b = b.assume(a);
    }
    b.fail()
}

/// ±2 lines around `line`, widened to whole lines of any occurrence of a
/// secret that overlaps them (a multi-line key), with every occurrence of
/// every secret in `secrets` replaced by its mask before lines are cut to
/// length.
fn masked_snippet(text: &str, lines: &LineIndex, line: usize, secrets: &[&str]) -> Vec<String> {
    let (lo, hi) = lines.context(line);
    let mut start = lines.start(lo);
    let mut end = lines.end(hi);
    loop {
        let (mut s, mut e) = (start, end);
        for secret in secrets {
            for (at, _) in text.match_indices(secret) {
                let stop = at + secret.len();
                if at < e && stop > s {
                    s = s.min(lines.start(lines.line_of(at)));
                    e = e.max(lines.end(lines.line_of(stop - 1)));
                }
            }
        }
        if (s, e) == (start, end) {
            break;
        }
        (start, end) = (s, e);
    }
    mask_all(&text[start..end], secrets)
        .split('\n')
        .map(|l| {
            truncate(
                &escape_invisible(l.strip_suffix('\r').unwrap_or(l)),
                SNIPPET_LINE_MAX,
            )
        })
        .collect()
}

/// `s` with every occurrence of every secret replaced by its mask. `secrets`
/// is ordered longest first.
fn mask_all(s: &str, secrets: &[&str]) -> String {
    let mut out = s.to_string();
    for secret in secrets {
        if out.contains(secret) {
            out = out.replace(secret, &mask(secret));
        }
    }
    out
}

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

fn truncate(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

fn to_u32(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// Byte offsets of line starts, for 0-based line lookups.
struct LineIndex {
    starts: Vec<usize>,
    len: usize,
    /// Index of the last line; a trailing newline does not start a line.
    last: usize,
}

impl LineIndex {
    fn new(text: &str) -> Self {
        let mut starts = vec![0];
        starts.extend(text.match_indices('\n').map(|(i, _)| i + 1));
        let mut last = starts.len() - 1;
        if last > 0 && starts[last] == text.len() {
            last -= 1;
        }
        LineIndex {
            starts,
            len: text.len(),
            last,
        }
    }

    fn line_of(&self, offset: usize) -> usize {
        self.starts.partition_point(|&s| s <= offset) - 1
    }

    fn start(&self, line: usize) -> usize {
        self.starts[line]
    }

    /// End of `line`, excluding its newline.
    fn end(&self, line: usize) -> usize {
        self.starts.get(line + 1).map_or(self.len, |&next| next - 1)
    }

    /// First and last line of the snippet around `line`.
    fn context(&self, line: usize) -> (usize, usize) {
        (
            line.saturating_sub(SNIPPET_CONTEXT),
            (line + SNIPPET_CONTEXT).min(self.last),
        )
    }
}
