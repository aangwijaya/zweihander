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

use std::collections::{BTreeMap, VecDeque};

use zwei_core::fingerprint::{Matched, mask, shannon_entropy};
use zwei_core::{Area, Category, Finding, Location};

pub use crate::rules::Lang;
use crate::rules::Rule;
use crate::sanitize;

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
    let values = if hits.is_empty() {
        Vec::new()
    } else {
        sanitize::sensitive_values(text)
    };
    let matcher = ValueMatcher::new(&values);

    hits.iter()
        .map(|h| build(h, rel_path, text, &lines, &secrets, &matcher, lang))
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
    matcher: &ValueMatcher,
    lang: Lang,
) -> Finding {
    let Hit {
        rule,
        line,
        whole,
        secret,
    } = *hit;
    let column = text[lines.start(line)..whole.start()].chars().count() + 1;
    let snippet = masked_snippet(text, lines, line, secrets, matcher);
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
            .evidence(&escape_invisible(&mask(secret)))
    } else {
        let masked = mask_range(text, whole.start(), whole.end(), secrets, matcher);
        b.matched(Matched::Plain(whole.as_str()))
            .evidence(&truncate(
                &escape_invisible(&sanitize::sanitize(&masked)),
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
fn masked_snippet(
    text: &str,
    lines: &LineIndex,
    line: usize,
    secrets: &[&str],
    matcher: &ValueMatcher,
) -> Vec<String> {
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
    let masked = mask_range(text, start, end, secrets, matcher);
    masked
        .split('\n')
        .map(|l| {
            let line = l.strip_suffix('\r').unwrap_or(l);
            truncate(
                &escape_invisible(&sanitize::sanitize_line(line)),
                SNIPPET_LINE_MAX,
            )
        })
        .collect()
}

struct AcNode {
    next: BTreeMap<u8, usize>,
    fail: usize,
    out: Vec<usize>,
}

/// Multi-pattern matcher for sensitive values found in one file, so masking a
/// snippet or evidence stays linear even when a malformed file yields many
/// values.
struct ValueMatcher {
    nodes: Vec<AcNode>,
    patterns: Vec<(String, String)>,
}

impl ValueMatcher {
    fn new(values: &[sanitize::SensitiveValue]) -> Self {
        let mut unique: BTreeMap<&str, &str> = BTreeMap::new();
        for value in values {
            if !value.raw.is_empty() {
                unique
                    .entry(value.raw.as_str())
                    .or_insert(value.masked.as_str());
            }
        }
        let patterns: Vec<(String, String)> = unique
            .into_iter()
            .map(|(raw, masked)| (raw.to_string(), masked.to_string()))
            .collect();
        let mut nodes = vec![AcNode {
            next: BTreeMap::new(),
            fail: 0,
            out: Vec::new(),
        }];
        for (idx, (raw, _)) in patterns.iter().enumerate() {
            let mut node = 0usize;
            for &b in raw.as_bytes() {
                let next = match nodes[node].next.get(&b).copied() {
                    Some(next) => next,
                    None => {
                        let next = nodes.len();
                        nodes.push(AcNode {
                            next: BTreeMap::new(),
                            fail: 0,
                            out: Vec::new(),
                        });
                        nodes[node].next.insert(b, next);
                        next
                    }
                };
                node = next;
            }
            nodes[node].out.push(idx);
        }
        let mut queue = VecDeque::new();
        let root_edges: Vec<(u8, usize)> = nodes[0].next.iter().map(|(&b, &n)| (b, n)).collect();
        for (_, child) in root_edges {
            queue.push_back(child);
        }
        while let Some(node) = queue.pop_front() {
            let edges: Vec<(u8, usize)> = nodes[node].next.iter().map(|(&b, &n)| (b, n)).collect();
            for (b, child) in edges {
                let mut fail = nodes[node].fail;
                while fail != 0 && !nodes[fail].next.contains_key(&b) {
                    fail = nodes[fail].fail;
                }
                let next_fail = nodes[fail].next.get(&b).copied().unwrap_or(0);
                let next_fail = if next_fail == child { 0 } else { next_fail };
                nodes[child].fail = next_fail;
                let inherited = nodes[next_fail].out.clone();
                nodes[child].out.extend(inherited);
                queue.push_back(child);
            }
        }
        ValueMatcher { nodes, patterns }
    }

    fn for_each_match(
        &self,
        text: &str,
        range_start: usize,
        range_end: usize,
        mut emit: impl FnMut(usize, usize, &str),
    ) {
        if self.patterns.is_empty() || range_start >= range_end {
            return;
        }
        let line_start = text[..range_start]
            .rfind('\n')
            .map_or(0, |offset| offset + 1);
        let scan_end = text[range_end..]
            .find('\n')
            .map_or(text.len(), |offset| range_end + offset);
        let bytes = text.as_bytes();
        let mut node = 0usize;
        let mut i = line_start;
        while i < scan_end {
            let b = bytes[i];
            while node != 0 && !self.nodes[node].next.contains_key(&b) {
                node = self.nodes[node].fail;
            }
            node = self.nodes[node].next.get(&b).copied().unwrap_or(0);
            if !self.nodes[node].out.is_empty() {
                let end = i + 1;
                for &idx in &self.nodes[node].out {
                    let (raw, masked) = &self.patterns[idx];
                    let start = end - raw.len();
                    if start < range_end && end > range_start {
                        emit(start, end, masked);
                    }
                }
            }
            i += 1;
        }
    }
}

fn is_token_boundary(byte: u8) -> bool {
    byte.is_ascii_whitespace()
        || matches!(
            byte,
            b'"' | b'\''
                | b'`'
                | b'\\'
                | b'['
                | b']'
                | b'{'
                | b'}'
                | b'('
                | b')'
                | b','
                | b';'
                | b':'
                | b'='
                | b'#'
                | b'|'
                | b'>'
                | b'<'
                | b'&'
                | b'?'
        )
}

/// A sensitive value is only replaced where it is a whole token, not inside a
/// longer key name or value.
fn is_standalone_occurrence(text: &str, start: usize, end: usize) -> bool {
    let bytes = text.as_bytes();
    let before_ok = start == 0 || is_token_boundary(bytes[start - 1]);
    let after_ok = end == bytes.len() || is_token_boundary(bytes[end]);
    before_ok && after_ok
}

fn is_key_occurrence(text: &str, start: usize, end: usize) -> bool {
    let bytes = text.as_bytes();
    let before_ok = start == 0
        || matches!(
            bytes[start - 1],
            b' ' | b'\t' | b'\n' | b'\r' | b'"' | b'\'' | b'{' | b',' | b'(' | b'-'
        );
    if !before_ok {
        return false;
    }
    let mut i = end;
    if i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() && matches!(bytes[i + 1], b'"' | b'\'') {
            i += 2;
        } else if matches!(bytes[i], b'"' | b'\'') {
            i += 1;
        }
    }
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
        i += 1;
    }
    i < bytes.len() && matches!(bytes[i], b':' | b'=')
}

struct MaskSpan {
    start: usize,
    end: usize,
    masked: String,
    secret: bool,
}

/// Masks `text[range_start..range_end]` by position: every detected secret
/// occurrence and every occurrence of a sensitive value found in the whole
/// file. Key occurrences and partial tokens are left intact for the per-line
/// sanitiser. When spans overlap, the longest wins (secrets on ties), so a
/// short value never breaks a longer secret.
fn mask_range(
    text: &str,
    range_start: usize,
    range_end: usize,
    secrets: &[&str],
    matcher: &ValueMatcher,
) -> String {
    let mut spans: Vec<MaskSpan> = Vec::new();
    let slice = &text[range_start..range_end];
    for secret in secrets {
        if secret.is_empty() {
            continue;
        }
        for (offset, _) in slice.match_indices(*secret) {
            let start = range_start + offset;
            spans.push(MaskSpan {
                start,
                end: start + secret.len(),
                masked: mask(secret),
                secret: true,
            });
        }
    }
    matcher.for_each_match(text, range_start, range_end, |start, end, masked| {
        if !is_standalone_occurrence(text, start, end) {
            return;
        }
        let full = start >= range_start && end <= range_end;
        if full && is_key_occurrence(text, start, end) {
            return;
        }
        let s = start.max(range_start);
        let e = end.min(range_end);
        if s >= e {
            return;
        }
        let masked = if full {
            masked.to_string()
        } else {
            mask(&text[s..e])
        };
        spans.push(MaskSpan {
            start: s,
            end: e,
            masked,
            secret: false,
        });
    });
    spans.sort_by(|a, b| {
        (b.end - b.start)
            .cmp(&(a.end - a.start))
            .then_with(|| b.secret.cmp(&a.secret))
            .then_with(|| a.start.cmp(&b.start))
            .then_with(|| a.masked.cmp(&b.masked))
    });
    let mut chosen: BTreeMap<usize, MaskSpan> = BTreeMap::new();
    for span in spans {
        let overlaps_prev = chosen
            .range(..=span.start)
            .next_back()
            .is_some_and(|(_, c)| c.end > span.start);
        if overlaps_prev {
            continue;
        }
        let overlaps_next = chosen
            .range(span.start..)
            .next()
            .is_some_and(|(&start, _)| start < span.end);
        if overlaps_next {
            continue;
        }
        chosen.insert(span.start, span);
    }
    let mut out = String::with_capacity(range_end - range_start);
    let mut pos = range_start;
    for span in chosen.values() {
        if span.start < pos || span.end > range_end {
            continue;
        }
        out.push_str(&text[pos..span.start]);
        out.push_str(&span.masked);
        pos = span.end;
    }
    out.push_str(&text[pos..range_end]);
    out
}

pub use zwei_core::text::escape_invisible;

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
