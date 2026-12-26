//! GitHub Actions workflows: untrusted pull request checkout, script
//! injection through `${{ }}`, and third-party actions that are not pinned to
//! a commit.
//!
//! Only `.github/workflows/*.yml` and `.github/workflows/*.yaml` are read.
//! The parser reads lines and indentation only: no YAML crate, no execution,
//! and no network. CRLF and LF give the same Findings and Fingerprints.
//!
//! Sources: docs.github.com "Script injections", "Securely using
//! pull_request_target", "Secure use reference"; the README and CHANGELOG of
//! `actions/checkout`.

use zwei_core::fingerprint::Matched;
use zwei_core::{
    Area, Category, Confidence, Exposure, Finding, FindingBuilder, Location, Severity,
};

use crate::rules::Lang;

/// Rule id: a workflow with secrets checks out pull request code.
pub const UNTRUSTED_CHECKOUT_ID: &str = "supply_chain.workflow_untrusted_checkout";
/// Rule id: outside free text is interpolated into `run:` or `script:`.
pub const SCRIPT_INJECTION_ID: &str = "supply_chain.workflow_script_injection";
/// Rule id: an action outside `actions/` and `github/` is not pinned to SHA.
pub const ACTION_NOT_PINNED_ID: &str = "supply_chain.action_not_pinned";
/// Ids of the Rules in this module.
pub const WORKFLOW_RULE_IDS: [&str; 3] = [
    UNTRUSTED_CHECKOUT_ID,
    SCRIPT_INJECTION_ID,
    ACTION_NOT_PINNED_ID,
];

/// Assumption on a checkout Finding when the action is pinned by SHA or a
/// branch, so its major version cannot be read.
pub const CHECKOUT_OLDER_ASSUMPTION: &str = "actions/checkout is older than v7";

const MAX_ACTION_EVIDENCE: usize = 20;

struct Def {
    id: &'static str,
    cwe: &'static str,
    title: (&'static str, &'static str),
    description: (&'static str, &'static str),
    remediation: (&'static str, &'static str),
}

const UNTRUSTED_CHECKOUT: Def = Def {
    id: UNTRUSTED_CHECKOUT_ID,
    cwe: "CWE-829",
    title: (
        "Workflow checks out pull request code with repository secrets",
        "Workflow mengambil kode pull request dengan secret repo",
    ),
    description: (
        "A workflow triggered by pull_request_target, workflow_run or issue_comment has repository secrets and checks out code or a ref from the pull request. That code then runs with the workflow's secrets.",
        "Workflow yang dipicu pull_request_target, workflow_run atau issue_comment punya secret repo dan mengambil kode atau ref dari pull request. Kode itu lalu berjalan dengan secret workflow.",
    ),
    remediation: (
        "Do not check out pull request code in these workflows. Validate it in a pull_request workflow, or pass only reviewed artifacts. With actions/checkout v7 or later, leave allow-unsafe-pr-checkout unset or false.",
        "Jangan mengambil kode pull request di workflow seperti ini. Validasi di workflow pull_request, atau teruskan hanya artifact yang sudah ditinjau. Di actions/checkout v7 atau lebih baru, biarkan allow-unsafe-pr-checkout tidak diset atau false.",
    ),
};

const SCRIPT_INJECTION: Def = Def {
    id: SCRIPT_INJECTION_ID,
    cwe: "CWE-94",
    title: (
        "Untrusted input interpolated into a workflow script",
        "Input tidak tepercaya disisipkan ke skrip workflow",
    ),
    description: (
        "A free-text value controlled by an outside user reaches a run or script value through ${{ }}. The shell or script executes it as code. Passing it through env: keeps it data.",
        "Nilai teks bebas yang dikendalikan pengguna luar masuk ke nilai run atau script lewat ${{ }}. Shell atau skrip menjalankannya sebagai kode. Melewatinya lewat env: membuatnya tetap data.",
    ),
    remediation: (
        "Pass the value through an env: variable in the same step and read that variable in the shell or script instead of interpolating ${{ }} directly.",
        "Teruskan nilai lewat variabel env: di step yang sama dan baca variabel itu di shell atau skrip, bukan menyisipkan ${{ }} langsung.",
    ),
};

const ACTION_NOT_PINNED: Def = Def {
    id: ACTION_NOT_PINNED_ID,
    cwe: "CWE-829",
    title: (
        "Third-party action is not pinned to a commit",
        "Action pihak ketiga tidak dipatok ke commit",
    ),
    description: (
        "A workflow uses a third-party action by tag or branch. If the tag moves or the action repository is taken over, the next run executes different code with the workflow's secrets.",
        "Workflow memakai action pihak ketiga lewat tag atau branch. Kalau tag berpindah atau repo action diambil alih, run berikutnya menjalankan kode lain dengan secret workflow.",
    ),
    remediation: (
        "Pin each third-party action to a full 40 or 64 character commit SHA and update the pin deliberately.",
        "Patok setiap action pihak ketiga ke commit SHA penuh 40 atau 64 karakter dan perbarui pin itu dengan sengaja.",
    ),
};

fn pick(pair: (&'static str, &'static str), lang: Lang) -> &'static str {
    match lang {
        Lang::En => pair.0,
        Lang::Id => pair.1,
    }
}

fn base(
    def: &Def,
    severity: Severity,
    lang: Lang,
    file: &str,
    line: u32,
    matched: &str,
) -> FindingBuilder {
    Finding::new(
        def.id,
        Area::Code,
        Category::SupplyChain,
        severity,
        Exposure::Repo,
        pick(def.title, lang),
    )
    .describe(pick(def.description, lang))
    .fix(pick(def.remediation, lang))
    .cwe(def.cwe)
    .place(Location {
        file: file.to_string(),
        line,
        column: 1,
        snippet: Vec::new(),
    })
    .matched(Matched::Plain(matched))
}

/// True when `path` is a `.yml` or `.yaml` file directly inside
/// `.github/workflows/`.
pub fn is_workflow_path(path: &str) -> bool {
    let Some(name) = path.strip_prefix(".github/workflows/") else {
        return false;
    };
    !name.is_empty() && !name.contains('/') && (name.ends_with(".yml") || name.ends_with(".yaml"))
}

/// Checks the GitHub Actions workflows in `files` (`(path relative to the
/// repo root, text)`; only `.github/workflows/*.yml` and `*.yaml` count) and
/// returns their Findings with text in `lang`.
///
/// Checks untrusted pull request checkout ([`UNTRUSTED_CHECKOUT_ID`]), script
/// injection ([`SCRIPT_INJECTION_ID`]), and unpinned third-party actions
/// ([`ACTION_NOT_PINNED_ID`], one Finding per repo). Pure: no filesystem, no
/// network, and nothing is executed.
pub fn check_workflows(files: &[(String, String)], lang: Lang) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut unpinned = Vec::new();
    for (path, text) in files {
        if !is_workflow_path(path) {
            continue;
        }
        let lines = split_lines(text);
        let triggers = TriggerInfo::new(parse_triggers(&lines));
        for step in extract_steps(&lines) {
            let data = parse_step(&step);
            check_step(path, &data, &triggers, lang, &mut out);
        }
        collect_unpinned(path, &lines, &mut unpinned);
    }
    if !unpinned.is_empty() {
        unpinned.sort_by(|a, b| {
            a.file
                .cmp(&b.file)
                .then_with(|| a.line.cmp(&b.line))
                .then_with(|| a.display.cmp(&b.display))
        });
        out.push(not_pinned_finding(&unpinned, lang));
    }
    out.sort_by(|a, b| {
        let place = |f: &Finding| {
            f.location
                .as_ref()
                .map(|l| (l.file.clone(), l.line))
                .unwrap_or_default()
        };
        place(a)
            .cmp(&place(b))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.evidence.cmp(&b.evidence))
    });
    out
}

/// One line of a file, with its indentation and content after the indentation.
#[derive(Debug, Clone)]
struct Line {
    number: u32,
    indent: usize,
    content: String,
}

fn split_lines(text: &str) -> Vec<Line> {
    text.split('\n')
        .enumerate()
        .map(|(index, raw)| {
            let raw = raw.strip_suffix('\r').unwrap_or(raw);
            let raw = if index == 0 {
                raw.strip_prefix('\u{feff}').unwrap_or(raw)
            } else {
                raw
            };
            let indent = raw
                .bytes()
                .take_while(|b| *b == b' ' || *b == b'\t')
                .count();
            Line {
                number: u32::try_from(index + 1).unwrap_or(u32::MAX),
                indent,
                content: raw[indent..].to_string(),
            }
        })
        .collect()
}

fn is_ignored_text(s: &str) -> bool {
    let trimmed = s.trim();
    trimmed.is_empty() || trimmed.starts_with('#')
}

fn is_ignored(line: &Line) -> bool {
    is_ignored_text(&line.content)
}

/// The text before a YAML `#` comment that is outside quotes. A `#` starts a
/// comment only at the start of a line or after whitespace.
fn strip_comment(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(b'"') => {
                if b == b'\\' {
                    i += 2;
                    continue;
                }
                if b == b'"' {
                    quote = None;
                }
            }
            Some(_) => {
                if b == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i += 2;
                        continue;
                    }
                    quote = None;
                }
            }
            None => {
                if b == b'"' || b == b'\'' {
                    quote = Some(b);
                } else if b == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) {
                    return &s[..i];
                }
            }
        }
        i += 1;
    }
    s
}

fn unquote(s: &str) -> String {
    let t = s.trim();
    let bytes = t.as_bytes();
    if bytes.len() >= 2 {
        let first = bytes[0];
        let last = bytes[bytes.len() - 1];
        if (first == b'"' && last == b'"') || (first == b'\'' && last == b'\'') {
            return t[1..t.len() - 1].to_string();
        }
    }
    t.to_string()
}

fn clean_inline(value: &str) -> String {
    unquote(strip_comment(value).trim())
}

/// Splits `key: value` at the first unquoted colon followed by whitespace or
/// end of line. Returns the unquoted key and trimmed value.
fn split_mapping(s: &str) -> Option<(String, String)> {
    let s = strip_comment(s).trim_end();
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(b'"') => {
                if b == b'\\' {
                    i += 2;
                    continue;
                }
                if b == b'"' {
                    quote = None;
                }
            }
            Some(_) => {
                if b == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i += 2;
                        continue;
                    }
                    quote = None;
                }
            }
            None => {
                if b == b'"' || b == b'\'' {
                    quote = Some(b);
                } else if b == b':' {
                    let next = bytes.get(i + 1).copied();
                    if next.is_none() || next == Some(b' ') || next == Some(b'\t') {
                        return Some((unquote(&s[..i]), s[i + 1..].trim().to_string()));
                    }
                }
            }
        }
        i += 1;
    }
    None
}

fn split_flow_pair(item: &str) -> Option<(String, String)> {
    let s = item.trim();
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(b'"') => {
                if b == b'\\' {
                    i += 2;
                    continue;
                }
                if b == b'"' {
                    quote = None;
                }
            }
            Some(_) => {
                if b == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i += 2;
                        continue;
                    }
                    quote = None;
                }
            }
            None => {
                if b == b'"' || b == b'\'' {
                    quote = Some(b);
                } else if b == b':' {
                    return Some((s[..i].trim().to_string(), s[i + 1..].trim().to_string()));
                }
            }
        }
        i += 1;
    }
    None
}

/// Splits a YAML flow list or map body at top-level commas, respecting quotes
/// and nested brackets.
fn split_flow(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut start = 0;
    let mut i = 0;
    let mut quote: Option<u8> = None;
    let mut depth = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(b'"') => {
                if b == b'\\' {
                    i += 2;
                    continue;
                }
                if b == b'"' {
                    quote = None;
                }
            }
            Some(_) => {
                if b == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i += 2;
                        continue;
                    }
                    quote = None;
                }
            }
            None => match b {
                b'"' | b'\'' => quote = Some(b),
                b'[' | b'{' => depth += 1,
                b']' | b'}' => depth = depth.saturating_sub(1),
                b',' if depth == 0 => {
                    out.push(s[start..i].trim().to_string());
                    start = i + 1;
                }
                _ => {}
            },
        }
        i += 1;
    }
    let tail = s[start..].trim();
    if !tail.is_empty() {
        out.push(tail.to_string());
    }
    out
}

fn is_block_scalar(value: &str) -> bool {
    let v = value.trim();
    let Some(first) = v.chars().next() else {
        return false;
    };
    if first != '|' && first != '>' {
        return false;
    }
    v[1..]
        .chars()
        .all(|c| c == '+' || c == '-' || c.is_ascii_digit() || c.is_whitespace())
}

fn skip_block_scalar(lines: &[Line], start: usize, key_indent: usize) -> usize {
    let mut i = start;
    while i < lines.len() {
        let line = &lines[i];
        if line.content.trim().is_empty() {
            i += 1;
            continue;
        }
        if line.indent <= key_indent {
            break;
        }
        i += 1;
    }
    i
}

/// When `line` starts a block sequence item (`- ...`), returns the column of
/// the item's first content and the content after the dash.
fn line_after_dash(line: &Line) -> Option<(usize, String)> {
    let rest = line.content.strip_prefix('-')?;
    if rest.is_empty() {
        return Some((line.indent + 1, String::new()));
    }
    if !rest.starts_with([' ', '\t']) {
        return None;
    }
    let ws = rest
        .bytes()
        .take_while(|b| *b == b' ' || *b == b'\t')
        .count();
    Some((line.indent + 1 + ws, rest[ws..].to_string()))
}

// ---- triggers ----

fn parse_triggers(lines: &[Line]) -> Vec<String> {
    let mut i = 0;
    while i < lines.len() {
        let line = &lines[i];
        if is_ignored(line) {
            i += 1;
            continue;
        }
        if line.indent == 0
            && let Some((key, value)) = split_mapping(&line.content)
        {
            if key.eq_ignore_ascii_case("on") {
                let mut triggers = Vec::new();
                if value.trim().is_empty() {
                    parse_on_block(lines, i + 1, &mut triggers);
                } else {
                    parse_on_inline(&value, &mut triggers);
                }
                return triggers;
            }
            if is_block_scalar(&value) {
                i = skip_block_scalar(lines, i + 1, line.indent);
                continue;
            }
        }
        i += 1;
    }
    Vec::new()
}

fn push_trigger(triggers: &mut Vec<String>, raw: &str) {
    let mut name = raw.trim();
    if let Some(stripped) = name.strip_suffix(':') {
        name = stripped.trim();
    }
    let name = unquote(name).trim().to_ascii_lowercase();
    if !name.is_empty()
        && !name.contains(':')
        && !name.contains(char::is_whitespace)
        && !triggers.contains(&name)
    {
        triggers.push(name);
    }
}

fn parse_on_inline(value: &str, triggers: &mut Vec<String>) {
    let v = value.trim();
    if v.starts_with('[') && v.ends_with(']') {
        for item in split_flow(&v[1..v.len() - 1]) {
            push_trigger(triggers, &clean_inline(&item));
        }
    } else if v.starts_with('{') && v.ends_with('}') {
        for item in split_flow(&v[1..v.len() - 1]) {
            if let Some((key, _)) = split_flow_pair(&item) {
                push_trigger(triggers, &key);
            }
        }
    } else {
        push_trigger(triggers, &clean_inline(v));
    }
}

fn parse_on_block(lines: &[Line], start: usize, triggers: &mut Vec<String>) {
    let mut i = start;
    while i < lines.len() && is_ignored(&lines[i]) {
        i += 1;
    }
    if i >= lines.len() {
        return;
    }
    let first = &lines[i];
    if first.content.starts_with('-') && line_after_dash(first).is_some() {
        let item_indent = first.indent;
        while i < lines.len() {
            if is_ignored(&lines[i]) {
                i += 1;
                continue;
            }
            let line = &lines[i];
            if line.indent < item_indent {
                break;
            }
            if line.indent == item_indent {
                let Some((_, rest)) = line_after_dash(line) else {
                    break;
                };
                push_trigger(triggers, &clean_inline(&rest));
            }
            i += 1;
        }
    } else if first.indent > 0 {
        let child_indent = first.indent;
        while i < lines.len() {
            if is_ignored(&lines[i]) {
                i += 1;
                continue;
            }
            let line = &lines[i];
            if line.indent < child_indent {
                break;
            }
            if line.indent == child_indent {
                if line.content.starts_with('-') {
                    break;
                }
                let Some((key, _)) = split_mapping(&line.content) else {
                    break;
                };
                push_trigger(triggers, &key);
            }
            i += 1;
        }
    }
}

struct TriggerInfo {
    triggers: Vec<String>,
    risky: bool,
    protected: bool,
}

impl TriggerInfo {
    fn new(triggers: Vec<String>) -> Self {
        let risky = triggers.iter().any(|t| {
            matches!(
                t.as_str(),
                "pull_request_target" | "workflow_run" | "issue_comment"
            )
        });
        let protected = triggers
            .iter()
            .any(|t| matches!(t.as_str(), "pull_request_target" | "workflow_run"));
        TriggerInfo {
            triggers,
            risky,
            protected,
        }
    }

    fn only_push_or_pull(&self) -> bool {
        !self.triggers.is_empty()
            && self
                .triggers
                .iter()
                .all(|t| t == "pull_request" || t == "push")
    }
}

// ---- steps ----

#[derive(Debug, Clone)]
struct StepLine {
    number: u32,
    indent: usize,
    content: String,
}

fn is_ignored_step_text(s: &str) -> bool {
    is_ignored_text(s)
}

fn extract_steps(lines: &[Line]) -> Vec<Vec<StepLine>> {
    let mut steps = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let line = &lines[i];
        if is_ignored(line) {
            i += 1;
            continue;
        }
        if let Some((key, value)) = split_mapping(&line.content) {
            if key.eq_ignore_ascii_case("steps") && value.trim().is_empty() {
                let (mut found, next) = parse_steps_block(lines, i + 1, line.indent);
                steps.append(&mut found);
                i = next;
                continue;
            }
            if is_block_scalar(&value) {
                i = skip_block_scalar(lines, i + 1, line.indent);
                continue;
            }
        }
        i += 1;
    }
    steps
}

fn parse_steps_block(
    lines: &[Line],
    start: usize,
    steps_indent: usize,
) -> (Vec<Vec<StepLine>>, usize) {
    let mut out = Vec::new();
    let mut current: Option<Vec<StepLine>> = None;
    let mut dash_indent: Option<usize> = None;
    let mut i = start;
    while i < lines.len() {
        let line = &lines[i];
        if is_ignored(line) {
            if let Some(cur) = current.as_mut()
                && (line.content.trim().is_empty()
                    || line.indent > dash_indent.unwrap_or(usize::MAX))
            {
                cur.push(StepLine {
                    number: line.number,
                    indent: line.indent,
                    content: line.content.clone(),
                });
            }
            i += 1;
            continue;
        }
        if dash_indent.is_none() {
            if let Some((prop_indent, rest)) = line_after_dash(line)
                && line.indent >= steps_indent
            {
                dash_indent = Some(line.indent);
                let mut step = Vec::new();
                if !rest.trim().is_empty() {
                    step.push(StepLine {
                        number: line.number,
                        indent: prop_indent,
                        content: rest,
                    });
                }
                current = Some(step);
                i += 1;
                continue;
            }
            break;
        }
        let d = dash_indent.unwrap_or(0);
        if let Some((prop_indent, rest)) = line_after_dash(line)
            && line.indent == d
        {
            if let Some(cur) = current.take() {
                out.push(cur);
            }
            let mut step = Vec::new();
            if !rest.trim().is_empty() {
                step.push(StepLine {
                    number: line.number,
                    indent: prop_indent,
                    content: rest,
                });
            }
            current = Some(step);
            i += 1;
            continue;
        }
        if line.indent <= steps_indent || line.indent <= d {
            break;
        }
        if let Some(cur) = current.as_mut() {
            cur.push(StepLine {
                number: line.number,
                indent: line.indent,
                content: line.content.clone(),
            });
        }
        i += 1;
    }
    if let Some(cur) = current.take() {
        out.push(cur);
    }
    (out, i)
}

#[derive(Debug, Clone)]
struct ScalarValue {
    kind: &'static str,
    key_line: u32,
    segments: Vec<(u32, String)>,
}

#[derive(Debug, Clone)]
struct WithValue {
    key: String,
    value: String,
}

#[derive(Default)]
struct StepData {
    uses: Option<(String, u32)>,
    runs: Vec<ScalarValue>,
    with_refs: Vec<WithValue>,
    allow_unsafe: bool,
}

fn skip_block_in_step(lines: &[StepLine], start: usize, key_indent: usize) -> usize {
    let mut i = start;
    while i < lines.len() {
        let line = &lines[i];
        if line.content.trim().is_empty() {
            i += 1;
            continue;
        }
        if line.indent <= key_indent {
            break;
        }
        i += 1;
    }
    i
}

fn step_scalar(
    lines: &[StepLine],
    index: usize,
    value: &str,
    kind: &'static str,
) -> (Option<ScalarValue>, usize) {
    let line = &lines[index];
    if is_block_scalar(value) {
        let mut segments = Vec::new();
        let mut j = index + 1;
        while j < lines.len() {
            let next = &lines[j];
            if next.content.trim().is_empty() {
                segments.push((next.number, String::new()));
                j += 1;
                continue;
            }
            if next.indent <= line.indent {
                break;
            }
            segments.push((next.number, next.content.clone()));
            j += 1;
        }
        return (
            Some(ScalarValue {
                kind,
                key_line: line.number,
                segments,
            }),
            j,
        );
    }
    let cleaned = clean_inline(value);
    if cleaned.is_empty() {
        (None, index + 1)
    } else {
        (
            Some(ScalarValue {
                kind,
                key_line: line.number,
                segments: vec![(line.number, cleaned)],
            }),
            index + 1,
        )
    }
}

#[allow(clippy::type_complexity)]
fn parse_with(
    lines: &[StepLine],
    index: usize,
    value: &str,
    base: usize,
) -> (Vec<WithValue>, Vec<ScalarValue>, bool, usize) {
    let line = &lines[index];
    let mut refs = Vec::new();
    let mut scripts = Vec::new();
    let mut allow = false;
    let trimmed = value.trim();
    if !trimmed.is_empty() {
        if let Some(inner) = trimmed.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
            for item in split_flow(inner) {
                let Some((key, val)) = split_flow_pair(&item) else {
                    continue;
                };
                handle_with_entry(&key, &val, line.number, &mut refs, &mut scripts, &mut allow);
            }
        }
        return (refs, scripts, allow, index + 1);
    }
    let Some(child_indent) = lines
        .iter()
        .skip(index + 1)
        .find(|l| {
            let t = l.content.trim();
            !t.is_empty() && !t.starts_with('#') && l.indent > base
        })
        .map(|l| l.indent)
    else {
        return (refs, scripts, allow, index + 1);
    };
    let mut i = index + 1;
    while i < lines.len() {
        let current = &lines[i];
        if is_ignored_step_text(&current.content) {
            i += 1;
            continue;
        }
        if current.indent <= base {
            break;
        }
        if current.indent != child_indent {
            i += 1;
            continue;
        }
        let Some((key, val)) = split_mapping(&current.content) else {
            i += 1;
            continue;
        };
        let key_lower = key.to_ascii_lowercase();
        match key_lower.as_str() {
            "script" => {
                let (scalar, next) = step_scalar(lines, i, &val, "script");
                if let Some(scalar) = scalar {
                    scripts.push(scalar);
                }
                i = next;
            }
            "ref" | "repository" => {
                refs.push(WithValue {
                    key: key_lower,
                    value: clean_inline(&val),
                });
                i += 1;
            }
            "allow-unsafe-pr-checkout" => {
                if clean_inline(&val).eq_ignore_ascii_case("true") {
                    allow = true;
                }
                i += 1;
            }
            _ => {
                if is_block_scalar(&val) {
                    i = skip_block_in_step(lines, i + 1, current.indent);
                } else {
                    i += 1;
                }
            }
        }
    }
    (refs, scripts, allow, i)
}

fn handle_with_entry(
    key: &str,
    value: &str,
    line: u32,
    refs: &mut Vec<WithValue>,
    scripts: &mut Vec<ScalarValue>,
    allow: &mut bool,
) {
    let key = unquote(key).to_ascii_lowercase();
    let value = clean_inline(value);
    match key.as_str() {
        "script" => {
            if !value.is_empty() {
                scripts.push(ScalarValue {
                    kind: "script",
                    key_line: line,
                    segments: vec![(line, value)],
                });
            }
        }
        "ref" | "repository" => refs.push(WithValue { key, value }),
        "allow-unsafe-pr-checkout" if value.eq_ignore_ascii_case("true") => *allow = true,
        _ => {}
    }
}

fn parse_step(lines: &[StepLine]) -> StepData {
    let mut data = StepData::default();
    let Some(base) = lines
        .iter()
        .find(|l| !is_ignored_step_text(&l.content))
        .map(|l| l.indent)
    else {
        return data;
    };
    let mut i = 0;
    while i < lines.len() {
        let line = &lines[i];
        if is_ignored_step_text(&line.content) {
            i += 1;
            continue;
        }
        if line.indent != base {
            i += 1;
            continue;
        }
        let Some((key, value)) = split_mapping(&line.content) else {
            i += 1;
            continue;
        };
        let key_lower = key.to_ascii_lowercase();
        match key_lower.as_str() {
            "uses" => {
                if is_block_scalar(&value) {
                    i = skip_block_in_step(lines, i + 1, line.indent);
                } else {
                    let cleaned = clean_inline(&value);
                    if !cleaned.is_empty() && data.uses.is_none() {
                        data.uses = Some((cleaned, line.number));
                    }
                    i += 1;
                }
            }
            "run" => {
                let (scalar, next) = step_scalar(lines, i, &value, "run");
                if let Some(scalar) = scalar {
                    data.runs.push(scalar);
                }
                i = next;
            }
            "script" => {
                let (scalar, next) = step_scalar(lines, i, &value, "script");
                if let Some(scalar) = scalar {
                    data.runs.push(scalar);
                }
                i = next;
            }
            "with" => {
                let (refs, scripts, allow, next) = parse_with(lines, i, &value, base);
                data.with_refs.extend(refs);
                data.runs.extend(scripts);
                data.allow_unsafe |= allow;
                i = next;
            }
            "env" => {
                i += 1;
                while i < lines.len() {
                    let next = &lines[i];
                    if is_ignored_step_text(&next.content) {
                        i += 1;
                        continue;
                    }
                    if next.indent > base {
                        i += 1;
                        continue;
                    }
                    break;
                }
            }
            _ => {
                if is_block_scalar(&value) {
                    i = skip_block_in_step(lines, i + 1, line.indent);
                } else {
                    i += 1;
                }
            }
        }
    }
    data
}

// ---- rule 1: untrusted checkout ----

fn check_step(
    path: &str,
    data: &StepData,
    triggers: &TriggerInfo,
    lang: Lang,
    out: &mut Vec<Finding>,
) {
    if let Some((uses, uses_line)) = &data.uses
        && triggers.risky
        && is_checkout(uses)
        && let Some(pr_ref) = data.with_refs.iter().find(|r| has_pr_ref(&r.value))
        && let Some(finding) = checkout_finding(
            path,
            *uses_line,
            uses,
            pr_ref,
            data.allow_unsafe,
            triggers,
            lang,
        )
    {
        out.push(finding);
    }
    for run in &data.runs {
        if triggers.risky
            && let Some(evidence) = run_untrusted_checkout(run)
        {
            out.push(untrusted_run_finding(path, run.key_line, &evidence, lang));
        }
        let expressions = scan_scalar_expressions(run);
        if !expressions.is_empty() {
            out.push(script_injection_finding(
                path,
                run,
                &expressions,
                triggers,
                lang,
            ));
        }
    }
}

fn is_checkout(uses: &str) -> bool {
    let action = uses
        .split_once('@')
        .map_or(uses, |(action, _)| action)
        .trim();
    action.eq_ignore_ascii_case("actions/checkout")
}

fn checkout_major(reference: &str) -> Option<u32> {
    let r = reference.trim();
    if r.is_empty() {
        return None;
    }
    let (v, had_v) = match r.strip_prefix('v').or_else(|| r.strip_prefix('V')) {
        Some(rest) => (rest, true),
        None => (r, false),
    };
    let digits: String = v.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    let rest = &v[digits.len()..];
    let version_like = if had_v {
        rest.is_empty() || rest.starts_with('.') || rest.starts_with('-')
    } else {
        rest.is_empty() || rest.starts_with('.')
    };
    if !version_like {
        return None;
    }
    digits.parse().ok()
}

fn checkout_finding(
    path: &str,
    line: u32,
    uses: &str,
    pr_ref: &WithValue,
    allow_unsafe: bool,
    triggers: &TriggerInfo,
    lang: Lang,
) -> Option<Finding> {
    let reference = uses
        .split_once('@')
        .map(|(_, reference)| reference.trim())
        .unwrap_or("");
    let mut older = false;
    match checkout_major(reference) {
        Some(major) => {
            if major >= 7 && triggers.protected && !allow_unsafe {
                return None;
            }
        }
        None if !allow_unsafe => older = true,
        None => {}
    }
    let matched = format!("{}:{}", pr_ref.key, squash(&pr_ref.value));
    let mut builder = base(
        &UNTRUSTED_CHECKOUT,
        Severity::High,
        lang,
        path,
        line,
        &matched,
    )
    .evidence(&format!("uses: {uses}"))
    .evidence(&format!("{}: {}", pr_ref.key, pr_ref.value.trim()));
    if older {
        builder = builder.assume(CHECKOUT_OLDER_ASSUMPTION);
    }
    Some(builder.fail())
}

fn squash(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase()
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn contains_path(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut from = 0;
    while let Some(relative) = haystack[from..].find(needle) {
        let start = from + relative;
        let end = start + needle.len();
        let before_ok = start == 0 || !is_ident_byte(bytes[start - 1]);
        let after_ok = end >= bytes.len() || !is_ident_byte(bytes[end]);
        if before_ok && after_ok {
            return true;
        }
        from = start + 1;
    }
    false
}

fn contains_path_prefix(haystack: &str, prefix: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut from = 0;
    while let Some(relative) = haystack[from..].find(prefix) {
        let start = from + relative;
        let end = start + prefix.len();
        let before_ok = start == 0
            || !matches!(
                bytes[start - 1],
                b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.'
            );
        let after_ok = end < bytes.len() && is_ident_byte(bytes[end]);
        if before_ok && after_ok {
            return true;
        }
        from = start + 1;
    }
    false
}

fn first_pr_ref(value: &str) -> Option<&'static str> {
    let normalized = squash(value);
    if normalized.contains("refs/pull/") {
        return Some("refs/pull/");
    }
    for exact in [
        "github.head_ref",
        "github.event.pull_request.merge_commit_sha",
        "github.event.workflow_run.head_sha",
        "github.event.workflow_run.head_branch",
    ] {
        if contains_path(&normalized, exact) {
            return Some(exact);
        }
    }
    if contains_path_prefix(&normalized, "github.event.pull_request.head.") {
        return Some("github.event.pull_request.head.*");
    }
    None
}

fn has_pr_ref(value: &str) -> bool {
    first_pr_ref(value).is_some()
}

fn scalar_text(run: &ScalarValue) -> String {
    let mut text = String::new();
    for (index, (_, content)) in run.segments.iter().enumerate() {
        if index > 0 {
            text.push('\n');
        }
        text.push_str(content);
    }
    text
}

fn command_words(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

fn run_untrusted_checkout(run: &ScalarValue) -> Option<String> {
    let text = scalar_text(run);
    let words = command_words(&text);
    let mut parts = Vec::new();
    if words.contains("gh pr checkout") {
        parts.push("gh pr checkout".to_string());
    }
    if words.contains("git fetch")
        && let Some(reference) = first_pr_ref(&text)
    {
        parts.push(format!("git fetch {reference}"));
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(", "))
    }
}

fn untrusted_run_finding(path: &str, line: u32, evidence: &str, lang: Lang) -> Finding {
    base(
        &UNTRUSTED_CHECKOUT,
        Severity::High,
        lang,
        path,
        line,
        &format!("run:{evidence}"),
    )
    .confidence(Confidence::Medium)
    .evidence(&format!("run: {evidence}"))
    .fail()
}

// ---- rule 2: script injection ----

fn normalize_path(raw: &str) -> String {
    let mut out = String::new();
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c == '[' {
            let mut closed = false;
            for d in chars.by_ref() {
                if d == ']' {
                    closed = true;
                    break;
                }
            }
            if closed {
                out.push_str(".*");
            }
        } else {
            out.push(c);
        }
    }
    out.trim_end_matches('.').to_string()
}

fn is_free_text_path(path: &str) -> bool {
    if path == "github.head_ref" {
        return true;
    }
    let Some(rest) = path.strip_prefix("github.event.") else {
        return false;
    };
    match rest {
        "issue.title"
        | "issue.body"
        | "pull_request.title"
        | "pull_request.body"
        | "pull_request.head.ref"
        | "pull_request.head.label"
        | "pull_request.head.repo.default_branch"
        | "comment.body"
        | "review.body"
        | "review_comment.body"
        | "discussion.title"
        | "discussion.body"
        | "head_commit.message"
        | "head_commit.author.name"
        | "head_commit.author.email"
        | "workflow_run.head_branch"
        | "workflow_run.head_commit.message"
        | "workflow_run.display_title" => true,
        _ => {
            if let Some(after) = rest.strip_prefix("commits.")
                && (after.ends_with(".message")
                    || after.ends_with(".name")
                    || after.ends_with(".email"))
            {
                return true;
            }
            if let Some(after) = rest.strip_prefix("pages.")
                && after.ends_with(".page_name")
            {
                return true;
            }
            false
        }
    }
}

fn free_text_paths(inner: &str) -> Vec<String> {
    let norm: String = inner
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    let bytes = norm.as_bytes();
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(relative) = norm[from..].find("github.") {
        let start = from + relative;
        if start > 0 && matches!(bytes[start - 1], b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.') {
            from = start + 1;
            continue;
        }
        let mut end = start;
        while end < bytes.len() {
            let b = bytes[end];
            if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'*' | b'[' | b']' | b'-') {
                end += 1;
            } else {
                break;
            }
        }
        let path = normalize_path(&norm[start..end]);
        if is_free_text_path(&path) && !out.contains(&path) {
            out.push(path);
        }
        from = end.max(start + 1);
    }
    out
}

fn scan_scalar_expressions(run: &ScalarValue) -> Vec<String> {
    let text = scalar_text(run);
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(relative) = text[from..].find("${{") {
        let open = from + relative;
        let inner_start = open + 3;
        let Some(close_relative) = text[inner_start..].find("}}") else {
            break;
        };
        let close = inner_start + close_relative;
        for path in free_text_paths(&text[inner_start..close]) {
            if !out.contains(&path) {
                out.push(path);
            }
        }
        from = close + 2;
    }
    out
}

fn script_injection_finding(
    path: &str,
    run: &ScalarValue,
    expressions: &[String],
    triggers: &TriggerInfo,
    lang: Lang,
) -> Finding {
    let severity = if triggers.only_push_or_pull() {
        Severity::Medium
    } else {
        Severity::High
    };
    let matched = format!("{}:{}", run.kind, expressions.join(","));
    let mut builder = base(
        &SCRIPT_INJECTION,
        severity,
        lang,
        path,
        run.key_line,
        &matched,
    );
    for expression in expressions {
        builder = builder.evidence(&format!("{}: {}", run.kind, expression));
    }
    builder.fail()
}

// ---- rule 3: actions not pinned ----

struct Unpinned {
    file: String,
    line: u32,
    display: String,
}

fn is_full_sha(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn unpinned_action(uses: &str) -> Option<String> {
    let uses = uses.trim();
    if uses.is_empty() {
        return None;
    }
    let lower = uses.to_ascii_lowercase();
    if lower.starts_with("./") || lower.starts_with("docker://") {
        return None;
    }
    let (action, reference) = match uses.split_once('@') {
        Some((action, reference)) => (action.trim(), Some(reference.trim())),
        None => (uses, None),
    };
    let action_lower = action.to_ascii_lowercase();
    if action_lower.starts_with("actions/") || action_lower.starts_with("github/") {
        return None;
    }
    if !action.contains('/') || action.chars().any(char::is_whitespace) {
        return None;
    }
    if let Some(reference) = reference
        && is_full_sha(reference)
    {
        return None;
    }
    Some(uses.to_string())
}

fn collect_unpinned(path: &str, lines: &[Line], out: &mut Vec<Unpinned>) {
    let mut i = 0;
    while i < lines.len() {
        let line = &lines[i];
        if is_ignored(line) {
            i += 1;
            continue;
        }
        let mapping = match line.content.strip_prefix('-') {
            Some(rest) if rest.is_empty() || rest.starts_with([' ', '\t']) => rest,
            _ => line.content.as_str(),
        };
        if let Some((key, value)) = split_mapping(mapping) {
            if key.eq_ignore_ascii_case("uses") {
                let cleaned = clean_inline(&value);
                if unpinned_action(&cleaned).is_some() {
                    out.push(Unpinned {
                        file: path.to_string(),
                        line: line.number,
                        display: cleaned,
                    });
                }
            }
            if is_block_scalar(&value) {
                i = skip_block_scalar(lines, i + 1, line.indent);
                continue;
            }
        }
        i += 1;
    }
}

fn not_pinned_finding(unpinned: &[Unpinned], lang: Lang) -> Finding {
    let first = &unpinned[0];
    let mut builder = base(
        &ACTION_NOT_PINNED,
        Severity::Low,
        lang,
        &first.file,
        first.line,
        &first.display,
    );
    for item in unpinned.iter().take(MAX_ACTION_EVIDENCE) {
        builder = builder.evidence(&format!("{}:{} {}", item.file, item.line, item.display));
    }
    if unpinned.len() > MAX_ACTION_EVIDENCE {
        builder = builder.evidence(&format!(
            "and {} more",
            unpinned.len() - MAX_ACTION_EVIDENCE
        ));
    }
    builder.fail()
}
