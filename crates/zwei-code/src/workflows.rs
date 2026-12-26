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
    Area, Category, Confidence, Exposure, Finding, FindingBuilder, Location, Severity, Suppression,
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
    aggregate_unpinned(collect_workflow_findings(files, lang), lang)
}

/// Like [`check_workflows`], but applies `zwei-ignore` and `.zweiignore`
/// before aggregating unpinned actions, so ignoring one action or one file
/// never drops the other unpinned actions in the repo. Returns the remaining
/// Findings and one [`Suppression`] per suppressed place.
pub fn check_workflows_suppressed(
    files: &[(String, String)],
    lang: Lang,
    text_of: impl Fn(&str) -> Option<String>,
    zweiignore: Option<&str>,
) -> (Vec<Finding>, Vec<Suppression>) {
    let raw = collect_workflow_findings(files, lang);
    if raw.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let (kept, dropped) = crate::suppress::apply(raw, text_of, zweiignore);
    (aggregate_unpinned(kept, lang), dropped)
}

fn collect_workflow_findings(files: &[(String, String)], lang: Lang) -> Vec<Finding> {
    let mut out = Vec::new();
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
        collect_unpinned(path, &lines, lang, &mut out);
    }
    out
}

fn aggregate_unpinned(findings: Vec<Finding>, lang: Lang) -> Vec<Finding> {
    let mut places = Vec::new();
    let mut out = Vec::new();
    for finding in findings {
        if finding.rule_id == ACTION_NOT_PINNED_ID {
            places.push(finding);
        } else {
            out.push(finding);
        }
    }
    if !places.is_empty() {
        places.sort_by(|a, b| {
            let place = |f: &Finding| {
                f.location
                    .as_ref()
                    .map(|l| (l.file.clone(), l.line))
                    .unwrap_or_default()
            };
            place(a)
                .cmp(&place(b))
                .then_with(|| a.evidence.cmp(&b.evidence))
        });
        out.push(not_pinned_finding(&places, lang));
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
                let trimmed = strip_comment(&value).trim().to_string();
                if trimmed.is_empty() {
                    parse_on_block(lines, i + 1, &mut triggers);
                } else if (trimmed.starts_with('[') || trimmed.starts_with('{'))
                    && !flow_closed(&trimmed)
                {
                    let joined = collect_flow_value(&trimmed, lines, i + 1);
                    parse_on_inline(&joined, &mut triggers);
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

/// True once a flow collection opened with `[` or `{` is balanced, ignoring
/// brackets inside quotes.
fn flow_closed(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut quote: Option<u8> = None;
    let mut depth = 0i32;
    let mut saw_open = false;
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
                b'[' | b'{' => {
                    depth += 1;
                    saw_open = true;
                }
                b']' | b'}' => depth -= 1,
                _ => {}
            },
        }
        i += 1;
    }
    saw_open && depth <= 0
}

/// Joins a flow collection that starts on the key line with the following
/// lines until its brackets balance.
fn collect_flow_value(first: &str, lines: &[Line], mut start: usize) -> String {
    let mut joined = strip_comment(first).trim().to_string();
    while !flow_closed(&joined) && start < lines.len() {
        let line = &lines[start];
        if !is_ignored(line) {
            let part = strip_comment(&line.content).trim();
            if !part.is_empty() {
                joined.push(' ');
                joined.push_str(part);
            }
        }
        start += 1;
    }
    joined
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
    let first_flow = strip_comment(&first.content).trim().to_string();
    if first_flow.starts_with('[') || first_flow.starts_with('{') {
        let joined = collect_flow_value(&first_flow, lines, i + 1);
        parse_on_inline(&joined, triggers);
        return;
    }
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

fn is_risky_trigger(trigger: &str) -> bool {
    matches!(
        trigger,
        "pull_request_target" | "workflow_run" | "issue_comment"
    )
}

struct TriggerInfo {
    triggers: Vec<String>,
    risky: bool,
}

impl TriggerInfo {
    fn new(triggers: Vec<String>) -> Self {
        let risky = triggers.iter().any(|t| is_risky_trigger(t));
        TriggerInfo { triggers, risky }
    }

    /// True when every risky trigger in the workflow is one whose default
    /// checkout (v7 and later) refuses fork code: `pull_request_target` and
    /// `workflow_run`. `issue_comment` is not covered by that refusal.
    fn v7_refuses_all_risky(&self) -> bool {
        let mut any = false;
        for trigger in &self.triggers {
            if matches!(trigger.as_str(), "pull_request_target" | "workflow_run") {
                any = true;
            } else if trigger == "issue_comment" {
                return false;
            }
        }
        any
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
    let block = is_block_scalar(value);
    let mut segments = Vec::new();
    if !block {
        let cleaned = clean_inline(value);
        if !cleaned.is_empty() {
            segments.push((line.number, cleaned));
        }
    }
    let mut j = index + 1;
    while j < lines.len() {
        let next = &lines[j];
        let trimmed = next.content.trim();
        if trimmed.is_empty() {
            if block || !segments.is_empty() {
                segments.push((next.number, String::new()));
            }
            j += 1;
            continue;
        }
        if next.indent <= line.indent {
            break;
        }
        if !block && trimmed.starts_with('#') {
            j += 1;
            continue;
        }
        segments.push((next.number, next.content.clone()));
        j += 1;
    }
    if !block && segments.iter().all(|(_, text)| text.trim().is_empty()) {
        return (None, j);
    }
    (
        Some(ScalarValue {
            kind,
            key_line: line.number,
            segments,
        }),
        j,
    )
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
                let kind = if key_lower == "ref" {
                    "ref"
                } else {
                    "repository"
                };
                let (scalar, next) = step_scalar(lines, i, &val, kind);
                let value = scalar
                    .as_ref()
                    .map(|scalar| scalar_text(scalar).trim().to_string())
                    .unwrap_or_default();
                refs.push(WithValue {
                    key: key_lower,
                    value,
                });
                i = next;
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
            if major >= 7 && triggers.v7_refuses_all_risky() && !allow_unsafe {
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

/// `s` in lower case without whitespace, with `['name']` written as `.name`:
/// GitHub reads both forms of an expression the same way.
fn squash(s: &str) -> String {
    let text = s
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    let mut out = String::with_capacity(text.len());
    let mut rest = text.as_str();
    while let Some(open) = rest.find("['") {
        let name = &rest[open + 2..];
        let end = name.bytes().take_while(|b| is_ident_byte(*b)).count();
        out.push_str(&rest[..open]);
        if end > 0 && name[end..].starts_with("']") {
            out.push('.');
            out.push_str(&name[..end]);
            rest = &name[end + 2..];
        } else {
            out.push_str("['");
            rest = name;
        }
    }
    out.push_str(rest);
    out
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

/// Splits a shell script into commands at newlines, `;`, `&&`, `||` and `|`,
/// respecting simple quotes and `${{ }}` expressions. Backslash-newline
/// continuations are joined first.
fn shell_commands(text: &str) -> Vec<String> {
    let normalized = text.replace("\\\n", " ").replace("\\\r\n", " ");
    let bytes = normalized.as_bytes();
    let mut out = Vec::new();
    let mut start = 0;
    let mut i = 0;
    let mut quote: Option<u8> = None;
    let mut expr_depth = 0usize;
    let push = |out: &mut Vec<String>, from: usize, to: usize| {
        let command = normalized[from..to].trim();
        if !command.is_empty() {
            out.push(command.to_string());
        }
    };
    while i < bytes.len() {
        if quote.is_none() && bytes[i..].starts_with(b"${{") {
            expr_depth += 1;
            i += 3;
            continue;
        }
        if expr_depth > 0 && bytes[i..].starts_with(b"}}") {
            expr_depth -= 1;
            i += 2;
            continue;
        }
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
                i += 1;
            }
            Some(_) => {
                if b == b'\'' {
                    quote = None;
                }
                i += 1;
            }
            None if expr_depth == 0 => match b {
                b'"' | b'\'' => {
                    quote = Some(b);
                    i += 1;
                }
                b'\n' | b';' => {
                    push(&mut out, start, i);
                    i += 1;
                    start = i;
                }
                b'&' if bytes.get(i + 1) == Some(&b'&') => {
                    push(&mut out, start, i);
                    i += 2;
                    start = i;
                }
                b'|' if bytes.get(i + 1) == Some(&b'|') => {
                    push(&mut out, start, i);
                    i += 2;
                    start = i;
                }
                b'|' => {
                    push(&mut out, start, i);
                    i += 1;
                    start = i;
                }
                _ => i += 1,
            },
            _ => i += 1,
        }
    }
    push(&mut out, start, bytes.len());
    out
}

/// A pull request ref written as `pull/<number or expression>/head` (or
/// `/merge`), the refspec commonly fetched instead of `refs/pull/`.
fn shorthand_pr_ref(normalized: &str) -> Option<String> {
    let bytes = normalized.as_bytes();
    let mut from = 0;
    while let Some(relative) = normalized[from..].find("pull/") {
        let start = from + relative;
        let before_ok = start == 0
            || !matches!(
                bytes[start - 1],
                b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'/'
            );
        if before_ok {
            let rest = &normalized[start + 5..];
            for (suffix, label) in [("/head", "pull/<n>/head"), ("/merge", "pull/<n>/merge")] {
                if let Some(pos) = rest.find(suffix) {
                    let after = rest.as_bytes().get(pos + suffix.len()).copied();
                    let end_ok = after.is_none_or(|b| !is_ident_byte(b));
                    if pos > 0 && end_ok {
                        return Some(label.to_string());
                    }
                }
            }
        }
        from = start + 5;
    }
    None
}

fn fetch_pr_ref(args: &str) -> Option<String> {
    if let Some(reference) = first_pr_ref(args) {
        return Some(reference.to_string());
    }
    let collapsed = args
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    shorthand_pr_ref(&collapsed)
}

fn fetch_reference(text: &str) -> Option<String> {
    for command in shell_commands(text) {
        let tokens: Vec<&str> = command.split_whitespace().collect();
        let Some(git_pos) = tokens.iter().position(|t| *t == "git") else {
            continue;
        };
        let Some(fetch_pos) = tokens[git_pos + 1..].iter().position(|t| *t == "fetch") else {
            continue;
        };
        let args = tokens[git_pos + 1 + fetch_pos + 1..].join(" ");
        if let Some(reference) = fetch_pr_ref(&args) {
            return Some(reference);
        }
    }
    None
}

/// `text` without shell comments: a `#` at the start of a word, outside quotes.
fn without_shell_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for line in text.lines() {
        let mut quote = None;
        let mut before = ' ';
        let end = line.char_indices().find_map(|(at, c)| {
            match quote {
                Some(q) if c == q && before != '\\' => quote = None,
                None if matches!(c, '"' | '\'') && before != '\\' => quote = Some(c),
                None if c == '#' && before.is_whitespace() => return Some(at),
                _ => {}
            }
            before = c;
            None
        });
        out.push_str(&line[..end.unwrap_or(line.len())]);
        out.push('\n');
    }
    out
}

fn run_untrusted_checkout(run: &ScalarValue) -> Option<String> {
    let text = without_shell_comments(&scalar_text(run));
    let words = command_words(&text);
    let mut parts = Vec::new();
    if words.contains("gh pr checkout") {
        parts.push("gh pr checkout".to_string());
    }
    if let Some(reference) = fetch_reference(&text) {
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
    let norm = squash(inner);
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

fn collect_unpinned(path: &str, lines: &[Line], lang: Lang, out: &mut Vec<Finding>) {
    let mut i = 0;
    while i < lines.len() {
        let line = &lines[i];
        if is_ignored(line) {
            i += 1;
            continue;
        }
        let (mapping, key_indent) = match line_after_dash(line) {
            Some((prop_indent, rest)) => (rest, prop_indent),
            None => (line.content.clone(), line.indent),
        };
        if let Some((key, value)) = split_mapping(&mapping) {
            if key.eq_ignore_ascii_case("uses") {
                let cleaned = clean_inline(&value);
                if unpinned_action(&cleaned).is_some() {
                    let found = base(
                        &ACTION_NOT_PINNED,
                        Severity::Low,
                        lang,
                        path,
                        line.number,
                        &cleaned,
                    )
                    .evidence(&format!("{path}:{} {cleaned}", line.number))
                    .fail();
                    out.push(found);
                }
            }
            if is_block_scalar(&value) {
                i = skip_block_scalar(lines, i + 1, key_indent);
                continue;
            }
        }
        i += 1;
    }
}

fn not_pinned_finding(places: &[Finding], lang: Lang) -> Finding {
    let first = &places[0];
    let location = first.location.clone().unwrap_or(Location {
        file: String::new(),
        line: 1,
        column: 1,
        snippet: Vec::new(),
    });
    let mut builder = Finding::new(
        ACTION_NOT_PINNED.id,
        Area::Code,
        Category::SupplyChain,
        Severity::Low,
        Exposure::Repo,
        pick(ACTION_NOT_PINNED.title, lang),
    )
    .describe(pick(ACTION_NOT_PINNED.description, lang))
    .fix(pick(ACTION_NOT_PINNED.remediation, lang))
    .cwe(ACTION_NOT_PINNED.cwe)
    .place(location);
    for place in places.iter().take(MAX_ACTION_EVIDENCE) {
        if let Some(evidence) = place.evidence.first() {
            builder = builder.evidence(evidence);
        }
    }
    if places.len() > MAX_ACTION_EVIDENCE {
        builder = builder.evidence(&format!("and {} more", places.len() - MAX_ACTION_EVIDENCE));
    }
    builder.fail()
}
