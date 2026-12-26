//! Dependency Rules: packages installed from a URL or git reference, and
//! `package.json` files without a lockfile.
//!
//! Pure: file contents and the names of files the walk left out come in,
//! Findings come out. No network, no package manager, and nothing is
//! installed. `package.json` must be valid JSON; other types and invalid JSON
//! never panic and never produce a Finding.

use std::collections::HashSet;

use serde_json::{Map, Value};
use zwei_core::fingerprint::Matched;
use zwei_core::{
    Area, Category, Confidence, Exposure, Finding, FindingBuilder, Location, Severity, Suppression,
};

use crate::rules::Lang;

/// Rule id: a dependency comes from a git URL or tarball and is not fixed to a
/// commit.
pub const DEPENDENCY_FROM_URL_ID: &str = "supply_chain.dependency_from_url";
/// Rule id: a `package.json` has dependencies but no lockfile in its folder or
/// any folder above it.
pub const LOCKFILE_MISSING_ID: &str = "supply_chain.lockfile_missing";
/// Ids of the Rules in this module.
pub const DEPENDENCY_RULE_IDS: [&str; 2] = [DEPENDENCY_FROM_URL_ID, LOCKFILE_MISSING_ID];
/// Lockfile names that make a `package.json` protected.
pub const LOCKFILE_NAMES: [&str; 6] = [
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lock",
    "bun.lockb",
];

/// Facts the pure input cannot always show: files that exist but were left
/// out of the scanned texts, and whether the walk hit a limit.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DependencyFacts {
    /// Paths present in the repo but not in `files` (for example, a lockfile
    /// over 1 MiB or a binary `bun.lockb`).
    pub left_out_paths: Vec<String>,
    /// True when the walk stopped at an entry or depth limit.
    pub limit_reached: bool,
}

struct Def {
    id: &'static str,
    cwe: &'static str,
    confidence: Confidence,
    title: (&'static str, &'static str),
    description: (&'static str, &'static str),
    remediation: (&'static str, &'static str),
}

const FROM_URL: Def = Def {
    id: DEPENDENCY_FROM_URL_ID,
    cwe: "CWE-829",
    confidence: Confidence::Medium,
    title: (
        "Dependency comes from a URL or git reference",
        "Dependency berasal dari URL atau referensi git",
    ),
    description: (
        "A dependency in package.json or requirements.txt is fetched from a git repository or tarball URL instead of a registry, and is not fixed to a full commit SHA. Whoever controls that URL or repository controls the code installed.",
        "Dependency di package.json atau requirements.txt diambil dari repositori git atau URL tarball, bukan dari registry, dan tidak dipatok ke SHA commit penuh. Siapa pun yang mengendalikan URL atau repositori itu mengendalikan kode yang dipasang.",
    ),
    remediation: (
        "Install from the registry, or pin the git reference to a full 40-character commit SHA after # or @, or pin the archive with --hash=.",
        "Pasang dari registry, atau patok referensi git ke SHA commit penuh 40 karakter setelah # atau @, atau patok arsip dengan --hash=.",
    ),
};

const LOCKFILE_MISSING: Def = Def {
    id: LOCKFILE_MISSING_ID,
    cwe: "CWE-1357",
    confidence: Confidence::High,
    title: (
        "package.json has no lockfile",
        "package.json tidak punya lockfile",
    ),
    description: (
        "package.json declares dependencies but no lockfile exists in its folder or any folder above it in the repo. Without a lockfile, each install can resolve different package versions than the ones reviewed.",
        "package.json mendeklarasikan dependency tetapi tidak ada lockfile di folder itu atau folder di atasnya di repo. Tanpa lockfile, setiap instalasi bisa memakai versi paket berbeda daripada yang sudah ditinjau.",
    ),
    remediation: (
        "Commit a lockfile (package-lock.json, npm-shrinkwrap.json, yarn.lock, pnpm-lock.yaml, bun.lock or bun.lockb) at the package root and install with a frozen lockfile in CI.",
        "Commit lockfile (package-lock.json, npm-shrinkwrap.json, yarn.lock, pnpm-lock.yaml, bun.lock atau bun.lockb) di root paket dan instal dengan lockfile beku di CI.",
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
    .confidence(def.confidence)
    .cwe(def.cwe)
    .place(Location {
        file: file.to_string(),
        line,
        column: 1,
        snippet: Vec::new(),
    })
    .matched(Matched::Plain(matched))
}

/// True when `path` names a `package.json` outside `node_modules`.
pub fn is_package_json_path(path: &str) -> bool {
    !has_node_modules(path) && file_name(path) == Some("package.json")
}

fn has_node_modules(path: &str) -> bool {
    path.split(['/', '\\']).any(|part| part == "node_modules")
}

fn file_name(path: &str) -> Option<&str> {
    path.rsplit(['/', '\\']).next()
}

/// True when `path` names a lockfile outside `node_modules`.
pub fn is_lockfile_path(path: &str) -> bool {
    !has_node_modules(path) && file_name(path).is_some_and(|name| LOCKFILE_NAMES.contains(&name))
}

fn is_requirements_path(path: &str) -> bool {
    let Some(name) = file_name(path) else {
        return false;
    };
    !has_node_modules(path) && name.starts_with("requirements") && name.ends_with(".txt")
}

fn is_full_sha(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_pinned_commit(spec: &str) -> bool {
    if let Some((_, fragment)) = spec.split_once('#') {
        let fragment = fragment.split('&').next().unwrap_or(fragment).trim();
        if is_full_sha(fragment) {
            return true;
        }
    }
    if let Some((_, rest)) = spec.split_once("://") {
        let after_authority = rest.split_once('/').map_or("", |(_, rest)| rest);
        let path = after_authority
            .split(['?', '#'])
            .next()
            .unwrap_or(after_authority);
        if let Some((_, tail)) = path.rsplit_once('@')
            && is_full_sha(tail)
        {
            return true;
        }
    } else if let Some((_, tail)) = spec.rsplit_once('@') {
        let tail = tail.split(['?', '#']).next().unwrap_or(tail);
        if is_full_sha(tail) {
            return true;
        }
    }
    false
}

/// A path segment at least this long may be a token.
const PATH_TOKEN_MIN_LEN: usize = 16;

/// The URL without user info and query, and with path segments and fragments
/// that may hold a token masked.
fn sanitize_url(raw: &str) -> String {
    let trimmed = raw.trim();
    let Some((prefix, rest)) = split_scheme(trimmed) else {
        return mask_tail(trimmed);
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(authority_end);
    if let Some((_, host)) = authority.rsplit_once('@') {
        return format!("{prefix}{host}{}", mask_tail(tail));
    }
    // A password may hold an unescaped `/`, `?` or `#`, so the `@` comes later.
    // After a port, `@` starts a git reference unless a path follows it.
    if let Some((_, port)) = authority.split_once(':')
        && let Some((_, after)) = tail.rsplit_once('@')
        && (after.contains('/') || !port.bytes().all(|b| b.is_ascii_digit()))
    {
        return format!("{prefix}***@{}", mask_tail(after));
    }
    format!("{prefix}{authority}{}", mask_tail(tail))
}

/// Path, query and fragment of a URL: the query is dropped, token-like path
/// segments are masked, and only `#egg=`, `#subdirectory=` and plain
/// references stay in the fragment.
fn mask_tail(tail: &str) -> String {
    let tail = strip_query(tail);
    let (path, fragment) = match tail.split_once('#') {
        Some((path, fragment)) => (path, Some(fragment)),
        None => (tail.as_str(), None),
    };
    let mut out = path
        .split('/')
        .map(|part| if is_token_like(part) { "***" } else { part })
        .collect::<Vec<_>>()
        .join("/");
    let kept: Vec<&str> = fragment
        .unwrap_or("")
        .split('&')
        .filter(|part| match part.split_once('=') {
            Some((key, value)) => {
                matches!(key, "egg" | "subdirectory") && !value.contains(['=', '?'])
            }
            None => !part.is_empty() && !is_token_like(part),
        })
        .collect();
    if !kept.is_empty() {
        out.push('#');
        out.push_str(&kept.join("&"));
    }
    out
}

/// True for a long run of letters and digits that does not read like a name:
/// mixed case, no separators, or the shape of a UUID.
fn is_token_like(part: &str) -> bool {
    let has = |test: fn(&u8) -> bool| part.as_bytes().iter().any(test);
    let is_uuid = part.len() == 36
        && part.split('-').map(str::len).eq([8usize, 4, 4, 4, 12])
        && part.bytes().all(|b| b == b'-' || b.is_ascii_hexdigit());
    part.len() >= PATH_TOKEN_MIN_LEN
        && part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        && has(u8::is_ascii_digit)
        && has(u8::is_ascii_alphabetic)
        && (is_uuid
            || !has(|b| matches!(b, b'-' | b'_'))
            || (has(u8::is_ascii_uppercase) && has(u8::is_ascii_lowercase)))
}

fn split_scheme(s: &str) -> Option<(&str, &str)> {
    if let Some(index) = s.find("://") {
        let prefix_end = index + 3;
        return Some((&s[..prefix_end], &s[prefix_end..]));
    }
    let (scheme, _) = s.split_once(':')?;
    let lower = scheme.to_ascii_lowercase();
    if lower.starts_with("git+")
        || matches!(lower.as_str(), "git" | "github" | "gitlab" | "bitbucket")
    {
        let prefix_end = scheme.len() + 1;
        Some((&s[..prefix_end], &s[prefix_end..]))
    } else {
        None
    }
}

fn strip_query(s: &str) -> String {
    let Some(query) = s.find('?') else {
        return s.to_string();
    };
    let after = &s[query..];
    match after.find('#') {
        Some(fragment) => format!("{}{}", &s[..query], &after[fragment..]),
        None => s[..query].to_string(),
    }
}

fn is_owner_repo(spec: &str) -> bool {
    let base = spec.split('#').next().unwrap_or(spec);
    if base.starts_with('@')
        || base.contains("://")
        || base.contains(':')
        || base.contains('@')
        || base.chars().any(char::is_whitespace)
    {
        return false;
    }
    let mut parts = base.split('/');
    let Some(owner) = parts.next() else {
        return false;
    };
    let Some(repo) = parts.next() else {
        return false;
    };
    if parts.next().is_some() || owner.is_empty() || repo.is_empty() {
        return false;
    }
    let valid = |part: &str| {
        !part.starts_with('.')
            && part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    valid(owner) && valid(repo)
}

fn package_url_problem(raw: &str) -> Option<String> {
    let spec = raw.trim();
    if spec.is_empty() {
        return None;
    }
    let lower = spec.to_ascii_lowercase();
    for prefix in [
        "file:",
        "link:",
        "workspace:",
        "npm:",
        "catalog:",
        "portal:",
        "patch:",
    ] {
        if lower.starts_with(prefix) {
            return None;
        }
    }
    let git_like = lower.starts_with("git+")
        || lower.starts_with("git://")
        || lower.starts_with("github:")
        || lower.starts_with("gitlab:")
        || lower.starts_with("bitbucket:");
    let http_tarball = lower.starts_with("http://") || lower.starts_with("https://");
    if (git_like || http_tarball || is_owner_repo(spec)) && !is_pinned_commit(spec) {
        Some(sanitize_url(spec))
    } else {
        None
    }
}

fn line_at(text: &str, pos: usize) -> u32 {
    u32::try_from(
        1 + text.as_bytes()[..pos]
            .iter()
            .filter(|&&b| b == b'\n')
            .count(),
    )
    .unwrap_or(u32::MAX)
}

fn skip_json_ws(bytes: &[u8], mut pos: usize) -> usize {
    while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t' | b'\r' | b'\n') {
        pos += 1;
    }
    pos
}

fn json_string_end(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start) != Some(&b'"') {
        return None;
    }
    let mut pos = start + 1;
    let mut escaped = false;
    while pos < bytes.len() {
        let byte = bytes[pos];
        if escaped {
            escaped = false;
        } else if byte == b'\\' {
            escaped = true;
        } else if byte == b'"' {
            return Some(pos + 1);
        }
        pos += 1;
    }
    None
}

fn json_string(text: &str, start: usize) -> Option<(String, usize)> {
    let end = json_string_end(text.as_bytes(), start)?;
    let value = serde_json::from_str::<String>(&text[start..end]).ok()?;
    Some((value, end))
}

fn skip_json_value(text: &str, mut pos: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    pos = skip_json_ws(bytes, pos);
    match bytes.get(pos).copied()? {
        b'"' => json_string_end(bytes, pos),
        open @ (b'{' | b'[') => {
            let close = if open == b'{' { b'}' } else { b']' };
            pos += 1;
            loop {
                pos = skip_json_ws(bytes, pos);
                match bytes.get(pos).copied()? {
                    byte if byte == close => return Some(pos + 1),
                    b',' | b':' => pos += 1,
                    _ => pos = skip_json_value(text, pos)?,
                }
            }
        }
        _ => {
            while pos < bytes.len()
                && !matches!(
                    bytes[pos],
                    b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n'
                )
            {
                pos += 1;
            }
            Some(pos)
        }
    }
}

fn find_key_in_object(text: &str, open: usize, key: &str) -> Option<u32> {
    let bytes = text.as_bytes();
    if bytes.get(open).copied() != Some(b'{') {
        return None;
    }
    let mut pos = skip_json_ws(bytes, open + 1);
    let mut found = None;
    loop {
        pos = skip_json_ws(bytes, pos);
        match bytes.get(pos).copied() {
            Some(b'"') => {}
            _ => return found,
        }
        let key_start = pos;
        let (name, after) = json_string(text, key_start)?;
        pos = skip_json_ws(bytes, after);
        if bytes.get(pos).copied() != Some(b':') {
            return found;
        }
        pos = skip_json_ws(bytes, pos + 1);
        if name == key {
            found = Some(line_at(text, key_start));
        }
        pos = skip_json_ws(bytes, skip_json_value(text, pos)?);
        if bytes.get(pos).copied() == Some(b',') {
            pos = skip_json_ws(bytes, pos + 1);
        } else {
            return found;
        }
    }
}

fn find_section_key_line(text: &str, section: &str, key: &str) -> Option<u32> {
    let bytes = text.as_bytes();
    let mut pos = skip_json_ws(bytes, 0);
    if bytes.get(pos).copied() != Some(b'{') {
        return None;
    }
    pos = skip_json_ws(bytes, pos + 1);
    let mut found = None;
    loop {
        pos = skip_json_ws(bytes, pos);
        match bytes.get(pos).copied() {
            Some(b'"') => {}
            _ => return found,
        }
        let (name, after) = json_string(text, pos)?;
        pos = skip_json_ws(bytes, after);
        if bytes.get(pos).copied() != Some(b':') {
            return found;
        }
        let value_start = skip_json_ws(bytes, pos + 1);
        if name == section {
            found = find_key_in_object(text, value_start, key);
        }
        pos = skip_json_ws(bytes, skip_json_value(text, value_start)?);
        if bytes.get(pos).copied() == Some(b',') {
            pos = skip_json_ws(bytes, pos + 1);
        } else {
            return found;
        }
    }
}

fn check_package_json(path: &str, text: &str, lang: Lang) -> Vec<Finding> {
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        return Vec::new();
    };
    let Some(object) = value.as_object() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for section in ["dependencies", "devDependencies", "optionalDependencies"] {
        let Some(entries) = object.get(section).and_then(Value::as_object) else {
            continue;
        };
        for (name, value) in entries {
            let Some(spec) = value.as_str() else {
                continue;
            };
            let Some(sanitized) = package_url_problem(spec) else {
                continue;
            };
            let matched = format!("{name}: {sanitized}");
            let line = find_section_key_line(text, section, name).unwrap_or(1);
            let mut finding = base(&FROM_URL, Severity::Medium, lang, path, line, &matched);
            finding = finding.evidence(&matched);
            out.push(finding.fail());
        }
    }
    out
}

fn strip_requirements_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    for (index, byte) in bytes.iter().enumerate() {
        if *byte == b'#' && (index == 0 || bytes[index - 1].is_ascii_whitespace()) {
            return &line[..index];
        }
    }
    line
}

fn is_requirement_url_start(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.starts_with("git+https://")
        || lower.starts_with("git+ssh://")
        || lower.starts_with("http://")
        || lower.starts_with("https://")
}

fn parse_name_at_url(line: &str) -> Option<(String, &str)> {
    for (index, ch) in line.char_indices() {
        if ch != '@' {
            continue;
        }
        let left = line[..index].trim();
        let right = line[index + 1..].trim_start();
        if left.is_empty() || left.chars().any(char::is_whitespace) {
            continue;
        }
        if is_requirement_url_start(right) {
            return Some((left.to_string(), right));
        }
    }
    None
}

fn requirement_url_problem(url: &str) -> Option<String> {
    let url = url.trim();
    let lower = url.to_ascii_lowercase();
    let git_url = lower.starts_with("git+https://") || lower.starts_with("git+ssh://");
    let archive = lower.starts_with("http://") || lower.starts_with("https://");
    if (git_url || archive) && !is_pinned_commit(url) {
        Some(sanitize_url(url))
    } else {
        None
    }
}

fn display_name(explicit: Option<&str>, url: &str) -> String {
    if let Some(name) = explicit {
        let name = name
            .split(['[', ' ', '<', '>', '=', '!', '~', ';'])
            .next()
            .unwrap_or(name)
            .trim();
        if !name.is_empty() {
            return name.to_string();
        }
    }
    if let Some((_, rest)) = url.split_once("#egg=") {
        let name = rest.split(['&', '#']).next().unwrap_or(rest).trim();
        if !name.is_empty() {
            return name.to_string();
        }
    }
    let without_scheme = url.split_once("://").map_or(url, |(_, rest)| rest);
    let after_authority = without_scheme.split_once('/').map_or("", |(_, rest)| rest);
    let path = after_authority
        .split(['?', '#'])
        .next()
        .unwrap_or(after_authority);
    let segment = path.rsplit('/').find(|part| !part.is_empty()).unwrap_or("");
    let segment = segment.strip_suffix(".git").unwrap_or(segment);
    if segment.is_empty() {
        "dependency".to_string()
    } else {
        segment.to_string()
    }
}

fn check_requirements(path: &str, text: &str, lang: Lang) -> Vec<Finding> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    let mut index = 0;
    while index < lines.len() {
        let start_line = index;
        let mut joined = String::new();
        loop {
            let raw = lines[index].trim_end();
            index += 1;
            if let Some(prefix) = raw.strip_suffix('\\') {
                joined.push_str(prefix);
                joined.push(' ');
                if index >= lines.len() {
                    break;
                }
            } else {
                joined.push_str(raw);
                break;
            }
        }
        let line = strip_requirements_comment(&joined);
        let line = line.trim();
        if line.is_empty() || line.contains("--hash=") {
            continue;
        }
        let parsed = if let Some(rest) = editable_rest(line) {
            if rest.is_empty() {
                None
            } else if let Some((name, url)) = parse_name_at_url(rest) {
                Some((Some(name), url))
            } else {
                Some((None, rest))
            }
        } else if line.starts_with('-') {
            None
        } else if let Some((name, url)) = parse_name_at_url(line) {
            Some((Some(name), url))
        } else {
            Some((None, line))
        };
        let Some((name, raw_url)) = parsed else {
            continue;
        };
        let Some(url) = raw_url.split_whitespace().next() else {
            continue;
        };
        let Some(sanitized) = requirement_url_problem(url) else {
            continue;
        };
        let name = display_name(name.as_deref(), &sanitized);
        let matched = format!("{name}: {sanitized}");
        let line_number = u32::try_from(start_line + 1).unwrap_or(u32::MAX);
        let mut finding = base(
            &FROM_URL,
            Severity::Medium,
            lang,
            path,
            line_number,
            &matched,
        );
        finding = finding.evidence(&matched);
        out.push(finding.fail());
    }
    out
}

fn editable_rest(line: &str) -> Option<&str> {
    for prefix in ["--editable", "-e"] {
        if let Some(rest) = line.strip_prefix(prefix) {
            if let Some(rest) = rest.strip_prefix('=') {
                return Some(rest.trim_start());
            }
            if rest.is_empty() || rest.starts_with(char::is_whitespace) {
                return Some(rest.trim_start());
            }
        }
    }
    None
}

fn has_dependency_entries(object: &Map<String, Value>) -> bool {
    ["dependencies", "devDependencies"].iter().any(|section| {
        object
            .get(*section)
            .and_then(Value::as_object)
            .is_some_and(|entries| entries.values().any(Value::is_string))
    })
}

fn check_lockfiles(
    files: &[(String, String)],
    facts: &DependencyFacts,
    lang: Lang,
) -> Vec<Finding> {
    let mut present: HashSet<String> = files
        .iter()
        .filter(|(path, _)| !has_node_modules(path))
        .map(|(path, _)| clean_path(path))
        .collect();
    present.extend(
        facts
            .left_out_paths
            .iter()
            .filter(|path| !has_node_modules(path))
            .map(|path| clean_path(path)),
    );
    let mut out = Vec::new();
    for (path, text) in files {
        if !is_package_json_path(path) {
            continue;
        }
        let Ok(value) = serde_json::from_str::<Value>(text) else {
            continue;
        };
        let Some(object) = value.as_object() else {
            continue;
        };
        if !has_dependency_entries(object) || has_lockfile_above(path, &present) {
            continue;
        }
        let matched = clean_path(path);
        let mut finding = base(&LOCKFILE_MISSING, Severity::Low, lang, path, 1, &matched);
        finding =
            finding.evidence("package.json has no lockfile in its folder or any folder above it");
        out.push(finding.fail());
    }
    out
}

fn clean_path(path: &str) -> String {
    let path = path.strip_prefix("./").unwrap_or(path);
    path.replace('\\', "/")
}

fn has_lockfile_above(path: &str, present: &HashSet<String>) -> bool {
    let cleaned = clean_path(path);
    let mut directory = cleaned.rfind('/').map_or("", |index| &cleaned[..index]);
    loop {
        for name in LOCKFILE_NAMES {
            let candidate = if directory.is_empty() {
                name.to_string()
            } else {
                format!("{directory}/{name}")
            };
            if present.contains(&candidate) {
                return true;
            }
        }
        if directory.is_empty() {
            return false;
        }
        directory = directory.rfind('/').map_or("", |index| &directory[..index]);
    }
}

fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        let place = |f: &Finding| {
            f.location
                .as_ref()
                .map(|l| (l.file.clone(), l.line, l.column))
        };
        place(a)
            .cmp(&place(b))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.evidence.cmp(&b.evidence))
    });
}

/// Checks `package.json` and `requirements*.txt` files in `files`
/// (`(path relative to the repo root, text)`; `node_modules` is skipped) and
/// returns their Findings with text in `lang`.
///
/// Checks dependencies from a URL or git reference ([`DEPENDENCY_FROM_URL_ID`])
/// and `package.json` files with dependencies but no lockfile
/// ([`LOCKFILE_MISSING_ID`]). The lockfile check only sees `files`; use
/// [`check_dependencies_with_facts`] when the walk left files out.
pub fn check_dependencies(files: &[(String, String)], lang: Lang) -> Vec<Finding> {
    check_dependencies_with_facts(files, &DependencyFacts::default(), lang)
}

/// [`check_dependencies`] with the names of files the walk left out and
/// whether the walk hit a limit. When a limit was hit, nothing is reported
/// for [`LOCKFILE_MISSING_ID`].
pub fn check_dependencies_with_facts(
    files: &[(String, String)],
    facts: &DependencyFacts,
    lang: Lang,
) -> Vec<Finding> {
    let mut out = Vec::new();
    for (path, text) in files {
        if is_package_json_path(path) {
            out.extend(check_package_json(path, text, lang));
        } else if is_requirements_path(path) {
            out.extend(check_requirements(path, text, lang));
        }
    }
    if !facts.limit_reached {
        out.extend(check_lockfiles(files, facts, lang));
    }
    sort_findings(&mut out);
    out
}

/// Like [`check_dependencies_with_facts`], but applies `zwei-ignore` and
/// `.zweiignore` before returning. Returns the remaining Findings and one
/// [`Suppression`] per suppressed place.
pub fn check_dependencies_suppressed(
    files: &[(String, String)],
    facts: &DependencyFacts,
    lang: Lang,
    text_of: impl Fn(&str) -> Option<String>,
    zweiignore: Option<&str>,
) -> (Vec<Finding>, Vec<Suppression>) {
    let raw = check_dependencies_with_facts(files, facts, lang);
    if raw.is_empty() {
        return (Vec::new(), Vec::new());
    }
    crate::suppress::apply(raw, text_of, zweiignore)
}
