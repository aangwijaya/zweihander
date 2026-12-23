//! Parser for `sshd_config` with `Include` and `Match` (M7.3), plus OpenSSH
//! version detection for the `KexAlgorithms` Rule.

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use crate::ctx::{Ctx, ReadError};

/// Main sshd configuration file on the host.
pub const DEFAULT_SSHD_CONFIG: &str = "/etc/ssh/sshd_config";
/// Base directory for relative `Include` paths.
pub const SSHD_CONFIG_DIR: &str = "/etc/ssh";
/// Maximum nesting depth of `Include` files (the main file is depth 0).
pub const MAX_INCLUDE_DEPTH: usize = 8;

/// One directive read from `sshd_config` (or an included file).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshdDirective {
    /// Keyword in lowercase, e.g. `permitrootlogin`.
    pub key: String,
    /// Argument text with quotes and comments removed.
    pub value: String,
    /// Host path of the file the directive came from.
    pub path: String,
    /// 1-based line number in that file.
    pub line: usize,
}

/// An `Include` candidate that was not read, so Rules can record the gap
/// instead of silently assuming a built-in default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedInclude {
    /// Host path of the include candidate.
    pub path: String,
    /// Why the file was not read.
    pub reason: String,
}

/// Effective directives read from `sshd_config` and its includes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SshdConfig {
    /// Directives in read order. Use [`SshdConfig::get`] for first-value-wins.
    pub directives: Vec<SshdDirective>,
    /// Host paths of the files read, in order.
    pub files: Vec<String>,
    /// `Include` candidates that could not be read (symlinks, unreadable files).
    pub skipped_includes: Vec<SkippedInclude>,
}

impl SshdConfig {
    /// First directive for `key` (case-insensitive), matching sshd's
    /// first-obtained-value-wins rule.
    pub fn get(&self, key: &str) -> Option<&SshdDirective> {
        let key = key.to_ascii_lowercase();
        self.directives.iter().find(|d| d.key == key)
    }

    /// Every directive for `key` in read order (e.g. multiple `HostKey`s).
    pub fn get_all(&self, key: &str) -> Vec<&SshdDirective> {
        let key = key.to_ascii_lowercase();
        self.directives.iter().filter(|d| d.key == key).collect()
    }

    /// The effective value of `key`, if present.
    pub fn value(&self, key: &str) -> Option<&str> {
        self.get(key).map(|d| d.value.as_str())
    }
}

/// OpenSSH version as major.minor (e.g. 9.6, 10.0).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct OpenSshVersion {
    pub major: u32,
    pub minor: u32,
}

impl OpenSshVersion {
    pub const fn new(major: u32, minor: u32) -> Self {
        OpenSshVersion { major, minor }
    }

    /// True when this version is at least `major.minor`.
    pub fn at_least(self, major: u32, minor: u32) -> bool {
        (self.major, self.minor) >= (major, minor)
    }
}

impl fmt::Display for OpenSshVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

/// Parse one `sshd_config` text without following `Include` (the directive is
/// returned like any other so the caller can resolve it). Parsing of the text
/// stops at the first `Match` directive.
pub fn parse_sshd(text: &str) -> Vec<SshdDirective> {
    parse_sshd_file(text, "")
}

fn parse_sshd_file(text: &str, path: &str) -> Vec<SshdDirective> {
    let mut out = Vec::new();
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim_end_matches('\r');
        let code = strip_comment(line).trim();
        if code.is_empty() {
            continue;
        }
        let key_end = code
            .find(|c: char| c.is_ascii_whitespace() || c == '=')
            .unwrap_or(code.len());
        if key_end == 0 {
            continue;
        }
        let key = code[..key_end].to_ascii_lowercase();
        let mut rest = code[key_end..].trim_start();
        if let Some(after) = rest.strip_prefix('=') {
            rest = after.trim_start();
        }
        let args = split_args(rest);
        let value = args.join(" ");
        if key == "match" {
            break;
        }
        out.push(SshdDirective {
            key,
            value,
            path: path.to_string(),
            line: idx + 1,
        });
    }
    out
}

/// Remove a `#` comment that is not inside quotes.
fn strip_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && quote == Some(b'"') && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) {
            return &line[..i];
        }
        i += 1;
    }
    line
}

/// Split arguments on whitespace, honouring single/double quotes.
fn split_args(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut has = false;
    let mut quote: Option<char> = None;
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if let Some(q) = quote {
            if c == q {
                quote = None;
            } else if c == '\\' && q == '"' {
                if let Some(next) = chars.next() {
                    cur.push(next);
                } else {
                    cur.push(c);
                }
            } else {
                cur.push(c);
            }
        } else if c == '"' || c == '\'' {
            quote = Some(c);
            has = true;
        } else if c.is_ascii_whitespace() {
            if has {
                out.push(std::mem::take(&mut cur));
                has = false;
            }
        } else {
            cur.push(c);
            has = true;
        }
    }
    if has {
        out.push(cur);
    }
    out
}

/// Parse `/etc/ssh/sshd_config`, following `Include` relative to `/etc/ssh`
/// with `*`/`?` globs up to [`MAX_INCLUDE_DEPTH`], stopping at `Match`.
pub fn parse_sshd_config(ctx: &Ctx<'_>) -> Result<SshdConfig, ReadError> {
    let mut config = SshdConfig::default();
    let mut seen = BTreeSet::new();
    load_file(ctx, DEFAULT_SSHD_CONFIG, 0, &mut config, &mut seen)?;
    Ok(config)
}

fn load_file(
    ctx: &Ctx<'_>,
    path: &str,
    depth: usize,
    config: &mut SshdConfig,
    seen: &mut BTreeSet<String>,
) -> Result<(), ReadError> {
    if !seen.insert(path.to_string()) {
        return Ok(());
    }
    let text = ctx.read_text(Path::new(path))?;
    config.files.push(path.to_string());
    for directive in parse_sshd_file(&text, path) {
        if directive.key == "include" {
            let mut matches = Vec::new();
            for pattern in directive.value.split_whitespace() {
                let expansion = expand_include(ctx, pattern);
                matches.extend(expansion.files);
                for skipped in expansion.skipped {
                    record_skipped(config, skipped.path, skipped.reason);
                }
            }
            matches.sort();
            matches.dedup();
            if depth < MAX_INCLUDE_DEPTH {
                for included in matches {
                    match load_file(ctx, &included, depth + 1, config, seen) {
                        Ok(()) | Err(ReadError::NotFound) => {}
                        Err(e) => record_skipped(config, included, e.to_string()),
                    }
                }
            } else {
                for included in matches {
                    if !seen.contains(&included) {
                        record_skipped(
                            config,
                            included,
                            format!("Include nesting exceeds {MAX_INCLUDE_DEPTH} levels"),
                        );
                    }
                }
            }
            continue;
        }
        config.directives.push(directive);
    }
    Ok(())
}

fn record_skipped(config: &mut SshdConfig, path: String, reason: String) {
    if !config.skipped_includes.iter().any(|s| s.path == path) {
        config
            .skipped_includes
            .push(SkippedInclude { path, reason });
    }
}

fn has_glob(s: &str) -> bool {
    s.contains('*') || s.contains('?') || s.contains('[')
}

#[derive(Default)]
struct IncludeExpansion {
    files: Vec<String>,
    skipped: Vec<SkippedInclude>,
}

fn expand_include(ctx: &Ctx<'_>, pattern: &str) -> IncludeExpansion {
    let pattern = pattern.trim();
    let mut expansion = IncludeExpansion::default();
    if pattern.is_empty() {
        return expansion;
    }
    let host = if pattern.starts_with('/') {
        PathBuf::from(pattern)
    } else {
        Path::new(SSHD_CONFIG_DIR).join(pattern)
    };
    let mut parts = Vec::new();
    for part in host.components() {
        match part {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(s) => match s.to_str() {
                Some(s) => parts.push(s.to_string()),
                None => {
                    expansion.skipped.push(SkippedInclude {
                        path: host.to_string_lossy().into_owned(),
                        reason: "Include path is not valid UTF-8".to_string(),
                    });
                    return expansion;
                }
            },
            _ => {
                expansion.skipped.push(SkippedInclude {
                    path: host.to_string_lossy().into_owned(),
                    reason: "Include path is not a plain absolute path".to_string(),
                });
                return expansion;
            }
        }
    }
    let mut candidates = vec![PathBuf::from("/")];
    for part in parts {
        if has_glob(&part) {
            let mut next = Vec::new();
            for base in &candidates {
                let full = match ctx.resolve(base) {
                    Ok(full) => full,
                    Err(e) => {
                        expansion.skipped.push(SkippedInclude {
                            path: base.to_string_lossy().into_owned(),
                            reason: e.to_string(),
                        });
                        continue;
                    }
                };
                match ctx.lstat(base) {
                    Ok(meta) if meta.file_type().is_dir() => {}
                    Ok(meta) if meta.file_type().is_symlink() => {
                        expansion.skipped.push(SkippedInclude {
                            path: base.to_string_lossy().into_owned(),
                            reason: "path is a symlink".to_string(),
                        });
                        continue;
                    }
                    Ok(_) => continue,
                    Err(ReadError::NotFound) => continue,
                    Err(e) => {
                        expansion.skipped.push(SkippedInclude {
                            path: base.to_string_lossy().into_owned(),
                            reason: e.to_string(),
                        });
                        continue;
                    }
                }
                let rd = match fs::read_dir(&full) {
                    Ok(rd) => rd,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                    Err(e) => {
                        expansion.skipped.push(SkippedInclude {
                            path: base.to_string_lossy().into_owned(),
                            reason: e.to_string(),
                        });
                        continue;
                    }
                };
                let mut names: Vec<String> = Vec::new();
                for entry in rd {
                    match entry {
                        Ok(entry) => match entry.file_name().into_string() {
                            Ok(name) => names.push(name),
                            Err(_) => expansion.skipped.push(SkippedInclude {
                                path: base.to_string_lossy().into_owned(),
                                reason: "directory entry name is not valid UTF-8".to_string(),
                            }),
                        },
                        Err(e) => expansion.skipped.push(SkippedInclude {
                            path: base.to_string_lossy().into_owned(),
                            reason: e.to_string(),
                        }),
                    }
                }
                names.sort();
                for name in names {
                    if !glob_match(&part, &name) {
                        continue;
                    }
                    next.push(base.join(&name));
                }
            }
            candidates = next;
        } else {
            for candidate in &mut candidates {
                candidate.push(&part);
            }
        }
    }
    for candidate in candidates {
        let host = candidate.to_string_lossy().into_owned();
        match ctx.lstat(&candidate) {
            Ok(meta) if meta.file_type().is_file() => expansion.files.push(host),
            Ok(meta) if meta.file_type().is_symlink() => {
                expansion.skipped.push(SkippedInclude {
                    path: host,
                    reason: "path is a symlink".to_string(),
                });
            }
            Ok(_) => expansion.skipped.push(SkippedInclude {
                path: host,
                reason: "path is not a regular file".to_string(),
            }),
            Err(ReadError::NotFound) => {}
            Err(e) => expansion.skipped.push(SkippedInclude {
                path: host,
                reason: e.to_string(),
            }),
        }
    }
    expansion
}

/// Match `*`, `?` and `[...]` against a file name; a leading dot is only
/// matched when the pattern starts with one.
fn glob_match(pattern: &str, name: &str) -> bool {
    if name.starts_with('.') && !pattern.starts_with('.') {
        return false;
    }
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = name.chars().collect();
    glob_match_slice(&p, &t)
}

fn glob_match_slice(p: &[char], t: &[char]) -> bool {
    if p.is_empty() {
        return t.is_empty();
    }
    match p[0] {
        '*' => {
            let mut skip = 1;
            while skip < p.len() && p[skip] == '*' {
                skip += 1;
            }
            let rest = &p[skip..];
            (0..=t.len()).any(|i| glob_match_slice(rest, &t[i..]))
        }
        '?' => !t.is_empty() && glob_match_slice(&p[1..], &t[1..]),
        '\\' if p.len() > 1 => !t.is_empty() && t[0] == p[1] && glob_match_slice(&p[2..], &t[1..]),
        '[' => match glob_class(p, t.first().copied()) {
            Some((matched, consumed)) => {
                !t.is_empty() && matched && glob_match_slice(&p[consumed..], &t[1..])
            }
            None => !t.is_empty() && t[0] == '[' && glob_match_slice(&p[1..], &t[1..]),
        },
        c => !t.is_empty() && t[0] == c && glob_match_slice(&p[1..], &t[1..]),
    }
}

fn glob_class(p: &[char], c: Option<char>) -> Option<(bool, usize)> {
    let mut i = 1;
    let mut negate = false;
    if i < p.len() && (p[i] == '!' || p[i] == '^') {
        negate = true;
        i += 1;
    }
    let body_start = i;
    if i < p.len() && p[i] == ']' {
        i += 1;
    }
    while i < p.len() {
        if p[i] == '\\' && i + 1 < p.len() {
            i += 2;
            continue;
        }
        if p[i] == ']' {
            let end = i;
            let mut matched = false;
            if let Some(c) = c {
                let mut j = body_start;
                while j < end {
                    let lo = if p[j] == '\\' && j + 1 < end {
                        j += 1;
                        p[j]
                    } else {
                        p[j]
                    };
                    j += 1;
                    if j + 1 < end && p[j] == '-' {
                        j += 1;
                        let hi = if p[j] == '\\' && j + 1 < end {
                            j += 1;
                            p[j]
                        } else {
                            p[j]
                        };
                        j += 1;
                        if lo <= c && c <= hi {
                            matched = true;
                        }
                    } else if lo == c {
                        matched = true;
                    }
                }
            }
            return Some((if negate { !matched } else { matched }, end + 1));
        }
        i += 1;
    }
    None
}

/// Parse the `Version` of the `openssh-server` package from dpkg status.
pub fn parse_dpkg_openssh_version(status: &str) -> Option<OpenSshVersion> {
    let mut package: Option<String> = None;
    let mut state: Option<String> = None;
    let mut version: Option<String> = None;
    for line in status.lines().chain(std::iter::once("")) {
        let l = line.trim_end_matches('\r');
        if l.trim().is_empty() {
            let is_server = package.as_deref() == Some("openssh-server");
            let installed = state
                .as_deref()
                .is_none_or(|s| s.starts_with("install ok installed"));
            if is_server
                && installed
                && let Some(v) = version.as_deref()
            {
                return parse_debian_version(v);
            }
            package = None;
            state = None;
            version = None;
            continue;
        }
        if l.starts_with(' ') || l.starts_with('\t') {
            continue;
        }
        if let Some((key, value)) = l.split_once(':') {
            match key.trim().to_ascii_lowercase().as_str() {
                "package" => package = Some(value.trim().to_string()),
                "status" => state = Some(value.trim().to_string()),
                "version" => version = Some(value.trim().to_string()),
                _ => {}
            }
        }
    }
    None
}

fn parse_debian_version(s: &str) -> Option<OpenSshVersion> {
    let upstream = match s.split_once(':') {
        Some((epoch, rest)) if !epoch.is_empty() && epoch.chars().all(|c| c.is_ascii_digit()) => {
            rest
        }
        _ => s,
    };
    parse_major_minor(upstream)
}

fn parse_major_minor(s: &str) -> Option<OpenSshVersion> {
    let start = s.find(|c: char| c.is_ascii_digit())?;
    let rest = &s[start..];
    let major_len = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    if major_len == 0 {
        return None;
    }
    let major = rest[..major_len].parse().ok()?;
    let after = &rest[major_len..];
    let minor = if let Some(after_dot) = after.strip_prefix('.') {
        let minor_len = after_dot
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(after_dot.len());
        if minor_len == 0 {
            0
        } else {
            after_dot[..minor_len].parse().ok()?
        }
    } else {
        0
    };
    Some(OpenSshVersion::new(major, minor))
}

/// Find `OpenSSH_<major>.<minor>` in command output such as `sshd -V`.
pub fn parse_openssh_version(text: &str) -> Option<OpenSshVersion> {
    let idx = text.find("OpenSSH_")?;
    parse_major_minor(&text[idx + "OpenSSH_".len()..])
}

/// Read the OpenSSH version: dpkg `openssh-server` first, then `sshd -V`,
/// then `ssh -V` through the allowlisted runner.
pub fn detect_openssh_version(ctx: &Ctx<'_>) -> Option<OpenSshVersion> {
    if let Ok(text) = ctx.read_text(Path::new("/var/lib/dpkg/status"))
        && let Some(version) = parse_dpkg_openssh_version(&text)
    {
        return Some(version);
    }
    for (program, args) in [
        ("/usr/sbin/sshd", &["-V"][..]),
        ("/usr/bin/ssh", &["-V"][..]),
    ] {
        if let Ok(out) = ctx.cmd.run(program, args) {
            let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
            combined.push_str(&String::from_utf8_lossy(&out.stderr));
            if let Some(version) = parse_openssh_version(&combined) {
                return Some(version);
            }
        }
    }
    None
}
