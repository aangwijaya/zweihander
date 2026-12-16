//! Parsers for `/etc/passwd`, `/etc/group`, `/etc/shadow` and sudoers.

/// One account line of `/etc/passwd`. The password field is not kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswdEntry {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    pub shell: String,
    /// 1-based line number in the file.
    pub line: usize,
}

/// Parse `/etc/passwd`. Blank lines, `#` comments, NIS `+`/`-` lines and
/// lines without a numeric uid are skipped.
pub fn parse_passwd(text: &str) -> Vec<PasswdEntry> {
    text.lines()
        .enumerate()
        .filter_map(|(i, raw)| {
            let l = raw.trim_end_matches('\r');
            if l.trim().is_empty() || l.starts_with('#') || l.starts_with(['+', '-']) {
                return None;
            }
            let f: Vec<&str> = l.split(':').collect();
            if f.len() < 7 || f[0].is_empty() {
                return None;
            }
            Some(PasswdEntry {
                name: f[0].to_string(),
                uid: f[2].trim().parse().ok()?,
                gid: f[3].trim().parse().ok()?,
                home: f[5].to_string(),
                shell: f[6].to_string(),
                line: i + 1,
            })
        })
        .collect()
}

/// Short alias for [`parse_passwd`].
pub fn passwd(text: &str) -> Vec<PasswdEntry> {
    parse_passwd(text)
}

/// One group line of `/etc/group`. The password field is not kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupEntry {
    pub name: String,
    pub gid: u32,
    pub members: Vec<String>,
    /// 1-based line number in the file.
    pub line: usize,
}

/// Parse `/etc/group`. Blank lines, `#` comments, NIS `+`/`-` lines and
/// lines without a numeric gid are skipped.
pub fn parse_group(text: &str) -> Vec<GroupEntry> {
    text.lines()
        .enumerate()
        .filter_map(|(i, raw)| {
            let l = raw.trim_end_matches('\r');
            if l.trim().is_empty() || l.starts_with('#') || l.starts_with(['+', '-']) {
                return None;
            }
            let mut f = l.splitn(4, ':');
            let name = f.next()?;
            let _password = f.next()?;
            let gid = f.next()?.trim().parse().ok()?;
            let raw_members = f.next()?;
            if name.is_empty() {
                return None;
            }
            let members = raw_members
                .split(',')
                .map(str::trim)
                .filter(|m| !m.is_empty())
                .map(str::to_string)
                .collect();
            Some(GroupEntry {
                name: name.to_string(),
                gid,
                members,
                line: i + 1,
            })
        })
        .collect()
}

/// Short alias for [`parse_group`].
pub fn group(text: &str) -> Vec<GroupEntry> {
    parse_group(text)
}

/// What a shadow password field says without keeping the hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordState {
    Empty,
    Locked,
    Set,
}

/// One account line of `/etc/shadow`. The hash is never stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowEntry {
    pub name: String,
    pub state: PasswordState,
    /// 1-based line number in the file.
    pub line: usize,
}

/// Parse `/etc/shadow`. The password field is reduced to an empty, locked or
/// set state; blank lines, `#` comments, NIS `+`/`-` lines and lines without a
/// name and password field are skipped.
pub fn parse_shadow(text: &str) -> Vec<ShadowEntry> {
    text.lines()
        .enumerate()
        .filter_map(|(i, raw)| {
            let l = raw.trim_end_matches('\r');
            if l.trim().is_empty() || l.starts_with('#') || l.starts_with(['+', '-']) {
                return None;
            }
            let mut f = l.split(':');
            let name = f.next()?;
            let password = f.next()?;
            if name.is_empty() {
                return None;
            }
            let state = if password.is_empty() {
                PasswordState::Empty
            } else if password.starts_with('!') || password.starts_with('*') {
                PasswordState::Locked
            } else {
                PasswordState::Set
            };
            Some(ShadowEntry {
                name: name.to_string(),
                state,
                line: i + 1,
            })
        })
        .collect()
}

/// Short alias for [`parse_shadow`].
pub fn shadow(text: &str) -> Vec<ShadowEntry> {
    parse_shadow(text)
}

/// One logical line of a sudoers file. Command text is never kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SudoersEntry {
    Include {
        path: String,
        line: usize,
    },
    IncludeDir {
        path: String,
        line: usize,
    },
    UserSpec {
        user: String,
        nopasswd: bool,
        line: usize,
    },
    /// `Defaults … !authenticate`: no password for anyone the Defaults line
    /// applies to, like `NOPASSWD` on every rule (sudoers(5), `authenticate`).
    /// `scope` is `ALL` for plain `Defaults`, else the text after `:`, `@`,
    /// `>` or `!` (e.g. `alice` for `Defaults:alice`).
    NoAuthenticate {
        scope: String,
        line: usize,
    },
}

/// Parse a sudoers file: `#include`/`#includedir` and `@include`/`@includedir`
/// directives, `#` comments, backslash continuations and user specifications
/// (including whether a specification carries the `NOPASSWD` tag).
pub fn parse_sudoers(text: &str) -> Vec<SudoersEntry> {
    let mut out = Vec::new();
    let mut buf = String::new();
    let mut start_line = 0usize;
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim_end_matches('\r');
        let lineno = idx + 1;
        if buf.is_empty() {
            let trimmed = line.trim_start();
            if trimmed.starts_with('#')
                && !starts_hash_include(trimmed)
                && !starts_hash_uid(trimmed)
            {
                continue;
            }
            start_line = lineno;
        }
        if let Some(rest) = line.strip_suffix('\\') {
            buf.push_str(rest);
            continue;
        }
        buf.push_str(line);
        let logical = std::mem::take(&mut buf);
        out.extend(parse_sudoers_logical(&logical, start_line));
    }
    if !buf.is_empty() {
        out.extend(parse_sudoers_logical(&buf, start_line));
    }
    out
}

/// Short alias for [`parse_sudoers`].
pub fn sudoers(text: &str) -> Vec<SudoersEntry> {
    parse_sudoers(text)
}

fn starts_hash_include(t: &str) -> bool {
    ["#includedir", "#include"].iter().any(|kw| {
        t.strip_prefix(kw)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(char::is_whitespace))
    })
}

fn starts_hash_uid(t: &str) -> bool {
    matches!(
        t.strip_prefix('#').and_then(|r| r.chars().next()),
        Some(c) if c.is_ascii_digit()
    )
}

/// One logical line: a directive, a `Defaults !authenticate`, or one
/// [`SudoersEntry::UserSpec`] per user in the user list (`alice, bob ALL=…`).
fn parse_sudoers_logical(raw: &str, line: usize) -> Vec<SudoersEntry> {
    parse_logical_inner(raw, line).unwrap_or_default()
}

fn parse_logical_inner(raw: &str, line: usize) -> Option<Vec<SudoersEntry>> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    if let Some(entry) = parse_directive(t, line) {
        return Some(vec![entry]);
    }
    let cleaned = strip_sudoers_comment(t);
    let t = cleaned.trim();
    if t.is_empty() || (t.starts_with('#') && !starts_hash_uid(t)) {
        return None;
    }
    let first = t
        .split(|c: char| c.is_whitespace() || c == '=' || c == ':')
        .next()
        .unwrap_or("");
    if first == "Defaults" {
        return parse_defaults_no_auth(t, line).map(|e| vec![e]);
    }
    if matches!(
        first,
        "User_Alias" | "Host_Alias" | "Cmnd_Alias" | "Runas_Alias"
    ) {
        return None;
    }
    let eq = find_unquoted_eq(t)?;
    let left = t[..eq].trim();
    let right = t[eq + 1..].trim();
    // The user list ends at the first blank that is not next to a comma:
    // `alice, bob ALL` has users `alice` and `bob`, host list `ALL`.
    let mut users_end = left.len();
    let lb = left.as_bytes();
    for (i, &b) in lb.iter().enumerate() {
        if b.is_ascii_whitespace() {
            let before = left[..i].trim_end().ends_with(',');
            let after = left[i..].trim_start().starts_with(',');
            if !before && !after {
                users_end = i;
                break;
            }
        }
    }
    let nopasswd = has_nopasswd_tag(right);
    let users: Vec<SudoersEntry> = left[..users_end]
        .split(',')
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .map(|u| SudoersEntry::UserSpec {
            user: u.to_string(),
            nopasswd,
            line,
        })
        .collect();
    (!users.is_empty()).then_some(users)
}

/// A `Defaults` line that turns `authenticate` off.
fn parse_defaults_no_auth(t: &str, line: usize) -> Option<SudoersEntry> {
    let head = t.split_whitespace().next()?;
    let scope = head
        .strip_prefix("Defaults")
        .map(|rest| rest.trim_start_matches([':', '@', '>', '!']))
        .filter(|s| !s.is_empty())
        .unwrap_or("ALL");
    let body = &t[head.len()..];
    let off = body
        .split(|c: char| c == ',' || c.is_whitespace())
        .any(|tok| tok == "!authenticate");
    off.then(|| SudoersEntry::NoAuthenticate {
        scope: scope.to_string(),
        line,
    })
}

fn parse_directive(t: &str, line: usize) -> Option<SudoersEntry> {
    for (kw, is_dir) in [
        ("#includedir", true),
        ("@includedir", true),
        ("#include", false),
        ("@include", false),
    ] {
        if let Some(rest) = t.strip_prefix(kw)
            && (rest.is_empty() || rest.starts_with(char::is_whitespace))
        {
            let rest = strip_sudoers_comment(rest);
            let path = unquote_path(rest.trim());
            if path.is_empty() {
                return None;
            }
            return Some(if is_dir {
                SudoersEntry::IncludeDir { path, line }
            } else {
                SudoersEntry::Include { path, line }
            });
        }
    }
    None
}

fn unquote_path(s: &str) -> String {
    let b = s.as_bytes();
    if b.len() >= 2 && (b[0] == b'"' || b[0] == b'\'') && b[b.len() - 1] == b[0] {
        return s[1..s.len() - 1].to_string();
    }
    s.to_string()
}

fn strip_sudoers_comment(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if b == b'\\' {
            escaped = true;
            continue;
        }
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
            continue;
        }
        if b == b'"' || b == b'\'' {
            quote = Some(b);
            continue;
        }
        if b == b'#' {
            let prev = i.checked_sub(1).map(|p| bytes[p]);
            let next = bytes.get(i + 1).copied();
            let starts_token = prev.is_none_or(|p| p.is_ascii_whitespace());
            if starts_token && next.is_some_and(|n| n.is_ascii_digit()) {
                continue;
            }
            return s[..i].to_string();
        }
    }
    s.to_string()
}

fn find_unquoted_eq(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if b == b'\\' {
            escaped = true;
            continue;
        }
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
            continue;
        }
        if b == b'"' || b == b'\'' {
            quote = Some(b);
            continue;
        }
        if b == b'=' {
            return Some(i);
        }
    }
    None
}

fn has_nopasswd_tag(s: &str) -> bool {
    const TAG: &[u8] = b"NOPASSWD";
    let bytes = s.as_bytes();
    let mut quote: Option<u8> = None;
    let mut depth = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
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
            i += 1;
            continue;
        }
        if b == b'(' {
            depth += 1;
            i += 1;
            continue;
        }
        if b == b')' {
            depth = depth.saturating_sub(1);
            i += 1;
            continue;
        }
        if depth == 0 && bytes[i..].starts_with(TAG) {
            let before_ok = i == 0 || !is_ident_byte(bytes[i - 1]);
            let mut j = i + TAG.len();
            let after_word_ok = j >= bytes.len() || !is_ident_byte(bytes[j]);
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if before_ok && after_word_ok && bytes.get(j) == Some(&b':') {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}
