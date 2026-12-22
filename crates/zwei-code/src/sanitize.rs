//! Sanitize: mask the value of a sensitive key on a line.
//!
//! Detection stays in the Rules; this catches any other Finding whose
//! snippet or plain evidence covers a value under a key such as `API_TOKEN`
//! or `POSTGRES_PASSWORD`. Values that are already masked, references,
//! placeholders, numbers, booleans and null stay readable.

use std::collections::{BTreeMap, HashMap};

use zwei_core::fingerprint::mask;

/// Terms whose presence in a key name makes its value sensitive, matched
/// case-insensitively after removing separators (`_`, `-`, `.`).
const SENSITIVE_TERMS: &[&str] = &[
    "token",
    "secret",
    "password",
    "passwd",
    "pwd",
    "apikey",
    "accesskey",
    "privatekey",
    "credential",
    "authorization",
];

/// Schemes whose prefix stays readable; only the credential after it is
/// masked.
const SCHEMES: &[&str] = &["Bearer", "Basic", "Token"];

/// True when `key` names a sensitive value.
pub fn is_sensitive_key(key: &str) -> bool {
    let normalized: String = key
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    SENSITIVE_TERMS.iter().any(|term| normalized.contains(term))
}

/// Applies [`sanitize_line`] to every line of `text`, preserving line endings.
pub fn sanitize(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for chunk in text.split_inclusive('\n') {
        if let Some(line) = chunk.strip_suffix('\n') {
            let (line, cr) = match line.strip_suffix('\r') {
                Some(line) => (line, true),
                None => (line, false),
            };
            out.push_str(&sanitize_line(line));
            if cr {
                out.push('\r');
            }
            out.push('\n');
        } else {
            out.push_str(&sanitize_line(chunk));
        }
    }
    out
}

/// Strings nested deeper than this are masked whole instead of scanned.
const MAX_NESTING: usize = 8;

/// Masks the value of every sensitive key in one line, leaving keys,
/// harmless values and surrounding text unchanged. Strings are scanned too, so
/// `"POSTGRES_PASSWORD=v"` and `"Authorization: Bearer v"` are covered.
pub fn sanitize_line(line: &str) -> String {
    sanitize_nested(line, 0)
}

fn sanitize_nested(line: &str, depth: usize) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut pos = 0;
    while pos < bytes.len() {
        let byte = bytes[pos];
        // A key is a quoted string or a bare word, followed by a separator.
        let (key, key_end) = if is_quote(byte) {
            let Some(end) = quote_end(line, pos, byte) else {
                out.push(byte as char);
                pos += 1;
                continue;
            };
            let key = &line[pos + 1..end];
            out.push(byte as char);
            if depth < MAX_NESTING {
                out.push_str(&sanitize_nested(key, depth + 1));
            } else {
                out.push_str(&mask(key));
            }
            out.push(byte as char);
            (key, end + 1)
        } else if is_key_byte(byte) {
            let mut end = pos;
            while end < bytes.len() && is_key_byte(bytes[end]) {
                end += 1;
            }
            out.push_str(&line[pos..end]);
            (&line[pos..end], end)
        } else {
            let ch = line[pos..].chars().next().expect("char boundary");
            out.push(ch);
            pos += ch.len_utf8();
            continue;
        };
        pos = key_end;
        if let Some(sep) = separator_after(line, key_end) {
            out.push_str(&line[key_end..sep.end]);
            pos = sep.end;
            if is_sensitive_key(key) {
                pos = sanitize_after_separator(line, &sep, &mut out);
            }
        }
    }
    out
}

fn is_key_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')
}

fn is_quote(byte: u8) -> bool {
    matches!(byte, b'"' | b'\'')
}

/// Index of the closing `quote` for the string starting at `start`. Backslash
/// escapes and doubled quotes (YAML `'it''s'`, triple-quoted strings) do not
/// close it.
fn quote_end(line: &str, start: usize, quote: u8) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut i = start + 1;
    // `quote` and `\` are ASCII, so stepping by bytes never mistakes a part of
    // a multi-byte character for one.
    while i < bytes.len() {
        if bytes[i] == b'\\' || (bytes[i] == quote && bytes.get(i + 1) == Some(&quote)) {
            i += 2;
        } else if bytes[i] == quote {
            return Some(i);
        } else {
            i += 1;
        }
    }
    None
}

struct Separator {
    /// Index after the separator.
    end: usize,
    /// A comparison or `=>`: only a string literal after it is a value.
    literal_only: bool,
}

/// The separator after a key, skipping spaces and tabs, and the closing `\"`
/// of a key in JSON embedded in a string.
fn separator_after(line: &str, from: usize) -> Option<Separator> {
    let bytes = line.as_bytes();
    let mut i = from;
    if bytes.get(i) == Some(&b'\\') && bytes.get(i + 1).is_some_and(|b| is_quote(*b)) {
        i += 2;
    }
    i = skip_blanks(bytes, i);
    let rest = &bytes[i..];
    let (len, literal_only) = match rest {
        [b'=' | b'!', b'=', b'=', ..] => (3, true),
        [b'=' | b'!', b'=', ..] | [b'=', b'>', ..] => (2, true),
        [b':', b':', ..] => return None,
        [b':', b'=', ..] => (2, false),
        [b':' | b'=', ..] => (1, false),
        _ => return None,
    };
    Some(Separator {
        end: i + len,
        literal_only,
    })
}

fn skip_blanks(bytes: &[u8], mut pos: usize) -> usize {
    while matches!(bytes.get(pos), Some(b' ' | b'\t')) {
        pos += 1;
    }
    pos
}

/// Writes the sanitized value after `sep` and returns the index after it.
fn sanitize_after_separator(line: &str, sep: &Separator, out: &mut String) -> usize {
    let bytes = line.as_bytes();
    let pos = skip_blanks(bytes, sep.end);
    out.push_str(&line[sep.end..pos]);
    match bytes.get(pos) {
        None => pos,
        Some(b'"' | b'\'' | b'`' | b'\\') => sanitize_one(line, pos, out),
        Some(_) if sep.literal_only => pos,
        // The keys inside an object decide for themselves.
        Some(b'{') => pos,
        Some(b'[') => sanitize_array(line, pos, out),
        Some(_) => sanitize_one(line, pos, out),
    }
}

/// Every element of an array under a sensitive key is a value.
fn sanitize_array(line: &str, mut pos: usize, out: &mut String) -> usize {
    let bytes = line.as_bytes();
    let mut depth = 0usize;
    while pos < bytes.len() {
        match bytes[pos] {
            b'[' => depth += 1,
            b']' => depth -= 1,
            b' ' | b'\t' | b',' => {}
            b'{' => return pos,
            _ => {
                let next = sanitize_one(line, pos, out);
                if next == pos {
                    return pos;
                }
                pos = next;
                continue;
            }
        }
        out.push(bytes[pos] as char);
        pos += 1;
        if depth == 0 {
            break;
        }
    }
    pos
}

/// Writes one sanitized scalar starting at `pos` and returns the index after
/// it.
fn sanitize_one(line: &str, pos: usize, out: &mut String) -> usize {
    let bytes = line.as_bytes();
    match bytes[pos] {
        quote @ (b'"' | b'\'' | b'`') => {
            let end = quote_end(line, pos, quote);
            out.push(quote as char);
            out.push_str(&sanitize_value(&line[pos + 1..end.unwrap_or(line.len())]));
            if end.is_some() {
                out.push(quote as char);
            }
            end.map_or(line.len(), |end| end + 1)
        }
        // `\"v\"`: a string in JSON embedded in a string.
        b'\\' if bytes.get(pos + 1).is_some_and(|b| is_quote(*b)) => {
            let quote = &line[pos..pos + 2];
            let start = pos + 2;
            let end = line[start..].find(quote).map(|at| start + at);
            out.push_str(quote);
            out.push_str(&sanitize_value(&line[start..end.unwrap_or(line.len())]));
            end.unwrap_or(line.len())
        }
        _ => {
            if let Some(end) = env_lookup(line, pos, out) {
                return end;
            }
            let end = unquoted_end(line, pos);
            let value = line[pos..end].trim_end_matches([' ', '\t']);
            out.push_str(&sanitize_value(value));
            pos + value.len()
        }
    }
}

/// End of an unquoted value: a closing bracket, a comment, or a `,` or `;`
/// that ends the item. One inside the value (`PASSWORD=a,b`) does not.
fn unquoted_end(line: &str, start: usize) -> usize {
    let bytes = line.as_bytes();
    let mut depth = 0usize;
    let mut end = start;
    while end < bytes.len() {
        let blank_before = end == start || matches!(bytes[end - 1], b' ' | b'\t');
        let blank_after = matches!(bytes.get(end + 1), None | Some(b' ' | b'\t'));
        match bytes[end] {
            b'{' => depth += 1,
            b'}' if depth > 0 => depth -= 1,
            b'}' => break,
            b']' if depth == 0 => break,
            b'#' if depth == 0 && blank_before => break,
            b',' | b';' if depth == 0 && blank_after => break,
            _ => {}
        }
        end += 1;
    }
    end
}

/// Code that reads an environment variable names it and holds no secret.
const ENV_LOOKUPS: &[&str] = &[
    "process.env",
    "import.meta.env",
    "os.environ",
    "os.getenv",
    "System.getenv",
    "ENV",
];

/// Copies an environment lookup such as `process.env.X`, `os.environ["X"]` or
/// `os.getenv("X", "default")`, masking a literal default (also after `||`,
/// `??` or `or`). `None` when there is no lookup at `pos`.
fn env_lookup(line: &str, pos: usize, out: &mut String) -> Option<usize> {
    let bytes = line.as_bytes();
    let prefix = ENV_LOOKUPS
        .iter()
        .find(|prefix| line[pos..].starts_with(**prefix))?;
    let mut end = pos + prefix.len();
    if !matches!(bytes.get(end), Some(b'.' | b'[' | b'(')) {
        return None;
    }
    while bytes
        .get(end)
        .is_some_and(|b| *b == b'.' || *b == b'_' || b.is_ascii_alphanumeric())
    {
        end += 1;
    }
    let open = matches!(bytes.get(end), Some(b'[' | b'('));
    if open {
        let name = end + 1;
        let quote = *bytes.get(name).filter(|b| is_quote(**b))?;
        let close = quote_end(line, name, quote)?;
        if !is_variable_name(&line[name + 1..close]) {
            return None;
        }
        end = close + 1;
    }
    let mut next = end;
    if open {
        next = skip_blanks(bytes, next);
        if bytes.get(next) == Some(&b',') {
            next = skip_blanks(bytes, next + 1);
        } else if matches!(bytes.get(next), Some(b']' | b')')) {
            next += 1;
            end = next;
        }
    }
    let after = skip_blanks(bytes, next);
    for operator in ["||", "??", "or "] {
        if line[after..].starts_with(operator) {
            next = skip_blanks(bytes, after + operator.len());
        }
    }
    if matches!(bytes.get(next), Some(b'"' | b'\'' | b'`')) {
        out.push_str(&line[pos..next]);
        return Some(sanitize_one(line, next, out));
    }
    out.push_str(&line[pos..end]);
    Some(end)
}

fn is_variable_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b == b'_' || b.is_ascii_alphanumeric())
}

fn sanitize_value(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() || is_readable(trimmed) {
        return value.to_string();
    }
    let leading = value.len() - value.trim_start().len();
    let trailing = value.len() - value.trim_end().len();
    let core_end = value.len() - trailing;
    let core = &value[leading..core_end];
    if let Some((reference, default)) = split_default(core) {
        return format!(
            "{}{reference}{}}}{}",
            &value[..leading],
            sanitize_value(default),
            &value[core_end..]
        );
    }
    if let Some((prefix, credential)) = split_scheme(core) {
        let credential = credential.trim();
        if is_readable(credential) {
            return value.to_string();
        }
        let mut out = String::with_capacity(value.len());
        out.push_str(&value[..leading]);
        out.push_str(prefix);
        out.push_str(&mask(credential));
        out.push_str(&value[core_end..]);
        return out;
    }
    let mut out = String::with_capacity(value.len());
    out.push_str(&value[..leading]);
    out.push_str(&mask(core));
    out.push_str(&value[core_end..]);
    out
}

fn split_scheme(value: &str) -> Option<(&str, &str)> {
    for scheme in SCHEMES {
        let Some(head) = value.get(..scheme.len()) else {
            continue;
        };
        if !head.eq_ignore_ascii_case(scheme) {
            continue;
        }
        let rest = &value[scheme.len()..];
        let ws = rest.len() - rest.trim_start_matches([' ', '\t']).len();
        if ws == 0 {
            continue;
        }
        return Some((&value[..scheme.len() + ws], &rest[ws..]));
    }
    None
}

fn is_readable(value: &str) -> bool {
    value.is_empty()
        || matches!(
            value.to_ascii_lowercase().as_str(),
            "true" | "false" | "null"
        )
        || is_number(value)
        || is_reference(value)
        || (value.starts_with('<') && value.ends_with('>') && value.len() >= 2)
        || is_mask_form(value)
}

fn is_number(value: &str) -> bool {
    let bytes = value.as_bytes();
    let mut i = 0;
    if i < bytes.len() && matches!(bytes[i], b'+' | b'-') {
        i += 1;
    }
    let digits_start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == digits_start {
        return false;
    }
    if i < bytes.len() && bytes[i] == b'.' {
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
    }
    if i < bytes.len() && matches!(bytes[i], b'e' | b'E') {
        i += 1;
        if i < bytes.len() && matches!(bytes[i], b'+' | b'-') {
            i += 1;
        }
        let exp_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == exp_start {
            return false;
        }
    }
    i == bytes.len()
}

/// `${NAME}`, `$NAME`, `${{ secrets.NAME }}` or `${process.env.NAME}`.
fn is_reference(value: &str) -> bool {
    let braced = value
        .strip_prefix("${{")
        .and_then(|v| v.strip_suffix("}}"))
        .or_else(|| value.strip_prefix("${").and_then(|v| v.strip_suffix('}')));
    if let Some(path) = braced {
        return path.split('.').all(|part| is_variable_name(part.trim()));
    }
    value.strip_prefix('$').is_some_and(|name| {
        is_variable_name(name) && !name.starts_with(|c: char| c.is_ascii_digit())
    })
}

/// Splits `${NAME:-default}` (also `-`, `:=` and `=`) into `${NAME:-` and
/// `default`: the default is a literal value.
fn split_default(value: &str) -> Option<(&str, &str)> {
    let inner = value.strip_prefix("${")?.strip_suffix('}')?;
    let name_len = inner
        .find(|c: char| c != '_' && !c.is_ascii_alphanumeric())
        .filter(|len| *len > 0)?;
    let rest = &inner[name_len..];
    let operator = [":-", ":=", "-", "="]
        .into_iter()
        .find(|operator| rest.starts_with(operator))?;
    Some(value[..value.len() - 1].split_at(2 + name_len + operator.len()))
}

fn is_mask_form(value: &str) -> bool {
    let Some(without_paren) = value.strip_suffix(')') else {
        return false;
    };
    let Some((prefix, digits)) = without_paren.rsplit_once('(') else {
        return false;
    };
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) && prefix.ends_with('…')
}

/// One sensitive value found by [`sensitive_values`], with the byte range it
/// occupies in the file and the text that replaces it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SensitiveValue {
    pub start: usize,
    pub end: usize,
    pub raw: String,
    pub masked: String,
}

#[derive(Debug, Clone)]
struct FoundValue {
    start: usize,
    end: usize,
    raw: String,
    masked: String,
}

/// Finds sensitive values that the per-line sanitiser cannot see: flags whose
/// value is the next item, keys whose value is on a later line, arrays or
/// lists under a sensitive key, and `name`/`key` + `value` pairs. The result
/// is ordered by position in `text`.
pub fn sensitive_values(text: &str) -> Vec<SensitiveValue> {
    let lines = file_lines(text);
    if lines.is_empty() {
        return Vec::new();
    }
    let depths = bracket_depths(text, &lines);
    let braces = brace_matches(text, &lines);
    let mut scanned_flows = BTreeMap::new();
    let mut found: Vec<FoundValue> = Vec::new();
    scan_flags(text, &lines, &depths, &mut found);
    scan_keys(text, &lines, &braces, &mut scanned_flows, &mut found);
    found.sort_by(|a, b| {
        a.start
            .cmp(&b.start)
            .then_with(|| b.end.cmp(&a.end))
            .then_with(|| a.raw.cmp(&b.raw))
    });
    found.dedup_by(|a, b| a.start == b.start && a.end == b.end && a.masked == b.masked);
    found
        .into_iter()
        .map(|v| SensitiveValue {
            start: v.start,
            end: v.end,
            raw: v.raw,
            masked: v.masked,
        })
        .collect()
}

#[derive(Clone, Copy)]
struct FileLine {
    start: usize,
    end: usize,
}

fn file_lines(text: &str) -> Vec<FileLine> {
    let bytes = text.as_bytes();
    let mut lines = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            let end = if i > start && bytes[i - 1] == b'\r' {
                i - 1
            } else {
                i
            };
            lines.push(FileLine { start, end });
            start = i + 1;
        }
        i += 1;
    }
    if start < bytes.len() {
        let end = if bytes[bytes.len() - 1] == b'\r' {
            bytes.len() - 1
        } else {
            bytes.len()
        };
        lines.push(FileLine { start, end });
    }
    lines
}

fn indent_of_str(s: &str) -> usize {
    s.bytes().take_while(|b| matches!(b, b' ' | b'\t')).count()
}

fn next_nonblank_line(text: &str, lines: &[FileLine], from: usize) -> Option<usize> {
    (from..lines.len()).find(|&i| {
        let line = lines[i];
        !text[line.start..line.end].trim().is_empty()
    })
}

fn quote_end_bounded(text: &str, pos: usize, quote: u8, limit: usize) -> Option<usize> {
    quote_end(&text[..limit], pos, quote)
}

fn trimmed_bounds(text: &str, start: usize, end: usize) -> (usize, usize) {
    let bytes = text.as_bytes();
    let mut s = start;
    while s < end && matches!(bytes[s], b' ' | b'\t') {
        s += 1;
    }
    let mut e = end;
    while e > s && matches!(bytes[e - 1], b' ' | b'\t') {
        e -= 1;
    }
    (s, e)
}

fn push_value(text: &str, start: usize, end: usize, found: &mut Vec<FoundValue>) {
    let (s, e) = trimmed_bounds(text, start, end);
    if s >= e {
        return;
    }
    let raw = &text[s..e];
    if raw.contains('\n') || raw.contains('\r') {
        return;
    }
    let masked = sanitize_value(raw);
    if masked != raw {
        found.push(FoundValue {
            start: s,
            end: e,
            raw: raw.to_string(),
            masked,
        });
    }
}

fn bracket_depths(text: &str, lines: &[FileLine]) -> Vec<i32> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(lines.len());
    let mut depth = 0i32;
    for line in lines {
        out.push(depth);
        let mut i = line.start;
        while i < line.end {
            let b = bytes[i];
            if is_quote(b) {
                if let Some(close) = quote_end_bounded(text, i, b, line.end) {
                    i = close + 1;
                    continue;
                }
                break;
            }
            if b == b'#' && (i == line.start || bytes[i - 1].is_ascii_whitespace()) {
                break;
            }
            match b {
                b'[' => depth += 1,
                b']' => depth = (depth - 1).max(0),
                _ => {}
            }
            i += 1;
        }
    }
    out
}

fn bracket_depth_at(text: &str, line: FileLine, token_start: usize, base: i32) -> i32 {
    let bytes = text.as_bytes();
    let mut depth = base;
    let mut i = line.start;
    while i < token_start && i < line.end {
        let b = bytes[i];
        if is_quote(b) {
            if let Some(close) = quote_end_bounded(text, i, b, line.end) {
                i = close + 1;
                continue;
            }
            break;
        }
        if b == b'#' && (i == line.start || bytes[i - 1].is_ascii_whitespace()) {
            break;
        }
        match b {
            b'[' => depth += 1,
            b']' => depth = (depth - 1).max(0),
            _ => {}
        }
        i += 1;
    }
    depth
}

struct Token {
    content_start: usize,
    content_end: usize,
    raw_start: usize,
    raw_end: usize,
    quoted: bool,
}

fn is_structural_delimiter(b: u8) -> bool {
    matches!(b, b',' | b'[' | b']' | b'{' | b'}' | b'(' | b')')
}

fn tokens_in(text: &str, start: usize, end: usize) -> Vec<Token> {
    let bytes = text.as_bytes();
    let mut tokens = Vec::new();
    let mut i = start;
    while i < end {
        let b = bytes[i];
        if b.is_ascii_whitespace() || is_structural_delimiter(b) {
            i += 1;
            continue;
        }
        if b == b'#' && (i == start || bytes[i - 1].is_ascii_whitespace()) {
            break;
        }
        if is_quote(b) {
            if let Some(close) = quote_end_bounded(text, i, b, end) {
                tokens.push(Token {
                    content_start: i + 1,
                    content_end: close,
                    raw_start: i,
                    raw_end: close + 1,
                    quoted: true,
                });
                i = close + 1;
            } else {
                i += 1;
            }
            continue;
        }
        let word_start = i;
        while i < end {
            let c = bytes[i];
            if c.is_ascii_whitespace() || is_structural_delimiter(c) {
                break;
            }
            i += 1;
        }
        if i > word_start {
            tokens.push(Token {
                content_start: word_start,
                content_end: i,
                raw_start: word_start,
                raw_end: i,
                quoted: false,
            });
        } else {
            i += 1;
        }
    }
    tokens
}

fn flags_gap_ok(text: &str, from: usize, to: usize) -> bool {
    from <= to
        && text
            .as_bytes()
            .get(from..to)
            .is_some_and(|bytes| bytes.iter().all(|b| b.is_ascii_whitespace() || *b == b','))
}

fn is_yaml_list_str(s: &str) -> bool {
    let t = s.trim_start();
    t == "-" || t.starts_with("- ") || t.starts_with("-\t")
}

fn yaml_list_content(text: &str, line: FileLine) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let s = &text[line.start..line.end];
    let indent = indent_of_str(s);
    let marker = line.start + indent;
    if bytes.get(marker) != Some(&b'-') {
        return None;
    }
    let mut start = marker + 1;
    while start < line.end && matches!(bytes[start], b' ' | b'\t') {
        start += 1;
    }
    if start >= line.end {
        return None;
    }
    if is_quote(bytes[start]) {
        let close = quote_end_bounded(text, start, bytes[start], line.end)?;
        return Some((start + 1, close));
    }
    let mut end = line.end;
    while end > start && matches!(bytes[end - 1], b' ' | b'\t') {
        end -= 1;
    }
    let mut k = start;
    while k < end {
        if bytes[k] == b'#' && (k == start || bytes[k - 1].is_ascii_whitespace()) {
            end = k;
            break;
        }
        k += 1;
    }
    while end > start && matches!(bytes[end - 1], b' ' | b'\t') {
        end -= 1;
    }
    (start < end).then_some((start, end))
}

fn is_flag_token(text: &str, tok: &Token) -> bool {
    let content = &text[tok.content_start..tok.content_end];
    content.starts_with('-') && !content.contains('=') && is_sensitive_key(content)
}

fn unquoted_value_end(text: &str, start: usize, limit: usize, flow: bool) -> usize {
    let bytes = text.as_bytes();
    let mut i = start;
    let mut nested = 0usize;
    while i < limit {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            break;
        }
        if b == b'#' && (i == start || matches!(bytes[i - 1], b' ' | b'\t')) {
            break;
        }
        if flow {
            match b {
                b'[' | b'{' => nested += 1,
                b']' | b'}' => {
                    if nested == 0 {
                        break;
                    }
                    nested -= 1;
                }
                b',' if nested == 0 => break,
                _ => {}
            }
        }
        i += 1;
    }
    i
}

struct FlagScan<'a> {
    text: &'a str,
    lines: &'a [FileLine],
    depths: &'a [i32],
    found: &'a mut Vec<FoundValue>,
}

impl<'a> FlagScan<'a> {
    fn scan_line(&mut self, idx: usize, line: FileLine) {
        let tokens = tokens_in(self.text, line.start, line.end);
        if tokens.is_empty() {
            return;
        }
        self.scan_level(idx, line, &tokens, &[], None, None, true, line.end, 0);
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_level(
        &mut self,
        idx: usize,
        line: FileLine,
        tokens: &[Token],
        fallback: &[Token],
        fallback_from: Option<usize>,
        depth_probe: Option<usize>,
        can_continue: bool,
        level_end: usize,
        nest: usize,
    ) {
        for (i, tok) in tokens.iter().enumerate() {
            let content = &self.text[tok.content_start..tok.content_end];
            if tok.quoted {
                let inner_tokens = tokens_in(self.text, tok.content_start, tok.content_end);
                let has_space = content.bytes().any(|b| b.is_ascii_whitespace());
                let nested = has_space
                    || inner_tokens.len() != 1
                    || inner_tokens.first().is_some_and(|t| t.quoted);
                if nested {
                    if nest >= MAX_NESTING {
                        push_value(self.text, tok.content_start, tok.content_end, self.found);
                    } else {
                        let inner_can_continue = can_continue
                            && i + 1 == tokens.len()
                            && self.rest_blank_after(tok.raw_end, level_end);
                        let next_fallback = &tokens[i + 1..];
                        self.scan_level(
                            idx,
                            line,
                            &inner_tokens,
                            next_fallback,
                            Some(tok.raw_end),
                            Some(depth_probe.unwrap_or(tok.raw_start)),
                            inner_can_continue,
                            tok.content_end,
                            nest + 1,
                        );
                    }
                    continue;
                }
            }
            if !is_flag_token(self.text, tok) {
                continue;
            }
            if let Some(next) = tokens.get(i + 1) {
                if flags_gap_ok(self.text, tok.raw_end, next.raw_start) {
                    let end = self.value_end(idx, line, next, level_end);
                    let val = &self.text[next.content_start..end];
                    if !val.trim_start().starts_with('-') {
                        push_value(self.text, next.content_start, end, self.found);
                    }
                }
                continue;
            }
            if let Some(from) = fallback_from
                && let Some(next) = fallback.first()
            {
                if flags_gap_ok(self.text, from, next.raw_start) {
                    let val = &self.text[next.content_start..next.content_end];
                    if !val.trim_start().starts_with('-') {
                        push_value(self.text, next.content_start, next.content_end, self.found);
                    }
                }
                continue;
            }
            if !can_continue || !self.rest_blank_after(tok.raw_end, level_end) {
                continue;
            }
            self.continue_next_line(idx, line, depth_probe.unwrap_or(tok.raw_start));
        }
    }

    fn value_end(&self, idx: usize, line: FileLine, next: &Token, level_end: usize) -> usize {
        if next.quoted {
            return next.content_end;
        }
        let flow = if level_end == line.end {
            let base = self.depths.get(idx).copied().unwrap_or(0);
            bracket_depth_at(self.text, line, next.content_start, base) > 0
                || flow_depth_before(self.text, line.start, next.content_start) > 0
        } else {
            false
        };
        unquoted_value_end(self.text, next.content_start, level_end, flow)
    }

    fn rest_blank_after(&self, from: usize, end: usize) -> bool {
        from <= end
            && self
                .text
                .as_bytes()
                .get(from..end)
                .is_some_and(|bytes| bytes.iter().all(|b| b.is_ascii_whitespace() || *b == b','))
    }

    fn continue_next_line(&mut self, idx: usize, line: FileLine, depth_probe: usize) {
        let Some(ni) = next_nonblank_line(self.text, self.lines, idx + 1) else {
            return;
        };
        let next_line = self.lines[ni];
        let next_str = &self.text[next_line.start..next_line.end];
        let next_trim = next_str.trim();
        let cur_str = &self.text[line.start..line.end];
        if is_yaml_list_str(next_trim)
            && is_yaml_list_str(cur_str)
            && indent_of_str(cur_str) == indent_of_str(next_str)
        {
            if let Some((cs, ce)) = yaml_list_content(self.text, next_line) {
                let val = &self.text[cs..ce];
                if !val.trim_start().starts_with('-') {
                    push_value(self.text, cs, ce, self.found);
                }
            }
            return;
        }
        let base = self.depths.get(idx).copied().unwrap_or(0);
        let depth = bracket_depth_at(self.text, line, depth_probe, base);
        if depth <= 0 {
            return;
        }
        let nstart = next_line.start + (next_str.len() - next_str.trim_start().len());
        if matches!(
            self.text.as_bytes().get(nstart),
            Some(b']' | b'}' | b'{' | b'[')
        ) {
            return;
        }
        let ntokens = tokens_in(self.text, next_line.start, next_line.end);
        if let Some(nt) = ntokens.first() {
            let end = if nt.quoted {
                nt.content_end
            } else {
                unquoted_value_end(self.text, nt.content_start, next_line.end, true)
            };
            let val = &self.text[nt.content_start..end];
            if !val.trim_start().starts_with('-') {
                push_value(self.text, nt.content_start, end, self.found);
            }
        }
    }
}

fn scan_flags(text: &str, lines: &[FileLine], depths: &[i32], found: &mut Vec<FoundValue>) {
    let mut scan = FlagScan {
        text,
        lines,
        depths,
        found,
    };
    for (idx, line) in lines.iter().enumerate() {
        scan.scan_line(idx, *line);
    }
}

#[derive(Clone, Copy)]
struct KeyOcc {
    token_start: usize,
    key_start: usize,
    key_end: usize,
    sep_end: usize,
}

fn colon_after(text: &str, from: usize, line_end: usize, quoted: bool) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut i = from;
    if i < line_end && bytes[i] == b'\\' && i + 1 < line_end && is_quote(bytes[i + 1]) {
        i += 2;
    }
    while i < line_end && matches!(bytes[i], b' ' | b'\t') {
        i += 1;
    }
    if i < line_end && bytes[i] == b':' {
        let next = bytes.get(i + 1).copied();
        if matches!(next, Some(b':' | b'=')) {
            return None;
        }
        if !quoted && next.is_some_and(|b| !b.is_ascii_whitespace()) {
            return None;
        }
        return Some(i + 1);
    }
    None
}

fn scan_line_keys(text: &str, line: FileLine) -> Vec<KeyOcc> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut pos = line.start;
    while pos < line.end {
        let b = bytes[pos];
        if is_quote(b) {
            let Some(close) = quote_end_bounded(text, pos, b, line.end) else {
                break;
            };
            let token_end = close + 1;
            if let Some(sep_end) = colon_after(text, token_end, line.end, true) {
                out.push(KeyOcc {
                    token_start: pos,
                    key_start: pos + 1,
                    key_end: close,
                    sep_end,
                });
                pos = sep_end;
            } else {
                pos = token_end;
            }
            continue;
        }
        if is_key_byte(b) {
            let start = pos;
            let mut end = pos;
            while end < line.end && is_key_byte(bytes[end]) {
                end += 1;
            }
            if let Some(sep_end) = colon_after(text, end, line.end, false) {
                out.push(KeyOcc {
                    token_start: start,
                    key_start: start,
                    key_end: end,
                    sep_end,
                });
                pos = sep_end;
            } else {
                pos = end;
            }
            continue;
        }
        let ch = text[pos..].chars().next().expect("char boundary");
        pos += ch.len_utf8();
    }
    out
}

struct Scalar {
    content_start: usize,
    content_end: usize,
    token_end: usize,
}

fn flow_depth_before(text: &str, line_start: usize, pos: usize) -> usize {
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    let mut i = line_start;
    while i < pos {
        let b = bytes[i];
        if is_quote(b) {
            if let Some(close) = quote_end_bounded(text, i, b, pos) {
                i = close + 1;
                continue;
            }
            break;
        }
        match b {
            b'{' | b'[' => depth += 1,
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
        i += 1;
    }
    depth
}

fn scalar_after(text: &str, from: usize, line: FileLine) -> Option<Scalar> {
    let bytes = text.as_bytes();
    let line_end = line.end;
    let mut i = from;
    while i < line_end && matches!(bytes[i], b' ' | b'\t') {
        i += 1;
    }
    if i >= line_end {
        return None;
    }
    if is_quote(bytes[i]) {
        let close = quote_end_bounded(text, i, bytes[i], line_end)?;
        return Some(Scalar {
            content_start: i + 1,
            content_end: close,
            token_end: close + 1,
        });
    }
    if matches!(bytes[i], b'{' | b'[') {
        return None;
    }
    let flow = flow_depth_before(text, line.start, i) > 0;
    let start = i;
    let mut brace = 0usize;
    while i < line_end {
        let b = bytes[i];
        if b == b'#' && (i == start || matches!(bytes[i - 1], b' ' | b'\t')) {
            break;
        }
        if flow {
            match b {
                b'{' | b'[' => brace += 1,
                b'}' | b']' => {
                    if brace == 0 {
                        break;
                    }
                    brace -= 1;
                }
                b',' if brace == 0 => break,
                _ => {}
            }
        }
        i += 1;
    }
    let mut end = i;
    while end > start && matches!(bytes[end - 1], b' ' | b'\t') {
        end -= 1;
    }
    (end > start).then_some(Scalar {
        content_start: start,
        content_end: end,
        token_end: end,
    })
}

fn quoted_scalar_at(text: &str, pos: usize, line_end: usize) -> Option<Scalar> {
    let quote = *text.as_bytes().get(pos)?;
    if !is_quote(quote) && quote != b'`' {
        return None;
    }
    let close = quote_end_bounded(text, pos, quote, line_end)?;
    Some(Scalar {
        content_start: pos + 1,
        content_end: close,
        token_end: close + 1,
    })
}

fn line_is_mapping_at(text: &str, start: usize, end: usize) -> bool {
    let keys = scan_line_keys(text, FileLine { start, end });
    keys.first().is_some_and(|k| k.token_start == start)
}

fn is_block_scalar_indicator(s: &str) -> bool {
    let mut chars = s.chars();
    if !matches!(chars.next(), Some('|' | '>')) {
        return false;
    }
    let rest: String = chars
        .take_while(|c| !c.is_whitespace() && *c != '#')
        .collect();
    rest.chars().all(|c| matches!(c, '-' | '+' | '0'..='9'))
}

fn mask_block_scalar(
    text: &str,
    lines: &[FileLine],
    key_line: usize,
    key_indent: usize,
    found: &mut Vec<FoundValue>,
) {
    let mut j = key_line + 1;
    while j < lines.len() {
        let line = lines[j];
        let s = &text[line.start..line.end];
        if s.trim().is_empty() {
            j += 1;
            continue;
        }
        if indent_of_str(s) <= key_indent {
            break;
        }
        let (ts, te) = trimmed_bounds(text, line.start, line.end);
        push_value(text, ts, te, found);
        j += 1;
    }
}

fn brace_matches(text: &str, lines: &[FileLine]) -> HashMap<usize, usize> {
    let bytes = text.as_bytes();
    let mut matches = HashMap::new();
    let mut stack = Vec::new();
    for line in lines {
        let mut i = line.start;
        while i < line.end {
            let b = bytes[i];
            if is_quote(b) {
                if let Some(close) = quote_end_bounded(text, i, b, line.end) {
                    i = close + 1;
                    continue;
                }
                break;
            }
            if b == b'#' && (i == line.start || bytes[i - 1].is_ascii_whitespace()) {
                break;
            }
            if b == b'{' {
                stack.push(i);
            } else if b == b'}'
                && let Some(open) = stack.pop()
            {
                matches.insert(open, i + 1);
            }
            i += 1;
        }
    }
    matches
}

fn skip_object(text: &str, open: usize, braces: &HashMap<usize, usize>) -> usize {
    braces.get(&open).copied().unwrap_or(text.len())
}

fn record_interval(scanned: &mut BTreeMap<usize, usize>, start: usize, end: usize) {
    if start >= end {
        return;
    }
    let mut s = start;
    let mut e = end;
    if let Some((&ps, &pe)) = scanned.range(..=s).next_back()
        && pe >= s
    {
        s = ps;
        e = e.max(pe);
        scanned.remove(&ps);
    }
    loop {
        let next = scanned.range(s..).next().map(|(&ns, &ne)| (ns, ne));
        match next {
            Some((ns, ne)) if ns <= e => {
                e = e.max(ne);
                scanned.remove(&ns);
            }
            _ => break,
        }
    }
    scanned.insert(s, e);
}

fn mask_flow_array(
    text: &str,
    open: usize,
    braces: &HashMap<usize, usize>,
    scanned: &mut BTreeMap<usize, usize>,
    found: &mut Vec<FoundValue>,
) {
    if scanned
        .range(..=open)
        .next_back()
        .is_some_and(|(_, &end)| open < end)
    {
        return;
    }
    let bytes = text.as_bytes();
    let mut i = open + 1;
    let mut depth = 1usize;
    let mut segment_start = i;
    while i < bytes.len() && depth > 0 {
        let b = bytes[i];
        if b.is_ascii_whitespace() || b == b',' {
            i += 1;
            continue;
        }
        if b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b']' {
            depth -= 1;
            i += 1;
            continue;
        }
        if b == b'[' {
            depth += 1;
            i += 1;
            continue;
        }
        if b == b'{' {
            record_interval(scanned, segment_start, i);
            i = skip_object(text, i, braces);
            segment_start = i;
            continue;
        }
        if is_quote(b) {
            let line_end = text[i..]
                .find('\n')
                .map_or(bytes.len(), |offset| i + offset);
            if let Some(close) = quote_end_bounded(text, i, b, line_end) {
                push_value(text, i + 1, close, found);
                i = close + 1;
            } else {
                break;
            }
            continue;
        }
        let start = i;
        while i < bytes.len() {
            let c = bytes[i];
            if c.is_ascii_whitespace()
                || matches!(
                    c,
                    b',' | b']' | b'[' | b'{' | b'}' | b'#' | b'"' | b'\'' | b'`'
                )
            {
                break;
            }
            i += 1;
        }
        if i > start {
            push_value(text, start, i, found);
        } else {
            i += 1;
        }
    }
    record_interval(scanned, segment_start, i.min(bytes.len()));
}

fn mask_yaml_list(
    text: &str,
    lines: &[FileLine],
    first: usize,
    braces: &HashMap<usize, usize>,
    scanned: &mut BTreeMap<usize, usize>,
    found: &mut Vec<FoundValue>,
) {
    let bytes = text.as_bytes();
    let first_line = lines[first];
    let list_indent = indent_of_str(&text[first_line.start..first_line.end]);
    let mut j = first;
    while j < lines.len() {
        let line = lines[j];
        let s = &text[line.start..line.end];
        if s.trim().is_empty() {
            j += 1;
            continue;
        }
        let ind = indent_of_str(s);
        if ind < list_indent {
            break;
        }
        let trimmed = s.trim_start();
        if ind == list_indent || is_yaml_list_str(trimmed) {
            if !is_yaml_list_str(trimmed) {
                break;
            }
            let marker = line.start + ind;
            let mut cs = marker + 1;
            while cs < line.end && matches!(bytes[cs], b' ' | b'\t') {
                cs += 1;
            }
            let mut ce = line.end;
            while ce > cs && matches!(bytes[ce - 1], b' ' | b'\t') {
                ce -= 1;
            }
            if cs >= ce {
                j += 1;
                continue;
            }
            if line_is_mapping_at(text, cs, ce) {
                j += 1;
                continue;
            }
            if is_block_scalar_indicator(&text[cs..ce]) {
                let mut k = j + 1;
                while k < lines.len() {
                    let block_line = lines[k];
                    let block_str = &text[block_line.start..block_line.end];
                    if block_str.trim().is_empty() {
                        k += 1;
                        continue;
                    }
                    if indent_of_str(block_str) <= ind {
                        break;
                    }
                    let (ts, te) = trimmed_bounds(text, block_line.start, block_line.end);
                    push_value(text, ts, te, found);
                    k += 1;
                }
                j += 1;
                continue;
            }
            if bytes[cs] == b'[' {
                mask_flow_array(text, cs, braces, scanned, found);
                j += 1;
                continue;
            }
            if is_quote(bytes[cs]) {
                if let Some(q) = quoted_scalar_at(text, cs, line.end) {
                    push_value(text, q.content_start, q.content_end, found);
                }
            } else {
                let mut e = ce;
                let mut k = cs;
                while k < e {
                    if bytes[k] == b'#' && (k == cs || bytes[k - 1].is_ascii_whitespace()) {
                        e = k;
                        break;
                    }
                    k += 1;
                }
                while e > cs && matches!(bytes[e - 1], b' ' | b'\t') {
                    e -= 1;
                }
                if e > cs {
                    push_value(text, cs, e, found);
                }
            }
        }
        j += 1;
    }
}

fn scan_keys(
    text: &str,
    lines: &[FileLine],
    braces: &HashMap<usize, usize>,
    scanned: &mut BTreeMap<usize, usize>,
    found: &mut Vec<FoundValue>,
) {
    for (idx, line) in lines.iter().enumerate() {
        let keys = scan_line_keys(text, *line);
        if keys.is_empty() {
            continue;
        }
        for occ in &keys {
            let key = &text[occ.key_start..occ.key_end];
            if !(key.eq_ignore_ascii_case("name") || key.eq_ignore_ascii_case("key")) {
                continue;
            }
            let Some(val) = scalar_after(text, occ.sep_end, *line) else {
                continue;
            };
            let name_val = &text[val.content_start..val.content_end];
            if !is_sensitive_key(name_val) {
                continue;
            }
            let target = keys
                .iter()
                .filter(|o| o.token_start >= val.token_end)
                .min_by_key(|o| o.token_start)
                .filter(|o| text[o.key_start..o.key_end].eq_ignore_ascii_case("value"))
                .map(|o| (*o, *line));
            let target = match target {
                Some(target) => Some(target),
                None => next_nonblank_line(text, lines, idx + 1).and_then(|ni| {
                    let next_line = lines[ni];
                    let next_keys = scan_line_keys(text, next_line);
                    next_keys
                        .first()
                        .copied()
                        .filter(|o| text[o.key_start..o.key_end].eq_ignore_ascii_case("value"))
                        .map(|o| (o, next_line))
                }),
            };
            if let Some((value_occ, value_line)) = target
                && let Some(value) = scalar_after(text, value_occ.sep_end, value_line)
            {
                push_value(text, value.content_start, value.content_end, found);
            }
        }
        for occ in &keys {
            let key = &text[occ.key_start..occ.key_end];
            if !is_sensitive_key(key) {
                continue;
            }
            let rest = &text[occ.sep_end..line.end];
            let rest_trim = rest.trim();
            if is_block_scalar_indicator(rest_trim) {
                mask_block_scalar(
                    text,
                    lines,
                    idx,
                    indent_of_str(&text[line.start..line.end]),
                    found,
                );
                continue;
            }
            if rest_trim.starts_with('[')
                && let Some(rel) = rest.find('[')
            {
                mask_flow_array(text, occ.sep_end + rel, braces, scanned, found);
                continue;
            }
            let rest_blank = rest.bytes().all(|b| b.is_ascii_whitespace());
            let yaml_empty = rest_trim.is_empty() || rest_trim.starts_with('#');
            if !rest_blank && !yaml_empty {
                continue;
            }
            let Some(ni) = next_nonblank_line(text, lines, idx + 1) else {
                continue;
            };
            let next_line = lines[ni];
            let next_str = &text[next_line.start..next_line.end];
            let next_trim = next_str.trim();
            let next_indent = indent_of_str(next_str);
            let key_indent = indent_of_str(&text[line.start..line.end]);
            if rest_blank && next_trim.starts_with(['"', '\'', '`']) {
                let nstart = next_line.start + (next_str.len() - next_str.trim_start().len());
                if let Some(q) = quoted_scalar_at(text, nstart, next_line.end) {
                    let after = q.token_end;
                    let mut after_skip = after;
                    while after_skip < next_line.end
                        && matches!(text.as_bytes()[after_skip], b' ' | b'\t')
                    {
                        after_skip += 1;
                    }
                    let is_key = after_skip < next_line.end
                        && matches!(text.as_bytes()[after_skip], b':' | b'=');
                    if !is_key {
                        push_value(text, q.content_start, q.content_end, found);
                    }
                }
                continue;
            }
            if next_trim.starts_with('[')
                && next_indent >= key_indent
                && let Some(rel) = next_str.find('[')
            {
                mask_flow_array(text, next_line.start + rel, braces, scanned, found);
                continue;
            }
            if is_yaml_list_str(next_trim) && next_indent >= key_indent {
                mask_yaml_list(text, lines, ni, braces, scanned, found);
                continue;
            }
            if next_indent > key_indent {
                let nstart = next_line.start + (next_str.len() - next_str.trim_start().len());
                let nend = next_line.end - (next_str.len() - next_str.trim_end().len());
                if nstart >= nend {
                    continue;
                }
                if text.as_bytes()[nstart] == b'{' || line_is_mapping_at(text, nstart, nend) {
                    continue;
                }
                if is_quote(text.as_bytes()[nstart]) {
                    if let Some(q) = quoted_scalar_at(text, nstart, next_line.end) {
                        push_value(text, q.content_start, q.content_end, found);
                    }
                } else {
                    push_value(text, nstart, nend, found);
                }
            }
        }
    }
}
