//! Sanitize: mask the value of a sensitive key on a line.
//!
//! Detection stays in the Rules; this catches any other Finding whose
//! snippet or plain evidence covers a value under a key such as `API_TOKEN`
//! or `POSTGRES_PASSWORD`. Values that are already masked, references,
//! placeholders, numbers, booleans and null stay readable.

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

/// Masks the value of every sensitive key in one line, leaving keys,
/// harmless values and surrounding text unchanged.
pub fn sanitize_line(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut pos = 0;
    while pos < bytes.len() {
        let byte = bytes[pos];
        if byte == b'"' || byte == b'\'' {
            if let Some(key_end) = quote_end(line, pos, byte) {
                let key = &line[pos + 1..key_end];
                if let Some(sep) = separator_after(line, key_end + 1) {
                    let sep_end = sep + 1;
                    out.push_str(&line[pos..sep_end]);
                    if is_sensitive_key(key) {
                        pos = sanitize_after_separator(line, sep_end, &mut out);
                    } else {
                        pos = sep_end;
                    }
                    continue;
                }
                out.push_str(&line[pos..=key_end]);
                pos = key_end + 1;
                continue;
            }
            out.push(byte as char);
            pos += 1;
            continue;
        }
        if is_key_byte(byte) {
            let mut end = pos;
            while end < bytes.len() && is_key_byte(bytes[end]) {
                end += 1;
            }
            let key = &line[pos..end];
            if let Some(sep) = separator_after(line, end) {
                let sep_end = sep + 1;
                out.push_str(&line[pos..sep_end]);
                if is_sensitive_key(key) {
                    pos = sanitize_after_separator(line, sep_end, &mut out);
                } else {
                    pos = sep_end;
                }
            } else {
                out.push_str(&line[pos..end]);
                pos = end;
            }
            continue;
        }
        let ch = line[pos..].chars().next().expect("char boundary");
        out.push(ch);
        pos += ch.len_utf8();
    }
    out
}

fn is_key_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')
}

/// Index of the closing `quote` for the string starting at `start`, honoring
/// backslash escapes.
fn quote_end(line: &str, start: usize, quote: u8) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut i = start + 1;
    while i < bytes.len() {
        let byte = bytes[i];
        if byte == b'\\' {
            i += 1;
            if i < bytes.len() {
                let ch = line[i..].chars().next().expect("char boundary");
                i += ch.len_utf8();
            }
            continue;
        }
        if byte == quote {
            return Some(i);
        }
        let ch = line[i..].chars().next().expect("char boundary");
        i += ch.len_utf8();
    }
    None
}

/// Index of the `:` or `=` after a key, skipping spaces and tabs.
fn separator_after(line: &str, from: usize) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut i = from;
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
        i += 1;
    }
    matches!(bytes.get(i), Some(b':' | b'=')).then_some(i)
}

fn sanitize_after_separator(line: &str, from: usize, out: &mut String) -> usize {
    let bytes = line.as_bytes();
    let mut pos = from;
    while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t') {
        pos += 1;
    }
    out.push_str(&line[from..pos]);
    if pos >= bytes.len() {
        return pos;
    }
    match bytes[pos] {
        b'"' | b'\'' => {
            let quote = bytes[pos];
            if let Some(end) = quote_end(line, pos, quote) {
                let new_value = sanitize_value(&line[pos + 1..end]);
                out.push(quote as char);
                out.push_str(&new_value);
                out.push(quote as char);
                end + 1
            } else {
                let new_value = sanitize_value(&line[pos + 1..]);
                out.push(quote as char);
                out.push_str(&new_value);
                bytes.len()
            }
        }
        b'{' | b'[' => {
            out.push(bytes[pos] as char);
            pos + 1
        }
        _ => {
            let start = pos;
            let mut end = pos;
            let mut brace_depth = 0usize;
            while end < bytes.len() {
                let byte = bytes[end];
                if brace_depth == 0
                    && (matches!(byte, b',' | b']' | b';')
                        || (byte == b'#'
                            && (end == start || matches!(bytes[end - 1], b' ' | b'\t'))))
                {
                    break;
                }
                if byte == b'{' {
                    brace_depth += 1;
                } else if byte == b'}' {
                    if brace_depth == 0 {
                        break;
                    }
                    brace_depth -= 1;
                }
                let ch = line[end..].chars().next().expect("char boundary");
                end += ch.len_utf8();
            }
            let mut value_end = end;
            while value_end > start && matches!(bytes[value_end - 1], b' ' | b'\t') {
                value_end -= 1;
            }
            out.push_str(&sanitize_value(&line[start..value_end]));
            out.push_str(&line[value_end..end]);
            end
        }
    }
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

fn is_reference(value: &str) -> bool {
    if value.starts_with("${") {
        return value.ends_with('}') && braces_balanced(value);
    }
    if let Some(rest) = value.strip_prefix('$') {
        let mut chars = rest.chars();
        return chars
            .next()
            .is_some_and(|c| c == '_' || c.is_ascii_alphabetic())
            && chars.all(|c| c == '_' || c.is_ascii_alphanumeric());
    }
    false
}

fn braces_balanced(value: &str) -> bool {
    let mut depth = 0i32;
    for c in value.chars() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            _ => {}
        }
    }
    depth == 0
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
