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
