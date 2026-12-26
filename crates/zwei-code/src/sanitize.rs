//! Sanitize: mask the value of a sensitive key on a line.
//!
//! Detection stays in the Rules; this catches any other Finding whose
//! snippet or plain evidence covers a value under a key such as `API_TOKEN`
//! or `POSTGRES_PASSWORD`, a password inside a URL or after a short flag of a
//! known command (`mysql -p…`), or the literal value of a session or token
//! cookie. Values that are already masked, references, placeholders, numbers,
//! booleans and null stay readable.

use std::sync::LazyLock;

use regex::Regex;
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
    "servicerole",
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

/// A byte range whose text is replaced by its mask.
pub(crate) type Span = (usize, usize);

/// Strings nested deeper than this are masked whole instead of scanned.
const MAX_NESTING: usize = 8;

/// Masks the value of every sensitive key in one line, leaving keys,
/// harmless values and surrounding text unchanged. Strings are scanned too, so
/// `"POSTGRES_PASSWORD=v"` and `"Authorization: Bearer v"` are covered.
pub fn sanitize_line(line: &str) -> String {
    let mut spans = Vec::new();
    line_spans(line, 0, 0, &mut spans);
    apply(line, spans)
}

/// `text[start..end]` with every secret in `secrets`, every range of `values`
/// (from [`separated_values`] on the same `text`) and every value under a
/// sensitive key on its own line replaced by its mask.
///
/// Each source only adds ranges and overlapping ranges are masked as one, so
/// none of them can make another miss a value.
pub(crate) fn masked_range(
    text: &str,
    start: usize,
    end: usize,
    secrets: &[&str],
    values: &[Span],
) -> String {
    let region = &text[start..end];
    let mut found: Vec<Span> = Vec::new();
    for secret in secrets.iter().filter(|s| !s.is_empty()) {
        found.extend(
            region
                .match_indices(secret)
                .map(|(at, _)| (at, at + secret.len())),
        );
    }
    let found = merge(found);

    // A secret can span lines, so secrets go first: a line is read the way
    // the report shows it.
    let mut line_text = String::with_capacity(region.len());
    let mut masks: Vec<Span> = Vec::with_capacity(found.len());
    let mut pos = 0;
    for &(s, e) in &found {
        line_text.push_str(&region[pos..s]);
        let at = line_text.len();
        line_text.push_str(&mask(&region[s..e]));
        masks.push((at, line_text.len()));
        pos = e;
    }
    line_text.push_str(&region[pos..]);

    // Where an offset in `region` lands in `line_text`. One inside a secret
    // moves to the start or the end of its mask.
    let locate = |at: usize, is_end: bool| {
        let next = found.partition_point(|&(_, e)| e <= at);
        match found.get(next) {
            Some(&(s, _)) if s < at => {
                if is_end {
                    masks[next].1
                } else {
                    masks[next].0
                }
            }
            _ if next == 0 => at,
            _ => masks[next - 1].1 + (at - found[next - 1].1),
        }
    };
    let first = values.partition_point(|&(_, e)| e <= start);
    let mut spans: Vec<Span> = values[first..]
        .iter()
        .take_while(|&&(s, _)| s < end)
        .map(|&(s, e)| {
            (
                locate(s.max(start) - start, false),
                locate(e.min(end) - start, true),
            )
        })
        .collect();
    let mut at = 0;
    for chunk in line_text.split_inclusive('\n') {
        let line = chunk.strip_suffix('\n').unwrap_or(chunk);
        line_spans(line.strip_suffix('\r').unwrap_or(line), at, 0, &mut spans);
        at += chunk.len();
    }
    apply(&line_text, spans)
}

/// Sorts `spans` and joins those that overlap.
fn merge(mut spans: Vec<Span>) -> Vec<Span> {
    spans.retain(|(s, e)| s < e);
    spans.sort_unstable();
    let mut out: Vec<Span> = Vec::with_capacity(spans.len());
    for (s, e) in spans {
        match out.last_mut() {
            Some(last) if s < last.1 => last.1 = last.1.max(e),
            _ => out.push((s, e)),
        }
    }
    out
}

fn apply(text: &str, spans: Vec<Span>) -> String {
    let mut out = String::with_capacity(text.len());
    let mut pos = 0;
    for (s, e) in merge(spans) {
        out.push_str(&text[pos..s]);
        if is_mask_form(&text[s..e]) {
            out.push_str(&text[s..e]);
        } else {
            out.push_str(&mask(&text[s..e]));
        }
        pos = e;
    }
    out.push_str(&text[pos..]);
    out
}

/// Adds the ranges to mask in `line`, which starts at `base`.
fn line_spans(line: &str, base: usize, depth: usize, spans: &mut Vec<Span>) {
    let bytes = line.as_bytes();
    if depth == 0 {
        url_spans(line, base, spans);
        command_spans(line, base, spans);
    }
    let mut pos = 0;
    while pos < bytes.len() {
        let byte = bytes[pos];
        // A key is a quoted string or a bare word, followed by a separator.
        let (key, key_end) = if is_quote(byte) {
            let Some(end) = quote_end(line, pos, byte) else {
                pos += 1;
                continue;
            };
            let key = &line[pos + 1..end];
            if depth < MAX_NESTING {
                line_spans(key, base + pos + 1, depth + 1, spans);
            } else {
                spans.push((base + pos + 1, base + end));
            }
            (key, end + 1)
        } else if is_key_byte(byte) {
            let end = word_end(bytes, pos, bytes.len());
            (&line[pos..end], end)
        } else {
            pos += 1;
            continue;
        };
        pos = key_end;
        if let Some(sep) = separator_after(line, key_end) {
            pos = sep.end;
            if is_sensitive_key(key) {
                pos = spans_after_separator(line, base, &sep, spans);
            }
        }
    }
}

/// A user name at least this long is taken for a token: `https://TOKEN@host`.
const URL_TOKEN_MIN_LEN: usize = 20;

/// Adds the password of every `scheme://user:password@host` in `line`, and a
/// user name that is long enough to be a token.
fn url_spans(line: &str, base: usize, spans: &mut Vec<Span>) {
    for (at, _) in line.match_indices("://") {
        let start = at + 3;
        let word = &line[start..];
        let word = &word[..word
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '`' | '<' | '>'))
            .unwrap_or(word.len())];
        let authority = word.find(['/', '?', '#']).unwrap_or(word.len());
        // A password may hold an unescaped `/`, `?` or `#`; `host:8080/@x` may
        // look the same but has a port there.
        let user_info = match (word[..authority].rfind('@'), word[..authority].find(':')) {
            (Some(end), _) => &word[..end],
            (None, Some(colon)) if !is_number(&word[colon + 1..authority]) => {
                match word.rfind('@') {
                    Some(end) => &word[..end],
                    None => continue,
                }
            }
            _ => continue,
        };
        let (user, password) = match user_info.split_once(':') {
            Some((user, password)) => (user, Some(password)),
            None => (user_info, None),
        };
        if user.len() >= URL_TOKEN_MIN_LEN {
            url_value_span(user, base + start, spans);
        }
        if let Some(password) = password {
            url_value_span(password, base + start + user.len() + 1, spans);
        }
    }
}

/// Password flags too short to name their value, each with the value in group 1.
static COMMAND_PASSWORDS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    const VALUE: &str = r#"('[^']*'|"[^"]*"|[^\s'"`|;&)]+)"#;
    [
        r"\b(?:mysql|mysqldump|mysqladmin|mysqlimport|mariadb|mariadb-dump)\s(?:[^|;&]*?\s)?-p",
        r"\bsshpass\s+-p\s*",
        r"\bredis-cli\s(?:[^|;&]*?\s)?-a\s*",
        r"\bmongo(?:sh|dump|restore|export|import)?\s(?:[^|;&]*?\s)?-p\s*",
        r#"\bcurl\s(?:[^|;&]*?\s)?(?:-u|--user)[\s=]*['"]?[^\s:'"`]+:"#,
    ]
    .iter()
    .map(|command| Regex::new(&format!("{command}{VALUE}")).expect("fixed pattern"))
    .collect()
});

/// Adds the password in commands such as `mysql -pVALUE` and `curl -u me:VALUE`.
fn command_spans(line: &str, base: usize, spans: &mut Vec<Span>) {
    if !line.contains(" -") {
        return;
    }
    for pattern in COMMAND_PASSWORDS.iter() {
        for found in pattern.captures_iter(line) {
            let Some(value) = found.get(1) else { continue };
            let text = value.as_str();
            let quotes = usize::from(text.starts_with(['\'', '"']));
            url_value_span(
                &text[quotes..text.len() - quotes],
                base + value.start() + quotes,
                spans,
            );
        }
    }
}

/// Calls that hold the value of a cookie, or the keys that sign it, as a string
/// literal. Group 1 is the literal, or the list of keys.
static COOKIE_VALUES: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    const LITERAL: &str = r#"("(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|`[^`$]*`)"#;
    const SENSITIVE: &str = r"(?i:token|jwt|session|sid|auth|[_-]at\b)";
    let quoted = format!(r#"["'][^"'\n]*{SENSITIVE}[^"'\n]*["']"#);
    let name = format!(r"(?:{quoted}|[\w.]*{SENSITIVE}[\w.]*)");
    [
        format!(
            r"(?:\.cookie|\bcookies(?:\(\))?\)?\.set|\.set_cookie)\(\s*(?:key\s*=\s*)?{name}\s*,\s*{LITERAL}"
        ),
        format!(r"\bsetCookie\(\s*(?:\w+\s*,\s*)?{quoted}\s*,\s*{LITERAL}"),
        format!(r"\bcookies(?:\(\))?\)?\.set\(\s*\{{[^{{}}]*?\bvalue\s*:\s*{LITERAL}"),
        format!(
            r"\.set_cookie\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*?\bvalue\s*=\s*{LITERAL}"
        ),
        r"\bcookieSession\(\s*\{[^{}]*?\bkeys\s*:\s*\[([^\]]*)\]".to_string(),
    ]
    .iter()
    .map(|call| Regex::new(call).expect("fixed pattern"))
    .collect()
});

static LITERALS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#""((?:[^"\\\n]|\\.)*)"|'((?:[^'\\\n]|\\.)*)'|`([^`]*)`"#).expect("fixed pattern")
});

/// Adds the literal values found by [`COOKIE_VALUES`], without their quotes.
fn cookie_spans(text: &str, spans: &mut Vec<Span>) {
    for call in COOKIE_VALUES.iter() {
        for found in call.captures_iter(text) {
            let Some(group) = found.get(1) else { continue };
            for literal in LITERALS.captures_iter(group.as_str()) {
                if let Some(value) = literal.iter().skip(1).flatten().next() {
                    let start = group.start() + value.start();
                    spans.push((start, start + value.len()));
                }
            }
        }
    }
}

/// Unlike under a key, digits are a value here. `{name}` is a Python f-string
/// or a URL template.
fn url_value_span(value: &str, start: usize, spans: &mut Vec<Span>) {
    let template = value
        .strip_prefix('{')
        .and_then(|v| v.strip_suffix('}'))
        .is_some_and(is_variable_name);
    if !template && (is_number(value) || !is_readable(value)) {
        spans.push((start, start + value.len()));
    }
}

/// End of the run of key characters at `pos`.
fn word_end(bytes: &[u8], mut pos: usize, limit: usize) -> usize {
    while pos < limit && is_key_byte(bytes[pos]) {
        pos += 1;
    }
    pos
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

/// Adds the ranges of the value after `sep` and returns the index after it.
fn spans_after_separator(line: &str, base: usize, sep: &Separator, spans: &mut Vec<Span>) -> usize {
    let bytes = line.as_bytes();
    let pos = skip_blanks(bytes, sep.end);
    match bytes.get(pos) {
        None => pos,
        Some(b'"' | b'\'' | b'`' | b'\\') => scalar_spans(line, base, pos, spans),
        Some(_) if sep.literal_only => pos,
        // The keys inside an object decide for themselves.
        Some(b'{') => pos,
        Some(b'[') => array_spans(line, base, pos, spans),
        Some(_) => scalar_spans(line, base, pos, spans),
    }
}

/// Every element of an array under a sensitive key is a value.
fn array_spans(line: &str, base: usize, mut pos: usize, spans: &mut Vec<Span>) -> usize {
    let bytes = line.as_bytes();
    let mut depth = 0usize;
    while pos < bytes.len() {
        match bytes[pos] {
            b'[' => depth += 1,
            b']' => depth -= 1,
            b' ' | b'\t' | b',' => {}
            b'{' => return pos,
            _ => {
                let next = scalar_spans(line, base, pos, spans);
                if next == pos {
                    return pos;
                }
                pos = next;
                continue;
            }
        }
        pos += 1;
        if depth == 0 {
            break;
        }
    }
    pos
}

/// Adds the ranges of one scalar starting at `pos` and returns the index
/// after it.
fn scalar_spans(line: &str, base: usize, pos: usize, spans: &mut Vec<Span>) -> usize {
    let bytes = line.as_bytes();
    match bytes[pos] {
        quote @ (b'"' | b'\'' | b'`') => {
            let end = quote_end(line, pos, quote);
            let content = &line[pos + 1..end.unwrap_or(line.len())];
            value_spans(content, base + pos + 1, spans);
            end.map_or(line.len(), |end| end + 1)
        }
        // `\"v\"`: a string in JSON embedded in a string.
        b'\\' if bytes.get(pos + 1).is_some_and(|b| is_quote(*b)) => {
            let start = pos + 2;
            let end = line[start..]
                .find(&line[pos..start])
                .map_or(line.len(), |at| start + at);
            value_spans(&line[start..end], base + start, spans);
            end
        }
        _ => {
            if let Some(end) = env_lookup(line, base, pos, spans) {
                return end;
            }
            let end = unquoted_end(line, pos);
            let value = line[pos..end].trim_end_matches([' ', '\t']);
            value_spans(value, base + pos, spans);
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

/// Skips an environment lookup such as `process.env.X`, `os.environ["X"]` or
/// `os.getenv("X", "default")`, masking a literal default (also after `||`,
/// `??` or `or`). `None` when there is no lookup at `pos`.
fn env_lookup(line: &str, base: usize, pos: usize, spans: &mut Vec<Span>) -> Option<usize> {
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
        return Some(scalar_spans(line, base, next, spans));
    }
    Some(end)
}

fn is_variable_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b == b'_' || b.is_ascii_alphanumeric())
}

/// Adds the ranges to mask in `value`, which starts at `base`. A readable
/// value, a scheme such as `Bearer` and a variable name add none.
fn value_spans(value: &str, base: usize, spans: &mut Vec<Span>) {
    let core = value.trim();
    if is_readable(core) {
        return;
    }
    let start = base + value.len() - value.trim_start().len();
    let end = start + core.len();
    if let Some((reference, default)) = split_default(core) {
        value_spans(default, start + reference.len(), spans);
    } else if let Some((prefix, credential)) = split_scheme(core) {
        if !is_readable(credential) {
            spans.push((start + prefix.len(), end));
        }
    } else {
        spans.push((start, end));
    }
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

/// A short prefix, then `…(N)`, as [`mask`] returns. A longer text that only
/// ends like a mask still shows a value.
fn is_mask_form(value: &str) -> bool {
    let Some((prefix, count)) = value.split_once('…') else {
        return false;
    };
    prefix.chars().count() <= 8
        && count
            .strip_prefix('(')
            .and_then(|count| count.strip_suffix(')'))
            .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
}

/// The values that [`sanitize_line`] cannot tie to their key, as sorted,
/// disjoint ranges of `text`: the word after a flag such as `--password`, a
/// value on a later line than its key, the items of an array or list under a
/// sensitive key, the `value` beside a sensitive `name` or `key`, and the
/// literal value of a session or token cookie.
///
/// Hiding a harmless value under a sensitive name is accepted; showing a
/// sensitive one is not.
pub(crate) fn separated_values(text: &str) -> Vec<Span> {
    let mut finder = Finder {
        text,
        bytes: text.as_bytes(),
        lines: source_lines(text),
        keys: Vec::new(),
        arrays: Vec::new(),
        spans: Vec::new(),
    };
    finder.flags();
    finder.collect_keys();
    finder.pairs();
    finder.sensitive_keys();
    finder.array_items();
    cookie_spans(text, &mut finder.spans);
    merge(finder.spans)
}

struct SourceLine {
    start: usize,
    /// End of the line without its line ending.
    end: usize,
    /// First byte after the indent and the `- ` markers.
    body: usize,
    /// End of the line without a trailing comment and the blanks before it.
    code_end: usize,
    /// Blanks before the first other character.
    indent: usize,
    /// Starts with a YAML `- ` marker.
    item: bool,
    /// The body starts with a key and a colon.
    mapping: bool,
}

impl SourceLine {
    /// Holds nothing but blanks and a comment.
    fn is_blank(&self) -> bool {
        !self.item && self.body >= self.code_end
    }

    fn body_column(&self) -> usize {
        self.body - self.start
    }
}

fn is_blank_byte(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t')
}

fn is_bracket(byte: u8) -> bool {
    matches!(byte, b'[' | b']' | b'{' | b'}')
}

/// A quote after a letter or digit is an apostrophe.
fn opens_string(bytes: &[u8], pos: usize) -> bool {
    is_quote(bytes[pos]) && (pos == 0 || !bytes[pos - 1].is_ascii_alphanumeric())
}

/// A quoted string: its content and the index after its closing quote.
struct Quoted {
    start: usize,
    end: usize,
    after: usize,
}

/// The string at `pos`, which may be quoted with `\"` in JSON embedded in a
/// string. `None` when it does not close before `limit`.
fn quoted_at(text: &str, pos: usize, limit: usize) -> Option<Quoted> {
    let bytes = &text.as_bytes()[..limit];
    match *bytes.get(pos)? {
        b'\\' if bytes.get(pos + 1).is_some_and(|b| is_quote(*b)) => {
            let start = pos + 2;
            let end = start + text[start..limit].find(&text[pos..start])?;
            Some(Quoted {
                start,
                end,
                after: end + 2,
            })
        }
        quote @ (b'"' | b'\'' | b'`') => {
            let end = quote_end(&text[..limit], pos, quote)?;
            Some(Quoted {
                start: pos + 1,
                end,
                after: end + 1,
            })
        }
        _ => None,
    }
}

fn source_lines(text: &str) -> Vec<SourceLine> {
    let mut lines = Vec::new();
    let mut start = 0;
    for chunk in text.split_inclusive('\n') {
        let line = chunk.strip_suffix('\n').unwrap_or(chunk);
        let end = start + line.strip_suffix('\r').unwrap_or(line).len();
        lines.push(source_line(text, start, end));
        start += chunk.len();
    }
    lines
}

fn source_line(text: &str, start: usize, end: usize) -> SourceLine {
    let bytes = &text.as_bytes()[..end];
    let first = skip_blanks(bytes, start);
    let mut body = first;
    while bytes.get(body) == Some(&b'-') && bytes.get(body + 1).is_none_or(|b| is_blank_byte(*b)) {
        body = skip_blanks(bytes, body + 1);
    }
    let code_end = code_end(text, start, end);
    let mapping = body < code_end
        && !is_bracket(bytes[body])
        && match quoted_at(text, body, code_end) {
            Some(string) => bytes.get(skip_blanks(bytes, string.after)) == Some(&b':'),
            None => {
                let code = &text[body..code_end];
                code.ends_with(':') || code.contains(": ") || code.contains(":\t")
            }
        };
    SourceLine {
        start,
        end,
        body,
        code_end,
        indent: first - start,
        item: body > first,
        mapping,
    }
}

/// Where the comment of the line `start..end` begins, or its end, without the
/// blanks before it. `#` and `//` start a comment only after a blank, and
/// `//` only before one unless the line starts with it.
fn code_end(text: &str, start: usize, end: usize) -> usize {
    let bytes = &text.as_bytes()[..end];
    let mut unclosed = None;
    let mut pos = start;
    while pos < end {
        let after_blank = pos == start || is_blank_byte(bytes[pos - 1]);
        if opens_string(bytes, pos) && unclosed != Some(bytes[pos]) {
            match quote_end(&text[..end], pos, bytes[pos]) {
                Some(close) => pos = close,
                None => unclosed = Some(bytes[pos]),
            }
        } else if after_blank
            && (bytes[pos] == b'#'
                || (bytes[pos..].starts_with(b"//")
                    && (bytes.get(pos + 2).is_none_or(|b| is_blank_byte(*b))
                        || bytes[start..pos].iter().all(|b| is_blank_byte(*b)))))
        {
            break;
        }
        pos += 1;
    }
    let mut code_end = pos.min(end);
    while code_end > start && is_blank_byte(bytes[code_end - 1]) {
        code_end -= 1;
    }
    code_end
}

/// A key and the separator after it.
struct Key {
    line: usize,
    /// Start of the key with its quote.
    token: usize,
    name: Span,
    separator_end: usize,
    /// End of the text the value can be in: the code of the line, or the
    /// string that holds the key.
    limit: usize,
    /// Followed by `:`, not by an assignment.
    colon: bool,
    /// Inside a string or a comment, where a value does not go on.
    nested: bool,
    /// Quoted, or at the start of the line or of an item. `token` in
    /// `if token:` is not a key.
    positioned: bool,
}

/// How many keys after a `name` are searched for its `value`.
const PAIR_KEYS: usize = 3;

/// The longest key name looked at in a `name` or `key`.
const NAME_MAX: usize = 200;

struct Finder<'a> {
    text: &'a str,
    bytes: &'a [u8],
    lines: Vec<SourceLine>,
    keys: Vec<Key>,
    /// Index of every `[` whose items are values.
    arrays: Vec<usize>,
    spans: Vec<Span>,
}

impl Finder<'_> {
    fn push(&mut self, start: usize, end: usize) {
        if start < end {
            value_spans(&self.text[start..end], start, &mut self.spans);
        }
    }

    /// The next line after `line` that holds more than a comment.
    fn next_code_line(&self, line: usize) -> Option<usize> {
        (line + 1..self.lines.len()).find(|&i| !self.lines[i].is_blank())
    }

    // Flag, then value.

    fn flags(&mut self) {
        for i in 0..self.lines.len() {
            let SourceLine {
                start,
                end,
                code_end,
                ..
            } = self.lines[i];
            self.flags_in(i, start, code_end, true);
            // A command in a comment shows its values too.
            self.flags_in(i, code_end, end, false);
        }
    }

    fn flags_in(&mut self, line: usize, start: usize, end: usize, goes_on: bool) {
        let mut pos = start;
        let mut unclosed = None;
        // Index of the closing quote of the string `pos` is in.
        let mut string_end: Option<usize> = None;
        while pos < end {
            if string_end.is_some_and(|close| pos >= close) {
                if string_end == Some(pos) {
                    pos += 1;
                }
                string_end = None;
                continue;
            }
            let byte = self.bytes[pos];
            if string_end.is_none() && opens_string(self.bytes, pos) && unclosed != Some(byte) {
                string_end = quote_end(&self.text[..end], pos, byte);
                if string_end.is_none() {
                    unclosed = Some(byte);
                }
                pos += 1;
            } else if is_key_byte(byte) {
                let limit = string_end.unwrap_or(end);
                let word = word_end(self.bytes, pos, limit);
                let is_flag = byte == b'-'
                    && self.bytes.get(word) != Some(&b'=')
                    && is_sensitive_key(&self.text[pos..word]);
                pos = if is_flag {
                    self.flag_value(line, (pos, word), string_end, end, goes_on)
                } else {
                    word
                };
            } else {
                pos += 1;
            }
        }
    }

    /// Adds the value of `flag` and returns the index to go on from.
    fn flag_value(
        &mut self,
        line: usize,
        flag: Span,
        string_end: Option<usize>,
        end: usize,
        goes_on: bool,
    ) -> usize {
        let bytes = self.bytes;
        let mut limit = string_end.unwrap_or(end);
        let mut pos = flag.1;
        // The closing quote of the flag itself.
        if pos < limit && bytes[pos] == b'\\' && bytes.get(pos + 1).is_some_and(|b| is_quote(*b)) {
            pos += 2;
        } else if pos < limit && is_quote(bytes[pos]) {
            pos += 1;
        }
        loop {
            while pos < limit && (is_blank_byte(bytes[pos]) || bytes[pos] == b',') {
                pos += 1;
            }
            if pos < limit || limit == end {
                break;
            }
            pos = limit + 1;
            limit = end;
        }
        if pos >= end || &self.text[pos..end] == "\\" {
            if goes_on {
                self.flag_value_on_next_line(line, flag.0);
            }
            return end;
        }
        if pos == flag.1 || self.starts_flag(pos) || b"[]{})|&;<>".contains(&bytes[pos]) {
            return pos;
        }
        self.word(pos, limit)
    }

    fn starts_flag(&self, pos: usize) -> bool {
        let rest = &self.bytes[pos..];
        matches!(
            rest,
            [b'-', ..] | [b'"' | b'\'' | b'`', b'-', ..] | [b'\\', b'"' | b'\'', b'-', ..]
        )
    }

    fn flag_value_on_next_line(&mut self, line: usize, flag: usize) {
        let Some(next) = self.next_code_line(line) else {
            return;
        };
        let (this, that) = (&self.lines[line], &self.lines[next]);
        let (body, code_end) = (that.body, that.code_end);
        if body >= code_end
            || that.mapping
            || self.starts_flag(body)
            || is_bracket(self.bytes[body])
        {
            return;
        }
        if that.item {
            // The flag has to be the whole item, not the end of a sentence.
            let whole = flag == this.body || flag == this.body + 1;
            if this.item && this.indent == that.indent && whole {
                let column = that.indent;
                self.node(next, body, column, true);
            }
        } else if !this.item || that.indent > this.indent {
            self.word(body, code_end);
        }
    }

    /// Adds the shell word or string at `pos` and returns the index after it.
    fn word(&mut self, pos: usize, limit: usize) -> usize {
        let bytes = &self.bytes[..limit];
        if let Some(string) = quoted_at(self.text, pos, limit)
            && bytes
                .get(string.after)
                .is_none_or(|b| b.is_ascii_whitespace() || b",;)]}\"'`\\".contains(b))
        {
            self.push(string.start, string.end);
            return string.after;
        }
        let mut unclosed = None;
        let mut parens = 0usize;
        let mut end = pos;
        while end < limit {
            match bytes[end] {
                b'\\' => end += 1,
                b'(' => parens += 1,
                b')' => parens = parens.saturating_sub(1),
                b' ' | b'\t' if parens == 0 && unclosed != Some(pos) => break,
                quote @ (b'"' | b'\'' | b'`') if unclosed.is_none() => {
                    match quote_end(&self.text[..limit], end, quote) {
                        Some(close) => end = close,
                        // An unclosed string at the start runs to the end.
                        None => unclosed = Some(end),
                    }
                }
                _ => {}
            }
            end += 1;
        }
        end = end.min(limit);
        while !self.text.is_char_boundary(end) {
            end += 1;
        }
        // Closing quotes and brackets around the word are not part of it.
        let mut value_end = end;
        for _ in 0..MAX_NESTING {
            let value = &bytes[pos..value_end];
            let count = |byte: u8| value.iter().filter(|b| **b == byte).count();
            let extra = match value.last() {
                Some(b',' | b';') => true,
                Some(b'\\') => value_end < end,
                Some(b']') => count(b'[') < count(b']'),
                Some(b'}') => count(b'{') < count(b'}'),
                Some(b')') => count(b'(') < count(b')'),
                Some(quote) if is_quote(*quote) => count(*quote) % 2 == 1,
                _ => false,
            };
            if !extra {
                break;
            }
            value_end -= 1;
        }
        self.push(pos, value_end);
        end
    }

    // Keys.

    fn collect_keys(&mut self) {
        for i in 0..self.lines.len() {
            let SourceLine {
                body,
                end,
                code_end,
                ..
            } = self.lines[i];
            self.keys_in(i, body, code_end, 0);
            self.keys_in(i, code_end, end, 1);
        }
    }

    fn keys_in(&mut self, line: usize, start: usize, limit: usize, depth: usize) {
        let mut unclosed = None;
        let mut pos = start;
        while pos < limit {
            let byte = self.bytes[pos];
            let escaped = byte == b'\\'
                && self.bytes[..limit]
                    .get(pos + 1)
                    .is_some_and(|b| is_quote(*b));
            let quoted = (escaped || opens_string(self.bytes, pos)) && unclosed != Some(byte);
            let (name, after) = if quoted {
                let Some(string) = quoted_at(self.text, pos, limit) else {
                    unclosed = Some(byte);
                    pos += 1;
                    continue;
                };
                ((string.start, string.end), string.after)
            } else if is_key_byte(byte) {
                let end = word_end(self.bytes, pos, limit);
                ((pos, end), end)
            } else {
                pos += 1;
                continue;
            };
            let separator = separator_after(&self.text[..limit], after).filter(|sep| {
                let colon = self.bytes[sep.end - 1] == b':';
                // `user:secret` is a value, not a key.
                !sep.literal_only
                    && (quoted
                        || !colon
                        || self.bytes[..limit]
                            .get(sep.end)
                            .is_none_or(|b| b.is_ascii_whitespace() || b"\"'`\\[{".contains(b)))
            });
            if let Some(sep) = separator {
                let before = self.bytes[start..pos].iter().rfind(|b| !is_blank_byte(**b));
                self.keys.push(Key {
                    line,
                    token: pos,
                    name,
                    separator_end: sep.end,
                    limit,
                    colon: self.bytes[sep.end - 1] == b':',
                    nested: depth > 0,
                    positioned: quoted || before.is_none_or(|b| b"{[(,".contains(b)),
                });
                pos = sep.end;
            } else {
                if quoted && depth < MAX_NESTING {
                    self.keys_in(line, name.0, name.1, depth + 1);
                }
                pos = after;
            }
        }
    }

    fn name_is(&self, key: &Key, names: &[&str]) -> bool {
        let name = &self.text[key.name.0..key.name.1];
        names.iter().any(|n| name.eq_ignore_ascii_case(n))
    }

    /// Starts the body of its line, as in block style YAML.
    fn at_body(&self, key: &Key) -> bool {
        !key.nested && key.token == self.lines[key.line].body
    }

    /// The column that a value on a later line has to be right of.
    fn column(&self, key: &Key) -> usize {
        let line = &self.lines[key.line];
        if self.at_body(key) {
            line.body_column()
        } else {
            line.indent
        }
    }

    // Name and value pairs.

    fn pairs(&mut self) {
        let keys = std::mem::take(&mut self.keys);
        // Values already added; a key inside one is part of it.
        let mut done = 0;
        for (i, key) in keys.iter().enumerate() {
            if key.token < done || !self.name_is(key, &["name", "key"]) || !self.names_secret(key) {
                continue;
            }
            let before = i
                .checked_sub(1)
                .map(|at| &keys[at])
                .filter(|other| self.name_is(other, &["value"]) && self.same_object(other, key));
            let after = keys[i + 1..]
                .iter()
                .take(PAIR_KEYS)
                .take_while(|other| !self.name_is(other, &["name", "key"]))
                .find(|other| self.name_is(other, &["value"]));
            if let Some(value) = before.or(after) {
                done = done.max(self.pair_value(value));
            }
        }
        self.keys = keys;
    }

    /// The value of `key` is itself a sensitive name.
    fn names_secret(&self, key: &Key) -> bool {
        let mut limit = key.limit.min(key.separator_end + NAME_MAX);
        while !self.text.is_char_boundary(limit) {
            limit -= 1;
        }
        let pos = skip_blanks(&self.bytes[..limit], key.separator_end);
        let (start, end) = match quoted_at(self.text, pos, limit) {
            Some(string) => (string.start, string.end),
            None => (pos, unquoted_end(&self.text[..limit], pos)),
        };
        is_sensitive_key(&self.text[start..end])
    }

    /// `value` comes right before `name` in the same object.
    fn same_object(&self, value: &Key, name: &Key) -> bool {
        if self.at_body(value) && self.at_body(name) {
            return !self.lines[name.line].item && self.column(value) == self.column(name);
        }
        let gap = &self.bytes[value.separator_end..name.token];
        value.line == name.line && !gap.contains(&b'}')
    }

    /// Adds the value of a `value` key and returns the index after it.
    fn pair_value(&mut self, key: &Key) -> usize {
        let limit = key.limit;
        let pos = skip_blanks(&self.bytes[..limit], key.separator_end);
        if pos >= limit {
            if key.colon && !key.nested {
                self.value_on_next_line(key.line, self.column(key));
            }
            return pos;
        }
        if let Some(end) = env_lookup(&self.text[..limit], 0, pos, &mut self.spans) {
            return end;
        }
        if self.at_body(key) {
            self.node(key.line, pos, self.column(key), true);
            return limit;
        }
        if let Some(string) = quoted_at(self.text, pos, limit) {
            self.push(string.start, string.end);
            return string.after;
        }
        let end = unquoted_end(&self.text[..limit], pos);
        self.push(pos, end);
        end
    }

    // Values under a sensitive key.

    fn sensitive_keys(&mut self) {
        let keys = std::mem::take(&mut self.keys);
        for key in &keys {
            if key.nested
                || !key.positioned
                || !is_sensitive_key(&self.text[key.name.0..key.name.1])
            {
                continue;
            }
            let column = self.column(key);
            let pos = skip_blanks(&self.bytes[..key.limit], key.separator_end);
            if pos >= key.limit {
                // An empty `API_TOKEN=` has no value.
                if key.colon {
                    self.value_on_next_line(key.line, column);
                }
            } else if self.at_body(key) && key.colon {
                self.node(key.line, pos, column, false);
            } else if self.bytes[pos] == b'[' {
                self.arrays.push(pos);
            }
        }
        self.keys = keys;
    }

    /// The value of a key at `column` that has nothing after its colon.
    fn value_on_next_line(&mut self, line: usize, column: usize) {
        let Some(next) = self.next_code_line(line) else {
            return;
        };
        let that = &self.lines[next];
        if that.item {
            if that.indent >= column {
                self.list(next);
            }
        } else if !that.mapping
            && (that.indent > column || b"\"'`[".contains(&self.bytes[that.body]))
        {
            self.node(next, that.body, column, true);
        }
    }

    /// Adds the value at `pos`, whose parent is at `column`. `same_line` is
    /// false when [`sanitize_line`] covers the text on this line.
    fn node(&mut self, line: usize, pos: usize, column: usize, same_line: bool) {
        let end = self.lines[line].code_end;
        let bytes = &self.bytes[..end];
        let mut pos = pos;
        // YAML anchors and tags come before the value.
        while matches!(bytes.get(pos), Some(b'&' | b'!')) {
            let Some(blank) = bytes[pos..].iter().position(|b| is_blank_byte(*b)) else {
                break;
            };
            pos = skip_blanks(bytes, pos + blank);
        }
        let Some(&first) = bytes.get(pos) else {
            return;
        };
        if first == b'{' {
            return;
        }
        if first == b'[' {
            self.arrays.push(pos);
        } else if is_block_indicator(&bytes[pos..]) {
            self.block_scalar(line, column);
        } else if let Some(string) = quoted_at(self.text, pos, end) {
            if same_line {
                self.push(string.start, string.end);
            }
        } else if is_quote(first) || first == b'`' {
            self.open_string(line, pos, column);
        } else {
            if same_line {
                self.push(pos, end);
            }
            // A line of code that opens a block is not a scalar.
            if !b",;:([{".contains(&bytes[end - 1]) {
                self.plain_lines(line, column);
            }
        }
    }

    /// Every line of a `|` or `>` scalar is value, `#` included.
    fn block_scalar(&mut self, line: usize, column: usize) {
        for i in line + 1..self.lines.len() {
            let SourceLine {
                start, end, indent, ..
            } = self.lines[i];
            if start + indent >= end {
                continue;
            }
            if indent <= column {
                break;
            }
            self.push(start + indent, end);
        }
    }

    /// The further lines of an unquoted YAML scalar.
    fn plain_lines(&mut self, line: usize, column: usize) {
        for i in line + 1..self.lines.len() {
            let that = &self.lines[i];
            if that.is_blank() {
                continue;
            }
            if that.indent <= column || that.mapping {
                break;
            }
            self.push(that.start + that.indent, that.code_end);
        }
    }

    /// A string that closes on a later line.
    fn open_string(&mut self, line: usize, pos: usize, column: usize) {
        let quote = self.bytes[pos];
        self.push(pos + 1, self.lines[line].end);
        for i in line + 1..self.lines.len() {
            let SourceLine {
                start, end, indent, ..
            } = self.lines[i];
            let from = start + indent;
            if from >= end {
                continue;
            }
            // Only a template string may go left of its key.
            if quote != b'`' && indent <= column {
                break;
            }
            let close = self.bytes[from..end].iter().position(|b| *b == quote);
            self.push(from, close.map_or(end, |at| from + at));
            if close.is_some() {
                break;
            }
        }
    }

    /// Every item of the YAML list that starts at `first` is a value, except
    /// a mapping, whose keys decide for themselves.
    fn list(&mut self, first: usize) {
        let list_indent = self.lines[first].indent;
        let mut mapping_column = None;
        for i in first..self.lines.len() {
            let line = &self.lines[i];
            if line.is_blank() {
                continue;
            }
            if line.indent < list_indent || (line.indent == list_indent && !line.item) {
                break;
            }
            if mapping_column.is_some_and(|column| line.indent >= column) {
                continue;
            }
            mapping_column = line.mapping.then(|| line.body_column());
            if !line.mapping && line.body < line.code_end {
                self.node(i, line.body, line.indent, true);
            }
        }
    }

    /// Items of the arrays in `arrays`, over several lines.
    fn array_items(&mut self) {
        let mut arrays = std::mem::take(&mut self.arrays);
        arrays.sort_unstable();
        // Open brackets, and whether the items in them are values.
        let mut open: Vec<(u8, bool)> = Vec::new();
        for i in 0..self.lines.len() {
            let line = &self.lines[i];
            let (mut pos, end) = (line.start, line.code_end);
            // An array has no keys: the one before this line never closed.
            if line.mapping && open.last().is_some_and(|(bracket, _)| *bracket == b'[') {
                open.clear();
            }
            while pos < end {
                if open.is_empty() {
                    let next = arrays.partition_point(|at| *at < pos);
                    match arrays.get(next) {
                        Some(&at) if at < end => pos = at,
                        _ => break,
                    }
                }
                let sensitive = open.last().is_some_and(|(_, sensitive)| *sensitive);
                let byte = self.bytes[pos];
                match byte {
                    b'[' => open.push((byte, sensitive || arrays.binary_search(&pos).is_ok())),
                    b'{' => open.push((byte, false)),
                    b']' | b'}' => {
                        let bracket = if byte == b']' { b'[' } else { b'{' };
                        if open.last().is_some_and(|(b, _)| *b == bracket) {
                            open.pop();
                        }
                    }
                    b' ' | b'\t' | b',' => {}
                    _ => {
                        pos = self.array_item(pos, end, sensitive);
                        continue;
                    }
                }
                pos += 1;
            }
        }
    }

    /// Adds the item at `pos` if it is a value and returns the index after
    /// it.
    fn array_item(&mut self, pos: usize, end: usize, sensitive: bool) -> usize {
        if let Some(string) = quoted_at(self.text, pos, end) {
            if sensitive {
                self.push(string.start, string.end);
            }
            return string.after;
        }
        if sensitive && let Some(after) = env_lookup(&self.text[..end], 0, pos, &mut self.spans) {
            return after;
        }
        let first = self.bytes[pos];
        let item_end = if is_quote(first) || first == b'`' {
            end
        } else {
            self.bytes[pos..end]
                .iter()
                .position(|b| *b == b',' || is_bracket(*b))
                .map_or(end, |at| pos + at)
        };
        if sensitive {
            self.push(pos, item_end);
        }
        item_end
    }
}

/// `|` or `>`, with an optional indent and `-` or `+`.
fn is_block_indicator(code: &[u8]) -> bool {
    matches!(code.first(), Some(b'|' | b'>'))
        && code[1..]
            .iter()
            .all(|b| matches!(b, b'-' | b'+' | b'0'..=b'9'))
}
