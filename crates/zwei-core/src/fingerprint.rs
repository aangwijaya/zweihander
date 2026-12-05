//! Fingerprint: a stable identity for a Finding across scans.
//!
//! A Fingerprint is the lowercase hex SHA-256 of an unambiguous encoding:
//! the line `zwei-fp-v1\n` followed by every field as
//! `name:byte_len:value\n`. The first field is always `kind`
//! (`code`, `host` or `web`). See `docs/SPEC.md` (Fingerprint) and ADR 0009.
//!
//! Any change to how a Fingerprint is computed must bump
//! [`FINGERPRINT_VERSION`].

use sha2::{Digest, Sha256};

/// Version prefix of every Fingerprint encoding.
pub const FINGERPRINT_VERSION: &str = "zwei-fp-v1";

/// Secrets shorter than this many characters are masked without a prefix.
const MASK_PREFIX_MIN_LEN: usize = 12;
/// Number of leading characters kept by [`mask`].
const MASK_PREFIX_CHARS: usize = 4;
/// Below this many bits per character a secret is low-entropy.
const LOW_ENTROPY_BITS: f64 = 4.0;
/// Below this many characters a secret is low-entropy.
const LOW_ENTROPY_MIN_LEN: usize = 20;

/// Content matched by a Code Rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Matched<'a> {
    /// A secret value. Low-entropy secrets are fingerprinted by their mask.
    Secret(&'a str),
    /// Any other matched content; always fingerprinted as-is.
    Plain(&'a str),
}

/// Masks a secret: the first 4 characters, `…`, then the length in
/// characters, e.g. `ghp_…(40)`. Secrets shorter than 12 characters are
/// written as `…(n)` only.
pub fn mask(secret: &str) -> String {
    let len = secret.chars().count();
    if len < MASK_PREFIX_MIN_LEN {
        return format!("…({len})");
    }
    let prefix: String = secret.chars().take(MASK_PREFIX_CHARS).collect();
    format!("{prefix}…({len})")
}

/// Shannon entropy of `s` in bits per character. Empty string → 0.0.
pub fn shannon_entropy(s: &str) -> f64 {
    let mut counts: Vec<(char, usize)> = Vec::new();
    let mut total = 0usize;
    for c in s.chars() {
        total += 1;
        match counts.iter_mut().find(|(k, _)| *k == c) {
            Some((_, n)) => *n += 1,
            None => counts.push((c, 1)),
        }
    }
    if total == 0 {
        return 0.0;
    }
    let total = total as f64;
    let h: f64 = counts
        .iter()
        .map(|&(_, n)| {
            let p = n as f64 / total;
            -p * p.log2()
        })
        .sum();
    // Avoid returning -0.0 for single-symbol strings.
    h.max(0.0)
}

/// True when `s` has entropy below 4.0 bits per character or is shorter
/// than 20 characters.
pub fn is_low_entropy(s: &str) -> bool {
    s.chars().count() < LOW_ENTROPY_MIN_LEN || shannon_entropy(s) < LOW_ENTROPY_BITS
}

/// Fingerprint of a Code Finding: `rule_id` + file path + matched content.
///
/// The matched content is trimmed of surrounding whitespace. A low-entropy
/// [`Matched::Secret`] is replaced by its [`mask`] and stored under a
/// separate field name, so it never collides with a [`Matched::Plain`].
pub fn code(rule_id: &str, path: &str, matched: Matched<'_>) -> String {
    let (field, value) = match matched {
        Matched::Secret(s) => {
            let s = s.trim();
            if is_low_entropy(s) {
                ("matched_masked", mask(s))
            } else {
                ("matched", s.to_owned())
            }
        }
        Matched::Plain(s) => ("matched", s.trim().to_owned()),
    };
    digest(&[
        ("kind", "code"),
        ("rule_id", rule_id),
        ("path", path),
        (field, &value),
    ])
}

/// Fingerprint of a Host or Coding Agents Finding: `rule_id` + user (when
/// present) + config key or path.
pub fn host(rule_id: &str, user: Option<&str>, key_or_path: &str) -> String {
    match user {
        Some(user) => digest(&[
            ("kind", "host"),
            ("rule_id", rule_id),
            ("user", user),
            ("key", key_or_path),
        ]),
        None => digest(&[("kind", "host"), ("rule_id", rule_id), ("key", key_or_path)]),
    }
}

/// Fingerprint of a Web Finding: `rule_id` + host + URL path without query.
pub fn web(rule_id: &str, host: &str, url_path: &str) -> String {
    let path = url_path.split_once('?').map_or(url_path, |(p, _)| p);
    digest(&[
        ("kind", "web"),
        ("rule_id", rule_id),
        ("host", host),
        ("path", path),
    ])
}

/// Fingerprint from `rule_id` alone: the encoding has a single `rule_id`
/// field and no `kind`.
///
/// The Finding Builder falls back to this for a Finding without identity
/// data (a Code Finding without location and matched content, a Host or
/// Coding Agents Finding without a subject, or a Web Finding). As a result,
/// every such Finding from one Rule shares one Fingerprint.
pub fn rule(rule_id: &str) -> String {
    digest(&[("rule_id", rule_id)])
}

fn digest(fields: &[(&str, &str)]) -> String {
    let mut h = Sha256::new();
    h.update(FINGERPRINT_VERSION.as_bytes());
    h.update(b"\n");
    for (name, value) in fields {
        h.update(format!("{name}:{}:", value.len()).as_bytes());
        h.update(value.as_bytes());
        h.update(b"\n");
    }
    to_hex(&h.finalize())
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0f)] as char);
    }
    out
}
