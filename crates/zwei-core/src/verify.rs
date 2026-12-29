//! The proof that a user controls a web Target: one line in
//! `/.well-known/zwei-verify.txt`, made from a secret that stays on the user's
//! computer. See "Area Web" in `docs/SPEC.md`.

use sha2::{Digest, Sha256};

/// Where the line is published on the Target.
pub const VERIFY_PATH: &str = "/.well-known/zwei-verify.txt";

/// Length of the secret of one origin.
pub const SECRET_BYTES: usize = 32;

/// The line for [`VERIFY_PATH`]: `zwei-verify-v1=` and the hex SHA-256 of the
/// secret followed by the origin, such as `https://example.com`.
///
/// The line is public. It does not reveal the secret, so copying it from a site
/// does not allow anyone to scan that site. The secret has a fixed length, so
/// no two pairs of secret and origin are hashed as the same bytes.
pub fn verify_line(secret: &[u8; SECRET_BYTES], origin: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(secret);
    hash.update(origin.as_bytes());
    format!("zwei-verify-v1={}", to_hex(&hash.finalize()))
}

/// Lowercase hex.
pub fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}
