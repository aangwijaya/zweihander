//! Acceptance tests for Fingerprint `zwei-fp-v1` and secret masking (M1.3).

use zwei_core::fingerprint::{
    self, FINGERPRINT_VERSION, Matched, is_low_entropy, mask, shannon_entropy,
};

/// High-entropy fake token: 40 chars, entropy ≥ 4.0.
/// Literals are split with `concat!` so no line in this file is secret-shaped.
const STRONG: &str = concat!("ghp", "_EXAMPLE0a1B2c3D4e5F6g7H8i9J0kLmNoPqR");
/// Another high-entropy fake token (the "rotated" one), same prefix and length.
const STRONG_ROTATED: &str = concat!("ghp", "_EXAMPLEzY9x8W7v6U5t4S3r2Q1p0OnMlKjIh");
/// Low-entropy fake password (length < 20).
const WEAK: &str = "FAKEpass1234";
/// Another weak secret with the same first 4 chars and the same length.
const WEAK_SAME_SHAPE: &str = "FAKEword9876";

fn is_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

// ---------------------------------------------------------------------------
// AC 1: frozen test vectors.
//
// These hex values are FROZEN. Changing any of them means the Fingerprint
// computation changed, which requires bumping FINGERPRINT_VERSION
// (zwei-fp-v1 → zwei-fp-v2) and new vectors — never just editing these.
// Encoding: SHA-256 of "zwei-fp-v1\n" then each field as
// "name:byte_len:value\n".
// ---------------------------------------------------------------------------

#[test]
fn version_is_v1() {
    assert_eq!(FINGERPRINT_VERSION, "zwei-fp-v1");
}

#[test]
fn frozen_vector_code_strong_secret() {
    assert!(!is_low_entropy(STRONG));
    assert_eq!(
        fingerprint::code(
            "secrets.github-pat",
            "src/config.ts",
            Matched::Secret(STRONG)
        ),
        concat!(
            "ed6beeb8ee57ae77",
            "5ce75523a8931b1d",
            "db112e4372bee34d",
            "6fc0f771ff3eaa6a"
        )
    );
}

#[test]
fn frozen_vector_code_weak_secret() {
    assert!(is_low_entropy(WEAK));
    assert_eq!(
        fingerprint::code("secrets.db-url-password", ".env", Matched::Secret(WEAK)),
        concat!(
            "39736791edb25c01",
            "3c62dd251cc47d8d",
            "889351b226b699de",
            "fd9b5df77c96aa99"
        )
    );
}

#[test]
fn frozen_vector_host() {
    assert_eq!(
        fingerprint::host("host.ssh.password-auth", None, "/etc/ssh/sshd_config"),
        concat!(
            "fe33cab8ea798f26",
            "05e491f7862054d8",
            "f3ef0f91b17aef95",
            "25291c22968dd555"
        )
    );
    assert_eq!(
        fingerprint::host("coding-agents.sandbox", Some("alice"), "sandbox_mode"),
        concat!(
            "8edd43ac54b1f657",
            "75cf8569dc57c952",
            "2330860092303d30",
            "f9befe8f5e12d048"
        )
    );
}

#[test]
fn frozen_vector_web() {
    assert_eq!(
        fingerprint::web("web.headers.hsts", "staging.example.test", "/login"),
        concat!(
            "2e666ffbe5f0b7e1",
            "63a24c726770b417",
            "2ca4b774065a8bcd",
            "f6c8fdec5dfd1ce5"
        )
    );
}

// ---------------------------------------------------------------------------
// M1.5b: frozen test vectors for `rule` (Finding without identity data).
//
// These hex values are FROZEN. Changing any of them means the Fingerprint
// computation changed, which requires bumping FINGERPRINT_VERSION
// (zwei-fp-v1 → zwei-fp-v2) and new vectors — never just editing these.
// Encoding: SHA-256 of "zwei-fp-v1\n" then a single field
// "rule_id:byte_len:value\n", with no `kind` field.
// ---------------------------------------------------------------------------

#[test]
fn frozen_vector_rule() {
    assert_eq!(
        fingerprint::rule("ssh.permit_root_login"),
        concat!(
            "fe2607bcf6189c82",
            "dc736d1830a5d034",
            "9f137259b67c366b",
            "14903697fc82182b"
        )
    );
    assert_eq!(
        fingerprint::rule("secrets.github_pat"),
        concat!(
            "06df49ab019c7f33",
            "64c8d366c24432f2",
            "14e5aa231411f9cb",
            "8bfdbf3df467ef4b"
        )
    );
}

#[test]
fn rule_differs_from_other_kinds_with_empty_fields() {
    let x = "ssh.permit_root_login";
    let r = fingerprint::rule(x);
    assert!(is_hex64(&r));
    assert_ne!(r, fingerprint::host(x, None, ""));
    assert_ne!(r, fingerprint::code(x, "", Matched::Plain("")));
    assert_ne!(r, fingerprint::web(x, "", ""));
}

// ---------------------------------------------------------------------------
// AC 2: stability and separation.
// ---------------------------------------------------------------------------

#[test]
fn output_is_lowercase_hex_64() {
    assert!(is_hex64(&fingerprint::code("r", "p", Matched::Plain("x"))));
    assert!(is_hex64(&fingerprint::host("r", Some("u"), "k")));
    assert!(is_hex64(&fingerprint::web("r", "h", "/")));
}

#[test]
fn same_input_same_output() {
    let a = fingerprint::code("r", "src/a.ts", Matched::Secret(STRONG));
    let b = fingerprint::code("r", "src/a.ts", Matched::Secret(STRONG));
    assert_eq!(a, b);
    assert_eq!(
        fingerprint::host("r", Some("bob"), "/etc/x"),
        fingerprint::host("r", Some("bob"), "/etc/x")
    );
    assert_eq!(
        fingerprint::web("r", "h", "/a"),
        fingerprint::web("r", "h", "/a")
    );
}

#[test]
fn different_path_different_output() {
    let a = fingerprint::code("r", "src/a.ts", Matched::Secret(STRONG));
    let b = fingerprint::code("r", "src/b.ts", Matched::Secret(STRONG));
    assert_ne!(a, b);
    assert_ne!(
        fingerprint::web("r", "h", "/a"),
        fingerprint::web("r", "h", "/b")
    );
}

#[test]
fn different_rule_different_output() {
    assert_ne!(
        fingerprint::code("r1", "p", Matched::Plain("x")),
        fingerprint::code("r2", "p", Matched::Plain("x"))
    );
}

#[test]
fn rotated_strong_secret_differs() {
    assert!(!is_low_entropy(STRONG_ROTATED));
    assert_ne!(
        fingerprint::code("r", "p", Matched::Secret(STRONG)),
        fingerprint::code("r", "p", Matched::Secret(STRONG_ROTATED))
    );
}

#[test]
fn weak_secrets_with_same_prefix_and_length_collide() {
    assert!(is_low_entropy(WEAK_SAME_SHAPE));
    assert_eq!(
        fingerprint::code("r", "p", Matched::Secret(WEAK)),
        fingerprint::code("r", "p", Matched::Secret(WEAK_SAME_SHAPE))
    );
}

#[test]
fn weak_secret_differs_from_plain_of_same_string() {
    assert_ne!(
        fingerprint::code("r", "p", Matched::Secret(WEAK)),
        fingerprint::code("r", "p", Matched::Plain(WEAK))
    );
    // Even a Plain string equal to the mask must not collide.
    let masked = mask(WEAK);
    assert_ne!(
        fingerprint::code("r", "p", Matched::Secret(WEAK)),
        fingerprint::code("r", "p", Matched::Plain(&masked))
    );
}

#[test]
fn plain_low_entropy_is_not_masked() {
    // Two Plain strings with the same shape must stay distinct.
    assert_ne!(
        fingerprint::code("r", "p", Matched::Plain(WEAK)),
        fingerprint::code("r", "p", Matched::Plain(WEAK_SAME_SHAPE))
    );
}

#[test]
fn kinds_are_separated() {
    // Same strings in different kinds must not collide.
    assert_ne!(
        fingerprint::host("r", None, "a"),
        fingerprint::web("r", "a", "")
    );
    assert_ne!(
        fingerprint::host("r", Some(""), "k"),
        fingerprint::host("r", None, "k")
    );
}

#[test]
fn field_boundaries_are_unambiguous() {
    assert_ne!(
        fingerprint::web("r", "ab", "/c"),
        fingerprint::web("r", "a", "b/c")
    );
    assert_ne!(
        fingerprint::host("r", Some("a:1"), "b"),
        fingerprint::host("r", Some("a"), "1:b")
    );
}

// ---------------------------------------------------------------------------
// AC 3: normalisation.
// ---------------------------------------------------------------------------

#[test]
fn surrounding_whitespace_in_match_is_ignored() {
    let base = fingerprint::code("r", "p", Matched::Secret(STRONG));
    let padded = format!("  {STRONG} \t\n");
    assert_eq!(base, fingerprint::code("r", "p", Matched::Secret(&padded)));

    let weak = fingerprint::code("r", "p", Matched::Secret(WEAK));
    let weak_padded = format!("{WEAK}   ");
    assert_eq!(
        weak,
        fingerprint::code("r", "p", Matched::Secret(&weak_padded))
    );

    assert_eq!(
        fingerprint::code("r", "p", Matched::Plain("x = 1")),
        fingerprint::code("r", "p", Matched::Plain("x = 1  "))
    );
}

#[test]
fn web_query_is_ignored() {
    let base = fingerprint::web("r", "staging.example.test", "/login");
    assert_eq!(
        base,
        fingerprint::web("r", "staging.example.test", "/login?next=/admin&x=1")
    );
    assert_eq!(
        base,
        fingerprint::web("r", "staging.example.test", "/login?")
    );
}

// ---------------------------------------------------------------------------
// AC 4: masking.
// ---------------------------------------------------------------------------

#[test]
fn mask_github_token() {
    let token = format!("ghp_{}", "A".repeat(36));
    assert_eq!(token.chars().count(), 40);
    assert_eq!(mask(&token), "ghp_…(40)");
}

#[test]
fn mask_never_leaks_past_fourth_char() {
    for s in [
        STRONG,
        STRONG_ROTATED,
        WEAK,
        "abcdefghijkl",
        "0123456789abcdefXYZ",
    ] {
        let m = mask(s);
        let tail: String = s.chars().skip(4).collect();
        let body = m.split('…').next().unwrap();
        assert!(body.chars().count() <= 4, "{m}");
        assert!(s.starts_with(body), "{m}");
        // No 2+ char run of the tail appears in the mask.
        let tail_chars: Vec<char> = tail.chars().collect();
        for w in tail_chars.windows(2) {
            let pair: String = w.iter().collect();
            if !pair.chars().all(|c| c.is_ascii_digit()) {
                assert!(!m.contains(&pair), "mask {m} leaks {pair}");
            }
        }
    }
}

#[test]
fn mask_short_secret_has_no_prefix() {
    assert_eq!(mask("hunter2"), "…(7)");
    assert_eq!(mask("FAKEpass123"), "…(11)");
    assert_eq!(mask(""), "…(0)");
    assert_eq!(mask("FAKEpass1234"), "FAKE…(12)");
}

#[test]
fn mask_counts_characters_not_bytes() {
    // 12 multi-byte characters.
    let s = "ééééFAKEéééé";
    assert_eq!(s.chars().count(), 12);
    assert_eq!(mask(s), "éééé…(12)");
    let short = "ééééé";
    assert_eq!(mask(short), "…(5)");
}

// ---------------------------------------------------------------------------
// AC 5: entropy.
// ---------------------------------------------------------------------------

#[test]
fn entropy_values() {
    assert_eq!(shannon_entropy("aaaa"), 0.0);
    assert_eq!(shannon_entropy("abcd"), 2.0);
    assert_eq!(shannon_entropy(""), 0.0);
    assert_eq!(shannon_entropy("aabb"), 1.0);
}

#[test]
fn low_entropy_thresholds() {
    // Long but repetitive.
    assert!(is_low_entropy(&"ab".repeat(20)));
    // High entropy but short (16 distinct chars = 4.0 bits, length 16 < 20).
    assert!(is_low_entropy("0123456789abcdef"));
    // 20 distinct chars: log2(20) ≈ 4.32, length 20.
    assert!(!is_low_entropy("0123456789abcdefghij"));
    // Exactly 4.0 bits at length ≥ 20 is not low (threshold is strict <).
    assert!(!is_low_entropy(&"0123456789abcdef".repeat(2)));
}
