//! Acceptance tests for M3.1: hidden Unicode and control characters are
//! escaped in snippet and evidence.

use zwei_code::rules::{Rule, load_rules};
use zwei_code::secrets::{Lang, escape_invisible, scan_text};
use zwei_core::Finding;
use zwei_core::fingerprint::{self, Matched, mask};

fn rules() -> Vec<Rule> {
    let path: std::path::PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "tests",
        "fixtures",
        "matcher_escape",
        "rules.toml",
    ]
    .iter()
    .collect();
    let text = std::fs::read_to_string(&path).expect("read rules");
    load_rules(&text, "matcher_escape/rules.toml").expect("rules load")
}

fn ch(cp: u32) -> char {
    char::from_u32(cp).expect("valid scalar")
}

fn scan(text: &str) -> Vec<Finding> {
    scan_text(&rules(), "a.txt", text, Lang::En)
}

fn marker(text: &str) -> Finding {
    scan(text)
        .into_iter()
        .find(|f| f.rule_id == "config.marker")
        .expect("marker finding")
}

fn is_hidden(c: char) -> bool {
    matches!(c as u32,
        0..=8 | 0xA..=0x1F | 0x7F | 0x80..=0x9F
        | 0x200B..=0x200F | 0x2060..=0x2064 | 0xFEFF
        | 0x61C | 0x202A..=0x202E | 0x2066..=0x2069
        | 0xE0000..=0xE007F)
}

fn snippet(f: &Finding) -> &[String] {
    &f.location.as_ref().expect("location").snippet
}

fn texts(f: &Finding) -> Vec<&String> {
    snippet(f).iter().chain(f.evidence.iter()).collect()
}

#[test]
fn each_group_is_escaped_in_snippet_and_evidence() {
    let cases = [
        (0x1B, r"\u{1B}"),
        (0x00, r"\u{0}"),
        (0x7F, r"\u{7F}"),
        (0x85, r"\u{85}"),
        (0x9F, r"\u{9F}"),
        (0x200B, r"\u{200B}"),
        (0xFEFF, r"\u{FEFF}"),
        (0x202E, r"\u{202E}"),
        (0x2066, r"\u{2066}"),
        (0x061C, r"\u{61C}"),
        (0xE0041, r"\u{E0041}"),
    ];
    for (cp, want) in cases {
        let f = marker(&format!("MARK a{}b\n", ch(cp)));
        assert!(!f.evidence.is_empty());
        for t in texts(&f) {
            assert!(!t.chars().any(is_hidden), "hidden char left in {t:?}");
        }
        assert!(
            snippet(&f).iter().any(|l| l.contains(want)),
            "{want} missing in snippet"
        );
        assert!(
            f.evidence.iter().any(|e| e.contains(want)),
            "{want} missing in evidence"
        );
    }
}

#[test]
fn ansi_escape_sequence_is_visible_text() {
    let f = marker(&format!("MARK {}[31mred\n", ch(0x1B)));
    assert!(f.evidence.iter().any(|e| e.contains(r"\u{1B}[31mred")));
}

#[test]
fn tab_and_plain_text_are_unchanged() {
    let f = marker("MARK\tcafé 日本 ok\n");
    assert_eq!(snippet(&f), ["MARK\tcafé 日本 ok"]);
    assert!(f.evidence.iter().any(|e| e == "MARK\tcafé 日本 ok"));
    assert_eq!(escape_invisible("a\tb é 日本"), "a\tb é 日本");
}

#[test]
fn escape_invisible_format_and_boundaries() {
    assert_eq!(escape_invisible("\u{202E}"), r"\u{202E}");
    assert_eq!(escape_invisible("\u{1B}"), r"\u{1B}");
    assert_eq!(escape_invisible("\u{9}"), "\u{9}");
    assert_eq!(
        escape_invisible("\u{A0}\u{200A}\u{2010}"),
        "\u{A0}\u{200A}\u{2010}"
    );
    assert_eq!(escape_invisible("\u{2065}"), "\u{2065}");
    assert_eq!(escape_invisible(&ch(0xE007F).to_string()), r"\u{E007F}");
    assert_eq!(
        escape_invisible(&ch(0xE0080).to_string()),
        ch(0xE0080).to_string()
    );
}

#[test]
fn secret_wrapped_in_hidden_characters_stays_masked() {
    let secret = "zwt_FAKEabcdef0123456789";
    let text = format!("x = \"{}{secret}{}\"\n", ch(0x202E), ch(0x200B));
    let findings = scan(&text);
    let f = findings
        .iter()
        .find(|f| f.rule_id == "secrets.fake_token")
        .expect("secret finding");
    let json = serde_json::to_string(f).unwrap();
    assert!(!json.contains(secret), "secret leaked: {json}");
    assert!(json.contains(&mask(secret)));
    assert!(
        snippet(f)
            .iter()
            .any(|l| l.contains(r"\u{202E}") && l.contains(r"\u{200B}"))
    );
    for t in texts(f) {
        assert!(!t.chars().any(is_hidden));
    }
}

#[test]
fn secret_in_plain_match_is_masked_next_to_hidden_character() {
    let secret = "zwt_FAKEabcdef0123456789";
    let findings = scan(&format!("MARK {}{secret}\n", ch(0x202E)));
    assert!(findings.len() >= 2);
    for f in &findings {
        let json = serde_json::to_string(f).unwrap();
        assert!(!json.contains(secret), "leak in {}: {json}", f.rule_id);
    }
}

#[test]
fn fingerprint_comes_from_the_original_text() {
    let original = format!("MARK a{}b", ch(0x202E));
    let f = marker(&format!("{original}\n"));
    assert_eq!(
        f.fingerprint,
        fingerprint::code("config.marker", "a.txt", Matched::Plain(&original))
    );
}

/// A secret that itself contains a hidden character is masked whole in every
/// Finding: masking runs on the raw text, escaping after it.
#[test]
fn secret_containing_a_hidden_character_stays_masked() {
    let secret = format!("zwz_FAKEabcdefg{}hijklmno", ch(0x200B));
    let findings = scan(&format!("MARK {secret}\n"));
    assert!(
        findings
            .iter()
            .any(|f| f.rule_id == "secrets.fake_zw_token")
    );
    assert!(findings.iter().any(|f| f.rule_id == "config.marker"));
    for f in &findings {
        for t in texts(f) {
            assert!(!t.contains("hijklmno"), "{} leaked: {t}", f.rule_id);
            assert!(!t.contains("FAKEabcdefg"), "{} leaked: {t}", f.rule_id);
        }
    }
}

#[test]
fn word_joiner_range_is_escaped() {
    for cp in 0x2060..=0x2064 {
        let text = format!("MARK a{}b\n", ch(cp));
        let f = marker(&text);
        let expected = format!(r"\u{{{cp:X}}}");
        for t in texts(&f) {
            assert!(!t.chars().any(|c| c as u32 == cp), "U+{cp:X} raw in {t}");
        }
        assert!(f.evidence.iter().any(|t| t.contains(&expected)), "{f:#?}");
    }
}
