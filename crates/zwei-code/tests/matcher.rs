//! Acceptance tests for M2.3: Rule matcher and secret masking.

use std::path::PathBuf;

use zwei_code::rules::{Rule, load_rules};
use zwei_code::secrets::{Lang, scan_text};
use zwei_core::fingerprint::{self, Matched, mask};
use zwei_core::{Area, Category, Confidence, Finding, Status};

fn fixture(name: &str) -> String {
    let path: PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "tests",
        "fixtures",
        "matcher",
        name,
    ]
    .iter()
    .collect();
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn rules() -> Vec<Rule> {
    load_rules(&fixture("rules.toml"), "matcher/rules.toml").expect("matcher rules load")
}

/// Scans fixture `name` as if it lived at `rel_path`.
fn scan_as(name: &str, rel_path: &str, lang: Lang) -> Vec<Finding> {
    scan_text(&rules(), rel_path, &fixture(name), lang)
}

fn scan(name: &str) -> Vec<Finding> {
    scan_as(name, name, Lang::En)
}

fn of_rule<'a>(findings: &'a [Finding], rule_id: &str) -> Vec<&'a Finding> {
    findings.iter().filter(|f| f.rule_id == rule_id).collect()
}

/// The secret never appears in full anywhere in the Finding's JSON, and its
/// mask does.
fn assert_masked(finding: &Finding, secret: &str) {
    let json = serde_json::to_string(finding).expect("serialize Finding");
    assert!(
        !json.contains(secret),
        "full secret leaked in {}: {json}",
        finding.rule_id
    );
    assert!(
        json.contains(&mask(secret)),
        "mask `{}` missing in {}: {json}",
        mask(secret),
        finding.rule_id
    );
}

/// Exactly one Finding of `rule_id` whose matched secret is `secret`.
fn expect_secret<'a>(
    findings: &'a [Finding],
    rule_id: &str,
    rel_path: &str,
    secret: &str,
) -> &'a Finding {
    let hits = of_rule(findings, rule_id);
    assert_eq!(hits.len(), 1, "{rule_id}: {findings:#?}");
    let f = hits[0];
    assert_eq!(
        f.fingerprint,
        fingerprint::code(rule_id, rel_path, Matched::Secret(secret)),
        "{rule_id}: secret is not `{}`",
        mask(secret)
    );
    assert_masked(f, secret);
    f
}

#[test]
fn one_secret_gives_one_finding_with_location_and_fingerprint() {
    let secret = "zwt_FAKE7hQ2xR9mK4vB1nZ3";
    let findings = scan("basic.txt");
    assert_eq!(findings.len(), 1, "{findings:#?}");
    let f = expect_secret(&findings, "secrets.fake_token", "basic.txt", secret);

    assert_eq!(f.status, Status::Fail);
    assert_eq!(f.area, Area::Code);
    assert_eq!(f.category, Category::Secrets);
    assert_eq!(f.confidence, Confidence::High);
    assert!(f.assumptions.is_empty());
    assert_eq!(f.title, "Hardcoded fake token");
    assert_eq!(f.description, "The token grants API access.");
    assert_eq!(f.remediation, "Move the token to a secret manager.");
    assert_eq!(f.cwe, vec!["CWE-798"]);
    assert_eq!(f.owasp, vec!["A07:2021"]);
    assert_eq!(
        f.cvss.as_deref(),
        Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N")
    );

    let loc = f.location.as_ref().expect("location");
    assert_eq!(loc.file, "basic.txt");
    assert_eq!(loc.line, 3);
    assert_eq!(loc.column, 10);
    let masked = mask(secret);
    assert_eq!(
        loc.snippet,
        vec![
            "# config".to_string(),
            "name: demo".to_string(),
            format!("api_key: {masked}"),
            "other: 1".to_string(),
        ]
    );
    assert_eq!(f.evidence, vec![format!("basic.txt:3 {masked}")]);
}

#[test]
fn secret_twice_in_snippet_window_is_masked_everywhere() {
    let secret = "zwt_FAKE9pL3wQ8eR2tY6uI1";
    let findings = scan("twice.txt");
    let hits = of_rule(&findings, "secrets.fake_token");
    assert_eq!(hits.len(), 2, "{findings:#?}");
    for f in &hits {
        assert_masked(f, secret);
        let snippet = &f.location.as_ref().expect("location").snippet;
        let masked_lines = snippet.iter().filter(|l| l.contains(&mask(secret))).count();
        assert_eq!(masked_lines, 2, "{snippet:#?}");
    }
    let lines: Vec<u32> = hits
        .iter()
        .map(|f| f.location.as_ref().expect("location").line)
        .collect();
    assert_eq!(lines, vec![3, 4]);
}

#[test]
fn every_finding_from_every_input_is_masked() {
    let cases = [
        ("basic.txt", "zwt_FAKE7hQ2xR9mK4vB1nZ3"),
        ("twice.txt", "zwt_FAKE9pL3wQ8eR2tY6uI1"),
        ("keyword_present.txt", "Q7W2E9FAKE3R8T1Y"),
        ("secret_group.txt", "FAKEgroupvalue99"),
        ("first_group.txt", "FAKEabcdef123456"),
        ("whole_match.txt", "wm_FAKEwhole1234567"),
        ("assumed.txt", "asm_FAKEassume123456"),
    ];
    for (name, secret) in cases {
        let findings = scan(name);
        assert!(!findings.is_empty(), "{name}: no Finding");
        for f in &findings {
            assert_masked(f, secret);
        }
    }
    let env = scan_as("env.txt", "prod.env", Lang::En);
    assert!(!env.is_empty());
    for f in &env {
        assert_masked(f, "envkey_FAKEenv123456789");
    }
}

#[test]
fn keywords_prefilter_is_case_insensitive() {
    assert!(of_rule(&scan("keyword_missing.txt"), "secrets.fake_keyword").is_empty());
    let findings = scan("keyword_present.txt");
    let f = expect_secret(
        &findings,
        "secrets.fake_keyword",
        "keyword_present.txt",
        "Q7W2E9FAKE3R8T1Y",
    );
    assert_eq!(f.location.as_ref().expect("location").line, 2);
}

#[test]
fn entropy_drops_low_entropy_secrets() {
    assert!(of_rule(&scan("low_entropy.txt"), "secrets.fake_token").is_empty());
    // High-entropy secret of the same Rule is kept.
    assert_eq!(of_rule(&scan("basic.txt"), "secrets.fake_token").len(), 1);
}

#[test]
fn allow_drops_matching_secrets() {
    assert!(of_rule(&scan("allowed.txt"), "secrets.fake_token").is_empty());
    assert_eq!(of_rule(&scan("basic.txt"), "secrets.fake_token").len(), 1);
}

#[test]
fn not_pattern_within_twenty_lines_drops_the_finding() {
    for name in ["not_pattern_inside.txt", "not_pattern_before.txt"] {
        assert!(
            of_rule(&scan(name), "config.fake_debug").is_empty(),
            "{name}: guard within ±20 lines must drop the Finding"
        );
    }
    let findings = scan("not_pattern_outside.txt");
    let hits = of_rule(&findings, "config.fake_debug");
    assert_eq!(hits.len(), 1, "guard 21 lines away must not drop it");
    let f = hits[0];
    assert_eq!(f.category, Category::Config);
    assert_eq!(f.confidence, Confidence::Medium);
    assert_eq!(f.evidence, vec!["FAKE_DEBUG = true".to_string()]);
    assert_eq!(
        f.fingerprint,
        fingerprint::code(
            "config.fake_debug",
            "not_pattern_outside.txt",
            Matched::Plain("FAKE_DEBUG = true")
        )
    );
    let loc = f.location.as_ref().expect("location");
    assert_eq!((loc.line, loc.column), (1, 1));
    assert_eq!(
        loc.snippet,
        vec!["FAKE_DEBUG = true", "filler 1", "filler 2"]
    );
}

#[test]
fn files_glob_limits_the_rule_to_matching_paths() {
    assert!(
        of_rule(
            &scan_as("env.txt", "src/main.rs", Lang::En),
            "secrets.fake_env"
        )
        .is_empty()
    );
    let findings = scan_as("env.txt", "deploy/prod.env", Lang::En);
    let f = expect_secret(
        &findings,
        "secrets.fake_env",
        "deploy/prod.env",
        "envkey_FAKEenv123456789",
    );
    assert_eq!(
        f.location.as_ref().expect("location").file,
        "deploy/prod.env"
    );
}

#[test]
fn secret_group_selects_that_group() {
    let findings = scan("secret_group.txt");
    let f = expect_secret(
        &findings,
        "secrets.fake_group",
        "secret_group.txt",
        "FAKEgroupvalue99",
    );
    let loc = f.location.as_ref().expect("location");
    // Location is the start of the whole match, not of the group.
    assert_eq!((loc.line, loc.column), (2, 1));
    assert_eq!(
        f.evidence,
        vec![format!("secret_group.txt:2 {}", mask("FAKEgroupvalue99"))]
    );
}

#[test]
fn without_secret_group_the_first_non_empty_group_is_the_secret() {
    let findings = scan("first_group.txt");
    let f = expect_secret(
        &findings,
        "secrets.fake_first_group",
        "first_group.txt",
        "FAKEabcdef123456",
    );
    let loc = f.location.as_ref().expect("location");
    assert_eq!((loc.line, loc.column), (2, 8));
}

#[test]
fn without_groups_the_whole_match_is_the_secret() {
    let findings = scan("whole_match.txt");
    let f = expect_secret(
        &findings,
        "secrets.fake_whole",
        "whole_match.txt",
        "wm_FAKEwhole1234567",
    );
    let loc = f.location.as_ref().expect("location");
    assert_eq!((loc.line, loc.column), (3, 3));
}

#[test]
fn multi_line_private_key_is_found_at_its_first_line_and_masked() {
    let text = fixture("private_key.txt");
    let start = text.find("-----BEGIN").expect("begin");
    let end = text.find("-----END FAKE PRIVATE KEY-----").expect("end")
        + "-----END FAKE PRIVATE KEY-----".len();
    let secret = &text[start..end];

    let findings = scan("private_key.txt");
    let f = expect_secret(
        &findings,
        "secrets.fake_private_key",
        "private_key.txt",
        secret,
    );
    let loc = f.location.as_ref().expect("location");
    assert_eq!((loc.line, loc.column), (3, 1));

    let json = serde_json::to_string(f).expect("serialize");
    for body in [
        "MIIEFAKEEXAMPLEKEYBODYLINEONE",
        "MIIEFAKEEXAMPLEKEYBODYLINETWO",
    ] {
        assert!(!json.contains(body), "key body leaked: {json}");
    }
    assert_eq!(
        f.evidence,
        vec![format!("private_key.txt:3 {}", mask(secret))]
    );
}

#[test]
fn assumption_is_added_and_lowers_confidence() {
    let findings = scan("assumed.txt");
    let f = expect_secret(
        &findings,
        "secrets.fake_assumed",
        "assumed.txt",
        "asm_FAKEassume123456",
    );
    assert_eq!(f.assumptions, vec!["repo is public".to_string()]);
    assert_eq!(f.confidence, Confidence::Medium);
}

#[test]
fn lang_id_uses_indonesian_text() {
    let findings = scan_as("assumed.txt", "assumed.txt", Lang::Id);
    let f = expect_secret(
        &findings,
        "secrets.fake_assumed",
        "assumed.txt",
        "asm_FAKEassume123456",
    );
    assert_eq!(f.title, "Token dengan asumsi");
    assert_eq!(f.description, "Repo publik membocorkan token.");
    assert_eq!(f.remediation, "Rotasi token.");
}

#[test]
fn long_snippet_lines_are_cut_to_200_characters() {
    let rules = rules();
    let line = format!(
        "{} wm_FAKEwhole1234567 {}",
        "a".repeat(150),
        "b".repeat(150)
    );
    let text = format!("top\n{line}\nbottom\n");
    let findings = scan_text(&rules, "long.txt", &text, Lang::En);
    let f = expect_secret(
        &findings,
        "secrets.fake_whole",
        "long.txt",
        "wm_FAKEwhole1234567",
    );
    let loc = f.location.as_ref().expect("location");
    assert!(
        loc.snippet.iter().all(|l| l.chars().count() <= 200),
        "{loc:#?}"
    );
    assert_eq!((loc.line, loc.column), (2, 152));
}

#[test]
fn neighbouring_secrets_are_masked_in_every_finding() {
    // Two different secrets and a non-secret Finding within one snippet
    // window: no Finding may carry any of the secrets in full, including the
    // ones found by other Rules.
    let token = "zwt_FAKE4kD8sW2qN6mJ1vC9";
    let whole = "wm_FAKEneighbor7788";
    let findings = scan("neighbours.txt");
    expect_secret(&findings, "secrets.fake_token", "neighbours.txt", token);
    expect_secret(&findings, "secrets.fake_whole", "neighbours.txt", whole);
    assert_eq!(
        of_rule(&findings, "config.fake_debug").len(),
        1,
        "{findings:#?}"
    );
    for f in &findings {
        let json = serde_json::to_string(f).expect("serialize Finding");
        for secret in [token, whole] {
            assert!(
                !json.contains(secret),
                "{} leaks `{}` in full: {json}",
                f.rule_id,
                mask(secret)
            );
        }
    }
}

#[test]
fn secret_group_of_a_non_secrets_rule_is_a_secret() {
    let secret = "pubsec_FAKEclient12345";
    let findings = scan("client_secret.txt");
    assert_eq!(findings.len(), 1, "{findings:#?}");
    let f = expect_secret(
        &findings,
        "client_exposure.fake_public_secret",
        "client_secret.txt",
        secret,
    );
    assert_eq!(f.category, Category::ClientExposure);
    assert_eq!(
        f.evidence,
        vec![format!("client_secret.txt:2 {}", mask(secret))]
    );
    let loc = f.location.as_ref().expect("location");
    assert_eq!((loc.line, loc.column), (2, 1));
    assert_eq!(
        loc.snippet,
        vec![
            "# client config".to_string(),
            format!("NEXT_PUBLIC_FAKE_SECRET=\"{}\"", mask(secret)),
            "other: 1".to_string(),
        ]
    );
}

#[test]
fn non_secrets_rule_without_a_value_is_still_reported_as_plain() {
    let findings = scan("client_no_value.txt");
    let hits = of_rule(&findings, "client_exposure.fake_public_secret");
    assert_eq!(hits.len(), 1, "{findings:#?}");
    let f = hits[0];
    assert_eq!(
        f.fingerprint,
        fingerprint::code(
            "client_exposure.fake_public_secret",
            "client_no_value.txt",
            Matched::Plain("NEXT_PUBLIC_FAKE_SECRET")
        )
    );
    assert_eq!(f.evidence, vec!["NEXT_PUBLIC_FAKE_SECRET".to_string()]);
    let loc = f.location.as_ref().expect("location");
    assert_eq!((loc.line, loc.column), (2, 23));
}

#[test]
fn non_secrets_secret_is_masked_in_neighbouring_findings() {
    let client = "pubsec_FAKEnear67890";
    let token = "zwt_FAKE5gH7jK2lM8nP3qR6";
    let findings = scan("client_neighbours.txt");
    expect_secret(
        &findings,
        "client_exposure.fake_public_secret",
        "client_neighbours.txt",
        client,
    );
    let f = expect_secret(
        &findings,
        "secrets.fake_token",
        "client_neighbours.txt",
        token,
    );
    // The secrets Rule's snippet masks the client_exposure secret too.
    assert_masked(f, client);
    for f in &findings {
        let json = serde_json::to_string(f).expect("serialize Finding");
        for secret in [client, token] {
            assert!(
                !json.contains(secret),
                "{} leaks `{}` in full: {json}",
                f.rule_id,
                mask(secret)
            );
        }
    }
}
