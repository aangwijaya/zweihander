//! The `entropy` threshold of every secret Rule is exercised by a fixture.
//!
//! A `safe.txt` that fails the regex on length never reaches the entropy
//! check, so removing or lowering `entropy` would pass every other test.
//! Each Rule with `entropy` therefore has `low_entropy.txt` in its fixture
//! directory (`secrets.<id>` → `tests/fixtures/secrets/<id with - for _>/`):
//! a value the pattern matches, whose secret has entropy at or below the
//! threshold, and which the matcher must drop.

use std::path::PathBuf;

use zwei_code::rules::{Rule, embedded_rules};
use zwei_code::secrets::{Lang, scan_text};
use zwei_core::Category;
use zwei_core::fingerprint::shannon_entropy;

/// Rules whose pattern has no variable part: the matched secret is a fixed
/// literal, so its entropy is constant and no low-entropy value can exist.
const FIXED_LITERAL: &[&str] = &["secrets.aws_amazon_bedrock_api_key_short_lived"];

/// Paths tried in order when scanning `low_entropy.txt`.
const SCAN_PATHS: &[&str] = &["src/config.ts", ".env", ".env.example"];

fn fixture_path(rule_id: &str, file: &str) -> PathBuf {
    let dir = rule_id.trim_start_matches("secrets.").replace('_', "-");
    [
        env!("CARGO_MANIFEST_DIR"),
        "tests",
        "fixtures",
        "secrets",
        &dir,
        file,
    ]
    .iter()
    .collect()
}

/// The secret a Rule extracts: its `secret_group`, else the first non-empty
/// capture group, else the whole match (same order as the matcher).
fn extract_secret(rule: &Rule, text: &str) -> Option<String> {
    let caps = rule.pattern.captures(text)?;
    let s = match rule.secret_group {
        Some(g) => caps.get(g)?.as_str(),
        None => caps
            .iter()
            .skip(1)
            .flatten()
            .map(|m| m.as_str())
            .find(|s| !s.is_empty())
            .or_else(|| caps.get(0).map(|m| m.as_str()))?,
    };
    Some(s.to_string())
}

fn rules_with_entropy() -> Vec<Rule> {
    let rules: Vec<Rule> = embedded_rules()
        .expect("embedded rules load")
        .into_iter()
        .filter(|r| r.category == Category::Secrets && r.entropy.is_some())
        .filter(|r| !FIXED_LITERAL.contains(&r.id.as_str()))
        .collect();
    assert!(!rules.is_empty(), "no secret Rule with entropy found");
    rules
}

#[test]
fn low_entropy_value_matches_the_pattern_but_is_dropped() {
    let all = embedded_rules().expect("embedded rules load");
    for rule in rules_with_entropy() {
        let id = &rule.id;
        let threshold = rule.entropy.expect("filtered on entropy");
        let path = fixture_path(id, "low_entropy.txt");
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("{id}: read {}: {e}", path.display()));

        // The pattern matches, so only the entropy check can drop it.
        let secret = extract_secret(&rule, &text)
            .unwrap_or_else(|| panic!("{id}: pattern must match {}", path.display()));
        let entropy = shannon_entropy(&secret);
        assert!(
            entropy <= threshold,
            "{id}: low_entropy.txt secret has entropy {entropy:.2}, above the threshold {threshold}"
        );

        // Scan at a path the Rule applies to, so the drop is the entropy
        // check and not the `files` filter.
        let rel = SCAN_PATHS
            .iter()
            .find(|p| rule.applies_to(p))
            .unwrap_or_else(|| panic!("{id}: applies to none of {SCAN_PATHS:?}"));
        let findings = scan_text(&all, rel, &text, Lang::En);
        assert!(
            findings.iter().all(|f| f.rule_id != *id),
            "{id}: a value at or below the entropy threshold must be dropped, got {findings:#?}"
        );
    }
}

/// Every fixture directory with `low_entropy.txt` belongs to a secret Rule
/// that still has `entropy`, so dropping the threshold from a Rule fails here
/// instead of silently removing it from the check above.
#[test]
fn every_low_entropy_fixture_has_a_rule_with_entropy() {
    let all = embedded_rules().expect("embedded rules load");
    let base: PathBuf = [env!("CARGO_MANIFEST_DIR"), "tests", "fixtures", "secrets"]
        .iter()
        .collect();
    let mut seen = 0;
    for entry in std::fs::read_dir(&base).expect("read fixtures/secrets") {
        let dir = entry.expect("dir entry").path();
        if !dir.join("low_entropy.txt").is_file() {
            continue;
        }
        seen += 1;
        let name = dir
            .file_name()
            .and_then(|n| n.to_str())
            .expect("utf-8 name");
        let id = format!("secrets.{}", name.replace('-', "_"));
        let rule = all
            .iter()
            .find(|r| r.id == id)
            .unwrap_or_else(|| panic!("{}: no Rule {id}", dir.display()));
        assert!(
            rule.entropy.is_some(),
            "{id}: has low_entropy.txt but no `entropy` threshold"
        );
    }
    assert_eq!(
        seen,
        rules_with_entropy().len(),
        "every secret Rule with entropy needs exactly one low_entropy.txt"
    );
}

/// Fixed-literal Rules really have no variable part to vary, so leaving them
/// out of the entropy check above hides nothing.
#[test]
fn fixed_literal_rules_match_one_constant_secret() {
    let all = embedded_rules().expect("embedded rules load");
    for id in FIXED_LITERAL {
        let rule = all
            .iter()
            .find(|r| r.id == *id)
            .unwrap_or_else(|| panic!("{id} missing"));
        let threshold = rule.entropy.expect("fixed-literal Rule has entropy");
        let text =
            std::fs::read_to_string(fixture_path(id, "vulnerable.txt")).expect("vulnerable.txt");
        let secret = extract_secret(rule, &text).expect("pattern matches vulnerable.txt");
        assert!(
            shannon_entropy(&secret) > threshold,
            "{id}: the constant secret must pass its own threshold"
        );
        assert!(
            !rule.pattern.as_str().contains(['*', '+', '{']),
            "{id}: pattern has a variable part, give it low_entropy.txt instead"
        );
    }
}
