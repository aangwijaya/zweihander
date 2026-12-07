//! Acceptance tests for M2.4a: LLM and cloud provider secret Rules.

use std::path::PathBuf;

use zwei_code::rules::{Rule, embedded_rules};
use zwei_code::secrets::{Lang, scan_text};
use zwei_core::{Category, Exposure, Finding};

/// `(rule id, fixture directory)` for every Rule owned by this node.
const RULES: &[(&str, &str)] = &[
    ("secrets.openai_api_key", "openai-api-key"),
    ("secrets.anthropic_api_key", "anthropic-api-key"),
    ("secrets.anthropic_admin_api_key", "anthropic-admin-api-key"),
    ("secrets.cohere_api_token", "cohere-api-token"),
    (
        "secrets.huggingface_access_token",
        "huggingface-access-token",
    ),
    (
        "secrets.huggingface_organization_api_token",
        "huggingface-organization-api-token",
    ),
    ("secrets.perplexity_api_key", "perplexity-api-key"),
    (
        "secrets.aws_amazon_bedrock_api_key_long_lived",
        "aws-amazon-bedrock-api-key-long-lived",
    ),
    (
        "secrets.aws_amazon_bedrock_api_key_short_lived",
        "aws-amazon-bedrock-api-key-short-lived",
    ),
    ("secrets.aws_access_token", "aws-access-token"),
    ("secrets.gcp_api_key", "gcp-api-key"),
    ("secrets.cloudflare_api_key", "cloudflare-api-key"),
    (
        "secrets.cloudflare_global_api_key",
        "cloudflare-global-api-key",
    ),
    (
        "secrets.cloudflare_origin_ca_key",
        "cloudflare-origin-ca-key",
    ),
    ("secrets.azure_ad_client_secret", "azure-ad-client-secret"),
    ("secrets.digitalocean_pat", "digitalocean-pat"),
    ("secrets.flyio_access_token", "flyio-access-token"),
    ("secrets.openrouter_api_key", "openrouter-api-key"),
    ("secrets.opencode_api_key", "opencode-api-key"),
];

fn fixture(dir: &str, file: &str) -> String {
    let path: PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "tests",
        "fixtures",
        "secrets",
        dir,
        file,
    ]
    .iter()
    .collect();
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn all_rules() -> Vec<Rule> {
    embedded_rules().expect("embedded rules must load")
}

fn of_rule<'a>(findings: &'a [Finding], rule_id: &str) -> Vec<&'a Finding> {
    findings.iter().filter(|f| f.rule_id == rule_id).collect()
}

fn scan(dir: &str, file: &str) -> Vec<Finding> {
    scan_text(&all_rules(), "src/config.ts", &fixture(dir, file), Lang::En)
}

/// The secret a Rule extracts from `text`: its `secret_group`, else the first
/// non-empty capture group, else the whole match.
fn extract_secret(rule: &Rule, text: &str) -> String {
    let caps = rule
        .pattern
        .captures(text)
        .unwrap_or_else(|| panic!("{}: pattern must match the vulnerable fixture", rule.id));
    match rule.secret_group {
        Some(g) => caps[g].to_string(),
        None => caps
            .iter()
            .skip(1)
            .flatten()
            .map(|m| m.as_str())
            .find(|s| !s.is_empty())
            .or_else(|| caps.get(0).map(|m| m.as_str()))
            .unwrap_or_default()
            .to_string(),
    }
}

#[test]
fn every_rule_is_embedded_with_required_fields() {
    let rules = all_rules();
    for (rule_id, _) in RULES {
        let rule = rules
            .iter()
            .find(|r| r.id == *rule_id)
            .unwrap_or_else(|| panic!("rule `{rule_id}` is missing from embedded_rules"));
        assert_eq!(rule.category, Category::Secrets, "{rule_id}");
        assert_eq!(rule.exposure, Exposure::Internet, "{rule_id}");
        assert!(
            rule.cwe.iter().any(|c| c == "CWE-798"),
            "{rule_id}: missing CWE-798"
        );
        assert!(!rule.message.en.trim().is_empty(), "{rule_id}: message.en");
        assert!(!rule.message.id.trim().is_empty(), "{rule_id}: message.id");
        assert!(
            !rule.remediation.en.trim().is_empty(),
            "{rule_id}: remediation.en"
        );
        assert!(
            !rule.remediation.id.trim().is_empty(),
            "{rule_id}: remediation.id"
        );
    }
}

#[test]
fn vulnerable_fixture_is_detected_and_safe_fixture_is_not() {
    for (rule_id, dir) in RULES {
        let vulnerable = scan(dir, "vulnerable.txt");
        assert!(
            !of_rule(&vulnerable, rule_id).is_empty(),
            "{rule_id}: vulnerable.txt must produce a Finding, got {vulnerable:#?}"
        );

        let safe = scan(dir, "safe.txt");
        assert!(
            of_rule(&safe, rule_id).is_empty(),
            "{rule_id}: safe.txt must not produce a Finding, got {safe:#?}"
        );
    }
}

#[test]
fn no_finding_leaks_the_full_secret() {
    let rules = all_rules();
    for (rule_id, dir) in RULES {
        let rule = rules
            .iter()
            .find(|r| r.id == *rule_id)
            .unwrap_or_else(|| panic!("rule `{rule_id}` is missing"));
        let text = fixture(dir, "vulnerable.txt");
        let secret = extract_secret(rule, &text);
        assert!(!secret.is_empty(), "{rule_id}: empty extracted secret");

        let findings = scan_text(&rules, "src/config.ts", &text, Lang::En);
        assert!(!findings.is_empty(), "{rule_id}: no Finding");
        for f in &findings {
            let json = serde_json::to_string(f).expect("serialize Finding");
            assert!(
                !json.contains(&secret),
                "{rule_id}: full secret leaked in {json}"
            );
        }
    }
}
