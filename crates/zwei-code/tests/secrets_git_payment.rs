//! Acceptance tests for M2.4b: Git host/registry, payment, and messaging
//! secret Rules.

use std::path::PathBuf;

use zwei_code::rules::{Rule, embedded_rules};
use zwei_code::secrets::{Lang, scan_text};
use zwei_core::{Category, Exposure, Finding};

/// `(rule id, fixture directory)` for every Rule owned by this node.
const RULES: &[(&str, &str)] = &[
    ("secrets.github_pat", "github-pat"),
    ("secrets.github_fine_grained_pat", "github-fine-grained-pat"),
    ("secrets.github_oauth", "github-oauth"),
    ("secrets.github_app_token", "github-app-token"),
    ("secrets.github_refresh_token", "github-refresh-token"),
    ("secrets.gitlab_pat", "gitlab-pat"),
    ("secrets.gitlab_pat_routable", "gitlab-pat-routable"),
    (
        "secrets.gitlab_runner_authentication_token",
        "gitlab-runner-authentication-token",
    ),
    ("secrets.npm_access_token", "npm-access-token"),
    ("secrets.pypi_upload_token", "pypi-upload-token"),
    ("secrets.stripe_access_token", "stripe-access-token"),
    ("secrets.square_access_token", "square-access-token"),
    ("secrets.slack_bot_token", "slack-bot-token"),
    ("secrets.slack_user_token", "slack-user-token"),
    ("secrets.slack_webhook_url", "slack-webhook-url"),
    ("secrets.discord_api_token", "discord-api-token"),
    ("secrets.telegram_bot_api_token", "telegram-bot-api-token"),
    ("secrets.sendgrid_api_token", "sendgrid-api-token"),
    ("secrets.twilio_api_key", "twilio-api-key"),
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
