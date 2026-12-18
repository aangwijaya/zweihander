//! Acceptance tests for M2.4c: generic patterns, Supabase, database URL,
//! `.env`, and `.npmrc` secret Rules.

use std::path::PathBuf;

use zwei_code::rules::{Rule, embedded_rules};
use zwei_code::secrets::{Lang, scan_text};
use zwei_core::{Category, Exposure, Finding};

/// `(rule id, fixture directory, scan rel_path)` for every Rule owned by this
/// node. The `.env` and `.npmrc` Rules carry a `files` filter, so their
/// fixtures (`vulnerable.txt` / `safe.txt`, since the gate rejects files named
/// `.env`) are scanned at those paths.
const RULES: &[(&str, &str, &str)] = &[
    ("secrets.private_key", "private-key", "src/key.pem"),
    ("secrets.jwt", "jwt", "src/auth.ts"),
    (
        "secrets.curl_auth_header",
        "curl-auth-header",
        "src/deploy.sh",
    ),
    (
        "secrets.generic_api_key",
        "generic-api-key",
        "src/config.ts",
    ),
    (
        "secrets.supabase_secret_key",
        "supabase-secret-key",
        "src/config.ts",
    ),
    (
        "secrets.database_url_password",
        "database-url-password",
        "src/config.ts",
    ),
    (
        "secrets.database_url_password_local",
        "database-url-password-local",
        "src/config.ts",
    ),
    ("secrets.dotenv_committed", "dotenv-committed", ".env"),
    ("secrets.npmrc_auth_token", "npmrc-auth-token", ".npmrc"),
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

fn scan(dir: &str, file: &str, rel_path: &str) -> Vec<Finding> {
    scan_text(&all_rules(), rel_path, &fixture(dir, file), Lang::En)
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
    for (rule_id, _, _) in RULES {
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
    for (rule_id, dir, rel_path) in RULES {
        let vulnerable = scan(dir, "vulnerable.txt", rel_path);
        assert!(
            !of_rule(&vulnerable, rule_id).is_empty(),
            "{rule_id}: vulnerable.txt must produce a Finding, got {vulnerable:#?}"
        );

        let safe = scan(dir, "safe.txt", rel_path);
        assert!(
            of_rule(&safe, rule_id).is_empty(),
            "{rule_id}: safe.txt must not produce a Finding, got {safe:#?}"
        );
    }
}

#[test]
fn no_finding_leaks_the_full_secret() {
    let rules = all_rules();
    for (rule_id, dir, rel_path) in RULES {
        let rule = rules
            .iter()
            .find(|r| r.id == *rule_id)
            .unwrap_or_else(|| panic!("rule `{rule_id}` is missing"));
        let text = fixture(dir, "vulnerable.txt");
        let secret = extract_secret(rule, &text);
        assert!(!secret.is_empty(), "{rule_id}: empty extracted secret");

        let findings = scan_text(&rules, rel_path, &text, Lang::En);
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

/// SPEC: generic-api-key reports only secrets with Shannon entropy > 4.0.
/// `low_entropy.txt` sits exactly at 4.0 (16 distinct characters) and is
/// dropped; this pins the threshold from above.
#[test]
fn generic_api_key_entropy_threshold_is_spec_value() {
    let rules = all_rules();
    let rule = rules
        .iter()
        .find(|r| r.id == "secrets.generic_api_key")
        .expect("rule loaded");
    assert_eq!(rule.entropy, Some(4.0));
}

/// `.env.example` and similar templates are meant to be committed, so
/// `dotenv_committed` scans only real .env files.
#[test]
fn dotenv_committed_skips_env_templates() {
    let id = "secrets.dotenv_committed";
    for rel in [
        ".env",
        ".env.local",
        ".env.development",
        ".env.production",
        ".env.staging.local",
        "apps/web/.env",
    ] {
        let findings = scan("dotenv-committed", "vulnerable.txt", rel);
        assert!(
            findings.iter().any(|f| f.rule_id == id),
            "{id} must scan {rel}"
        );
    }
    for rel in [
        ".env.example",
        ".env.sample",
        ".env.template",
        "apps/web/.env.example",
        "src/config.ts",
    ] {
        let findings = scan("dotenv-committed", "vulnerable.txt", rel);
        assert!(
            findings.iter().all(|f| f.rule_id != id),
            "{id} must not scan {rel}: {findings:#?}"
        );
    }
}

/// gitleaks allowlist `^[a-zA-Z_.-]+$`: a reference such as
/// `process.env.SUPABASE_SERVICE_ROLE_KEY` names a secret, it is not one.
#[test]
fn generic_api_key_skips_environment_variable_names() {
    let findings = scan("generic-api-key", "env_reference.ts", "src/lib/supabase.ts");
    assert!(
        of_rule(&findings, "secrets.generic_api_key").is_empty(),
        "env var names flagged: {findings:#?}"
    );
    let vulnerable = scan("generic-api-key", "vulnerable.txt", "src/config.ts");
    assert!(
        !of_rule(&vulnerable, "secrets.generic_api_key").is_empty(),
        "real-looking values still fire"
    );
}
