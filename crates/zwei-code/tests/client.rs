//! Acceptance tests for M2.5: Client exposure Rules (env publik, Supabase, Firebase).

use std::path::PathBuf;

use zwei_code::rules::{Rule, embedded_rules};
use zwei_code::secrets::{Lang, scan_text};
use zwei_core::{Category, Confidence, Exposure, Finding, Severity};

fn fixture(rule: &str, name: &str) -> String {
    let path: PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "tests",
        "fixtures",
        "client",
        rule,
        name,
    ]
    .iter()
    .collect();
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn rules() -> Vec<Rule> {
    embedded_rules().expect("embedded rules load")
}

fn scan_as(rule: &str, name: &str, rel_path: &str) -> Vec<Finding> {
    scan_text(&rules(), rel_path, &fixture(rule, name), Lang::En)
}

fn of_rule<'a>(findings: &'a [Finding], rule_id: &str) -> Vec<&'a Finding> {
    findings.iter().filter(|f| f.rule_id == rule_id).collect()
}

#[track_caller]
fn assert_vulnerable(rule: &str, rule_id: &str, name: &str, rel_path: &str, expected: usize) {
    let findings = scan_as(rule, name, rel_path);
    let hits = of_rule(&findings, rule_id);
    assert_eq!(
        hits.len(),
        expected,
        "{rule_id} must match {name} {expected} time(s), got {}: {findings:#?}",
        hits.len()
    );
}

#[track_caller]
fn assert_safe(rule: &str, rule_id: &str, name: &str, rel_path: &str) {
    let findings = scan_as(rule, name, rel_path);
    assert!(
        of_rule(&findings, rule_id).is_empty(),
        "{rule_id} must not match {name} at {rel_path}: {findings:#?}"
    );
}

#[test]
fn public_env_secret_detects_secret_named_public_vars() {
    let id = "client_exposure.public_env_secret";
    assert_vulnerable("public_env_secret", id, "vulnerable.tsx", "src/app.tsx", 3);
    assert_safe("public_env_secret", id, "safe.tsx", "src/app.tsx");
    // .env* is excluded: the committed value is a secret and is masked by
    // secrets.dotenv_committed (M2.4c), not by this Rule.
    for rel in [".env", ".env.local", ".env.production", ".env.development"] {
        assert_safe("public_env_secret", id, "ignored.env", rel);
    }
}

#[test]
fn supabase_service_role_client_flags_only_client_files() {
    let id = "client_exposure.supabase_service_role_client";
    assert_vulnerable(
        "supabase_service_role_client",
        id,
        "vulnerable.tsx",
        "components/keys.tsx",
        1,
    );
    // The same service role key is expected in server-only files.
    assert_safe(
        "supabase_service_role_client",
        id,
        "safe.ts",
        "src/routes/api/+server.ts",
    );
    assert_safe(
        "supabase_service_role_client",
        id,
        "safe.ts",
        "pages/api/x.ts",
    );
}

/// `sb_secret_` is matched only as a prefix marker, never the key that follows
/// it, so a real Supabase secret key is never written into evidence in full.
#[test]
fn supabase_service_role_client_matches_markers_not_the_key() {
    let id = "client_exposure.supabase_service_role_client";
    let rule = rules()
        .into_iter()
        .find(|r| r.id == id)
        .expect("rule loaded");
    let pat = &rule.pattern;

    assert!(pat.is_match("service_role"), "word marker service_role");
    assert!(
        pat.is_match("SUPABASE_SERVICE_ROLE_KEY"),
        "env var name SUPABASE_SERVICE_ROLE_KEY"
    );

    // Key kept short so it never matches the gate's credential-pattern check.
    let m = pat
        .find("sb_secret_FAKEkey")
        .expect("sb_secret_ marker matches");
    assert_eq!(m.as_str(), "sb_secret_", "only the prefix, not the key");
}

#[test]
fn supabase_table_without_rls_detects_missing_row_level_security() {
    let id = "client_exposure.supabase_table_without_rls";
    assert_vulnerable(
        "supabase_table_without_rls",
        id,
        "vulnerable.sql",
        "supabase/migrations/20240101000000_init.sql",
        1,
    );
    assert_safe(
        "supabase_table_without_rls",
        id,
        "safe.sql",
        "supabase/migrations/20240101000000_init.sql",
    );
}

#[test]
fn supabase_policy_true_detects_open_policies() {
    let id = "client_exposure.supabase_policy_true";
    assert_vulnerable(
        "supabase_policy_true",
        id,
        "vulnerable.sql",
        "supabase/migrations/20240102000000_policies.sql",
        2,
    );
    assert_safe(
        "supabase_policy_true",
        id,
        "safe.sql",
        "supabase/migrations/20240102000000_policies.sql",
    );
}

#[test]
fn firebase_rules_if_true_detects_open_firestore_and_storage() {
    let id = "client_exposure.firebase_rules_if_true";
    assert_vulnerable(
        "firebase_rules_if_true",
        id,
        "vulnerable.rules",
        "firestore.rules",
        1,
    );
    assert_safe("firebase_rules_if_true", id, "safe.rules", "storage.rules");
}

#[test]
fn firebase_rtdb_public_detects_open_realtime_database() {
    let id = "client_exposure.firebase_rtdb_public";
    assert_vulnerable(
        "firebase_rtdb_public",
        id,
        "vulnerable.json",
        "database.rules.json",
        2,
    );
    assert_safe(
        "firebase_rtdb_public",
        id,
        "safe.json",
        "database.rules.json",
    );
}

/// Every client_exposure Rule has the severity, confidence and internet
/// Exposure the "Client exposure" table promises, and its id starts with the
/// category prefix.
#[test]
fn client_exposure_rules_have_expected_fields() {
    let rules = rules();
    let client: Vec<&Rule> = rules
        .iter()
        .filter(|r| r.category == Category::ClientExposure)
        .collect();
    assert_eq!(
        client.len(),
        6,
        "{:#?}",
        client.iter().map(|r| &r.id).collect::<Vec<_>>()
    );

    let expected: &[(&str, Severity, Confidence)] = &[
        (
            "client_exposure.public_env_secret",
            Severity::Critical,
            Confidence::High,
        ),
        (
            "client_exposure.supabase_service_role_client",
            Severity::Critical,
            Confidence::Medium,
        ),
        (
            "client_exposure.supabase_table_without_rls",
            Severity::High,
            Confidence::Medium,
        ),
        (
            "client_exposure.supabase_policy_true",
            Severity::High,
            Confidence::High,
        ),
        (
            "client_exposure.firebase_rules_if_true",
            Severity::Critical,
            Confidence::High,
        ),
        (
            "client_exposure.firebase_rtdb_public",
            Severity::Critical,
            Confidence::High,
        ),
    ];

    for (id, severity, confidence) in expected {
        let rule = client
            .iter()
            .find(|r| r.id == *id)
            .unwrap_or_else(|| panic!("missing rule {id}"));
        assert_eq!(rule.severity, *severity, "{id}: severity");
        assert_eq!(rule.confidence, *confidence, "{id}: confidence");
        assert_eq!(rule.exposure, Exposure::Internet, "{id}: exposure");
    }
}
