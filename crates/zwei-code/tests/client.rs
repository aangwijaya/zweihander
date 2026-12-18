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

/// No snippet line or evidence line of `findings` contains any of `values`.
#[track_caller]
fn assert_masked(findings: &[Finding], values: &[&str]) {
    for f in findings {
        let snippet = f.location.iter().flat_map(|l| l.snippet.iter());
        for line in snippet.chain(f.evidence.iter()) {
            for v in values {
                assert!(
                    !line.contains(v),
                    "{} printed {v:?} unmasked in {line:?}",
                    f.rule_id
                );
            }
        }
    }
}

#[test]
fn public_env_secret_detects_secret_named_public_vars() {
    let id = "client_exposure.public_env_secret";
    assert_vulnerable("public_env_secret", id, "vulnerable.tsx", "src/app.tsx", 3);
    assert_safe("public_env_secret", id, "safe.tsx", "src/app.tsx");
}

/// A public secret var committed in a .env* file ships to the browser too,
/// so .env* is scanned, and the value is masked through `secret_group`.
#[test]
fn public_env_secret_scans_dotenv_and_masks_the_value() {
    let id = "client_exposure.public_env_secret";
    let values = ["FAKEsecretvalue123", "FAKEprivate", "FAKErole"];
    for rel in [".env", ".env.local", ".env.production", "apps/web/.env"] {
        assert_vulnerable("public_env_secret", id, "vulnerable.env", rel, 3);
        assert_masked(
            &scan_as("public_env_secret", "vulnerable.env", rel),
            &values,
        );
        assert_safe("public_env_secret", id, "safe.env", rel);
    }
}

#[test]
fn public_env_secret_masks_values_assigned_in_code() {
    let id = "client_exposure.public_env_secret";
    assert_vulnerable("public_env_secret", id, "assigned.ts", "src/config.ts", 3);
    let findings = scan_as("public_env_secret", "assigned.ts", "src/config.ts");
    assert_masked(
        &findings,
        &["FAKEassignedSecretValue", "FAKEyamlStyleToken"],
    );
    // `=== undefined` is a comparison, not a value: nothing to mask there.
    let compare = of_rule(&findings, id)
        .into_iter()
        .find(|f| f.location.as_ref().is_some_and(|l| l.line == 3))
        .expect("finding on line 3");
    assert!(
        compare
            .evidence
            .iter()
            .any(|l| l.contains("NEXT_PUBLIC_SECRET_KEY")),
        "{compare:#?}"
    );
}

#[test]
fn supabase_service_role_client_flags_only_client_files() {
    let id = "client_exposure.supabase_service_role_client";
    for rel in [
        "components/keys.tsx",
        "src/components/keys.ts",
        "src/App.svelte",
        "src/App.vue",
        "src/App.jsx",
        "pages/index.ts",
        "src/pages/index.ts",
        "app/page.ts",
        "src/app/dashboard/page.ts",
        "apps/web/app/page.js",
    ] {
        assert_vulnerable("supabase_service_role_client", id, "vulnerable.tsx", rel, 1);
    }
    // The same service role key is expected in server-only files, including
    // pages/api below a src/ or monorepo folder.
    for rel in [
        "src/routes/api/+server.ts",
        "pages/api/x.ts",
        "src/pages/api/x.ts",
        "src/pages/api/x.tsx",
        "apps/web/pages/api/admin/x.ts",
        "src/app/api/route.ts",
        "lib/supabase-admin.ts",
    ] {
        assert_safe("supabase_service_role_client", id, "safe.ts", rel);
        assert_safe("supabase_service_role_client", id, "vulnerable.tsx", rel);
    }
}

/// A Supabase secret key or a service role value assigned in client code is
/// the Finding's secret: it is masked in every snippet and evidence line.
#[test]
fn supabase_service_role_client_masks_the_key() {
    let id = "client_exposure.supabase_service_role_client";
    assert_vulnerable(
        "supabase_service_role_client",
        id,
        "key.tsx",
        "src/App.tsx",
        2,
    );
    assert_masked(
        &scan_as("supabase_service_role_client", "key.tsx", "src/App.tsx"),
        &[
            "FAKEsupabaseSecretKey123",
            "eyJFAKEheader.eyJFAKEpayload.FAKEsignature",
        ],
    );
}

/// A bare marker (the role name or the env var name) has no value to mask.
#[test]
fn supabase_service_role_client_marker_has_no_secret() {
    let id = "client_exposure.supabase_service_role_client";
    let rule = rules()
        .into_iter()
        .find(|r| r.id == id)
        .expect("rule loaded");
    let group = rule.secret_group.expect("secret_group set");
    for marker in [
        "service_role)",
        "process.env.SUPABASE_SERVICE_ROLE_KEY;",
        "service_role: string",
        "service_role-key",
    ] {
        let caps = rule.pattern.captures(marker).expect("marker matches");
        assert!(
            caps.get(group).is_none_or(|m| m.as_str().is_empty()),
            "{marker:?} must carry no secret, got {:?}",
            caps.get(group)
        );
    }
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
fn supabase_policy_true_authenticated_select_is_medium() {
    let medium = "client_exposure.supabase_policy_true_authenticated_select";
    let high = "client_exposure.supabase_policy_true";
    let rel = "supabase/migrations/20240103000000_policies.sql";

    let vulnerable = scan_as(
        "supabase_policy_true_authenticated_select",
        "vulnerable.sql",
        rel,
    );
    let medium_hits = of_rule(&vulnerable, medium);
    assert_eq!(medium_hits.len(), 2, "{vulnerable:#?}");
    for hit in &medium_hits {
        assert_eq!(hit.severity, Severity::Medium);
    }
    assert!(
        of_rule(&vulnerable, high).is_empty(),
        "select to authenticated using (true) must not stay High: {vulnerable:#?}"
    );

    let safe = scan_as("supabase_policy_true_authenticated_select", "safe.sql", rel);
    assert!(of_rule(&safe, medium).is_empty(), "{safe:#?}");
    assert!(of_rule(&safe, high).is_empty(), "{safe:#?}");

    let boundary = scan_as(
        "supabase_policy_true_authenticated_select",
        "boundary.sql",
        rel,
    );
    assert!(
        of_rule(&boundary, medium).is_empty(),
        "with check (true) must stay High, not Medium: {boundary:#?}"
    );
    assert_eq!(of_rule(&boundary, high).len(), 1, "{boundary:#?}");

    let commands = scan_as("supabase_policy_true", "high_commands.sql", rel);
    assert_eq!(
        of_rule(&commands, high).len(),
        8,
        "insert/update/delete/all, anon/public, default ALL and with check (true) stay High: {commands:#?}"
    );
    assert!(
        of_rule(&commands, medium).is_empty(),
        "non-select or anon/public policies are not Medium: {commands:#?}"
    );

    let existing = scan_as("supabase_policy_true", "vulnerable.sql", rel);
    assert_eq!(of_rule(&existing, high).len(), 2, "{existing:#?}");
    assert!(of_rule(&existing, medium).is_empty(), "{existing:#?}");

    let rule = rules()
        .into_iter()
        .find(|r| r.id == medium)
        .expect("new Rule is embedded");
    let description = rule.description.as_ref().expect("description");
    assert!(description.en.contains("sign up"), "{description:?}");
    assert!(description.en.contains("read-only"), "{description:?}");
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
        7,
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
            "client_exposure.supabase_policy_true_authenticated_select",
            Severity::Medium,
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

/// Each policy shape and the Rule (and severity) it must give. A policy with
/// no TO clause applies to PUBLIC (PostgreSQL CREATE POLICY), so anyone,
/// signed in or not, reads every row: High.
#[test]
fn supabase_policy_shapes_get_the_right_rule() {
    let rules = rules();
    let cases = [
        (
            "create policy \"a\" on public.docs for select to authenticated using (true);",
            Some((
                "client_exposure.supabase_policy_true_authenticated_select",
                Severity::Medium,
            )),
        ),
        (
            "create policy \"b\" on public.docs for select to anon using (true);",
            Some(("client_exposure.supabase_policy_true", Severity::High)),
        ),
        (
            "create policy \"c\" on public.docs for all to authenticated using (true);",
            Some(("client_exposure.supabase_policy_true", Severity::High)),
        ),
        (
            "create policy \"d\" on public.docs to authenticated using (true);",
            Some(("client_exposure.supabase_policy_true", Severity::High)),
        ),
        (
            "create policy \"e\" on public.docs for select to authenticated, anon using (true);",
            Some(("client_exposure.supabase_policy_true", Severity::High)),
        ),
        (
            "create policy \"f\" on public.docs for select using (true);",
            Some(("client_exposure.supabase_policy_true", Severity::High)),
        ),
        (
            "create policy f2 on docs using (true);",
            Some(("client_exposure.supabase_policy_true", Severity::High)),
        ),
        (
            "create policy \"g\" on public.docs for insert to authenticated with check (true);",
            Some(("client_exposure.supabase_policy_true", Severity::High)),
        ),
        (
            "create policy \"h\" on public.docs for select to authenticated using (auth.uid() = owner);",
            None,
        ),
        (
            "create policy \"i\" on public.docs for select using (auth.uid() = owner);",
            None,
        ),
    ];
    for (sql, want) in cases {
        let found: Vec<(String, Severity)> =
            scan_text(&rules, "supabase/migrations/1.sql", sql, Lang::En)
                .into_iter()
                .filter(|f| f.rule_id.starts_with("client_exposure.supabase_policy"))
                .map(|f| (f.rule_id, f.severity))
                .collect();
        match want {
            Some((id, sev)) => assert_eq!(found, vec![(id.to_string(), sev)], "{sql}"),
            None => assert!(found.is_empty(), "{sql}: {found:?}"),
        }
    }
}
