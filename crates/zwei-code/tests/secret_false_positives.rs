//! Acceptance tests for #163: reduce false positives in Secret and Client
//! exposure Rules.

use std::path::PathBuf;

use zwei_code::rules::{Rule, embedded_rules, load_rules};
use zwei_code::secrets::{Lang, scan_text};
use zwei_core::{Category, Exposure, Finding, Severity};

const LOOPBACK_ASSUMPTION: &str =
    "loopback host; the same value in a deployed config would be a real secret";
const LOCAL_DATABASE_URL: &str = "secrets.database_url_password_local";
const DATABASE_URL: &str = "secrets.database_url_password";

fn fixture(parts: &[&str]) -> String {
    let path: PathBuf = std::iter::once(env!("CARGO_MANIFEST_DIR"))
        .chain(std::iter::once("tests"))
        .chain(std::iter::once("fixtures"))
        .chain(parts.iter().copied())
        .collect();
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn rules() -> Vec<Rule> {
    embedded_rules().expect("embedded rules must load")
}

fn scan(rel_path: &str, text: &str) -> Vec<Finding> {
    scan_text(&rules(), rel_path, text, Lang::En)
}

fn of_rule<'a>(findings: &'a [Finding], rule_id: &str) -> Vec<&'a Finding> {
    findings.iter().filter(|f| f.rule_id == rule_id).collect()
}

fn rule(rule_id: &str) -> Rule {
    rules()
        .into_iter()
        .find(|r| r.id == rule_id)
        .unwrap_or_else(|| panic!("rule `{rule_id}` is missing"))
}

#[test]
fn loopback_database_url_is_low_and_not_critical() {
    let local = rule(LOCAL_DATABASE_URL);
    assert_eq!(local.category, Category::Secrets);
    assert_eq!(local.severity, Severity::Low);
    assert_eq!(local.exposure, Exposure::Internet);
    assert_eq!(local.cwe, vec!["CWE-798"]);
    assert!(
        local.cwe.iter().any(|c| c == "CWE-798"),
        "{}: missing CWE-798",
        local.id
    );
    for text in [
        &local.message.en,
        &local.message.id,
        &local.remediation.en,
        &local.remediation.id,
    ] {
        assert!(!text.trim().is_empty(), "{}: empty text", local.id);
    }
    assert_eq!(local.assumption.as_deref(), Some(LOOPBACK_ASSUMPTION));

    let text = fixture(&["secrets", "database-url-password-local", "vulnerable.txt"]);
    let findings = scan("src/config.ts", &text);
    let local_hits = of_rule(&findings, LOCAL_DATABASE_URL);
    assert_eq!(local_hits.len(), 6, "{findings:#?}");
    for hit in &local_hits {
        assert_eq!(hit.severity, Severity::Low);
        assert!(
            hit.assumptions.iter().any(|a| a == LOOPBACK_ASSUMPTION),
            "{hit:#?}"
        );
    }
    assert!(
        of_rule(&findings, DATABASE_URL).is_empty(),
        "loopback URLs must be dropped by the Critical Rule: {findings:#?}"
    );

    let json = serde_json::to_string(&findings).expect("serialize findings");
    for secret in [
        "FAKEpostgres",
        "FAKEpass1",
        "FAKEpass2",
        "FAKEpass3",
        "FAKEpass4",
        "FAKEpass5",
    ] {
        assert!(!json.contains(secret), "full password leaked: {json}");
    }

    let safe = fixture(&["secrets", "database-url-password-local", "safe.txt"]);
    let safe_findings = scan("src/config.ts", &safe);
    assert!(
        of_rule(&safe_findings, LOCAL_DATABASE_URL).is_empty(),
        "safe fixture must not trigger the local Rule: {safe_findings:#?}"
    );
}

#[test]
fn loopback_database_url_in_env_sample_and_spec_is_low() {
    let cases = [
        (
            "env_sample.txt",
            "a.env.sample",
            fixture(&["secrets", "database-url-password-local", "env_sample.txt"]),
        ),
        (
            "db_spec.txt",
            "db.spec.ts",
            fixture(&["secrets", "database-url-password-local", "db_spec.txt"]),
        ),
    ];
    for (_, rel, text) in cases {
        let findings = scan(rel, &text);
        assert_eq!(findings.len(), 1, "{rel}: {findings:#?}");
        assert_eq!(findings[0].rule_id, LOCAL_DATABASE_URL, "{rel}");
        assert_eq!(findings[0].severity, Severity::Low, "{rel}");
    }
}

#[test]
fn non_loopback_database_url_stays_critical() {
    let text = fixture(&["secrets", "database-url-password-local", "non_loopback.txt"]);
    for rel in ["src/config.ts", ".env.sample", "db.spec.ts"] {
        let findings = scan(rel, &text);
        let critical = of_rule(&findings, DATABASE_URL);
        assert_eq!(critical.len(), 2, "{rel}: {findings:#?}");
        for hit in critical {
            assert_eq!(hit.severity, Severity::Critical, "{rel}");
        }
        assert!(
            of_rule(&findings, LOCAL_DATABASE_URL).is_empty(),
            "{rel}: non-loopback hosts must not use the local Rule: {findings:#?}"
        );
    }
}

#[test]
fn go_sum_is_never_scanned_by_secret_rules() {
    for r in rules().iter().filter(|r| r.category == Category::Secrets) {
        assert!(
            !r.applies_to("go.sum") && !r.applies_to("sub/go.sum"),
            "{}: must not scan go.sum",
            r.id
        );
    }

    let text = fixture(&["secrets", "go-sum", "go.sum"]);
    for rel in ["go.sum", "sub/go.sum", "vendor/example/go.sum"] {
        let findings = scan(rel, &text);
        assert!(
            findings.iter().all(|f| f.category != Category::Secrets),
            "{rel}: go.sum hashes must not be reported as secrets: {findings:#?}"
        );
    }

    // The same content is still reported elsewhere, so only the path filter
    // removes it on go.sum.
    let findings = scan("src/config.ts", &text);
    assert!(
        !of_rule(&findings, "secrets.generic_api_key").is_empty(),
        "generic_api_key must still report the same content outside go.sum: {findings:#?}"
    );
}

#[test]
fn supabase_publishable_keys_are_not_secrets() {
    let cases = [
        ("workflow.yml", ".github/workflows/deploy.yml"),
        ("env.txt", ".env.sample"),
        ("env.txt", ".env"),
        ("curl.sh", "src/deploy.sh"),
        ("opencode.ts", "src/config.ts"),
        ("cloudflare.ts", "src/config.ts"),
        ("npmrc.txt", ".npmrc"),
    ];
    for (name, rel) in cases {
        let text = fixture(&["secrets", "publishable", name]);
        let findings = scan(rel, &text);
        let secrets: Vec<_> = findings
            .iter()
            .filter(|f| f.category == Category::Secrets)
            .collect();
        assert!(
            secrets.is_empty(),
            "{name} at {rel}: publishable key must not be a secret Finding: {secrets:#?}"
        );
    }

    let secret_text = fixture(&["secrets", "publishable", "secret_workflow.yml"]);
    let findings = scan(".github/workflows/deploy.yml", &secret_text);
    let secret_hits = of_rule(&findings, "secrets.supabase_secret_key");
    assert_eq!(secret_hits.len(), 1, "{findings:#?}");
    assert_eq!(secret_hits[0].severity, Severity::Critical);
}

#[test]
fn generic_not_files_field_excludes_matching_paths() {
    let path: PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "tests",
        "fixtures",
        "rules",
        "not_files.toml",
    ]
    .iter()
    .collect();
    let text = std::fs::read_to_string(&path).expect("read not_files.toml");
    let rules = load_rules(&text, "not_files.toml").expect("load not_files.toml");
    let rule = &rules[0];
    assert!(rule.applies_to("src/config.ts"));
    assert!(!rule.applies_to("go.sum"));
    assert!(!rule.applies_to("sub/go.sum"));
}

fn full_scan(files: &[(&str, &str)]) -> Vec<Finding> {
    use zwei_code::{ScanOpts, scan_files};
    use zwei_core::Target;
    let target = Target::Codebase {
        path: "x".into(),
        git_commit: None,
        files_scanned: 0,
        coverage: zwei_core::Coverage::default(),
    };
    let pairs = files
        .iter()
        .map(|(path, text)| ((*path).to_string(), (*text).to_string()));
    scan_files(pairs, target, None, &ScanOpts::default(), &mut |_| {})
        .expect("scan")
        .findings
}

/// Placeholder values in ordinary files must not be reported as secrets, also
/// through the full `scan_files` path.
#[test]
fn placeholder_values_are_not_reported_by_four_secret_rules() {
    let cases = [
        (
            "secrets.cloudflare_api_key",
            "scripts/check.sh",
            fixture(&["secret_false_positives", "check.sh"]),
        ),
        (
            "secrets.private_key",
            "deploy.key.sample",
            fixture(&["secret_false_positives", "deploy.key.sample"]),
        ),
        (
            "secrets.env_example_value",
            ".env.example",
            fixture(&["secret_false_positives", "env_example.txt"]),
        ),
        (
            "secrets.curl_auth_header",
            "docs/api.md",
            fixture(&["secret_false_positives", "api.md"]),
        ),
    ];
    for (rule_id, rel, text) in cases {
        let findings = full_scan(&[(rel, &text)]);
        let hits = of_rule(&findings, rule_id);
        assert!(
            hits.is_empty(),
            "{rule_id} at {rel}: placeholder must not be a Finding: {hits:#?}"
        );
    }
}

/// The four Rules must still report their vulnerable fixture exactly once.
#[test]
fn vulnerable_fixtures_report_once_after_placeholder_allow() {
    let cases = [
        (
            "secrets.cloudflare_api_key",
            "src/config.ts",
            fixture(&["secrets", "cloudflare-api-key", "vulnerable.txt"]),
        ),
        (
            "secrets.private_key",
            "src/key.pem",
            fixture(&["secrets", "private-key", "vulnerable.txt"]),
        ),
        (
            "secrets.env_example_value",
            ".env.example",
            fixture(&["secrets", "env-example-value", "vulnerable.txt"]),
        ),
        (
            "secrets.curl_auth_header",
            "src/deploy.sh",
            fixture(&["secrets", "curl-auth-header", "vulnerable.txt"]),
        ),
    ];
    for (rule_id, rel, text) in cases {
        let findings = full_scan(&[(rel, &text)]);
        let hits = of_rule(&findings, rule_id);
        assert_eq!(
            hits.len(),
            1,
            "{rule_id} at {rel}: vulnerable fixture must report once: {findings:#?}"
        );
    }
}

/// Through the full `scan_files` path, where risky locations raise secrets to
/// at least High: a loopback URL in `.env.sample` or a spec file stays Low
/// (#163 decision), while a remote URL there is still Critical.
#[test]
fn loopback_url_stays_low_in_risky_locations_through_a_full_scan() {
    use zwei_code::{ScanOpts, scan_files};
    use zwei_core::Target;
    let target = Target::Codebase {
        path: "x".into(),
        git_commit: None,
        files_scanned: 0,
        coverage: zwei_core::Coverage::default(),
    };
    let files = vec![
        (
            ".env.sample".to_string(),
            "DATABASE_URL=postgresql://postgres:postgres@127.0.0.1:5432/app\n".to_string(),
        ),
        (
            "src/db.spec.ts".to_string(),
            "const url = 'postgres://app:FAKEpass9x@localhost:5432/test';\n".to_string(),
        ),
        (
            "tests/remote.ts".to_string(),
            "const url = 'postgres://app:FAKEpass9x@db.internal:5432/app';\n".to_string(),
        ),
    ];
    let findings = scan_files(files, target, None, &ScanOpts::default(), &mut |_| {})
        .expect("scan")
        .findings;
    let sev = |file: &str, rule: &str| {
        findings
            .iter()
            .find(|f| f.rule_id == rule && f.location.as_ref().is_some_and(|l| l.file == file))
            .map(|f| f.severity)
    };
    let local = "secrets.database_url_password_local";
    assert_eq!(
        sev(".env.sample", local),
        Some(Severity::Low),
        "{findings:#?}"
    );
    assert_eq!(
        sev("src/db.spec.ts", local),
        Some(Severity::Low),
        "{findings:#?}"
    );
    assert_eq!(
        sev("tests/remote.ts", "secrets.database_url_password"),
        Some(Severity::Critical)
    );
    assert!(sev(".env.sample", "secrets.database_url_password").is_none());
}
