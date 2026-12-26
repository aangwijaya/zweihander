//! Acceptance tests for M7B.4: login, session and CORS auth Rules.

use std::path::{Path, PathBuf};

use zwei_code::rules::{Rule, embedded_rules};
use zwei_code::secrets::{Lang, scan_text};
use zwei_code::{ScanOpts, scan_files};
use zwei_core::report::markdown::to_markdown;
use zwei_core::report::sarif::to_sarif;
use zwei_core::{Category, Confidence, Exposure, Finding, Report, Severity, Target};

const JWT_NONE: &str = "auth.jwt_none_algorithm";
const JWT_CHECK: &str = "auth.jwt_check_disabled";
const CORS: &str = "auth.cors_any_origin_with_credentials";
const SESSION: &str = "auth.session_secret_in_code";
const DJANGO: &str = "auth.django_insecure_secret_key";
const TOKEN_COOKIE: &str = "auth.token_cookie_readable_by_scripts";

fn fixture(name: &str) -> String {
    let path: PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "tests",
        "fixtures",
        "auth",
        name,
    ]
    .iter()
    .collect();
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn rules() -> Vec<Rule> {
    embedded_rules().expect("embedded rules load")
}

fn scan(name: &str, path: &str) -> Vec<Finding> {
    scan_text(&rules(), path, &fixture(name), Lang::En)
}

fn count(findings: &[Finding], rule: &str) -> usize {
    findings.iter().filter(|f| f.rule_id == rule).count()
}

#[track_caller]
fn assert_fires(rule: &str, name: &str, path: &str) {
    let findings = scan(name, path);
    assert!(
        count(&findings, rule) > 0,
        "{name} at {path} must produce `{rule}`: {findings:#?}"
    );
}

#[track_caller]
fn assert_clean(rule: &str, name: &str, path: &str) {
    let findings = scan(name, path);
    assert_eq!(
        count(&findings, rule),
        0,
        "{name} at {path} must not produce `{rule}`: {findings:#?}"
    );
}

#[test]
fn auth_rules_have_expected_metadata() {
    let rules = rules();
    let expected: &[(&str, Severity, Confidence, Exposure, &str)] = &[
        (
            JWT_NONE,
            Severity::High,
            Confidence::High,
            Exposure::Internet,
            "CWE-347",
        ),
        (
            JWT_CHECK,
            Severity::Medium,
            Confidence::Medium,
            Exposure::Internet,
            "CWE-347",
        ),
        (
            CORS,
            Severity::High,
            Confidence::Medium,
            Exposure::Internet,
            "CWE-942",
        ),
        (
            SESSION,
            Severity::High,
            Confidence::Medium,
            Exposure::Internet,
            "CWE-798",
        ),
        (
            DJANGO,
            Severity::High,
            Confidence::High,
            Exposure::Internet,
            "CWE-798",
        ),
        (
            TOKEN_COOKIE,
            Severity::Medium,
            Confidence::Medium,
            Exposure::Internet,
            "CWE-1004",
        ),
    ];
    for &(id, severity, confidence, exposure, cwe) in expected {
        let rule = rules
            .iter()
            .find(|rule| rule.id == id)
            .unwrap_or_else(|| panic!("missing embedded rule `{id}`"));
        assert_eq!(rule.category, Category::Auth, "{id}");
        assert_eq!(rule.severity, severity, "{id}");
        assert_eq!(rule.confidence, confidence, "{id}");
        assert_eq!(rule.exposure, exposure, "{id}");
        assert_eq!(rule.cwe, vec![cwe], "{id}");
        assert!(rule.source.is_some(), "{id}");
        assert!(
            !rule.message.en.is_empty() && !rule.message.id.is_empty(),
            "{id}"
        );
        assert!(
            !rule.remediation.en.is_empty() && !rule.remediation.id.is_empty(),
            "{id}"
        );
        let description = rule
            .description
            .as_ref()
            .unwrap_or_else(|| panic!("{id}: description"));
        assert!(
            !description.en.is_empty() && !description.id.is_empty(),
            "{id}"
        );
    }
}

#[test]
fn jwt_none_algorithm_fires_on_each_language_form() {
    for (name, path) in [
        ("jwt_none_algorithm/js_vulnerable.js", "src/auth.js"),
        ("jwt_none_algorithm/array_vulnerable.js", "src/auth.js"),
        ("jwt_none_algorithm/ts_vulnerable.ts", "src/auth.ts"),
        ("jwt_none_algorithm/py_vulnerable.py", "auth.py"),
    ] {
        assert_fires(JWT_NONE, name, path);
    }
    for (name, path) in [
        ("jwt_none_algorithm/js_safe.js", "src/auth.js"),
        ("jwt_none_algorithm/ts_safe.ts", "src/auth.ts"),
        ("jwt_none_algorithm/py_safe.py", "auth.py"),
    ] {
        assert_clean(JWT_NONE, name, path);
    }
}

#[test]
fn jwt_check_disabled_fires_on_each_language_form() {
    for (name, path) in [
        ("jwt_check_disabled/js_vulnerable.js", "src/auth.js"),
        ("jwt_check_disabled/js_quoted_vulnerable.js", "src/auth.js"),
        ("jwt_check_disabled/py_vulnerable.py", "auth.py"),
        ("jwt_check_disabled/py_single_vulnerable.py", "auth.py"),
    ] {
        assert_fires(JWT_CHECK, name, path);
    }
    for (name, path) in [
        ("jwt_check_disabled/js_safe.js", "src/auth.js"),
        ("jwt_check_disabled/js_quoted_safe.js", "src/auth.js"),
        ("jwt_check_disabled/py_safe.py", "auth.py"),
        ("jwt_check_disabled/py_single_safe.py", "auth.py"),
    ] {
        assert_clean(JWT_CHECK, name, path);
    }
}

/// CORS both key orders, multi-line objects, Starlette and Django.
#[test]
fn cors_any_origin_with_credentials_fires_on_both_orders_and_multiline() {
    for (name, path) in [
        (
            "cors_any_origin_with_credentials/express_origin_first_vulnerable.js",
            "src/app.js",
        ),
        (
            "cors_any_origin_with_credentials/express_credentials_first_vulnerable.js",
            "src/app.js",
        ),
        (
            "cors_any_origin_with_credentials/express_multiline_origin_first_vulnerable.js",
            "src/app.js",
        ),
        (
            "cors_any_origin_with_credentials/express_multiline_credentials_first_vulnerable.js",
            "src/app.js",
        ),
        (
            "cors_any_origin_with_credentials/starlette_origin_first_vulnerable.py",
            "main.py",
        ),
        (
            "cors_any_origin_with_credentials/starlette_credentials_first_vulnerable.py",
            "main.py",
        ),
        (
            "cors_any_origin_with_credentials/starlette_multiline_vulnerable.py",
            "main.py",
        ),
        (
            "cors_any_origin_with_credentials/django_all_first_vulnerable.py",
            "settings.py",
        ),
        (
            "cors_any_origin_with_credentials/django_credentials_first_vulnerable.py",
            "settings.py",
        ),
    ] {
        assert_fires(CORS, name, path);
    }
    for (name, path) in [
        (
            "cors_any_origin_with_credentials/express_safe.js",
            "src/app.js",
        ),
        (
            "cors_any_origin_with_credentials/express_credentials_false_safe.js",
            "src/app.js",
        ),
        (
            "cors_any_origin_with_credentials/express_explicit_origin_safe.js",
            "src/app.js",
        ),
        (
            "cors_any_origin_with_credentials/starlette_origin_only_safe.py",
            "main.py",
        ),
        (
            "cors_any_origin_with_credentials/starlette_explicit_origin_safe.py",
            "main.py",
        ),
        (
            "cors_any_origin_with_credentials/starlette_credentials_false_safe.py",
            "main.py",
        ),
        (
            "cors_any_origin_with_credentials/django_all_only_safe.py",
            "settings.py",
        ),
        (
            "cors_any_origin_with_credentials/django_credentials_only_safe.py",
            "settings.py",
        ),
        (
            "cors_any_origin_with_credentials/django_allow_all_false_safe.py",
            "settings.py",
        ),
    ] {
        assert_clean(CORS, name, path);
    }
}

#[test]
fn session_secret_in_code_fires_and_ignores_environment_reference() {
    for (name, path) in [
        ("session_secret_in_code/vulnerable_double.js", "src/app.js"),
        ("session_secret_in_code/vulnerable_single.ts", "src/app.ts"),
        (
            "session_secret_in_code/vulnerable_multiline.js",
            "src/app.js",
        ),
    ] {
        assert_fires(SESSION, name, path);
    }
    for (name, path) in [
        ("session_secret_in_code/safe_env.js", "src/app.js"),
        ("session_secret_in_code/safe_config.ts", "src/app.ts"),
    ] {
        assert_clean(SESSION, name, path);
    }
}

#[test]
fn django_insecure_secret_key_fires_on_settings_paths_only() {
    let name = "django_insecure_secret_key/vulnerable/settings.py";
    assert_fires(DJANGO, name, "settings.py");
    assert_fires(DJANGO, name, "settings/prod.py");
    assert_fires(DJANGO, name, "project/settings.py");
    assert_fires(DJANGO, name, "project/settings/base.py");
    assert_fires(DJANGO, name, "mysite/settings/prod.py");
    assert_clean(DJANGO, name, "app.py");
    assert_clean(DJANGO, name, "project/other.py");
    assert_clean(DJANGO, name, "mysite/settings_other/prod.py");

    let safe = "django_insecure_secret_key/safe/settings.py";
    assert_clean(DJANGO, safe, "settings.py");
    assert_clean(DJANGO, safe, "settings/prod.py");
    assert_clean(DJANGO, safe, "project/settings/base.py");
    assert_clean(DJANGO, safe, "mysite/settings/prod.py");
}

#[test]
fn auth_rules_respect_their_file_globs() {
    assert_clean(
        JWT_NONE,
        "jwt_none_algorithm/js_vulnerable.js",
        "src/auth.go",
    );
    assert_clean(
        JWT_CHECK,
        "jwt_check_disabled/js_vulnerable.js",
        "src/auth.go",
    );
    assert_clean(
        CORS,
        "cors_any_origin_with_credentials/express_origin_first_vulnerable.js",
        "src/app.go",
    );
    assert_clean(
        SESSION,
        "session_secret_in_code/vulnerable_double.js",
        "src/app.py",
    );
    assert_clean(
        TOKEN_COOKIE,
        "token_cookie_readable_by_scripts/res_cookie_vulnerable.js",
        "src/app.go",
    );
}

#[test]
fn token_cookie_readable_by_scripts_fires_on_each_form() {
    for (name, path) in [
        (
            "token_cookie_readable_by_scripts/res_cookie_vulnerable.js",
            "src/app.js",
        ),
        (
            "token_cookie_readable_by_scripts/cookies_set_vulnerable.js",
            "src/app.js",
        ),
        (
            "token_cookie_readable_by_scripts/cookies_call_set_vulnerable.js",
            "src/app.js",
        ),
        (
            "token_cookie_readable_by_scripts/await_cookies_set_vulnerable.ts",
            "src/auth.ts",
        ),
        (
            "token_cookie_readable_by_scripts/object_form_vulnerable.js",
            "src/app.js",
        ),
        (
            "token_cookie_readable_by_scripts/set_cookie_helper_vulnerable.js",
            "src/app.js",
        ),
        (
            "token_cookie_readable_by_scripts/express_session_vulnerable.js",
            "src/app.js",
        ),
        (
            "token_cookie_readable_by_scripts/cookie_session_vulnerable.js",
            "src/app.js",
        ),
        (
            "token_cookie_readable_by_scripts/set_cookie_one_line_vulnerable.py",
            "app.py",
        ),
        (
            "token_cookie_readable_by_scripts/set_cookie_multiline_vulnerable.py",
            "app.py",
        ),
        (
            "token_cookie_readable_by_scripts/django_setting_vulnerable.py",
            "settings.py",
        ),
        (
            "token_cookie_readable_by_scripts/flask_key_vulnerable.py",
            "app.py",
        ),
        (
            "token_cookie_readable_by_scripts/flask_keyword_vulnerable.py",
            "app.py",
        ),
        (
            "token_cookie_readable_by_scripts/value_token_vulnerable.js",
            "src/app.js",
        ),
        (
            "token_cookie_readable_by_scripts/value_only_token_vulnerable.js",
            "src/app.js",
        ),
        (
            "token_cookie_readable_by_scripts/template_value_vulnerable.js",
            "src/app.js",
        ),
        (
            "token_cookie_readable_by_scripts/conditional_httponly_vulnerable.js",
            "src/app.js",
        ),
        (
            "token_cookie_readable_by_scripts/cookie_session_keys_after_vulnerable.js",
            "src/app.js",
        ),
        (
            "token_cookie_readable_by_scripts/object_form_value_after_vulnerable.js",
            "src/app.js",
        ),
        (
            "token_cookie_readable_by_scripts/set_cookie_value_after_one_line_vulnerable.py",
            "app.py",
        ),
        (
            "token_cookie_readable_by_scripts/set_cookie_value_after_multiline_vulnerable.py",
            "app.py",
        ),
    ] {
        assert_fires(TOKEN_COOKIE, name, path);
    }
}

#[test]
fn token_cookie_readable_by_scripts_ignores_safe_forms() {
    for (name, path) in [
        (
            "token_cookie_readable_by_scripts/res_cookie_safe.js",
            "src/app.js",
        ),
        (
            "token_cookie_readable_by_scripts/cookies_set_safe.js",
            "src/app.js",
        ),
        (
            "token_cookie_readable_by_scripts/cookies_call_set_safe.js",
            "src/app.js",
        ),
        (
            "token_cookie_readable_by_scripts/await_cookies_set_safe.ts",
            "src/auth.ts",
        ),
        (
            "token_cookie_readable_by_scripts/object_form_safe.js",
            "src/app.js",
        ),
        (
            "token_cookie_readable_by_scripts/set_cookie_helper_safe.js",
            "src/app.js",
        ),
        (
            "token_cookie_readable_by_scripts/express_session_safe.js",
            "src/app.js",
        ),
        (
            "token_cookie_readable_by_scripts/cookie_session_safe.js",
            "src/app.js",
        ),
        (
            "token_cookie_readable_by_scripts/set_cookie_one_line_safe.py",
            "app.py",
        ),
        (
            "token_cookie_readable_by_scripts/set_cookie_multiline_safe.py",
            "app.py",
        ),
        (
            "token_cookie_readable_by_scripts/django_setting_safe.py",
            "settings.py",
        ),
        (
            "token_cookie_readable_by_scripts/flask_key_safe.py",
            "app.py",
        ),
        (
            "token_cookie_readable_by_scripts/flask_keyword_safe.py",
            "app.py",
        ),
        (
            "token_cookie_readable_by_scripts/no_httponly_safe.js",
            "src/app.js",
        ),
    ] {
        assert_clean(TOKEN_COOKIE, name, path);
    }
}

#[test]
fn token_cookie_readable_by_scripts_ignores_non_token_cookies_and_comments() {
    for (name, path) in [
        (
            "token_cookie_readable_by_scripts/theme_safe.js",
            "src/app.js",
        ),
        (
            "token_cookie_readable_by_scripts/redirect_uri_safe.js",
            "src/app.js",
        ),
        (
            "token_cookie_readable_by_scripts/author_safe.js",
            "src/app.js",
        ),
        (
            "token_cookie_readable_by_scripts/format_safe.js",
            "src/app.js",
        ),
        (
            "token_cookie_readable_by_scripts/tokens_seen_safe.js",
            "src/app.js",
        ),
        (
            "token_cookie_readable_by_scripts/expires_token_variable_safe.js",
            "src/app.js",
        ),
        (
            "token_cookie_readable_by_scripts/django_comment_safe.py",
            "settings.py",
        ),
        (
            "token_cookie_readable_by_scripts/csrf_setting_safe.py",
            "settings.py",
        ),
        (
            "token_cookie_readable_by_scripts/followed_theme_semicolon_safe.js",
            "src/app.js",
        ),
        (
            "token_cookie_readable_by_scripts/followed_theme_newline_safe.js",
            "src/app.js",
        ),
        (
            "token_cookie_readable_by_scripts/csrf_cookie_safe.js",
            "src/app.js",
        ),
        (
            "token_cookie_readable_by_scripts/has_session_safe.js",
            "src/app.js",
        ),
        (
            "token_cookie_readable_by_scripts/clear_cookie_safe.js",
            "src/app.js",
        ),
    ] {
        assert_clean(TOKEN_COOKIE, name, path);
    }
}

/// No snippet, evidence, Report JSON, SARIF or Markdown of a session or Django
/// secret carries the value in clear text.
#[test]
fn session_and_django_secrets_are_masked_everywhere() {
    const SESSION_SECRET: &str = "FAKEsessionSecret1234567890";
    const SESSION_MASK: &str = "FAKE…(27)";
    const DJANGO_SECRET: &str = "django-insecure-FAKEexamplekey1234567890";
    const DJANGO_MASK: &str = "djan…(40)";
    let cases: &[(&str, &str, &str, &str, &str)] = &[
        (
            "src/app.js",
            "session_secret_in_code/vulnerable_double.js",
            SESSION,
            SESSION_SECRET,
            SESSION_MASK,
        ),
        (
            "src/app.ts",
            "session_secret_in_code/vulnerable_single.ts",
            SESSION,
            SESSION_SECRET,
            SESSION_MASK,
        ),
        (
            "src/app.js",
            "session_secret_in_code/vulnerable_multiline.js",
            SESSION,
            SESSION_SECRET,
            SESSION_MASK,
        ),
        (
            "settings.py",
            "django_insecure_secret_key/vulnerable/settings.py",
            DJANGO,
            DJANGO_SECRET,
            DJANGO_MASK,
        ),
        (
            "settings/prod.py",
            "django_insecure_secret_key/vulnerable/settings.py",
            DJANGO,
            DJANGO_SECRET,
            DJANGO_MASK,
        ),
    ];
    for &(path, name, rule_id, secret, expected_evidence) in cases {
        let report = scan_report(&[(path.to_string(), fixture(name))]);
        let hits: Vec<&Finding> = report
            .findings
            .iter()
            .filter(|f| f.rule_id == rule_id)
            .collect();
        assert!(!hits.is_empty(), "{name} at {path}: no `{rule_id}` Finding");
        for finding in hits {
            let snippet = finding
                .location
                .as_ref()
                .expect("location")
                .snippet
                .join("\n");
            let evidence = finding.evidence.join("\n");
            assert!(
                !snippet.contains(secret),
                "{name}: snippet leaked: {snippet}"
            );
            assert!(
                !evidence.contains(secret),
                "{name}: evidence leaked: {evidence}"
            );
            assert_eq!(
                finding.evidence,
                vec![expected_evidence.to_string()],
                "{name}: evidence must be the masked secret itself"
            );
        }
        let json = serde_json::to_string(&report).expect("serialize report");
        assert!(!json.contains(secret), "{name}: JSON leaked");
        let sarif = to_sarif(&report);
        assert!(!sarif.contains(secret), "{name}: SARIF leaked");
        let markdown = to_markdown(&report, Lang::En);
        assert!(!markdown.contains(secret), "{name}: Markdown leaked");
    }
}

/// What follows `httpOnly: false` neither hides the Finding nor ends up in
/// the evidence, and only values are masked there.
#[test]
fn token_cookie_match_ends_at_the_option() {
    for (name, path, evidence) in [
        (
            "csrf_option_after_vulnerable.py",
            "app.py",
            "app.config.update(SESSION_COOKIE_HTTPONLY=False",
        ),
        (
            "csrf_comment_after_vulnerable.py",
            "settings.py",
            "SESSION_COOKIE_HTTPONLY = False",
        ),
        (
            "csrf_comment_after_vulnerable.js",
            "src/app.js",
            ".cookie('token', t, {",
        ),
        (
            "nested_store_after_vulnerable.js",
            "src/app.js",
            "session({",
        ),
        (
            "paren_comment_after_vulnerable.py",
            "app.py",
            ".set_cookie(",
        ),
        (
            "res_cookie_vulnerable.js",
            "src/app.js",
            ".cookie('session', 'FAKE…(21)', { httpOnly: false",
        ),
    ] {
        let text = fixture(&format!("token_cookie_readable_by_scripts/{name}"));
        let report = scan_report(&[(path.to_string(), text)]);
        let hits: Vec<&Finding> = report
            .findings
            .iter()
            .filter(|f| f.rule_id == TOKEN_COOKIE)
            .collect();
        assert_eq!(hits.len(), 1, "{name}: {:#?}", report.findings);
        assert!(
            hits[0].evidence[0].starts_with(evidence),
            "{name}: {:?}",
            hits[0].evidence
        );
    }
}

/// A cookie value next to a Finding of another Rule is masked too.
#[test]
fn token_cookie_value_near_another_finding_is_masked() {
    let text = fixture("token_cookie_readable_by_scripts/other_rule_nearby.js");
    let report = scan_report(&[("src/app.js".to_string(), text)]);
    assert!(report.findings.iter().any(|f| f.rule_id == JWT_CHECK));
    let json = serde_json::to_string(&report).expect("serialize report");
    assert!(!json.contains("FAKEtokenEXAMPLE123"), "{json}");
}

/// Values inside a flagged cookie form are masked in snippet, evidence,
/// Report JSON, SARIF and Markdown.
#[test]
fn token_cookie_values_are_masked_everywhere() {
    let cases: &[(&str, &str, &str)] = &[
        (
            "src/app.js",
            "token_cookie_readable_by_scripts/res_cookie_vulnerable.js",
            "FAKEsessionEXAMPLE123",
        ),
        (
            "src/app.js",
            "token_cookie_readable_by_scripts/cookies_set_vulnerable.js",
            "FAKEtokenEXAMPLE123",
        ),
        (
            "src/app.js",
            "token_cookie_readable_by_scripts/cookies_call_set_vulnerable.js",
            "FAKEtokenEXAMPLE123",
        ),
        (
            "src/auth.ts",
            "token_cookie_readable_by_scripts/await_cookies_set_vulnerable.ts",
            "FAKEsessionEXAMPLE123",
        ),
        (
            "src/app.js",
            "token_cookie_readable_by_scripts/object_form_vulnerable.js",
            "FAKEtokenEXAMPLE123",
        ),
        (
            "src/app.js",
            "token_cookie_readable_by_scripts/set_cookie_helper_vulnerable.js",
            "FAKEsessionEXAMPLE123",
        ),
        (
            "src/app.js",
            "token_cookie_readable_by_scripts/express_session_vulnerable.js",
            "FAKEsecretEXAMPLE123",
        ),
        (
            "src/app.js",
            "token_cookie_readable_by_scripts/cookie_session_vulnerable.js",
            "FAKEkeyEXAMPLE123",
        ),
        (
            "src/app.js",
            "token_cookie_readable_by_scripts/escaped_value_vulnerable.js",
            "tokenEXAMPLE123",
        ),
        (
            "app.py",
            "token_cookie_readable_by_scripts/set_cookie_one_line_vulnerable.py",
            "FAKEsessionEXAMPLE123",
        ),
        (
            "app.py",
            "token_cookie_readable_by_scripts/set_cookie_multiline_vulnerable.py",
            "FAKEsessionEXAMPLE123",
        ),
        (
            "src/app.js",
            "token_cookie_readable_by_scripts/conditional_httponly_vulnerable.js",
            "FAKEtokenEXAMPLE123",
        ),
        (
            "src/app.js",
            "token_cookie_readable_by_scripts/cookie_session_keys_after_vulnerable.js",
            "FAKEsigningkeyEXAMPLE123",
        ),
        (
            "src/app.js",
            "token_cookie_readable_by_scripts/object_form_value_after_vulnerable.js",
            "FAKEcookievalueEXAMPLE123",
        ),
        (
            "app.py",
            "token_cookie_readable_by_scripts/set_cookie_value_after_one_line_vulnerable.py",
            "FAKEcookievalueEXAMPLE123",
        ),
        (
            "app.py",
            "token_cookie_readable_by_scripts/set_cookie_value_after_multiline_vulnerable.py",
            "FAKEcookievalueEXAMPLE123",
        ),
    ];
    for &(path, name, value) in cases {
        let report = scan_report(&[(path.to_string(), fixture(name))]);
        let hits: Vec<&Finding> = report
            .findings
            .iter()
            .filter(|f| f.rule_id == TOKEN_COOKIE)
            .collect();
        assert!(
            !hits.is_empty(),
            "{name} at {path}: no `{TOKEN_COOKIE}` Finding"
        );
        for finding in hits {
            let snippet = finding
                .location
                .as_ref()
                .expect("location")
                .snippet
                .join("\n");
            let evidence = finding.evidence.join("\n");
            assert!(
                !snippet.contains(value),
                "{name}: snippet leaked {value}: {snippet}"
            );
            assert!(
                !evidence.contains(value),
                "{name}: evidence leaked {value}: {evidence}"
            );
            assert!(
                snippet.contains('…'),
                "{name}: snippet must mask the match: {snippet}"
            );
        }
        let json = serde_json::to_string(&report).expect("serialize report");
        assert!(!json.contains(value), "{name}: JSON leaked {value}");
        let sarif = to_sarif(&report);
        assert!(!sarif.contains(value), "{name}: SARIF leaked {value}");
        let markdown = to_markdown(&report, Lang::En);
        assert!(!markdown.contains(value), "{name}: Markdown leaked {value}");
    }
}

fn scan_report(files: &[(String, String)]) -> Report {
    let target = Target::Codebase {
        path: ".".into(),
        git_commit: None,
        files_scanned: 0,
        coverage: zwei_core::Coverage::default(),
    };
    scan_files(
        files.to_vec(),
        target,
        None,
        &ScanOpts::default(),
        &mut |_| {},
    )
    .expect("scan_files")
}

fn fixture_files(dir: &Path, base: &Path, out: &mut Vec<(String, String)>) {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("read {}: {e}", dir.display()))
        .map(|entry| entry.expect("fixture entry").path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            fixture_files(&path, base, out);
        } else {
            let rel = path
                .strip_prefix(base)
                .expect("under fixture root")
                .to_string_lossy()
                .replace('\\', "/");
            let text = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
            out.push((rel, text));
        }
    }
}

/// Every auth fixture gives the same Findings with LF and CRLF line endings.
#[test]
fn crlf_gives_the_same_result_as_lf() {
    let base: PathBuf = [env!("CARGO_MANIFEST_DIR"), "tests", "fixtures", "auth"]
        .iter()
        .collect();
    let mut files = Vec::new();
    fixture_files(&base, &base, &mut files);
    assert!(!files.is_empty(), "no auth fixtures");

    let lf_files: Vec<(String, String)> = files
        .iter()
        .map(|(path, text)| (path.clone(), text.replace("\r\n", "\n")))
        .collect();
    let crlf_files: Vec<(String, String)> = lf_files
        .iter()
        .map(|(path, text)| (path.clone(), text.replace('\n', "\r\n")))
        .collect();

    let lf = scan_report(&lf_files);
    let crlf = scan_report(&crlf_files);
    assert!(lf.findings.iter().any(|f| f.rule_id == SESSION));
    assert!(lf.findings.iter().any(|f| f.rule_id == DJANGO));
    assert!(lf.findings.iter().any(|f| f.rule_id == TOKEN_COOKIE));
    assert_eq!(lf.findings, crlf.findings, "Findings differ");
    assert_eq!(lf.suppressed, crlf.suppressed, "Suppressions differ");
}
