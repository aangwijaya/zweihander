//! Acceptance tests for A01: sensitive key values are masked in every
//! Finding snippet (and `Plain` evidence), even when no secrets Rule matched
//! them.

use std::path::PathBuf;

use zwei_code::sanitize::sanitize_line;
use zwei_code::{ScanOpts, scan_files};
use zwei_core::{Report, Severity, Target};

const AGENT_CONFIG: &str = "ai_leak.agent_config_in_web_root";
const COMPOSE_PORT: &str = "config.compose_db_port_public";

fn fixture(name: &str) -> String {
    let path: PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "tests",
        "fixtures",
        "snippet_sanitize",
        name,
    ]
    .iter()
    .collect();
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {name}: {e}"))
}

fn scan_one(path: &str, text: &str) -> Report {
    let target = Target::Codebase {
        path: ".".into(),
        git_commit: None,
        files_scanned: 0,
    };
    scan_files(
        vec![(path.to_string(), text.to_string())],
        target,
        None,
        &ScanOpts::default(),
        &mut |_| {},
    )
    .expect("scan_files")
}

fn hits<'a>(report: &'a Report, rule_id: &str) -> Vec<&'a zwei_core::Finding> {
    report
        .findings
        .iter()
        .filter(|f| f.rule_id == rule_id)
        .collect()
}

/// Every row of the table in the issue, through the public sanitizer.
#[test]
fn masks_the_value_of_a_sensitive_key_on_a_line() {
    let cases: &[(&str, &str, &str)] = &[
        (
            "json env with two values",
            r#"  "env": {"API_TOKEN": "_FAKE_mcp_value_one", "REGION": "eu-west-1"},"#,
            r#"  "env": {"API_TOKEN": "_FAK…(19)", "REGION": "eu-west-1"},"#,
        ),
        (
            "authorization bearer",
            r#"  "Authorization": "Bearer FAKE_bearer_value_9""#,
            r#"  "Authorization": "Bearer FAKE…(19)""#,
        ),
        (
            "yaml unquoted password",
            "      POSTGRES_PASSWORD: FAKEpw7",
            "      POSTGRES_PASSWORD: …(7)",
        ),
        (
            "js key with model and number",
            "  apiKey: 'FAKE_js_key_value', model: 'gpt-4o', max_tokens: 4096,",
            "  apiKey: 'FAKE…(17)', model: 'gpt-4o', max_tokens: 4096,",
        ),
        (
            "yaml quoted password with spaces",
            r#"Password: "FAKE pass phrase""#,
            r#"Password: "FAKE…(16)""#,
        ),
        (
            "env reference one",
            "DB_PASSWORD=${DB_PASSWORD}",
            "DB_PASSWORD=${DB_PASSWORD}",
        ),
        (
            "env reference two",
            "secret_key=$SECRET",
            "secret_key=$SECRET",
        ),
        (
            "placeholder",
            "password = <your password>",
            "password = <your password>",
        ),
        (
            "already masked",
            r#"export GITHUB_TOKEN="ghp_FAKE…(40)""#,
            r#"export GITHUB_TOKEN="ghp_FAKE…(40)""#,
        ),
    ];
    for (name, input, expected) in cases {
        let got = sanitize_line(input);
        assert!(
            got == *expected,
            "case `{name}`: sanitized line does not match"
        );
    }
}

#[test]
fn handles_quoted_and_unquoted_key_forms_and_token_schemes() {
    let cases: &[(&str, &str, &str)] = &[
        (
            "single-quoted json key and value",
            "'API_TOKEN': 'FAKE_single_value'",
            "'API_TOKEN': 'FAKE…(17)'",
        ),
        (
            "yaml quoted value",
            "token: \"FAKEyamlvalue\"",
            "token: \"FAKE…(13)\"",
        ),
        (
            "env assignment",
            "API_TOKEN=FAKE_env_value_9",
            "API_TOKEN=FAKE…(16)",
        ),
        (
            "toml spaced assignment",
            r#"password = "FAKE toml value""#,
            r#"password = "FAKE…(15)""#,
        ),
        (
            "shell export single quotes",
            "export ACCESS_KEY='FAKE_access_value'",
            "export ACCESS_KEY='FAKE…(17)'",
        ),
        (
            "header key with dashes",
            r#""X-Api-Key": "FAKE_header_value""#,
            r#""X-Api-Key": "FAKE…(17)""#,
        ),
        (
            "key with dot",
            "private.key: FAKE_private_value",
            "private.key: FAKE…(18)",
        ),
        (
            "basic scheme",
            "Authorization: Basic FAKE_basic_value_99",
            "Authorization: Basic FAKE…(19)",
        ),
        (
            "token scheme",
            "Authorization: Token FAKE_token_value_99",
            "Authorization: Token FAKE…(19)",
        ),
        (
            "unquoted bearer scheme",
            "Authorization: Bearer FAKE_bearer_value_9",
            "Authorization: Bearer FAKE…(19)",
        ),
    ];
    for (name, input, expected) in cases {
        let got = sanitize_line(input);
        assert!(
            got == *expected,
            "case `{name}`: sanitized line does not match"
        );
    }
}

#[test]
fn leaves_numbers_booleans_nulls_empty_values_and_references_readable() {
    let cases: &[(&str, &str)] = &[
        ("empty env value", "API_TOKEN="),
        ("empty quoted value", r#"API_TOKEN="""#),
        ("number", "max_tokens: 4096"),
        ("quoted boolean", r#"API_TOKEN: "true""#),
        ("unquoted boolean", "API_TOKEN: true"),
        ("false", "API_TOKEN: false"),
        ("null", "API_TOKEN: null"),
        ("braced env reference", r#""API_TOKEN": "${API_TOKEN}""#),
        (
            "template reference",
            r#""API_TOKEN": "${{ secrets.API_TOKEN }}""#,
        ),
        ("placeholder", r#"PASSWORD: "<placeholder>""#),
        ("short mask form", "API_TOKEN: …(7)"),
        (
            "non-sensitive keys",
            r#"{"command": "npx", "REGION": "eu-west-1", "model": "gpt-4o"}"#,
        ),
    ];
    for (name, input) in cases {
        let got = sanitize_line(input);
        assert!(got == *input, "case `{name}`: line must stay unchanged");
    }
}

#[test]
fn agent_config_finding_does_not_leak_unmatched_sensitive_values() {
    let report = scan_one("static/.mcp.json", &fixture("static/.mcp.json"));
    let found = hits(&report, AGENT_CONFIG);
    assert_eq!(
        found.len(),
        1,
        "reproduction 1: expected one agent-config Finding"
    );
    assert_eq!(
        found[0].severity,
        Severity::High,
        "reproduction 1: severity changed"
    );

    let json = serde_json::to_string(&report).expect("serialize report");
    for (name, value) in [
        ("first value", "_FAKE_mcp_value_one"),
        ("second value", "_FAKE_mcp_value_two"),
    ] {
        assert!(
            !json.contains(value),
            "reproduction 1: {name} leaked in JSON"
        );
    }
    assert!(
        json.contains("npx"),
        "reproduction 1: harmless command value disappeared"
    );
    assert!(
        json.contains("eu-west-1"),
        "reproduction 1: harmless region value disappeared"
    );
    let snippet = found[0]
        .location
        .as_ref()
        .expect("location")
        .snippet
        .join("\n");
    assert!(
        snippet.contains("_FAK…(19)"),
        "reproduction 1: masked value missing from snippet"
    );
}

#[test]
fn compose_finding_does_not_leak_sensitive_value_in_its_snippet() {
    let report = scan_one("docker-compose.yml", &fixture("docker-compose.yml"));
    let found = hits(&report, COMPOSE_PORT);
    assert_eq!(
        found.len(),
        1,
        "reproduction 2: expected one compose Finding"
    );
    assert_eq!(
        found[0].severity,
        Severity::Medium,
        "reproduction 2: severity changed"
    );

    let json = serde_json::to_string(&report).expect("serialize report");
    assert!(
        !json.contains("FAKEpw7"),
        "reproduction 2: password value leaked in JSON"
    );
    assert!(
        json.contains("image: postgres:16"),
        "reproduction 2: harmless image value disappeared"
    );
    let snippet = found[0]
        .location
        .as_ref()
        .expect("location")
        .snippet
        .join("\n");
    assert!(
        snippet.contains("POSTGRES_PASSWORD: …(7)"),
        "reproduction 2: masked value missing from snippet"
    );
}
