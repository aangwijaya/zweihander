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

fn assert_cases(cases: &[(&str, &str, &str)]) {
    for (name, input, expected) in cases {
        assert!(
            sanitize_line(input) == *expected,
            "case `{name}`: sanitized line does not match"
        );
    }
}

#[test]
fn masks_pairs_inside_strings() {
    assert_cases(&[
        (
            "compose list form",
            r#"  - "POSTGRES_PASSWORD=FAKEpw7""#,
            r#"  - "POSTGRES_PASSWORD=…(7)""#,
        ),
        (
            "mcp argument",
            r#""args": ["-y", "--api-key=FAKE_arg_value_1"]"#,
            r#""args": ["-y", "--api-key=FAKE…(16)"]"#,
        ),
        (
            "curl header",
            r#"curl -H "Authorization: Bearer FAKE_bearer_value_9" https://api.example.com"#,
            r#"curl -H "Authorization: Bearer FAKE…(19)" https://api.example.com"#,
        ),
        (
            "json in a string",
            r#""body": "{\"api_key\": \"FAKE_body_value_1\", \"n\": 1}""#,
            r#""body": "{\"api_key\": \"FAKE…(17)\", \"n\": 1}""#,
        ),
        (
            "pair in key position",
            r#"x ? "token=FAKEpw7" : y"#,
            r#"x ? "token=…(7)" : …(1)"#,
        ),
    ]);
}

#[test]
fn masks_arrays_and_values_with_quotes_or_commas() {
    assert_cases(&[
        (
            "array",
            r#"{"API_TOKEN": ["FAKE_a", "FAKE_b"], "REGION": ["eu-west-1"]}"#,
            r#"{"API_TOKEN": ["…(6)", "…(6)"], "REGION": ["eu-west-1"]}"#,
        ),
        (
            "nested array",
            "tokens: [[FAKE_a], [FAKE_b]] # note",
            "tokens: [[…(6)], […(6)]] # note",
        ),
        (
            "yaml doubled quote",
            "password: 'it''s FAKE' # note",
            "password: '…(10)' # note",
        ),
        (
            "triple quotes",
            r#"password = """FAKE_triple""""#,
            r#"password = """FA…(15)""#,
        ),
        (
            "comma inside an env value",
            "PASSWORD=FAKE,tail;end",
            "PASSWORD=FAKE…(13)",
        ),
    ]);
}

#[test]
fn comparisons_mask_only_string_literals() {
    assert_cases(&[
        (
            "undefined",
            "if (process.env.NEXT_PUBLIC_SECRET_KEY === undefined) {",
            "if (process.env.NEXT_PUBLIC_SECRET_KEY === undefined) {",
        ),
        ("variable", "if token != other:", "if token != other:"),
        ("path", "Token::new(x)", "Token::new(x)"),
        (
            "literal",
            r#"if password == "FAKEpw7":"#,
            r#"if password == "…(7)":"#,
        ),
        (
            "php array",
            "'password' => 'FAKEpw7',",
            "'password' => '…(7)',",
        ),
        ("go", r#"token := "FAKEpw7""#, r#"token := "…(7)""#),
    ]);
}

#[test]
fn environment_lookups_stay_readable_but_their_defaults_do_not() {
    for line in [
        "const secretKey = process.env.NEXT_PUBLIC_SECRET_KEY;",
        "const privateToken = import.meta.env.VITE_PRIVATE_TOKEN;",
        r#"api_key = os.environ["OPENAI_API_KEY"]"#,
        r#"api_key=os.getenv("OPENAI_API_KEY"), model="gpt-4o""#,
        r#"String token = System.getenv("TOKEN");"#,
        "token: ENV['TOKEN'], region: 'eu-west-1'",
        "{ apiKey: process.env.KEY, 'model': 'gpt-4o' }",
    ] {
        assert_eq!(sanitize_line(line), line);
    }
    assert_cases(&[
        (
            "js default",
            r#"const token = process.env.TOKEN || "FAKEpw7";"#,
            r#"const token = process.env.TOKEN || "…(7)";"#,
        ),
        (
            "python default",
            r#"password = os.getenv("PW", "FAKEpw7")"#,
            r#"password = os.getenv("PW", "…(7)")"#,
        ),
        (
            "python or",
            r#"password = os.environ.get("PW") or "FAKEpw7""#,
            r#"password = os.environ.get("PW") or "…(7)""#,
        ),
        (
            "compose default",
            "POSTGRES_PASSWORD: ${PW:-FAKEpw7}",
            "POSTGRES_PASSWORD: ${PW:-…(7)}",
        ),
    ]);
}

/// `Plain` evidence is the whole match of a non-secrets Rule.
#[test]
fn plain_evidence_does_not_leak_a_sensitive_value() {
    let extra = r#"
[[rule]]
id = "config.sanitize_probe"
category = "config"
severity = "low"
confidence = "high"
exposure = "local"
files = ["probe.conf"]
pattern = '(?m)^probe .*$'
cwe = ["CWE-200"]
message = { en = "probe", id = "probe" }
remediation = { en = "probe", id = "probe" }
"#;
    let opts = ScanOpts {
        extra_rules: zwei_code::rules::load_rules(extra, "test").expect("probe Rule"),
        ..ScanOpts::default()
    };
    let target = Target::Codebase {
        path: ".".into(),
        git_commit: None,
        files_scanned: 0,
    };
    let text = "probe region=eu-west-1 password=FAKEpw7\n".to_string();
    let report = scan_files(
        vec![("probe.conf".to_string(), text)],
        target,
        None,
        &opts,
        &mut |_| {},
    )
    .expect("scan_files");
    let found = hits(&report, "config.sanitize_probe");
    assert_eq!(found.len(), 1);
    let evidence = found[0].evidence.join("\n");
    assert!(!evidence.contains("FAKEpw7"), "value leaked in evidence");
    assert!(evidence.contains("region=eu-west-1 password=…(7)"));
}

/// Hostile input: no panic, no runaway recursion.
#[test]
fn odd_input_does_not_panic() {
    for unit in ["[", "\"", "'\"", "\\\"", "token=[", "token:é\\", "${", "{'"] {
        let _ = sanitize_line(&format!("token={}", unit.repeat(2000)));
        let _ = sanitize_line(&unit.repeat(2000));
    }
}

const VALUE: &str = "_FAKE_mcp_value_one";
const MASKED: &str = "_FAK…(19)";

#[test]
fn masks_separated_sensitive_values_in_all_nine_cases() {
    let cases: &[(&str, &str, &str, &str, Severity)] = &[
        (
            "case 1 flag then inline value",
            "static/.mcp.json",
            "cases/case1.mcp.json",
            AGENT_CONFIG,
            Severity::High,
        ),
        (
            "case 2 flag then next array item",
            "static/.mcp.json",
            "cases/case2.mcp.json",
            AGENT_CONFIG,
            Severity::High,
        ),
        (
            "case 3 json key then next-line string",
            "static/.mcp.json",
            "cases/case3.mcp.json",
            AGENT_CONFIG,
            Severity::High,
        ),
        (
            "case 4 multiline array under sensitive key",
            "static/.mcp.json",
            "cases/case4.mcp.json",
            AGENT_CONFIG,
            Severity::High,
        ),
        (
            "case 5 flag then value in a command",
            "docker-compose.yml",
            "cases/case5.yml",
            COMPOSE_PORT,
            Severity::Medium,
        ),
        (
            "case 6 flag then next yaml list item",
            "docker-compose.yml",
            "cases/case6.yml",
            COMPOSE_PORT,
            Severity::Medium,
        ),
        (
            "case 7 yaml block scalar under sensitive key",
            "docker-compose.yml",
            "cases/case7.yml",
            COMPOSE_PORT,
            Severity::Medium,
        ),
        (
            "case 8 name/value on one line",
            "docker-compose.yml",
            "cases/case8.yml",
            COMPOSE_PORT,
            Severity::Medium,
        ),
        (
            "case 9 name/value on two lines",
            "docker-compose.yml",
            "cases/case9.yml",
            COMPOSE_PORT,
            Severity::Medium,
        ),
    ];
    for (name, path, file, rule_id, severity) in cases {
        let report = scan_one(path, &fixture(file));
        let found = hits(&report, rule_id);
        assert_eq!(found.len(), 1, "case `{name}`: expected one Finding");
        assert_eq!(found[0].rule_id, *rule_id, "case `{name}`: rule id changed");
        assert_eq!(
            found[0].severity, *severity,
            "case `{name}`: severity changed"
        );
        let json = serde_json::to_string(&report).expect("serialize report");
        assert!(!json.contains(VALUE), "case `{name}`: value leaked in JSON");
        assert!(
            json.contains(MASKED),
            "case `{name}`: masked value missing from JSON"
        );
    }
}

#[test]
fn case_six_masks_value_when_flag_is_outside_the_snippet() {
    let report = scan_one("docker-compose.yml", &fixture("cases/case6.yml"));
    let found = hits(&report, COMPOSE_PORT);
    assert_eq!(found.len(), 1, "case 6: expected one Finding");
    let snippet = found[0]
        .location
        .as_ref()
        .expect("location")
        .snippet
        .join("\n");
    assert!(
        !snippet.contains("--password"),
        "case 6: flag must stay outside the snippet"
    );
    assert!(!snippet.contains(VALUE), "case 6: value leaked in snippet");
    assert!(
        snippet.contains(MASKED),
        "case 6: masked value missing from snippet"
    );
    let json = serde_json::to_string(&report).expect("serialize report");
    assert!(!json.contains(VALUE), "case 6: value leaked in JSON");
    assert!(
        json.contains(MASKED),
        "case 6: masked value missing from JSON"
    );
}

#[test]
fn readable_values_stay_readable_in_the_snippet() {
    let cases: &[(&str, &str, &str)] = &[
        (
            "empty env value before another key",
            "readable/empty-env.yml",
            "eu-west-1",
        ),
        (
            "empty yaml value before same-indent key",
            "readable/empty-yaml-same.yml",
            "eu-west-1",
        ),
        (
            "empty yaml value before lower-indent key",
            "readable/empty-yaml-lower.yml",
            "eu-west-1",
        ),
        (
            "mapping under sensitive key judged by own keys",
            "readable/mapping.yml",
            "eu-west-1",
        ),
        (
            "region flag and value",
            "readable/region-flag.yml",
            "eu-west-1",
        ),
        (
            "name and value pair with non-sensitive name",
            "readable/name-value.yml",
            "eu-west-1",
        ),
        (
            "reference under sensitive key",
            "readable/reference.yml",
            "${API_TOKEN}",
        ),
        (
            "placeholder under sensitive key",
            "readable/placeholder.yml",
            "<placeholder>",
        ),
        ("number under sensitive key", "readable/number.yml", "4096"),
        (
            "boolean under sensitive key",
            "readable/boolean.yml",
            "true",
        ),
    ];
    for (name, file, readable) in cases {
        let report = scan_one("docker-compose.yml", &fixture(file));
        let found = hits(&report, COMPOSE_PORT);
        assert_eq!(found.len(), 1, "readable `{name}`: expected one Finding");
        let snippet = found[0]
            .location
            .as_ref()
            .expect("location")
            .snippet
            .join("\n");
        assert!(
            snippet.contains(readable),
            "readable `{name}`: readable value missing from snippet"
        );
    }
}

#[test]
fn plain_evidence_masks_value_when_key_is_outside_the_match() {
    let extra = r#"
[[rule]]
id = "config.sanitize_probe"
category = "config"
severity = "low"
confidence = "high"
exposure = "local"
files = ["probe.conf"]
pattern = '(?m)^probe .*$'
cwe = ["CWE-200"]
message = { en = "probe", id = "probe" }
remediation = { en = "probe", id = "probe" }
"#;
    let opts = ScanOpts {
        extra_rules: zwei_code::rules::load_rules(extra, "test").expect("probe Rule"),
        ..ScanOpts::default()
    };
    let target = Target::Codebase {
        path: ".".into(),
        git_commit: None,
        files_scanned: 0,
    };
    let report = scan_files(
        vec![("probe.conf".to_string(), fixture("plain_evidence.conf"))],
        target,
        None,
        &opts,
        &mut |_| {},
    )
    .expect("scan_files");
    let found = hits(&report, "config.sanitize_probe");
    assert_eq!(found.len(), 1, "plain evidence: expected one Finding");
    let evidence = found[0].evidence.join("\n");
    assert!(
        !evidence.contains(VALUE),
        "plain evidence: value leaked in evidence"
    );
    assert!(
        evidence.contains(MASKED),
        "plain evidence: masked value missing from evidence"
    );
}

#[test]
fn crlf_input_masks_a_multiline_sensitive_value() {
    let crlf = fixture("cases/case3.mcp.json").replace('\n', "\r\n");
    let report = scan_one("static/.mcp.json", &crlf);
    let found = hits(&report, AGENT_CONFIG);
    assert_eq!(found.len(), 1, "crlf: expected one Finding");
    let json = serde_json::to_string(&report).expect("serialize report");
    assert!(!json.contains(VALUE), "crlf: value leaked in JSON");
    assert!(
        json.contains(MASKED),
        "crlf: masked value missing from JSON"
    );
}

#[test]
fn odd_whole_file_input_does_not_panic() {
    let cases = [
        "{\"API_TOKEN\":\n\"_FAKE_unclosed",
        "tokens: [\n  \"_FAKE_one\",\n  \"_FAKE_two",
        "API_TOKEN:",
        "args: [\"--api-key\",\n\"_FAKE_unclosed",
        "{\"name\": \"API_TOKEN\", \"value\": \"_FAKE_unclosed",
        "command: [\n  \"--password\",",
        "POSTGRES_PASSWORD: |\n  _FAKE_block",
        "tokens:\n  - _FAKE_list\n  - \"_FAKE_quote",
    ];
    for (index, text) in cases.iter().enumerate() {
        let _ = scan_one("static/.mcp.json", text);
        let _ = index;
    }
}

#[test]
fn key_name_as_sensitive_value_does_not_corrupt_its_key() {
    let report = scan_one(
        "docker-compose.yml",
        &fixture("regressions/key-as-value.yml"),
    );
    let found = hits(&report, COMPOSE_PORT);
    assert_eq!(found.len(), 1, "key-as-value: expected one Finding");
    let json = serde_json::to_string(&report).expect("serialize report");
    assert!(!json.contains(VALUE), "key-as-value: value leaked in JSON");
    let snippet = found[0]
        .location
        .as_ref()
        .expect("location")
        .snippet
        .join("\n");
    assert!(
        snippet.contains("POSTGRES_PASSWORD"),
        "key-as-value: key disappeared from snippet"
    );
    assert!(
        snippet.contains(MASKED),
        "key-as-value: masked value missing from snippet"
    );
}

#[test]
fn short_sensitive_value_does_not_break_a_longer_secret() {
    let token = format!("ghp_FAKE{}dbZZ", "AbCdEfGhIjKlMnOpQrStUvWxYz01");
    let text =
        fixture("regressions/short-value-substring.yml").replace("__FAKE_GITHUB_TOKEN__", &token);
    let report = scan_one("docker-compose.yml", &text);
    let found = hits(&report, COMPOSE_PORT);
    assert_eq!(found.len(), 1, "short-value: expected one Finding");
    let json = serde_json::to_string(&report).expect("serialize report");
    assert!(!json.contains(&token), "short-value: secret leaked in JSON");
    assert!(
        json.contains("ghp_…(40)"),
        "short-value: masked secret missing from JSON"
    );
}

#[test]
fn flags_inside_quoted_command_strings_are_masked() {
    for (name, file) in [
        ("quoted command", "regressions/quoted-command.yml"),
        ("sh -c", "regressions/quoted-sh-c.yml"),
    ] {
        let report = scan_one("docker-compose.yml", &fixture(file));
        let found = hits(&report, COMPOSE_PORT);
        assert_eq!(found.len(), 1, "case `{name}`: expected one Finding");
        let json = serde_json::to_string(&report).expect("serialize report");
        assert!(!json.contains(VALUE), "case `{name}`: value leaked in JSON");
        assert!(
            json.contains(MASKED),
            "case `{name}`: masked value missing from JSON"
        );
    }
}

#[test]
fn unquoted_flag_values_include_colons_and_equals() {
    for (name, file, tail, masked) in [
        ("colon", "regressions/flag-colon.yml", ":tail", "_FAK…(24)"),
        (
            "equals",
            "regressions/flag-equals.yml",
            "=tail",
            "_FAK…(24)",
        ),
        ("comma", "regressions/flag-comma.yml", ",tail", "_FAK…(24)"),
        (
            "bracket",
            "regressions/flag-bracket.yml",
            "[tail]",
            "_FAK…(25)",
        ),
    ] {
        let report = scan_one("docker-compose.yml", &fixture(file));
        let found = hits(&report, COMPOSE_PORT);
        assert_eq!(found.len(), 1, "case `{name}`: expected one Finding");
        let json = serde_json::to_string(&report).expect("serialize report");
        assert!(
            !json.contains(tail),
            "case `{name}`: value tail leaked in JSON"
        );
        assert!(
            json.contains(masked),
            "case `{name}`: masked value missing from JSON"
        );
        assert!(
            json.contains("eu-west-1"),
            "case `{name}`: region disappeared"
        );
    }
    let report = scan_one(
        "docker-compose.yml",
        &fixture("regressions/flag-flow-unquoted.yml"),
    );
    let found = hits(&report, COMPOSE_PORT);
    assert_eq!(found.len(), 1, "flow unquoted: expected one Finding");
    let json = serde_json::to_string(&report).expect("serialize report");
    assert!(!json.contains(VALUE), "flow unquoted: value leaked in JSON");
    assert!(
        json.contains(MASKED),
        "flow unquoted: masked value missing from JSON"
    );
}

#[test]
fn name_value_scalars_mask_whole_plain_scalar() {
    for (name, file, tail, masked) in [
        (
            "colon",
            "regressions/name-value-colon.yml",
            ":tail",
            "_FAK…(24)",
        ),
        (
            "spaces",
            "regressions/name-value-spaces.yml",
            "first second",
            "_FAK…(32)",
        ),
    ] {
        let report = scan_one("docker-compose.yml", &fixture(file));
        let found = hits(&report, COMPOSE_PORT);
        assert_eq!(found.len(), 1, "case `{name}`: expected one Finding");
        let json = serde_json::to_string(&report).expect("serialize report");
        assert!(
            !json.contains(tail),
            "case `{name}`: value tail leaked in JSON"
        );
        assert!(
            json.contains(masked),
            "case `{name}`: masked value missing from JSON"
        );
    }
}

#[test]
fn plain_scalars_with_colons_under_sensitive_keys_are_masked() {
    for (name, file) in [
        ("list item", "regressions/plain-colon-list.yml"),
        ("next line", "regressions/plain-colon-next-line.yml"),
    ] {
        let report = scan_one("docker-compose.yml", &fixture(file));
        let found = hits(&report, COMPOSE_PORT);
        assert_eq!(found.len(), 1, "case `{name}`: expected one Finding");
        let json = serde_json::to_string(&report).expect("serialize report");
        assert!(
            !json.contains("FAKE_mcp_value_one"),
            "case `{name}`: value leaked in JSON"
        );
        assert!(
            json.contains("user…(23)"),
            "case `{name}`: masked value missing from JSON"
        );
    }
}

#[test]
fn secrets_list_entry_does_not_corrupt_a_sensitive_key() {
    let report = scan_one(
        "docker-compose.yml",
        &fixture("regressions/secrets-list-key-suffix.yml"),
    );
    let found = hits(&report, COMPOSE_PORT);
    assert_eq!(
        found.len(),
        1,
        "secrets-list key suffix: expected one Finding"
    );
    let json = serde_json::to_string(&report).expect("serialize report");
    assert!(
        !json.contains(VALUE),
        "secrets-list key suffix: value leaked in JSON"
    );
    assert!(
        json.contains(MASKED),
        "secrets-list key suffix: masked value missing from JSON"
    );
    let snippet = found[0]
        .location
        .as_ref()
        .expect("location")
        .snippet
        .join("\n");
    assert!(
        snippet.contains("API_TOKEN"),
        "secrets-list key suffix: key disappeared from snippet"
    );
}

#[test]
fn secrets_list_entry_suffix_does_not_defeat_value_masking() {
    let report = scan_one(
        "docker-compose.yml",
        &fixture("regressions/secrets-list-value-suffix.yml"),
    );
    let found = hits(&report, COMPOSE_PORT);
    assert_eq!(
        found.len(),
        1,
        "secrets-list value suffix: expected one Finding"
    );
    let json = serde_json::to_string(&report).expect("serialize report");
    assert!(
        !json.contains("FAKE_supersecret"),
        "secrets-list value suffix: value leaked in JSON"
    );
    assert!(
        json.contains("FAKE…(18)"),
        "secrets-list value suffix: masked value missing from JSON"
    );
}

#[test]
fn many_unclosed_flow_arrays_do_not_blow_up() {
    let line = "token: [a\n";
    let mut text = String::with_capacity(1024 * 1024 + 64);
    while text.len() < 1024 * 1024 {
        text.push_str(line);
    }
    text.push_str("    ports:\n      - \"0.0.0.0:5432:5432\"\n");
    let report = scan_one("docker-compose.yml", &text);
    assert_eq!(
        hits(&report, COMPOSE_PORT).len(),
        1,
        "unclosed arrays: expected one Finding"
    );
}
