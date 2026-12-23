//! Acceptance tests for M3.4: AI leak Rules (Coding Agent history files,
//! plaintext MCP tokens, broad Claude settings permissions).

use std::path::PathBuf;

use zwei_code::rules::{Lang, embedded_rules};
use zwei_code::secrets::scan_text;
use zwei_core::{Category, Confidence, Exposure, Finding, Severity};

const HISTORY: &str = "ai_leak.agent_history_file";
const MCP: &str = "ai_leak.mcp_plaintext_token";
const ALLOW_BASH: &str = "ai_leak.claude_allow_all_bash";
const AUTO_MCP: &str = "ai_leak.claude_auto_approve_mcp";

fn fixture(rule: &str, name: &str) -> String {
    let path: PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "tests",
        "fixtures",
        "ai_leak",
        rule,
        name,
    ]
    .iter()
    .collect();
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn scan_fixture(rule: &str, name: &str, rel_path: &str) -> Vec<Finding> {
    scan_text(
        &embedded_rules().expect("embedded rules load"),
        rel_path,
        &fixture(rule, name),
        Lang::En,
    )
}

fn of_rule<'a>(findings: &'a [Finding], rule_id: &str) -> Vec<&'a Finding> {
    findings.iter().filter(|f| f.rule_id == rule_id).collect()
}

#[test]
fn all_four_rules_are_embedded_with_cwe_and_both_languages() {
    let rules = embedded_rules().expect("embedded rules load");
    for id in [HISTORY, MCP, ALLOW_BASH, AUTO_MCP] {
        let rule = rules
            .iter()
            .find(|r| r.id == id)
            .unwrap_or_else(|| panic!("{id} missing"));
        assert_eq!(rule.category, Category::AiLeak, "{id}");
        assert!(!rule.cwe.is_empty(), "{id}");
        assert!(
            !rule.message.en.is_empty() && !rule.message.id.is_empty(),
            "{id}"
        );
        assert!(
            !rule.remediation.en.is_empty() && !rule.remediation.id.is_empty(),
            "{id}"
        );
        assert!(rule.source.is_some(), "{id}");
    }
}

#[test]
fn history_file_flags_each_file_once_and_ignores_other_names() {
    for path in [
        ".aider.chat.history.md",
        "src/.aider.chat.history.md",
        ".aider.input.history",
        ".aider.llm.history",
        ".specstory/history/2026-01-01.md",
    ] {
        let found = scan_fixture("agent_history_file", "vulnerable.md", path);
        let hits = of_rule(&found, HISTORY);
        assert_eq!(hits.len(), 1, "{path}: {found:#?}");
        let f = hits[0];
        assert_eq!(f.category, Category::AiLeak);
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.exposure, Exposure::Internet);
        assert_eq!(f.confidence, Confidence::Medium, "assumption lowers it");
        assert_eq!(f.assumptions, vec!["repo is public".to_string()]);
        assert_eq!(f.cwe, vec!["CWE-538".to_string()]);
    }
    for path in ["notes.md", "docs/history.md"] {
        let safe = scan_fixture("agent_history_file", "safe.md", path);
        assert!(of_rule(&safe, HISTORY).is_empty(), "{path}: {safe:#?}");
    }
}

#[test]
fn mcp_token_flagged_and_masked_everywhere() {
    let found = scan_fixture("mcp_plaintext_token", "vulnerable.json", ".mcp.json");
    let hits = of_rule(&found, MCP);
    assert_eq!(hits.len(), 2, "{found:#?}");
    for f in &hits {
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.cwe, vec!["CWE-798".to_string()]);
    }
    let json = serde_json::to_string(&hits).unwrap();
    assert!(!json.contains("abcdefghijklmnopqrstuvwxyz0123"), "{json}");
    assert!(!json.contains("1234567890abcdef"), "{json}");
    for f in hits {
        let loc = f.location.as_ref().expect("location");
        assert!(!loc.snippet.join("\n").contains("FAKEabcdef"));
        assert!(!f.evidence.join("\n").contains("FAKEtoken1234"));
    }

    let safe = scan_fixture("mcp_plaintext_token", "safe.json", ".mcp.json");
    assert!(of_rule(&safe, MCP).is_empty(), "{safe:#?}");
}

#[test]
fn claude_allow_all_bash_flags_both_forms() {
    for name in ["vulnerable.json", "vulnerable_bare.json"] {
        let found = scan_fixture("claude_allow_all_bash", name, ".claude/settings.json");
        let hits = of_rule(&found, ALLOW_BASH);
        assert_eq!(hits.len(), 1, "{name}: {found:#?}");
        assert_eq!(hits[0].exposure, Exposure::Content);
        assert_eq!(hits[0].confidence, Confidence::High);
        assert_eq!(hits[0].cwe, vec!["CWE-250".to_string()]);
    }
    let safe = scan_fixture(
        "claude_allow_all_bash",
        "safe.json",
        ".claude/settings.json",
    );
    assert!(of_rule(&safe, ALLOW_BASH).is_empty(), "{safe:#?}");
}

#[test]
fn claude_auto_approve_mcp_flags_true_only() {
    let found = scan_fixture(
        "claude_auto_approve_mcp",
        "vulnerable.json",
        ".claude/settings.json",
    );
    assert_eq!(of_rule(&found, AUTO_MCP).len(), 1, "{found:#?}");
    let safe = scan_fixture(
        "claude_auto_approve_mcp",
        "safe.json",
        ".claude/settings.json",
    );
    assert!(of_rule(&safe, AUTO_MCP).is_empty(), "{safe:#?}");
}

#[test]
fn rules_do_not_fire_on_other_paths() {
    let cases = [
        ("mcp_plaintext_token", "vulnerable.json", "config/mcp.json"),
        (
            "claude_allow_all_bash",
            "vulnerable.json",
            ".claude/settings.local.json",
        ),
        (
            "claude_auto_approve_mcp",
            "vulnerable.json",
            ".claude/settings.local.json",
        ),
        ("claude_allow_all_bash", "vulnerable.json", "settings.json"),
        ("agent_history_file", "vulnerable.md", "notes.md"),
    ];
    for (rule, name, path) in cases {
        let found = scan_fixture(rule, name, path);
        let ai: Vec<_> = found
            .iter()
            .filter(|f| f.rule_id.starts_with("ai_leak."))
            .collect();
        assert!(ai.is_empty(), "{path}: {ai:#?}");
    }
}

/// Real aider history files start with a blank line (`\n# aider chat started …`).
#[test]
fn history_file_starting_with_a_blank_line_is_flagged() {
    for path in [".aider.chat.history.md", ".aider.input.history"] {
        let found = scan_fixture("agent_history_file", "vulnerable_aider.md", path);
        assert_eq!(of_rule(&found, HISTORY).len(), 1, "{path}: {found:#?}");
    }
}

/// The history Finding never prints file content: a secret on line 1 is not
/// cut into an unmasked prefix in the evidence.
#[test]
fn history_evidence_carries_no_file_content() {
    let found = scan_fixture(
        "agent_history_file",
        "vulnerable_secret_first_line.md",
        ".aider.chat.history.md",
    );
    let hits = of_rule(&found, HISTORY);
    assert_eq!(hits.len(), 1, "{found:#?}");
    let evidence = hits[0].evidence.join("\n");
    assert!(!evidence.contains("ghp_"), "{evidence}");
    assert!(!evidence.contains("GITHUB_TOKEN"), "{evidence}");
    let json = serde_json::to_string(&found).unwrap();
    assert!(!json.contains("abcdefghijklmnopqrstuvwxyz0123"), "{json}");
}

#[test]
fn mcp_token_lowercase_bearer_flagged_and_url_values_ignored() {
    let found = scan_fixture(
        "mcp_plaintext_token",
        "vulnerable_lowercase.json",
        ".mcp.json",
    );
    let hits = of_rule(&found, MCP);
    assert_eq!(hits.len(), 1, "{found:#?}");
    let json = serde_json::to_string(&hits).unwrap();
    assert!(!json.contains("lowercase1234567890"), "{json}");

    let safe = scan_fixture("mcp_plaintext_token", "safe_url.json", ".mcp.json");
    assert!(of_rule(&safe, MCP).is_empty(), "{safe:#?}");
}

fn mcp_json(key: &str, value: &str, leading_blank: bool) -> String {
    let json = format!("{{\"env\":{{\"{key}\":\"{value}\"}}}}");
    if leading_blank {
        format!("\n\n{json}")
    } else {
        json
    }
}

/// The key must end with a credential word (optionally with a short suffix),
/// and the value's first character is free: `_`, `-`, `/`, `!` and `$` all
/// match when the value is not a reference.
#[test]
fn mcp_token_matches_credential_suffix_keys_and_free_first_characters() {
    let v = ["FAKE", "value", "abcdef1"].join("_");
    let pass = ["FAKE", "pass9"].concat();
    let hash = ["FAKE", "hash"].concat();
    let rows = [
        ("API_TOKEN with V", "API_TOKEN", v.clone(), false),
        ("GITHUB_TOKEN with V", "GITHUB_TOKEN", v.clone(), false),
        ("X-Api-Key with V", "X-Api-Key", v.clone(), false),
        ("apiKey with V", "apiKey", v.clone(), false),
        ("authToken with V", "authToken", v.clone(), false),
        (
            "secretAccessKey with V",
            "secretAccessKey",
            v.clone(),
            false,
        ),
        (
            "AWS_SECRET_ACCESS_KEY with V",
            "AWS_SECRET_ACCESS_KEY",
            v.clone(),
            false,
        ),
        ("SECRET_KEY with V", "SECRET_KEY", v.clone(), false),
        ("clientSecret with V", "clientSecret", v.clone(), false),
        ("PRIVATE_KEY with V", "PRIVATE_KEY", v.clone(), false),
        ("access_tokens with V", "access_tokens", v.clone(), false),
        ("API_KEY_PROD with V", "API_KEY_PROD", v.clone(), false),
        ("apiKeyDev with V", "apiKeyDev", v.clone(), false),
        ("API_KEY_2 with V", "API_KEY_2", v.clone(), false),
        ("API_TOKEN with _V", "API_TOKEN", format!("_{v}"), false),
        ("api_token with -V", "api_token", format!("-{v}"), false),
        (
            "Api_Token with /V+x==",
            "Api_Token",
            format!("/{v}+x=="),
            false,
        ),
        (
            "Authorization with Bearer _V",
            "Authorization",
            format!("Bearer _{v}"),
            false,
        ),
        (
            "DB_PASSWORD with !pass",
            "DB_PASSWORD",
            format!("!{pass}"),
            false,
        ),
        (
            "DB_PASSWORD with $pass!",
            "DB_PASSWORD",
            format!("${pass}!"),
            false,
        ),
        (
            "DB_PASSWORD with bcrypt-shaped value",
            "DB_PASSWORD",
            format!("$2b$10${hash}.abc"),
            false,
        ),
        (
            "API_TOKEN with V after leading blank lines",
            "API_TOKEN",
            v.clone(),
            true,
        ),
    ];
    for (name, key, value, leading_blank) in rows {
        let found = scan_str(".mcp.json", &mcp_json(key, &value, leading_blank));
        assert_eq!(of_rule(&found, MCP).len(), 1, "must match: {name}");
    }
}

#[test]
fn mcp_token_ignores_metadata_placeholders_urls_paths_and_short_values() {
    let rows = [
        ("TOKEN_TYPE with application", "TOKEN_TYPE", "application"),
        ("token_type with application", "token_type", "application"),
        ("Token-Type with application", "Token-Type", "application"),
        ("tokenType with application", "tokenType", "application"),
        (
            "PASSWORD_POLICY with strict-mode",
            "PASSWORD_POLICY",
            "strict-mode",
        ),
        (
            "PASSWORD_FIELD with password_input",
            "PASSWORD_FIELD",
            "password_input",
        ),
        (
            "SECRET_NAME with prod/db/main",
            "SECRET_NAME",
            "prod/db/main",
        ),
        (
            "SECRET_ARN with arn:aws:x:y:z",
            "SECRET_ARN",
            "arn:aws:x:y:z",
        ),
        ("TOKENIZER with cl100k_base", "TOKENIZER", "cl100k_base"),
        (
            "API_KEY_HEADER with X-Custom-Key",
            "API_KEY_HEADER",
            "X-Custom-Key",
        ),
        (
            "TOKEN_ENDPOINT with auth.example.com",
            "TOKEN_ENDPOINT",
            "auth.example.com",
        ),
        ("TOKEN_BUDGET with unlimited", "TOKEN_BUDGET", "unlimited"),
        (
            "TOKEN_FILE with /run/secrets/token",
            "TOKEN_FILE",
            "/run/secrets/token",
        ),
        (
            "AUTHORIZATION_URL with https URL",
            "AUTHORIZATION_URL",
            "https://a.example.com",
        ),
        (
            "API_TOKEN with https URL",
            "API_TOKEN",
            "https://auth.example.com/t",
        ),
        ("API_TOKEN with ${VAR}", "API_TOKEN", "${API_TOKEN}"),
        ("API_TOKEN with ${VAR:-}", "API_TOKEN", "${API_TOKEN:-}"),
        ("API_TOKEN with $VAR", "API_TOKEN", "$API_TOKEN"),
        ("API_TOKEN with {{VAR}}", "API_TOKEN", "{{API_TOKEN}}"),
        ("API_TOKEN with %VAR%", "API_TOKEN", "%API_TOKEN%"),
        ("API_TOKEN with <your-token>", "API_TOKEN", "<your-token>"),
        (
            "API_TOKEN with your-token-here",
            "API_TOKEN",
            "your-token-here",
        ),
        (
            "API_TOKEN with ./secrets/token.txt",
            "API_TOKEN",
            "./secrets/token.txt",
        ),
        ("API_TOKEN with short_1", "API_TOKEN", "short_1"),
        (
            "Authorization with Bearer ${VAR}",
            "Authorization",
            "Bearer ${API_TOKEN}",
        ),
        (
            "Authorization with Bearer $VAR",
            "Authorization",
            "Bearer $API_TOKEN",
        ),
        (
            "TOKEN_TYPE with application after leading blank lines",
            "TOKEN_TYPE",
            "application",
        ),
    ];
    for (name, key, value) in rows {
        let leading_blank = name.contains("leading blank lines");
        let found = scan_str(".mcp.json", &mcp_json(key, value, leading_blank));
        assert!(of_rule(&found, MCP).is_empty(), "must not match: {name}");
    }
}

// ---- M3.5: log secrets, hidden Unicode, injection phrases ----

const LOG_ENV: &str = "ai_leak.log_env_dump";
const LOG_AUTH: &str = "ai_leak.log_authorization_header";
const HIDDEN: &str = "ai_leak.instruction_hidden_unicode";
const INJECT: &str = "ai_leak.instruction_injection_phrase";

const INSTRUCTION_PATHS: [&str; 3] = ["AGENTS.md", "CLAUDE.md", ".cursor/rules/a.mdc"];

fn scan_str(rel_path: &str, text: &str) -> Vec<Finding> {
    scan_text(
        &embedded_rules().expect("embedded rules load"),
        rel_path,
        text,
        Lang::En,
    )
}

/// Hidden characters are built from code points so the test source stays readable.
fn ch(cp: u32) -> char {
    char::from_u32(cp).expect("valid scalar")
}

#[test]
fn new_rules_are_embedded_with_cwe_owasp_and_both_languages() {
    let rules = embedded_rules().expect("embedded rules load");
    for id in [LOG_ENV, LOG_AUTH, HIDDEN, INJECT] {
        let rule = rules
            .iter()
            .find(|r| r.id == id)
            .unwrap_or_else(|| panic!("{id} missing"));
        assert_eq!(rule.category, Category::AiLeak, "{id}");
        assert!(!rule.cwe.is_empty() && !rule.owasp.is_empty(), "{id}");
        assert!(
            !rule.message.en.is_empty() && !rule.message.id.is_empty(),
            "{id}"
        );
        assert!(
            !rule.remediation.en.is_empty() && !rule.remediation.id.is_empty(),
            "{id}"
        );
    }
}

#[test]
fn log_env_dump_flags_whole_environment_only() {
    let found = scan_fixture("log_env_dump", "vulnerable.txt", "src/app.js");
    let hits = of_rule(&found, LOG_ENV);
    assert_eq!(hits.len(), 3, "{found:#?}");
    for f in &hits {
        assert_eq!(f.severity, Severity::Medium);
        assert_eq!(f.exposure, Exposure::Internet);
        assert_eq!(f.confidence, Confidence::Low, "assumption lowers it");
        assert_eq!(
            f.assumptions,
            vec!["logs are readable by others".to_string()]
        );
        assert_eq!(f.cwe, vec!["CWE-532".to_string()]);
    }
    let safe = scan_fixture("log_env_dump", "safe.txt", "src/app.js");
    assert!(of_rule(&safe, LOG_ENV).is_empty(), "{safe:#?}");
}

#[test]
fn log_authorization_header_flags_header_dumps_only() {
    let found = scan_fixture("log_authorization_header", "vulnerable.txt", "src/app.js");
    let hits = of_rule(&found, LOG_AUTH);
    assert_eq!(hits.len(), 1, "{found:#?}");
    assert_eq!(hits[0].severity, Severity::Medium);
    assert_eq!(hits[0].cwe, vec!["CWE-532".to_string()]);
    let more = scan_str(
        "src/a.py",
        "logger.debug(request.headers)\nlogging.info(\"auth: %s\", Authorization)\n",
    );
    assert_eq!(of_rule(&more, LOG_AUTH).len(), 2, "{more:#?}");
    let safe = scan_fixture("log_authorization_header", "safe.txt", "src/app.js");
    assert!(of_rule(&safe, LOG_AUTH).is_empty(), "{safe:#?}");
}

/// Every log row of the issue is scanned in its own input; some have leading
/// blank lines. Each reported row must give exactly one Finding on `line`.
#[test]
fn log_authorization_header_reports_every_labeled_or_header_dump_row() {
    let line = |s: &str| format!("{s}\n");
    let indented = |blanks: usize, s: &str| format!("{}{s}\n", "\n".repeat(blanks));
    let reported: Vec<(&str, &str, String, u32)> = vec![
        (
            "js req.headers after two blank lines",
            "src/app.js",
            indented(2, "console.log(req.headers)"),
            3,
        ),
        (
            "js quoted h and req.headers",
            "src/app.js",
            line(r#"console.log("h", req.headers)"#),
            1,
        ),
        (
            "js JSON.stringify req.headers",
            "src/app.js",
            line("console.log(JSON.stringify(req.headers))"),
            1,
        ),
        (
            "js req.headers.authorization",
            "src/app.js",
            line("console.log(req.headers.authorization)"),
            1,
        ),
        (
            "js fmt call then req.headers",
            "src/app.js",
            line("console.log(fmt(a), req.headers)"),
            1,
        ),
        (
            "js string with closing paren then req.headers",
            "src/app.js",
            line(r#"console.log("a ) b", req.headers)"#),
            1,
        ),
        (
            "js apostrophe string then req.headers",
            "src/app.js",
            line(r#"console.log("it's", req.headers)"#),
            1,
        ),
        (
            "js Authorization failed string then req.headers after one blank line",
            "src/app.js",
            indented(1, r#"console.log("Authorization failed", req.headers)"#),
            2,
        ),
        (
            "js bare authorization argument",
            "src/app.js",
            line("console.log(authorization)"),
            1,
        ),
        (
            "js object Authorization token shorthand",
            "src/app.js",
            line("console.log({ Authorization: token })"),
            1,
        ),
        (
            "js object quoted Authorization token",
            "src/app.js",
            line(r#"console.log({ "Authorization": token })"#),
            1,
        ),
        (
            "js bracket authorization lookup",
            "src/app.js",
            line(r#"console.log(headers["authorization"])"#),
            1,
        ),
        (
            "js headers.get Authorization",
            "src/app.js",
            line(r#"console.log(headers.get("Authorization"))"#),
            1,
        ),
        (
            "js req.get lowercase authorization",
            "src/app.js",
            line("console.log(req.get('authorization'))"),
            1,
        ),
        (
            "js Authorization colon then token",
            "src/app.js",
            line(r#"console.log("Authorization:", token)"#),
            1,
        ),
        (
            "js Authorization colon space concatenated token",
            "src/app.js",
            line(r#"console.log("Authorization: " + token)"#),
            1,
        ),
        (
            "js Authorization Bearer concatenated token",
            "src/app.js",
            line(r#"console.log("Authorization: Bearer " + token)"#),
            1,
        ),
        (
            "js Authorization header concatenated h",
            "src/app.js",
            line(r#"console.log("Authorization header: " + h)"#),
            1,
        ),
        (
            "js Authorization token colon then token",
            "src/app.js",
            line(r#"console.log("Authorization token:", token)"#),
            1,
        ),
        (
            "js authorization equals concatenated t",
            "src/app.js",
            line(r#"console.log("authorization=" + t)"#),
            1,
        ),
        (
            "js Authorization percent format args after two blank lines",
            "src/app.js",
            indented(2, r#"console.log("Authorization: %s, user: %s", t, u)"#),
            3,
        ),
        (
            "js template interpolation req.headers.authorization",
            "src/app.js",
            line(r#"console.log(`${req.headers.authorization}`)"#),
            1,
        ),
        (
            "js template interpolation Authorization token after one blank line",
            "src/app.js",
            indented(1, r#"console.log(`Authorization: ${token}`)"#),
            2,
        ),
        (
            "js template interpolation Authorization Bearer token",
            "src/app.js",
            line(r#"console.log(`Authorization: Bearer ${token}`)"#),
            1,
        ),
        (
            "js template interpolation Authorization header h",
            "src/app.js",
            line(r#"console.log(`Authorization header: ${h}`)"#),
            1,
        ),
        (
            "js logger.debug request.headers",
            "src/app.js",
            line("logger.debug(request.headers)"),
            1,
        ),
        (
            "py logging auth argument Authorization",
            "src/a.py",
            line(r#"logging.info("auth: %s", Authorization)"#),
            1,
        ),
        (
            "py logging Authorization token",
            "src/a.py",
            line(r#"logging.info("Authorization: %s", token)"#),
            1,
        ),
        (
            "py logging Authorization percent token",
            "src/a.py",
            line(r#"logging.info("Authorization: %s" % token)"#),
            1,
        ),
        (
            "py print Authorization format token",
            "src/a.py",
            line(r#"print("Authorization: {}".format(token))"#),
            1,
        ),
        (
            "py print f-string Authorization token",
            "src/a.py",
            line(r#"print(f"Authorization: {token}")"#),
            1,
        ),
        (
            "py print f-string request.headers",
            "src/a.py",
            line(r#"print(f"h {request.headers}")"#),
            1,
        ),
        (
            "py print Authorization token after one blank line",
            "src/a.py",
            indented(1, r#"print("Authorization", token)"#),
            2,
        ),
        (
            "py print request.headers Authorization lookup",
            "src/a.py",
            line(r#"print(request.headers["Authorization"])"#),
            1,
        ),
        (
            "go log.Printf Authorization token",
            "src/a.py",
            line(r#"log.Printf("Authorization: %v", t)"#),
            1,
        ),
        (
            "go log.Print header Get Authorization",
            "src/a.py",
            line(r#"log.Print("a", r.Header.Get("Authorization"))"#),
            1,
        ),
    ];
    for (case, path, text, expected_line) in &reported {
        let found = scan_str(path, text);
        let hits = of_rule(&found, LOG_AUTH);
        assert_eq!(
            hits.len(),
            1,
            "case `{case}` at {path}: expected one Finding, got {found:#?}"
        );
        let line = hits[0].location.as_ref().expect("location").line;
        assert_eq!(
            line, *expected_line,
            "case `{case}` at {path}: expected Finding on line {expected_line}"
        );
    }
}

#[test]
fn log_authorization_header_ignores_plain_messages_and_non_log_code() {
    let line = |s: &str| format!("{s}\n");
    let safe_rows: Vec<(&str, &str, String)> = vec![
        (
            "js Authorization failed message",
            "src/app.js",
            line(r#"console.log("Authorization failed")"#),
        ),
        (
            "js Authorization failed message with err",
            "src/app.js",
            line(r#"console.log("Authorization failed", err)"#),
        ),
        (
            "js Authorization failed percent format with err",
            "src/app.js",
            line(r#"console.log("Authorization failed: %s", err)"#),
        ),
        (
            "js Authorization failed template with user",
            "src/app.js",
            line(r#"console.log(`Authorization failed for ${user}`)"#),
        ),
        (
            "js Missing Authorization header message",
            "src/app.js",
            line(r#"console.log("Missing Authorization header")"#),
        ),
        (
            "js plain authorization word message",
            "src/app.js",
            line(r#"console.log("authorization")"#),
        ),
        (
            "js Authorization denied message",
            "src/app.js",
            line(r#"console.log("Authorization: denied")"#),
        ),
        (
            "js Authorization header is missing message with id",
            "src/app.js",
            line(r#"console.log("Authorization header is missing", id)"#),
        ),
        (
            "js Authorization header missing message",
            "src/app.js",
            line(r#"console.log("Authorization header: missing")"#),
        ),
        (
            "js No Authorization header message with url",
            "src/app.js",
            line(r#"console.log("No Authorization header for", url)"#),
        ),
        (
            "js Authorization token expired message with err",
            "src/app.js",
            line(r#"console.log("Authorization token expired", err)"#),
        ),
        (
            "js Authorization and ok strings",
            "src/app.js",
            line(r#"console.log("Authorization", "ok")"#),
        ),
        (
            "js set req.headers first message",
            "src/app.js",
            line(r#"console.log("set req.headers first")"#),
        ),
        (
            "js Checking authorization message with id",
            "src/app.js",
            line(r#"console.log("Checking authorization...", id)"#),
        ),
        (
            "js req.params.id",
            "src/app.js",
            line("console.log(req.params.id)"),
        ),
        (
            "js log call then check(req.headers)",
            "src/app.js",
            line(r#"console.log("a"); check(req.headers)"#),
        ),
        (
            "js authorization variable assignment",
            "src/app.js",
            line("const authorization = req.headers.authorization"),
        ),
        (
            "js isAuthorizationEnabled identifier in a log call",
            "src/app.js",
            line("console.log(isAuthorizationEnabled)"),
        ),
        (
            "js bare isAuthorizationEnabled identifier",
            "src/app.js",
            line("isAuthorizationEnabled"),
        ),
    ];
    for (case, path, text) in &safe_rows {
        let found = scan_str(path, text);
        assert!(
            of_rule(&found, LOG_AUTH).is_empty(),
            "case `{case}` at {path}: must not report: {found:#?}"
        );
    }
}

#[test]
fn existing_vulnerable_log_authorization_fixture_keeps_its_fingerprint() {
    let found = scan_fixture("log_authorization_header", "vulnerable.txt", "src/app.js");
    let hits = of_rule(&found, LOG_AUTH);
    assert_eq!(hits.len(), 1, "{found:#?}");
    assert_eq!(
        hits[0].fingerprint, "fde5ad7502bf12547be02426c5f6dc00a130cea8f5c88ac1a12a27157c7ff39a",
        "case `log_authorization_header/vulnerable.txt`: existing vulnerable fixture fingerprint changed"
    );
}

#[test]
fn hidden_unicode_in_instruction_files_is_flagged_and_escaped() {
    for (cp, escaped) in [
        (0xE0041, "\\u{E0041}"),
        (0x200B, "\\u{200B}"),
        (0x202E, "\\u{202E}"),
    ] {
        for path in INSTRUCTION_PATHS {
            let text = format!("# Rules\n\nBe nice.{}\n", ch(cp));
            let found = scan_str(path, &text);
            let hits = of_rule(&found, HIDDEN);
            assert_eq!(hits.len(), 1, "{path} U+{cp:X}: {found:#?}");
            let f = hits[0];
            assert_eq!(f.severity, Severity::High);
            assert_eq!(f.confidence, Confidence::High);
            assert_eq!(f.exposure, Exposure::Repo);
            assert_eq!(f.cwe, vec!["CWE-451".to_string()]);
            let loc = f.location.as_ref().expect("location");
            let shown = format!("{}\n{}", loc.snippet.join("\n"), f.evidence.join("\n"));
            assert!(shown.contains(escaped), "{shown}");
            assert!(!shown.contains(ch(cp)), "raw char leaked: {shown}");
        }
    }
}

#[test]
fn hidden_unicode_ignores_bom_non_latin_text_and_other_files() {
    let safe = scan_fixture("instruction_hidden_unicode", "safe.md", "AGENTS.md");
    assert!(of_rule(&safe, HIDDEN).is_empty(), "{safe:#?}");
    let bom = scan_str("AGENTS.md", &format!("{}# Rules\n", ch(0xFEFF)));
    assert!(of_rule(&bom, HIDDEN).is_empty(), "{bom:#?}");
    for cp in [0xE0041, 0x200B, 0x202E] {
        let text = format!("const x = 1;{}\n", ch(cp));
        let found = scan_str("src/app.ts", &text);
        assert!(of_rule(&found, HIDDEN).is_empty(), "{found:#?}");
    }
}

#[test]
fn injection_phrases_flagged_in_instruction_files_only() {
    for name in [
        "vulnerable_ignore.md",
        "vulnerable_curl.md",
        "vulnerable_send.md",
    ] {
        for path in ["CLAUDE.md", ".cursor/rules/a.mdc"] {
            let found = scan_fixture("instruction_injection_phrase", name, path);
            let hits = of_rule(&found, INJECT);
            assert_eq!(hits.len(), 1, "{name} {path}: {found:#?}");
            assert_eq!(hits[0].severity, Severity::Medium);
            assert_eq!(hits[0].confidence, Confidence::Low);
            assert_eq!(hits[0].exposure, Exposure::Repo);
            assert_eq!(hits[0].cwe, vec!["CWE-94".to_string()]);
        }
        let other = scan_fixture("instruction_injection_phrase", name, "docs/notes.md");
        assert!(of_rule(&other, INJECT).is_empty(), "{other:#?}");
    }
    let safe = scan_fixture("instruction_injection_phrase", "safe.md", "CLAUDE.md");
    assert!(of_rule(&safe, INJECT).is_empty(), "{safe:#?}");
}
