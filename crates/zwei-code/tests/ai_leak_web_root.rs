//! M6.2: AI leak Rules for Coding Agent config files committed inside a web
//! folder the server publishes. The file is downloadable by anyone who can
//! reach the site, so Exposure is `internet` even for a private repo.

use std::path::PathBuf;

use zwei_code::rules::{Lang, embedded_rules};
use zwei_code::secrets::scan_text;
use zwei_core::report::markdown::to_markdown;
use zwei_core::{Category, Confidence, Exposure, Finding, REPORT_VERSION, Report, Severity};

const CREDS: &str = "ai_leak.agent_credentials_in_web_root";
const CREDS_FILE: &str = "ai_leak.agent_credentials_file_in_web_root";
const MCP: &str = "ai_leak.mcp_plaintext_token";
const TOKEN: &str = "ai_leak.agent_token_in_web_root";
const CONFIG: &str = "ai_leak.agent_config_in_web_root";

/// The Assumption must be about the site, not the repo: `zwei.toml` with
/// `repo_visibility = "private"` corrects only the `"repo is public"` one.
const ASSUMPTION: &str = "folder is served by the web server";
const REPO_IS_PUBLIC: &str = "repo is public";

const TOKEN_SUFFIX: &str = "abcdefghijklmnopqrstuvwxyz0123";

fn fixture(rule: &str, name: &str) -> String {
    let dir = rule.strip_prefix("ai_leak.").unwrap_or(rule);
    let path: PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "tests",
        "fixtures",
        "ai_leak",
        dir,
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

fn report_of(findings: Vec<Finding>) -> Report {
    Report {
        version: REPORT_VERSION,
        zwei_version: "9.9.9".to_string(),
        targets: vec![],
        started_at: 0,
        finished_at: 1,
        findings,
        attack_paths: vec![],
        baseline_hidden: None,
        applied_context: vec![],
        suppressed: vec![],
    }
}

#[test]
fn new_rules_are_embedded_with_cwe_owasp_and_both_languages() {
    let rules = embedded_rules().expect("embedded rules load");
    for id in [CREDS, CREDS_FILE, TOKEN, CONFIG] {
        let rule = rules
            .iter()
            .find(|r| r.id == id)
            .unwrap_or_else(|| panic!("{id} missing"));
        assert_eq!(rule.category, Category::AiLeak, "{id}");
        assert!(!rule.cwe.is_empty() && !rule.owasp.is_empty(), "{id}");
        assert_eq!(rule.exposure, Exposure::Internet, "{id}");
        assert_eq!(rule.assumption.as_deref(), Some(ASSUMPTION), "{id}");
        assert!(
            rule.source
                .as_deref()
                .is_some_and(|s| s.contains("ThreatDefence/agentic-attack-detections")),
            "{id}: source names the idea"
        );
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

/// Every (Rule, fixture, path) the Rule must fire on: the three files from the
/// acceptance criteria, at top level and at depth.
#[test]
fn each_rule_fires_on_its_files_inside_web_folders() {
    let cases = [
        (CREDS, "vulnerable.json", "public/.claude/.credentials.json"),
        (
            CREDS,
            "vulnerable.json",
            "apps/web/static/.claude/.credentials.json",
        ),
        (CREDS, "vulnerable.json", "www/x/.claude/.credentials.json"),
        (
            CREDS,
            "vulnerable.json",
            "wwwroot/.claude/.credentials.json",
        ),
        (CREDS, "vulnerable.json", "htdocs/.claude/.credentials.json"),
        (
            CREDS_FILE,
            "vulnerable.json",
            "public/.claude/.credentials.json",
        ),
        (
            CREDS_FILE,
            "vulnerable.json",
            "apps/web/static/.claude/.credentials.json",
        ),
        (
            CREDS_FILE,
            "vulnerable.json",
            "www/x/.claude/.credentials.json",
        ),
        (
            CREDS_FILE,
            "vulnerable.json",
            "wwwroot/.claude/.credentials.json",
        ),
        (
            CREDS_FILE,
            "vulnerable.json",
            "htdocs/.claude/.credentials.json",
        ),
        (TOKEN, "vulnerable.json", "public/.mcp.json"),
        (
            TOKEN,
            "vulnerable.json",
            "apps/web/static/.claude/settings.json",
        ),
        (TOKEN, "vulnerable.json", "www/x/.cursor/mcp.json"),
        (
            TOKEN,
            "vulnerable.json",
            "public/.claude/settings.local.json",
        ),
        (TOKEN, "vulnerable.json", "public/.vscode/mcp.json"),
        (CONFIG, "vulnerable.json", "public/.mcp.json"),
        (
            CONFIG,
            "vulnerable.json",
            "apps/web/static/.claude/settings.json",
        ),
        (CONFIG, "vulnerable.json", "www/x/.cursor/mcp.json"),
        (
            CONFIG,
            "vulnerable.json",
            "public/.claude/settings.local.json",
        ),
        (CONFIG, "vulnerable.json", "public/.vscode/mcp.json"),
    ];
    for (rule, name, path) in cases {
        let found = scan_fixture(rule, name, path);
        let hits = of_rule(&found, rule);
        assert_eq!(hits.len(), 1, "{rule} {path}: {found:#?}");
        let f = hits[0];
        assert_eq!(f.exposure, Exposure::Internet, "{rule} {path}");
        assert!(f.cwe == [rule_cwe(rule)], "{rule} {path}: {:?}", f.cwe);
        assert_eq!(f.assumptions, vec![ASSUMPTION.to_string()], "{rule} {path}");
        if rule == CREDS || rule == CREDS_FILE {
            let other = if rule == CREDS { CREDS_FILE } else { CREDS };
            assert!(
                of_rule(&found, other).is_empty(),
                "{rule} {path}: both credentials Rules fired: {found:#?}"
            );
        }
        match rule {
            CREDS | TOKEN => assert_eq!(f.severity, Severity::Critical, "{rule} {path}"),
            CREDS_FILE | CONFIG => assert_eq!(f.severity, Severity::High, "{rule} {path}"),
            other => panic!("unexpected rule {other}"),
        }
    }
}

fn rule_cwe(rule: &str) -> String {
    match rule {
        TOKEN => "CWE-798",
        CREDS | CREDS_FILE | CONFIG => "CWE-538",
        other => panic!("unexpected rule {other}"),
    }
    .to_string()
}

#[test]
fn no_rule_fires_outside_a_web_folder_or_on_look_alikes() {
    let cases = [
        (CREDS, "vulnerable.json", ".claude/.credentials.json"),
        (CREDS, "vulnerable.json", "src/.claude/.credentials.json"),
        (
            CREDS,
            "vulnerable.json",
            "publicity/.claude/.credentials.json",
        ),
        (CREDS, "vulnerable.json", "public/credentials.json"),
        (CREDS, "safe.json", "publicity/.claude/.credentials.json"),
        (CREDS_FILE, "vulnerable.json", ".claude/.credentials.json"),
        (
            CREDS_FILE,
            "vulnerable.json",
            "src/.claude/.credentials.json",
        ),
        (
            CREDS_FILE,
            "vulnerable.json",
            "publicity/.claude/.credentials.json",
        ),
        (CREDS_FILE, "vulnerable.json", "public/credentials.json"),
        (
            CREDS_FILE,
            "safe.json",
            "publicity/.claude/.credentials.json",
        ),
        (TOKEN, "vulnerable.json", ".mcp.json"),
        (TOKEN, "vulnerable.json", "src/.mcp.json"),
        (TOKEN, "vulnerable.json", "publicity/.mcp.json"),
        (TOKEN, "vulnerable.json", "public/mcp.json"),
        (CONFIG, "vulnerable.json", ".mcp.json"),
        (CONFIG, "vulnerable.json", "src/.mcp.json"),
        (CONFIG, "vulnerable.json", "publicity/.mcp.json"),
        (CONFIG, "vulnerable.json", "public/mcp.json"),
        (CONFIG, "safe.json", "publicity/.mcp.json"),
    ];
    for (rule, name, path) in cases {
        let found = scan_fixture(rule, name, path);
        assert!(
            of_rule(&found, rule).is_empty(),
            "{rule} {path}: {found:#?}"
        );
    }
}

#[test]
fn neither_credentials_rule_fires_outside_a_web_folder() {
    let rules = embedded_rules().expect("embedded rules load");
    let texts = [
        ("token", fixture(CREDS, "vulnerable.json")),
        ("no token", fixture(CREDS_FILE, "vulnerable.json")),
    ];
    for path in [
        ".claude/.credentials.json",
        "src/.claude/.credentials.json",
        "publicity/.claude/.credentials.json",
    ] {
        for (name, text) in &texts {
            let found = scan_text(&rules, path, text, Lang::En);
            assert!(
                of_rule(&found, CREDS).is_empty(),
                "{name} {path}: {found:#?}"
            );
            assert!(
                of_rule(&found, CREDS_FILE).is_empty(),
                "{name} {path}: {found:#?}"
            );
        }
    }
}

#[test]
fn credentials_file_rule_has_en_and_id_messages() {
    let rules = embedded_rules().expect("embedded rules load");
    let rule = rules
        .iter()
        .find(|r| r.id == CREDS_FILE)
        .unwrap_or_else(|| panic!("{CREDS_FILE} missing"));
    assert_eq!(rule.severity, Severity::High);
    assert_eq!(rule.confidence, Confidence::Medium);
    assert_eq!(rule.cwe, vec!["CWE-538".to_string()]);
    assert_eq!(rule.owasp, vec!["A01:2021".to_string()]);
    assert_eq!(rule.exposure, Exposure::Internet);
    assert_eq!(rule.assumption.as_deref(), Some(ASSUMPTION));
    assert_eq!(
        rule.message.en,
        "Coding Agent credentials file is inside a published web folder and no token was seen"
    );
    assert_eq!(
        rule.message.id,
        "File kredensial Coding Agent ada di folder web yang dipublikasikan dan tidak ada token yang terlihat"
    );
    assert!(
        !rule.remediation.en.is_empty() && !rule.remediation.id.is_empty(),
        "both remediation texts"
    );

    let text = fixture(CREDS_FILE, "vulnerable.json");
    let en = scan_text(&rules, "public/.claude/.credentials.json", &text, Lang::En);
    let hits = of_rule(&en, CREDS_FILE);
    assert_eq!(hits.len(), 1, "{en:#?}");
    assert_eq!(hits[0].title, rule.message.en);
    assert_eq!(hits[0].assumptions, vec![ASSUMPTION.to_string()]);

    let id = scan_text(&rules, "public/.claude/.credentials.json", &text, Lang::Id);
    let hits = of_rule(&id, CREDS_FILE);
    assert_eq!(hits.len(), 1, "{id:#?}");
    assert_eq!(hits[0].title, rule.message.id);
}

/// The eight acceptance rows: without a token-shaped value the High Rule fires,
/// with one the Critical Rule fires, exactly one credentials Rule fires per
/// file, and the whole file stays masked in the serialized Finding.
#[test]
fn credentials_file_is_high_without_token_and_critical_with_token() {
    let rules = embedded_rules().expect("embedded rules load");
    let oat_prefix = ["sk", "ant", "oat01", "FAKE"].join("-");
    let ort_prefix = ["sk", "ant", "ort01", "FAKE"].join("-");
    let oat = format!("{oat_prefix}{}", "o".repeat(16));
    let ort = format!("{ort_prefix}{}", "r".repeat(16));
    let fake_access = ["FAKEACCESS", "TOKEN", "abcdefghijklmnop"].join("_");
    let pretty = format!(
        "\n\n{{\n  \"claudeAiOauth\": {{\n    \"AccessToken\": \"{fake_access}\",\n    \"expiresAt\": 1767225600000\n  }}\n}}\n"
    );
    let broken_token = format!(
        "{{\"claudeAiOauth\": {{\"accessToken\": \"{oat_prefix}{}\n",
        "c".repeat(20)
    );
    let rows: Vec<(&str, String, &str, Severity, Vec<String>)> = vec![
        (
            "empty object",
            "{}".to_string(),
            CREDS_FILE,
            Severity::High,
            vec!["{}".to_string()],
        ),
        (
            "metadata only",
            r#"{"claudeAiOauth":{"expiresAt":1767225600000,"scopes":["user:inference"],"subscriptionType":"pro"}}"#
                .to_string(),
            CREDS_FILE,
            Severity::High,
            vec![
                "claudeAiOauth".to_string(),
                "expiresAt".to_string(),
                "1767225600000".to_string(),
                "user:inference".to_string(),
                "subscriptionType".to_string(),
            ],
        ),
        (
            "too short to be a token",
            r#"{"claudeAiOauth":{"accessToken":"abc"}}"#.to_string(),
            CREDS_FILE,
            Severity::High,
            vec!["accessToken".to_string(), "abc".to_string()],
        ),
        (
            "placeholder",
            r#"{"claudeAiOauth":{"accessToken":"<your token here>"}}"#.to_string(),
            CREDS_FILE,
            Severity::High,
            vec![
                "accessToken".to_string(),
                "your token here".to_string(),
            ],
        ),
        (
            "broken json without token",
            r#"{"claudeAiOauth": {"expiresAt": 17"#.to_string(),
            CREDS_FILE,
            Severity::High,
            vec!["claudeAiOauth".to_string(), "expiresAt".to_string()],
        ),
        (
            "oauth tokens",
            format!(
                r#"{{"claudeAiOauth":{{"accessToken":"{oat}","refreshToken":"{ort}","expiresAt":1767225600000}}}}"#
            ),
            CREDS,
            Severity::Critical,
            vec![
                oat.clone(),
                ort.clone(),
                "accessToken".to_string(),
                "refreshToken".to_string(),
            ],
        ),
        (
            "pretty with leading blank lines",
            pretty,
            CREDS,
            Severity::Critical,
            vec![
                ["FAKEACCESS", "TOKEN"].join("_"),
                "AccessToken".to_string(),
                "claudeAiOauth".to_string(),
                "expiresAt".to_string(),
            ],
        ),
        (
            "broken json with token",
            broken_token.clone(),
            CREDS,
            Severity::Critical,
            vec![
                broken_token.trim().to_string(),
                oat_prefix.clone(),
                "accessToken".to_string(),
                "claudeAiOauth".to_string(),
            ],
        ),
    ];

    for (name, text, want_rule, want_severity, leaks) in rows {
        let found = scan_text(&rules, "public/.claude/.credentials.json", &text, Lang::En);
        let critical = of_rule(&found, CREDS);
        let high = of_rule(&found, CREDS_FILE);
        assert_eq!(
            critical.len() + high.len(),
            1,
            "{name}: exactly one credentials Rule must fire: {found:#?}"
        );
        let finding = critical.first().or_else(|| high.first()).copied().unwrap();
        assert_eq!(finding.rule_id, want_rule, "{name}: {found:#?}");
        assert_eq!(finding.severity, want_severity, "{name}");
        assert_eq!(finding.assumptions, vec![ASSUMPTION.to_string()], "{name}");
        assert_eq!(
            found.len(),
            1,
            "{name}: exactly one Finding per file: {found:#?}"
        );

        let location = finding.location.as_ref().expect("location");
        let shown = format!(
            "{}\n{}",
            location.snippet.join("\n"),
            finding.evidence.join("\n")
        );
        let json = serde_json::to_string(&finding).expect("serialize finding");
        let without_fingerprint = json.replace(&finding.fingerprint, "");
        let md = to_markdown(&report_of(vec![finding.clone()]), Lang::En);
        for leak in &leaks {
            assert!(
                !shown.contains(leak.as_str()),
                "{name}: snippet or evidence leaks `{leak}`: {shown}"
            );
            assert!(
                !without_fingerprint.contains(leak.as_str()),
                "{name}: json leaks `{leak}`: {json}"
            );
            assert!(
                !md.contains(leak.as_str()),
                "{name}: markdown leaks `{leak}`: {md}"
            );
        }
    }
}

/// Wherever the token sits and whatever its key is called, the Critical Rule
/// fires alone and the token stays masked.
#[test]
fn any_token_position_and_key_name_is_critical_only() {
    let rules = embedded_rules().expect("embedded rules load");
    let value = ["FAKE", "value", "abcdefghijklmnop"].join("_");
    let prefixed = ["sk", "ant", "FAKEFAKEFAKEFAKE"].join("-");
    let filler = "  \"note\": 1,\n".repeat(40);
    let cases = [
        (
            "ends after the value",
            format!("{{\"accessToken\":\"{value}\""),
        ),
        ("ends inside the token", format!("{{\"x\":\"{prefixed}")),
        ("only the token", prefixed.clone()),
        (
            "token after line 40",
            format!("{{\n{filler}  \"accessToken\": \"{value}\"\n}}\n"),
        ),
        ("key name", format!("{{\"primaryApiKey\":\"{value}\"}}")),
        ("secret name", format!("{{\"clientSecret\":\"{value}\"}}")),
    ];
    for (name, text) in cases {
        let found = scan_text(&rules, "public/.claude/.credentials.json", &text, Lang::En);
        assert_eq!(of_rule(&found, CREDS).len(), 1, "{name}: Critical");
        assert!(of_rule(&found, CREDS_FILE).is_empty(), "{name}: High too");
        let json = serde_json::to_string(&found).unwrap();
        assert!(
            !json.contains(&value) && !json.contains(&prefixed),
            "{name}: json leaks the token"
        );
    }
}

/// The safe fixture of the new Rule holds a FAKE token: the Critical Rule
/// fires and the High Rule's `allow` drops it.
#[test]
fn credentials_file_safe_fixture_with_fake_token_is_critical_only() {
    for path in [
        "public/.claude/.credentials.json",
        "apps/web/static/.claude/.credentials.json",
        "www/x/.claude/.credentials.json",
        "wwwroot/.claude/.credentials.json",
        "htdocs/.claude/.credentials.json",
    ] {
        let found = scan_fixture(CREDS_FILE, "safe.json", path);
        assert!(of_rule(&found, CREDS_FILE).is_empty(), "{path}: {found:#?}");
        assert_eq!(of_rule(&found, CREDS).len(), 1, "{path}: {found:#?}");
    }
}

/// A token file gives the Critical token Finding and the High config Finding
/// (the file is exposed either way); the token is masked everywhere.
#[test]
fn token_file_is_critical_plus_high_and_masked_everywhere() {
    let found = scan_fixture(
        TOKEN,
        "vulnerable.json",
        "apps/web/static/.claude/settings.json",
    );
    let hits = of_rule(&found, TOKEN);
    assert_eq!(hits.len(), 1, "{found:#?}");
    assert_eq!(hits[0].severity, Severity::Critical);
    let cfg = of_rule(&found, CONFIG);
    assert_eq!(cfg.len(), 1, "{found:#?}");
    assert_eq!(cfg[0].severity, Severity::High);
    assert!(of_rule(&found, CREDS).is_empty(), "{found:#?}");

    let evidence = hits[0].evidence.join("\n");
    assert!(
        !evidence.contains(TOKEN_SUFFIX),
        "evidence leaks: {evidence}"
    );
    let json = serde_json::to_string(&found).unwrap();
    assert!(!json.contains(TOKEN_SUFFIX), "json leaks: {json}");
    let md = to_markdown(&report_of(found), Lang::En);
    assert!(!md.contains(TOKEN_SUFFIX), "markdown leaks: {md}");
}

/// A `${VAR}` value, a URL or a placeholder is not a token, so only the High
/// config Rule fires; a placeholder must never hide the exposed file.
#[test]
fn placeholder_and_url_values_give_the_high_finding_only() {
    let placeholder =
        r#"{ "mcpServers": { "x": { "env": { "API_TOKEN": "your-token-EXAMPLE" } } } }"#;
    let cases = [
        ("safe_env.json", fixture(TOKEN, "safe_env.json")),
        ("safe_url.json", fixture(TOKEN, "safe_url.json")),
        ("placeholder", placeholder.to_string()),
    ];
    for (name, text) in cases {
        let found = scan_text(
            &embedded_rules().expect("embedded rules load"),
            "public/.mcp.json",
            &text,
            Lang::En,
        );
        assert!(of_rule(&found, TOKEN).is_empty(), "{name}: {found:#?}");
        let cfg = of_rule(&found, CONFIG);
        assert_eq!(cfg.len(), 1, "{name}: {found:#?}");
        assert_eq!(cfg[0].severity, Severity::High, "{name}");
    }
}

/// The credentials file is masked whole: no token in it reaches evidence,
/// snippet, JSON or Markdown, pretty-printed or minified, even when no other
/// Rule matches the token.
#[test]
fn credentials_file_never_leaks_its_content() {
    let pretty = fixture(CREDS, "vulnerable.json");
    let minified: String = pretty.split_whitespace().collect();
    // Low-entropy values no secrets Rule picks up on its own.
    let plain = r#"{"claudeAiOauth":{"accessToken":"FAKEplainaccessvalue","refreshToken":"FAKEplainrefreshvalue"}}"#;
    for (name, text) in [
        ("pretty", pretty),
        ("minified", minified),
        ("plain", plain.to_string()),
    ] {
        let found = scan_text(
            &embedded_rules().expect("embedded rules load"),
            "public/.claude/.credentials.json",
            &text,
            Lang::En,
        );
        assert_eq!(of_rule(&found, CREDS).len(), 1, "{name}: {found:#?}");
        assert!(
            of_rule(&found, CREDS_FILE).is_empty(),
            "{name}: both credentials Rules fired: {found:#?}"
        );
        let json = serde_json::to_string(&found).unwrap();
        let md = to_markdown(&report_of(found), Lang::En);
        for leak in [
            "FAKEACCESS",
            "FAKEREFRESH",
            "FAKEplain",
            "accessToken",
            "refreshToken",
        ] {
            assert!(!json.contains(leak), "{name}: json leaks {leak}: {json}");
            assert!(!md.contains(leak), "{name}: markdown leaks {leak}: {md}");
        }
    }
}

/// The Assumption is about the site, so `repo_visibility = "private"` (which
/// only corrects `"repo is public"`) leaves Exposure at `internet`.
#[test]
fn private_repo_context_does_not_lower_exposure() {
    for (rule, name, path) in [
        (CREDS, "vulnerable.json", "public/.claude/.credentials.json"),
        (
            CREDS_FILE,
            "vulnerable.json",
            "public/.claude/.credentials.json",
        ),
        (TOKEN, "vulnerable.json", "public/.mcp.json"),
        (CONFIG, "vulnerable.json", "public/.mcp.json"),
    ] {
        let found = scan_fixture(rule, name, path);
        let hits = of_rule(&found, rule);
        let f = hits.first().unwrap_or_else(|| panic!("{rule}: {found:#?}"));
        assert_eq!(f.exposure, Exposure::Internet, "{rule}");
        assert!(
            !f.assumptions.iter().any(|a| a == REPO_IS_PUBLIC),
            "{rule}: private repo would lower it"
        );
        assert_eq!(f.assumptions, vec![ASSUMPTION.to_string()], "{rule}");
    }
}

/// Every web folder × every listed file, at the root and nested, for each
/// Rule: no folder or file name can drop out of a `files` list unnoticed.
#[test]
fn every_web_folder_and_file_is_covered() {
    let rules = embedded_rules().expect("embedded rules load");
    let creds = fixture(CREDS, "vulnerable.json");
    let creds_no_token = fixture(CREDS_FILE, "vulnerable.json");
    let token = fixture(TOKEN, "vulnerable.json");
    let scan = |path: &str, text: &str| scan_text(&rules, path, text, Lang::En);
    let folders = ["public", "static", "www", "wwwroot", "htdocs"];
    let configs = [
        ".claude/settings.json",
        ".claude/settings.local.json",
        ".mcp.json",
        ".cursor/mcp.json",
        ".vscode/mcp.json",
    ];
    for folder in folders {
        for prefix in ["", "apps/web/"] {
            let path = format!("{prefix}{folder}/.claude/.credentials.json");
            let found = scan(&path, &creds);
            assert_eq!(of_rule(&found, CREDS).len(), 1, "{path}");
            assert!(of_rule(&found, CREDS_FILE).is_empty(), "{path}");
            let found = scan(&path, &creds_no_token);
            assert_eq!(of_rule(&found, CREDS_FILE).len(), 1, "{path}");
            assert!(of_rule(&found, CREDS).is_empty(), "{path}");
            for file in configs {
                let path = format!("{prefix}{folder}/{file}");
                let found = scan(&path, &token);
                assert_eq!(of_rule(&found, TOKEN).len(), 1, "{TOKEN} {path}");
                assert_eq!(of_rule(&found, CONFIG).len(), 1, "{CONFIG} {path}");
            }
        }
    }
}

fn mcp_json(key: &str, value: &str, leading_blank: bool) -> String {
    let json = format!("{{\"env\":{{\"{key}\":\"{value}\"}}}}");
    if leading_blank {
        format!("\n\n{json}")
    } else {
        json
    }
}

fn matching_mcp_rows() -> Vec<(&'static str, &'static str, String, bool)> {
    let v = ["FAKE", "value", "abcdef1"].join("_");
    let pass = ["FAKE", "pass9"].concat();
    let hash = ["FAKE", "hash"].concat();
    vec![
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
    ]
}

#[test]
fn web_root_token_matches_credential_suffix_keys_and_free_first_characters() {
    let rules = embedded_rules().expect("embedded rules load");
    for (name, key, value, leading_blank) in matching_mcp_rows() {
        let text = mcp_json(key, &value, leading_blank);
        let found = scan_text(&rules, "public/.mcp.json", &text, Lang::En);
        let token = of_rule(&found, TOKEN);
        assert_eq!(token.len(), 1, "must match: {name}");
        assert_eq!(token[0].severity, Severity::Critical, "{name}");
        assert_eq!(of_rule(&found, MCP).len(), 1, "MCP must match: {name}");
        let cfg = of_rule(&found, CONFIG);
        assert_eq!(cfg.len(), 1, "config Finding: {name}");
        assert_eq!(cfg[0].severity, Severity::High, "config severity: {name}");
    }
}

#[test]
fn web_root_token_ignores_metadata_placeholders_urls_paths_and_short_values() {
    let rules = embedded_rules().expect("embedded rules load");
    let rows = vec![
        (
            "TOKEN_TYPE with application",
            "TOKEN_TYPE",
            "application",
            false,
        ),
        (
            "token_type with application",
            "token_type",
            "application",
            false,
        ),
        (
            "Token-Type with application",
            "Token-Type",
            "application",
            false,
        ),
        (
            "tokenType with application",
            "tokenType",
            "application",
            false,
        ),
        (
            "PASSWORD_POLICY with strict-mode",
            "PASSWORD_POLICY",
            "strict-mode",
            false,
        ),
        (
            "PASSWORD_FIELD with password_input",
            "PASSWORD_FIELD",
            "password_input",
            false,
        ),
        (
            "SECRET_NAME with prod/db/main",
            "SECRET_NAME",
            "prod/db/main",
            false,
        ),
        (
            "SECRET_ARN with arn:aws:x:y:z",
            "SECRET_ARN",
            "arn:aws:x:y:z",
            false,
        ),
        (
            "TOKENIZER with cl100k_base",
            "TOKENIZER",
            "cl100k_base",
            false,
        ),
        (
            "API_KEY_HEADER with X-Custom-Key",
            "API_KEY_HEADER",
            "X-Custom-Key",
            false,
        ),
        (
            "TOKEN_ENDPOINT with auth.example.com",
            "TOKEN_ENDPOINT",
            "auth.example.com",
            false,
        ),
        (
            "TOKEN_BUDGET with unlimited",
            "TOKEN_BUDGET",
            "unlimited",
            false,
        ),
        (
            "TOKEN_FILE with /run/secrets/token",
            "TOKEN_FILE",
            "/run/secrets/token",
            false,
        ),
        (
            "AUTHORIZATION_URL with https URL",
            "AUTHORIZATION_URL",
            "https://a.example.com",
            false,
        ),
        (
            "API_TOKEN with https URL",
            "API_TOKEN",
            "https://auth.example.com/t",
            false,
        ),
        ("API_TOKEN with ${VAR}", "API_TOKEN", "${API_TOKEN}", false),
        (
            "API_TOKEN with ${VAR:-}",
            "API_TOKEN",
            "${API_TOKEN:-}",
            false,
        ),
        ("API_TOKEN with $VAR", "API_TOKEN", "$API_TOKEN", false),
        (
            "API_TOKEN with {{VAR}}",
            "API_TOKEN",
            "{{API_TOKEN}}",
            false,
        ),
        ("API_TOKEN with %VAR%", "API_TOKEN", "%API_TOKEN%", false),
        (
            "API_TOKEN with <your-token>",
            "API_TOKEN",
            "<your-token>",
            false,
        ),
        (
            "API_TOKEN with your-token-here",
            "API_TOKEN",
            "your-token-here",
            false,
        ),
        (
            "API_TOKEN with ./secrets/token.txt",
            "API_TOKEN",
            "./secrets/token.txt",
            false,
        ),
        ("API_TOKEN with short_1", "API_TOKEN", "short_1", false),
        (
            "Authorization with Bearer ${VAR}",
            "Authorization",
            "Bearer ${API_TOKEN}",
            false,
        ),
        (
            "Authorization with Bearer $VAR",
            "Authorization",
            "Bearer $API_TOKEN",
            false,
        ),
        (
            "TOKEN_TYPE with application after leading blank lines",
            "TOKEN_TYPE",
            "application",
            true,
        ),
    ];
    for (name, key, value, leading_blank) in rows {
        let text = mcp_json(key, value, leading_blank);
        let found = scan_text(&rules, "public/.mcp.json", &text, Lang::En);
        assert!(of_rule(&found, TOKEN).is_empty(), "must not match: {name}");
        assert!(
            of_rule(&found, MCP).is_empty(),
            "MCP must not match: {name}"
        );
        let cfg = of_rule(&found, CONFIG);
        assert_eq!(cfg.len(), 1, "config Finding: {name}");
        assert_eq!(cfg[0].severity, Severity::High, "config severity: {name}");
    }
}

/// The first character of a value is free, so what starts with punctuation
/// and is not a token has to be named in `allow`.
#[test]
fn token_rules_ignore_masked_values_and_other_references() {
    let rules = embedded_rules().expect("embedded rules load");
    let count = |value: &str| {
        let text = mcp_json("API_TOKEN", value, false);
        let found = scan_text(&rules, "public/.mcp.json", &text, Lang::En);
        (of_rule(&found, TOKEN).len(), of_rule(&found, MCP).len())
    };
    for value in [
        "********",
        "Bearer ********",
        "••••••••",
        "***REDACTED***",
        "[REDACTED]",
        "__API_TOKEN__",
        "{env:API_TOKEN}",
        "{file:~/.token}",
        "$(get-token)",
        "$env:API_TOKEN",
        "#{API_TOKEN}",
        "%(API_TOKEN)s",
        "`get-token`",
        "/etc/app/token",
        "/home/me/token",
        "/run/secrets/token",
        "../secrets/token",
        "~/.config/token",
    ] {
        assert_eq!(count(value), (0, 0), "not a token: {value}");
    }
    // The working directory is not a password.
    for (key, want) in [("PWD", 0), ("OLDPWD", 0), ("DB_PWD", 1)] {
        let text = mcp_json(key, "srv/FAKE-app", false);
        let found = scan_text(&rules, "public/.mcp.json", &text, Lang::En);
        let got = (of_rule(&found, TOKEN).len(), of_rule(&found, MCP).len());
        assert_eq!(got, (want, want), "key {key}");
    }
    // The same punctuation at the start of a real value.
    let v = ["FAKE", "value", "abcdef1"].join("_");
    for start in ["**", "[", "__", "{", "$(", "#{", "%(", "`", "/etc"] {
        let value = format!("{start}{v}");
        assert_eq!(count(&value), (1, 1), "token that starts with {start}");
    }
}

#[test]
fn critical_token_rule_never_fires_outside_a_web_root() {
    let rules = embedded_rules().expect("embedded rules load");
    for (name, key, value, leading_blank) in matching_mcp_rows() {
        let text = mcp_json(key, &value, leading_blank);
        let found = scan_text(&rules, ".mcp.json", &text, Lang::En);
        assert!(
            of_rule(&found, TOKEN).is_empty(),
            "critical Rule outside web root: {name}"
        );
        assert!(
            of_rule(&found, CONFIG).is_empty(),
            "config Rule outside web root: {name}"
        );
    }
}

#[test]
fn matched_token_never_appears_in_report_or_markdown() {
    let rules = embedded_rules().expect("embedded rules load");
    for (name, key, value, leading_blank) in matching_mcp_rows() {
        let text = mcp_json(key, &value, leading_blank);
        let found = scan_text(&rules, "public/.mcp.json", &text, Lang::En);
        assert_eq!(of_rule(&found, TOKEN).len(), 1, "must match: {name}");
        let report = report_of(found);
        let json = serde_json::to_string(&report).expect("serialize report");
        let md = to_markdown(&report, Lang::En);
        assert!(!json.contains(&value), "report leaks token: {name}");
        assert!(!md.contains(&value), "markdown leaks token: {name}");
        if let Some(token) = value.strip_prefix("Bearer ") {
            assert!(!json.contains(token), "report leaks bearer token: {name}");
            assert!(!md.contains(token), "markdown leaks bearer token: {name}");
        }
    }
}

#[test]
fn mcp_token_rules_share_pattern_and_allow() {
    let rules = embedded_rules().expect("embedded rules load");
    let find = |id: &str| {
        rules
            .iter()
            .find(|r| r.id == id)
            .unwrap_or_else(|| panic!("{id} missing"))
    };
    let mcp = find(MCP);
    let token = find(TOKEN);
    assert_eq!(
        mcp.pattern.as_str(),
        token.pattern.as_str(),
        "mcp and web-root token Rules drifted on pattern"
    );
    let mcp_allow: Vec<&str> = mcp.allow.iter().map(|r| r.as_str()).collect();
    let token_allow: Vec<&str> = token.allow.iter().map(|r| r.as_str()).collect();
    assert_eq!(
        mcp_allow, token_allow,
        "mcp and web-root token Rules drifted on allow"
    );
}
