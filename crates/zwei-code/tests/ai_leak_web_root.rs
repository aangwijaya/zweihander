//! M6.2: AI leak Rules for Coding Agent config files committed inside a web
//! folder the server publishes. The file is downloadable by anyone who can
//! reach the site, so Exposure is `internet` even for a private repo.

use std::path::PathBuf;

use zwei_code::rules::{Lang, embedded_rules};
use zwei_code::secrets::scan_text;
use zwei_core::report::markdown::to_markdown;
use zwei_core::{Category, Exposure, Finding, REPORT_VERSION, Report, Severity};

const CREDS: &str = "ai_leak.agent_credentials_in_web_root";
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
        applied_context: vec![],
        suppressed: vec![],
    }
}

#[test]
fn new_rules_are_embedded_with_cwe_owasp_and_both_languages() {
    let rules = embedded_rules().expect("embedded rules load");
    for id in [CREDS, TOKEN, CONFIG] {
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
        match rule {
            CREDS | TOKEN => assert_eq!(f.severity, Severity::Critical, "{rule} {path}"),
            CONFIG => assert_eq!(f.severity, Severity::High, "{rule} {path}"),
            other => panic!("unexpected rule {other}"),
        }
    }
}

fn rule_cwe(rule: &str) -> String {
    match rule {
        TOKEN => "CWE-798",
        CREDS | CONFIG => "CWE-538",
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
            for file in configs {
                let path = format!("{prefix}{folder}/{file}");
                let found = scan(&path, &token);
                assert_eq!(of_rule(&found, TOKEN).len(), 1, "{TOKEN} {path}");
                assert_eq!(of_rule(&found, CONFIG).len(), 1, "{CONFIG} {path}");
            }
        }
    }
}
