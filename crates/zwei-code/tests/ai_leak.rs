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
