//! Acceptance tests for M3.6: LLM App Rules 1 (code or shell execution on the
//! host without a sandbox) and 5 (MCP server over HTTP without auth, or bound
//! to all interfaces).

use std::path::PathBuf;

use zwei_code::rules::{Lang, embedded_rules};
use zwei_code::secrets::scan_text;
use zwei_core::{Category, Confidence, Exposure, Finding, Severity};

const SHELL: &str = "llm_app.openai_agents_host_shell";
const BYPASS: &str = "llm_app.claude_agent_bypass_permissions";
const BIND: &str = "llm_app.mcp_bind_all_interfaces";
const NOAUTH: &str = "llm_app.mcp_http_without_auth";

fn fixture(rule: &str, name: &str) -> String {
    let path: PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "tests",
        "fixtures",
        "llm_app",
        rule,
        name,
    ]
    .iter()
    .collect();
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn scan(dir: &str, name: &str) -> Vec<Finding> {
    scan_text(
        &embedded_rules().expect("embedded rules load"),
        &format!("app/{name}"),
        &fixture(dir, name),
        Lang::En,
    )
}

fn count(findings: &[Finding], rule_id: &str) -> usize {
    findings.iter().filter(|f| f.rule_id == rule_id).count()
}

#[test]
fn four_rules_are_embedded_with_cwe_and_both_languages() {
    let rules = embedded_rules().expect("embedded rules load");
    for id in [SHELL, BYPASS, BIND, NOAUTH] {
        let rule = rules
            .iter()
            .find(|r| r.id == id)
            .unwrap_or_else(|| panic!("{id} missing"));
        assert_eq!(rule.category, Category::LlmApp, "{id}");
        assert!(!rule.cwe.is_empty(), "{id}");
        assert!(!rule.owasp.is_empty(), "{id}");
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
fn rule_one_remediation_names_concrete_sandboxes_in_both_languages() {
    let rules = embedded_rules().expect("embedded rules load");
    for id in [SHELL, BYPASS] {
        let rule = rules.iter().find(|r| r.id == id).expect(id);
        assert_eq!(rule.severity, Severity::High, "{id}");
        assert_eq!(rule.exposure, Exposure::Content, "{id}");
        for text in [&rule.remediation.en, &rule.remediation.id] {
            for word in ["Docker", "E2B", "gVisor", "Firecracker"] {
                assert!(text.contains(word), "{id}: `{word}` missing in `{text}`");
            }
        }
    }
    let shell = rules.iter().find(|r| r.id == SHELL).unwrap();
    assert_eq!(shell.confidence, Confidence::Medium);
    let bypass = rules.iter().find(|r| r.id == BYPASS).unwrap();
    assert!(bypass.remediation.en.contains("sandbox-runtime"));
}

#[test]
fn rule_five_rules_are_internet_exposed() {
    let rules = embedded_rules().expect("embedded rules load");
    let bind = rules.iter().find(|r| r.id == BIND).unwrap();
    assert_eq!(bind.exposure, Exposure::Internet);
    assert_eq!(bind.confidence, Confidence::High);
    let noauth = rules.iter().find(|r| r.id == NOAUTH).unwrap();
    assert_eq!(noauth.exposure, Exposure::Internet);
    assert!(noauth.assumption.is_some());
}

#[test]
fn openai_host_shell_flags_local_execution_only() {
    let py = scan("openai_agents_host_shell", "vulnerable.py");
    assert_eq!(count(&py, SHELL), 3, "executor, local env, LocalShellTool");
    let ts = scan("openai_agents_host_shell", "vulnerable.ts");
    assert_eq!(count(&ts, SHELL), 1);
    assert_eq!(
        count(&scan("openai_agents_host_shell", "safe.py"), SHELL),
        0
    );
    assert_eq!(
        count(&scan("openai_agents_host_shell", "safe.ts"), SHELL),
        0
    );
}

#[test]
fn claude_bypass_permissions_needs_no_sandbox_nearby() {
    for name in ["vulnerable.py", "vulnerable.ts"] {
        let f = scan("claude_agent_bypass_permissions", name);
        assert_eq!(count(&f, BYPASS), 1, "{name}");
    }
    for name in ["safe.py", "safe.ts"] {
        let f = scan("claude_agent_bypass_permissions", name);
        assert_eq!(count(&f, BYPASS), 0, "{name}");
    }
}

#[test]
fn mcp_bind_all_interfaces_is_silenced_by_allowed_hosts() {
    for name in ["vulnerable.py", "vulnerable.ts"] {
        let f = scan("mcp_bind_all_interfaces", name);
        assert_eq!(count(&f, BIND), 1, "{name}");
    }
    for name in ["safe.py", "safe.ts"] {
        let f = scan("mcp_bind_all_interfaces", name);
        assert_eq!(count(&f, BIND), 0, "{name}");
    }
}

#[test]
fn mcp_http_without_auth_skips_auth_and_stdio() {
    for name in ["vulnerable.py", "vulnerable.ts"] {
        let f = scan("mcp_http_without_auth", name);
        assert_eq!(count(&f, NOAUTH), 1, "{name}");
    }
    for name in ["safe.py", "safe_verifier_only.py", "safe.ts", "stdio.py"] {
        let f = scan("mcp_http_without_auth", name);
        assert_eq!(count(&f, NOAUTH), 0, "{name}");
    }
}

#[test]
fn files_without_framework_keywords_trigger_nothing() {
    for name in ["plain.py", "http_server.py"] {
        let f = scan("no_framework", name);
        assert!(f.is_empty(), "{name}: {f:?}");
    }
}
