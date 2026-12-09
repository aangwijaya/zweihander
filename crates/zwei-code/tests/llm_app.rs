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

// ---------------------------------------------------------------- M3.7

const EXEC: &str = "llm_app.output_to_code_exec";
const SQL: &str = "llm_app.output_to_sql";
const PATH: &str = "llm_app.output_to_path";
const HTML: &str = "llm_app.output_rendered_as_html";
const RAW: &str = "llm_app.markdown_raw_html";
const IMG: &str = "llm_app.markdown_remote_images";

#[test]
fn m37_rules_are_embedded_with_metadata() {
    let rules = embedded_rules().expect("embedded rules load");
    for (id, sev, conf) in [
        (EXEC, Severity::High, Confidence::Low),
        (SQL, Severity::High, Confidence::Low),
        (PATH, Severity::High, Confidence::Low),
        (HTML, Severity::High, Confidence::Low),
        (RAW, Severity::High, Confidence::Medium),
        (IMG, Severity::Medium, Confidence::Low),
    ] {
        let r = rules
            .iter()
            .find(|r| r.id == id)
            .unwrap_or_else(|| panic!("{id} missing"));
        assert_eq!(r.category, Category::LlmApp, "{id}");
        assert_eq!(r.severity, sev, "{id}");
        assert_eq!(r.confidence, conf, "{id}");
        assert_eq!(r.exposure, Exposure::Content, "{id}");
        assert!(!r.cwe.is_empty(), "{id}");
        assert!(r.owasp.iter().any(|o| o == "LLM05:2025"), "{id}");
        assert!(!r.message.en.is_empty() && !r.message.id.is_empty(), "{id}");
        assert!(!r.remediation.en.is_empty() && !r.remediation.id.is_empty());
        assert!(r.source.is_some(), "{id}");
    }
}

#[test]
fn output_to_code_exec_needs_sink_and_marker() {
    assert_eq!(
        count(&scan("output_to_code_exec", "vulnerable.py"), EXEC),
        3
    );
    assert_eq!(
        count(&scan("output_to_code_exec", "vulnerable.ts"), EXEC),
        1
    );
    assert!(scan("output_to_code_exec", "safe.py").is_empty());
}

#[test]
fn output_to_sql_flags_marked_output_only() {
    assert_eq!(count(&scan("output_to_sql", "vulnerable.py"), SQL), 1);
    assert_eq!(count(&scan("output_to_sql", "vulnerable.ts"), SQL), 1);
    assert_eq!(count(&scan("output_to_sql", "safe.py"), SQL), 0);
}

#[test]
fn output_to_path_flags_marked_output_only() {
    assert_eq!(count(&scan("output_to_path", "vulnerable.py"), PATH), 1);
    assert_eq!(count(&scan("output_to_path", "vulnerable.ts"), PATH), 1);
    assert_eq!(count(&scan("output_to_path", "safe.py"), PATH), 0);
}

#[test]
fn output_rendered_as_html_flags_raw_sinks_not_text() {
    for name in [
        "vulnerable.tsx",
        "vulnerable.vue",
        "vulnerable.svelte",
        "vulnerable_inner.ts",
    ] {
        let f = scan("output_rendered_as_html", name);
        assert_eq!(count(&f, HTML), 1, "{name}");
    }
    for name in ["safe.tsx", "safe.svelte"] {
        assert_eq!(
            count(&scan("output_rendered_as_html", name), HTML),
            0,
            "{name}"
        );
    }
}

/// Path and file variables from the model (`aiPath`, `llm_file`), the Claude
/// Agent SDK result, and the OpenAI SDK `output_text` are all output markers.
#[test]
fn output_markers_cover_paths_and_every_framework() {
    assert_eq!(
        count(&scan("output_to_path", "vulnerable_path.ts"), PATH),
        2
    );
    assert_eq!(count(&scan("output_to_path", "safe.ts"), PATH), 0);
    assert_eq!(
        count(&scan("output_to_code_exec", "vulnerable_claude.py"), EXEC),
        1
    );
    assert_eq!(
        count(&scan("output_to_code_exec", "vulnerable_openai.py"), EXEC),
        1
    );
    assert_eq!(count(&scan("output_to_code_exec", "safe.ts"), EXEC), 0);
    assert_eq!(count(&scan("output_to_sql", "safe.ts"), SQL), 0);
}

#[test]
fn markdown_raw_html_is_silenced_by_sanitize() {
    assert_eq!(count(&scan("markdown_raw_html", "vulnerable.tsx"), RAW), 2);
    assert_eq!(count(&scan("markdown_raw_html", "safe.tsx"), RAW), 0);
}

#[test]
fn markdown_remote_images_respects_filters_and_extension() {
    let f = scan("markdown_remote_images", "vulnerable.tsx");
    assert_eq!(count(&f, IMG), 1);
    assert_eq!(count(&scan("markdown_remote_images", "safe.tsx"), IMG), 0);
    assert_eq!(count(&scan("markdown_remote_images", "not_tsx.js"), IMG), 0);
}

// ------------------------------------------------------------ M3.8

const SYSIN: &str = "llm_app.user_input_in_system_prompt";
const LIMOFF: &str = "llm_app.agent_turn_limit_disabled";
const NOLIM: &str = "llm_app.agent_without_turn_limit";
const CQUERY: &str = "llm_app.claude_query_without_max_turns";

#[test]
fn m38_rules_are_embedded_with_metadata() {
    let rules = embedded_rules().expect("embedded rules load");
    for (id, conf, cwe, owasp) in [
        (SYSIN, Confidence::Low, "CWE-1427", "LLM01:2025"),
        (LIMOFF, Confidence::High, "CWE-770", "LLM10:2025"),
        (NOLIM, Confidence::Low, "CWE-770", "LLM10:2025"),
        (CQUERY, Confidence::Low, "CWE-770", "LLM10:2025"),
    ] {
        let r = rules
            .iter()
            .find(|r| r.id == id)
            .unwrap_or_else(|| panic!("{id} missing"));
        assert_eq!(r.category, Category::LlmApp, "{id}");
        assert_eq!(r.severity, Severity::Medium, "{id}");
        assert_eq!(r.confidence, conf, "{id}");
        assert_eq!(r.exposure, Exposure::Content, "{id}");
        assert!(r.cwe.iter().any(|c| c == cwe), "{id}");
        assert!(r.owasp.iter().any(|c| c == owasp), "{id}");
        assert!(
            !r.message.id.is_empty() && !r.remediation.id.is_empty(),
            "{id}"
        );
        assert!(r.source.is_some(), "{id}");
    }
}

#[test]
fn user_input_in_system_prompt_flags_interpolation_only() {
    let d = "user_input_in_system_prompt";
    assert_eq!(count(&scan(d, "vulnerable.py"), SYSIN), 4);
    assert_eq!(count(&scan(d, "vulnerable.ts"), SYSIN), 2);
    assert_eq!(count(&scan(d, "vulnerable_more.py"), SYSIN), 4);
    assert_eq!(count(&scan(d, "vulnerable_more.ts"), SYSIN), 3);
    for name in ["safe.py", "safe.ts", "no_framework.py"] {
        assert_eq!(count(&scan(d, name), SYSIN), 0, "{name}");
    }
}

#[test]
fn agent_turn_limit_disabled_flags_off_and_huge_limits() {
    let d = "agent_turn_limit_disabled";
    assert_eq!(count(&scan(d, "vulnerable.py"), LIMOFF), 2);
    assert_eq!(count(&scan(d, "vulnerable.ts"), LIMOFF), 4);
    for name in ["safe.py", "safe.ts"] {
        assert_eq!(count(&scan(d, name), LIMOFF), 0, "{name}");
    }
}

#[test]
fn agent_without_turn_limit_respects_nearby_limit_and_keywords() {
    let d = "agent_without_turn_limit";
    assert_eq!(count(&scan(d, "vulnerable.py"), NOLIM), 2);
    assert_eq!(count(&scan(d, "vulnerable.ts"), NOLIM), 1);
    assert_eq!(count(&scan(d, "vulnerable_import_only.py"), NOLIM), 1);
    for name in [
        "safe_max_turns.py",
        "safe_middleware.py",
        "safe_recursion.py",
        "safe.ts",
        "safe_recursion.ts",
        "no_framework.py",
    ] {
        assert_eq!(count(&scan(d, name), NOLIM), 0, "{name}");
    }
}

#[test]
fn claude_query_without_max_turns_respects_limit_and_keyword() {
    let d = "claude_query_without_max_turns";
    assert_eq!(count(&scan(d, "vulnerable.ts"), CQUERY), 1);
    for name in ["safe.ts", "no_framework.ts"] {
        assert_eq!(count(&scan(d, name), CQUERY), 0, "{name}");
    }
}
