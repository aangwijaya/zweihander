//! Gemini CLI: Rules allow_all_shell, policy_allows_all, auto_edit,
//! trusted_mcp, folder_trust_off, MCP, hooks, and unreadable config.

mod common;

use common::FakeHome;
use zwei_coding_agent::gemini;
use zwei_coding_agent::home::Home;
use zwei_coding_agent::profile::{Approval, HookAction, Loaded, Sandbox};
use zwei_coding_agent::ruledef::Ctx;
use zwei_coding_agent::{ScanOpts, scan_home_with};
use zwei_core::{Finding, Lang, Severity, Status};

const ALL_SHELL: &str = "coding_agents.gemini.allow_all_shell";
const POLICY: &str = "coding_agents.gemini.policy_allows_all";
const AUTO_EDIT: &str = "coding_agents.gemini.auto_edit";
const TRUSTED: &str = "coding_agents.gemini.trusted_mcp";
const FOLDER: &str = "coding_agents.gemini.folder_trust_off";

fn load(files: &[(&str, &str)]) -> Loaded {
    let home = FakeHome::new(files);
    let h = Home::new(home.root(), home.owner());
    gemini::load(
        &h,
        &Ctx {
            user: Some("alice"),
            lang: Lang::En,
        },
    )
}

fn settings(json: &str) -> Loaded {
    load(&[(".gemini/settings.json", json)])
}

fn with_policy(json: &str, policy: &str) -> Loaded {
    load(&[
        (".gemini/settings.json", json),
        (".gemini/policies/p.toml", policy),
    ])
}

fn rule<'a>(l: &'a Loaded, id: &str) -> &'a Finding {
    l.findings
        .iter()
        .find(|f| f.rule_id == id)
        .unwrap_or_else(|| panic!("no finding for {id}"))
}

// 1. Each Rule: vulnerable and safe

#[test]
fn allow_all_shell_fail_pass_and_severity() {
    let l = settings(r#"{"tools":{"allowed":["run_shell_command"]}}"#);
    let f = rule(&l, ALL_SHELL);
    assert_eq!(f.status, Status::Fail);
    assert_eq!(f.severity, Severity::High);
    assert_eq!(f.cwe, vec!["CWE-250".to_string()]);
    assert_eq!(l.profile.approval, Approval::None);

    let l = settings(r#"{"tools":{"allowed":["run_shell_command"],"sandbox":"docker"}}"#);
    let f = rule(&l, ALL_SHELL);
    assert_eq!(f.status, Status::Fail);
    assert_eq!(f.severity, Severity::Medium);

    let l = settings(r#"{"tools":{"allowed":["run_shell_command(git status)","read_file"]}}"#);
    assert_eq!(rule(&l, ALL_SHELL).status, Status::Pass);
    assert_eq!(l.profile.approval, Approval::Human);
}

const ALLOW_ALL_POLICY: &str =
    "[[rule]]\ntoolName = \"run_shell_command\"\ndecision = \"allow\"\npriority = 100\n";

#[test]
fn policy_allows_all_fail_pass_and_severity() {
    let l = with_policy("{}", ALLOW_ALL_POLICY);
    let f = rule(&l, POLICY);
    assert_eq!(f.status, Status::Fail);
    assert_eq!(f.severity, Severity::High);
    assert!(f.evidence.iter().any(|e| e == ".gemini/policies/p.toml"));
    assert_eq!(l.profile.approval, Approval::None);

    let l = with_policy(r#"{"security":{"toolSandboxing":true}}"#, ALLOW_ALL_POLICY);
    assert_eq!(rule(&l, POLICY).severity, Severity::Medium);

    let l = with_policy(
        "{}",
        "[[rule]]\ntoolName = \"read_file\"\ndecision = \"allow\"\n",
    );
    assert_eq!(rule(&l, POLICY).status, Status::Pass);
    assert_eq!(l.profile.approval, Approval::Human);
}

#[test]
fn policy_tool_name_forms() {
    for tool in ["\"*\"", "[\"read_file\", \"*\"]", "[\"run_shell_command\"]"] {
        let l = with_policy(
            "{}",
            &format!("[[rule]]\ntoolName = {tool}\ndecision = \"allow\"\n"),
        );
        assert_eq!(rule(&l, POLICY).status, Status::Fail, "{tool}");
    }
}

// 4. One test per filter

#[test]
fn policy_with_command_prefix_does_not_fire() {
    let l = with_policy(
        "{}",
        "[[rule]]\ntoolName = \"run_shell_command\"\ndecision = \"allow\"\ncommandPrefix = \"git \"\n",
    );
    assert_eq!(rule(&l, POLICY).status, Status::Pass);
}

#[test]
fn policy_with_command_regex_does_not_fire() {
    let l = with_policy(
        "{}",
        "[[rule]]\ntoolName = \"run_shell_command\"\ndecision = \"allow\"\ncommandRegex = \"^git status$\"\n",
    );
    assert_eq!(rule(&l, POLICY).status, Status::Pass);
}

#[test]
fn policy_with_args_pattern_does_not_fire() {
    let l = with_policy(
        "{}",
        "[[rule]]\ntoolName = \"*\"\ndecision = \"allow\"\nargsPattern = \"x\"\n",
    );
    assert_eq!(rule(&l, POLICY).status, Status::Pass);
}

#[test]
fn policy_ask_user_and_deny_do_not_fire() {
    for decision in ["ask_user", "deny"] {
        let l = with_policy(
            "{}",
            &format!("[[rule]]\ntoolName = \"*\"\ndecision = \"{decision}\"\n"),
        );
        assert_eq!(rule(&l, POLICY).status, Status::Pass, "{decision}");
    }
}

#[test]
fn auto_edit_fail_and_pass() {
    let l = settings(r#"{"general":{"defaultApprovalMode":"auto_edit"}}"#);
    let f = rule(&l, AUTO_EDIT);
    assert_eq!(f.status, Status::Fail);
    assert_eq!(f.severity, Severity::Low);
    for mode in ["default", "plan"] {
        let l = settings(&format!(
            r#"{{"general":{{"defaultApprovalMode":"{mode}"}}}}"#
        ));
        assert_eq!(rule(&l, AUTO_EDIT).status, Status::Pass);
    }
}

#[test]
fn trusted_mcp_names_the_server() {
    let l = settings(
        r#"{"mcpServers":{"fs":{"command":"x","trust":true},"web":{"url":"https://a.example","trust":false},"db":{"command":"y"}}}"#,
    );
    let f = rule(&l, TRUSTED);
    assert_eq!(f.status, Status::Fail);
    assert_eq!(f.severity, Severity::Medium);
    assert!(f.evidence.iter().any(|e| e.contains("fs")));
    assert!(
        !f.evidence
            .iter()
            .any(|e| e.contains("web") || e.contains("db"))
    );
    let l = settings(r#"{"mcpServers":{"fs":{"command":"x"}}}"#);
    assert_eq!(rule(&l, TRUSTED).status, Status::Pass);
}

#[test]
fn folder_trust_off_fail_and_pass() {
    let l = settings(r#"{"security":{"folderTrust":{"enabled":false}}}"#);
    let f = rule(&l, FOLDER);
    assert_eq!(f.status, Status::Fail);
    assert_eq!(f.severity, Severity::Medium);
    assert_eq!(f.cwe, vec!["CWE-829".to_string()]);
    for json in [r#"{"security":{"folderTrust":{"enabled":true}}}"#, "{}"] {
        assert_eq!(rule(&settings(json), FOLDER).status, Status::Pass);
    }
}

// 2. Sandbox values

#[test]
fn sandbox_value_table() {
    let cases: [(&str, Sandbox); 8] = [
        (r#"{"tools":{"sandbox":true}}"#, Sandbox::On),
        (r#"{"tools":{"sandbox":"docker"}}"#, Sandbox::On),
        (r#"{"security":{"toolSandboxing":true}}"#, Sandbox::On),
        (r#"{"tools":{"sandbox":false}}"#, Sandbox::Off),
        (r#"{"tools":{"sandbox":""}}"#, Sandbox::Off),
        (r#"{"security":{"toolSandboxing":false}}"#, Sandbox::Off),
        ("{}", Sandbox::Off),
        ("// comment\n{\"tools\":{\"sandbox\":true,},}", Sandbox::On),
    ];
    for (json, want) in cases {
        assert_eq!(settings(json).profile.sandbox, want, "{json}");
    }
}

// 5. MCP and hooks

#[test]
fn mcp_servers_are_read() {
    let l = settings(
        r#"{"mcpServers":{
        "local":{"command":"npx","args":["-y","srv"],"env":{"K":"FAKE"}},
        "sse":{"url":"https://a.example/sse","headers":{"X":"FAKE"}},
        "http":{"httpUrl":"https://b.example","oauth":{"enabled":true}},
        "prov":{"url":"https://c.example","authProviderType":"google_credentials"}}}"#,
    );
    let by = |n: &str| l.profile.mcp.iter().find(|m| m.name == n).unwrap();
    assert_eq!(l.profile.mcp.len(), 4);
    assert_eq!(by("local").command.as_deref(), Some("npx"));
    assert_eq!(by("local").args, ["-y", "srv"]);
    assert_eq!(by("local").env.len(), 1);
    assert!(by("sse").url.is_some());
    assert_eq!(by("sse").headers.len(), 1);
    assert!(!by("sse").has_auth_key);
    assert!(by("http").url.is_some() && by("http").has_auth_key);
    assert!(by("prov").has_auth_key);
}

const HOOKS: &str = r#"{"hooks":{
    "BeforeTool":[{"matcher":"*","hooks":[{"type":"command","command":"audit.sh"},{"type":"other","command":"x"}]}],
    "SessionStart":[{"hooks":[{"type":"command","command":"hello.sh"}]}]}"#;

#[test]
fn hooks_are_read() {
    let l = settings(&format!("{HOOKS}}}"));
    let mut events: Vec<&str> = l.profile.hooks.iter().map(|h| h.event.as_str()).collect();
    events.sort();
    assert_eq!(events, ["BeforeTool", "SessionStart"]);
    assert!(
        l.profile
            .hooks
            .iter()
            .any(|h| h.action == HookAction::Command("audit.sh".into()))
    );
}

#[test]
fn hooks_config_disabled_empties_hooks() {
    let l = settings(&format!("{HOOKS},\"hooksConfig\":{{\"enabled\":false}}}}"));
    assert!(l.profile.hooks.is_empty());
}

// 6. Broken files

#[test]
fn broken_settings_is_skipped_without_contents() {
    let l = settings("{\"token\": \"FAKE-secret-in-broken-file\", ");
    assert_eq!(l.findings.len(), 1);
    let f = &l.findings[0];
    assert_eq!(f.rule_id, "coding_agents.config_unreadable");
    assert_eq!(f.status, Status::Skipped);
    assert!(f.evidence.iter().any(|e| e == ".gemini/settings.json"));
    assert!(!format!("{f:?}").contains("FAKE-"));
}

#[test]
fn broken_policy_is_skipped_other_rules_still_run() {
    let l = with_policy("{}", "[[rule\ntoolName = FAKE-policy-secret");
    let skipped: Vec<&Finding> = l
        .findings
        .iter()
        .filter(|f| f.rule_id == "coding_agents.config_unreadable")
        .collect();
    assert_eq!(skipped.len(), 1);
    assert!(
        skipped[0]
            .evidence
            .iter()
            .any(|e| e == ".gemini/policies/p.toml")
    );
    assert!(!format!("{:?}", l.findings).contains("FAKE-"));
    assert_eq!(rule(&l, ALL_SHELL).status, Status::Pass);
    // The broken policy may allow everything.
    assert!(l.findings.iter().all(|f| f.rule_id != POLICY));
    assert_eq!(l.profile.approval, Approval::Unknown);
    // Another policy that does is still reported.
    let l = load(&[
        (".gemini/policies/a.toml", "x = ["),
        (".gemini/policies/b.toml", ALLOW_ALL),
    ]);
    assert_eq!(rule(&l, POLICY).status, Status::Fail);
    assert_eq!(l.profile.approval, Approval::None);
}

const ALLOW_ALL: &str = "[[rule]]\ntoolName = \"*\"\ndecision = \"allow\"\n";

#[test]
fn broken_settings_do_not_hide_an_open_policy() {
    for json in ["{broken", "[]"] {
        let l = with_policy(json, ALLOW_ALL);
        let f = rule(&l, POLICY);
        assert_eq!((f.status, f.severity), (Status::Fail, Severity::High));
        assert_eq!(l.findings.len(), 2);
        assert_eq!(l.profile.approval, Approval::None);
        assert_eq!(l.profile.sandbox, Sandbox::Unknown);

        let l = settings(json);
        assert_eq!(l.findings.len(), 1, "{json}");
        assert_eq!(l.findings[0].status, Status::Skipped);
        assert_eq!(l.profile.approval, Approval::Unknown);
    }
}

#[test]
fn policy_narrowed_to_a_server_subagent_or_annotation_does_not_fire() {
    for line in [
        "mcpName = \"docs\"",
        "subagent = \"reviewer\"",
        "toolAnnotations = { readOnlyHint = true }",
    ] {
        let l = with_policy("{}", &format!("{ALLOW_ALL}{line}\n"));
        assert_eq!(rule(&l, POLICY).status, Status::Pass, "{line}");
        assert_eq!(l.profile.approval, Approval::Human, "{line}");
    }
}

#[test]
fn scan_finishes_with_broken_gemini_config() {
    let home = FakeHome::new(&[(".gemini/settings.json", "{ nope")]);
    let opts = ScanOpts {
        user: Some("alice".into()),
        platform: "linux".into(),
        ..ScanOpts::default()
    };
    let report = scan_home_with(home.root(), home.owner(), &opts, &[], &mut |_| {});
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "coding_agents.config_unreadable" && f.status == Status::Skipped)
    );
}
