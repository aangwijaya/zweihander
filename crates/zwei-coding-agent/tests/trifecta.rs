//! Lethal Trifecta: the severity function over every combination, then
//! end to end through `scan_home_with`.

mod common;

use common::FakeHome;
use zwei_coding_agent::profile::{AgentProfile, Approval, Sandbox};
use zwei_coding_agent::ruledef::Ctx;
use zwei_coding_agent::tools::Tool;
use zwei_coding_agent::trifecta::{check, severity};
use zwei_coding_agent::{ScanOpts, scan_home_with};
use zwei_core::{Confidence, Finding, Lang, Severity, Status};

const RULE: &str = "coding_agents.lethal_trifecta";

/// Expected severity, computed apart from the implementation: the level
/// number starts at 4 (critical) and loses points, floor 1 (low).
fn expected(a: Approval, s: Sandbox, shell: bool, sensitive: bool, container: bool) -> Severity {
    let mut level: i32 = 4;
    level -= match a {
        Approval::Human => 2,
        Approval::Reviewed => 1,
        _ => 0,
    };
    level -= if s == Sandbox::On { 2 } else { 0 };
    level -= i32::from(!shell);
    level -= i32::from(!sensitive);
    level -= i32::from(container);
    match level.max(1) {
        4 => Severity::Critical,
        3 => Severity::High,
        2 => Severity::Medium,
        _ => Severity::Low,
    }
}

#[test]
fn severity_matches_the_table_for_every_combination() {
    let approvals = [
        Approval::Human,
        Approval::Reviewed,
        Approval::None,
        Approval::Unknown,
    ];
    let sandboxes = [Sandbox::On, Sandbox::Off, Sandbox::Unknown];
    let mut n = 0;
    for a in approvals {
        for s in sandboxes {
            for shell in [false, true] {
                for sensitive in [false, true] {
                    for container in [false, true] {
                        assert_eq!(
                            severity(a, s, shell, sensitive, container),
                            expected(a, s, shell, sensitive, container),
                            "{a:?} {s:?} shell={shell} sensitive={sensitive} container={container}"
                        );
                        n += 1;
                    }
                }
            }
        }
    }
    assert_eq!(n, 96);
}

#[test]
fn severity_explicit_cases() {
    use Approval as A;
    use Sandbox as S;
    let sev = |a, s| severity(a, s, true, true, false);
    assert_eq!(sev(A::None, S::Off), Severity::Critical);
    assert_eq!(sev(A::Unknown, S::Unknown), Severity::Critical);
    assert_eq!(sev(A::Reviewed, S::Off), Severity::High);
    assert_eq!(sev(A::Human, S::Off), Severity::Medium);
    assert_eq!(sev(A::None, S::On), Severity::Medium);
    assert_eq!(sev(A::Human, S::On), Severity::Low);
}

const SSH: (&str, &str) = (".ssh/id_ed25519", "FAKE EXAMPLE key\n");

fn scan(files: &[(&str, &str)], container: bool) -> Vec<Finding> {
    let home = FakeHome::new(files);
    let opts = ScanOpts {
        user: Some("alice".into()),
        platform: "linux".into(),
        container,
        ..ScanOpts::default()
    };
    let report = scan_home_with(home.root(), home.owner(), &opts, &[], &mut |_| {});
    report
        .findings
        .into_iter()
        .filter(|f| f.rule_id == RULE)
        .collect()
}

/// The Coding Agent a Finding is about, from its title.
fn tool_of(f: &Finding) -> &str {
    f.title.strip_prefix("Lethal Trifecta: ").unwrap_or("?")
}

fn sev(findings: &[Finding], tool: &str) -> Severity {
    let f: Vec<_> = findings.iter().filter(|f| tool_of(f) == tool).collect();
    assert_eq!(f.len(), 1, "{tool}: {findings:?}");
    assert_eq!(f[0].status, Status::Fail);
    f[0].severity
}

const ALL_TOOLS: [(&str, &str); 5] = [
    (".claude/keep", ""),
    (".codex/keep", ""),
    (".gemini/settings.json", "{}"),
    (".config/opencode/keep", ""),
    (".jcode/keep", ""),
];

#[test]
fn end_to_end_without_config() {
    let mut files = ALL_TOOLS.to_vec();
    files.push(SSH);
    let f = scan(&files, false);
    assert_eq!(f.len(), 5);
    assert_eq!(sev(&f, "Claude Code"), Severity::High);
    assert_eq!(sev(&f, "Codex CLI"), Severity::Low);
    assert_eq!(sev(&f, "Gemini CLI"), Severity::Medium);
    assert_eq!(sev(&f, "OpenCode"), Severity::Critical);
    assert_eq!(sev(&f, "Jcode"), Severity::Critical);
}

#[test]
fn without_sensitive_files_each_drops_one_level() {
    let f = scan(&ALL_TOOLS, false);
    assert_eq!(sev(&f, "Claude Code"), Severity::Medium);
    assert_eq!(sev(&f, "Codex CLI"), Severity::Low);
    assert_eq!(sev(&f, "Gemini CLI"), Severity::Low);
    assert_eq!(sev(&f, "OpenCode"), Severity::High);
    assert_eq!(sev(&f, "Jcode"), Severity::High);
}

#[test]
fn bypass_permissions_is_critical() {
    let f = scan(
        &[
            (
                ".claude/settings.json",
                r#"{"permissions":{"defaultMode":"bypassPermissions"}}"#,
            ),
            SSH,
        ],
        false,
    );
    assert_eq!(f.len(), 1);
    assert_eq!(sev(&f, "Claude Code"), Severity::Critical);
}

#[test]
fn skip_permissions_alias_makes_claude_critical() {
    let f = scan(
        &[
            (".claude/keep", ""),
            (
                ".bashrc",
                "alias claude='claude --dangerously-skip-permissions'\n",
            ),
            SSH,
        ],
        false,
    );
    assert_eq!(sev(&f, "Claude Code"), Severity::Critical);
}

#[test]
fn container_lowers_one_level() {
    let mut files = ALL_TOOLS.to_vec();
    files.push(SSH);
    let f = scan(&files, true);
    assert_eq!(sev(&f, "Claude Code"), Severity::Medium);
    assert_eq!(sev(&f, "Codex CLI"), Severity::Low);
    assert_eq!(sev(&f, "Gemini CLI"), Severity::Low);
    assert_eq!(sev(&f, "OpenCode"), Severity::High);
    assert_eq!(sev(&f, "Jcode"), Severity::High);
    assert!(
        f.iter()
            .all(|f| f.evidence.contains(&"isolation: container".to_string()))
    );
}

#[test]
fn confidence_assumption_evidence_and_metadata() {
    let f = scan(
        &[(".jcode/keep", ""), SSH, (".aws/credentials", "FAKE\n")],
        false,
    );
    assert_eq!(f.len(), 1);
    let f = &f[0];
    assert_eq!(f.confidence, Confidence::Medium);
    assert!(
        f.assumptions
            .contains(&"the Coding Agent reads untrusted content".to_string())
    );
    assert!(
        f.evidence[0].starts_with("1 sensitive data: ~/"),
        "{:?}",
        f.evidence
    );
    assert!(f.evidence[0].contains("~/.ssh/id_ed25519"));
    assert!(
        f.evidence
            .contains(&"2 untrusted content: assumed".to_string())
    );
    assert!(f.evidence.contains(&"3 can act: shell".to_string()));
    assert!(f.evidence.contains(&"isolation: none".to_string()));
    assert_eq!(f.cwe, vec!["CWE-250", "CWE-1427"]);
    assert_eq!(f.owasp, vec!["LLM01:2025", "LLM06:2025"]);
    assert!(f.remediation.contains("container"));
}

#[test]
fn every_coding_agent_is_named_and_assumes_untrusted_content() {
    let f = scan(&ALL_TOOLS, false);
    let mut names: Vec<&str> = f.iter().map(tool_of).collect();
    names.sort();
    assert_eq!(
        names,
        [
            "Claude Code",
            "Codex CLI",
            "Gemini CLI",
            "Jcode",
            "OpenCode"
        ]
    );
    for f in &f {
        assert_eq!(f.confidence, Confidence::Medium, "{}", f.title);
        assert_eq!(
            f.assumptions[0], "the Coding Agent reads untrusted content",
            "{}",
            f.title
        );
        assert_eq!(f.evidence[0], "1 sensitive data: none");
    }
    let prints: std::collections::HashSet<_> = f.iter().map(|f| &f.fingerprint).collect();
    assert_eq!(prints.len(), 5);
}

fn one(
    approval: Approval,
    sandbox: Sandbox,
    shell: bool,
    sensitive: &[String],
    lang: Lang,
) -> Finding {
    let mut p = AgentProfile::new(Tool::Jcode);
    p.approval = approval;
    p.sandbox = sandbox;
    p.can_run_shell = shell;
    p.assumptions = vec!["from the profile".into()];
    let ctx = Ctx { user: None, lang };
    let mut f = check(&[p], sensitive, &ScanOpts::default(), &ctx);
    assert_eq!(f.len(), 1);
    f.remove(0)
}

#[test]
fn unknown_values_are_assumptions_and_shown() {
    let has = |f: &Finding, text: &str| f.assumptions.iter().any(|a| a == text);
    for (a, a_text) in [
        (Approval::Human, "human"),
        (Approval::Reviewed, "reviewed"),
        (Approval::None, "none"),
        (Approval::Unknown, "unknown"),
    ] {
        for (s, s_text) in [
            (Sandbox::On, "on"),
            (Sandbox::Off, "off"),
            (Sandbox::Unknown, "unknown"),
        ] {
            let f = one(a, s, true, &[], Lang::En);
            assert_eq!(has(&f, "approval mode is unknown"), a == Approval::Unknown);
            assert_eq!(has(&f, "sandbox is unknown"), s == Sandbox::Unknown);
            assert!(has(&f, "from the profile"));
            assert_eq!(f.confidence, Confidence::Medium);
            assert!(f.evidence.contains(&format!("approval: {a_text}")));
            assert!(f.evidence.contains(&format!("sandbox: {s_text}")));
        }
    }
    let f = one(Approval::None, Sandbox::Off, false, &[], Lang::En);
    assert!(f.evidence.contains(&"3 can act: no shell".to_string()));
}

#[test]
fn at_most_five_sensitive_paths_are_listed() {
    let paths: Vec<String> = (1..=7).map(|i| format!(".ssh/id_{i}")).collect();
    let line = |n: usize| {
        one(Approval::None, Sandbox::Off, true, &paths[..n], Lang::En).evidence[0].clone()
    };
    assert_eq!(line(1), "1 sensitive data: ~/.ssh/id_1");
    assert!(line(5).ends_with("~/.ssh/id_5"));
    assert!(line(7).ends_with("~/.ssh/id_5 +2"));
}

#[test]
fn remediation_follows_the_language() {
    let en = one(Approval::None, Sandbox::Off, true, &[], Lang::En);
    let id = one(Approval::None, Sandbox::Off, true, &[], Lang::Id);
    assert_ne!(en.remediation, id.remediation);
    assert_ne!(en.description, id.description);
}

#[test]
fn uninstalled_tools_get_no_finding() {
    let f = scan(&[(".codex/keep", ""), SSH], false);
    assert_eq!(f.len(), 1);
    assert_eq!(tool_of(&f[0]), "Codex CLI");
    assert!(scan(&[SSH], false).is_empty());
}
