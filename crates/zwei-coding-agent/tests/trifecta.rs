//! Lethal Trifecta: the severity function over every combination, then
//! end to end through `scan_home_with`.

mod common;

use common::FakeHome;
use zwei_coding_agent::profile::{Approval, Sandbox};
use zwei_coding_agent::trifecta::severity;
use zwei_coding_agent::{ScanOpts, scan_home_with};
use zwei_core::{Confidence, Finding, Severity, Status};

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

/// A Finding carries no subject field; the per-tool remediation names it.
fn tool_of(f: &Finding) -> &'static str {
    let r = &f.remediation;
    [
        ("sandbox.enabled", "claude_code"),
        ("workspace-write", "codex"),
        ("tools.sandbox", "gemini"),
        ("OpenCode", "opencode"),
        ("Jcode", "jcode"),
    ]
    .iter()
    .find(|(marker, _)| r.contains(marker))
    .map(|(_, tool)| *tool)
    .unwrap_or("?")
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
    assert_eq!(sev(&f, "claude_code"), Severity::High);
    assert_eq!(sev(&f, "codex"), Severity::Low);
    assert_eq!(sev(&f, "gemini"), Severity::Medium);
    assert_eq!(sev(&f, "opencode"), Severity::Critical);
    assert_eq!(sev(&f, "jcode"), Severity::Critical);
}

#[test]
fn without_sensitive_files_each_drops_one_level() {
    let f = scan(&ALL_TOOLS, false);
    assert_eq!(sev(&f, "claude_code"), Severity::Medium);
    assert_eq!(sev(&f, "codex"), Severity::Low);
    assert_eq!(sev(&f, "gemini"), Severity::Low);
    assert_eq!(sev(&f, "opencode"), Severity::High);
    assert_eq!(sev(&f, "jcode"), Severity::High);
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
    assert_eq!(sev(&f, "claude_code"), Severity::Critical);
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
    assert_eq!(sev(&f, "claude_code"), Severity::Critical);
}

#[test]
fn container_lowers_one_level() {
    let mut files = ALL_TOOLS.to_vec();
    files.push(SSH);
    let f = scan(&files, true);
    assert_eq!(sev(&f, "claude_code"), Severity::Medium);
    assert_eq!(sev(&f, "gemini"), Severity::Low);
    assert_eq!(sev(&f, "opencode"), Severity::High);
    assert_eq!(sev(&f, "jcode"), Severity::High);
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
    assert!(f.confidence <= Confidence::Medium);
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
fn uninstalled_tools_get_no_finding() {
    let f = scan(&[(".codex/keep", ""), SSH], false);
    assert_eq!(f.len(), 1);
    assert_eq!(tool_of(&f[0]), "codex");
    assert!(scan(&[SSH], false).is_empty());
}
