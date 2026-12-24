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
/// number starts at 4 (critical) and loses points, floor 1 (low). Critical
/// needs both approval and sandbox known to be off, so an unknown one caps
/// the result at 3 (high).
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
    if level == 4 && (a == Approval::Unknown || s == Sandbox::Unknown) {
        level = 3;
    }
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
    assert_eq!(sev(A::Unknown, S::Off), Severity::High);
    assert_eq!(sev(A::None, S::Unknown), Severity::High);
    assert_eq!(sev(A::Unknown, S::Unknown), Severity::High);
    assert_eq!(sev(A::Reviewed, S::Unknown), Severity::High);
    assert_eq!(sev(A::Human, S::Unknown), Severity::Medium);
    assert_eq!(sev(A::Unknown, S::On), Severity::Medium);
    assert_eq!(sev(A::Human, S::On), Severity::Low);
    assert_eq!(sev(A::Reviewed, S::Off), Severity::High);
    assert_eq!(sev(A::Human, S::Off), Severity::Medium);
    assert_eq!(sev(A::None, S::On), Severity::Medium);
}

#[test]
fn unknown_never_raises_severity_or_drops_former_critical_below_high() {
    let approvals = [
        Approval::Human,
        Approval::Reviewed,
        Approval::None,
        Approval::Unknown,
    ];
    let sandboxes = [Sandbox::On, Sandbox::Off, Sandbox::Unknown];
    for a in approvals {
        for s in sandboxes {
            for shell in [false, true] {
                for sensitive in [false, true] {
                    for container in [false, true] {
                        let check = |a2, s2, what: &str| {
                            let before = severity(a, s, shell, sensitive, container);
                            let after = severity(a2, s2, shell, sensitive, container);
                            assert!(
                                after <= before,
                                "{what}: {a:?}/{s:?} {before:?} -> {a2:?}/{s2:?} {after:?} \
                                 shell={shell} sensitive={sensitive} container={container}"
                            );
                            if before == Severity::Critical {
                                assert!(
                                    after >= Severity::High,
                                    "{what}: {a:?}/{s:?} -> {a2:?}/{s2:?} {after:?} \
                                     shell={shell} sensitive={sensitive} container={container}"
                                );
                            }
                        };
                        if a == Approval::None {
                            check(Approval::Unknown, s, "known off approval becomes unknown");
                        }
                        if s == Sandbox::Off {
                            check(a, Sandbox::Unknown, "known off sandbox becomes unknown");
                        }
                        if a == Approval::None && s == Sandbox::Off {
                            check(
                                Approval::Unknown,
                                Sandbox::Unknown,
                                "both known off become unknown",
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn unknown_unknown_drops_one_level_per_missing_condition() {
    use Approval as A;
    use Sandbox as S;
    let sev =
        |shell, sensitive, container| severity(A::Unknown, S::Unknown, shell, sensitive, container);
    assert_eq!(sev(true, true, false), Severity::High);
    assert_eq!(sev(false, true, false), Severity::High);
    assert_eq!(sev(true, false, false), Severity::High);
    assert_eq!(sev(true, true, true), Severity::High);
    assert_eq!(sev(false, false, false), Severity::Medium);
    assert_eq!(sev(false, true, true), Severity::Medium);
    assert_eq!(sev(true, false, true), Severity::Medium);
    assert_eq!(sev(false, false, true), Severity::Low);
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

fn trifecta<'a>(findings: &'a [Finding], tool: &str) -> &'a Finding {
    let found: Vec<&Finding> = findings.iter().filter(|f| tool_of(f) == tool).collect();
    assert_eq!(found.len(), 1, "{tool}: {findings:?}");
    assert_eq!(found[0].status, Status::Fail);
    found[0]
}

fn sev(findings: &[Finding], tool: &str) -> Severity {
    trifecta(findings, tool).severity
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
            let expected_confidence = if a == Approval::Unknown || s == Sandbox::Unknown {
                Confidence::Low
            } else {
                Confidence::Medium
            };
            assert_eq!(f.confidence, expected_confidence, "{a:?}/{s:?}");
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

const UNTRUSTED: &str = "the Coding Agent reads untrusted content";
const UNKNOWN_APPROVAL: &str = "approval mode is unknown";
const UNKNOWN_SANDBOX: &str = "sandbox is unknown";
const CLAUDE_AUTO: &str = "Claude Code 2.1.283 or newer starts in auto mode";

struct Case {
    name: &'static str,
    files: &'static [(&'static str, &'static str)],
    tool: &'static str,
    severity: Severity,
    confidence: Confidence,
    approval: &'static str,
    sandbox: &'static str,
    assumptions: &'static [&'static str],
}

fn assert_case(case: &Case) {
    let mut files: Vec<(&str, &str)> = case.files.to_vec();
    files.push(SSH);
    let findings = scan(&files, false);
    let f = trifecta(&findings, case.tool);
    assert_eq!(f.severity, case.severity, "{}: severity", case.name);
    assert_eq!(f.confidence, case.confidence, "{}: confidence", case.name);
    let expected_assumptions: Vec<String> =
        case.assumptions.iter().map(|a| (*a).to_string()).collect();
    assert_eq!(
        f.assumptions, expected_assumptions,
        "{}: assumptions",
        case.name
    );
    assert!(
        f.evidence.contains(&format!("approval: {}", case.approval)),
        "{}: approval evidence {:?}",
        case.name,
        f.evidence
    );
    assert!(
        f.evidence.contains(&format!("sandbox: {}", case.sandbox)),
        "{}: sandbox evidence {:?}",
        case.name,
        f.evidence
    );
}

const UNKNOWN_HOMES: &[Case] = &[
    Case {
        name: "Claude Code with broken settings.json",
        files: &[(".claude/settings.json", "{ not json")],
        tool: "Claude Code",
        severity: Severity::High,
        confidence: Confidence::Low,
        approval: "unknown",
        sandbox: "unknown",
        assumptions: &[UNTRUSTED, UNKNOWN_APPROVAL, UNKNOWN_SANDBOX],
    },
    Case {
        name: "Claude Code with skip-permissions alias and broken settings.json",
        files: &[
            (".claude/settings.json", "{ not json"),
            (
                ".bashrc",
                "alias claude='claude --dangerously-skip-permissions'\n",
            ),
        ],
        tool: "Claude Code",
        severity: Severity::High,
        confidence: Confidence::Low,
        approval: "none",
        sandbox: "unknown",
        assumptions: &[UNTRUSTED, UNKNOWN_SANDBOX],
    },
    Case {
        name: "Claude Code with unknown defaultMode",
        files: &[(
            ".claude/settings.json",
            r#"{"permissions":{"defaultMode":"unknown-mode"}}"#,
        )],
        tool: "Claude Code",
        severity: Severity::High,
        confidence: Confidence::Low,
        approval: "unknown",
        sandbox: "off",
        assumptions: &[UNTRUSTED, UNKNOWN_APPROVAL],
    },
    Case {
        name: "Codex CLI with broken config.toml",
        files: &[(".codex/config.toml", "not = [toml")],
        tool: "Codex CLI",
        severity: Severity::High,
        confidence: Confidence::Low,
        approval: "unknown",
        sandbox: "unknown",
        assumptions: &[UNTRUSTED, UNKNOWN_APPROVAL, UNKNOWN_SANDBOX],
    },
    Case {
        name: "Codex CLI with custom default_permissions and approval never",
        files: &[(
            ".codex/config.toml",
            "default_permissions = \":custom\"\napproval_policy = \"never\"\n",
        )],
        tool: "Codex CLI",
        severity: Severity::High,
        confidence: Confidence::Low,
        approval: "none",
        sandbox: "unknown",
        assumptions: &[UNTRUSTED, UNKNOWN_SANDBOX],
    },
    Case {
        name: "Gemini CLI with broken settings.json",
        files: &[(".gemini/settings.json", "{ not json")],
        tool: "Gemini CLI",
        severity: Severity::High,
        confidence: Confidence::Low,
        approval: "unknown",
        sandbox: "unknown",
        assumptions: &[UNTRUSTED, UNKNOWN_APPROVAL, UNKNOWN_SANDBOX],
    },
    Case {
        name: "Gemini CLI with broken policy file",
        files: &[
            (".gemini/settings.json", "{}"),
            (".gemini/policies/broken.toml", "rule = ["),
        ],
        tool: "Gemini CLI",
        severity: Severity::High,
        confidence: Confidence::Low,
        approval: "unknown",
        sandbox: "off",
        assumptions: &[UNTRUSTED, UNKNOWN_APPROVAL],
    },
    Case {
        name: "OpenCode with broken opencode.json",
        files: &[(".config/opencode/opencode.json", "{ not json")],
        tool: "OpenCode",
        severity: Severity::High,
        confidence: Confidence::Low,
        approval: "unknown",
        sandbox: "off",
        assumptions: &[UNTRUSTED, UNKNOWN_APPROVAL],
    },
    Case {
        name: "Jcode with broken config.toml",
        files: &[(".jcode/config.toml", "not = [toml")],
        tool: "Jcode",
        severity: Severity::High,
        confidence: Confidence::Low,
        approval: "unknown",
        sandbox: "off",
        assumptions: &[UNTRUSTED, UNKNOWN_APPROVAL],
    },
];

const KNOWN_HOMES: &[Case] = &[
    Case {
        name: "Claude Code with bypassPermissions",
        files: &[(
            ".claude/settings.json",
            r#"{"permissions":{"defaultMode":"bypassPermissions"}}"#,
        )],
        tool: "Claude Code",
        severity: Severity::Critical,
        confidence: Confidence::Medium,
        approval: "none",
        sandbox: "off",
        assumptions: &[UNTRUSTED],
    },
    Case {
        name: "Codex CLI with danger-full-access and never",
        files: &[(
            ".codex/config.toml",
            "sandbox_mode = \"danger-full-access\"\napproval_policy = \"never\"\n",
        )],
        tool: "Codex CLI",
        severity: Severity::Critical,
        confidence: Confidence::Medium,
        approval: "none",
        sandbox: "off",
        assumptions: &[UNTRUSTED],
    },
    Case {
        name: "OpenCode without config",
        files: &[(".config/opencode/keep", "")],
        tool: "OpenCode",
        severity: Severity::Critical,
        confidence: Confidence::Medium,
        approval: "none",
        sandbox: "off",
        assumptions: &[UNTRUSTED],
    },
    Case {
        name: "Jcode without config",
        files: &[(".jcode/keep", "")],
        tool: "Jcode",
        severity: Severity::Critical,
        confidence: Confidence::Medium,
        approval: "none",
        sandbox: "off",
        assumptions: &[UNTRUSTED],
    },
    Case {
        name: "Claude Code without settings",
        files: &[(".claude/keep", "")],
        tool: "Claude Code",
        severity: Severity::High,
        confidence: Confidence::Medium,
        approval: "reviewed",
        sandbox: "off",
        assumptions: &[UNTRUSTED, CLAUDE_AUTO],
    },
    Case {
        name: "Codex CLI without config",
        files: &[(".codex/keep", "")],
        tool: "Codex CLI",
        severity: Severity::Low,
        confidence: Confidence::Medium,
        approval: "human",
        sandbox: "on",
        assumptions: &[UNTRUSTED],
    },
    Case {
        name: "Codex CLI with custom default_permissions",
        files: &[(".codex/config.toml", "default_permissions = \":custom\"\n")],
        tool: "Codex CLI",
        severity: Severity::Medium,
        confidence: Confidence::Low,
        approval: "human",
        sandbox: "unknown",
        assumptions: &[UNTRUSTED, UNKNOWN_SANDBOX],
    },
    Case {
        name: "Claude Code with unknown defaultMode and sandbox on",
        files: &[(
            ".claude/settings.json",
            r#"{"permissions":{"defaultMode":"unknown-mode"},"sandbox":{"enabled":true}}"#,
        )],
        tool: "Claude Code",
        severity: Severity::Medium,
        confidence: Confidence::Low,
        approval: "unknown",
        sandbox: "on",
        assumptions: &[UNTRUSTED, UNKNOWN_APPROVAL],
    },
];

#[test]
fn unknown_homes_are_high_with_low_confidence() {
    assert_eq!(UNKNOWN_HOMES.len(), 9);
    for case in UNKNOWN_HOMES {
        assert_case(case);
    }
}

#[test]
fn known_homes_keep_their_severity_and_confidence() {
    assert_eq!(KNOWN_HOMES.len(), 8);
    for case in KNOWN_HOMES {
        assert_case(case);
    }
}

#[test]
fn descriptions_state_critical_needs_known_approval_and_sandbox() {
    let en = one(Approval::Unknown, Sandbox::Unknown, true, &[], Lang::En);
    let id = one(Approval::Unknown, Sandbox::Unknown, true, &[], Lang::Id);
    for (lang, text, approval, known) in [
        (Lang::En, &en.description, "approval", "known"),
        (Lang::Id, &id.description, "persetujuan", "diketahui"),
    ] {
        assert!(!text.is_empty(), "{lang:?}");
        assert!(text.contains("Critical"), "{lang:?}: {text}");
        assert!(text.to_lowercase().contains(approval), "{lang:?}: {text}");
        assert!(text.to_lowercase().contains("sandbox"), "{lang:?}: {text}");
        assert!(text.to_lowercase().contains(known), "{lang:?}: {text}");
    }
    assert_ne!(en.description, id.description);
}

#[test]
fn fingerprint_does_not_depend_on_config_validity() {
    let pairs = [
        (
            "Claude Code",
            (".claude/settings.json", "{ bad"),
            (".claude/settings.json", "{}"),
        ),
        (
            "Codex CLI",
            (".codex/config.toml", "bad = ["),
            (".codex/config.toml", ""),
        ),
        (
            "Gemini CLI",
            (".gemini/settings.json", "{ bad"),
            (".gemini/settings.json", "{}"),
        ),
        (
            "OpenCode",
            (".config/opencode/opencode.json", "{ bad"),
            (".config/opencode/opencode.json", "{}"),
        ),
        (
            "Jcode",
            (".jcode/config.toml", "bad = ["),
            (".jcode/config.toml", ""),
        ),
    ];
    for (tool, broken, valid) in pairs {
        let broken_files = [broken, SSH];
        let valid_files = [valid, SSH];
        let fb = scan(&broken_files, false);
        let fv = scan(&valid_files, false);
        assert_eq!(
            trifecta(&fb, tool).fingerprint,
            trifecta(&fv, tool).fingerprint,
            "{tool}"
        );
    }
}
