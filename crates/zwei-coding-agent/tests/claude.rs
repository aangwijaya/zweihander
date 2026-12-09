//! Claude Code: profile, Sandbox and Permissions Rules.

mod common;

use common::FakeHome;
use zwei_coding_agent::claude;
use zwei_coding_agent::home::Home;
use zwei_coding_agent::profile::{Approval, HookAction, Loaded, Sandbox};
use zwei_coding_agent::ruledef::Ctx;
use zwei_coding_agent::{ScanOpts, scan_home_with};
use zwei_core::{Finding, Lang, Severity, Status};

const SETTINGS: &str = ".claude/settings.json";

fn load(files: &[(&str, &str)]) -> Loaded {
    let fake = FakeHome::new(files);
    let home = Home::new(fake.root(), fake.owner());
    let ctx = Ctx {
        user: Some("alice"),
        lang: Lang::En,
    };
    claude::load(&home, &ctx)
}

fn settings(json: &str) -> Loaded {
    load(&[(SETTINGS, json)])
}

fn find<'a>(l: &'a Loaded, rule: &str) -> Vec<&'a Finding> {
    l.findings.iter().filter(|f| f.rule_id == rule).collect()
}

fn status(json: &str, rule: &str) -> Option<(Status, Severity)> {
    let l = settings(json);
    let f = find(&l, rule);
    assert!(f.len() <= 1, "one Finding per Rule");
    f.first().map(|f| (f.status, f.severity))
}

fn allow(rule: &str) -> String {
    format!(
        r#"{{"permissions":{{"allow":[{}]}}}}"#,
        serde_json::json!(rule)
    )
}

fn dirs(dir: &str) -> String {
    format!(
        r#"{{"permissions":{{"additionalDirectories":[{}]}}}}"#,
        serde_json::json!(dir)
    )
}

const R1: &str = "coding_agents.claude.bypass_permissions";
const R2: &str = "coding_agents.claude.allow_all_shell";
const R3: &str = "coding_agents.claude.allow_risky_shell";
const R4: &str = "coding_agents.claude.allow_any_web";
const R5: &str = "coding_agents.claude.wide_file_access";
const R6: &str = "coding_agents.claude.project_mcp_auto";

#[test]
fn rules_are_registered_with_defaults() {
    let ids: Vec<&str> = claude::RULES.iter().map(|r| r.id).collect();
    assert_eq!(ids, [R1, R2, R3, R4, R5, R6]);
    for r in claude::RULES {
        assert!(!r.cwe.is_empty());
        assert_ne!(r.title.0, r.title.1);
    }
}

// 1. fail / pass per Rule

#[test]
fn bypass_permissions_fails_and_default_passes() {
    let bad = r#"{"permissions":{"defaultMode":"bypassPermissions"}}"#;
    let good = r#"{"permissions":{"defaultMode":"default"}}"#;
    assert_eq!(status(bad, R1), Some((Status::Fail, Severity::High)));
    assert_eq!(status(good, R1), Some((Status::Pass, Severity::High)));
}

#[test]
fn project_mcp_auto_fails_and_false_passes() {
    assert_eq!(
        status(r#"{"enableAllProjectMcpServers":true}"#, R6),
        Some((Status::Fail, Severity::Medium))
    );
    assert_eq!(
        status(r#"{"enableAllProjectMcpServers":false}"#, R6),
        Some((Status::Pass, Severity::Medium))
    );
}

#[test]
fn allow_all_shell_table() {
    for rule in [
        "Bash",
        "Bash(*)",
        "Bash(:*)",
        "PowerShell",
        "PowerShell(*)",
        "PowerShell(:*)",
    ] {
        assert_eq!(
            status(&allow(rule), R2),
            Some((Status::Fail, Severity::High)),
            "{rule}"
        );
    }
    for rule in ["Bash(npm test)", "Bash(git status *)", "Read", "Bash(ls:*)"] {
        assert_eq!(
            status(&allow(rule), R2),
            Some((Status::Pass, Severity::High)),
            "{rule}"
        );
    }
}

#[test]
fn allow_risky_shell_table() {
    for cmd in [
        "curl", "wget", "nc", "ssh", "scp", "sudo", "bash", "sh", "zsh", "eval", "python",
        "python3", "node", "npx", "docker",
    ] {
        for rule in [format!("Bash({cmd} *)"), format!("Bash({cmd}:*)")] {
            assert_eq!(
                status(&allow(&rule), R3),
                Some((Status::Fail, Severity::Medium)),
                "{rule}"
            );
        }
    }
    for rule in [
        "Bash(npm test)",
        "Bash(git status *)",
        "Bash(curl https://example.com/health)",
        "Bash(nodemon *)",
        "Read",
    ] {
        assert_eq!(
            status(&allow(rule), R3),
            Some((Status::Pass, Severity::Medium)),
            "{rule}"
        );
    }
}

#[test]
fn allow_any_web_table() {
    for rule in ["WebFetch", "WebFetch(domain:*)"] {
        assert_eq!(
            status(&allow(rule), R4),
            Some((Status::Fail, Severity::Medium)),
            "{rule}"
        );
    }
    assert_eq!(
        status(&allow("WebFetch(domain:docs.rs)"), R4),
        Some((Status::Pass, Severity::Medium))
    );
}

#[test]
fn wide_file_access_table() {
    for rule in [
        "Edit",
        "Write",
        "Edit(~/**)",
        "Write(~/**)",
        "Edit(//**)",
        "Write(//**)",
    ] {
        assert_eq!(
            status(&allow(rule), R5),
            Some((Status::Fail, Severity::Medium)),
            "{rule}"
        );
    }
    for rule in ["Edit(/src/**)", "Write(/docs/**)", "Read"] {
        assert_eq!(
            status(&allow(rule), R5),
            Some((Status::Pass, Severity::Medium)),
            "{rule}"
        );
    }
    for dir in ["/", "~", "~/"] {
        assert_eq!(
            status(&dirs(dir), R5),
            Some((Status::Fail, Severity::Medium)),
            "{dir}"
        );
    }
    assert_eq!(
        status(&dirs("/work/other"), R5),
        Some((Status::Pass, Severity::Medium))
    );
}

#[test]
fn additional_directory_equal_to_home_path_fails() {
    let fake = FakeHome::new(&[]);
    let root = fake.root().display().to_string();
    fake.write(SETTINGS, &dirs(&root));
    let h = Home::new(fake.root(), fake.owner());
    let ctx = Ctx {
        user: None,
        lang: Lang::En,
    };
    let l = claude::load(&h, &ctx);
    assert_eq!(find(&l, R5)[0].status, Status::Fail);
}

#[test]
fn default_install_passes_every_rule() {
    for l in [
        load(&[]),
        load(&[(".claude/other", "")]),
        settings("{}"),
        settings(r#"{"permissions":{}}"#),
    ] {
        for rule in [R1, R2, R3, R4, R5, R6] {
            let f = find(&l, rule);
            assert_eq!(f.len(), 1, "{rule}");
            assert_eq!(f[0].status, Status::Pass, "{rule}");
        }
        assert_eq!(l.findings.len(), 6);
        assert_eq!(l.profile.approval, Approval::Reviewed);
        assert_eq!(l.profile.sandbox, Sandbox::Off);
    }
}

#[test]
fn unknown_default_mode_is_skipped() {
    let l = settings(r#"{"permissions":{"defaultMode":"somethingNew"}}"#);
    assert_eq!(l.profile.approval, Approval::Unknown);
    assert_eq!(find(&l, R1)[0].status, Status::Skipped);
}

/// The file may hold any setting, so nothing about it may look safe.
#[test]
fn unreadable_settings_leave_the_profile_unknown() {
    let fake = FakeHome::new(&[(
        "real.json",
        r#"{"permissions":{"defaultMode":"bypassPermissions"}}"#,
    )]);
    fake.symlink(SETTINGS, "../real.json");
    let ctx = Ctx {
        user: None,
        lang: Lang::En,
    };
    let linked = claude::load(&Home::new(fake.root(), fake.owner()), &ctx);
    for l in [linked, settings("{broken"), settings("[]")] {
        assert_eq!(l.profile.approval, Approval::Unknown);
        assert_eq!(l.profile.sandbox, Sandbox::Unknown);
        assert_eq!(l.findings.len(), 1);
        assert_eq!(l.findings[0].status, Status::Skipped);
    }
}

#[test]
fn fail_findings_cite_the_key() {
    let l = settings(r#"{"permissions":{"defaultMode":"bypassPermissions"}}"#);
    let f = find(&l, R1)[0];
    assert!(
        f.evidence
            .iter()
            .any(|e| e == "~/.claude/settings.json: permissions.defaultMode = bypassPermissions"),
        "{:?}",
        f.evidence
    );
    assert_eq!(f.cwe, vec!["CWE-250".to_string()]);
}

// 2. sandbox lowers severity

#[test]
fn sandbox_on_lowers_rule_1_and_2() {
    let both = |sandbox: bool| {
        format!(
            r#"{{"sandbox":{{"enabled":{sandbox}}},"permissions":{{"defaultMode":"bypassPermissions","allow":["Bash"]}}}}"#
        )
    };
    let off = settings(&both(false));
    assert_eq!(find(&off, R1)[0].severity, Severity::High);
    assert_eq!(find(&off, R2)[0].severity, Severity::High);
    let on = settings(&both(true));
    assert_eq!(on.profile.sandbox, Sandbox::On);
    assert_eq!(find(&on, R1)[0].severity, Severity::Medium);
    assert_eq!(find(&on, R2)[0].severity, Severity::Medium);
    assert_eq!(off.profile.sandbox, Sandbox::Off);
}

// 3. approval

#[test]
fn approval_per_default_mode() {
    let table = [
        ("bypassPermissions", Approval::None),
        ("default", Approval::Human),
        ("manual", Approval::Human),
        ("acceptEdits", Approval::Human),
        ("plan", Approval::Human),
        ("dontAsk", Approval::Human),
        ("auto", Approval::Reviewed),
    ];
    for (mode, want) in table {
        let l = settings(&format!(r#"{{"permissions":{{"defaultMode":"{mode}"}}}}"#));
        assert_eq!(l.profile.approval, want, "{mode}");
    }
}

#[test]
fn unset_mode_is_reviewed_with_assumption() {
    for json in ["{}", r#"{"permissions":{}}"#] {
        let l = settings(json);
        assert_eq!(l.profile.approval, Approval::Reviewed);
        assert!(
            l.profile
                .assumptions
                .iter()
                .any(|a| a == "Claude Code 2.1.283 or newer starts in auto mode")
        );
    }
    let explicit = settings(r#"{"permissions":{"defaultMode":"auto"}}"#);
    assert!(explicit.profile.assumptions.is_empty());
}

#[test]
fn disable_bypass_mode_counts_as_unset() {
    let l = settings(
        r#"{"permissions":{"defaultMode":"bypassPermissions","disableBypassPermissionsMode":"disable"}}"#,
    );
    assert_eq!(l.profile.approval, Approval::Reviewed);
    assert!(!l.profile.assumptions.is_empty());
    assert_eq!(find(&l, R1)[0].status, Status::Pass);
}

#[test]
fn allow_all_shell_makes_approval_none() {
    let l = settings(r#"{"permissions":{"defaultMode":"default","allow":["Bash(*)"]}}"#);
    assert_eq!(l.profile.approval, Approval::None);
    assert_eq!(find(&l, R1)[0].status, Status::Pass);
}

// 4. masking

#[test]
fn secret_in_allow_rule_is_masked() {
    let rule = r#"Bash(curl -H "Authorization: Bearer FAKEtoken123" *)"#;
    let l = settings(&allow(rule));
    let f = find(&l, R3);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].status, Status::Fail);
    assert!(f[0].evidence.iter().any(|e| e.ends_with("Bash(curl …)")));
    let dbg = format!("{l:?}");
    let json = serde_json::to_string(&l.findings).unwrap();
    for text in [dbg, json] {
        assert!(!text.contains("FAKEtoken123"));
    }
}

#[test]
fn long_allow_rule_is_cut_to_80_chars() {
    let long = format!("Bash(curl {} *)", "a".repeat(200));
    let l = settings(&allow(&long));
    let f = find(&l, R3)[0];
    for e in &f.evidence {
        if let Some(v) = e.strip_prefix("~/.claude/settings.json: permissions.allow = ") {
            assert!(v.chars().count() <= 80);
        }
    }
}

// 5. mcp and hooks

#[test]
fn mcp_from_servers_and_projects() {
    let claude_json = r#"{
        "mcpServers": {
            "files": {"command":"npx","args":["-y","files-mcp"],"env":{"TOKEN":"FAKEvalue"}},
            "remote": {"url":"https://example.com/mcp","headers":{"X-Key":"FAKEkey"},"headersHelper":"get-key"}
        },
        "projects": {
            "/work/app": {"mcpServers": {"db": {"command":"db-mcp","oauth":{"clientId":"x"}}}}
        }
    }"#;
    let l = load(&[(".claude.json", claude_json)]);
    let by = |n: &str| l.profile.mcp.iter().find(|m| m.name == n).unwrap();
    assert_eq!(l.profile.mcp.len(), 3);
    let files = by("files");
    assert_eq!(files.command.as_deref(), Some("npx"));
    assert_eq!(files.args, ["-y", "files-mcp"]);
    assert_eq!(files.env, [("TOKEN".to_string(), "FAKEvalue".to_string())]);
    assert!(!files.has_auth_key);
    let remote = by("remote");
    assert_eq!(remote.url.as_deref(), Some("https://example.com/mcp"));
    assert_eq!(remote.headers.len(), 1);
    assert!(remote.has_auth_key);
    let db = by("db");
    assert_eq!(db.command.as_deref(), Some("db-mcp"));
    assert!(db.has_auth_key);
}

#[test]
fn hooks_are_read_and_can_be_disabled() {
    let hooks = r#""hooks":{
        "PreToolUse":[{"matcher":"Bash","hooks":[
            {"type":"command","command":"/usr/bin/audit","args":["--strict"]},
            {"type":"http","url":"https://example.com/hook"}
        ]}],
        "Stop":[{"hooks":[{"type":"command","command":"notify"}]}]
    }"#;
    let l = settings(&format!("{{{hooks}}}"));
    assert_eq!(l.profile.hooks.len(), 3);
    let first = &l.profile.hooks[0];
    assert_eq!(first.event, "PreToolUse");
    assert_eq!(
        first.action,
        HookAction::Command("/usr/bin/audit --strict".into())
    );
    assert!(
        l.profile
            .hooks
            .iter()
            .any(|h| h.action == HookAction::Http("https://example.com/hook".into()))
    );
    assert!(
        l.profile
            .hooks
            .iter()
            .any(|h| h.event == "Stop" && h.action == HookAction::Command("notify".into()))
    );
    let off = settings(&format!(r#"{{"disableAllHooks":true,{hooks}}}"#));
    assert!(off.profile.hooks.is_empty());
}

// 6. broken and missing files

#[test]
fn broken_settings_is_skipped_without_contents() {
    let secret = "FAKE-broken-contents-xyz";
    let l = settings(&format!("{{ \"a\": \"{secret}\" ,, oops"));
    let f = find(&l, "coding_agents.config_unreadable");
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].status, Status::Skipped);
    assert!(f[0].evidence.iter().any(|e| e == SETTINGS));
    assert!(!format!("{f:?}").contains(secret));
    assert!(!serde_json::to_string(&f).unwrap().contains(secret));
}

#[test]
fn broken_claude_json_is_skipped_but_settings_still_apply() {
    let l = load(&[
        (".claude.json", "not json"),
        (
            SETTINGS,
            r#"{"permissions":{"defaultMode":"bypassPermissions"}}"#,
        ),
    ]);
    assert_eq!(find(&l, "coding_agents.config_unreadable").len(), 1);
    assert_eq!(l.profile.approval, Approval::None);
}

#[test]
fn symlinked_settings_is_skipped() {
    let fake = FakeHome::new(&[]);
    fake.symlink(SETTINGS, "../real.json");
    let h = Home::new(fake.root(), fake.owner());
    let l = claude::load(
        &h,
        &Ctx {
            user: None,
            lang: Lang::En,
        },
    );
    assert_eq!(find(&l, "coding_agents.config_unreadable").len(), 1);
}

#[test]
fn scan_home_runs_claude_rules_and_finishes() {
    let fake = FakeHome::new(&[
        (
            SETTINGS,
            r#"{"permissions":{"defaultMode":"bypassPermissions"}}"#,
        ),
        (".claude.json", "{broken"),
    ]);
    let opts = ScanOpts {
        user: Some("alice".into()),
        platform: "linux".into(),
        ..ScanOpts::default()
    };
    let report = scan_home_with(fake.root(), fake.owner(), &opts, &[], &mut |_| {});
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == R1 && f.status == Status::Fail)
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "coding_agents.config_unreadable")
    );
    let empty = FakeHome::new(&[]);
    let report = scan_home_with(empty.root(), empty.owner(), &opts, &[], &mut |_| {});
    assert!(report.findings.is_empty());
}
