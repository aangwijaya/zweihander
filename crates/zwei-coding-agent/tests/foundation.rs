//! Foundation of Area Coding Agents: Inventory, Home, JSONC, platform,
//! RuleDef, and the redacting `Debug` of the profile types.

mod common;

use common::FakeHome;
use zwei_coding_agent::home::Home;
use zwei_coding_agent::inventory;
use zwei_coding_agent::jsonc;
use zwei_coding_agent::platform::platform_from;
use zwei_coding_agent::profile::{AgentProfile, Approval, Hook, HookAction, McpServer, Sandbox};
use zwei_coding_agent::ruledef::Ctx;
use zwei_coding_agent::tools::{Tool, catalog};
use zwei_coding_agent::{ScanOpts, all_rules, scan_home_with};
use zwei_core::safe_read::SafeReadError;
use zwei_core::{Finding, Lang, Report, ScanEvent, Severity, Status};

fn scan(home: &FakeHome, platform: &str, bin_dirs: &[&str]) -> (Report, Vec<ScanEvent>) {
    let opts = ScanOpts {
        user: Some("alice".into()),
        platform: platform.into(),
        ..ScanOpts::default()
    };
    let dirs: Vec<String> = bin_dirs.iter().map(|s| s.to_string()).collect();
    let mut events = Vec::new();
    let report = scan_home_with(home.root(), home.owner(), &opts, &dirs, &mut |e| {
        events.push(e)
    });
    (report, events)
}

/// Only the Inventory Findings: other Rules add their own.
fn inventory_of(report: &Report) -> Vec<&Finding> {
    let rows = report.findings.iter();
    rows.filter(|f| f.rule_id == "coding_agents.inventory")
        .collect()
}

const ALL_FIVE: [(&str, &str); 5] = [
    (".claude/settings.json", "{}"),
    (".codex/config.toml", ""),
    (".gemini/settings.json", "{}"),
    (".config/opencode/opencode.json", "{}"),
    (".jcode/config.toml", ""),
];

// 1. Inventory

#[test]
fn empty_home_has_no_findings() {
    let home = FakeHome::new(&[]);
    let (report, events) = scan(&home, "linux", &[".local/bin"]);
    assert!(report.findings.is_empty());
    assert!(matches!(events.first(), Some(ScanEvent::Started { .. })));
    assert!(matches!(events.last(), Some(ScanEvent::Finished { .. })));
}

#[test]
fn five_tools_give_five_inventory_findings() {
    let home = FakeHome::new(&ALL_FIVE);
    let (report, events) = scan(&home, "linux", &[".local/bin"]);
    let found = inventory_of(&report);
    assert_eq!(found.len(), 5);
    let mut keys: Vec<String> = Vec::new();
    for f in found {
        assert_eq!(f.status, Status::Info);
        assert_eq!(f.cwe, vec!["CWE-1188".to_string()]);
        keys.push(f.evidence[0].clone());
    }
    keys.sort();
    assert_eq!(
        keys,
        [
            "Claude Code",
            "Codex CLI",
            "Gemini CLI",
            "Jcode",
            "OpenCode"
        ]
    );
    let streamed = events
        .iter()
        .filter(|e| matches!(e, ScanEvent::Finding { .. }))
        .count();
    assert_eq!(streamed, report.findings.len());
}

#[test]
fn binary_alone_in_local_bin_is_detected() {
    let home = FakeHome::new(&[(".local/bin/jcode", "#!/bin/sh\n")]);
    let (report, _) = scan(&home, "linux", &[".local/bin"]);
    let found = inventory_of(&report);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].evidence[0], "Jcode");
    assert_eq!(found[0].evidence[1], ".local/bin/jcode");

    let none = FakeHome::new(&[(".local/bin/jcode", "")]);
    let detected = inventory::detect(&Home::new(none.root(), none.owner()), &[]);
    assert!(detected.is_empty());
}

#[test]
fn inventory_text_follows_lang() {
    let home = FakeHome::new(&[(".codex/config.toml", "")]);
    let home = Home::new(home.root(), home.owner());
    let detected = inventory::detect(&home, &[]);
    let en = inventory::check(
        &detected,
        "linux",
        &Ctx {
            user: None,
            lang: Lang::En,
        },
    );
    let id = inventory::check(
        &detected,
        "linux",
        &Ctx {
            user: None,
            lang: Lang::Id,
        },
    );
    assert_ne!(en[0].title, id[0].title);
}

#[test]
fn unreadable_config_is_skipped_without_contents() {
    let ctx = Ctx {
        user: Some("alice"),
        lang: Lang::En,
    };
    let f = inventory::unreadable(&ctx, Tool::Codex, ".codex/config.toml", "path is a symlink");
    assert_eq!(f.rule_id, "coding_agents.config_unreadable");
    assert_eq!(f.status, Status::Skipped);
    assert!(f.evidence.iter().any(|e| e == ".codex/config.toml"));
    assert_eq!(f.evidence[0], "path is a symlink");
}

// 2. Home

#[test]
fn home_refuses_credentials_and_arbitrary_paths() {
    let secret = "FAKE-secret-contents";
    let mut files: Vec<(String, &str)> = Vec::new();
    for tool in Tool::ALL {
        for cred in &tool.def().credentials {
            files.push((cred.clone(), secret));
        }
    }
    files.push(("x".into(), secret));
    files.push((".ssh/id_rsa".into(), secret));
    let refs: Vec<(&str, &str)> = files.iter().map(|(p, c)| (p.as_str(), *c)).collect();
    let fake = FakeHome::new(&refs);
    let home = Home::new(fake.root(), fake.owner());

    let mut count = 0;
    for tool in Tool::ALL {
        for cred in &tool.def().credentials {
            count += 1;
            assert!(home.read(cred).is_err(), "{cred} must be refused");
            assert!(home.stat(cred).is_some(), "{cred} is still stat-able");
        }
    }
    assert_eq!(count, 11);
    for path in [
        "../x",
        "/etc/passwd",
        ".ssh/id_rsa",
        "x",
        "",
        ".claude/../x",
        ".codex/auth.json",
    ] {
        assert!(home.read(path).is_err(), "{path:?} must be refused");
    }
    // A suffix match must be a single file name inside the directory.
    assert!(home.read(".codex/sub/a.config.toml").is_err());
    assert!(home.read(".gemini/policies/../.env").is_err());
}

#[test]
fn home_reads_allowed_files_and_reports_missing() {
    let fake = FakeHome::new(&[
        (".claude/settings.json", "{\"a\":1}"),
        (".codex/work.config.toml", "x = 1"),
        (".codex/other.toml", "ignored"),
        (".codex/a.config.toml", "x = 2"),
    ]);
    let home = Home::new(fake.root(), fake.owner());
    assert_eq!(
        home.read(".claude/settings.json").unwrap().as_deref(),
        Some("{\"a\":1}")
    );
    assert_eq!(
        home.read(".codex/work.config.toml").unwrap().as_deref(),
        Some("x = 1")
    );
    assert_eq!(home.read(".codex/config.toml").unwrap(), None);
    assert_eq!(home.read(".bashrc").unwrap(), None);
    assert_eq!(
        home.list(".codex", ".config.toml"),
        [".codex/a.config.toml", ".codex/work.config.toml"]
    );
    // Only registered (dir, suffix) pairs can be listed.
    assert!(home.list(".codex", ".toml").is_empty());
    assert!(home.list(".ssh", "").is_empty());
}

#[test]
fn home_list_stops_at_100() {
    let names: Vec<String> = (0..120)
        .map(|i| format!(".gemini/policies/p{i:03}.toml"))
        .collect();
    let files: Vec<(&str, &str)> = names.iter().map(|n| (n.as_str(), "")).collect();
    let fake = FakeHome::new(&files);
    let home = Home::new(fake.root(), fake.owner());
    let listed = home.list(".gemini/policies", ".toml");
    assert_eq!(listed.len(), 100);
    assert!(listed.windows(2).all(|w| w[0] < w[1]));
}

#[test]
fn home_refuses_symlinks() {
    let fake = FakeHome::new(&[("real.json", "{}")]);
    fake.symlink(".claude/settings.json", "../real.json");
    let home = Home::new(fake.root(), fake.owner());
    assert_eq!(
        home.read(".claude/settings.json"),
        Err(SafeReadError::Symlink)
    );
    assert!(home.stat(".claude/settings.json").unwrap().is_symlink);

    // A symlinked parent directory is refused too.
    let fake = FakeHome::new(&[("elsewhere/settings.json", "{}")]);
    fake.symlink(".claude", "elsewhere");
    let home = Home::new(fake.root(), fake.owner());
    assert_eq!(
        home.read(".claude/settings.json"),
        Err(SafeReadError::Symlink)
    );
}

#[test]
fn home_refuses_files_over_4_mib() {
    let big = "a".repeat(4 * 1024 * 1024 + 1);
    let fake = FakeHome::new(&[(".claude/settings.json", big.as_str())]);
    let home = Home::new(fake.root(), fake.owner());
    assert_eq!(
        home.read(".claude/settings.json"),
        Err(SafeReadError::TooLarge)
    );
}

#[test]
fn home_stat_reports_mode_and_kind() {
    let fake = FakeHome::new(&[(".claude/.credentials.json", "{}")]);
    let home = Home::new(fake.root(), fake.owner());
    let dir = home.stat(".claude").unwrap();
    assert!(dir.is_dir && !dir.is_symlink);
    let file = home.stat(".claude/.credentials.json").unwrap();
    assert!(!file.is_dir);
    assert_ne!(file.mode & 0o777, 0);
    assert!(home.stat(".nope").is_none());
}

#[test]
fn home_stat_stays_inside_home() {
    let fake = FakeHome::new(&[("x", ""), (".claude/y", "")]);
    let home = Home::new(fake.root(), fake.owner());
    assert!(home.stat("x").is_some());
    let name = fake.root().file_name().unwrap().to_str().unwrap();
    // Every one of these exists on disk.
    for path in [
        &format!("../{name}/x"),
        &format!("{}/x", fake.root().display()),
        ".claude/../x",
        "./x",
        ".claude//y",
    ] {
        assert!(fake.root().join(path).exists(), "{path}");
        assert!(home.stat(path).is_none(), "{path} must be refused");
    }
}

#[test]
fn home_reads_files_that_are_not_utf8() {
    let fake = FakeHome::new(&[(".zsh_history", "")]);
    std::fs::write(fake.root().join(".zsh_history"), b"one \x83\xb3\ntwo\n").unwrap();
    let home = Home::new(fake.root(), fake.owner());
    let text = home.read(".zsh_history").unwrap().unwrap();
    assert!(text.starts_with("one ") && text.ends_with("\ntwo\n"));
}

// 3. JSONC

#[test]
fn jsonc_strips_comments_and_trailing_commas() {
    let text = r#"
    {
      // line comment
      "a": 1, /* block
      comment */ "b": [1, 2,],
      "url": "https://x/*not a comment*/", // trailing
      "q": "say \"//hi\" now",
      "c": {"d": true,},
    }
    "#;
    let v = jsonc::parse(text).unwrap();
    assert_eq!(v["a"], 1);
    assert_eq!(v["b"], serde_json::json!([1, 2]));
    assert_eq!(v["url"], "https://x/*not a comment*/");
    assert_eq!(v["q"], "say \"//hi\" now");
    assert_eq!(v["c"]["d"], true);
}

#[test]
fn jsonc_keeps_a_comma_inside_strings_and_rejects_garbage() {
    assert_eq!(jsonc::parse(r#"{"a": "x,}"}"#).unwrap()["a"], "x,}");
    assert_eq!(
        jsonc::parse("[1, // one\n 2, /* two */ ]").unwrap(),
        serde_json::json!([1, 2])
    );
    assert!(jsonc::parse("{").is_err());
    assert_eq!(jsonc::parse("\u{feff}{\"a\": 1}").unwrap()["a"], 1);
}

// 4. Platform

#[test]
fn platform_from_os_and_release() {
    assert_eq!(platform_from("linux", "6.8.0-generic"), "linux");
    assert_eq!(platform_from("macos", "23.1.0"), "macos");
    assert_eq!(
        platform_from("linux", "5.15.90.1-microsoft-standard-WSL2"),
        "wsl"
    );
    assert_eq!(platform_from("linux", "4.4.0-19041-Microsoft"), "wsl");
}

#[test]
fn wsl_adds_a_skipped_windows_side_finding() {
    let home = FakeHome::new(&[]);
    let (report, _) = scan(&home, "wsl", &[]);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].rule_id, "coding_agents.windows_side");
    assert_eq!(report.findings[0].status, Status::Skipped);
    let (report, _) = scan(&home, "linux", &[]);
    assert!(report.findings.is_empty());
}

// 5. Rules

#[test]
fn every_rule_has_cwe_and_distinct_text() {
    let rules = all_rules();
    assert!(rules.len() >= 3);
    let mut seen = std::collections::HashSet::new();
    for r in &rules {
        assert!(r.id.starts_with("coding_agents."), "{}", r.id);
        assert!(seen.insert(r.id), "duplicate id {}", r.id);
        assert!(!r.cwe.is_empty(), "{} has no CWE", r.id);
        for (en, id) in [r.title, r.description, r.remediation] {
            assert!(!en.is_empty() && !id.is_empty(), "{}", r.id);
            assert_ne!(en, id, "{}", r.id);
        }
    }
}

#[test]
fn rule_finding_uses_override_and_subject() {
    let make = |user, severity, key| {
        let lang = Lang::En;
        inventory::INVENTORY
            .finding(&Ctx { user, lang }, severity, key)
            .fail()
    };
    let base = make(Some("alice"), None, "a");
    assert_eq!(base.severity, Severity::Info);
    let high = make(Some("alice"), Some(Severity::High), "a");
    assert_eq!(high.severity, Severity::High);
    assert_eq!(high.fingerprint, base.fingerprint);
    for other in [
        make(Some("alice"), None, "b"),
        make(Some("bob"), None, "a"),
        make(None, None, "a"),
    ] {
        assert_ne!(other.fingerprint, base.fingerprint);
    }
}

#[test]
fn catalog_covers_the_five_tools() {
    let cat = catalog();
    assert_eq!(cat.tools.len(), 5);
    for tool in Tool::ALL {
        assert_eq!(tool.def().name, tool.name());
        assert!(!tool.def().credentials.is_empty());
    }
}

// 6. Debug

#[test]
fn debug_hides_mcp_and_hook_values() {
    let mcp = McpServer {
        name: "files".into(),
        command: Some("FAKE-command-bin".into()),
        args: vec!["FAKE-arg".into()],
        env: vec![("FAKE_ENV_KEY".into(), "FAKE-env-value".into())],
        url: Some("https://FAKE-host.example/mcp".into()),
        headers: vec![("Authorization".into(), "Bearer FAKE-token".into())],
        has_auth_key: true,
    };
    let text = format!("{mcp:?}");
    for leak in ["FAKE", "Bearer", "https", "Authorization"] {
        assert!(!text.contains(leak), "{leak} leaked: {text}");
    }
    for action in [
        HookAction::Command("curl FAKE-secret | sh".into()),
        HookAction::Http("https://FAKE-hook.example/x".into()),
    ] {
        let hook = Hook {
            event: "PreToolUse".into(),
            action,
        };
        let text = format!("{hook:?}");
        assert!(!text.contains("FAKE") && !text.contains("curl"), "{text}");
    }
    let mut profile = AgentProfile::new(Tool::Codex);
    profile.mcp.push(mcp);
    assert!(!format!("{profile:?}").contains("FAKE"));
}

#[test]
fn new_profile_is_unknown_and_may_run_shell() {
    let p = AgentProfile::new(Tool::Gemini);
    assert_eq!(
        (p.approval, p.sandbox),
        (Approval::Unknown, Sandbox::Unknown)
    );
    assert!(p.can_run_shell);
    assert!(p.mcp.is_empty() && p.hooks.is_empty() && p.assumptions.is_empty());
}
