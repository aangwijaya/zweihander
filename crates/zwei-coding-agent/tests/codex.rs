//! Codex CLI: Rules no_sandbox, network_in_sandbox, wide_writable_roots,
//! profile files, MCP, hooks, and unreadable config.

mod common;

use common::FakeHome;
use zwei_coding_agent::codex;
use zwei_coding_agent::home::Home;
use zwei_coding_agent::profile::{Approval, HookAction, Loaded, Sandbox};
use zwei_coding_agent::ruledef::Ctx;
use zwei_coding_agent::{ScanOpts, scan_home_with};
use zwei_core::{Finding, Lang, Severity, Status};

const NO_SANDBOX: &str = "coding_agents.codex.no_sandbox";
const NETWORK: &str = "coding_agents.codex.network_in_sandbox";
const ROOTS: &str = "coding_agents.codex.wide_writable_roots";

fn load(files: &[(&str, &str)]) -> Loaded {
    let home = FakeHome::new(files);
    let h = Home::new(home.root(), home.owner());
    codex::load(
        &h,
        &Ctx {
            user: Some("alice"),
            lang: Lang::En,
        },
    )
}

fn cfg(toml: &str) -> Loaded {
    load(&[(".codex/config.toml", toml)])
}

fn rule<'a>(l: &'a Loaded, id: &str) -> &'a Finding {
    l.findings
        .iter()
        .find(|f| f.rule_id == id)
        .unwrap_or_else(|| panic!("no finding for {id}"))
}

// 1. Each Rule: vulnerable and safe

#[test]
fn no_sandbox_fail_and_pass() {
    let l = cfg("sandbox_mode = \"danger-full-access\"\n");
    let f = rule(&l, NO_SANDBOX);
    assert_eq!(f.status, Status::Fail);
    assert_eq!(f.severity, Severity::Medium);
    assert_eq!(f.cwe, vec!["CWE-250".to_string()]);
    let l = cfg("sandbox_mode = \"workspace-write\"\n");
    assert_eq!(rule(&l, NO_SANDBOX).status, Status::Pass);
}

#[test]
fn no_sandbox_is_high_when_approval_never() {
    let l = cfg("sandbox_mode = \"danger-full-access\"\napproval_policy = \"never\"\n");
    let f = rule(&l, NO_SANDBOX);
    assert_eq!(f.status, Status::Fail);
    assert_eq!(f.severity, Severity::High);
}

#[test]
fn network_in_sandbox_fail_and_pass() {
    let l = cfg("[sandbox_workspace_write]\nnetwork_access = true\n");
    let f = rule(&l, NETWORK);
    assert_eq!(f.status, Status::Fail);
    assert_eq!(f.severity, Severity::Medium);
    assert_eq!(f.cwe, vec!["CWE-284".to_string()]);
    let l = cfg("[sandbox_workspace_write]\nnetwork_access = false\n");
    assert_eq!(rule(&l, NETWORK).status, Status::Pass);
    // Sandbox off: the network key is moot.
    let l = cfg(
        "sandbox_mode = \"danger-full-access\"\n[sandbox_workspace_write]\nnetwork_access = true\n",
    );
    assert_eq!(rule(&l, NETWORK).status, Status::Pass);
}

#[test]
fn wide_writable_roots_fail_and_pass() {
    for root in ["/", "~"] {
        let l = cfg(&format!(
            "[sandbox_workspace_write]\nwritable_roots = [\"/srv/app\", \"{root}\"]\n"
        ));
        let f = rule(&l, ROOTS);
        assert_eq!(f.status, Status::Fail, "{root}");
        assert_eq!(f.severity, Severity::Medium);
        assert_eq!(f.cwe, vec!["CWE-732".to_string()]);
        assert!(f.evidence.iter().any(|e| e.contains(root)));
    }
    let l = cfg("[sandbox_workspace_write]\nwritable_roots = [\"/srv/app\", \"/tmp/work\"]\n");
    assert_eq!(rule(&l, ROOTS).status, Status::Pass);
}

#[test]
fn home_path_is_a_wide_root() {
    let home = FakeHome::new(&[]);
    let root = home.root().display().to_string();
    home.write(
        ".codex/config.toml",
        &format!("[sandbox_workspace_write]\nwritable_roots = [\"{root}/\"]\n"),
    );
    let h = Home::new(home.root(), home.owner());
    let l = codex::load(
        &h,
        &Ctx {
            user: None,
            lang: Lang::En,
        },
    );
    assert_eq!(rule(&l, ROOTS).status, Status::Fail);
}

#[test]
fn missing_config_uses_defaults_and_passes() {
    let l = load(&[(".codex/auth.json", "{}")]);
    assert_eq!(l.profile.sandbox, Sandbox::On);
    assert_eq!(l.profile.approval, Approval::Human);
    for id in [NO_SANDBOX, NETWORK, ROOTS] {
        assert_eq!(rule(&l, id).status, Status::Pass);
    }
}

// 2. Value tables

#[test]
fn sandbox_value_table() {
    let cases: [(&str, Sandbox); 8] = [
        ("sandbox_mode = \"danger-full-access\"", Sandbox::Off),
        ("sandbox_mode = \"read-only\"", Sandbox::On),
        ("sandbox_mode = \"workspace-write\"", Sandbox::On),
        ("", Sandbox::On),
        (
            "default_permissions = \":danger-full-access\"",
            Sandbox::Off,
        ),
        ("default_permissions = \":read-only\"", Sandbox::On),
        ("default_permissions = \":workspace\"", Sandbox::On),
        ("default_permissions = \"my-profile\"", Sandbox::Unknown),
    ];
    for (line, want) in cases {
        assert_eq!(cfg(line).profile.sandbox, want, "{line}");
    }
}

#[test]
fn approval_value_table() {
    let cases: [(&str, Approval); 10] = [
        ("approval_policy = \"never\"", Approval::None),
        ("approval_policy = \"on-request\"", Approval::Human),
        ("approval_policy = \"untrusted\"", Approval::Human),
        ("approval_policy = \"on-failure\"", Approval::Human),
        ("", Approval::Human),
        (
            "[approval_policy.granular]\nsandbox_approval = true\n",
            Approval::Human,
        ),
        (
            "[approval_policy.granular]\nsandbox_approval = false\n",
            Approval::None,
        ),
        ("[approval_policy.granular]\nrules = true\n", Approval::None),
        ("approvals_reviewer = \"auto_review\"", Approval::Reviewed),
        (
            "approval_policy = \"never\"\napprovals_reviewer = \"auto_review\"",
            Approval::None,
        ),
    ];
    for (line, want) in cases {
        assert_eq!(cfg(line).profile.approval, want, "{line}");
    }
    let l = cfg("approval_policy = \"on-request\"\napprovals_reviewer = \"auto_review\"\n");
    assert_eq!(l.profile.approval, Approval::Reviewed);
}

// 3. Profiles

#[test]
fn more_open_profile_is_detected_and_named() {
    let l = load(&[
        (".codex/config.toml", "sandbox_mode = \"workspace-write\"\n"),
        (
            ".codex/yolo.config.toml",
            "sandbox_mode = \"danger-full-access\"\napproval_policy = \"never\"\n",
        ),
    ]);
    let f = rule(&l, NO_SANDBOX);
    assert_eq!(f.status, Status::Fail);
    assert_eq!(f.severity, Severity::High);
    assert!(f.evidence.iter().any(|e| e == ".codex/yolo.config.toml"));
    assert_eq!(l.profile.sandbox, Sandbox::Off);
    assert_eq!(l.profile.approval, Approval::None);
}

#[test]
fn profile_network_and_roots_name_the_file() {
    let l = load(&[
        (".codex/config.toml", ""),
        (
            ".codex/dev.config.toml",
            "[sandbox_workspace_write]\nnetwork_access = true\nwritable_roots = [\"/\"]\n",
        ),
    ]);
    for id in [NETWORK, ROOTS] {
        let f = rule(&l, id);
        assert_eq!(f.status, Status::Fail);
        assert!(f.evidence.iter().any(|e| e == ".codex/dev.config.toml"));
    }
}

#[test]
fn safe_profile_does_not_hide_open_config() {
    let l = load(&[
        (
            ".codex/config.toml",
            "sandbox_mode = \"danger-full-access\"\n",
        ),
        (".codex/safe.config.toml", "sandbox_mode = \"read-only\"\n"),
    ]);
    let f = rule(&l, NO_SANDBOX);
    assert_eq!(f.status, Status::Fail);
    assert!(f.evidence.iter().any(|e| e == ".codex/config.toml"));
}

// 5. MCP and hooks

#[test]
fn mcp_servers_are_read_and_disabled_skipped() {
    let l = cfg(r#"
[mcp_servers.docs]
command = "npx"
args = ["-y", "docs-server"]
env = { TOKEN_VAR = "FAKE-value" }

[mcp_servers.remote]
url = "https://mcp.example.com/sse"
http_headers = { X-Team = "FAKE" }
bearer_token_env_var = "REMOTE_TOKEN"

[mcp_servers.off]
command = "never-run"
enabled = false
"#);
    let names: Vec<&str> = l.profile.mcp.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(names, ["docs", "remote"]);
    let docs = &l.profile.mcp[0];
    assert_eq!(docs.command.as_deref(), Some("npx"));
    assert_eq!(docs.args, ["-y", "docs-server"]);
    assert_eq!(docs.env.len(), 1);
    assert!(!docs.has_auth_key);
    let remote = &l.profile.mcp[1];
    assert!(remote.url.is_some());
    assert_eq!(remote.headers.len(), 1);
    assert!(remote.has_auth_key);
}

#[test]
fn mcp_auth_keys_set_has_auth_key() {
    for key in [
        "env_http_headers = { A = \"B\" }",
        "http_headers_helper = \"helper\"",
        "oauth = { client_id = \"x\" }",
    ] {
        let l = cfg(&format!(
            "[mcp_servers.s]\nurl = \"https://x.example\"\n{key}\n"
        ));
        assert!(l.profile.mcp[0].has_auth_key, "{key}");
    }
}

const HOOKS_JSON: &str = r#"{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"done.sh"},{"type":"prompt","command":"skip"}]}]}}"#;

#[test]
fn hooks_from_toml_json_and_notify() {
    let l = load(&[
        (
            ".codex/config.toml",
            r#"
notify = ["notify-send", "codex"]

[[hooks.PreToolUse]]
matcher = "Bash"
[[hooks.PreToolUse.hooks]]
type = "command"
command = "audit.sh"
"#,
        ),
        (".codex/hooks.json", HOOKS_JSON),
    ]);
    let mut events: Vec<&str> = l.profile.hooks.iter().map(|h| h.event.as_str()).collect();
    events.sort();
    assert_eq!(events, ["PreToolUse", "Stop", "notify"]);
    assert!(l.profile.hooks.iter().any(
        |h| h.event == "notify" && h.action == HookAction::Command("notify-send codex".into())
    ));
}

#[test]
fn features_hooks_false_empties_hooks_but_keeps_notify() {
    let l = load(&[
        (
            ".codex/config.toml",
            r#"
notify = ["notify-send"]
[features]
hooks = false

[[hooks.PreToolUse]]
[[hooks.PreToolUse.hooks]]
type = "command"
command = "audit.sh"
"#,
        ),
        (".codex/hooks.json", HOOKS_JSON),
    ]);
    let events: Vec<&str> = l.profile.hooks.iter().map(|h| h.event.as_str()).collect();
    assert_eq!(events, ["notify"]);
}

// 6. Broken files

#[test]
fn broken_config_is_skipped_without_contents() {
    let secret = "FAKE-secret-in-broken-file";
    let l = cfg(&format!("token = \"{secret}\nsandbox_mode = = \n"));
    assert_eq!(l.findings.len(), 1);
    let f = &l.findings[0];
    assert_eq!(f.rule_id, "coding_agents.config_unreadable");
    assert_eq!(f.status, Status::Skipped);
    assert!(f.evidence.iter().any(|e| e == ".codex/config.toml"));
    assert!(!format!("{f:?}").contains(secret));
}

#[test]
fn broken_hooks_json_and_profile_are_skipped_other_rules_still_run() {
    let l = load(&[
        (".codex/config.toml", ""),
        (".codex/hooks.json", "{not json FAKE-hook-secret"),
        (".codex/bad.config.toml", "= FAKE-profile-secret"),
    ]);
    let skipped = l
        .findings
        .iter()
        .filter(|f| f.rule_id == "coding_agents.config_unreadable")
        .count();
    assert_eq!(skipped, 2);
    assert!(!format!("{:?}", l.findings).contains("FAKE-"));
    // The broken profile may be open, so nothing passes.
    assert_eq!(l.findings.len(), 2);
    assert_eq!(l.profile.approval, Approval::Unknown);
    assert_eq!(l.profile.sandbox, Sandbox::Unknown);
    // A broken hooks.json says nothing about the sandbox.
    let l = load(&[(".codex/config.toml", ""), (".codex/hooks.json", "{not")]);
    assert_eq!(rule(&l, NO_SANDBOX).status, Status::Pass);
    assert_eq!(l.profile.sandbox, Sandbox::On);
}

const OPEN: &str = "sandbox_mode = \"danger-full-access\"\napproval_policy = \"never\"\n\
    [sandbox_workspace_write]\nwritable_roots = [\"/\"]\n";

#[test]
fn a_broken_file_does_not_hide_an_open_one() {
    for files in [
        [
            (".codex/config.toml", "x = ["),
            (".codex/a.config.toml", OPEN),
        ],
        [
            (".codex/config.toml", OPEN),
            (".codex/a.config.toml", "x = ["),
        ],
    ] {
        let l = load(&files);
        let f = rule(&l, NO_SANDBOX);
        assert_eq!((f.status, f.severity), (Status::Fail, Severity::High));
        assert_eq!(rule(&l, ROOTS).status, Status::Fail);
        assert!(l.findings.iter().all(|f| f.status != Status::Pass));
    }
}

#[test]
fn a_profile_is_laid_over_the_config() {
    // Each half alone is Medium or a pass; together they are High.
    let l = load(&[
        (
            ".codex/config.toml",
            "sandbox_mode = \"danger-full-access\"\n",
        ),
        (".codex/ci.config.toml", "approval_policy = \"never\"\n"),
    ]);
    let f = rule(&l, NO_SANDBOX);
    assert_eq!((f.status, f.severity), (Status::Fail, Severity::High));
    assert!(f.evidence.iter().any(|e| e == ".codex/ci.config.toml"));
    assert_eq!(l.profile.sandbox, Sandbox::Off);
    assert_eq!(l.profile.approval, Approval::None);

    // Keys of sandbox_workspace_write merge: the profile keeps the network.
    let l = load(&[
        (
            ".codex/config.toml",
            "sandbox_mode = \"danger-full-access\"\n[sandbox_workspace_write]\nnetwork_access = true\n",
        ),
        (
            ".codex/ci.config.toml",
            "sandbox_mode = \"workspace-write\"\n[sandbox_workspace_write]\nexclude_slash_tmp = true\n",
        ),
    ]);
    let f = rule(&l, NETWORK);
    assert_eq!(f.status, Status::Fail);
    assert!(f.evidence.iter().any(|e| e == ".codex/ci.config.toml"));
}

#[test]
fn sandbox_mode_and_default_permissions_replace_each_other() {
    for (base, profile) in [
        (
            "default_permissions = \":read-only\"\n",
            "sandbox_mode = \"danger-full-access\"\n",
        ),
        (
            "sandbox_mode = \"read-only\"\n",
            "default_permissions = \":danger-full-access\"\n",
        ),
    ] {
        let l = load(&[
            (".codex/config.toml", base),
            (".codex/p.config.toml", profile),
        ]);
        assert_eq!(rule(&l, NO_SANDBOX).status, Status::Fail, "{profile}");
        assert_eq!(l.profile.sandbox, Sandbox::Off, "{profile}");
    }
}

#[test]
fn the_most_open_file_fills_the_profile() {
    let pick = |base: &str, profile: &str| {
        let l = load(&[
            (".codex/config.toml", base),
            (".codex/p.config.toml", profile),
        ]);
        (l.profile.sandbox, l.profile.approval)
    };
    let off = "sandbox_mode = \"danger-full-access\"\n";
    let reviewed = "approvals_reviewer = \"auto_review\"\n";
    let never = "approval_policy = \"never\"\n";
    let on = "sandbox_mode = \"read-only\"\n";
    let custom = "default_permissions = \"mine\"\n";
    assert_eq!(pick(on, off), (Sandbox::Off, Approval::Human));
    assert_eq!(pick(off, on), (Sandbox::Off, Approval::Human));
    assert_eq!(pick(reviewed, never), (Sandbox::On, Approval::None));
    assert_eq!(pick("", reviewed), (Sandbox::On, Approval::Reviewed));
    assert_eq!(pick(on, custom), (Sandbox::Unknown, Approval::Human));
    // Unknown is nearly as open as off; with no approval it is worse.
    assert_eq!(
        pick(
            &format!("{custom}{never}"),
            &format!("{off}approval_policy = \"on-request\"\n")
        ),
        (Sandbox::Unknown, Approval::None)
    );
    assert_eq!(pick(custom, off), (Sandbox::Off, Approval::Human));
}

#[test]
fn hooks_turned_off_in_a_profile_still_run_without_it() {
    let hook = |event: &str| {
        format!("[[hooks.{event}]]\n[[hooks.{event}.hooks]]\ntype = \"command\"\ncommand = \"x\"\n")
    };
    let l = load(&[
        (".codex/config.toml", &hook("Stop")),
        (
            ".codex/p.config.toml",
            &format!("[features]\nhooks = false\n{}", hook("SessionEnd")),
        ),
        (
            ".codex/hooks.json",
            r#"{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"y"}]}]}}"#,
        ),
    ]);
    let mut events: Vec<&str> = l.profile.hooks.iter().map(|h| h.event.as_str()).collect();
    events.sort();
    assert_eq!(events, ["PreToolUse", "Stop"]);
}

#[test]
fn scan_finishes_with_broken_config() {
    let home = FakeHome::new(&[
        (".codex/config.toml", "= = ="),
        (".gemini/settings.json", "{ nope"),
    ]);
    let opts = ScanOpts {
        user: Some("alice".into()),
        platform: "linux".into(),
        ..ScanOpts::default()
    };
    let mut n = 0;
    let report = scan_home_with(home.root(), home.owner(), &opts, &[], &mut |_| n += 1);
    assert!(n >= 2);
    let skipped = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "coding_agents.config_unreadable")
        .count();
    assert_eq!(skipped, 2);
}
