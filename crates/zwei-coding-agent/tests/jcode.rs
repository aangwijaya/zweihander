//! Jcode: tools, hooks, gateway, safety, ambient, secrets, MCP.

mod common;

use common::FakeHome;
use zwei_coding_agent::home::Home;
use zwei_coding_agent::jcode::{self, load};
use zwei_coding_agent::profile::{Approval, HookAction, Loaded, Sandbox};
use zwei_coding_agent::ruledef::Ctx;
use zwei_core::{Exposure, Finding, Lang, Status};

const CONFIG: &str = ".jcode/config.toml";
const MCP: &str = ".jcode/mcp.json";
const SHELL: &str = "coding_agents.jcode.shell_without_approval";
const GATEWAY: &str = "coding_agents.jcode.gateway_exposed";
const REMOTE: &str = "coding_agents.jcode.remote_directives";
const AMBIENT: &str = "coding_agents.jcode.ambient_enabled";
const SECRET: &str = "coding_agents.jcode.plaintext_secret";
const HOOK_ASSUMPTION: &str = "the pre_tool hook blocks dangerous calls";

fn run(files: &[(&str, &str)]) -> Loaded {
    let home = FakeHome::new(files);
    let h = Home::new(home.root(), home.owner());
    let ctx = Ctx {
        user: Some("alice"),
        lang: Lang::En,
    };
    load(&h, &ctx)
}

fn cfg(toml: &str) -> Loaded {
    run(&[(CONFIG, toml)])
}

fn get<'a>(l: &'a Loaded, id: &str) -> &'a Finding {
    l.findings
        .iter()
        .find(|f| f.rule_id == id)
        .unwrap_or_else(|| panic!("no finding {id}"))
}

#[test]
fn rules_are_complete() {
    assert_eq!(jcode::RULES.len(), 5);
    for r in jcode::RULES {
        assert!(!r.cwe.is_empty());
        assert!(!r.title.0.is_empty() && !r.title.1.is_empty());
        assert!(!r.description.1.is_empty() && !r.remediation.1.is_empty());
    }
    let by = |id: &str| jcode::RULES.iter().find(|r| r.id == id).unwrap();
    assert_eq!(by(GATEWAY).exposure, Exposure::Network);
    assert_eq!(by(SECRET).exposure, Exposure::Local);
    assert_eq!(by(SHELL).cwe, ["CWE-250"]);
    assert_eq!(by(GATEWAY).cwe, ["CWE-668"]);
    assert_eq!(by(REMOTE).cwe, ["CWE-284"]);
    assert_eq!(by(AMBIENT).cwe, ["CWE-250"]);
    assert_eq!(by(SECRET).cwe, ["CWE-312"]);
}

#[test]
fn shell_table() {
    use Approval::{Human, None as Open, Reviewed};
    use Status::{Fail, Pass};
    // (name, toml, status, can_run_shell, approval)
    let cases = [
        ("no config.toml", None, Fail, true, Open),
        ("empty", Some(""), Fail, true, Open),
        (
            "keys outside [tools] do nothing",
            Some("profile = \"none\"\ndisable_base_tools = true\n"),
            Fail,
            true,
            Open,
        ),
        (
            "tools profile none",
            Some("[tools]\nprofile = \"none\"\n"),
            Pass,
            false,
            Human,
        ),
        (
            "disable_base_tools",
            Some("[tools]\ndisable_base_tools = true\n"),
            Pass,
            false,
            Human,
        ),
        (
            "enabled read only",
            Some("[tools]\nenabled = [\"read\"]\n"),
            Pass,
            false,
            Human,
        ),
        (
            "enabled bash",
            Some("[tools]\nenabled = [\"bash\"]\n"),
            Fail,
            true,
            Open,
        ),
        (
            "enabled codemode",
            Some("[tools]\nenabled = [\"codemode\"]\n"),
            Fail,
            true,
            Open,
        ),
        (
            "enabled star",
            Some("[tools]\nenabled = [\"*\"]\n"),
            Fail,
            true,
            Open,
        ),
        (
            "enabled bash non-empty beats profile none",
            Some("[tools]\nprofile = \"none\"\nenabled = [\"bash\"]\n"),
            Fail,
            true,
            Open,
        ),
        (
            "disabled bash",
            Some("[tools]\ndisabled = [\"bash\"]\n"),
            Pass,
            false,
            Human,
        ),
        (
            "disabled bash after star",
            Some("[tools]\nenabled = [\"*\"]\ndisabled = [\"bash\"]\n"),
            Pass,
            false,
            Human,
        ),
        (
            "disabled other",
            Some("[tools]\ndisabled = [\"web\"]\n"),
            Fail,
            true,
            Open,
        ),
        (
            "pre_tool string",
            Some("[hooks]\npre_tool = \"check.sh\"\n"),
            Pass,
            true,
            Reviewed,
        ),
        (
            "pre_tool array",
            Some("[hooks]\npre_tool = [\"a.sh\", \"b.sh\"]\n"),
            Pass,
            true,
            Reviewed,
        ),
        (
            "pre_tool empty string",
            Some("[hooks]\npre_tool = \"\"\n"),
            Fail,
            true,
            Open,
        ),
        (
            "pre_tool empty array",
            Some("[hooks]\npre_tool = []\n"),
            Fail,
            true,
            Open,
        ),
        (
            "other hook only",
            Some("[hooks]\npost_tool = \"x.sh\"\n"),
            Fail,
            true,
            Open,
        ),
        (
            "pre_tool but no shell",
            Some("[tools]\nenabled = [\"read\"]\n[hooks]\npre_tool = \"x\"\n"),
            Pass,
            false,
            Human,
        ),
    ];
    for (name, toml, status, can_run, approval) in cases {
        let l = match toml {
            Some(t) => cfg(t),
            None => run(&[(".jcode/other.txt", "")]),
        };
        let f = get(&l, SHELL);
        assert_eq!(f.status, status, "{name}");
        assert_eq!(l.profile.can_run_shell, can_run, "{name}");
        assert_eq!(l.profile.approval, approval, "{name}");
        assert_eq!(l.profile.sandbox, Sandbox::Off, "{name}");
        if status == Fail {
            assert_eq!(
                f.evidence,
                ["no approval prompt for tools (Jcode default)"],
                "{name}"
            );
        }
        let reviewed = approval == Reviewed;
        assert_eq!(
            l.profile.assumptions.iter().any(|a| a == HOOK_ASSUMPTION),
            reviewed,
            "{name}"
        );
        assert_eq!(
            f.assumptions.iter().any(|a| a == HOOK_ASSUMPTION),
            reviewed,
            "{name}"
        );
    }
}

#[test]
fn gateway_table() {
    use Status::{Fail, Pass};
    let cases = [
        ("no gateway", "", Pass),
        ("enabled no addr", "[gateway]\nenabled = true\n", Fail),
        (
            "enabled all interfaces",
            "[gateway]\nenabled = true\nbind_addr = \"0.0.0.0\"\n",
            Fail,
        ),
        (
            "enabled loopback v4",
            "[gateway]\nenabled = true\nbind_addr = \"127.0.0.1\"\n",
            Pass,
        ),
        (
            "enabled loopback v6",
            "[gateway]\nenabled = true\nbind_addr = \"::1\"\n",
            Pass,
        ),
        (
            "enabled localhost",
            "[gateway]\nenabled = true\nbind_addr = \"localhost\"\n",
            Pass,
        ),
        ("disabled no addr", "[gateway]\nenabled = false\n", Pass),
        (
            "disabled public addr",
            "[gateway]\nenabled = false\nbind_addr = \"0.0.0.0\"\n",
            Pass,
        ),
        (
            "addr without enabled",
            "[gateway]\nbind_addr = \"0.0.0.0\"\n",
            Pass,
        ),
        (
            "enabled lan addr",
            "[gateway]\nenabled = true\nbind_addr = \"192.168.1.5\"\n",
            Fail,
        ),
    ];
    for (name, toml, want) in cases {
        let f = get(&cfg(toml), GATEWAY).clone();
        assert_eq!(f.status, want, "{name}");
        assert_eq!(f.exposure, Exposure::Network);
    }
    let f = get(&cfg("[gateway]\nenabled = true\n"), GATEWAY).clone();
    assert!(f.evidence.iter().any(|e| e.contains("0.0.0.0")));
}

#[test]
fn remote_directive_keys_each_alone() {
    for key in [
        "telegram_reply_enabled",
        "discord_reply_enabled",
        "email_reply_enabled",
        "jade_relay_reply_enabled",
        "jade_relay_launch_enabled",
    ] {
        let l = cfg(&format!("[safety]\n{key} = true\n"));
        let f = get(&l, REMOTE);
        assert_eq!(f.status, Status::Fail, "{key}");
        assert!(f.evidence.iter().any(|e| e.contains(key)), "{key}");
        let off = cfg(&format!("[safety]\n{key} = false\n"));
        assert_eq!(get(&off, REMOTE).status, Status::Pass, "{key} false");
    }
    assert_eq!(get(&cfg(""), REMOTE).status, Status::Pass);
}

#[test]
fn ambient() {
    assert_eq!(
        get(&cfg("[ambient]\nenabled = true\n"), AMBIENT).status,
        Status::Fail
    );
    assert_eq!(
        get(&cfg("[ambient]\nenabled = false\n"), AMBIENT).status,
        Status::Pass
    );
    assert_eq!(get(&cfg(""), AMBIENT).status, Status::Pass);
}

#[test]
fn plaintext_secret_keys_each_alone() {
    for key in ["email_password", "telegram_bot_token", "discord_bot_token"] {
        let l = cfg(&format!("[safety]\n{key} = \"FAKEtoken123\"\n"));
        let f = get(&l, SECRET);
        assert_eq!(f.status, Status::Fail, "{key}");
        assert_eq!(f.exposure, Exposure::Local);
        assert!(f.evidence.iter().any(|e| e.contains(key)));
        let empty = cfg(&format!("[safety]\n{key} = \"\"\n"));
        assert_eq!(get(&empty, SECRET).status, Status::Pass, "{key} empty");
    }
    assert_eq!(get(&cfg(""), SECRET).status, Status::Pass);
}

#[test]
fn secret_value_never_appears() {
    let l =
        cfg("[safety]\ntelegram_bot_token = \"FAKEtoken123\"\nemail_password = \"FAKEtoken123\"\n");
    let debug = format!("{l:?}");
    assert!(!debug.contains("FAKEtoken123"));
    for f in &l.findings {
        let json = serde_json::to_string(f).unwrap();
        assert!(!json.contains("FAKEtoken123"), "{}", f.rule_id);
        assert!(!format!("{f:?}").contains("FAKEtoken123"));
    }
    assert_eq!(get(&l, SECRET).status, Status::Fail);
}

#[test]
fn vulnerable_and_safe_homes() {
    let bad = cfg(
        "[gateway]\nenabled = true\n[safety]\ntelegram_reply_enabled = true\nemail_password = \"FAKEpw\"\n[ambient]\nenabled = true\n",
    );
    for id in [SHELL, GATEWAY, REMOTE, AMBIENT, SECRET] {
        assert_eq!(get(&bad, id).status, Status::Fail, "{id}");
    }
    let good = cfg(
        "[tools]\nenabled = [\"read\"]\n[gateway]\nenabled = true\nbind_addr = \"127.0.0.1\"\n[ambient]\nenabled = false\n",
    );
    for id in [SHELL, GATEWAY, REMOTE, AMBIENT, SECRET] {
        assert_eq!(get(&good, id).status, Status::Pass, "{id}");
    }
}

#[test]
fn hooks_string_and_array_are_read() {
    let l = cfg(
        "[hooks]\nturn_start = \"a.sh\"\nturn_end = [\"b.sh\", \"c.sh\"]\nsession_start = \"\"\nsession_end = []\npre_tool = \"p.sh\"\npost_tool = \"q.sh\"\npost_tool_feedback = [\"r.sh\"]\npre_tool_transform = \"s.sh\"\nunknown_hook = \"z.sh\"\n",
    );
    let events: Vec<&str> = l.profile.hooks.iter().map(|h| h.event.as_str()).collect();
    assert_eq!(
        events,
        [
            "turn_start",
            "turn_end",
            "turn_end",
            "pre_tool",
            "post_tool",
            "post_tool_feedback",
            "pre_tool_transform"
        ]
    );
    assert!(
        l.profile
            .hooks
            .iter()
            .all(|h| matches!(h.action, HookAction::Command(_)))
    );
    assert!(!format!("{:?}", l.profile.hooks).contains("a.sh"));
}

#[test]
fn mcp_servers_are_read_and_disabled_skipped() {
    let mcp = r#"{"mcpServers":{
        "files":{"command":"npx","args":["-y","srv"],"env":{"K":"FAKEv"}},
        "web":{"url":"https://example.com/mcp","headers":{"X":"FAKE"}},
        "off1":{"command":"x","disabled":true},
        "off2":{"command":"y","enabled":false},
        "on":{"command":"z","enabled":true},
        "mixed":{"command":"w","disabled":false,"enabled":false}}}"#;
    let l = run(&[(CONFIG, ""), (MCP, mcp)]);
    let names: Vec<&str> = l.profile.mcp.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(names, ["files", "mixed", "on", "web"]);
    let files = &l.profile.mcp[0];
    assert_eq!(files.command.as_deref(), Some("npx"));
    assert_eq!(files.args, ["-y", "srv"]);
    assert_eq!(files.env.len(), 1);
    let web = l.profile.mcp.iter().find(|m| m.name == "web").unwrap();
    assert_eq!(web.url.as_deref(), Some("https://example.com/mcp"));
    assert_eq!(web.headers.len(), 1);

    let alt = run(&[(
        MCP,
        r#"{"servers":{"a":{"command":"c"},"b":{"command":"d","disabled":true}}}"#,
    )]);
    assert_eq!(alt.profile.mcp.len(), 1);
    assert_eq!(alt.profile.mcp[0].name, "a");
}

#[test]
fn broken_toml_is_skipped_without_contents() {
    let l = cfg("[safety\ntelegram_bot_token = \"FAKEtoken123\"\n");
    let f = get(&l, "coding_agents.config_unreadable");
    assert_eq!(f.status, Status::Skipped);
    assert!(!format!("{f:?}").contains("FAKEtoken123"));
    assert!(l.findings.iter().all(|f| f.rule_id != SHELL));
}

#[test]
fn broken_mcp_json_is_skipped_and_config_still_checked() {
    let l = run(&[(CONFIG, ""), (MCP, "{ FAKEbroken")]);
    let f = get(&l, "coding_agents.config_unreadable");
    assert_eq!(f.status, Status::Skipped);
    assert!(!format!("{f:?}").contains("FAKEbroken"));
    assert_eq!(get(&l, SHELL).status, Status::Fail);
}

#[test]
fn full_scan_finishes_with_broken_file() {
    let home = FakeHome::new(&[(CONFIG, "[broken")]);
    let opts = zwei_coding_agent::ScanOpts {
        user: Some("alice".into()),
        platform: "linux".into(),
        ..Default::default()
    };
    let report =
        zwei_coding_agent::scan_home_with(home.root(), home.owner(), &opts, &[], &mut |_| {});
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "coding_agents.config_unreadable")
    );
}
