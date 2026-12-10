//! OpenCode: shell permission, external_directory, MCP, unreadable files.

mod common;

use common::FakeHome;
use zwei_coding_agent::home::Home;
use zwei_coding_agent::opencode::{self, load};
use zwei_coding_agent::profile::{Approval, Loaded, Sandbox};
use zwei_coding_agent::ruledef::Ctx;
use zwei_core::{Finding, Lang, Status};

const JSON: &str = ".config/opencode/opencode.json";
const JSONC: &str = ".config/opencode/opencode.jsonc";
const SHELL: &str = "coding_agents.opencode.shell_without_approval";
const EXT: &str = "coding_agents.opencode.external_directory";
const ORDER: &str = "rule order in opencode.json is not checked";
const MERGED: &str = "opencode.json and opencode.jsonc are merged in unknown order";

fn run(files: &[(&str, &str)]) -> Loaded {
    let home = FakeHome::new(files);
    let h = Home::new(home.root(), home.owner());
    let ctx = Ctx {
        user: Some("alice"),
        lang: Lang::En,
    };
    load(&h, &ctx)
}

fn get<'a>(l: &'a Loaded, id: &str) -> &'a Finding {
    l.findings
        .iter()
        .find(|f| f.rule_id == id)
        .unwrap_or_else(|| panic!("no finding {id}"))
}

fn has_assumption(f: &Finding, text: &str) -> bool {
    f.assumptions.iter().any(|a| a == text)
}

#[test]
fn rules_have_cwe_and_both_languages() {
    assert_eq!(opencode::RULES.len(), 2);
    for r in opencode::RULES {
        assert!(!r.cwe.is_empty());
        assert!(!r.title.0.is_empty() && !r.title.1.is_empty());
        assert!(!r.remediation.0.is_empty() && !r.remediation.1.is_empty());
    }
}

struct Case {
    name: &'static str,
    json: Option<&'static str>,
    shell: Status,
    approval: Approval,
    can_run: bool,
    assumption: Option<&'static str>,
    evidence: &'static str,
}

fn case(
    name: &'static str,
    json: Option<&'static str>,
    shell: Status,
    approval: Approval,
    can_run: bool,
    assumption: Option<&'static str>,
    evidence: &'static str,
) -> Case {
    Case {
        name,
        json,
        shell,
        approval,
        can_run,
        assumption,
        evidence,
    }
}

#[test]
fn shell_permission_table() {
    use Approval::{Human, None as Open};
    use Status::{Fail, Pass};
    let d = "permission not set (default: allow)";
    let cases = vec![
        case("no config", None, Fail, Open, true, None, d),
        case("empty object", Some("{}"), Fail, Open, true, None, d),
        case(
            "string allow",
            Some(r#"{"permission":"allow"}"#),
            Fail,
            Open,
            true,
            None,
            "permission = allow",
        ),
        case(
            "string ask",
            Some(r#"{"permission":"ask"}"#),
            Pass,
            Human,
            true,
            None,
            "permission = ask",
        ),
        case(
            "string deny",
            Some(r#"{"permission":"deny"}"#),
            Pass,
            Human,
            false,
            None,
            "permission = deny",
        ),
        case(
            "bash string allow",
            Some(r#"{"permission":{"bash":"allow"}}"#),
            Fail,
            Open,
            true,
            None,
            "permission.bash = allow",
        ),
        case(
            "bash string ask",
            Some(r#"{"permission":{"bash":"ask"}}"#),
            Pass,
            Human,
            true,
            None,
            "permission.bash = ask",
        ),
        case(
            "bash object star ask",
            Some(r#"{"permission":{"bash":{"*":"ask"}}}"#),
            Pass,
            Human,
            true,
            None,
            "permission.bash[*] = ask",
        ),
        case(
            "bash object no star",
            Some(r#"{"permission":{"bash":{"git *":"ask"}}}"#),
            Fail,
            Open,
            true,
            None,
            "default: allow",
        ),
        case(
            "bash object star and pattern differ",
            Some(r#"{"permission":{"bash":{"*":"ask","git status":"allow"}}}"#),
            Pass,
            Human,
            true,
            Some(ORDER),
            "permission.bash[*] = ask",
        ),
        case(
            "star only",
            Some(r#"{"permission":{"*":"ask"}}"#),
            Pass,
            Human,
            true,
            None,
            "permission[*] = ask",
        ),
        case(
            "other keys only",
            Some(r#"{"permission":{"edit":"ask"}}"#),
            Fail,
            Open,
            true,
            None,
            "default: allow",
        ),
        case(
            "bash and star differ",
            Some(r#"{"permission":{"bash":"deny","*":"allow"}}"#),
            Fail,
            Open,
            true,
            Some(ORDER),
            "permission[*] = allow",
        ),
        case(
            "bash allow star ask",
            Some(r#"{"permission":{"bash":"allow","*":"ask"}}"#),
            Fail,
            Open,
            true,
            Some(ORDER),
            "permission.bash = allow",
        ),
        case(
            "bash and star same",
            Some(r#"{"permission":{"bash":"ask","*":"ask"}}"#),
            Pass,
            Human,
            true,
            None,
            "permission.bash = ask",
        ),
        case(
            "tools.bash false",
            Some(r#"{"tools":{"bash":false}}"#),
            Pass,
            Human,
            false,
            None,
            "tools.bash = false",
        ),
        case(
            "v2 empty",
            Some(r#"{"permissions":[]}"#),
            Fail,
            Open,
            true,
            None,
            "default: allow",
        ),
        case(
            "v2 ask only",
            Some(r#"{"permissions":[{"action":"shell","resource":"*","effect":"ask"}]}"#),
            Pass,
            Human,
            true,
            None,
            "permissions[0] shell effect = ask",
        ),
        case(
            "v2 deny star action",
            Some(r#"{"permissions":[{"action":"*","resource":"*","effect":"deny"}]}"#),
            Pass,
            Human,
            false,
            None,
            "effect = deny",
        ),
        case(
            "v2 last wins allow",
            Some(
                r#"{"permissions":[{"action":"shell","resource":"*","effect":"ask"},{"action":"*","resource":"*","effect":"allow"}]}"#,
            ),
            Fail,
            Open,
            true,
            None,
            "permissions[1] shell effect = allow",
        ),
        case(
            "v2 allow other resource ignored",
            Some(
                r#"{"permissions":[{"action":"shell","resource":"*","effect":"ask"},{"action":"shell","resource":"git *","effect":"allow"}]}"#,
            ),
            Pass,
            Human,
            true,
            None,
            "permissions[0]",
        ),
        case(
            "jsonc with comments",
            Some("// c\n{\n /* x */ \"permission\": \"ask\", // y\n}\n"),
            Pass,
            Human,
            true,
            None,
            "permission = ask",
        ),
    ];
    for c in cases {
        let files = match c.json {
            Some(j) => vec![(JSON, j)],
            None => vec![(".config/opencode/other.txt", "x")],
        };
        let l = run(&files);
        let f = get(&l, SHELL);
        assert_eq!(f.status, c.shell, "{}", c.name);
        assert_eq!(l.profile.approval, c.approval, "{}", c.name);
        assert_eq!(l.profile.can_run_shell, c.can_run, "{}", c.name);
        assert_eq!(l.profile.sandbox, Sandbox::Off, "{}", c.name);
        assert!(
            f.evidence.iter().any(|e| e.contains(c.evidence)),
            "{}: {:?}",
            c.name,
            f.evidence
        );
        match c.assumption {
            Some(a) => assert!(has_assumption(f, a), "{}", c.name),
            None => assert!(f.assumptions.is_empty(), "{}", c.name),
        }
        assert_eq!(f.cwe, vec!["CWE-250".to_string()]);
    }
}

#[test]
fn jsonc_file_is_read() {
    let l = run(&[(JSONC, "{ // note\n \"permission\": \"ask\", }")]);
    assert_eq!(get(&l, SHELL).status, Status::Pass);
}

#[test]
fn v1_agent_more_open_is_used_and_named() {
    let l = run(&[(
        JSON,
        r#"{"permission":"ask","agent":{"build":{"permission":{"bash":"allow"}},"plan":{"permission":"deny"}}}"#,
    )]);
    let f = get(&l, SHELL);
    assert_eq!(f.status, Status::Fail);
    assert!(f.evidence.iter().any(|e| e == "agent: build"));
    assert!(!f.evidence.iter().any(|e| e == "agent: plan"));
    assert_eq!(l.profile.approval, Approval::None);
}

#[test]
fn v1_agent_stricter_is_ignored() {
    let l = run(&[(
        JSON,
        r#"{"permission":"allow","agent":{"plan":{"permission":"deny"}}}"#,
    )]);
    let f = get(&l, SHELL);
    assert_eq!(f.status, Status::Fail);
    assert!(!f.evidence.iter().any(|e| e.starts_with("agent:")));
}

#[test]
fn v2_agent_more_open_is_used_and_named() {
    let l = run(&[(
        JSON,
        r#"{"permissions":[{"action":"shell","resource":"*","effect":"ask"}],
            "agents":{"builder":{"permissions":[{"action":"shell","resource":"*","effect":"allow"}]}}}"#,
    )]);
    let f = get(&l, SHELL);
    assert_eq!(f.status, Status::Fail);
    assert!(f.evidence.iter().any(|e| e == "agent: builder"));
}

#[test]
fn two_files_use_most_open_with_assumption() {
    let l = run(&[
        (JSON, r#"{"permission":"ask"}"#),
        (JSONC, r#"{"permission":"allow"}"#),
    ]);
    let f = get(&l, SHELL);
    assert_eq!(f.status, Status::Fail);
    assert!(has_assumption(f, MERGED));
    assert!(f.evidence.iter().any(|e| e.contains("opencode.jsonc")));
}

#[test]
fn two_files_same_result_have_no_merge_assumption() {
    let l = run(&[
        (JSON, r#"{"permission":"ask"}"#),
        (JSONC, r#"{"permission":"ask"}"#),
    ]);
    let f = get(&l, SHELL);
    assert_eq!(f.status, Status::Pass);
    assert!(!has_assumption(f, MERGED));
}

#[test]
fn external_directory_table() {
    let v2 = |effects: &str| format!(r#"{{"permissions":[{effects}]}}"#);
    let cases: Vec<(&str, String, Status)> = vec![
        ("empty", "{}".into(), Status::Pass),
        (
            "string allow",
            r#"{"permission":"allow"}"#.into(),
            Status::Fail,
        ),
        ("string ask", r#"{"permission":"ask"}"#.into(), Status::Pass),
        (
            "key allow",
            r#"{"permission":{"external_directory":"allow"}}"#.into(),
            Status::Fail,
        ),
        (
            "key ask",
            r#"{"permission":{"external_directory":"ask"}}"#.into(),
            Status::Pass,
        ),
        (
            "key object star allow",
            r#"{"permission":{"external_directory":{"*":"allow"}}}"#.into(),
            Status::Fail,
        ),
        (
            "key object star deny",
            r#"{"permission":{"external_directory":{"*":"deny"}}}"#.into(),
            Status::Pass,
        ),
        (
            "unrelated key",
            r#"{"permission":{"bash":"allow"}}"#.into(),
            Status::Pass,
        ),
        (
            "star allow covers it",
            r#"{"permission":{"*":"allow"}}"#.into(),
            Status::Fail,
        ),
        (
            "star allow covers an object without star",
            r#"{"permission":{"*":"allow","external_directory":{"/tmp/*":"ask"}}}"#.into(),
            Status::Fail,
        ),
        (
            "star allow, own key ask",
            r#"{"permission":{"*":"allow","external_directory":"ask"}}"#.into(),
            Status::Pass,
        ),
        (
            "star allow, own object star ask",
            r#"{"permission":{"*":"allow","external_directory":{"*":"ask"}}}"#.into(),
            Status::Pass,
        ),
        (
            "star ask",
            r#"{"permission":{"*":"ask"}}"#.into(),
            Status::Pass,
        ),
        ("v2 empty default allow", v2(""), Status::Fail),
        (
            "v2 ask",
            v2(r#"{"action":"external_directory","resource":"*","effect":"ask"}"#),
            Status::Pass,
        ),
        (
            "v2 star deny then allow",
            v2(
                r#"{"action":"*","resource":"*","effect":"deny"},{"action":"external_directory","resource":"*","effect":"allow"}"#,
            ),
            Status::Fail,
        ),
        (
            "v2 other resource allow ignored",
            v2(
                r#"{"action":"external_directory","resource":"*","effect":"deny"},{"action":"external_directory","resource":"/tmp/*","effect":"allow"}"#,
            ),
            Status::Pass,
        ),
    ];
    for (name, json, want) in cases {
        let l = run(&[(JSON, &json)]);
        let f = get(&l, EXT);
        assert_eq!(f.status, want, "{name}");
        assert_eq!(f.cwe, vec!["CWE-732".to_string()]);
    }
}

#[test]
fn external_directory_without_config_passes() {
    let l = run(&[(".config/opencode/x.txt", "")]);
    assert_eq!(get(&l, EXT).status, Status::Pass);
}

#[test]
fn mcp_v1_and_v2_are_read_and_disabled_skipped() {
    let v1 = run(&[(
        JSON,
        r#"{"mcp":{
          "local1":{"type":"local","command":["npx","-y","pkg"],"environment":{"K":"FAKEvalue"}},
          "remote1":{"type":"remote","url":"https://example.com/mcp","headers":{"X":"FAKE"},"oauth":{}},
          "timeout":{"startup":1},
          "off":{"type":"local","command":["x"],"enabled":false}}}"#,
    )]);
    let names: Vec<&str> = v1.profile.mcp.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(names, ["local1", "remote1"]);
    let local = &v1.profile.mcp[0];
    assert_eq!(local.command.as_deref(), Some("npx"));
    assert_eq!(local.args, ["-y", "pkg"]);
    assert_eq!(local.env.len(), 1);
    let remote = &v1.profile.mcp[1];
    assert_eq!(remote.url.as_deref(), Some("https://example.com/mcp"));
    assert_eq!(remote.headers.len(), 1);
    assert!(remote.has_auth_key && !local.has_auth_key);
    assert!(v1.profile.hooks.is_empty());

    let v2 = run(&[(
        JSON,
        r#"{"permissions":[],"mcp":{"servers":{
          "a":{"command":["srv","--x"]},"b":{"url":"https://example.com/b","disabled":true}}}}"#,
    )]);
    assert_eq!(v2.profile.mcp.len(), 1);
    assert_eq!(v2.profile.mcp[0].name, "a");
    assert_eq!(v2.profile.mcp[0].args, ["--x"]);
}

#[test]
fn broken_file_is_skipped_without_contents() {
    let l = run(&[(JSON, "{ FAKEsecret-in-broken-file ")]);
    let f = get(&l, "coding_agents.config_unreadable");
    assert_eq!(f.status, Status::Skipped);
    let text = format!("{f:?}");
    assert!(!text.contains("FAKEsecret"));
    assert!(l.findings.iter().all(|f| f.rule_id != SHELL));
    assert_eq!(l.profile.approval, Approval::Unknown);
}

#[test]
fn broken_file_does_not_hide_the_good_one() {
    let l = run(&[(JSON, "not json"), (JSONC, r#"{"permission":"ask"}"#)]);
    assert_eq!(
        get(&l, "coding_agents.config_unreadable").status,
        Status::Skipped
    );
    // The broken file may hold `allow`, so nothing passes.
    for rule in [SHELL, EXT] {
        assert_eq!(get(&l, rule).status, Status::Skipped, "{rule}");
    }
    assert_eq!(l.profile.approval, Approval::Unknown);
    assert!(l.profile.can_run_shell);
    // A failure in the good file still shows.
    let l = run(&[(JSON, "not json"), (JSONC, r#"{"permission":"allow"}"#)]);
    for rule in [SHELL, EXT] {
        assert_eq!(get(&l, rule).status, Status::Fail, "{rule}");
    }
    assert_eq!(l.profile.approval, Approval::None);
    let l = run(&[(JSON, "not json"), (JSONC, r#"{"permission":"deny"}"#)]);
    assert!(l.profile.can_run_shell);
}

#[test]
fn agent_without_a_shell_rule_inherits_the_global_one() {
    for json in [
        r#"{"permission":"ask","agent":{"r":{"permission":{"edit":"deny"}}}}"#,
        r#"{"permission":"ask","agent":{"r":{"permission":{}}}}"#,
        r#"{"permission":"ask","agent":{"r":{"permission":{"bash":{"git *":"allow"}}}}}"#,
        r#"{"tools":{"bash":false},"agent":{"r":{"permission":{"edit":"ask"}}}}"#,
        r#"{"permissions":[{"action":"shell","resource":"*","effect":"ask"}],"agents":{"r":{"permissions":[]}}}"#,
        r#"{"permissions":[{"action":"shell","resource":"*","effect":"ask"}],"agents":{"r":{"permissions":[{"action":"edit","resource":"*","effect":"allow"}]}}}"#,
    ] {
        let l = run(&[(JSON, json)]);
        let f = get(&l, SHELL);
        assert_eq!(f.status, Status::Pass, "{json}");
        assert!(!f.evidence.iter().any(|e| e.starts_with("agent:")));
        assert_eq!(l.profile.approval, Approval::Human, "{json}");
    }
}

#[test]
fn bash_patterns_without_a_star_fall_back() {
    let status = |json: &str| get(&run(&[(JSON, json)]), SHELL).status;
    let under =
        |star: &str| format!(r#"{{"permission":{{"*":"{star}","bash":{{"git *":"allow"}}}}}}"#);
    assert_eq!(status(&under("ask")), Status::Pass);
    assert_eq!(status(&under("allow")), Status::Fail);
    assert_eq!(
        status(r#"{"permission":{"bash":{"rm *":"deny"}}}"#),
        Status::Fail
    );
}

#[test]
fn full_scan_finishes_with_broken_file() {
    let home = FakeHome::new(&[(JSON, "{ broken")]);
    let opts = zwei_coding_agent::ScanOpts {
        user: Some("alice".into()),
        platform: "linux".into(),
        ..Default::default()
    };
    let mut n = 0;
    let report =
        zwei_coding_agent::scan_home_with(home.root(), home.owner(), &opts, &[], &mut |_| n += 1);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "coding_agents.config_unreadable")
    );
    assert!(n >= 2);
}
