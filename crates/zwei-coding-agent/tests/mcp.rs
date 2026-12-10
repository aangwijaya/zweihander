//! MCP Rules, through `mcp::check` with built profiles, plus one scan.

mod common;

use common::FakeHome;
use zwei_coding_agent::home::Home;
use zwei_coding_agent::mcp;
use zwei_coding_agent::profile::{AgentProfile, McpServer};
use zwei_coding_agent::ruledef::Ctx;
use zwei_coding_agent::tools::Tool;
use zwei_coding_agent::{ScanOpts, scan_home_with};
use zwei_core::{Confidence, Finding, Lang, Severity, Status};

const HOME: &str = "/home/alice";

fn server(name: &str) -> McpServer {
    McpServer {
        name: name.to_string(),
        command: None,
        args: Vec::new(),
        env: Vec::new(),
        url: None,
        headers: Vec::new(),
        has_auth_key: false,
    }
}

fn cmd(command: &str, args: &[&str]) -> McpServer {
    McpServer {
        command: Some(command.to_string()),
        args: args.iter().map(|s| s.to_string()).collect(),
        ..server("srv")
    }
}

fn url(u: &str) -> McpServer {
    McpServer {
        url: Some(u.to_string()),
        ..server("srv")
    }
}

fn run(servers: Vec<McpServer>) -> Vec<Finding> {
    let mut p = AgentProfile::new(Tool::ClaudeCode);
    p.mcp = servers;
    let home = Home::new(std::path::Path::new(HOME), 0);
    let ctx = Ctx {
        user: Some("alice"),
        lang: Lang::En,
    };
    let findings = mcp::check(&[p], &home, &ctx);
    // Every Finding says which Coding Agent it is about.
    for f in &findings {
        assert_eq!(f.evidence[0], "Claude Code", "{}", f.rule_id);
    }
    findings
}

fn hits(servers: Vec<McpServer>, rule: &str) -> Vec<Finding> {
    run(servers)
        .into_iter()
        .filter(|f| f.rule_id == format!("coding_agents.mcp.{rule}"))
        .collect()
}

fn hit(s: McpServer, rule: &str) -> bool {
    let h = hits(vec![s], rule);
    assert!(h.len() <= 1);
    h.iter().all(|f| f.status == Status::Fail) && !h.is_empty()
}

#[test]
fn inventory_lists_names_once_per_coding_agent() {
    let f = run(vec![server("a"), server("b")]);
    let inv: Vec<_> = f
        .iter()
        .filter(|f| f.rule_id == "coding_agents.mcp.inventory")
        .collect();
    assert_eq!(inv.len(), 1);
    assert_eq!(inv[0].status, Status::Info);
    assert_eq!(inv[0].evidence, vec!["Claude Code", "a", "b"]);
    let none = run(Vec::new());
    assert!(none.is_empty());
}

#[test]
fn unpinned_package_table() {
    let vulnerable: &[(&str, &[&str])] = &[
        ("npx", &["-y", "pkg"]),
        ("npx", &["-y", "@scope/pkg"]),
        ("npx", &["pkg@latest"]),
        ("npx", &["-y", "@scope/pkg@latest"]),
        ("/usr/bin/npx", &["pkg"]),
        ("bunx", &["pkg"]),
        ("pnpx", &["pkg"]),
        ("uvx", &["pkg"]),
        ("uvx", &["--from", "pkg", "tool"]),
        ("uvx", &["pkg@latest"]),
        ("pnpm", &["dlx", "pkg"]),
        ("yarn", &["dlx", "-q", "pkg"]),
        ("npx", &["-p", "pkg", "tool"]),
        ("npx", &["--package=pkg", "tool"]),
        ("cmd", &["/c", "npx", "-y", "pkg"]),
        ("cmd", &["/c", "npx -y pkg"]),
        ("cmd.exe", &["/C", "npx.cmd", "pkg"]),
        // a tag or a range still moves
        ("npx", &["pkg@next"]),
        ("npx", &["pkg@1"]),
        ("npx", &["pkg@^1.2.3"]),
        ("npx", &["pkg@1.2.x"]),
        ("npx", &["pkg@"]),
        ("uvx", &["pkg==1.*"]),
        ("uvx", &["pkg>=1.2.3"]),
        ("npx", &["git+ssh://git@example.com/org/repo"]),
        ("npx", &["github:org/repo"]),
        // other ways to start a package
        ("bun", &["x", "pkg"]),
        ("npm", &["exec", "--", "pkg"]),
        ("npm", &["x", "-y", "pkg"]),
        ("pipx", &["run", "pkg"]),
        ("uv", &["tool", "run", "pkg"]),
    ];
    for (c, a) in vulnerable {
        assert!(hit(cmd(c, a), "unpinned_package"), "{c} {a:?}");
    }
    let safe: &[(&str, &[&str])] = &[
        ("npx", &["-y", "pkg@1.2.3"]),
        ("npx", &["-y", "@scope/pkg@1.2.3"]),
        ("npx", &["-p", "pkg@1.2.3", "tool"]),
        ("uvx", &["pkg==1.2.3"]),
        ("uvx", &["--from", "pkg==1.2.3", "tool"]),
        ("uvx", &["-p", "3.12", "pkg==1.2.3"]),
        ("pnpm", &["dlx", "pkg@1.2.3"]),
        ("npx", &["."]),
        ("npx", &["/opt/mcp/server"]),
        ("npx", &["./server"]),
        ("cmd", &["/c", "npx", "-y", "pkg@1.2.3"]),
        // not a package runner
        ("node", &["server.js"]),
        ("pnpm", &["install", "pkg"]),
        ("yarn", &["pkg"]),
        ("npx", &["-y"]),
        ("npx", &["pkg@1.2.3-beta.1"]),
        ("npx", &["pkg@1.2.3-alpha.beta"]),
        ("npx", &["--package=pkg@1.2.3", "tool"]),
        ("uvx", &["pkg@1.2"]),
        ("uvx", &["pkg[extra]==2.0"]),
        (
            "npx",
            &["github:org/repo#0123456789abcdef0123456789abcdef01234567"],
        ),
        ("bun", &["x", "pkg@1.2.3"]),
        ("bun", &["run", "pkg"]),
        ("npm", &["start"]),
        ("uv", &["run", "server.py"]),
        ("pipx", &["run", "pkg==1.2.3"]),
    ];
    for (c, a) in safe {
        assert!(!hit(cmd(c, a), "unpinned_package"), "{c} {a:?}");
    }
    assert!(!hit(url("https://example.com"), "unpinned_package"));
}

#[test]
fn plain_http_and_loopback() {
    for u in [
        "http://example.com/mcp",
        "http://localhost.evil.dev",
        "http://localhost@evil.dev",
        "http://127.0.0.1.evil.dev",
        "HTTP://Example.com:8080",
        "http://10.0.0.5:3000",
        "http://evil.dev\\@localhost/x",
        "ws://example.com/mcp",
    ] {
        assert!(hit(url(u), "plain_http"), "{u}");
    }
    for u in [
        "http://localhost:3000",
        "http://127.0.0.1",
        "http://127.1.2.3/x",
        "http://[::1]:8080",
        "http://user:pw@localhost/x",
        "ws://localhost:3000",
        "wss://example.com/mcp",
        "https://example.com",
    ] {
        assert!(!hit(url(u), "plain_http"), "{u}");
    }
    let f = hits(vec![url("http://localhost@evil.dev/p?x=1")], "plain_http");
    assert_eq!(f[0].severity, Severity::High);
    assert!(f[0].evidence.join("|").contains("evil.dev"));
}

#[test]
fn remote_without_auth_and_its_filters() {
    let f = hits(vec![url("https://example.com/mcp")], "remote_without_auth");
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].severity, Severity::Medium);
    assert_eq!(f[0].assumptions, vec!["the server does not ask for OAuth"]);
    assert_ne!(f[0].confidence, Confidence::High);

    let mut with_header = url("https://example.com/mcp");
    with_header.headers = vec![("X-Org".into(), "acme".into())];
    let mut with_auth = url("https://example.com/mcp");
    with_auth.has_auth_key = true;
    for s in [
        with_header,
        with_auth,
        url("https://localhost:9000"),
        url("https://[::1]/x"),
        url("http://example.com"),
        url("https://example.com/mcp?token=FAKEsecret1234"),
        url("https://user:${PASS}@example.com/mcp"),
        cmd("node", &["server.js"]),
    ] {
        assert!(!hit(s, "remote_without_auth"));
    }
}

#[test]
fn wide_filesystem_table() {
    for arg in [
        "/",
        "~",
        "~/",
        "$HOME",
        "${HOME}",
        HOME,
        "/home/alice/",
        "/home",
        "/home/",
    ] {
        assert!(
            hit(cmd("node", &["server.js", arg]), "wide_filesystem"),
            "{arg}"
        );
    }
    for arg in [
        "/home/alice/project",
        "/home/alicia",
        "/ho",
        "home",
        "~/project",
        "$HOME/project",
        "/tmp",
        "--root=/",
        "",
    ] {
        assert!(
            !hit(cmd("node", &["server.js", arg]), "wide_filesystem"),
            "{arg}"
        );
    }
}

fn with_env(pairs: &[(&str, &str)]) -> McpServer {
    McpServer {
        env: pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        ..cmd("node", &["s.js"])
    }
}

fn with_header(pairs: &[(&str, &str)]) -> McpServer {
    McpServer {
        headers: pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        ..url("https://example.com")
    }
}

#[test]
fn plaintext_token_table_and_filters() {
    let vulnerable = [
        with_env(&[("GITHUB_TOKEN", "ghp_EXAMPLEtoken1")]),
        with_env(&[("api_key", "FAKEsecret1234")]),
        with_env(&[("DB_PASSWORD", "FAKEsecret1234")]),
        with_env(&[("CLIENT_SECRET", "FAKEsecret1234")]),
        with_header(&[("Authorization", "Bearer FAKEsecret1234")]),
        with_header(&[("X-Api-Key", "FAKEsecret1234")]),
        url("https://user:FAKEsecret1234@example.com/mcp"),
        url("https://example.com/mcp?token=FAKEsecret1234"),
        url("https://example.com/mcp?a=1&api_key=FAKEsecret1234"),
        url("https://example.com/mcp?apikey=FAKEsecret1234"),
        url("https://example.com/mcp?access_token=FAKEsecret1234&b=2"),
        url("https://example.com/mcp?key=FAKEsecret1234#frag"),
    ];
    for s in vulnerable {
        let f = hits(vec![s.clone()], "plaintext_token");
        assert_eq!(f.len(), 1, "{s:?}");
        assert_eq!(f[0].status, Status::Fail);
        assert_eq!(f[0].severity, Severity::High);
    }
    // Each filter alone makes the same shape safe.
    let safe = [
        with_env(&[("GITHUB_TOKEN", "${GITHUB_TOKEN}")]),
        with_env(&[("GITHUB_TOKEN", "{env:GITHUB_TOKEN}")]),
        with_env(&[("GITHUB_TOKEN", "$GITHUB_TOKEN")]),
        with_env(&[("GITHUB_TOKEN", "short")]),
        with_env(&[("GITHUB_TOKEN", "1234567")]),
        with_env(&[("LOG_LEVEL", "FAKEsecret1234")]),
        with_header(&[("Authorization", "Bearer ${TOKEN}")]),
        with_header(&[("Authorization", "Bearer $TOKEN_FROM_ENV")]),
        with_env(&[("GITHUB_TOKEN", "{file:~/.secrets/token}")]),
        with_env(&[("SSH_KEY_PATH", "/home/alice/.ssh/id_ed25519")]),
        with_env(&[("TOKEN_FILE", "/run/secrets/token")]),
        with_env(&[("TOKEN_URL", "https://example.com/oauth")]),
        with_env(&[("SECRETS_DIR", "/run/secrets")]),
        with_env(&[("MAX_TOKENS", "100000000")]),
        with_header(&[("X-Org", "FAKEsecret1234")]),
        url("https://user@example.com/mcp"),
        url("https://user:${PASS}@example.com/mcp"),
        url("https://example.com/mcp?token=${TOKEN}"),
        url("https://example.com/mcp?name=FAKEsecret1234"),
        url("https://example.com/mcp?token="),
    ];
    for s in safe {
        assert!(!hit(s.clone(), "plaintext_token"), "{s:?}");
    }
    // A secret that merely starts with `$`, or a name that merely ends alike.
    for s in [
        with_env(&[("DB_PASSWORD", "$1FAKEsecret1234")]),
        with_env(&[("DB_PASSWORD", "$FAKE-secret!1234")]),
        with_env(&[("TOKENPATH", "FAKEsecret1234")]),
        with_env(&[("TOKENS", "FAKEsecret1234")]),
    ] {
        assert!(hit(s.clone(), "plaintext_token"), "{:?}", s.env);
    }
    let eight = with_env(&[("GITHUB_TOKEN", "12345678")]);
    assert!(hit(eight, "plaintext_token"));
}

#[test]
fn plaintext_token_evidence_and_exposure() {
    let f = hits(
        vec![with_env(&[("GITHUB_TOKEN", "FAKEsecret1234")])],
        "plaintext_token",
    );
    assert_eq!(
        f[0].evidence,
        vec!["Claude Code", "srv: env GITHUB_TOKEN (14 chars)"]
    );
    assert_eq!(f[0].exposure, zwei_core::Exposure::Local);
    assert_eq!(f[0].cwe, vec!["CWE-312"]);
}

#[test]
fn secret_values_never_reach_findings() {
    let mut s = cmd("npx", &["pkg", "--token=FAKEsecret1234", "FAKEsecret1234"]);
    s.env = vec![("GITHUB_TOKEN".into(), "FAKEsecret1234".into())];
    s.headers = vec![("Authorization".into(), "Bearer FAKEsecret1234".into())];
    s.url =
        Some("http://user:a@FAKEsecret1234@evil.dev/p/FAKEsecret1234?token=FAKEsecret1234".into());
    let findings = run(vec![s]);
    assert_eq!(findings.len(), 4);
    for f in &findings {
        let json = serde_json::to_string(f).unwrap();
        let dbg = format!("{f:?}");
        assert!(!json.to_lowercase().contains("fakesecret1234"), "{json}");
        assert!(!dbg.to_lowercase().contains("fakesecret1234"), "{dbg}");
    }
}

#[test]
fn two_bad_servers_have_two_fingerprints() {
    let mut a = url("http://example.com");
    a.name = "one".into();
    let mut b = url("http://example.com");
    b.name = "two".into();
    let f = hits(vec![a, b], "plain_http");
    assert_eq!(f.len(), 2);
    assert_ne!(f[0].fingerprint, f[1].fingerprint);
}

#[test]
fn scan_home_reports_claude_code_servers() {
    let fake = FakeHome::new(&[
        (
            ".claude.json",
            r#"{"mcpServers":{
                "files":{"command":"npx","args":["-y","files-mcp","/"],"env":{"API_TOKEN":"FAKEsecret1234"}},
                "remote":{"url":"http://example.com/mcp"}
            }}"#,
        ),
        (".claude/settings.json", "{}"),
        (".claude/.keep", ""),
    ]);
    let opts = ScanOpts {
        user: Some("alice".into()),
        platform: "linux".into(),
        ..ScanOpts::default()
    };
    let bin = [".claude".to_string()];
    let report = scan_home_with(fake.root(), fake.owner(), &opts, &bin, &mut |_| {});
    let ids: Vec<&str> = report
        .findings
        .iter()
        .filter(|f| f.rule_id.starts_with("coding_agents.mcp."))
        .map(|f| f.rule_id.as_str())
        .collect();
    for want in [
        "inventory",
        "unpinned_package",
        "wide_filesystem",
        "plaintext_token",
        "plain_http",
    ] {
        assert!(
            ids.contains(&format!("coding_agents.mcp.{want}").as_str()),
            "{want} in {ids:?}"
        );
    }
    let json = serde_json::to_string(&report).unwrap();
    assert!(!json.contains("FAKEsecret1234"));
}
