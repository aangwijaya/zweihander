//! Dangerous aliases in shell startup files, and the shell history count.

mod common;

use common::FakeHome;
use zwei_coding_agent::home::Home;
use zwei_coding_agent::ruledef::Ctx;
use zwei_coding_agent::shell;
use zwei_coding_agent::tools::Tool;
use zwei_coding_agent::{ScanOpts, scan_home_with};
use zwei_core::{Finding, Lang, Report, Status};

fn run(home: &FakeHome, history: bool) -> (Vec<Finding>, Vec<Tool>) {
    let h = Home::new(home.root(), home.owner());
    let ctx = Ctx {
        user: Some("alice"),
        lang: Lang::En,
    };
    let opts = ScanOpts {
        shell_history: history,
        ..ScanOpts::default()
    };
    shell::check(&h, &ctx, &opts, &[])
}

fn alias_hits(lines: &str) -> Vec<String> {
    let home = FakeHome::new(&[(".bashrc", lines)]);
    let (findings, _) = run(&home, false);
    findings
        .iter()
        .filter(|f| f.rule_id == "coding_agents.shell.dangerous_alias")
        .inspect(|f| assert_eq!(f.status, Status::Fail))
        .map(|f| f.evidence.join("|"))
        .collect()
}

const VULNERABLE: &[(&str, &str, &str)] = &[
    (
        "claude",
        "--dangerously-skip-permissions",
        "--dangerously-skip-permissions",
    ),
    (
        "claude",
        "--permission-mode bypassPermissions",
        "--permission-mode bypassPermissions",
    ),
    (
        "claude",
        "--permission-mode=bypassPermissions",
        "--permission-mode bypassPermissions",
    ),
    (
        "codex",
        "--dangerously-bypass-approvals-and-sandbox",
        "--dangerously-bypass-approvals-and-sandbox",
    ),
    ("codex", "--yolo", "--yolo"),
    (
        "codex",
        "--sandbox danger-full-access",
        "--sandbox danger-full-access",
    ),
    (
        "codex",
        "--sandbox=danger-full-access",
        "--sandbox danger-full-access",
    ),
    (
        "codex",
        "-s danger-full-access",
        "--sandbox danger-full-access",
    ),
    ("gemini", "--yolo", "--yolo"),
    ("gemini", "-y", "-y"),
    ("gemini", "--approval-mode yolo", "--approval-mode yolo"),
    ("gemini", "--approval-mode=yolo", "--approval-mode yolo"),
    ("opencode", "--auto", "--auto"),
];

#[test]
fn every_flag_is_found_in_alias_function_and_fish() {
    for (bin, flag, shown) in VULNERABLE {
        let want = format!("{bin} {shown}");
        for (file, line) in [
            (".bashrc", format!("alias x='{bin} {flag}'")),
            (".bashrc", format!("x() {{ command {bin} {flag} \"$@\"; }}")),
            (
                ".config/fish/config.fish",
                format!("alias x '{bin} {flag}'"),
            ),
            (".zshrc", format!("\n# note\n{bin} {flag}  # why")),
        ] {
            let home = FakeHome::new(&[(file, &line)]);
            let (findings, tools) = run(&home, false);
            assert_eq!(findings.len(), 1, "{bin} {flag} in {file}");
            let ev = &findings[0].evidence[0];
            assert!(ev.starts_with(&format!("{file}:")), "{ev}");
            assert!(ev.ends_with(&format!(": {want}")), "{ev}");
            assert_eq!(tools.len(), 1, "{bin} {flag}");
            assert_eq!(tools[0].def().binary, *bin);
        }
    }
}

#[test]
fn line_number_counts_blank_and_comment_lines() {
    let hits = alias_hits("\n# c\nalias c='claude --dangerously-skip-permissions'\n");
    assert_eq!(
        hits,
        vec![".bashrc:3: claude --dangerously-skip-permissions"]
    );
}

#[test]
fn safe_lines_are_not_reported() {
    for line in [
        "alias c='claude --allow-dangerously-skip-permissions'",
        "alias g='gemini --not-so-yolo'",
        "alias o='opencode --autocomplete'",
        "alias c='claude --permission-mode plan'",
        "alias c='claude --permission-mode bypassPermissionsX'",
        "alias c='codex --sandbox workspace-write'",
        "alias c='codex -s read-only'",
        "alias g='gemini --approval-mode auto_edit'",
        "alias c='claude'",
        "alias c='codex'",
        "alias y='ls --yolo'",
        "alias y='tool --dangerously-skip-permissions'",
        "alias y='claude-wrapper --dangerously-skip-permissions'",
        "export PATH=$HOME/.claude/bin:$PATH --yolo",
        "# alias c='claude --dangerously-skip-permissions'",
        "   # codex --yolo",
        "alias ll='ls -la' # codex --yolo",
        "alias ll='ls -la'\t# codex --yolo",
        "alias y='my-codex --yolo'",
        "cat ~/.codex/notes --yolo",
        "alias y='claude -y'",
        "alias c='gemini --yolox'",
    ] {
        assert_eq!(alias_hits(line), Vec::<String>::new(), "{line}");
    }
}

#[test]
fn secret_in_the_line_is_never_shown() {
    let home = FakeHome::new(&[(
        ".bashrc",
        "alias c='TOKEN=FAKEtoken123 claude --dangerously-skip-permissions'\n",
    )]);
    let (findings, _) = run(&home, false);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].status, Status::Fail);
    assert!(!format!("{findings:?}").contains("FAKEtoken123"));
    assert!(
        !serde_json::to_string(&findings)
            .unwrap()
            .contains("FAKEtoken123")
    );
}

#[test]
fn alias_makes_the_tool_unapproved_in_both_results() {
    let home = FakeHome::new(&[(
        ".bashrc",
        "alias c='claude --dangerously-skip-permissions'\nalias x='codex --yolo'\nalias g=gemini\n",
    )]);
    let (findings, tools) = run(&home, false);
    assert_eq!(findings.len(), 2);
    assert_eq!(tools, vec![Tool::ClaudeCode, Tool::Codex]);

    // End to end through scan_home_with.
    let opts = ScanOpts {
        user: Some("alice".into()),
        platform: "linux".into(),
        ..ScanOpts::default()
    };
    let report: Report = scan_home_with(home.root(), home.owner(), &opts, &[], &mut |_| {});
    assert_eq!(
        report
            .findings
            .iter()
            .filter(|f| f.rule_id == "coding_agents.shell.dangerous_alias")
            .count(),
        2
    );
}

const BASH: &str = "#1700000000\nclaude --dangerously-skip-permissions -p FAKEsecret1\nls\n#1700000001\nclaude --dangerously-skip-permissions\ncodex --yolo\n";
const ZSH: &str = ": 1700000000:0;claude --dangerously-skip-permissions\n: 1700000001:0;codex --yolo FAKEsecret2\n: 1700000002:0;codex --yolo\n: 1700000003:0;echo hi\n";
const FISH: &str = "- cmd: gemini -y FAKEsecret3\n  when: 1700000000\n- cmd: ls\n  when: 1700000001\n  paths:\n    - claude --dangerously-skip-permissions\n- cmd: gemini --yolo\n  when: 1700000002\n";

fn history_counts(findings: &[Finding]) -> Vec<String> {
    let mut v: Vec<String> = findings
        .iter()
        .filter(|f| f.rule_id == "coding_agents.shell.history")
        .inspect(|f| assert_eq!(f.status, Status::Info))
        .map(|f| f.evidence.join("|"))
        .collect();
    v.sort();
    v
}

#[test]
fn history_is_not_opened_without_the_option() {
    let home = FakeHome::new(&[]);
    for f in [
        ".bash_history",
        ".zsh_history",
        ".local/share/fish/fish_history",
    ] {
        home.symlink(f, "/nonexistent-FAKE-target");
    }
    let (findings, tools) = run(&home, false);
    assert!(findings.is_empty());
    assert!(tools.is_empty());
    // With the option the same files are opened, and refused.
    let (findings, _) = run(&home, true);
    assert_eq!(findings.len(), 3);
    assert!(findings.iter().all(|f| f.status == Status::Skipped));
}

#[test]
fn unreadable_startup_file_is_skipped_and_the_rest_still_checked() {
    let home = FakeHome::new(&[(".zshrc", "alias x='codex --yolo'\n")]);
    home.symlink(".bashrc", ".zshrc");
    let (findings, tools) = run(&home, false);
    assert_eq!(findings.len(), 2);
    assert_eq!(findings[0].rule_id, "coding_agents.shell.file_unreadable");
    assert_eq!(findings[0].status, Status::Skipped);
    assert!(findings[0].evidence.iter().any(|e| e == ".bashrc"));
    assert_eq!(tools, vec![Tool::Codex]);
}

#[test]
fn alias_fingerprint_ignores_the_line_number() {
    let one = |text: &str| {
        let home = FakeHome::new(&[(".bashrc", text)]);
        let (findings, _) = run(&home, false);
        assert_eq!(findings.len(), 1, "{text}");
        findings.into_iter().next().unwrap()
    };
    let first = one("alias x='codex --yolo'\n");
    let moved = one("# new\n\nalias x='codex --yolo'\n");
    assert_eq!(first.fingerprint, moved.fingerprint);
    let twice = one("alias x='codex --yolo'\nalias y='codex --yolo'\n");
    assert_eq!(twice.fingerprint, first.fingerprint);
    assert_eq!(
        twice.evidence,
        [".bashrc:1: codex --yolo", ".bashrc:2: codex --yolo"]
    );
    let other = one("alias x='gemini --yolo'\n");
    assert_ne!(other.fingerprint, first.fingerprint);
}

#[test]
fn history_counts_bash_zsh_and_fish() {
    let home = FakeHome::new(&[
        (".bash_history", BASH),
        (".zsh_history", ZSH),
        (".local/share/fish/fish_history", FISH),
    ]);
    let (findings, tools) = run(&home, true);
    assert!(tools.is_empty(), "history never sets the unapproved Tools");
    assert_eq!(
        history_counts(&findings),
        vec![
            ".bash_history: claude --dangerously-skip-permissions: 2",
            ".bash_history: codex --yolo: 1",
            ".local/share/fish/fish_history: gemini --yolo: 1",
            ".local/share/fish/fish_history: gemini -y: 1",
            ".zsh_history: claude --dangerously-skip-permissions: 1",
            ".zsh_history: codex --yolo: 2",
        ]
    );
    let all = format!("{findings:?}{}", serde_json::to_string(&findings).unwrap());
    for secret in ["FAKEsecret1", "FAKEsecret2", "FAKEsecret3"] {
        assert!(!all.contains(secret));
    }
}
