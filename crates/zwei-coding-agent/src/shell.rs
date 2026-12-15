//! Shell startup and history checks.
//!
//! A line is matched on the binary name of a Tool and a flag of that Tool as
//! whole words. The text of a line is never put in a Finding: it can hold a
//! secret (`TOKEN=... claude --yolo`).

use std::collections::BTreeMap;

use zwei_core::{Category, Exposure, Finding, Severity};

use crate::ScanOpts;
use crate::home::Home;
use crate::ruledef::{Ctx, RuleDef};
use crate::tools::{Tool, catalog};

pub const DANGEROUS_ALIAS: RuleDef = RuleDef {
    id: "coding_agents.shell.dangerous_alias",
    category: Category::Sandbox,
    severity: Severity::High,
    exposure: Exposure::Content,
    cwe: &["CWE-250"],
    owasp: &[],
    title: (
        "Shell startup file runs a Coding Agent without approval",
        "File startup shell menjalankan Coding Agent tanpa persetujuan",
    ),
    description: (
        "An alias or function starts the Coding Agent with a flag that turns off approval or the sandbox, so a prompt injection can run commands unchecked.",
        "Alias atau function menjalankan Coding Agent dengan flag yang mematikan persetujuan atau sandbox, sehingga prompt injection dapat menjalankan perintah tanpa pemeriksaan.",
    ),
    remediation: (
        "Remove the flag from the alias and approve actions, or run the Coding Agent in a container or VM.",
        "Hapus flag dari alias lalu setujui aksi secara manual, atau jalankan Coding Agent di container atau VM.",
    ),
};

pub const HISTORY: RuleDef = RuleDef {
    id: "coding_agents.shell.history",
    category: Category::Sandbox,
    severity: Severity::Info,
    exposure: Exposure::Local,
    cwe: &["CWE-250"],
    owasp: &[],
    title: (
        "Shell history shows Coding Agent runs without approval",
        "Riwayat shell menunjukkan Coding Agent dijalankan tanpa persetujuan",
    ),
    description: (
        "The shell history holds commands that started a Coding Agent with a flag that turns off approval or the sandbox. Only the count is reported.",
        "Riwayat shell memuat perintah yang menjalankan Coding Agent dengan flag yang mematikan persetujuan atau sandbox. Yang dilaporkan hanya jumlahnya.",
    ),
    remediation: (
        "Stop using these flags outside a container or VM.",
        "Berhenti memakai flag ini di luar container atau VM.",
    ),
};

pub const FILE_UNREADABLE: RuleDef = RuleDef {
    id: "coding_agents.shell.file_unreadable",
    category: Category::Sandbox,
    severity: Severity::Info,
    exposure: Exposure::Local,
    cwe: &["CWE-755"],
    owasp: &[],
    title: (
        "Shell file could not be read",
        "File shell tidak dapat dibaca",
    ),
    description: (
        "The file was skipped, so dangerous Coding Agent aliases in it are not reported.",
        "File dilewati, sehingga alias Coding Agent berbahaya di dalamnya tidak dilaporkan.",
    ),
    remediation: (
        "Review the file by hand, or make it a regular file owned by the user and scan again.",
        "Tinjau file secara manual, atau jadikan file biasa milik user lalu pindai ulang.",
    ),
};

pub const RULES: &[RuleDef] = &[DANGEROUS_ALIAS, HISTORY, FILE_UNREADABLE];

/// A flag: its text, and the value that must follow it (after a space or `=`).
struct Flag {
    /// Written in evidence.
    shown: &'static str,
    /// Spellings of the flag itself.
    names: &'static [&'static str],
    value: Option<&'static str>,
}

macro_rules! plain {
    ($name:literal) => {
        Flag {
            shown: $name,
            names: &[$name],
            value: None,
        }
    };
}

const CLAUDE: &[Flag] = &[
    plain!("--dangerously-skip-permissions"),
    Flag {
        shown: "--permission-mode bypassPermissions",
        names: &["--permission-mode"],
        value: Some("bypassPermissions"),
    },
];
const CODEX: &[Flag] = &[
    plain!("--dangerously-bypass-approvals-and-sandbox"),
    plain!("--yolo"),
    Flag {
        shown: "--sandbox danger-full-access",
        names: &["--sandbox", "-s"],
        value: Some("danger-full-access"),
    },
];
const GEMINI: &[Flag] = &[
    plain!("--yolo"),
    plain!("-y"),
    Flag {
        shown: "--approval-mode yolo",
        names: &["--approval-mode"],
        value: Some("yolo"),
    },
];
const OPENCODE: &[Flag] = &[plain!("--auto")];

fn flags_of(tool: Tool) -> &'static [Flag] {
    match tool {
        Tool::ClaudeCode => CLAUDE,
        Tool::Codex => CODEX,
        Tool::Gemini => GEMINI,
        Tool::OpenCode => OPENCODE,
        Tool::Jcode => &[],
    }
}

fn is_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')
}

/// Byte offsets where `needle` occurs in `line` as a whole word.
fn word_hits<'a>(line: &'a str, needle: &'a str) -> impl Iterator<Item = usize> + 'a {
    line.match_indices(needle).filter_map(move |(i, _)| {
        let before = line[..i].chars().next_back();
        let after = line[i + needle.len()..].chars().next();
        (!before.is_some_and(is_word) && !after.is_some_and(is_word)).then_some(i)
    })
}

fn has_word(line: &str, needle: &str) -> bool {
    word_hits(line, needle).next().is_some()
}

/// True when `flag` appears in `line`, with its value when it needs one.
fn has_flag(line: &str, flag: &Flag) -> bool {
    flag.names.iter().any(|name| {
        word_hits(line, name).any(|i| match flag.value {
            None => true,
            Some(value) => {
                let rest = &line[i + name.len()..];
                let trimmed = rest.trim_start_matches([' ', '\t']);
                let rest = if trimmed.len() < rest.len() {
                    trimmed
                } else if let Some(r) = rest.strip_prefix('=') {
                    r
                } else {
                    return false;
                };
                let rest = rest.trim_start_matches(['"', '\'']);
                rest.starts_with(value) && !rest[value.len()..].chars().next().is_some_and(is_word)
            }
        })
    })
}

/// The code part of a line: empty for a blank or comment line, and cut at
/// the first ` #`.
fn code_of(line: &str) -> &str {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return "";
    }
    match line.find(" #").into_iter().chain(line.find("\t#")).min() {
        Some(i) => &line[..i],
        None => line,
    }
}

/// `(Tool, binary, flag shown)` for every Tool and flag on a line.
fn matches_in(line: &str) -> Vec<(Tool, &'static str, &'static str)> {
    let code = code_of(line);
    let mut out = Vec::new();
    if code.is_empty() {
        return out;
    }
    for tool in Tool::ALL {
        let binary = tool.def().binary.as_str();
        if !has_word(code, binary) {
            continue;
        }
        for flag in flags_of(tool) {
            if has_flag(code, flag) {
                out.push((tool, binary, flag.shown));
            }
        }
    }
    out
}

/// The command of one history line, or `None` when the line is not a command
/// (bash timestamp comments, fish `when:` and `paths:`).
fn history_command(line: &str) -> Option<&str> {
    if let Some(rest) = line.strip_prefix(": ") {
        // zsh extended history: `: 1700000000:0;cmd`
        if let Some((head, cmd)) = rest.split_once(';')
            && head.split(':').all(|p| p.trim().parse::<u64>().is_ok())
        {
            return Some(cmd);
        }
    }
    if let Some(cmd) = line.strip_prefix("- cmd:") {
        return Some(cmd.trim_start());
    }
    if line.starts_with("- ") || line.starts_with("  ") {
        return None;
    }
    Some(line)
}

/// The text of `file`. An unreadable file gives a `skipped` Finding.
fn read(home: &Home, ctx: &Ctx<'_>, file: &str, findings: &mut Vec<Finding>) -> Option<String> {
    match home.read(file) {
        Ok(text) => text,
        Err(e) => {
            let b = FILE_UNREADABLE.finding(ctx, None, file).evidence(file);
            findings.push(b.skipped(&e.to_string()));
            None
        }
    }
}

/// Findings, and the Tools an alias runs without approval.
pub fn check(
    home: &Home,
    ctx: &Ctx<'_>,
    opts: &ScanOpts,
    _installed: &[Tool],
) -> (Vec<Finding>, Vec<Tool>) {
    let cat = catalog();
    let mut findings = Vec::new();
    let mut tools: Vec<Tool> = Vec::new();

    for file in &cat.shell_files {
        let Some(text) = read(home, ctx, file, &mut findings) else {
            continue;
        };
        // One Finding per Tool and flag in a file, listing every line. The
        // line number is not part of the key: the Fingerprint must not change
        // when lines above the alias do.
        let mut hits: BTreeMap<(&str, &str), Vec<usize>> = BTreeMap::new();
        for (n, line) in text.lines().enumerate() {
            let n = n + 1;
            for (tool, binary, flag) in matches_in(line) {
                if !tools.contains(&tool) {
                    tools.push(tool);
                }
                hits.entry((binary, flag)).or_default().push(n);
            }
        }
        for ((binary, flag), lines) in hits {
            let mut b = DANGEROUS_ALIAS.finding(ctx, None, &format!("{file}:{binary} {flag}"));
            for n in lines {
                b = b.evidence(&format!("{file}:{n}: {binary} {flag}"));
            }
            findings.push(b.fail());
        }
    }

    if opts.shell_history {
        for file in &cat.history_files {
            let Some(text) = read(home, ctx, file, &mut findings) else {
                continue;
            };
            let mut counts: BTreeMap<(&str, &str), usize> = BTreeMap::new();
            for line in text.lines() {
                let Some(cmd) = history_command(line) else {
                    continue;
                };
                for (_, binary, flag) in matches_in(cmd) {
                    *counts.entry((binary, flag)).or_default() += 1;
                }
            }
            for ((binary, flag), count) in counts {
                findings.push(
                    HISTORY
                        .finding(ctx, None, &format!("{file}:{binary} {flag}"))
                        .evidence(&format!("{file}: {binary} {flag}: {count}"))
                        .info(),
                );
            }
        }
    }
    (findings, tools)
}
