//! Cross-tool hook checks, over the `AgentProfile` each Tool module fills.
//!
//! One Finding per hook and Rule, keyed `<tool>:<event>:<order>`. The text of
//! a command and the URL of an `http` hook never go into evidence (only the
//! host of a URL does). No `regex`: plain string checks.

use std::collections::BTreeMap;

use zwei_core::{Category, Exposure, Finding, Severity};

use crate::mcp::Url;
use crate::profile::{AgentProfile, HookAction};
use crate::ruledef::{Ctx, RuleDef};

pub const INVENTORY: RuleDef = RuleDef {
    id: "coding_agents.hooks.inventory",
    category: Category::Hooks,
    severity: Severity::Info,
    exposure: Exposure::Content,
    cwe: &["CWE-1188"],
    owasp: &[],
    title: (
        "Coding Agent has hooks configured",
        "Coding Agent memiliki hook",
    ),
    description: (
        "A hook runs a command or sends a request on every matching event, outside the approval flow. Only the count per event is listed.",
        "Hook menjalankan perintah atau mengirim request pada setiap event yang cocok, di luar alur persetujuan. Yang didaftar hanya jumlah per event.",
    ),
    remediation: (
        "Keep only the hooks you wrote or reviewed.",
        "Pertahankan hanya hook yang Anda tulis atau tinjau.",
    ),
};

pub const DOWNLOAD_AND_RUN: RuleDef = RuleDef {
    id: "coding_agents.hooks.download_and_run",
    category: Category::Hooks,
    severity: Severity::High,
    exposure: Exposure::Content,
    cwe: &["CWE-494"],
    owasp: &[],
    title: (
        "Hook downloads code and runs it",
        "Hook mengunduh kode lalu menjalankannya",
    ),
    description: (
        "The hook runs whatever the remote server returns, without a check, each time the event fires.",
        "Hook menjalankan apa pun yang dikirim server jauh, tanpa pemeriksaan, setiap kali event terjadi.",
    ),
    remediation: (
        "Download the script once, review it, pin its checksum, and run the local copy.",
        "Unduh skrip sekali, tinjau, patok checksum-nya, lalu jalankan salinan lokal.",
    ),
};

pub const SENDS_TO_NETWORK: RuleDef = RuleDef {
    id: "coding_agents.hooks.sends_to_network",
    category: Category::Hooks,
    severity: Severity::Medium,
    exposure: Exposure::Content,
    cwe: &["CWE-201"],
    owasp: &[],
    title: (
        "Hook sends event data to a remote host",
        "Hook mengirim data event ke host jauh",
    ),
    description: (
        "An http hook posts the event payload (prompts, tool input, file paths) to a non-loopback host.",
        "Hook http mengirim payload event (prompt, input tool, path file) ke host non-loopback.",
    ),
    remediation: (
        "Point the hook at a host you control, or remove it.",
        "Arahkan hook ke host yang Anda kendalikan, atau hapus.",
    ),
};

pub const RULES: &[RuleDef] = &[INVENTORY, DOWNLOAD_AND_RUN, SENDS_TO_NETWORK];

pub fn check(profiles: &[AgentProfile], ctx: &Ctx<'_>) -> Vec<Finding> {
    let mut out = Vec::new();
    for p in profiles {
        if p.hooks.is_empty() {
            continue;
        }
        let tool = p.tool.id();
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        for h in &p.hooks {
            *counts.entry(&h.event).or_default() += 1;
        }
        let mut inv = INVENTORY.finding(ctx, None, tool);
        for (event, n) in &counts {
            inv = inv.evidence(&format!("{event}: {n}"));
        }
        out.push(inv.info());

        let mut order: BTreeMap<&str, usize> = BTreeMap::new();
        for h in &p.hooks {
            let n = order.entry(&h.event).or_default();
            let key = format!("{tool}:{}:{n}", h.event);
            *n += 1;
            match &h.action {
                HookAction::Command(cmd) => {
                    if let Some(form) = download_and_run(cmd) {
                        out.push(
                            DOWNLOAD_AND_RUN
                                .finding(ctx, None, &key)
                                .evidence(&format!("{}: command {form}", h.event))
                                .fail(),
                        );
                    }
                }
                HookAction::Http(url) => {
                    let u = Url::parse(url);
                    if !u.loopback() {
                        out.push(
                            SENDS_TO_NETWORK
                                .finding(ctx, None, &key)
                                .evidence(&format!("{}: host {}", h.event, u.host))
                                .fail(),
                        );
                    }
                }
            }
        }
    }
    out
}

const INTERPRETERS: [&str; 7] = ["sh", "bash", "zsh", "python", "python3", "node", "perl"];

fn word_base(w: &str) -> &str {
    let w = w.trim_matches(['"', '\'', '(', ')', '`', '{', '}']);
    w.rsplit('/').next().unwrap_or(w)
}

fn is_interpreter(word: &str) -> bool {
    let b = word_base(word);
    INTERPRETERS.contains(&b)
        || b.strip_prefix("python")
            .is_some_and(|v| v.chars().all(|c| c.is_ascii_digit() || c == '.'))
}

fn is_downloader(word: &str) -> bool {
    matches!(word_base(word), "curl" | "wget")
}

fn has_downloader(segment: &str) -> bool {
    segment
        .split(|c: char| c.is_whitespace() || matches!(c, ';' | '&' | '(' | ')' | '"' | '\'' | '`'))
        .any(is_downloader)
}

/// The command word of a pipeline segment, skipping `sudo`, `env`, flags, and
/// `NAME=value` assignments.
fn command_word(segment: &str) -> Option<&str> {
    segment
        .split_whitespace()
        .map(|w| w.trim_start_matches(['(', '{']))
        .find(|w| {
            !matches!(word_base(w), "sudo" | "env" | "exec" | "command")
                && !w.starts_with('-')
                && !w.contains('=')
        })
}

/// How a command downloads then runs code, if it does.
fn download_and_run(cmd: &str) -> Option<&'static str> {
    // `curl ... | sh`
    for pair in split_pipes(cmd).windows(2) {
        if has_downloader(pair[0]) && command_word(pair[1]).is_some_and(is_interpreter) {
            return Some("pipes a download into an interpreter");
        }
    }
    // `bash <(curl ...)`
    if substitution(cmd, "<(", |prefix| {
        let w = last_word(prefix);
        is_interpreter(w) || matches!(w, "source" | ".")
    }) {
        return Some("runs the output of a download");
    }
    // `eval "$(curl ...)"`, `sh -c "$(curl ...)"`
    for marker in ["$(", "`"] {
        if substitution(cmd, marker, |prefix| {
            let mut words = prefix.split_whitespace().rev();
            match words.next() {
                Some("eval") => true,
                Some(f) if f.starts_with('-') && f.ends_with('c') => {
                    words.next().is_some_and(is_interpreter)
                }
                _ => false,
            }
        }) {
            return Some("runs the output of a download");
        }
    }
    None
}

fn split_pipes(cmd: &str) -> Vec<&str> {
    let bytes = cmd.as_bytes();
    let mut out = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'|' {
            if bytes.get(i + 1) == Some(&b'|') {
                i += 2;
                continue;
            }
            out.push(&cmd[start..i]);
            start = i + 1;
        }
        i += 1;
    }
    out.push(&cmd[start..]);
    out
}

fn last_word(prefix: &str) -> &str {
    prefix.split_whitespace().next_back().unwrap_or("")
}

/// True when `marker` is followed by a downloader and the text before it
/// (quotes stripped) satisfies `ok`.
fn substitution(cmd: &str, marker: &str, ok: impl Fn(&str) -> bool) -> bool {
    cmd.match_indices(marker).any(|(i, _)| {
        let after = cmd[i + marker.len()..].trim_start();
        let first = after
            .split(|c: char| c.is_whitespace() || matches!(c, ';' | '|' | '&' | ')' | '"' | '\''))
            .next()
            .unwrap_or("");
        let prefix =
            cmd[..i].trim_end_matches(|c: char| c.is_whitespace() || c == '"' || c == '\'');
        is_downloader(first) && ok(prefix)
    })
}
