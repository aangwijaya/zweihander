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
        let mut inv = INVENTORY.finding(ctx, None, tool).evidence(p.tool.name());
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
                                .evidence(p.tool.name())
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
                                .evidence(p.tool.name())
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

/// Words that start a command without being the command.
const PREFIXES: [&str; 11] = [
    "sudo", "env", "exec", "command", "nohup", "time", "then", "do", "else", "if", "!",
];
/// Flags of `sudo` and `env` that take a value.
const VALUE_FLAGS: [&str; 6] = ["-u", "-g", "-h", "-p", "-C", "-D"];

/// The command word of a pipeline segment, skipping [`PREFIXES`], their flags,
/// and `NAME=value` assignments.
fn command_word(segment: &str) -> Option<&str> {
    let mut words = segment.split_whitespace();
    while let Some(w) = words.next() {
        let w = w.trim_start_matches(['(', '{']);
        if VALUE_FLAGS.contains(&w) {
            words.next();
        } else if !w.is_empty()
            && !PREFIXES.contains(&word_base(w))
            && !w.starts_with('-')
            && !w.contains('=')
        {
            return Some(w);
        }
    }
    None
}

/// The segment runs `curl` or `wget`: as its command, or right after a quote
/// or parenthesis, as in `sh -c "curl ...`.
fn downloads(segment: &str) -> bool {
    command_word(segment).is_some_and(is_downloader)
        || segment.split_whitespace().any(|w| {
            let bare = w.trim_start_matches(['"', '\'', '(', '`', '$', '{']);
            bare.len() < w.len() && is_downloader(bare)
        })
}

/// How a command downloads then runs code, if it does.
fn download_and_run(cmd: &str) -> Option<&'static str> {
    let joined = cmd.replace("\\\n", " ");
    let cmd = joined.as_str();
    // `curl ... | sh`, also with filters in between
    for pipeline in pipelines(cmd) {
        let mut segments = pipeline
            .split('|')
            .map(|s| s.strip_prefix('&').unwrap_or(s));
        if segments.any(downloads) && segments.any(|s| command_word(s).is_some_and(is_interpreter))
        {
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

/// The pipelines of a command list. A single `&` does not split: it is more
/// often part of a URL.
fn pipelines(cmd: &str) -> impl Iterator<Item = &str> {
    cmd.split("&&")
        .flat_map(|s| s.split("||"))
        .flat_map(|s| s.split([';', '\n']))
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
