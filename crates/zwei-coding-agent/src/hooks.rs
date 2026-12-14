//! Cross-tool hook checks, over the `AgentProfile` each Tool module fills.
//!
//! One Finding per hook and Rule, keyed `<tool>:<event>:<order>`. The text of
//! a command and the URL of an `http` hook never go into evidence (only the
//! host of a URL does). No `regex`: plain string checks.

use std::collections::BTreeMap;

use zwei_core::command::download_and_run;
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
