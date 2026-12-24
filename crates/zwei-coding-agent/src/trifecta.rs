//! Lethal Trifecta per Coding Agent: sensitive data, untrusted content, and
//! the ability to act, in one Coding Agent. One Finding per installed Tool,
//! always `fail`; the severity says how much stands in the way.

use zwei_core::{Category, Confidence, Exposure, Finding, Lang, Severity};

use crate::ScanOpts;
use crate::profile::{AgentProfile, Approval, Sandbox};
use crate::ruledef::{Ctx, RuleDef};
use crate::tools::Tool;

pub const LETHAL_TRIFECTA: RuleDef = RuleDef {
    id: "coding_agents.lethal_trifecta",
    category: Category::LethalTrifecta,
    severity: Severity::Critical,
    exposure: Exposure::Content,
    cwe: &["CWE-250", "CWE-1427"],
    owasp: &["LLM01:2025", "LLM06:2025"],
    title: (
        "Coding Agent combines sensitive data, untrusted content, and the ability to act",
        "Coding Agent menggabungkan data sensitif, konten tak tepercaya, dan kemampuan bertindak",
    ),
    description: (
        "A prompt injection in content the Coding Agent reads can make it read sensitive files and act on them. Each missing condition, approval step, sandbox, or container isolation lowers the severity. Critical needs both the approval and the sandbox to be known to be off; when either is unknown, the severity is at most High.",
        "Prompt injection di konten yang dibaca Coding Agent dapat membuatnya membaca file sensitif lalu bertindak atasnya. Syarat yang hilang, langkah persetujuan, sandbox, atau isolasi container menurunkan severity. Critical hanya kalau persetujuan dan sandbox terbukti mati; kalau salah satunya tidak diketahui, severity paling tinggi High.",
    ),
    remediation: (
        "Turn on the sandbox, require approval for shell commands, or run the Coding Agent in a container or VM.",
        "Aktifkan sandbox, minta persetujuan untuk perintah shell, atau jalankan Coding Agent di container atau VM.",
    ),
};

pub const RULES: &[RuleDef] = &[LETHAL_TRIFECTA];

/// Severity from the conditions: starts at `Critical`, each reduction in the
/// table lowers one level, never below `Low`. `Critical` needs both the
/// approval and the sandbox known to be off; when one of them is `Unknown`,
/// the result is at most `High`.
pub fn severity(
    approval: Approval,
    sandbox: Sandbox,
    can_run_shell: bool,
    has_sensitive: bool,
    container: bool,
) -> Severity {
    let mut drop = 0u8;
    if !has_sensitive {
        drop += 1;
    }
    if !can_run_shell {
        drop += 1;
    }
    drop += match approval {
        Approval::Human => 2,
        Approval::Reviewed => 1,
        Approval::None | Approval::Unknown => 0,
    };
    if sandbox == Sandbox::On {
        drop += 2;
    }
    if container {
        drop += 1;
    }
    let sev = match drop {
        0 => Severity::Critical,
        1 => Severity::High,
        2 => Severity::Medium,
        _ => Severity::Low,
    };
    if sev == Severity::Critical && (approval == Approval::Unknown || sandbox == Sandbox::Unknown) {
        Severity::High
    } else {
        sev
    }
}

const MAX_PATHS: usize = 5;

fn remediation(tool: Tool, lang: Lang) -> &'static str {
    match (tool, lang) {
        (Tool::ClaudeCode, Lang::En) => {
            "Set `sandbox.enabled` to true in the Claude Code settings, or set `permissions.defaultMode` to \"default\" so that a person approves each step."
        }
        (Tool::ClaudeCode, Lang::Id) => {
            "Setel `sandbox.enabled` ke true di pengaturan Claude Code, atau setel `permissions.defaultMode` ke \"default\" supaya setiap langkah disetujui manusia."
        }
        (Tool::Codex, Lang::En) => "Set `sandbox_mode = \"workspace-write\"` in the Codex config.",
        (Tool::Codex, Lang::Id) => "Setel `sandbox_mode = \"workspace-write\"` di config Codex.",
        (Tool::Gemini, Lang::En) => "Set `tools.sandbox` in the Gemini CLI settings.",
        (Tool::Gemini, Lang::Id) => "Setel `tools.sandbox` di pengaturan Gemini CLI.",
        (Tool::OpenCode, Lang::En) => {
            "Require approval: set `\"permission\": {\"bash\": \"ask\"}` in the OpenCode config."
        }
        (Tool::OpenCode, Lang::Id) => {
            "Minta persetujuan: setel `\"permission\": {\"bash\": \"ask\"}` di config OpenCode."
        }
        (Tool::Jcode, Lang::En) => {
            "Jcode has no built-in sandbox: run it inside a container or VM."
        }
        (Tool::Jcode, Lang::Id) => {
            "Jcode tidak punya sandbox bawaan: jalankan di dalam container atau VM."
        }
    }
}

fn approval_text(a: Approval) -> &'static str {
    match a {
        Approval::Human => "human",
        Approval::Reviewed => "reviewed",
        Approval::None => "none",
        Approval::Unknown => "unknown",
    }
}

fn sandbox_text(s: Sandbox) -> &'static str {
    match s {
        Sandbox::On => "on",
        Sandbox::Off => "off",
        Sandbox::Unknown => "unknown",
    }
}

/// `sensitive` holds the sensitive paths that exist.
pub fn check(
    profiles: &[AgentProfile],
    sensitive: &[String],
    opts: &ScanOpts,
    ctx: &Ctx<'_>,
) -> Vec<Finding> {
    profiles
        .iter()
        .map(|p| {
            let sev = severity(
                p.approval,
                p.sandbox,
                p.can_run_shell,
                !sensitive.is_empty(),
                opts.container,
            );
            let data = if sensitive.is_empty() {
                "1 sensitive data: none".to_string()
            } else {
                let mut line = format!(
                    "1 sensitive data: {}",
                    sensitive
                        .iter()
                        .take(MAX_PATHS)
                        .map(|s| format!("~/{}", s.trim_start_matches("~/")))
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                if sensitive.len() > MAX_PATHS {
                    line.push_str(&format!(" +{}", sensitive.len() - MAX_PATHS));
                }
                line
            };
            let mut b = LETHAL_TRIFECTA
                .finding(ctx, Some(sev), p.tool.id())
                .fix(remediation(p.tool, ctx.lang))
                .evidence(&data)
                .evidence("2 untrusted content: assumed")
                .evidence(if p.can_run_shell {
                    "3 can act: shell"
                } else {
                    "3 can act: no shell"
                })
                .evidence(&format!("approval: {}", approval_text(p.approval)))
                .evidence(&format!("sandbox: {}", sandbox_text(p.sandbox)))
                .evidence(if opts.container {
                    "isolation: container"
                } else {
                    "isolation: none"
                })
                .assume("the Coding Agent reads untrusted content");
            if p.approval == Approval::Unknown {
                b = b.assume("approval mode is unknown");
            }
            if p.sandbox == Sandbox::Unknown {
                b = b.assume("sandbox is unknown");
            }
            for a in &p.assumptions {
                b = b.assume(a);
            }
            if p.approval == Approval::Unknown || p.sandbox == Sandbox::Unknown {
                b = b.confidence(Confidence::Low);
            }
            let mut f = b.fail();
            // One Finding per Coding Agent: without the name, a report shows
            // rows that cannot be told apart.
            f.title = format!("Lethal Trifecta: {}", p.tool.name());
            f
        })
        .collect()
}
