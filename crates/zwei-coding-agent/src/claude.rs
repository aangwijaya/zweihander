//! Claude Code config reader and its Sandbox, Permissions, and Mcp Rules.
//!
//! Sources: `~/.claude/settings.json` and `~/.claude.json`, documented at
//! https://code.claude.com/docs/en/permission-modes, /permissions,
//! /sandboxing, /hooks, and /mcp.
//!
//! A Rule reports `pass` only when the config sets the key it judges; a
//! config without it gives no Finding for that Rule.

use serde_json::Value;
use zwei_core::{Category, Exposure, Finding, Severity};

use crate::home::Home;
use crate::inventory::unreadable;
use crate::jsonc;
use crate::profile::{AgentProfile, Approval, Hook, HookAction, Loaded, McpServer, Sandbox};
use crate::ruledef::{Ctx, RuleDef};
use crate::tools::Tool;

const SETTINGS: &str = ".claude/settings.json";
const CLAUDE_JSON: &str = ".claude.json";
const AUTO_ASSUMPTION: &str = "Claude Code 2.1.283 or newer starts in auto mode";
const MAX_RULE_CHARS: usize = 80;

pub const BYPASS_PERMISSIONS: RuleDef = RuleDef {
    id: "coding_agents.claude.bypass_permissions",
    category: Category::Sandbox,
    severity: Severity::High,
    exposure: Exposure::Content,
    cwe: &["CWE-250"],
    owasp: &[],
    title: (
        "Claude Code starts in bypassPermissions mode",
        "Claude Code dimulai dalam mode bypassPermissions",
    ),
    description: (
        "In this mode Claude Code runs tools without asking, so a prompt injection in any file it reads can run commands as the user.",
        "Dalam mode ini Claude Code menjalankan tool tanpa bertanya, sehingga prompt injection di file mana pun yang dibacanya dapat menjalankan perintah sebagai user.",
    ),
    remediation: (
        "Set permissions.defaultMode to \"default\" or \"auto\", and set permissions.disableBypassPermissionsMode to \"disable\".",
        "Setel permissions.defaultMode ke \"default\" atau \"auto\", dan setel permissions.disableBypassPermissionsMode ke \"disable\".",
    ),
};

pub const ALLOW_ALL_SHELL: RuleDef = RuleDef {
    id: "coding_agents.claude.allow_all_shell",
    category: Category::Permissions,
    severity: Severity::High,
    exposure: Exposure::Content,
    cwe: &["CWE-250"],
    owasp: &[],
    title: (
        "Claude Code may run any shell command without asking",
        "Claude Code boleh menjalankan perintah shell apa pun tanpa bertanya",
    ),
    description: (
        "An allow rule for every shell command lets a prompt injection run arbitrary commands.",
        "Aturan allow untuk semua perintah shell membuat prompt injection dapat menjalankan perintah apa pun.",
    ),
    remediation: (
        "Remove the rule and allow only specific commands, such as Bash(npm test).",
        "Hapus aturan itu dan izinkan hanya perintah tertentu, misalnya Bash(npm test).",
    ),
};

pub const ALLOW_RISKY_SHELL: RuleDef = RuleDef {
    id: "coding_agents.claude.allow_risky_shell",
    category: Category::Permissions,
    severity: Severity::Medium,
    exposure: Exposure::Content,
    cwe: &["CWE-250"],
    owasp: &[],
    title: (
        "Claude Code may run a risky command with any arguments",
        "Claude Code boleh menjalankan perintah berisiko dengan argumen apa pun",
    ),
    description: (
        "An allow rule such as Bash(curl *) or Bash(python *) lets a prompt injection send data out or run code.",
        "Aturan allow seperti Bash(curl *) atau Bash(python *) membuat prompt injection dapat mengirim data keluar atau menjalankan kode.",
    ),
    remediation: (
        "Allow the exact command line you need instead of a wildcard.",
        "Izinkan baris perintah yang persis dibutuhkan, bukan wildcard.",
    ),
};

pub const ALLOW_ANY_WEB: RuleDef = RuleDef {
    id: "coding_agents.claude.allow_any_web",
    category: Category::Permissions,
    severity: Severity::Medium,
    exposure: Exposure::Content,
    cwe: &["CWE-918"],
    owasp: &[],
    title: (
        "Claude Code may fetch any web address without asking",
        "Claude Code boleh mengambil alamat web apa pun tanpa bertanya",
    ),
    description: (
        "WebFetch without a domain limit lets a prompt injection send data to any server.",
        "WebFetch tanpa batas domain membuat prompt injection dapat mengirim data ke server mana pun.",
    ),
    remediation: (
        "Allow only named domains, such as WebFetch(domain:docs.rs).",
        "Izinkan hanya domain tertentu, misalnya WebFetch(domain:docs.rs).",
    ),
};

pub const WIDE_FILE_ACCESS: RuleDef = RuleDef {
    id: "coding_agents.claude.wide_file_access",
    category: Category::Permissions,
    severity: Severity::Medium,
    exposure: Exposure::Content,
    cwe: &["CWE-732"],
    owasp: &[],
    title: (
        "Claude Code may write files across the whole home or disk",
        "Claude Code boleh menulis file di seluruh home atau disk",
    ),
    description: (
        "Access to the home directory or the root lets a prompt injection change shell startup files or SSH keys.",
        "Akses ke direktori home atau root membuat prompt injection dapat mengubah file startup shell atau kunci SSH.",
    ),
    remediation: (
        "Limit additionalDirectories and Edit/Write rules to the project directories.",
        "Batasi additionalDirectories dan aturan Edit/Write ke direktori proyek.",
    ),
};

pub const PROJECT_MCP_AUTO: RuleDef = RuleDef {
    id: "coding_agents.claude.project_mcp_auto",
    category: Category::Mcp,
    severity: Severity::Medium,
    exposure: Exposure::Content,
    cwe: &["CWE-829"],
    owasp: &[],
    title: (
        "Claude Code starts every MCP server a project declares",
        "Claude Code menjalankan setiap server MCP yang dideklarasikan proyek",
    ),
    description: (
        "A cloned repository can ship a .mcp.json that starts a program on the user's machine.",
        "Repositori hasil clone dapat membawa .mcp.json yang menjalankan program di mesin user.",
    ),
    remediation: (
        "Set enableAllProjectMcpServers to false and approve servers one by one.",
        "Setel enableAllProjectMcpServers ke false dan setujui server satu per satu.",
    ),
};

pub const RULES: &[RuleDef] = &[
    BYPASS_PERMISSIONS,
    ALLOW_ALL_SHELL,
    ALLOW_RISKY_SHELL,
    ALLOW_ANY_WEB,
    WIDE_FILE_ACCESS,
    PROJECT_MCP_AUTO,
];

const RISKY_COMMANDS: &[&str] = &[
    "curl", "wget", "nc", "ssh", "scp", "sudo", "bash", "sh", "zsh", "eval", "python", "python3",
    "node", "npx", "docker",
];

/// Read this Coding Agent's config into a profile and Findings.
pub fn load(home: &Home, ctx: &Ctx<'_>) -> Loaded {
    let mut out = Loaded::empty(Tool::ClaudeCode);
    let settings = read_json(home, ctx, SETTINGS, &mut out.findings);
    let claude_json = read_json(home, ctx, CLAUDE_JSON, &mut out.findings);

    if let Some(root) = &claude_json {
        read_mcp(root, &mut out.profile);
    }
    let Some(s) = settings else {
        // Without settings, Claude Code runs with its documented defaults.
        out.profile.sandbox = Sandbox::Off;
        out.profile.approval = Approval::Reviewed;
        out.profile.assumptions.push(AUTO_ASSUMPTION.to_string());
        return out;
    };

    let sandbox_on = s.pointer("/sandbox/enabled").and_then(Value::as_bool) == Some(true);
    out.profile.sandbox = if sandbox_on {
        Sandbox::On
    } else {
        Sandbox::Off
    };

    let mode_key = s
        .pointer("/permissions/defaultMode")
        .and_then(Value::as_str);
    let bypass_disabled = s
        .pointer("/permissions/disableBypassPermissionsMode")
        .and_then(Value::as_str)
        == Some("disable");
    let effective_mode = match mode_key {
        Some("bypassPermissions") if bypass_disabled => None,
        other => other,
    };
    let mode_approval = match effective_mode {
        Some("bypassPermissions") => Approval::None,
        Some("default" | "manual" | "acceptEdits" | "plan" | "dontAsk") => Approval::Human,
        Some("auto") => Approval::Reviewed,
        Some(_) => Approval::Unknown,
        None => {
            out.profile.assumptions.push(AUTO_ASSUMPTION.to_string());
            Approval::Reviewed
        }
    };
    out.profile.approval = mode_approval;

    let allow = string_list(s.pointer("/permissions/allow"));
    let dirs = string_list(s.pointer("/permissions/additionalDirectories"));
    let all_shell: Vec<&str> = allow.iter().copied().filter(|r| is_all_shell(r)).collect();
    if !all_shell.is_empty() {
        out.profile.approval = Approval::None;
    }

    if s.get("disableAllHooks").and_then(Value::as_bool) != Some(true) {
        read_hooks(&s, &mut out.profile);
    }

    let sev = |high: bool| {
        (high && !sandbox_on)
            .then_some(Severity::High)
            .or(Some(Severity::Medium))
    };
    let sev_high = sev(true);
    let key = |k: &str| format!("~/{SETTINGS}: {k}");

    // Rule 1
    if let Some(mode) = mode_key {
        let b = BYPASS_PERMISSIONS
            .finding(ctx, sev_high, "permissions.defaultMode")
            .evidence(&format!("{} = {mode}", key("permissions.defaultMode")));
        out.findings.push(match mode_approval == Approval::None {
            true => b.fail(),
            false => b.pass(),
        });
    }

    if s.pointer("/permissions/allow").is_some_and(Value::is_array) {
        // Rule 2
        out.findings.push(rule_finding(
            &ALLOW_ALL_SHELL,
            ctx,
            sev_high,
            &all_shell,
            &key("permissions.allow"),
        ));
        // Rule 3
        let risky: Vec<&str> = allow
            .iter()
            .copied()
            .filter(|r| is_risky_shell(r))
            .collect();
        out.findings.push(rule_finding(
            &ALLOW_RISKY_SHELL,
            ctx,
            None,
            &risky,
            &key("permissions.allow"),
        ));
        // Rule 4
        let web: Vec<&str> = allow
            .iter()
            .copied()
            .filter(|r| matches!(r.trim(), "WebFetch" | "WebFetch(domain:*)"))
            .collect();
        out.findings.push(rule_finding(
            &ALLOW_ANY_WEB,
            ctx,
            None,
            &web,
            &key("permissions.allow"),
        ));
    }

    // Rule 5
    let has_dirs = s
        .pointer("/permissions/additionalDirectories")
        .is_some_and(Value::is_array);
    if has_dirs || s.pointer("/permissions/allow").is_some_and(Value::is_array) {
        let home_path = home.root().display().to_string();
        let home_path = home_path.trim_end_matches('/');
        let mut wide: Vec<(&str, &str)> = Vec::new();
        for d in &dirs {
            let t = d.trim();
            if matches!(t, "/" | "~" | "~/")
                || (!home_path.is_empty() && t.trim_end_matches('/') == home_path)
            {
                wide.push(("permissions.additionalDirectories", t));
            }
        }
        for r in allow.iter().filter(|r| is_wide_edit(r)) {
            wide.push(("permissions.allow", r));
        }
        let mut b = WIDE_FILE_ACCESS.finding(ctx, None, "permissions.additionalDirectories");
        for (k, v) in &wide {
            let shown = if *k == "permissions.allow" {
                mask_rule(v)
            } else {
                cut(v)
            };
            b = b.evidence(&format!("{} = {shown}", key(k)));
        }
        out.findings.push(match wide.is_empty() {
            true => b.pass(),
            false => b.fail(),
        });
    }

    // Rule 6
    if let Some(v) = s.get("enableAllProjectMcpServers").and_then(Value::as_bool) {
        let b = PROJECT_MCP_AUTO
            .finding(ctx, None, "enableAllProjectMcpServers")
            .evidence(&format!("{} = {v}", key("enableAllProjectMcpServers")));
        out.findings.push(if v { b.fail() } else { b.pass() });
    }

    out
}

fn rule_finding(
    rule: &RuleDef,
    ctx: &Ctx<'_>,
    severity: Option<Severity>,
    hits: &[&str],
    key: &str,
) -> Finding {
    let mut b = rule.finding(ctx, severity, "permissions.allow");
    for h in hits {
        b = b.evidence(&format!("{key} = {}", mask_rule(h)));
    }
    if hits.is_empty() { b.pass() } else { b.fail() }
}

fn read_json(home: &Home, ctx: &Ctx<'_>, rel: &str, findings: &mut Vec<Finding>) -> Option<Value> {
    match home.read(rel) {
        Ok(None) => None,
        Err(e) => {
            findings.push(unreadable(ctx, Tool::ClaudeCode, rel, &e.to_string()));
            None
        }
        Ok(Some(text)) => match jsonc::parse(&text) {
            Ok(v) if v.is_object() => Some(v),
            Ok(_) => {
                findings.push(unreadable(ctx, Tool::ClaudeCode, rel, "not a JSON object"));
                None
            }
            // The parser error is not shown: it can quote file contents.
            Err(_) => {
                findings.push(unreadable(ctx, Tool::ClaudeCode, rel, "invalid JSON"));
                None
            }
        },
    }
}

fn string_list(v: Option<&Value>) -> Vec<&str> {
    v.and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

/// Split `Tool(inner)` into `("Tool", Some("inner"))`; `Tool` gives `None`.
fn split_rule(rule: &str) -> (&str, Option<&str>) {
    let rule = rule.trim();
    match rule.split_once('(') {
        Some((tool, rest)) => (
            tool.trim(),
            Some(rest.strip_suffix(')').unwrap_or(rest).trim()),
        ),
        None => (rule, None),
    }
}

fn is_all_shell(rule: &str) -> bool {
    let (tool, inner) = split_rule(rule);
    matches!(tool, "Bash" | "PowerShell") && matches!(inner, None | Some("*" | ":*"))
}

fn is_risky_shell(rule: &str) -> bool {
    let (tool, inner) = split_rule(rule);
    let Some(inner) = inner else { return false };
    if tool != "Bash" || !inner.ends_with('*') {
        return false;
    }
    let first = inner.split_whitespace().next().unwrap_or("");
    let cmd = first.trim_end_matches('*').trim_end_matches(':');
    RISKY_COMMANDS.contains(&cmd)
}

fn is_wide_edit(rule: &str) -> bool {
    let (tool, inner) = split_rule(rule);
    matches!(tool, "Edit" | "Write") && matches!(inner, None | Some("~/**" | "//**"))
}

/// Keep the tool and the first word inside the parentheses; hide the rest,
/// since arguments can hold secrets. Cut to 80 characters.
fn mask_rule(rule: &str) -> String {
    let rule = rule.trim();
    let masked = match rule.split_once('(') {
        Some((tool, rest)) => {
            let inner = rest.strip_suffix(')').unwrap_or(rest).trim();
            let mut words = inner.split_whitespace();
            let first = words.next().unwrap_or("");
            if words.next().is_some() {
                format!("{tool}({first} …)")
            } else {
                format!("{tool}({first})")
            }
        }
        None => rule.to_string(),
    };
    cut(&masked)
}

fn cut(s: &str) -> String {
    s.chars().take(MAX_RULE_CHARS).collect()
}

fn read_mcp(root: &Value, profile: &mut AgentProfile) {
    let mut add = |servers: Option<&Value>| {
        let Some(map) = servers.and_then(Value::as_object) else {
            return;
        };
        for (name, def) in map {
            profile.mcp.push(McpServer {
                name: name.clone(),
                command: def.get("command").and_then(Value::as_str).map(String::from),
                args: string_list(def.get("args"))
                    .into_iter()
                    .map(String::from)
                    .collect(),
                env: string_pairs(def.get("env")),
                url: def.get("url").and_then(Value::as_str).map(String::from),
                headers: string_pairs(def.get("headers")),
                has_auth_key: def.get("headersHelper").is_some() || def.get("oauth").is_some(),
            });
        }
    };
    add(root.get("mcpServers"));
    if let Some(projects) = root.get("projects").and_then(Value::as_object) {
        for project in projects.values() {
            add(project.get("mcpServers"));
        }
    }
}

fn string_pairs(v: Option<&Value>) -> Vec<(String, String)> {
    v.and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect()
        })
        .unwrap_or_default()
}

fn read_hooks(settings: &Value, profile: &mut AgentProfile) {
    let Some(events) = settings.get("hooks").and_then(Value::as_object) else {
        return;
    };
    for (event, groups) in events {
        let Some(groups) = groups.as_array() else {
            continue;
        };
        for group in groups {
            let Some(hooks) = group.get("hooks").and_then(Value::as_array) else {
                continue;
            };
            for hook in hooks {
                let action = match hook.get("type").and_then(Value::as_str) {
                    Some("command") => {
                        let Some(cmd) = hook.get("command").and_then(Value::as_str) else {
                            continue;
                        };
                        let mut line = cmd.to_string();
                        for arg in string_list(hook.get("args")) {
                            line.push(' ');
                            line.push_str(arg);
                        }
                        HookAction::Command(line)
                    }
                    Some("http") => {
                        let Some(url) = hook.get("url").and_then(Value::as_str) else {
                            continue;
                        };
                        HookAction::Http(url.to_string())
                    }
                    _ => continue,
                };
                profile.hooks.push(Hook {
                    event: event.clone(),
                    action,
                });
            }
        }
    }
}
