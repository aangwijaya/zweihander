//! Jcode config reader: `.jcode/config.toml` and `.jcode/mcp.json`.
//!
//! Sources (Jcode v1.5.0): `crates/jcode-base/src/config/default_file.rs`,
//! `docs/HOOKS.md`, `docs/HARNESS_TOOL_POLICY.md`, `docs/MCP_REMOTE.md`. The
//! approval system in `docs/SAFETY_SYSTEM.md` only applies to ambient mode,
//! so ordinary tool calls run without a prompt.

use serde_json::Value;
use zwei_core::{Category, Exposure, Severity};

use crate::home::Home;
use crate::inventory::unreadable;
use crate::profile::{Approval, Hook, HookAction, Loaded, McpServer, Sandbox};
use crate::ruledef::{Ctx, RuleDef};
use crate::tools::Tool;

pub const SHELL_WITHOUT_APPROVAL: RuleDef = RuleDef {
    id: "coding_agents.jcode.shell_without_approval",
    category: Category::Sandbox,
    severity: Severity::High,
    exposure: Exposure::Content,
    cwe: &["CWE-250"],
    owasp: &[],
    title: (
        "Jcode runs shell commands without approval",
        "Jcode menjalankan perintah shell tanpa persetujuan",
    ),
    description: (
        "Jcode runs tools without an approval prompt and has no built-in sandbox, so a prompt injection in content it reads can run commands as the user.",
        "Jcode menjalankan tool tanpa persetujuan dan tidak punya sandbox bawaan, sehingga prompt injection di konten yang dibacanya dapat menjalankan perintah sebagai user.",
    ),
    remediation: (
        "Run Jcode in a container or VM, reduce [tools] enabled, or install a pre_tool hook.",
        "Jalankan Jcode di container atau VM, kurangi [tools] enabled, atau pasang hook pre_tool.",
    ),
};

pub const GATEWAY_EXPOSED: RuleDef = RuleDef {
    id: "coding_agents.jcode.gateway_exposed",
    category: Category::Permissions,
    severity: Severity::High,
    exposure: Exposure::Network,
    cwe: &["CWE-668"],
    owasp: &[],
    title: (
        "Jcode gateway listens on a non-loopback address",
        "Gateway Jcode mendengarkan di alamat non-loopback",
    ),
    description: (
        "The gateway is enabled and bound to an address other than loopback, so other machines can reach the Coding Agent.",
        "Gateway aktif dan terikat ke alamat selain loopback, sehingga mesin lain dapat menjangkau Coding Agent.",
    ),
    remediation: (
        "Set [gateway] bind_addr to 127.0.0.1, or disable the gateway.",
        "Setel [gateway] bind_addr ke 127.0.0.1, atau nonaktifkan gateway.",
    ),
};

pub const REMOTE_DIRECTIVES: RuleDef = RuleDef {
    id: "coding_agents.jcode.remote_directives",
    category: Category::Permissions,
    severity: Severity::Medium,
    exposure: Exposure::Content,
    cwe: &["CWE-284"],
    owasp: &[],
    title: (
        "Jcode accepts instructions from outside messages",
        "Jcode menerima instruksi dari pesan luar",
    ),
    description: (
        "A reply or launch channel is enabled, so messages from outside become instructions to the Coding Agent.",
        "Kanal balasan atau peluncuran aktif, sehingga pesan dari luar menjadi instruksi bagi Coding Agent.",
    ),
    remediation: (
        "Set the *_reply_enabled and *_launch_enabled keys in [safety] to false.",
        "Setel key *_reply_enabled dan *_launch_enabled di [safety] ke false.",
    ),
};

pub const AMBIENT_ENABLED: RuleDef = RuleDef {
    id: "coding_agents.jcode.ambient_enabled",
    category: Category::Permissions,
    severity: Severity::Medium,
    exposure: Exposure::Content,
    cwe: &["CWE-250"],
    owasp: &[],
    title: ("Jcode ambient mode is enabled", "Mode ambient Jcode aktif"),
    description: (
        "Ambient mode lets Jcode act in the background without a person watching.",
        "Mode ambient membuat Jcode bertindak di latar belakang tanpa diawasi orang.",
    ),
    remediation: (
        "Set [ambient] enabled to false.",
        "Setel [ambient] enabled ke false.",
    ),
};

pub const PLAINTEXT_SECRET: RuleDef = RuleDef {
    id: "coding_agents.jcode.plaintext_secret",
    category: Category::Credentials,
    severity: Severity::Medium,
    exposure: Exposure::Local,
    cwe: &["CWE-312"],
    owasp: &[],
    title: (
        "Jcode config holds a secret in plain text",
        "Config Jcode menyimpan secret sebagai teks biasa",
    ),
    description: (
        "A password or bot token is written in config.toml, readable by anything that can read the file.",
        "Password atau token bot tertulis di config.toml, dapat dibaca oleh apa pun yang bisa membaca file itu.",
    ),
    remediation: (
        "Move the secret to an environment variable or a secret store and rotate it.",
        "Pindahkan secret ke environment variable atau secret store, lalu ganti.",
    ),
};

pub const RULES: &[RuleDef] = &[
    SHELL_WITHOUT_APPROVAL,
    GATEWAY_EXPOSED,
    REMOTE_DIRECTIVES,
    AMBIENT_ENABLED,
    PLAINTEXT_SECRET,
];

const CONFIG: &str = ".jcode/config.toml";
const MCP: &str = ".jcode/mcp.json";
const HOOK_KEYS: [&str; 8] = [
    "turn_start",
    "turn_end",
    "session_start",
    "session_end",
    "pre_tool",
    "post_tool",
    "post_tool_feedback",
    "pre_tool_transform",
];
const REMOTE_KEYS: [&str; 5] = [
    "telegram_reply_enabled",
    "discord_reply_enabled",
    "email_reply_enabled",
    "jade_relay_reply_enabled",
    "jade_relay_launch_enabled",
];
const SECRET_KEYS: [&str; 3] = ["email_password", "telegram_bot_token", "discord_bot_token"];
const PRE_TOOL_ASSUMPTION: &str = "the pre_tool hook blocks dangerous calls";

fn flag(t: Option<&toml::Table>, key: &str) -> bool {
    t.and_then(|t| t.get(key))
        .and_then(toml::Value::as_bool)
        .unwrap_or(false)
}

fn strings(t: Option<&toml::Table>, key: &str) -> Vec<String> {
    t.and_then(|t| t.get(key))
        .and_then(toml::Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(toml::Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// Non-empty commands of a hook value (string or array of strings).
fn commands(v: &toml::Value) -> Vec<String> {
    match v {
        toml::Value::String(s) if !s.trim().is_empty() => vec![s.clone()],
        toml::Value::Array(a) => a
            .iter()
            .filter_map(toml::Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

fn can_run_shell(tools: Option<&toml::Table>, root: &toml::Table) -> bool {
    let enabled = strings(tools, "enabled");
    let mut shell = if enabled.is_empty() {
        let none_profile = |t: Option<&toml::Table>| {
            t.and_then(|t| t.get("profile"))
                .and_then(toml::Value::as_str)
                == Some("none")
        };
        !(flag(tools, "disable_base_tools")
            || flag(Some(root), "disable_base_tools")
            || none_profile(tools)
            || none_profile(Some(root)))
    } else {
        enabled
            .iter()
            .any(|t| matches!(t.as_str(), "bash" | "codemode" | "*"))
    };
    if strings(tools, "disabled").iter().any(|t| t == "bash") {
        shell = false;
    }
    shell
}

fn is_loopback(addr: &str) -> bool {
    matches!(
        addr.trim().to_ascii_lowercase().as_str(),
        "127.0.0.1" | "::1" | "localhost"
    )
}

fn read_mcp(root: &Value) -> Vec<McpServer> {
    let Some(map) = root
        .get("mcpServers")
        .or_else(|| root.get("servers"))
        .and_then(Value::as_object)
    else {
        return Vec::new();
    };
    let pairs = |v: Option<&Value>| -> Vec<(String, String)> {
        v.and_then(Value::as_object)
            .map(|o| {
                o.iter()
                    .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                    .collect()
            })
            .unwrap_or_default()
    };
    let mut out = Vec::new();
    for (name, s) in map {
        let Some(o) = s.as_object() else { continue };
        let off = match o.get("disabled") {
            Some(d) => d == &Value::Bool(true),
            None => o.get("enabled") == Some(&Value::Bool(false)),
        };
        if off {
            continue;
        }
        out.push(McpServer {
            name: name.clone(),
            command: o.get("command").and_then(Value::as_str).map(str::to_string),
            args: o
                .get("args")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default(),
            env: pairs(o.get("env")),
            url: o.get("url").and_then(Value::as_str).map(str::to_string),
            headers: pairs(o.get("headers")),
            has_auth_key: false,
        });
    }
    out
}

/// Read this Coding Agent's config into a profile and Findings.
pub fn load(home: &Home, ctx: &Ctx<'_>) -> Loaded {
    let mut loaded = Loaded::empty(Tool::Jcode);
    loaded.profile.sandbox = Sandbox::Off;

    match home.read(MCP) {
        Ok(None) => {}
        Ok(Some(text)) => match serde_json::from_str::<Value>(&text) {
            Ok(v) => loaded.profile.mcp = read_mcp(&v),
            Err(_) => loaded
                .findings
                .push(unreadable(ctx, Tool::Jcode, MCP, "invalid JSON")),
        },
        Err(e) => loaded
            .findings
            .push(unreadable(ctx, Tool::Jcode, MCP, &e.to_string())),
    }

    let table = match home.read(CONFIG) {
        Ok(None) => toml::Table::new(),
        Ok(Some(text)) => match text.parse::<toml::Table>() {
            Ok(t) => t,
            Err(_) => {
                loaded
                    .findings
                    .push(unreadable(ctx, Tool::Jcode, CONFIG, "invalid TOML"));
                return loaded;
            }
        },
        Err(e) => {
            loaded
                .findings
                .push(unreadable(ctx, Tool::Jcode, CONFIG, &e.to_string()));
            return loaded;
        }
    };
    let sub = |name: &str| table.get(name).and_then(toml::Value::as_table);
    let (tools, hooks, safety) = (sub("tools"), sub("hooks"), sub("safety"));

    let shell = can_run_shell(tools, &table);
    let mut pre_tool = false;
    for key in HOOK_KEYS {
        for cmd in hooks
            .and_then(|h| h.get(key))
            .map(commands)
            .unwrap_or_default()
        {
            pre_tool |= key == "pre_tool";
            loaded.profile.hooks.push(Hook {
                event: key.to_string(),
                action: HookAction::Command(cmd),
            });
        }
    }
    let approval = if !shell {
        Approval::Human
    } else if pre_tool {
        Approval::Reviewed
    } else {
        Approval::None
    };
    loaded.profile.can_run_shell = shell;
    loaded.profile.approval = approval;
    if approval == Approval::Reviewed {
        loaded
            .profile
            .assumptions
            .push(PRE_TOOL_ASSUMPTION.to_string());
    }

    // 3. shell_without_approval
    let mut f = SHELL_WITHOUT_APPROVAL.finding(ctx, None, "tools");
    if shell && approval == Approval::None {
        f = f.evidence("no approval prompt for tools (Jcode default)");
        loaded.findings.push(f.fail());
    } else {
        if approval == Approval::Reviewed {
            f = f.assume(PRE_TOOL_ASSUMPTION);
        }
        loaded.findings.push(f.pass());
    }

    // 4. gateway_exposed
    let gateway = sub("gateway");
    let mut f = GATEWAY_EXPOSED.finding(ctx, None, "gateway");
    let addr = gateway
        .and_then(|g| g.get("bind_addr"))
        .and_then(toml::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("0.0.0.0");
    loaded
        .findings
        .push(if flag(gateway, "enabled") && !is_loopback(addr) {
            f = f.evidence(&format!("gateway.bind_addr = {addr}"));
            f.fail()
        } else {
            f.pass()
        });

    // 5. remote_directives
    let mut f = REMOTE_DIRECTIVES.finding(ctx, None, "safety");
    let on: Vec<&str> = REMOTE_KEYS
        .into_iter()
        .filter(|k| flag(safety, k))
        .collect();
    for k in &on {
        f = f.evidence(&format!("safety.{k} = true"));
    }
    loaded
        .findings
        .push(if on.is_empty() { f.pass() } else { f.fail() });

    // 6. ambient_enabled
    let ambient = sub("ambient");
    let mut f = AMBIENT_ENABLED.finding(ctx, None, "ambient");
    loaded.findings.push(if flag(ambient, "enabled") {
        f = f.evidence("ambient.enabled = true");
        f.fail()
    } else {
        f.pass()
    });

    // 7. plaintext_secret: key names only, never the value.
    let mut f = PLAINTEXT_SECRET.finding(ctx, None, "safety");
    let set: Vec<&str> = SECRET_KEYS
        .into_iter()
        .filter(|k| {
            safety
                .and_then(|s| s.get(*k))
                .and_then(toml::Value::as_str)
                .is_some_and(|v| !v.is_empty())
        })
        .collect();
    for k in &set {
        f = f.evidence(&format!("safety.{k}"));
    }
    loaded
        .findings
        .push(if set.is_empty() { f.pass() } else { f.fail() });
    loaded
}
