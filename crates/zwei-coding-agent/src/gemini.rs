//! Gemini CLI config reader and Rules `allow_all_shell`,
//! `policy_allows_all`, `auto_edit`, `trusted_mcp`, `folder_trust_off`.
//!
//! Reads `.gemini/settings.json` (JSONC) and `.gemini/policies/*.toml`. Keys
//! are verified against https://geminicli.com/docs/reference/configuration/
//! and https://geminicli.com/docs/reference/policy-engine/ (see
//! `rules/coding-agents.toml`).

use serde_json::Value;
use zwei_core::{Category, Exposure, Severity};

use crate::home::Home;
use crate::inventory;
use crate::profile::{AgentProfile, Approval, Hook, HookAction, Loaded, McpServer, Sandbox};
use crate::ruledef::{Ctx, RuleDef};
use crate::tools::Tool;

const SETTINGS: &str = ".gemini/settings.json";
const POLICY_DIR: &str = ".gemini/policies";
const POLICY_SUFFIX: &str = ".toml";

pub const ALLOW_ALL_SHELL: RuleDef = RuleDef {
    id: "coding_agents.gemini.allow_all_shell",
    category: Category::Permissions,
    severity: Severity::High,
    exposure: Exposure::Content,
    cwe: &["CWE-250"],
    owasp: &[],
    title: (
        "Gemini CLI runs any shell command without asking",
        "Gemini CLI menjalankan perintah shell apa pun tanpa bertanya",
    ),
    description: (
        "Allowing run_shell_command without a command filter lets a prompt injection run any command as the user.",
        "Mengizinkan run_shell_command tanpa filter perintah membuat prompt injection dapat menjalankan perintah apa pun sebagai user.",
    ),
    remediation: (
        "Allow only specific commands, such as run_shell_command(git status), and enable the sandbox.",
        "Izinkan hanya perintah tertentu, misalnya run_shell_command(git status), dan aktifkan sandbox.",
    ),
};

pub const POLICY_ALLOWS_ALL: RuleDef = RuleDef {
    id: "coding_agents.gemini.policy_allows_all",
    category: Category::Permissions,
    severity: Severity::High,
    exposure: Exposure::Content,
    cwe: &["CWE-250"],
    owasp: &[],
    title: (
        "A Gemini CLI policy allows every tool or any shell command",
        "Policy Gemini CLI mengizinkan semua tool atau perintah shell apa pun",
    ),
    description: (
        "A policy rule with decision allow for all tools or run_shell_command, and no commandPrefix, commandRegex, or argsPattern, lets a prompt injection run any command.",
        "Aturan policy dengan decision allow untuk semua tool atau run_shell_command, tanpa commandPrefix, commandRegex, atau argsPattern, membuat prompt injection dapat menjalankan perintah apa pun.",
    ),
    remediation: (
        "Add a commandPrefix, commandRegex, or argsPattern, or use decision = \"ask_user\".",
        "Tambahkan commandPrefix, commandRegex, atau argsPattern, atau pakai decision = \"ask_user\".",
    ),
};

pub const AUTO_EDIT: RuleDef = RuleDef {
    id: "coding_agents.gemini.auto_edit",
    category: Category::Permissions,
    severity: Severity::Low,
    exposure: Exposure::Content,
    cwe: &["CWE-250"],
    owasp: &[],
    title: (
        "Gemini CLI applies file edits without asking",
        "Gemini CLI menerapkan perubahan file tanpa bertanya",
    ),
    description: (
        "With the auto_edit approval mode, a prompt injection can change any file in reach without a human seeing it first.",
        "Dengan mode persetujuan auto_edit, prompt injection dapat mengubah file apa pun yang terjangkau tanpa dilihat manusia lebih dulu.",
    ),
    remediation: (
        "Set general.defaultApprovalMode to \"default\".",
        "Setel general.defaultApprovalMode ke \"default\".",
    ),
};

pub const TRUSTED_MCP: RuleDef = RuleDef {
    id: "coding_agents.gemini.trusted_mcp",
    category: Category::Mcp,
    severity: Severity::Medium,
    exposure: Exposure::Content,
    cwe: &["CWE-250"],
    owasp: &[],
    title: (
        "Gemini CLI trusts an MCP server",
        "Gemini CLI memercayai server MCP",
    ),
    description: (
        "With trust: true, tool calls of that MCP server skip the confirmation, so a prompt injection can use them freely.",
        "Dengan trust: true, panggilan tool server MCP itu tidak meminta konfirmasi, sehingga prompt injection dapat memakainya dengan bebas.",
    ),
    remediation: (
        "Remove trust: true from the server.",
        "Hapus trust: true dari server.",
    ),
};

pub const FOLDER_TRUST_OFF: RuleDef = RuleDef {
    id: "coding_agents.gemini.folder_trust_off",
    category: Category::Permissions,
    severity: Severity::Medium,
    exposure: Exposure::Content,
    cwe: &["CWE-829"],
    owasp: &[],
    title: (
        "Gemini CLI folder trust is off",
        "Folder trust Gemini CLI mati",
    ),
    description: (
        "Without folder trust, a cloned repository can bring its own settings, MCP servers, and hooks that Gemini CLI loads at once.",
        "Tanpa folder trust, repo hasil clone dapat membawa setting, server MCP, dan hook sendiri yang langsung dimuat Gemini CLI.",
    ),
    remediation: (
        "Set security.folderTrust.enabled to true.",
        "Setel security.folderTrust.enabled ke true.",
    ),
};

pub const RULES: &[RuleDef] = &[
    ALLOW_ALL_SHELL,
    POLICY_ALLOWS_ALL,
    AUTO_EDIT,
    TRUSTED_MCP,
    FOLDER_TRUST_OFF,
];

/// Read this Coding Agent's config into a profile and Findings.
pub fn load(home: &Home, ctx: &Ctx<'_>) -> Loaded {
    let mut findings = Vec::new();
    let mut profile = AgentProfile::new(Tool::Gemini);

    let settings = match home.read(SETTINGS) {
        Ok(None) => Some(Value::Null),
        Ok(Some(text)) => match crate::jsonc::parse(&text) {
            Ok(v) if v.is_object() => Some(v),
            _ => {
                findings.push(inventory::unreadable(
                    ctx,
                    Tool::Gemini,
                    SETTINGS,
                    "invalid JSON or not an object",
                ));
                None
            }
        },
        Err(e) => {
            findings.push(inventory::unreadable(
                ctx,
                Tool::Gemini,
                SETTINGS,
                &e.to_string(),
            ));
            None
        }
    };

    // Policy files: rules that allow everything.
    let mut policy_hits: Vec<String> = Vec::new();
    let mut policy_unreadable = false;
    for rel in home.list(POLICY_DIR, POLICY_SUFFIX) {
        match home.read(&rel) {
            Ok(None) => {}
            Ok(Some(text)) => match text.parse::<toml::Table>() {
                Ok(t) => {
                    if policy_allows_all(&t) {
                        policy_hits.push(rel);
                    }
                }
                Err(_) => {
                    policy_unreadable = true;
                    findings.push(inventory::unreadable(
                        ctx,
                        Tool::Gemini,
                        &rel,
                        "invalid TOML",
                    ));
                }
            },
            Err(e) => {
                policy_unreadable = true;
                findings.push(inventory::unreadable(
                    ctx,
                    Tool::Gemini,
                    &rel,
                    &e.to_string(),
                ));
            }
        }
    }
    let policy_finding = |severity| {
        let mut b = POLICY_ALLOWS_ALL.finding(ctx, Some(severity), "policies");
        for f in &policy_hits {
            b = b.evidence(f);
        }
        b.evidence("decision = allow for every tool or run_shell_command, with no filter")
            .fail()
    };

    let Some(s) = settings else {
        // Settings unknown, but a policy applies whatever they say.
        if !policy_hits.is_empty() {
            profile.approval = Approval::None;
            findings.push(policy_finding(Severity::High));
        }
        return Loaded { profile, findings };
    };

    let sandbox_on = matches!(path(&s, &["tools", "sandbox"]), Some(Value::Bool(true)))
        || matches!(path(&s, &["tools", "sandbox"]), Some(Value::String(x)) if !x.is_empty())
        || matches!(
            path(&s, &["security", "toolSandboxing"]),
            Some(Value::Bool(true))
        );
    profile.sandbox = if sandbox_on {
        Sandbox::On
    } else {
        Sandbox::Off
    };
    profile.mcp = mcp_servers(&s);
    profile.hooks = hooks(&s);

    let allow_shell = path(&s, &["tools", "allowed"])
        .and_then(|v| v.as_array())
        .is_some_and(|a| a.iter().any(|x| x.as_str() == Some("run_shell_command")));
    let sev = if sandbox_on {
        Severity::Medium
    } else {
        Severity::High
    };
    profile.approval = if allow_shell || !policy_hits.is_empty() {
        Approval::None
    } else if policy_unreadable {
        Approval::Unknown
    } else {
        Approval::Human
    };

    findings.push(if allow_shell {
        ALLOW_ALL_SHELL
            .finding(ctx, Some(sev), "tools.allowed")
            .evidence(SETTINGS)
            .evidence("tools.allowed contains run_shell_command")
            .fail()
    } else {
        ALLOW_ALL_SHELL
            .finding(ctx, None, "tools.allowed")
            .evidence(SETTINGS)
            .pass()
    });

    if !policy_hits.is_empty() {
        findings.push(policy_finding(sev));
    } else if !policy_unreadable {
        findings.push(
            POLICY_ALLOWS_ALL
                .finding(ctx, None, "policies")
                .evidence(POLICY_DIR)
                .pass(),
        );
    }

    let auto_edit =
        path(&s, &["general", "defaultApprovalMode"]).and_then(|v| v.as_str()) == Some("auto_edit");
    findings.push(if auto_edit {
        AUTO_EDIT
            .finding(ctx, None, "general.defaultApprovalMode")
            .evidence(SETTINGS)
            .evidence("general.defaultApprovalMode = auto_edit")
            .fail()
    } else {
        AUTO_EDIT
            .finding(ctx, None, "general.defaultApprovalMode")
            .evidence(SETTINGS)
            .pass()
    });

    let trusted: Vec<&String> = s
        .get("mcpServers")
        .and_then(|v| v.as_object())
        .map(|m| {
            m.iter()
                .filter(|(_, v)| v.get("trust").and_then(|t| t.as_bool()) == Some(true))
                .map(|(k, _)| k)
                .collect()
        })
        .unwrap_or_default();
    findings.push(if trusted.is_empty() {
        TRUSTED_MCP
            .finding(ctx, None, "mcpServers")
            .evidence(SETTINGS)
            .pass()
    } else {
        let mut b = TRUSTED_MCP
            .finding(ctx, None, "mcpServers")
            .evidence(SETTINGS);
        for name in trusted {
            b = b.evidence(&format!("mcpServers.{name}.trust = true"));
        }
        b.fail()
    });

    let folder_off = matches!(
        path(&s, &["security", "folderTrust", "enabled"]),
        Some(Value::Bool(false))
    );
    findings.push(if folder_off {
        FOLDER_TRUST_OFF
            .finding(ctx, None, "security.folderTrust.enabled")
            .evidence(SETTINGS)
            .evidence("security.folderTrust.enabled = false")
            .fail()
    } else {
        FOLDER_TRUST_OFF
            .finding(ctx, None, "security.folderTrust.enabled")
            .evidence(SETTINGS)
            .pass()
    });

    Loaded { profile, findings }
}

fn path<'a>(v: &'a Value, keys: &[&str]) -> Option<&'a Value> {
    keys.iter().try_fold(v, |cur, k| cur.get(*k))
}

/// A `[[rule]]` with `decision = "allow"`, `toolName` holding `*` or
/// `run_shell_command`, and none of the filters.
fn policy_allows_all(t: &toml::Table) -> bool {
    let Some(rules) = t.get("rule").and_then(|v| v.as_array()) else {
        return false;
    };
    rules.iter().filter_map(|r| r.as_table()).any(|r| {
        r.get("decision").and_then(|d| d.as_str()) == Some("allow")
            && match r.get("toolName") {
                Some(toml::Value::String(n)) => broad(n),
                Some(toml::Value::Array(a)) => a.iter().filter_map(|x| x.as_str()).any(broad),
                _ => false,
            }
            && ![
                "commandPrefix",
                "commandRegex",
                "argsPattern",
                "mcpName",
                "subagent",
                "toolAnnotations",
            ]
            .iter()
            .any(|k| r.contains_key(*k))
    })
}

fn broad(name: &str) -> bool {
    name == "*" || name == "run_shell_command"
}

fn string_pairs(v: Option<&Value>) -> Vec<(String, String)> {
    v.and_then(|v| v.as_object())
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect()
        })
        .unwrap_or_default()
}

fn mcp_servers(s: &Value) -> Vec<McpServer> {
    let Some(servers) = s.get("mcpServers").and_then(|v| v.as_object()) else {
        return Vec::new();
    };
    servers
        .iter()
        .filter(|(_, v)| v.is_object())
        .map(|(name, v)| McpServer {
            name: name.clone(),
            command: v
                .get("command")
                .and_then(|c| c.as_str())
                .map(str::to_string),
            args: v
                .get("args")
                .and_then(|a| a.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default(),
            env: string_pairs(v.get("env")),
            url: v
                .get("url")
                .or_else(|| v.get("httpUrl"))
                .and_then(|c| c.as_str())
                .map(str::to_string),
            headers: string_pairs(v.get("headers")),
            has_auth_key: v.get("oauth").is_some() || v.get("authProviderType").is_some(),
        })
        .collect()
}

/// `hooks.<Event>[].hooks[]` with `type = "command"`; none when
/// `hooksConfig.enabled = false`.
fn hooks(s: &Value) -> Vec<Hook> {
    let mut out = Vec::new();
    if matches!(
        path(s, &["hooksConfig", "enabled"]),
        Some(Value::Bool(false))
    ) {
        return out;
    }
    let Some(events) = s.get("hooks").and_then(|v| v.as_object()) else {
        return out;
    };
    for (event, groups) in events {
        let Some(groups) = groups.as_array() else {
            continue;
        };
        for g in groups {
            let Some(list) = g.get("hooks").and_then(|v| v.as_array()) else {
                continue;
            };
            for h in list {
                if h.get("type").and_then(|v| v.as_str()) == Some("command")
                    && let Some(cmd) = h.get("command").and_then(|v| v.as_str())
                {
                    out.push(Hook {
                        event: event.clone(),
                        action: HookAction::Command(cmd.to_string()),
                    });
                }
            }
        }
    }
    out
}
