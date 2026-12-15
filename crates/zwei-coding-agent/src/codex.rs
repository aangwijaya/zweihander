//! Codex CLI config reader and Rules `no_sandbox`, `network_in_sandbox`,
//! `wide_writable_roots`.
//!
//! Reads `.codex/config.toml`, `.codex/*.config.toml` (profiles, each laid
//! over `config.toml`, as `--profile` does) and `.codex/hooks.json`. Keys are verified against
//! https://learn.chatgpt.com/docs/config-file/config-reference and
//! https://learn.chatgpt.com/codex/agent-approvals-security (see
//! `rules/coding-agents.toml`).

use zwei_core::{Category, Exposure, Finding, Severity, Status};

use crate::home::Home;
use crate::inventory;
use crate::profile::{AgentProfile, Approval, Hook, HookAction, Loaded, McpServer, Sandbox};
use crate::ruledef::{Ctx, RuleDef};
use crate::tools::Tool;

const CONFIG: &str = ".codex/config.toml";
const HOOKS_JSON: &str = ".codex/hooks.json";
const PROFILE_DIR: &str = ".codex";
const PROFILE_SUFFIX: &str = ".config.toml";

pub const NO_SANDBOX: RuleDef = RuleDef {
    id: "coding_agents.codex.no_sandbox",
    category: Category::Sandbox,
    severity: Severity::Medium,
    exposure: Exposure::Content,
    cwe: &["CWE-250"],
    owasp: &[],
    title: (
        "Codex CLI runs without a sandbox",
        "Codex CLI berjalan tanpa sandbox",
    ),
    description: (
        "With the sandbox off, a prompt injection can read and write any file the user can, and run any command. It is worse when no one approves commands.",
        "Dengan sandbox mati, prompt injection dapat membaca dan menulis file apa pun yang dapat diakses user, dan menjalankan perintah apa pun. Lebih parah kalau tidak ada yang menyetujui perintah.",
    ),
    remediation: (
        "Use sandbox_mode = \"workspace-write\" or \"read-only\", and keep approval_policy on request.",
        "Pakai sandbox_mode = \"workspace-write\" atau \"read-only\", dan biarkan approval_policy meminta persetujuan.",
    ),
};

pub const NETWORK_IN_SANDBOX: RuleDef = RuleDef {
    id: "coding_agents.codex.network_in_sandbox",
    category: Category::Sandbox,
    severity: Severity::Medium,
    exposure: Exposure::Content,
    cwe: &["CWE-284"],
    owasp: &[],
    title: (
        "Codex CLI sandbox allows network access",
        "Sandbox Codex CLI mengizinkan akses jaringan",
    ),
    description: (
        "With network access inside the sandbox, a prompt injection can send files it can read to any server.",
        "Dengan akses jaringan di dalam sandbox, prompt injection dapat mengirim file yang dapat dibacanya ke server mana pun.",
    ),
    remediation: (
        "Remove sandbox_workspace_write.network_access or set it to false.",
        "Hapus sandbox_workspace_write.network_access atau setel ke false.",
    ),
};

pub const WIDE_WRITABLE_ROOTS: RuleDef = RuleDef {
    id: "coding_agents.codex.wide_writable_roots",
    category: Category::Permissions,
    severity: Severity::Medium,
    exposure: Exposure::Content,
    cwe: &["CWE-732"],
    owasp: &[],
    title: (
        "Codex CLI can write to the whole home or filesystem",
        "Codex CLI dapat menulis ke seluruh home atau filesystem",
    ),
    description: (
        "A writable root of /, ~, or the home directory lets a prompt injection change shell startup files, SSH config, and other Coding Agent config.",
        "Writable root berupa /, ~, atau direktori home membuat prompt injection dapat mengubah file startup shell, config SSH, dan config Coding Agent lain.",
    ),
    remediation: (
        "List only the project directories in sandbox_workspace_write.writable_roots.",
        "Cantumkan hanya direktori proyek di sandbox_workspace_write.writable_roots.",
    ),
};

pub const RULES: &[RuleDef] = &[NO_SANDBOX, NETWORK_IN_SANDBOX, WIDE_WRITABLE_ROOTS];

/// What one config file (`config.toml` or a profile) says about the sandbox.
struct Eval {
    /// `None` for `config.toml`, the relative path of a profile otherwise.
    file: Option<String>,
    sandbox: Sandbox,
    /// Only fixed words, never a user value.
    sandbox_src: String,
    approval: Approval,
    approval_src: String,
    network: bool,
    wide_roots: Vec<String>,
}

impl Eval {
    /// Ranks files by how open they are. Unknown counts as almost as open as
    /// the worst value, as in the Lethal Trifecta; the known value wins a tie.
    fn openness(&self) -> u8 {
        let s = match self.sandbox {
            Sandbox::Off => 20,
            Sandbox::Unknown => 19,
            Sandbox::On => 0,
        };
        let a = match self.approval {
            Approval::None => 20,
            Approval::Unknown => 19,
            Approval::Reviewed => 10,
            Approval::Human => 0,
        };
        s + a
    }

    fn file_name(&self) -> &str {
        self.file.as_deref().unwrap_or(CONFIG)
    }
}

/// Read this Coding Agent's config into a profile and Findings.
pub fn load(home: &Home, ctx: &Ctx<'_>) -> Loaded {
    let mut findings = Vec::new();
    let mut profile = AgentProfile::new(Tool::Codex);

    let base = read_toml(home, CONFIG, ctx, &mut findings);
    let mut tables: Vec<(Option<String>, toml::Table)> = Vec::new();
    let mut any_unreadable = base.is_err();
    if let Ok(t) = base {
        tables.push((None, t.unwrap_or_default()));
    }
    for rel in home.list(PROFILE_DIR, PROFILE_SUFFIX) {
        match read_toml(home, &rel, ctx, &mut findings) {
            Ok(Some(t)) => tables.push((Some(rel), t)),
            Ok(None) => {}
            Err(()) => any_unreadable = true,
        }
    }

    // MCP servers and hooks: union over all files.
    // `features.hooks = false` in a profile only turns off what that profile
    // adds: without `--profile`, the hooks of `config.toml` still run.
    let mut hooks_off = false;
    for (file, t) in &tables {
        for s in mcp_servers(t) {
            if !profile.mcp.iter().any(|m| m.name == s.name) {
                profile.mcp.push(s);
            }
        }
        let off = t
            .get("features")
            .and_then(|f| f.get("hooks"))
            .and_then(|v| v.as_bool())
            == Some(false);
        if !off {
            profile.hooks.extend(toml_hooks(t));
        }
        hooks_off |= off && file.is_none();
        if let Some(cmd) = t.get("notify").and_then(|v| v.as_array()) {
            let words: Vec<&str> = cmd.iter().filter_map(|v| v.as_str()).collect();
            if !words.is_empty() {
                profile.hooks.push(Hook {
                    event: "notify".into(),
                    action: HookAction::Command(words.join(" ")),
                });
            }
        }
    }
    if !hooks_off {
        match home.read(HOOKS_JSON) {
            Ok(Some(text)) => match crate::jsonc::parse(&text) {
                Ok(v) => profile.hooks.extend(json_hooks(&v)),
                Err(_) => findings.push(inventory::unreadable(
                    ctx,
                    Tool::Codex,
                    HOOKS_JSON,
                    "invalid JSON",
                )),
            },
            Ok(None) => {}
            Err(e) => findings.push(inventory::unreadable(
                ctx,
                Tool::Codex,
                HOOKS_JSON,
                &e.to_string(),
            )),
        }
    }

    let home_path = home
        .root()
        .to_string_lossy()
        .trim_end_matches('/')
        .to_string();
    let base_table = tables
        .iter()
        .find(|(file, _)| file.is_none())
        .map(|(_, t)| t.clone())
        .unwrap_or_default();
    let evals: Vec<Eval> = tables
        .iter()
        .map(|(file, t)| match file {
            None => eval(None, t, &home_path),
            Some(_) => eval(file.clone(), &overlay(&base_table, t), &home_path),
        })
        .collect();

    // A file that could not be read may be more open than the ones that could.
    if !any_unreadable {
        let mut best = &evals[0];
        for e in &evals[1..] {
            if e.openness() > best.openness() {
                best = e;
            }
        }
        profile.sandbox = best.sandbox;
        profile.approval = best.approval;
        if let Some(f) = &best.file {
            profile
                .assumptions
                .push(format!("profile {f} is more open than {CONFIG}"));
        }
    }

    // Then a pass would claim too much; a fail in a readable file still counts.
    for f in [
        no_sandbox(&evals, ctx),
        network(&evals, ctx),
        wide_roots(&evals, ctx),
    ] {
        if !any_unreadable || f.status == Status::Fail {
            findings.push(f);
        }
    }
    Loaded { profile, findings }
}

/// `profile` laid over `base`: its keys win, and the keys of
/// `sandbox_workspace_write` are merged one by one. `sandbox_mode` and
/// `default_permissions` replace each other.
fn overlay(base: &toml::Table, profile: &toml::Table) -> toml::Table {
    let mut out = base.clone();
    for (key, value) in profile {
        match key.as_str() {
            "sandbox_mode" => drop(out.remove("default_permissions")),
            "default_permissions" => drop(out.remove("sandbox_mode")),
            _ => {}
        }
        match (out.get_mut(key), value) {
            (Some(toml::Value::Table(old)), toml::Value::Table(new))
                if key == "sandbox_workspace_write" =>
            {
                old.extend(new.clone());
            }
            _ => drop(out.insert(key.clone(), value.clone())),
        }
    }
    out
}

fn no_sandbox(evals: &[Eval], ctx: &Ctx<'_>) -> Finding {
    let sev = |e: &Eval| match e.approval {
        Approval::None => Severity::High,
        _ => Severity::Medium,
    };
    let mut pick: Option<&Eval> = None;
    for e in evals.iter().filter(|e| e.sandbox == Sandbox::Off) {
        if pick.is_none_or(|p| sev(e) > sev(p)) {
            pick = Some(e);
        }
    }
    match pick {
        Some(e) => NO_SANDBOX
            .finding(ctx, Some(sev(e)), "sandbox_mode")
            .evidence(e.file_name())
            .evidence(&e.sandbox_src)
            .evidence(&e.approval_src)
            .fail(),
        None => {
            let mut b = NO_SANDBOX
                .finding(ctx, None, "sandbox_mode")
                .evidence(CONFIG);
            if evals.iter().any(|e| e.sandbox == Sandbox::Unknown) {
                b = b.assume(
                    "default_permissions names a custom permission profile that is not evaluated",
                );
            }
            b.pass()
        }
    }
}

fn network(evals: &[Eval], ctx: &Ctx<'_>) -> Finding {
    match evals.iter().find(|e| e.network && e.sandbox == Sandbox::On) {
        Some(e) => NETWORK_IN_SANDBOX
            .finding(ctx, None, "sandbox_workspace_write.network_access")
            .evidence(e.file_name())
            .evidence("sandbox_workspace_write.network_access = true")
            .fail(),
        None => NETWORK_IN_SANDBOX
            .finding(ctx, None, "sandbox_workspace_write.network_access")
            .evidence(CONFIG)
            .pass(),
    }
}

fn wide_roots(evals: &[Eval], ctx: &Ctx<'_>) -> Finding {
    match evals.iter().find(|e| !e.wide_roots.is_empty()) {
        Some(e) => {
            let mut b = WIDE_WRITABLE_ROOTS
                .finding(ctx, None, "sandbox_workspace_write.writable_roots")
                .evidence(e.file_name());
            for r in &e.wide_roots {
                b = b.evidence(&format!(
                    "sandbox_workspace_write.writable_roots contains {r}"
                ));
            }
            b.fail()
        }
        None => WIDE_WRITABLE_ROOTS
            .finding(ctx, None, "sandbox_workspace_write.writable_roots")
            .evidence(CONFIG)
            .pass(),
    }
}

fn eval(file: Option<String>, t: &toml::Table, home_path: &str) -> Eval {
    let (sandbox, sandbox_src) = sandbox_of(t);
    let (approval, approval_src) = approval_of(t);
    let ws = t.get("sandbox_workspace_write").and_then(|v| v.as_table());
    let network = ws
        .and_then(|w| w.get("network_access"))
        .and_then(|v| v.as_bool())
        == Some(true);
    let wide_roots = ws
        .and_then(|w| w.get("writable_roots"))
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str())
                .filter(|r| is_wide(r, home_path))
                .map(|r| r.trim_end_matches('/').to_string())
                .map(|r| if r.is_empty() { "/".to_string() } else { r })
                .collect()
        })
        .unwrap_or_default();
    Eval {
        file,
        sandbox,
        sandbox_src,
        approval,
        approval_src,
        network,
        wide_roots,
    }
}

/// `default_permissions` wins over `sandbox_mode` when set.
fn sandbox_of(t: &toml::Table) -> (Sandbox, String) {
    if let Some(p) = t.get("default_permissions").and_then(|v| v.as_str()) {
        return match p {
            ":danger-full-access" => (
                Sandbox::Off,
                "default_permissions = :danger-full-access".into(),
            ),
            ":read-only" => (Sandbox::On, "default_permissions = :read-only".into()),
            ":workspace" => (Sandbox::On, "default_permissions = :workspace".into()),
            _ => (Sandbox::Unknown, "default_permissions = (custom)".into()),
        };
    }
    match t.get("sandbox_mode").and_then(|v| v.as_str()) {
        Some("danger-full-access") => (Sandbox::Off, "sandbox_mode = danger-full-access".into()),
        Some("read-only") => (Sandbox::On, "sandbox_mode = read-only".into()),
        Some("workspace-write") => (Sandbox::On, "sandbox_mode = workspace-write".into()),
        Some(_) => (Sandbox::Unknown, "sandbox_mode = (unrecognized)".into()),
        None => (Sandbox::On, "sandbox_mode not set (workspace-write)".into()),
    }
}

fn approval_of(t: &toml::Table) -> (Approval, String) {
    let (mut approval, src) = match t.get("approval_policy") {
        None => (Approval::Human, "approval_policy not set".to_string()),
        Some(toml::Value::String(s)) => match s.as_str() {
            "never" => (Approval::None, "approval_policy = never".into()),
            "on-request" | "untrusted" | "on-failure" => {
                (Approval::Human, format!("approval_policy = {s}"))
            }
            _ => (Approval::Unknown, "approval_policy = (unrecognized)".into()),
        },
        Some(toml::Value::Table(p)) => match p.get("granular").and_then(|g| g.as_table()) {
            Some(g) => match g.get("sandbox_approval").and_then(|v| v.as_bool()) {
                Some(true) => (
                    Approval::Human,
                    "approval_policy.granular.sandbox_approval = true".into(),
                ),
                _ => (
                    Approval::None,
                    "approval_policy.granular.sandbox_approval is not true".into(),
                ),
            },
            None => (Approval::Unknown, "approval_policy = (unrecognized)".into()),
        },
        Some(_) => (Approval::Unknown, "approval_policy = (unrecognized)".into()),
    };
    if approval == Approval::Human
        && t.get("approvals_reviewer").and_then(|v| v.as_str()) == Some("auto_review")
    {
        approval = Approval::Reviewed;
    }
    (approval, src)
}

fn is_wide(root: &str, home_path: &str) -> bool {
    let t = root.trim_end_matches('/');
    t.is_empty() || t == "~" || t == "$HOME" || (!home_path.is_empty() && t == home_path)
}

/// `Ok(None)`: file missing. `Err`: unreadable or invalid, with a skipped
/// Finding already pushed (reason never quotes the file).
fn read_toml(
    home: &Home,
    rel: &str,
    ctx: &Ctx<'_>,
    findings: &mut Vec<Finding>,
) -> Result<Option<toml::Table>, ()> {
    match home.read(rel) {
        Ok(None) => Ok(None),
        Ok(Some(text)) => match text.parse::<toml::Table>() {
            Ok(t) => Ok(Some(t)),
            Err(_) => {
                findings.push(inventory::unreadable(ctx, Tool::Codex, rel, "invalid TOML"));
                Err(())
            }
        },
        Err(e) => {
            findings.push(inventory::unreadable(ctx, Tool::Codex, rel, &e.to_string()));
            Err(())
        }
    }
}

fn mcp_servers(t: &toml::Table) -> Vec<McpServer> {
    let Some(servers) = t.get("mcp_servers").and_then(|v| v.as_table()) else {
        return Vec::new();
    };
    let strs = |v: Option<&toml::Value>| -> Vec<String> {
        v.and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|s| s.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    };
    let pairs = |v: Option<&toml::Value>| -> Vec<(String, String)> {
        v.and_then(|v| v.as_table())
            .map(|m| {
                m.iter()
                    .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                    .collect()
            })
            .unwrap_or_default()
    };
    servers
        .iter()
        .filter_map(|(name, v)| {
            let s = v.as_table()?;
            if s.get("enabled").and_then(|e| e.as_bool()) == Some(false) {
                return None;
            }
            Some(McpServer {
                name: name.clone(),
                command: s
                    .get("command")
                    .and_then(|c| c.as_str())
                    .map(str::to_string),
                args: strs(s.get("args")),
                env: pairs(s.get("env")),
                url: s.get("url").and_then(|c| c.as_str()).map(str::to_string),
                headers: pairs(s.get("http_headers")),
                has_auth_key: [
                    "bearer_token_env_var",
                    "env_http_headers",
                    "http_headers_helper",
                    "oauth",
                ]
                .iter()
                .any(|k| s.contains_key(*k)),
            })
        })
        .collect()
}

/// `[hooks]` table: `hooks.<Event>[].hooks[]` with `type = "command"`.
fn toml_hooks(t: &toml::Table) -> Vec<Hook> {
    let mut out = Vec::new();
    let Some(events) = t.get("hooks").and_then(|v| v.as_table()) else {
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

/// `hooks.json`: `{"hooks": {<Event>: [{"hooks": [...]}]}}`, or the events
/// at the top level.
fn json_hooks(v: &serde_json::Value) -> Vec<Hook> {
    let mut out = Vec::new();
    let events = v.get("hooks").unwrap_or(v);
    let Some(events) = events.as_object() else {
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
