//! OpenCode config reader: `.config/opencode/opencode.json` and `.jsonc`.
//!
//! Sources (OpenCode docs, `services/site/src/docs`): V1 `permission`
//! (`v1/content/permissions.mdx`), V2 `permissions` array
//! (`content/permissions.mdx`, `migrate-v1.mdx`). Hooks are plugins (code),
//! so `hooks` stays empty.

use serde_json::Value;
use zwei_core::{Category, Exposure, Severity};

use crate::home::Home;
use crate::inventory::unreadable;
use crate::jsonc;
use crate::profile::{Approval, Loaded, McpServer, Sandbox};
use crate::ruledef::{Ctx, RuleDef};
use crate::tools::Tool;

pub const SHELL_WITHOUT_APPROVAL: RuleDef = RuleDef {
    id: "coding_agents.opencode.shell_without_approval",
    category: Category::Sandbox,
    severity: Severity::High,
    exposure: Exposure::Content,
    cwe: &["CWE-250"],
    owasp: &[],
    title: (
        "OpenCode runs shell commands without approval",
        "OpenCode menjalankan perintah shell tanpa persetujuan",
    ),
    description: (
        "OpenCode allows shell commands without asking and has no built-in sandbox, so a prompt injection in content it reads can run commands as the user.",
        "OpenCode mengizinkan perintah shell tanpa bertanya dan tidak punya sandbox bawaan, sehingga prompt injection di konten yang dibacanya dapat menjalankan perintah sebagai user.",
    ),
    remediation: (
        "Set the shell permission to \"ask\" (or \"deny\"), or run OpenCode in a container or VM.",
        "Setel izin shell ke \"ask\" (atau \"deny\"), atau jalankan OpenCode di container atau VM.",
    ),
};

pub const EXTERNAL_DIRECTORY: RuleDef = RuleDef {
    id: "coding_agents.opencode.external_directory",
    category: Category::Permissions,
    severity: Severity::Medium,
    exposure: Exposure::Content,
    cwe: &["CWE-732"],
    owasp: &[],
    title: (
        "OpenCode may access files outside the project without asking",
        "OpenCode dapat mengakses file di luar proyek tanpa bertanya",
    ),
    description: (
        "The external_directory permission is allow, so OpenCode can read and write outside the project directory without approval.",
        "Izin external_directory bernilai allow, sehingga OpenCode dapat membaca dan menulis di luar direktori proyek tanpa persetujuan.",
    ),
    remediation: (
        "Set external_directory to \"ask\" or \"deny\".",
        "Setel external_directory ke \"ask\" atau \"deny\".",
    ),
};

pub const RULES: &[RuleDef] = &[SHELL_WITHOUT_APPROVAL, EXTERNAL_DIRECTORY];

const FILES: [&str; 2] = [
    ".config/opencode/opencode.json",
    ".config/opencode/opencode.jsonc",
];
const DEFAULT_SOURCE: &str = "permission not set (default: allow)";

/// Openness of a permission; `Deny < Ask < Allow`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Perm {
    Deny,
    Ask,
    Allow,
}

impl Perm {
    fn parse(s: &str) -> Perm {
        match s {
            "deny" => Perm::Deny,
            "ask" => Perm::Ask,
            _ => Perm::Allow,
        }
    }
}

struct Resolved {
    perm: Perm,
    source: String,
    order_assumed: bool,
}

struct FileResult {
    rel: String,
    shell: Resolved,
    agents: Vec<String>,
    external_allow: Option<String>,
    mcp: Vec<McpServer>,
}

fn string_perm(s: &str, source: String) -> Resolved {
    Resolved {
        perm: Perm::parse(s),
        source,
        order_assumed: false,
    }
}

/// V1 shell permission from the value of `permission` (`base` names it).
/// `None` when it does not decide about every shell command, so the caller's
/// default (or, for one agent, the global permission) applies.
fn resolve_v1(value: Option<&Value>, base: &str) -> Option<Resolved> {
    match value {
        Some(Value::String(s)) => Some(string_perm(s, format!("{base} = {s}"))),
        Some(Value::Object(o)) => {
            let bash = o.get("bash").and_then(|b| match b {
                Value::String(s) => Some(string_perm(s, format!("{base}.bash = {s}"))),
                Value::Object(p) => {
                    let s = p.get("*").and_then(Value::as_str)?;
                    let mut r = string_perm(s, format!("{base}.bash[*] = {s}"));
                    r.order_assumed = p
                        .iter()
                        .filter(|(k, _)| k.as_str() != "*")
                        .filter_map(|(_, v)| v.as_str())
                        .any(|v| Perm::parse(v) != r.perm);
                    Some(r)
                }
                _ => None,
            });
            let star = o
                .get("*")
                .and_then(Value::as_str)
                .map(|s| string_perm(s, format!("{base}[*] = {s}")));
            match (bash, star) {
                (Some(b), Some(s)) => {
                    let differ = b.perm != s.perm;
                    let mut pick = if s.perm > b.perm { s } else { b };
                    pick.order_assumed |= differ;
                    Some(pick)
                }
                (Some(r), None) | (None, Some(r)) => Some(r),
                (None, None) => None,
            }
        }
        _ => None,
    }
}

/// V2 permission from a `permissions` array: the last element with an
/// `action` in `actions` and `resource` `*` wins. `None` when there is none.
fn resolve_v2(arr: &[Value], actions: &[&str], base: &str, what: &str) -> Option<Resolved> {
    let mut r = None;
    for (i, el) in arr.iter().enumerate() {
        let action = el.get("action").and_then(Value::as_str);
        let resource = el.get("resource").and_then(Value::as_str);
        let effect = el.get("effect").and_then(Value::as_str);
        if let (Some(a), Some("*"), Some(e)) = (action, resource, effect)
            && actions.contains(&a)
        {
            r = Some(string_perm(e, format!("{base}[{i}] {what} effect = {e}")));
        }
    }
    r
}

fn is_allow(v: Option<&Value>) -> bool {
    v.and_then(Value::as_str) == Some("allow")
}

fn analyze(rel: &str, root: &Value) -> FileResult {
    let mut agents = Vec::new();
    let mut shell;
    let mut external_allow = None;
    if let Some(arr) = root.get("permissions").and_then(Value::as_array) {
        let global = |actions: &[&str], what: &str| {
            resolve_v2(arr, actions, "permissions", what).unwrap_or_else(|| {
                string_perm(
                    "allow",
                    format!("permissions has no {what} rule (default: allow)"),
                )
            })
        };
        shell = global(&["shell", "*"], "shell");
        let ext = global(&["external_directory", "*"], "external_directory");
        if ext.perm == Perm::Allow {
            external_allow = Some(ext.source);
        }
        if let Some(map) = root.get("agents").and_then(Value::as_object) {
            for (name, agent) in map {
                let Some(a) = agent.get("permissions").and_then(Value::as_array) else {
                    continue;
                };
                let base = format!("agents.{name}.permissions");
                if let Some(r) = resolve_v2(a, &["shell", "*"], &base, "shell")
                    && r.perm > shell.perm
                {
                    agents.push(name.clone());
                    shell = r;
                }
            }
        }
    } else {
        let perm = root.get("permission");
        shell = resolve_v1(perm, "permission")
            .unwrap_or_else(|| string_perm("allow", DEFAULT_SOURCE.to_string()));
        if root.pointer("/tools/bash") == Some(&Value::Bool(false)) {
            shell = string_perm("deny", "tools.bash = false".to_string());
        }
        match perm {
            Some(Value::String(s)) if s == "allow" => {
                external_allow = Some("permission = allow".to_string());
            }
            Some(Value::Object(o)) => match o.get("external_directory") {
                Some(Value::String(s)) if s == "allow" => {
                    external_allow = Some("permission.external_directory = allow".to_string());
                }
                Some(Value::Object(e)) if e.contains_key("*") => {
                    if is_allow(e.get("*")) {
                        external_allow =
                            Some("permission.external_directory[*] = allow".to_string());
                    }
                }
                // Not decided by its own key: `*` covers it too.
                None | Some(Value::Object(_)) if is_allow(o.get("*")) => {
                    external_allow = Some("permission[*] = allow".to_string());
                }
                _ => {}
            },
            _ => {}
        }
        if let Some(map) = root.get("agent").and_then(Value::as_object) {
            for (name, agent) in map {
                let Some(p) = agent.get("permission") else {
                    continue;
                };
                if let Some(r) = resolve_v1(Some(p), &format!("agent.{name}.permission"))
                    && r.perm > shell.perm
                {
                    agents.push(name.clone());
                    shell = r;
                }
            }
        }
    }
    FileResult {
        rel: rel.to_string(),
        shell,
        agents,
        external_allow,
        mcp: read_mcp(root),
    }
}

fn str_pairs(v: Option<&Value>) -> Vec<(String, String)> {
    v.and_then(Value::as_object)
        .map(|o| {
            o.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect()
        })
        .unwrap_or_default()
}

fn str_list(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn read_mcp(root: &Value) -> Vec<McpServer> {
    let Some(mcp) = root.get("mcp").and_then(Value::as_object) else {
        return Vec::new();
    };
    let (map, v2) = match mcp.get("servers").and_then(Value::as_object) {
        Some(s) => (s, true),
        None => (mcp, false),
    };
    let mut out = Vec::new();
    for (name, s) in map {
        let Some(o) = s.as_object() else { continue };
        let off = if v2 {
            o.get("disabled") == Some(&Value::Bool(true))
        } else {
            // Other objects under `mcp`, such as `timeout`, are not servers.
            o.get("enabled") == Some(&Value::Bool(false)) || !o.contains_key("type")
        };
        if off {
            continue;
        }
        let (command, args) = match o.get("command") {
            Some(Value::Array(_)) => {
                let mut it = str_list(o.get("command")).into_iter();
                (it.next(), it.collect())
            }
            Some(Value::String(c)) => (Some(c.clone()), str_list(o.get("args"))),
            _ => (None, Vec::new()),
        };
        out.push(McpServer {
            name: name.clone(),
            command,
            args,
            env: str_pairs(o.get("environment").or_else(|| o.get("env"))),
            url: o.get("url").and_then(Value::as_str).map(str::to_string),
            headers: str_pairs(o.get("headers")),
            has_auth_key: o.get("oauth").is_some_and(Value::is_object),
        });
    }
    out
}

/// Read this Coding Agent's config into a profile and Findings.
pub fn load(home: &Home, ctx: &Ctx<'_>) -> Loaded {
    let mut loaded = Loaded::empty(Tool::OpenCode);
    let mut results: Vec<FileResult> = Vec::new();
    let mut any_unreadable = false;
    for rel in FILES {
        match home.read(rel) {
            Ok(None) => {}
            Ok(Some(text)) => match jsonc::parse(&text) {
                Ok(v) if v.is_object() => results.push(analyze(rel, &v)),
                _ => {
                    any_unreadable = true;
                    loaded.findings.push(unreadable(
                        ctx,
                        Tool::OpenCode,
                        rel,
                        "invalid JSON or not an object",
                    ));
                }
            },
            Err(e) => {
                any_unreadable = true;
                loaded
                    .findings
                    .push(unreadable(ctx, Tool::OpenCode, rel, &e.to_string()));
            }
        }
    }
    loaded.profile.sandbox = Sandbox::Off;
    if results.is_empty() && any_unreadable {
        return loaded;
    }

    // The most open file wins.
    let mut assumptions: Vec<&str> = Vec::new();
    let mut evidence: Vec<String> = Vec::new();
    let perm;
    if results.is_empty() {
        perm = Perm::Allow;
        evidence.push(DEFAULT_SOURCE.to_string());
    } else {
        let best = results
            .iter()
            .reduce(|a, b| if b.shell.perm > a.shell.perm { b } else { a })
            .expect("results is not empty");
        perm = best.shell.perm;
        evidence.push(best.shell.source.clone());
        for name in &best.agents {
            evidence.push(format!("agent: {name}"));
        }
        evidence.push(format!("file: {}", best.rel));
        if results.iter().any(|r| r.shell.perm != perm) {
            assumptions.push("opencode.json and opencode.jsonc are merged in unknown order");
        }
        if best.shell.order_assumed {
            assumptions.push("rule order in opencode.json is not checked");
        }
    }
    let profile = &mut loaded.profile;
    profile.approval = match perm {
        Perm::Allow => Approval::None,
        _ => Approval::Human,
    };
    profile.can_run_shell = perm != Perm::Deny;
    // A file that could not be read may hold a more open permission.
    let unknown = any_unreadable.then_some("another OpenCode config file could not be read");
    if unknown.is_some() && perm != Perm::Allow {
        profile.approval = Approval::Unknown;
        profile.can_run_shell = true;
    }
    for r in &results {
        for s in &r.mcp {
            if !profile.mcp.iter().any(|m| m.name == s.name) {
                profile.mcp.push(s.clone());
            }
        }
    }

    let mut shell = SHELL_WITHOUT_APPROVAL.finding(ctx, None, "permission");
    for e in &evidence {
        shell = shell.evidence(e);
    }
    for a in &assumptions {
        shell = shell.assume(a);
        profile.assumptions.push((*a).to_string());
    }
    loaded.findings.push(match unknown {
        _ if perm == Perm::Allow => shell.fail(),
        Some(reason) => shell.skipped(reason),
        None => shell.pass(),
    });

    let ext = EXTERNAL_DIRECTORY.finding(ctx, None, "external_directory");
    let open = results.iter().find(|r| r.external_allow.is_some());
    loaded.findings.push(match open {
        Some(r) => ext
            .evidence(r.external_allow.as_deref().unwrap_or_default())
            .evidence(&format!("file: {}", r.rel))
            .fail(),
        None => match unknown {
            Some(reason) => ext.skipped(reason),
            None => ext.pass(),
        },
    });
    loaded
}
