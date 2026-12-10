//! Cross-tool MCP checks, over the `AgentProfile` each Tool module fills.
//!
//! One Finding per server and Rule, keyed `<tool>:<server name>`. Env values,
//! header values, URLs (path, query, userinfo), and args never go into
//! evidence: they can hold secrets. No `regex`: plain string checks.

use zwei_core::{Category, Exposure, Finding, Severity};

use crate::home::Home;
use crate::profile::{AgentProfile, McpServer};
use crate::ruledef::{Ctx, RuleDef};

pub const INVENTORY: RuleDef = RuleDef {
    id: "coding_agents.mcp.inventory",
    category: Category::Mcp,
    severity: Severity::Info,
    exposure: Exposure::Content,
    cwe: &["CWE-1188"],
    owasp: &[],
    title: (
        "Coding Agent has MCP servers configured",
        "Coding Agent memiliki server MCP",
    ),
    description: (
        "Each MCP server adds tools and data a prompt injection can reach. Only the server names are listed.",
        "Setiap server MCP menambah tool dan data yang dapat dijangkau prompt injection. Yang didaftar hanya nama server.",
    ),
    remediation: (
        "Keep only the servers you use.",
        "Pertahankan hanya server yang dipakai.",
    ),
};

pub const UNPINNED_PACKAGE: RuleDef = RuleDef {
    id: "coding_agents.mcp.unpinned_package",
    category: Category::Mcp,
    severity: Severity::Medium,
    exposure: Exposure::Content,
    cwe: &["CWE-829"],
    owasp: &[],
    title: (
        "MCP server runs a package without a pinned version",
        "Server MCP menjalankan paket tanpa versi yang dipatok",
    ),
    description: (
        "The server is fetched and run from a package registry at start-up, so a new or hijacked release runs on the next launch.",
        "Server diunduh dan dijalankan dari registry paket saat start, sehingga rilis baru atau yang dibajak berjalan pada peluncuran berikutnya.",
    ),
    remediation: (
        "Pin an exact version (pkg@1.2.3 or pkg==1.2.3), or install the server once and run it from a local path.",
        "Patok versi persis (pkg@1.2.3 atau pkg==1.2.3), atau pasang server sekali lalu jalankan dari path lokal.",
    ),
};

pub const PLAIN_HTTP: RuleDef = RuleDef {
    id: "coding_agents.mcp.plain_http",
    category: Category::Mcp,
    severity: Severity::High,
    exposure: Exposure::Content,
    cwe: &["CWE-319"],
    owasp: &[],
    title: (
        "MCP server is reached over plain HTTP",
        "Server MCP diakses lewat HTTP polos",
    ),
    description: (
        "Traffic to a non-loopback host is not encrypted, so anyone on the path can read it or change tool results.",
        "Lalu lintas ke host non-loopback tidak dienkripsi, sehingga pihak di jalur dapat membacanya atau mengubah hasil tool.",
    ),
    remediation: ("Use an https:// URL.", "Pakai URL https://."),
};

pub const REMOTE_WITHOUT_AUTH: RuleDef = RuleDef {
    id: "coding_agents.mcp.remote_without_auth",
    category: Category::Mcp,
    severity: Severity::Medium,
    exposure: Exposure::Content,
    cwe: &["CWE-306"],
    owasp: &[],
    title: (
        "Remote MCP server has no credentials in its config",
        "Server MCP jarak jauh tanpa kredensial di config",
    ),
    description: (
        "The config sends no header and sets no auth key. The server may be open to anyone, or it may use OAuth, which only shows at connection time.",
        "Config tidak mengirim header dan tidak memuat kunci auth. Server bisa terbuka untuk siapa saja, atau memakai OAuth yang baru terlihat saat koneksi.",
    ),
    remediation: (
        "Require authentication on the server and send it from an environment variable.",
        "Wajibkan autentikasi di server dan kirim dari variabel lingkungan.",
    ),
};

pub const WIDE_FILESYSTEM: RuleDef = RuleDef {
    id: "coding_agents.mcp.wide_filesystem",
    category: Category::Mcp,
    severity: Severity::High,
    exposure: Exposure::Content,
    cwe: &["CWE-732"],
    owasp: &[],
    title: (
        "MCP server is given the whole filesystem or home directory",
        "Server MCP diberi seluruh filesystem atau direktori home",
    ),
    description: (
        "A prompt injection can read keys, tokens, and history anywhere under that path.",
        "Prompt injection dapat membaca kunci, token, dan riwayat di mana pun di bawah path itu.",
    ),
    remediation: (
        "Give the server only the project directory it needs.",
        "Beri server hanya direktori proyek yang dibutuhkan.",
    ),
};

pub const PLAINTEXT_TOKEN: RuleDef = RuleDef {
    id: "coding_agents.mcp.plaintext_token",
    category: Category::Mcp,
    severity: Severity::High,
    exposure: Exposure::Local,
    cwe: &["CWE-312"],
    owasp: &[],
    title: (
        "MCP server config holds a secret in plain text",
        "Config server MCP menyimpan secret sebagai teks biasa",
    ),
    description: (
        "A token, key, or password is written into the config file. Only names and lengths are reported, never values.",
        "Token, kunci, atau password tertulis di file config. Yang dilaporkan hanya nama dan panjangnya, tidak pernah nilainya.",
    ),
    remediation: (
        "Move the value to an environment variable and refer to it by name; rotate the exposed secret.",
        "Pindahkan nilai ke variabel lingkungan dan rujuk lewat namanya; rotasi secret yang terpapar.",
    ),
};

pub const RULES: &[RuleDef] = &[
    INVENTORY,
    UNPINNED_PACKAGE,
    PLAIN_HTTP,
    REMOTE_WITHOUT_AUTH,
    WIDE_FILESYSTEM,
    PLAINTEXT_TOKEN,
];

pub fn check(profiles: &[AgentProfile], home: &Home, ctx: &Ctx<'_>) -> Vec<Finding> {
    let home_path = home.root().to_string_lossy().into_owned();
    let mut out = Vec::new();
    for p in profiles {
        if p.mcp.is_empty() {
            continue;
        }
        let tool = p.tool.id();
        let mut inv = INVENTORY.finding(ctx, None, tool);
        for s in &p.mcp {
            inv = inv.evidence(&s.name);
        }
        out.push(inv.info());

        for s in &p.mcp {
            let key = format!("{tool}:{}", s.name);
            if let Some(runner) = unpinned(s) {
                out.push(
                    UNPINNED_PACKAGE
                        .finding(ctx, None, &key)
                        .evidence(&format!("{}: {runner} without a pinned version", s.name))
                        .fail(),
                );
            }
            let url = s.url.as_deref().map(Url::parse);
            if let Some(u) = &url
                && !u.loopback()
            {
                if u.scheme == "http" {
                    out.push(
                        PLAIN_HTTP
                            .finding(ctx, None, &key)
                            .evidence(&format!("{}: http to host {}", s.name, u.host))
                            .fail(),
                    );
                } else if u.scheme == "https" && s.headers.is_empty() && !s.has_auth_key {
                    out.push(
                        REMOTE_WITHOUT_AUTH
                            .finding(ctx, None, &key)
                            .evidence(&format!("{}: https to host {}, no headers", s.name, u.host))
                            .assume("the server does not ask for OAuth")
                            .fail(),
                    );
                }
            }
            let wide: Vec<String> = s
                .args
                .iter()
                .enumerate()
                .filter_map(|(i, a)| {
                    wide_kind(a, &home_path)
                        .map(|k| format!("{}: argument {} gives access to {k}", s.name, i + 1))
                })
                .collect();
            if !wide.is_empty() {
                let mut b = WIDE_FILESYSTEM.finding(ctx, None, &key);
                for line in &wide {
                    b = b.evidence(line);
                }
                out.push(b.fail());
            }
            let tokens = plaintext(s, url.as_ref());
            if !tokens.is_empty() {
                let mut b = PLAINTEXT_TOKEN.finding(ctx, None, &key);
                for line in &tokens {
                    b = b.evidence(line);
                }
                out.push(b.fail());
            }
        }
    }
    out
}

// ---- URLs ----

/// The parts of a URL the Rules look at. Never printed whole.
pub struct Url<'a> {
    /// Lowercase scheme, empty when absent.
    pub scheme: String,
    /// Lowercase host without userinfo and port; IPv6 keeps its brackets.
    pub host: String,
    pub userinfo: Option<&'a str>,
    pub query: Option<&'a str>,
}

impl<'a> Url<'a> {
    pub fn parse(url: &'a str) -> Url<'a> {
        let url = url.trim();
        let (scheme, rest) = match url.split_once("://") {
            Some((s, r)) => (s.to_ascii_lowercase(), r),
            None => (String::new(), url),
        };
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..end];
        let tail = &rest[end..];
        let query = tail
            .find('?')
            .map(|i| &tail[i + 1..])
            .map(|q| q.split('#').next().unwrap_or(q));
        let (userinfo, hostport) = match authority.rfind('@') {
            Some(i) => (Some(&authority[..i]), &authority[i + 1..]),
            None => (None, authority),
        };
        let host = if hostport.starts_with('[') {
            match hostport.find(']') {
                Some(i) => &hostport[..=i],
                None => hostport,
            }
        } else {
            hostport.split(':').next().unwrap_or("")
        };
        Url {
            scheme,
            host: host.to_ascii_lowercase(),
            userinfo,
            query,
        }
    }

    /// `localhost`, `127.0.0.0/8`, or `[::1]`.
    pub fn loopback(&self) -> bool {
        is_loopback(&self.host)
    }
}

fn is_loopback(host: &str) -> bool {
    if host == "localhost" || host == "[::1]" {
        return true;
    }
    let parts: Vec<&str> = host.split('.').collect();
    parts.len() == 4
        && parts[0] == "127"
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 3 && p.parse::<u8>().is_ok())
}

// ---- unpinned_package ----

/// The runner's name when the server starts an unpinned package.
fn unpinned(s: &McpServer) -> Option<String> {
    let command = s.command.as_deref()?;
    let mut words: Vec<String> = vec![command.to_string()];
    words.extend(s.args.iter().cloned());
    // Unwrap `cmd /c ...` and `sh -c ...`: re-split the rest into words.
    let shell = base(&words[0]);
    if matches!(shell.as_str(), "cmd" | "sh" | "bash" | "zsh")
        && words
            .get(1)
            .is_some_and(|f| matches!(f.to_ascii_lowercase().as_str(), "/c" | "/k" | "-c"))
    {
        words = words[2..]
            .iter()
            .flat_map(|w| w.split_whitespace().map(str::to_string))
            .collect();
    }
    let runner = base(words.first()?);
    let rest = &words[1..];
    let (rest, from_flags): (&[String], &[&str]) = match runner.as_str() {
        "npx" | "bunx" | "pnpx" => (rest, &["-p", "--package"]),
        // `-p` is the Python version for uvx.
        "uvx" => (rest, &["--from"]),
        "pnpm" | "yarn" if rest.first().is_some_and(|a| a == "dlx") => {
            (&rest[1..], &["-p", "--package"])
        }
        _ => return None,
    };
    let package = package_of(rest, from_flags, runner == "uvx")?;
    (!is_pinned(&package)).then_some(runner)
}

fn base(s: &str) -> String {
    let name = s
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(s)
        .to_ascii_lowercase();
    for ext in [".cmd", ".exe", ".bat"] {
        if let Some(n) = name.strip_suffix(ext) {
            return n.to_string();
        }
    }
    name
}

fn package_of(args: &[String], flags: &[&str], uvx: bool) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        for f in flags {
            if a == *f {
                return args.get(i + 1).cloned();
            }
            if let Some(v) = a.strip_prefix(&format!("{f}=")) {
                return Some(v.to_string());
            }
        }
        if uvx && (a == "-p" || a == "--python") {
            i += 2;
            continue;
        }
        if !a.starts_with('-') {
            return Some(a.to_string());
        }
        i += 1;
    }
    None
}

fn is_pinned(spec: &str) -> bool {
    if spec.starts_with('.') || spec.starts_with('/') || spec.starts_with('~') {
        return true;
    }
    if let Some((_, v)) = spec.split_once("==") {
        return !v.is_empty() && !v.eq_ignore_ascii_case("latest");
    }
    // A scope's leading `@` is not a version separator.
    match spec.get(1..).and_then(|r| r.find('@')) {
        Some(i) => {
            let v = &spec[i + 2..];
            !v.is_empty() && !v.eq_ignore_ascii_case("latest")
        }
        None => false,
    }
}

// ---- wide_filesystem ----

fn wide_kind(arg: &str, home_path: &str) -> Option<&'static str> {
    if arg == "/" {
        return Some("the whole filesystem");
    }
    let trimmed = arg.trim_end_matches('/');
    let home = home_path.trim_end_matches('/');
    let is_home =
        matches!(arg, "~" | "~/" | "$HOME" | "${HOME}") || (!home.is_empty() && trimmed == home);
    is_home.then_some("the whole home directory")
}

// ---- plaintext_token ----

const SENSITIVE: [&str; 5] = ["TOKEN", "KEY", "SECRET", "PASSWORD", "AUTHORIZATION"];
const QUERY_KEYS: [&str; 5] = ["token", "key", "api_key", "apikey", "access_token"];

fn is_reference(value: &str) -> bool {
    value.contains("${") || value.contains("{env:") || value.starts_with('$')
}

fn plaintext(s: &McpServer, url: Option<&Url<'_>>) -> Vec<String> {
    let mut out = Vec::new();
    let pairs = s
        .env
        .iter()
        .map(|(k, v)| ("env", k, v))
        .chain(s.headers.iter().map(|(k, v)| ("header", k, v)));
    for (what, name, value) in pairs {
        let upper = name.to_ascii_uppercase();
        let len = value.chars().count();
        if SENSITIVE.iter().any(|w| upper.contains(w)) && len >= 8 && !is_reference(value) {
            out.push(format!("{}: {what} {name} ({len} chars)", s.name));
        }
    }
    if let Some(u) = url {
        if let Some(info) = u.userinfo
            && let Some((_, pass)) = info.split_once(':')
            && !pass.is_empty()
            && !is_reference(pass)
        {
            out.push(format!("{}: url userinfo", s.name));
        }
        if let Some(q) = u.query {
            for pair in q.split('&') {
                let Some((k, v)) = pair.split_once('=') else {
                    continue;
                };
                let k = k.to_ascii_lowercase();
                if QUERY_KEYS.contains(&k.as_str()) && !v.is_empty() && !is_reference(v) {
                    out.push(format!("{}: url query {k}", s.name));
                }
            }
        }
    }
    out
}
