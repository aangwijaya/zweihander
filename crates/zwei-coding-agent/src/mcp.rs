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
        let mut inv = INVENTORY.finding(ctx, None, tool).evidence(p.tool.name());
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
                        .evidence(p.tool.name())
                        .evidence(&format!("{}: {runner} without a pinned version", s.name))
                        .fail(),
                );
            }
            let url = s.url.as_deref().map(Url::parse);
            if let Some(u) = &url
                && !u.loopback()
            {
                if matches!(u.scheme.as_str(), "http" | "ws") {
                    out.push(
                        PLAIN_HTTP
                            .finding(ctx, None, &key)
                            .evidence(p.tool.name())
                            .evidence(&format!("{}: {} to host {}", s.name, u.scheme, u.host))
                            .fail(),
                    );
                } else if matches!(u.scheme.as_str(), "https" | "wss")
                    && s.headers.is_empty()
                    && !s.has_auth_key
                    && !u.has_credential()
                {
                    out.push(
                        REMOTE_WITHOUT_AUTH
                            .finding(ctx, None, &key)
                            .evidence(p.tool.name())
                            .evidence(&format!(
                                "{}: {} to host {}, no headers",
                                s.name, u.scheme, u.host
                            ))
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
                let mut b = WIDE_FILESYSTEM
                    .finding(ctx, None, &key)
                    .evidence(p.tool.name());
                for line in &wide {
                    b = b.evidence(line);
                }
                out.push(b.fail());
            }
            let tokens = plaintext(s, url.as_ref());
            if !tokens.is_empty() {
                let mut b = PLAINTEXT_TOKEN
                    .finding(ctx, None, &key)
                    .evidence(p.tool.name());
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
        // URL parsers in browsers and Node treat `\` like `/`.
        let end = rest.find(['/', '\\', '?', '#']).unwrap_or(rest.len());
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

    /// Keys of the query that name a credential, with their values.
    fn credential_query(&self) -> Vec<(String, &'a str)> {
        let pairs = self.query.unwrap_or("").split('&');
        pairs
            .filter_map(|p| p.split_once('='))
            .map(|(k, v)| (k.to_ascii_lowercase(), v))
            .filter(|(k, v)| QUERY_KEYS.contains(&k.as_str()) && !v.is_empty())
            .collect()
    }

    /// The password in the userinfo, if there is one.
    fn password(&self) -> Option<&'a str> {
        let (_, pass) = self.userinfo?.split_once(':')?;
        (!pass.is_empty()).then_some(pass)
    }

    fn has_credential(&self) -> bool {
        self.password().is_some() || !self.credential_query().is_empty()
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
    let sub = rest.first().map_or("", String::as_str);
    // Python runners: `-p` is the Python version, not the package.
    let (rest, from_flags, python): (&[String], &[&str], bool) = match (runner.as_str(), sub) {
        ("npx" | "bunx" | "pnpx", _) => (rest, &["-p", "--package"], false),
        ("pnpm" | "yarn", "dlx") | ("bun", "x") | ("npm", "exec" | "x") => {
            (&rest[1..], &["-p", "--package"], false)
        }
        ("uvx", _) => (rest, &["--from"], true),
        ("uv", "tool") if rest.get(1).is_some_and(|a| a == "run") => {
            (&rest[2..], &["--from"], true)
        }
        ("pipx", "run") => (&rest[1..], &["--spec"], true),
        _ => return None,
    };
    let package = package_of(rest, from_flags, python)?;
    (!is_pinned(&package, python)).then_some(runner)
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

fn package_of(args: &[String], flags: &[&str], python: bool) -> Option<String> {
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
        if python && (a == "-p" || a == "--python") {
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

/// A local path, an exact version, or a commit. A tag (`next`) or a range
/// (`^1.2`, `1.x`) still moves.
fn is_pinned(spec: &str, python: bool) -> bool {
    if spec.starts_with('.') || spec.starts_with('/') || spec.starts_with('~') {
        return true;
    }
    if let Some((_, v)) = spec.split_once("==") {
        return python && exact_version(v, 1);
    }
    let is_commit = |v: &str| v.len() == 40 && v.chars().all(|c| c.is_ascii_hexdigit());
    if spec.rsplit(['#', '@']).next().is_some_and(is_commit) {
        return true;
    }
    // A scope's leading `@` is not a version separator. npm reads `1` and
    // `1.2` as ranges.
    match spec.get(1..).and_then(|r| r.rfind('@')) {
        Some(i) => exact_version(&spec[i + 2..], if python { 1 } else { 3 }),
        None => false,
    }
}

/// At least `parts` dot-separated numbers, then an optional pre-release or
/// build suffix.
fn exact_version(v: &str, parts: usize) -> bool {
    let core = v.split(['-', '+']).next().unwrap_or(v);
    let numbers: Vec<&str> = core.split('.').collect();
    numbers.len() >= parts
        && numbers
            .iter()
            .all(|n| n.starts_with(|c: char| c.is_ascii_digit()) && !n.contains('*'))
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
    if is_home {
        return Some("the whole home directory");
    }
    let above_home = arg.starts_with('/') && home.starts_with(&format!("{trimmed}/"));
    above_home.then_some("a directory that contains home")
}

// ---- plaintext_token ----

const SENSITIVE: [&str; 5] = ["TOKEN", "KEY", "SECRET", "PASSWORD", "AUTHORIZATION"];
const QUERY_KEYS: [&str; 5] = ["token", "key", "api_key", "apikey", "access_token"];

/// Names that hold a place or a number, not a secret.
const NOT_SECRET: [&str; 6] = ["_PATH", "_FILE", "_DIR", "_URL", "_URI", "MAX_TOKENS"];

/// The value names a variable or file instead of holding the secret. The last
/// word decides, so `Bearer $TOKEN` counts and a password that merely starts
/// with `$` does not.
fn is_reference(value: &str) -> bool {
    if ["${", "{env:", "{file:"].iter().any(|m| value.contains(m)) {
        return true;
    }
    value
        .split_whitespace()
        .next_back()
        .and_then(|w| w.strip_prefix('$'))
        .is_some_and(|name| {
            name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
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
        let sensitive = SENSITIVE.iter().any(|w| upper.contains(w))
            && !NOT_SECRET.iter().any(|w| upper.ends_with(w));
        if sensitive && len >= 8 && !is_reference(value) {
            out.push(format!("{}: {what} {name} ({len} chars)", s.name));
        }
    }
    if let Some(u) = url {
        if u.password().is_some_and(|p| !is_reference(p)) {
            out.push(format!("{}: url userinfo", s.name));
        }
        for (k, v) in u.credential_query() {
            if !is_reference(v) {
                out.push(format!("{}: url query {k}", s.name));
            }
        }
    }
    out
}
