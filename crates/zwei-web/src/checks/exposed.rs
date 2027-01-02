//! Files that must not be public. A path only counts when its content proves
//! it, and no content is kept: evidence holds the path, the status, the proof
//! by name, and at most 20 key names for `.env` and JSON files.

use std::collections::BTreeSet;

use zwei_core::text::escape_invisible;
use zwei_core::verify::to_hex;
use zwei_core::{Category, Exposure, Finding, Severity};

use crate::client::{Body, Client, RequestError};
use crate::files;
use crate::scan::{Ctx, Rule, RuleDef};

static GIT: RuleDef = RuleDef {
    id: "exposed.git",
    category: Category::ExposedFiles,
    severity: Severity::Critical,
    exposure: Exposure::Internet,
    cwe: &["CWE-527"],
    owasp: &["A05:2021"],
    title: ("Git metadata is public", "Metadata Git terbuka"),
    description: (
        "Anyone can read the Git files of the site, including branches and remote addresses.",
        "Siapa saja bisa membaca file Git situs, termasuk branch dan alamat remote.",
    ),
    remediation: (
        "Serve only built files and block hidden paths at the reverse proxy.",
        "Sajikan hanya file hasil build dan blokir path tersembunyi di reverse proxy.",
    ),
};

static SVN: RuleDef = RuleDef {
    id: "exposed.svn",
    category: Category::ExposedFiles,
    severity: Severity::High,
    exposure: Exposure::Internet,
    cwe: &["CWE-527"],
    owasp: &["A05:2021"],
    title: (
        "Subversion metadata is public",
        "Metadata Subversion terbuka",
    ),
    description: (
        "The Subversion bookkeeping of the site is readable from the internet.",
        "Buku catatan Subversion situs bisa dibaca dari internet.",
    ),
    remediation: (
        "Remove `.svn` folders from the published files or block them at the reverse proxy.",
        "Hapus folder `.svn` dari file yang disajikan atau blokir di reverse proxy.",
    ),
};

static ENV: RuleDef = RuleDef {
    id: "exposed.env",
    category: Category::ExposedFiles,
    severity: Severity::High,
    exposure: Exposure::Internet,
    cwe: &["CWE-538"],
    owasp: &["A01:2021"],
    title: ("Environment file is public", "File environment terbuka"),
    description: (
        "The `.env` file is readable and holds configuration values, often including secrets.",
        "File `.env` bisa dibaca dan berisi nilai konfigurasi, sering termasuk rahasia.",
    ),
    remediation: (
        "Remove the file from the web root and rotate every secret it held.",
        "Keluarkan file dari web root dan ganti semua rahasia yang ada di dalamnya.",
    ),
};

static CREDENTIALS_FILE: RuleDef = RuleDef {
    id: "exposed.credentials_file",
    category: Category::ExposedFiles,
    severity: Severity::Critical,
    exposure: Exposure::Internet,
    cwe: &["CWE-538"],
    owasp: &["A01:2021"],
    title: ("Credentials file is public", "File kredensial terbuka"),
    description: (
        "A file with cloud, registry, host or application credentials is readable from the site.",
        "File berisi kredensial cloud, registry, host, atau aplikasi bisa dibaca dari situs.",
    ),
    remediation: (
        "Remove the file from the web root and rotate the exposed credentials.",
        "Keluarkan file dari web root dan ganti kredensial yang terbuka.",
    ),
};

static BACKUP: RuleDef = RuleDef {
    id: "exposed.backup",
    category: Category::ExposedFiles,
    severity: Severity::High,
    exposure: Exposure::Internet,
    cwe: &["CWE-530"],
    owasp: &["A05:2021"],
    title: ("Backup archive is public", "Arsip cadangan terbuka"),
    description: (
        "A backup archive of the site is readable from the internet.",
        "Arsip cadangan situs bisa dibaca dari internet.",
    ),
    remediation: (
        "Remove the archive from the web root and store backups outside it.",
        "Keluarkan arsip dari web root dan simpan cadangan di luarnya.",
    ),
};

static DATABASE_DUMP: RuleDef = RuleDef {
    id: "exposed.database_dump",
    category: Category::ExposedFiles,
    severity: Severity::Critical,
    exposure: Exposure::Internet,
    cwe: &["CWE-530"],
    owasp: &["A01:2021"],
    title: ("Database dump is public", "Dump database terbuka"),
    description: (
        "A SQL dump of the database is readable from the internet.",
        "Dump SQL database bisa dibaca dari internet.",
    ),
    remediation: (
        "Remove the dump from the web root and rotate the credentials it contained.",
        "Keluarkan dump dari web root dan ganti kredensial yang ada di dalamnya.",
    ),
};

static HEAPDUMP: RuleDef = RuleDef {
    id: "exposed.heapdump",
    category: Category::ExposedFiles,
    severity: Severity::High,
    exposure: Exposure::Internet,
    cwe: &["CWE-215"],
    owasp: &["A05:2021"],
    title: ("Java heap dump is public", "Heap dump Java terbuka"),
    description: (
        "The Actuator heap dump exposes memory, including tokens and user data.",
        "Heap dump Actuator membuka isi memori, termasuk token dan data pengguna.",
    ),
    remediation: (
        "Remove the heap dump and restrict the Actuator endpoints to localhost or admin users.",
        "Hapus heap dump dan batasi endpoint Actuator ke localhost atau admin.",
    ),
};

static DEBUG_PAGE: RuleDef = RuleDef {
    id: "exposed.debug_page",
    category: Category::ExposedFiles,
    severity: Severity::High,
    exposure: Exposure::Internet,
    cwe: &["CWE-215"],
    owasp: &["A05:2021"],
    title: ("Debug page is public", "Halaman debug terbuka"),
    description: (
        "A diagnostic page reveals configuration, versions or server status to visitors.",
        "Halaman diagnostik menunjukkan konfigurasi, versi, atau status server ke pengunjung.",
    ),
    remediation: (
        "Disable the page in production or restrict it to localhost or admin users.",
        "Matikan halaman di produksi atau batasi ke localhost atau admin.",
    ),
};

static DS_STORE: RuleDef = RuleDef {
    id: "exposed.ds_store",
    category: Category::ExposedFiles,
    severity: Severity::Medium,
    exposure: Exposure::Internet,
    cwe: &["CWE-538"],
    owasp: &["A05:2021"],
    title: ("macOS metadata is public", "Metadata macOS terbuka"),
    description: (
        "A `.DS_Store` file reveals the names of files and folders in the site.",
        "File `.DS_Store` menunjukkan nama file dan folder di situs.",
    ),
    remediation: (
        "Do not publish `.DS_Store` files and block them at the reverse proxy.",
        "Jangan sajikan file `.DS_Store` dan blokir di reverse proxy.",
    ),
};

static CODING_AGENT_CONFIG: RuleDef = RuleDef {
    id: "exposed.coding_agent_config",
    category: Category::ExposedFiles,
    severity: Severity::High,
    exposure: Exposure::Internet,
    cwe: &["CWE-538"],
    owasp: &["A01:2021"],
    title: (
        "Coding Agent config is public",
        "Config Coding Agent terbuka",
    ),
    description: (
        "A Coding Agent configuration file is readable and may hold server settings or tokens.",
        "File konfigurasi Coding Agent bisa dibaca dan mungkin berisi setting server atau token.",
    ),
    remediation: (
        "Remove the file from the web root and rotate any token in its environment or headers.",
        "Keluarkan file dari web root dan ganti token di environment atau header-nya.",
    ),
};

pub fn rules() -> Vec<Rule> {
    vec![
        Rule {
            def: &GIT,
            run: git,
        },
        Rule {
            def: &SVN,
            run: svn,
        },
        Rule {
            def: &ENV,
            run: env,
        },
        Rule {
            def: &CREDENTIALS_FILE,
            run: credentials,
        },
        Rule {
            def: &BACKUP,
            run: backup,
        },
        Rule {
            def: &DATABASE_DUMP,
            run: database_dump,
        },
        Rule {
            def: &HEAPDUMP,
            run: heapdump,
        },
        Rule {
            def: &DEBUG_PAGE,
            run: debug_page,
        },
        Rule {
            def: &DS_STORE,
            run: ds_store,
        },
        Rule {
            def: &CODING_AGENT_CONFIG,
            run: coding_agent_config,
        },
    ]
}

fn git(ctx: &Ctx<'_>, client: &Client) -> Vec<Finding> {
    scan_paths(
        ctx,
        client,
        &GIT,
        &["/.git/HEAD", "/.git/config"],
        |path, _, body| git_hit(path, body),
    )
}

fn svn(ctx: &Ctx<'_>, client: &Client) -> Vec<Finding> {
    scan_paths(
        ctx,
        client,
        &SVN,
        &["/.svn/entries", "/.svn/wc.db"],
        |path, _, body| svn_hit(path, body),
    )
}

fn env(ctx: &Ctx<'_>, client: &Client) -> Vec<Finding> {
    scan_paths(
        ctx,
        client,
        &ENV,
        &[
            "/.env",
            "/.env.local",
            "/.env.production",
            "/.env.backup",
            "/.env.bak",
        ],
        |_, _, body| env_hit(body),
    )
}

fn credentials(ctx: &Ctx<'_>, client: &Client) -> Vec<Finding> {
    scan_paths(
        ctx,
        client,
        &CREDENTIALS_FILE,
        &[
            "/.aws/credentials",
            "/.npmrc",
            "/.htpasswd",
            "/id_rsa",
            "/wp-config.php.bak",
        ],
        |path, _, body| credentials_hit(path, body),
    )
}

fn backup(ctx: &Ctx<'_>, client: &Client) -> Vec<Finding> {
    scan_paths(
        ctx,
        client,
        &BACKUP,
        &["/backup.zip", "/site.zip", "/www.zip", "/backup.tar.gz"],
        |path, _, body| backup_hit(path, body),
    )
}

fn database_dump(ctx: &Ctx<'_>, client: &Client) -> Vec<Finding> {
    scan_paths(
        ctx,
        client,
        &DATABASE_DUMP,
        &["/db.sql", "/dump.sql", "/backup.sql", "/database.sql"],
        |_, _, body| dump_hit(body),
    )
}

fn heapdump(ctx: &Ctx<'_>, client: &Client) -> Vec<Finding> {
    scan_paths(ctx, client, &HEAPDUMP, &["/actuator"], |_, _, body| {
        heapdump_hit(body)
    })
}

fn debug_page(ctx: &Ctx<'_>, client: &Client) -> Vec<Finding> {
    scan_paths(
        ctx,
        client,
        &DEBUG_PAGE,
        &[
            "/actuator/env",
            "/phpinfo.php",
            "/info.php",
            "/server-status",
        ],
        |path, _, body| debug_hit(path, body),
    )
}

fn ds_store(ctx: &Ctx<'_>, client: &Client) -> Vec<Finding> {
    scan_paths(ctx, client, &DS_STORE, &["/.DS_Store"], |_, _, body| {
        ds_store_hit(body)
    })
}

fn coding_agent_config(ctx: &Ctx<'_>, client: &Client) -> Vec<Finding> {
    scan_paths(
        ctx,
        client,
        &CODING_AGENT_CONFIG,
        &["/.mcp.json", "/.cursor/mcp.json", "/.claude/settings.json"],
        |_, _, body| agent_config_hit(body),
    )
}

const START_LIMIT_SQL: usize = 64 * 1024;
const START_LIMIT_BINARY: usize = 1024;
const UNREADABLE_REASON: &str = "the answer is compressed and was not read";
const UNREADABLE_RANDOM_REASON: &str = "a random path answer is compressed and was not read";
const HEAPDUMP_ASSUMPTION: (&str, &str) = (
    "the heapdump link can be opened, because it was not tried",
    "tautan heapdump bisa dibuka, karena belum dicoba",
);

struct Hit {
    proof: &'static str,
    severity: Option<Severity>,
    service: Option<&'static str>,
    keys: Vec<String>,
    assumption: Option<(&'static str, &'static str)>,
}

impl Hit {
    fn new(proof: &'static str) -> Hit {
        Hit {
            proof,
            severity: None,
            service: None,
            keys: Vec::new(),
            assumption: None,
        }
    }

    fn severity(mut self, severity: Severity) -> Hit {
        self.severity = Some(severity);
        self
    }

    fn service(mut self, service: &'static str) -> Hit {
        self.service = Some(service);
        self
    }

    fn keys(mut self, keys: Vec<String>) -> Hit {
        self.keys = keys;
        self
    }

    fn assumption(mut self, assumption: (&'static str, &'static str)) -> Hit {
        self.assumption = Some(assumption);
        self
    }
}

fn scan_paths(
    ctx: &Ctx<'_>,
    client: &Client,
    def: &'static RuleDef,
    paths: &[&'static str],
    check: impl Fn(&str, u16, &Body) -> Option<Hit>,
) -> Vec<Finding> {
    let random = match (random_path(""), random_path(".zip")) {
        (Ok(first), Ok(second)) => [first, second],
        (Err(_), _) | (_, Err(_)) => {
            return vec![
                def.finding(ctx, client, None, "/")
                    .skipped("cannot make random paths"),
            ];
        }
    };
    let mut findings = Vec::new();
    let mut skipped = Vec::new();
    let mut unreadable: Option<(String, &'static str)> = None;
    let mut baselines: Vec<(Option<usize>, [Body; 2])> = Vec::new();
    let mut held = false;
    for &path in paths {
        let limit = start_limit(path);
        let answer = match limit {
            Some(limit) => client.get_start(path, limit),
            None => client.get(path),
        };
        match answer {
            Ok(answer) => {
                if answer.status != 200 {
                    continue;
                }
                if matches!(answer.body, Body::Unreadable) {
                    if unreadable.is_none() {
                        unreadable = Some((path.to_string(), UNREADABLE_REASON));
                    }
                    continue;
                }
                let Some(hit) = check(path, answer.status, &answer.body) else {
                    continue;
                };
                let baseline = match baselines.iter().find(|(cached, _)| *cached == limit) {
                    Some((_, bodies)) => Some(bodies.clone()),
                    None => match fetch_baseline(client, &random, limit) {
                        Baseline::Ready(bodies) => {
                            baselines.push((limit, bodies.clone()));
                            Some(bodies)
                        }
                        Baseline::Unreadable => {
                            if unreadable.is_none() {
                                unreadable = Some((path.to_string(), UNREADABLE_RANDOM_REASON));
                            }
                            None
                        }
                        Baseline::Error(random_path, error) => {
                            let stop = matches!(
                                error,
                                RequestError::Stopped(_) | RequestError::RequestCap
                            );
                            skipped.push(def.unanswered(ctx, client, &random_path, &error));
                            if stop {
                                held = true;
                            }
                            None
                        }
                    },
                };
                let Some(baseline) = baseline else {
                    if held {
                        break;
                    }
                    continue;
                };
                // A site that gives the same proof for a path that cannot exist
                // answers every path this way, also when it repeats the path.
                if baseline
                    .iter()
                    .any(|body| check(path, answer.status, body).is_some())
                {
                    continue;
                }
                let mut builder = def
                    .finding(ctx, client, hit.severity, path)
                    .evidence(&format!("path: {path}"))
                    .evidence(&format!("status: {}", answer.status))
                    .evidence(&format!("proof: {}", hit.proof));
                if let Some(service) = hit.service {
                    builder = builder.service(service);
                }
                if let Some(assumption) = hit.assumption {
                    builder = builder.assume(ctx.text(assumption));
                }
                if !hit.keys.is_empty() {
                    builder = builder.evidence(&format!("keys: {}", hit.keys.join(", ")));
                }
                findings.push(builder.fail());
            }
            Err(error) => {
                let stop = matches!(error, RequestError::Stopped(_) | RequestError::RequestCap);
                skipped.push(def.unanswered(ctx, client, path, &error));
                if stop {
                    break;
                }
            }
        }
    }
    if let Some((path, reason)) = unreadable {
        skipped.push(
            def.finding(ctx, client, None, &path)
                .skipped(&format!("{path}: {reason}")),
        );
    }
    if !findings.is_empty() {
        findings.extend(skipped);
        findings
    } else if !skipped.is_empty() {
        skipped
    } else {
        vec![def.finding(ctx, client, None, "/").pass()]
    }
}

fn start_limit(path: &str) -> Option<usize> {
    match path {
        "/db.sql" | "/dump.sql" | "/backup.sql" | "/database.sql" => Some(START_LIMIT_SQL),
        "/backup.zip" | "/site.zip" | "/www.zip" | "/backup.tar.gz" | "/.svn/wc.db"
        | "/.DS_Store" => Some(START_LIMIT_BINARY),
        _ => None,
    }
}

enum Baseline {
    Ready([Body; 2]),
    Unreadable,
    Error(String, RequestError),
}

fn fetch_baseline(client: &Client, random: &[String; 2], limit: Option<usize>) -> Baseline {
    let mut bodies = [Body::Unreadable, Body::Unreadable];
    for (index, path) in random.iter().enumerate() {
        let answer = match limit {
            Some(limit) => client.get_start(path, limit),
            None => client.get(path),
        };
        match answer {
            Ok(answer) => {
                if answer.status == 200 && matches!(answer.body, Body::Unreadable) {
                    return Baseline::Unreadable;
                }
                bodies[index] = answer.body;
            }
            Err(error) => return Baseline::Error(path.clone(), error),
        }
    }
    Baseline::Ready(bodies)
}

fn random_path(suffix: &str) -> std::io::Result<String> {
    let bytes = files::random::<8>()?;
    Ok(format!("/zwei-{}{suffix}", to_hex(&bytes)))
}

fn body_bytes(body: &Body) -> Option<&[u8]> {
    match body {
        Body::Read { bytes, .. } => Some(bytes),
        Body::Unreadable => None,
    }
}

fn git_hit(path: &str, body: &Body) -> Option<Hit> {
    let bytes = body_bytes(body)?;
    match path {
        "/.git/HEAD" => {
            let text = std::str::from_utf8(bytes).ok()?;
            let text = text.strip_prefix('\u{feff}').unwrap_or(text);
            let trimmed = text.trim();
            let hex = (trimmed.len() == 40 || trimmed.len() == 64)
                && trimmed.bytes().all(|b| b.is_ascii_hexdigit());
            (trimmed.starts_with("ref: refs/") || hex).then_some(Hit::new("git HEAD file"))
        }
        "/.git/config" => {
            let text = String::from_utf8_lossy(bytes);
            let text = text.strip_prefix('\u{feff}').unwrap_or(text.as_ref());
            text.lines()
                .any(|line| line.trim() == "[core]")
                .then_some(Hit::new("git config file"))
        }
        _ => None,
    }
}

fn svn_hit(path: &str, body: &Body) -> Option<Hit> {
    let bytes = body_bytes(body)?;
    match path {
        "/.svn/entries" => {
            let text = std::str::from_utf8(bytes).ok()?;
            let text = text.strip_prefix('\u{feff}').unwrap_or(text);
            let first = text.lines().next()?.trim_end_matches('\r').trim();
            let number = matches!(first.len(), 1 | 2) && first.bytes().all(|b| b.is_ascii_digit());
            number.then_some(Hit::new("svn entries file"))
        }
        "/.svn/wc.db" => bytes
            .starts_with(b"SQLite format 3")
            .then_some(Hit::new("svn sqlite database")),
        _ => None,
    }
}

fn env_hit(body: &Body) -> Option<Hit> {
    let bytes = body_bytes(body)?;
    let text = std::str::from_utf8(bytes).ok()?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let lower = text.to_ascii_lowercase();
    if lower.contains("<!doctype")
        || lower.contains("<html")
        || lower.contains("<body")
        || text.trim_start().starts_with('<')
    {
        return None;
    }

    let mut proof_found = false;
    let mut lines = Vec::new();
    let mut keys = Vec::new();
    let mut seen = BTreeSet::new();
    let mut quoted: Option<char> = None;
    let mut key_block = false;
    for raw in text.lines() {
        let line = raw.trim_end_matches('\r').trim();
        if key_block {
            if line.contains("-----END") {
                key_block = false;
                if let Some(quote) = quoted
                    && closes_quoted_value(line, quote)
                {
                    quoted = None;
                }
            }
            continue;
        }
        if let Some(quote) = quoted {
            if closes_quoted_value(line, quote) {
                quoted = None;
            }
            continue;
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with("-----BEGIN") {
            key_block = !line.contains("-----END");
            continue;
        }
        let Some((key, value)) = parse_env_line(line) else {
            if !proof_found {
                return None;
            }
            continue;
        };
        proof_found = true;
        if key_name_allowed(&key) && !may_be_base64(&key, &value) && seen.insert(key.clone()) {
            keys.push(key.clone());
        }
        if let Some(quote) = value.chars().next().filter(|c| QUOTES.contains(c))
            && after_closing_quote(&value[1..], quote).is_none()
        {
            quoted = Some(quote);
        }
        if line.contains("-----BEGIN") && !line.contains("-----END") {
            key_block = true;
        }
        lines.push((key, value));
    }
    if !proof_found {
        return None;
    }

    let secret = lines.iter().any(|(key, value)| {
        let value = unquote(value);
        !value.is_empty() && (key_looks_secret(key) || url_has_password(value))
    });
    let mut hit = Hit::new("env file").keys(cap_keys(keys));
    if secret {
        hit = hit.severity(Severity::Critical);
    }
    if let Some(service) = env_service(&lines) {
        hit = hit.service(service);
    }
    Some(hit)
}

const QUOTES: [char; 3] = ['"', '\'', '`'];

fn closes_quoted_value(line: &str, quote: char) -> bool {
    after_closing_quote(line, quote).is_some_and(|rest| {
        let rest = rest.trim();
        rest.is_empty() || rest.starts_with('#')
    })
}

/// What follows the first `quote` that is not escaped.
fn after_closing_quote(line: &str, quote: char) -> Option<&str> {
    let mut escaped = false;
    for (index, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if quote == '"' && ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == quote {
            return Some(&line[index + ch.len_utf8()..]);
        }
    }
    None
}

/// The last line of a base64 value reads as a name with an empty value. Such a
/// name stays out of the evidence, because it may be part of a key.
fn may_be_base64(key: &str, value: &str) -> bool {
    let mixed_case = key.contains(|c: char| c.is_ascii_lowercase())
        && key.contains(|c: char| c.is_ascii_uppercase());
    value == "=" || (value.is_empty() && mixed_case)
}

fn parse_env_line(line: &str) -> Option<(String, String)> {
    let line = line.trim();
    let line = match line.strip_prefix("export") {
        Some(rest) if rest.starts_with([' ', '\t']) => rest.trim_start(),
        _ => line,
    };
    let (key, value) = line.split_once('=')?;
    let key = key.trim();
    let mut chars = key.chars();
    let first = chars.next()?;
    if !(first.is_ascii_alphabetic() || first == '_') {
        return None;
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-') {
        return None;
    }
    Some((key.to_string(), value.trim().to_string()))
}

fn unquote(value: &str) -> &str {
    let value = value.trim();
    for quote in QUOTES {
        if value.len() >= 2 && value.starts_with(quote) && value.ends_with(quote) {
            return &value[1..value.len() - 1];
        }
    }
    value
}

fn key_name_allowed(key: &str) -> bool {
    key.chars().count() <= 64
}

fn key_looks_secret(key: &str) -> bool {
    looks_secret(key, false)
}

fn json_key_looks_secret(key: &str, header: bool) -> bool {
    looks_secret(key, header)
}

fn looks_secret(key: &str, header_authorization: bool) -> bool {
    let key = key.to_ascii_uppercase();
    if key.contains("PUBLIC") || key.contains("PUBLISHABLE") {
        return false;
    }
    let key = key.replace('-', "_");
    const PARTS: &[&str] = &[
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "PWD",
        "TOKEN",
        "API_KEY",
        "APIKEY",
        "ACCESS_KEY",
        "PRIVATE_KEY",
        "CREDENTIAL",
    ];
    PARTS.iter().any(|part| key.contains(part))
        || (header_authorization && key.contains("AUTHORIZATION"))
        || key.split('_').any(|part| part == "AUTH" || part == "PASS")
        || key == "KEY"
        || key.ends_with("_KEY")
}

fn url_has_password(value: &str) -> bool {
    let Some((_, rest)) = value.split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let Some((userinfo, _)) = authority.rsplit_once('@') else {
        return false;
    };
    let Some((_, password)) = userinfo.split_once(':') else {
        return false;
    };
    !password.is_empty()
}

fn env_service(lines: &[(String, String)]) -> Option<&'static str> {
    for (key, value) in lines {
        if key.to_ascii_uppercase().ends_with("_URL")
            && let Some(service) = service_of_url(unquote(value))
        {
            return Some(service);
        }
    }
    for (key, _) in lines {
        if let Some(service) = service_of_prefix(key) {
            return Some(service);
        }
    }
    None
}

fn service_of_url(value: &str) -> Option<&'static str> {
    let (scheme, _) = value.split_once("://")?;
    match scheme.to_ascii_lowercase().as_str() {
        "postgres" | "postgresql" => Some("postgres"),
        "mysql" | "mariadb" => Some("mysql"),
        "mongodb" | "mongodb+srv" => Some("mongodb"),
        "redis" | "rediss" => Some("redis"),
        _ => None,
    }
}

fn service_of_prefix(key: &str) -> Option<&'static str> {
    let key = key.to_ascii_uppercase();
    if key.starts_with("POSTGRES_") {
        Some("postgres")
    } else if key.starts_with("MYSQL_") || key.starts_with("MARIADB_") {
        Some("mysql")
    } else if key.starts_with("MONGO_") || key.starts_with("MONGODB_") {
        Some("mongodb")
    } else if key.starts_with("REDIS_") {
        Some("redis")
    } else {
        None
    }
}

fn credentials_hit(path: &str, body: &Body) -> Option<Hit> {
    let bytes = body_bytes(body)?;
    if starts_with_html(bytes) {
        return None;
    }
    let text = String::from_utf8_lossy(bytes);
    match path {
        "/.aws/credentials" => text
            .to_ascii_lowercase()
            .contains("aws_access_key_id")
            .then_some(Hit::new("aws_access_key_id")),
        "/.npmrc" => npm_token(&text).then_some(Hit::new("_authToken")),
        "/.htpasswd" => htpasswd_proof(&text).then_some(Hit::new("htpasswd hash")),
        "/id_rsa" => private_key_header(&text).then_some(Hit::new("private key header")),
        "/wp-config.php.bak" => text
            .contains("DB_PASSWORD")
            .then_some(Hit::new("DB_PASSWORD")),
        _ => None,
    }
}

/// `_authToken=${NPM_TOKEN}` names an environment variable and holds no token.
fn npm_token(text: &str) -> bool {
    text.lines().any(|line| {
        let Some((name, value)) = line.split_once('=') else {
            return false;
        };
        let value = unquote(value);
        name.trim().to_ascii_lowercase().ends_with("_authtoken")
            && !value.is_empty()
            && !value.starts_with("${")
    })
}

fn htpasswd_proof(text: &str) -> bool {
    text.lines().any(|line| {
        let line = line.trim();
        let Some((name, hash)) = line.split_once(':') else {
            return false;
        };
        !name.is_empty()
            && (hash.starts_with("$apr1$") || hash.starts_with("$2y$") || hash.starts_with("{SHA}"))
    })
}

fn starts_with_html(bytes: &[u8]) -> bool {
    let bytes = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes);
    let start = bytes
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    let rest = &bytes[start..];
    let starts = |prefix: &[u8]| {
        rest.len() >= prefix.len() && rest[..prefix.len()].eq_ignore_ascii_case(prefix)
    };
    starts(b"<!doctype") || starts(b"<html")
}

fn private_key_header(text: &str) -> bool {
    text.lines().any(|line| {
        let line = line.trim_start();
        line.starts_with("-----BEGIN ")
            && (line.contains("PRIVATE KEY-----") || line.contains("PRIVATE KEY BLOCK-----"))
    })
}

fn backup_hit(path: &str, body: &Body) -> Option<Hit> {
    let bytes = body_bytes(body)?;
    match path {
        "/backup.zip" | "/site.zip" | "/www.zip" => bytes
            .starts_with(b"PK\x03\x04")
            .then_some(Hit::new("zip archive")),
        "/backup.tar.gz" => bytes
            .starts_with(&[0x1f, 0x8b])
            .then_some(Hit::new("gzip archive")),
        _ => None,
    }
}

fn dump_hit(body: &Body) -> Option<Hit> {
    let bytes = body_bytes(body)?;
    if starts_with_html(bytes) {
        return None;
    }
    let head = &bytes[..bytes.len().min(START_LIMIT_SQL)];
    let text = String::from_utf8_lossy(head).to_ascii_lowercase();
    if text.contains("create table") {
        Some(Hit::new("CREATE TABLE"))
    } else if text.contains("insert into") {
        Some(Hit::new("INSERT INTO"))
    } else if text.contains("mysql dump") || text.contains("mysqldump") {
        Some(Hit::new("mysqldump header"))
    } else if text.contains("postgresql database dump") || text.contains("pg_dump") {
        Some(Hit::new("pg_dump header"))
    } else {
        None
    }
}

fn heapdump_hit(body: &Body) -> Option<Hit> {
    let bytes = body_bytes(body)?;
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let links = value.get("_links")?.as_object()?;
    links.contains_key("heapdump").then_some(
        Hit::new("heapdump in the Actuator index")
            .severity(Severity::High)
            .assumption(HEAPDUMP_ASSUMPTION)
            .keys(cap_keys(json_keys(&value))),
    )
}

fn debug_hit(path: &str, body: &Body) -> Option<Hit> {
    let bytes = body_bytes(body)?;
    match path {
        "/actuator/env" => {
            let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
            let object = value.as_object()?;
            if !object.contains_key("propertySources") {
                return None;
            }
            Some(Hit::new("propertySources").keys(cap_keys(json_keys(&value))))
        }
        "/phpinfo.php" | "/info.php" => {
            let text = String::from_utf8_lossy(bytes);
            (text.contains("phpinfo()") && text.contains("PHP Version"))
                .then_some(Hit::new("phpinfo()").severity(Severity::Medium))
        }
        "/server-status" => {
            let text = String::from_utf8_lossy(bytes);
            text.contains("Apache Server Status for")
                .then_some(Hit::new("Apache Server Status for").severity(Severity::Medium))
        }
        _ => None,
    }
}

fn ds_store_hit(body: &Body) -> Option<Hit> {
    let bytes = body_bytes(body)?;
    bytes
        .starts_with(&[0x00, 0x00, 0x00, 0x01, 0x42, 0x75, 0x64, 0x31])
        .then_some(Hit::new("DS_Store header"))
}

fn agent_config_hit(body: &Body) -> Option<Hit> {
    let bytes = body_bytes(body)?;
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let object = value.as_object()?;
    let mut proof = None;
    for key in ["mcpServers", "permissions", "hooks", "env"] {
        if object.get(key).is_some_and(serde_json::Value::is_object) {
            proof = Some(key);
            break;
        }
    }
    let proof = proof?;
    let mut hit = Hit::new(proof).keys(cap_keys(json_keys(&value)));
    if env_or_headers_has_secret(&value) {
        hit = hit.severity(Severity::Critical);
    }
    Some(hit)
}

fn env_or_headers_has_secret(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Object(map) => {
            for (key, child) in map {
                if (key == "env" || key == "headers")
                    && let Some(entries) = child.as_object()
                    && entries.iter().any(|(name, value)| {
                        json_key_looks_secret(name, key == "headers") && value_has_text(value)
                    })
                {
                    return true;
                }
                if env_or_headers_has_secret(child) {
                    return true;
                }
            }
            false
        }
        serde_json::Value::Array(items) => items.iter().any(env_or_headers_has_secret),
        _ => false,
    }
}

fn value_has_text(value: &serde_json::Value) -> bool {
    matches!(value, serde_json::Value::String(text) if !text.trim().is_empty())
}

fn json_keys(value: &serde_json::Value) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut keys = Vec::new();
    collect_json_keys(value, &mut seen, &mut keys);
    keys
}

fn collect_json_keys(
    value: &serde_json::Value,
    seen: &mut BTreeSet<String>,
    keys: &mut Vec<String>,
) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, child) in map {
                if key_name_allowed(key) && seen.insert(key.clone()) {
                    keys.push(key.clone());
                }
                collect_json_keys(child, seen, keys);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                collect_json_keys(item, seen, keys);
            }
        }
        _ => {}
    }
}

fn cap_keys(keys: Vec<String>) -> Vec<String> {
    keys.into_iter()
        .filter(|key| key_name_allowed(key))
        .take(20)
        .map(|key| escape_invisible(&key))
        .collect()
}
