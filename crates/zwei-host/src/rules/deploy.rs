//! Group `deploy`: application secret file permissions.

use std::collections::BTreeSet;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use zwei_core::text::escape_invisible;
use zwei_core::{Category, Exposure, Finding, Severity};

use crate::ctx::{Ctx, ReadError, WalkEntry, WalkLimits};
use crate::engine::{Rule, RuleDef};
use crate::parse::accounts::{PasswdEntry, parse_passwd};

/// The Rules of this group.
pub fn rules() -> Vec<Rule> {
    vec![Rule {
        def: &ENV_READABLE,
        run: env_readable,
    }]
}

static ENV_READABLE: RuleDef = RuleDef {
    id: "deploy.env_readable",
    category: Category::Deploy,
    severity: Severity::High,
    exposure: Exposure::Local,
    cwe: &["CWE-732"],
    owasp: &[],
    title: (
        "Secret files are readable by other local users",
        "File secret bisa dibaca user lokal lain",
    ),
    description: (
        "Checks file metadata for .env* and secret-looking files under /var/www, /srv, /opt and service users' homes. A secret file readable by other lets any local user or compromised service read credentials and tokens. Only metadata is inspected; file contents are never read.",
        "Memeriksa metadata file `.env*` dan file yang tampak seperti secret di bawah /var/www, /srv, /opt, dan home user layanan. File secret yang bisa dibaca other membuat user lokal mana pun atau layanan yang dikompromikan bisa membaca kredensial dan token. Hanya metadata yang diperiksa; isi file tidak pernah dibaca.",
    ),
    remediation: (
        "Restrict the file to its owner or service group (`chmod 600 <file>` or `chmod 640 <file>`) and rotate any secret that may have been exposed.",
        "Batasi file ke pemiliknya atau grup layanan (`chmod 600 <file>` atau `chmod 640 <file>`) dan rotasi secret yang mungkin sudah terekspos.",
    ),
};

const APP_DIRS: [&str; 3] = ["/var/www", "/srv", "/opt"];
const WALK_KEY: &str = "/";
const MAX_ROOTS: usize = 64;
const DEFAULT_LIMITS: WalkLimits = WalkLimits {
    max_entries: 50_000,
    max_depth: 16,
};

const SYSTEM_HOME_PREFIXES: &[&str] = &[
    "/bin",
    "/sbin",
    "/usr",
    "/lib",
    "/lib32",
    "/lib64",
    "/libx32",
    "/dev",
    "/proc",
    "/sys",
    "/boot",
    "/etc",
    "/run",
    "/tmp",
    "/var/spool",
    "/var/cache",
    "/var/log",
    "/var/tmp",
    "/var/mail",
    "/var/backups",
    "/var/list",
    "/var/lock",
];

const SECRET_DOTFILES: &[&str] = &[
    ".npmrc",
    ".pypirc",
    ".netrc",
    ".git-credentials",
    ".pgpass",
    ".htpasswd",
    ".my.cnf",
    ".dockercfg",
];

const SECRET_EXTENSIONS: &[&str] = &[
    "key", "p12", "pfx", "jks", "keystore", "kdbx", "ppk", "tfvars",
];

const SECRET_SEGMENTS: &[&str] = &[
    "secret",
    "secrets",
    "credential",
    "credentials",
    "password",
    "passwd",
    "passphrase",
    "token",
    "tokens",
    "apikey",
    "htpasswd",
];

const SSH_PRIVATE_NAMES: &[&str] = &["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"];

/// Whether a file name looks like it can hold credentials or secrets.
pub fn is_secret_like_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    if lower.ends_with(".pub") || matches!(lower.as_str(), "authorized_keys" | "known_hosts") {
        return false;
    }
    if lower.starts_with(".env") || lower.ends_with(".env") {
        return true;
    }
    if SECRET_DOTFILES.contains(&lower.as_str()) {
        return true;
    }
    if SSH_PRIVATE_NAMES.iter().any(|key| {
        lower == *key
            || lower.strip_prefix(key).is_some_and(|rest| {
                rest.starts_with('.') || rest.starts_with('_') || rest.starts_with('-')
            })
    }) {
        return true;
    }
    if lower
        .rsplit_once('.')
        .is_some_and(|(_, ext)| SECRET_EXTENSIONS.contains(&ext))
    {
        return true;
    }
    // `.pem` holds public certificates as often as keys (`fullchain.pem`,
    // `cacert.pem`); only a name that says key counts (`privkey.pem`).
    if lower.ends_with(".pem") && (lower.contains("key") || lower.contains("priv")) {
        return true;
    }
    if lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|segment| !segment.is_empty() && SECRET_SEGMENTS.contains(&segment))
    {
        return true;
    }
    [
        "api_key",
        "api-key",
        "access_key",
        "access-key",
        "private_key",
        "private-key",
        "secret_key",
        "secret-key",
        "auth_token",
        "auth-token",
    ]
    .iter()
    .any(|pattern| lower.contains(pattern))
}

fn shell_is_non_login(shell: &str) -> bool {
    let base = shell.rsplit('/').next().unwrap_or("");
    matches!(
        base,
        "nologin" | "false" | "sync" | "shutdown" | "halt" | "noshell" | ""
    )
}

fn is_service_account(entry: &PasswdEntry) -> bool {
    if entry.uid == 0 || entry.name == "root" {
        return false;
    }
    entry.uid < 1000 || shell_is_non_login(&entry.shell)
}

fn usable_home(home: &str) -> Option<PathBuf> {
    let path = Path::new(home);
    if !path.is_absolute() || home.trim_end_matches('/').is_empty() {
        return None;
    }
    if matches!(home, "/root" | "/nonexistent" | "/dev/null" | "/dev") {
        return None;
    }
    if !path
        .components()
        .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
    {
        return None;
    }
    if SYSTEM_HOME_PREFIXES.iter().any(|prefix| {
        let prefix = Path::new(*prefix);
        path == prefix || path.starts_with(prefix)
    }) {
        return None;
    }
    Some(path.to_path_buf())
}

fn collect_roots(ctx: &Ctx<'_>) -> (Vec<PathBuf>, Vec<Finding>) {
    let mut roots: BTreeSet<PathBuf> = APP_DIRS.iter().map(PathBuf::from).collect();
    let mut incomplete = Vec::new();
    let mut homes_truncated = false;
    match ctx.read_text(Path::new("/etc/passwd")) {
        Ok(text) => {
            let mut service_homes = 0usize;
            for entry in parse_passwd(&text) {
                if !is_service_account(&entry) {
                    continue;
                }
                let Some(home) = usable_home(&entry.home) else {
                    continue;
                };
                if roots.contains(&home) {
                    continue;
                }
                if service_homes >= MAX_ROOTS - APP_DIRS.len() {
                    homes_truncated = true;
                    break;
                }
                if roots.insert(home) {
                    service_homes += 1;
                }
            }
        }
        Err(ReadError::NotFound) => {}
        Err(e) => incomplete.push(ENV_READABLE.unreadable(ctx, Path::new("/etc/passwd"), &e)),
    }
    if homes_truncated {
        incomplete.push(
            ENV_READABLE
                .finding(ctx, None, None, "/etc/passwd")
                .evidence("/etc/passwd: service user home limit reached")
                .skipped("too many service user homes"),
        );
    }
    let sorted: Vec<PathBuf> = roots.into_iter().collect();
    let mut final_roots = Vec::new();
    for path in sorted {
        if final_roots.iter().any(|root| path.starts_with(root)) {
            continue;
        }
        final_roots.push(path);
    }
    (final_roots, incomplete)
}

fn relative_depth(path: &Path, root: &Path) -> usize {
    path.strip_prefix(root)
        .map(|rel| rel.components().count())
        .unwrap_or(usize::MAX)
}

/// Installed dependencies ship their own test keys and CA bundles
/// (`node_modules/ws/test/fixtures/key.pem`, `certifi/cacert.pem`); they are
/// not the host's secrets.
const DEPENDENCY_DIRS: &[&str] = &[
    "node_modules",
    "site-packages",
    "dist-packages",
    "vendor",
    ".git",
    "__pycache__",
];

fn in_dependency_dir(path: &Path) -> bool {
    path.components().any(|c| match c {
        Component::Normal(n) => n.to_str().is_some_and(|n| DEPENDENCY_DIRS.contains(&n)),
        _ => false,
    })
}

fn check_entry(ctx: &Ctx<'_>, entry: &WalkEntry, out: &mut Vec<Finding>) {
    let meta = &entry.meta;
    if !meta.file_type().is_file() || in_dependency_dir(&entry.path) {
        return;
    }
    let Some(name) = entry.path.file_name().and_then(|n| n.to_str()) else {
        return;
    };
    if !is_secret_like_name(name) {
        return;
    }
    let mode = meta.mode() & 0o7777;
    if mode & 0o004 == 0 {
        return;
    }
    let key = entry.path.display().to_string();
    out.push(
        ENV_READABLE
            .finding(ctx, None, None, &key)
            .evidence(&format!(
                "{}: mode {mode:04o} is readable by other",
                escape_invisible(&key)
            ))
            .fail(),
    );
}

fn denied_finding(ctx: &Ctx<'_>, denied: &[PathBuf]) -> Finding {
    let first = &denied[0];
    let key = first.display().to_string();
    let mut b = ENV_READABLE.finding(ctx, None, None, &key);
    for path in denied {
        b = b.evidence(&format!(
            "{}: cannot list directory",
            escape_invisible(&path.display().to_string())
        ));
    }
    let shown = escape_invisible(&key);
    if ctx.is_root() {
        b.skipped(&format!("{shown}: permission denied"))
    } else {
        b.root()
            .skipped(&format!("needs root: cannot list {shown}"))
    }
}

fn env_readable(ctx: &Ctx<'_>) -> Vec<Finding> {
    env_readable_with_limits(ctx, DEFAULT_LIMITS)
}

/// Run `deploy.env_readable` with explicit walk limits shared across all roots.
pub fn env_readable_with_limits(ctx: &Ctx<'_>, limits: WalkLimits) -> Vec<Finding> {
    let (roots, mut incomplete) = collect_roots(ctx);
    let mut out = Vec::new();
    let mut remaining = limits.max_entries;
    let mut entries_checked = 0usize;

    for root in &roots {
        let walk = ctx.walk(
            root,
            &WalkLimits {
                max_entries: remaining,
                max_depth: limits.max_depth,
            },
        );
        entries_checked += walk.entries.len();
        remaining = remaining.saturating_sub(walk.entries.len());
        for entry in &walk.entries {
            check_entry(ctx, entry, &mut out);
        }
        if !walk.denied.is_empty() {
            incomplete.push(denied_finding(ctx, &walk.denied));
        }
        if walk.truncated {
            let key = root.display().to_string();
            incomplete.push(
                ENV_READABLE
                    .finding(ctx, None, None, &key)
                    .evidence(&format!(
                        "{}: walk stopped at entry cap",
                        escape_invisible(&key)
                    ))
                    .skipped("directory walk truncated at entry cap"),
            );
            break;
        }
        let depth_limited = walk
            .entries
            .iter()
            .filter(|entry| {
                entry.meta.file_type().is_dir()
                    && relative_depth(&entry.path, root) >= limits.max_depth
            })
            .count();
        if depth_limited > 0 {
            let key = root.display().to_string();
            incomplete.push(
                ENV_READABLE
                    .finding(ctx, None, None, &key)
                    .evidence(&format!(
                        "{}: {depth_limited} directories at depth limit {} were not walked",
                        escape_invisible(&key),
                        limits.max_depth
                    ))
                    .skipped("directory walk truncated at depth limit"),
            );
        }
    }

    if out.is_empty() {
        if !incomplete.is_empty() {
            return incomplete;
        }
        return vec![
            ENV_READABLE
                .finding(ctx, None, None, WALK_KEY)
                .evidence(&format!(
                    "no secret-looking files readable by other in the scanned application directories ({entries_checked} entries checked)"
                ))
                .pass(),
        ];
    }
    out.extend(incomplete);
    out
}
