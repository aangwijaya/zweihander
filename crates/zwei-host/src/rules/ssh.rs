//! Group `ssh`: sshd configuration Rules and host key inventory.

use std::collections::BTreeSet;
use std::path::Path;

use zwei_core::text::escape_invisible;
use zwei_core::{Area, Category, Exposure, Finding, FindingBuilder, Lang, Severity};

use crate::ctx::{Ctx, ReadError};
use crate::engine::{Rule, RuleDef};
use crate::parse::proc_net::{Protocol, parse_proc_net_table};
use crate::parse::sshd::{
    DEFAULT_SSHD_CONFIG, OpenSshVersion, SshdConfig, detect_openssh_version, parse_sshd_config,
};

/// Assumption attached when an `internet` Exposure depends on network edge
/// filtering that the Host Scanner cannot inspect.
pub const NO_CLOUD_FIREWALL_ASSUMPTION: &str = "no cloud firewall";
/// Assumption attached when an empty-password Exposure depends on whether
/// sshd listens on a non-loopback address.
pub const SSHD_LISTENS_NON_LOOPBACK_ASSUMPTION: &str = "sshd listens on a non-loopback address";
/// Assumption attached when an empty-password Exposure depends on whether
/// sshd allows empty passwords.
pub const SSHD_ALLOWS_EMPTY_PASSWORDS_ASSUMPTION: &str = "sshd allows empty passwords";
/// Assumption attached to `KexAlgorithms` when the OpenSSH version is unknown.
pub const UNKNOWN_VERSION_ASSUMPTION: &str = "OpenSSH version is unknown";
/// Assumption attached when an `Include` file could not be read, so a
/// built-in default may not be the effective value.
pub const SKIPPED_INCLUDE_ASSUMPTION: &str = "sshd_config Include could not be read completely";

const DEFAULT_HOST_KEYS: [&str; 3] = [
    "/etc/ssh/ssh_host_rsa_key",
    "/etc/ssh/ssh_host_ecdsa_key",
    "/etc/ssh/ssh_host_ed25519_key",
];

static SSH_CONFIG: RuleDef = RuleDef {
    id: "ssh.config",
    category: Category::Ssh,
    severity: Severity::Critical,
    exposure: Exposure::Internet,
    cwe: &["CWE-284"],
    owasp: &[],
    title: ("Insecure sshd configuration", "Konfigurasi sshd tidak aman"),
    description: (
        "Checks the security-relevant sshd_config keys: root login, password and empty-password authentication, user environment files, X11 forwarding, authentication attempts, and post-quantum hybrid key exchange. Each key becomes its own Finding.",
        "Memeriksa key sshd_config yang penting untuk keamanan: login root, autentikasi password dan password kosong, file environment user, forwarding X11, percobaan autentikasi, dan pertukaran kunci hybrid post-quantum. Setiap key menjadi Finding sendiri.",
    ),
    remediation: (
        "Upgrade OpenSSH to 10.0 or later so hybrid mlkem768x25519-sha256 key exchange is enabled by default, and set PermitRootLogin prohibit-password, PasswordAuthentication no, PermitEmptyPasswords no, PermitUserEnvironment no, X11Forwarding no and MaxAuthTries 4 or lower.",
        "Tingkatkan OpenSSH ke 10.0 atau lebih baru agar pertukaran kunci hybrid mlkem768x25519-sha256 aktif bawaan, lalu atur PermitRootLogin prohibit-password, PasswordAuthentication no, PermitEmptyPasswords no, PermitUserEnvironment no, X11Forwarding no, dan MaxAuthTries 4 atau lebih rendah.",
    ),
};

static HOST_KEYS: RuleDef = RuleDef {
    id: "ssh.host_keys",
    category: Category::Ssh,
    severity: Severity::Info,
    exposure: Exposure::Local,
    cwe: &["CWE-327"],
    owasp: &[],
    title: (
        "SSH host keys use classical algorithms",
        "Kunci host SSH memakai algoritma klasik",
    ),
    description: (
        "RSA and ECDSA SSH host keys are recorded for the post-quantum inventory. These public-key algorithms are not broken today, but they are not post-quantum and their signatures must be migrated when hybrid signature schemes are available.",
        "Kunci host SSH RSA dan ECDSA dicatat untuk inventaris post-quantum. Algoritma kunci publik ini belum patah saat ini, tetapi bukan post-quantum dan tanda tangannya harus dimigrasikan saat skema tanda tangan hybrid tersedia.",
    ),
    remediation: (
        "Upgrade OpenSSH to 10.0 or later so hybrid mlkem768x25519-sha256 key exchange is enabled by default, keep the hybrid key exchange enabled, and plan host key rotation to post-quantum signature algorithms when supported.",
        "Tingkatkan OpenSSH ke 10.0 atau lebih baru agar pertukaran kunci hybrid mlkem768x25519-sha256 aktif bawaan, pertahankan pertukaran kunci hybrid itu, dan rencanakan rotasi kunci host ke algoritma tanda tangan post-quantum saat didukung.",
    ),
};

struct KeySpec {
    name: &'static str,
    severity: Severity,
    exposure: Exposure,
    cwe: &'static str,
    title: (&'static str, &'static str),
    description: (&'static str, &'static str),
    remediation: (&'static str, &'static str),
    no_cloud_firewall: bool,
}

const KEYS: [KeySpec; 7] = [
    KeySpec {
        name: "PermitRootLogin",
        severity: Severity::High,
        exposure: Exposure::Internet,
        cwe: "CWE-284",
        title: ("SSH allows root login", "SSH mengizinkan login root"),
        description: (
            "PermitRootLogin yes allows direct root login over SSH; a guessed or leaked credential gives full root access.",
            "PermitRootLogin yes mengizinkan login root langsung lewat SSH; kredensial yang ditebak atau bocor memberi akses root penuh.",
        ),
        remediation: (
            "Set PermitRootLogin prohibit-password (or no) in /etc/ssh/sshd_config.",
            "Atur PermitRootLogin prohibit-password (atau no) di /etc/ssh/sshd_config.",
        ),
        no_cloud_firewall: true,
    },
    KeySpec {
        name: "PasswordAuthentication",
        severity: Severity::Medium,
        exposure: Exposure::Internet,
        cwe: "CWE-287",
        title: (
            "SSH permits password authentication",
            "SSH mengizinkan autentikasi password",
        ),
        description: (
            "PasswordAuthentication yes lets remote users log in with a password, which can be guessed or reused after a leak. Prefer key-based authentication.",
            "PasswordAuthentication yes membuat user remote bisa login dengan password, yang bisa ditebak atau dipakai ulang setelah bocor. Utamakan autentikasi berbasis kunci.",
        ),
        remediation: (
            "Set PasswordAuthentication no and use SSH keys or certificates.",
            "Atur PasswordAuthentication no dan pakai kunci atau sertifikat SSH.",
        ),
        no_cloud_firewall: true,
    },
    KeySpec {
        name: "PermitEmptyPasswords",
        severity: Severity::Critical,
        exposure: Exposure::Internet,
        cwe: "CWE-258",
        title: (
            "SSH permits empty passwords",
            "SSH mengizinkan password kosong",
        ),
        description: (
            "PermitEmptyPasswords yes lets accounts with an empty password log in over SSH without credentials.",
            "PermitEmptyPasswords yes membuat akun berpassword kosong bisa login lewat SSH tanpa kredensial.",
        ),
        remediation: (
            "Set PermitEmptyPasswords no and lock accounts with empty passwords.",
            "Atur PermitEmptyPasswords no dan kunci akun yang password-nya kosong.",
        ),
        no_cloud_firewall: true,
    },
    KeySpec {
        name: "PermitUserEnvironment",
        severity: Severity::Medium,
        exposure: Exposure::Local,
        cwe: "CWE-284",
        title: (
            "SSH reads user environment files",
            "SSH membaca file environment user",
        ),
        description: (
            "PermitUserEnvironment yes lets users set environment variables such as LD_PRELOAD through ~/.ssh/environment, which can affect login and session behavior.",
            "PermitUserEnvironment yes membuat user bisa mengatur variabel environment seperti LD_PRELOAD lewat ~/.ssh/environment, yang dapat memengaruhi perilaku login dan sesi.",
        ),
        remediation: (
            "Set PermitUserEnvironment no unless it is required and tightly controlled.",
            "Atur PermitUserEnvironment no kecuali memang dibutuhkan dan dikendalikan ketat.",
        ),
        no_cloud_firewall: false,
    },
    KeySpec {
        name: "X11Forwarding",
        severity: Severity::Low,
        exposure: Exposure::Local,
        cwe: "CWE-284",
        title: (
            "SSH X11 forwarding is enabled",
            "Forwarding X11 SSH diaktifkan",
        ),
        description: (
            "X11Forwarding yes exposes the X11 display to remote sessions and enlarges the attack surface; most servers do not need it.",
            "X11Forwarding yes memaparkan display X11 ke sesi remote dan memperbesar permukaan serangan; sebagian besar server tidak membutuhkannya.",
        ),
        remediation: (
            "Set X11Forwarding no unless X11 applications are genuinely needed.",
            "Atur X11Forwarding no kecuali aplikasi X11 benar-benar dibutuhkan.",
        ),
        no_cloud_firewall: false,
    },
    KeySpec {
        name: "MaxAuthTries",
        severity: Severity::Low,
        exposure: Exposure::Internet,
        cwe: "CWE-307",
        title: (
            "SSH allows too many authentication attempts",
            "SSH mengizinkan terlalu banyak percobaan autentikasi",
        ),
        description: (
            "MaxAuthTries above 4 gives an attacker more authentication attempts per connection; sshd's default is 6.",
            "MaxAuthTries di atas 4 memberi penyerang lebih banyak percobaan autentikasi per koneksi; bawaan sshd adalah 6.",
        ),
        remediation: (
            "Set MaxAuthTries 4 or lower and prefer key-based authentication.",
            "Atur MaxAuthTries 4 atau lebih rendah dan utamakan autentikasi berbasis kunci.",
        ),
        no_cloud_firewall: true,
    },
    KeySpec {
        name: "KexAlgorithms",
        severity: Severity::Low,
        exposure: Exposure::Network,
        cwe: "CWE-327",
        title: (
            "SSH key exchange lacks a post-quantum hybrid",
            "Pertukaran kunci SSH tanpa hybrid post-quantum",
        ),
        description: (
            "Key exchange without a post-quantum hybrid algorithm can be recorded now and decrypted later. OpenSSH 10.0 enables hybrid mlkem768x25519-sha256 by default; an old version, a replacing list, or a removal can turn post-quantum hybrid key exchange off. A NON-PQ key exchange is Low; RSA/ECDSA keys are Info.",
            "Pertukaran kunci tanpa algoritma hybrid post-quantum bisa direkam sekarang dan didekripsi nanti. OpenSSH 10.0 menyalakan hybrid mlkem768x25519-sha256 secara bawaan; versi lama, daftar pengganti, atau penghapusan dapat mematikan pertukaran kunci hybrid post-quantum. Key exchange NON-PQ bernilai Low; kunci RSA/ECDSA bernilai Info.",
        ),
        remediation: (
            "Upgrade OpenSSH to 10.0 or newer so hybrid mlkem768x25519-sha256 key exchange is enabled by default, and do not override KexAlgorithms to remove post-quantum hybrid algorithms.",
            "Tingkatkan OpenSSH ke 10.0 atau lebih baru agar pertukaran kunci hybrid mlkem768x25519-sha256 aktif bawaan, dan jangan menimpa KexAlgorithms untuk membuang algoritma hybrid post-quantum.",
        ),
        no_cloud_firewall: false,
    },
];

/// The Rules of this group.
pub fn rules() -> Vec<Rule> {
    vec![
        Rule {
            def: &SSH_CONFIG,
            run: ssh_config,
        },
        Rule {
            def: &HOST_KEYS,
            run: host_keys,
        },
    ]
}

fn pick(lang: Lang, text: (&'static str, &'static str)) -> &'static str {
    match lang {
        Lang::En => text.0,
        Lang::Id => text.1,
    }
}

fn config_builder(ctx: &Ctx<'_>, spec: &KeySpec, with_assumption: bool) -> FindingBuilder {
    let mut b = Finding::new(
        SSH_CONFIG.id,
        Area::Host,
        Category::Ssh,
        spec.severity,
        spec.exposure,
        pick(ctx.lang, spec.title),
    )
    .describe(pick(ctx.lang, spec.description))
    .fix(pick(ctx.lang, spec.remediation))
    .cwe(spec.cwe)
    .subject(None, spec.name);
    if with_assumption && spec.no_cloud_firewall {
        b = b.assume(NO_CLOUD_FIREWALL_ASSUMPTION);
    }
    b
}

fn default_value(key: &str) -> &'static str {
    match key {
        "PermitRootLogin" => "prohibit-password",
        "PasswordAuthentication" => "yes",
        "PermitEmptyPasswords" => "no",
        "PermitUserEnvironment" => "no",
        "X11Forwarding" => "no",
        "MaxAuthTries" => "6",
        "KexAlgorithms" => "OpenSSH default list",
        _ => "",
    }
}

fn ssh_config(ctx: &Ctx<'_>) -> Vec<Finding> {
    let config = match parse_sshd_config(ctx) {
        Ok(config) => config,
        Err(e) => {
            return KEYS
                .iter()
                .map(|spec| {
                    let b = config_builder(ctx, spec, false);
                    match &e {
                        ReadError::NeedsRoot => b
                            .root()
                            .skipped(&format!("needs root: cannot read {DEFAULT_SSHD_CONFIG}")),
                        other => b.skipped(&format!("{DEFAULT_SSHD_CONFIG}: {other}")),
                    }
                })
                .collect();
        }
    };
    let version = detect_openssh_version(ctx);
    KEYS.iter()
        .map(|spec| config_finding(ctx, spec, &config, version))
        .collect()
}

fn config_finding(
    ctx: &Ctx<'_>,
    spec: &KeySpec,
    config: &SshdConfig,
    version: Option<OpenSshVersion>,
) -> Finding {
    let mut b = config_builder(ctx, spec, true);
    let raw = if let Some(directive) = config.get(spec.name) {
        b = b.evidence(&format!(
            "{}:{}: {} {}",
            escape_invisible(&directive.path),
            directive.line,
            spec.name,
            escape_invisible(&directive.value)
        ));
        Some(directive.value.trim().to_string())
    } else {
        b = b.evidence(&format!(
            "{DEFAULT_SSHD_CONFIG}: {}: built-in default {}",
            spec.name,
            default_value(spec.name)
        ));
        None
    };

    let (pass, extra_evidence, assumption) = evaluate(spec, raw.as_deref(), version);
    for line in extra_evidence {
        b = b.evidence(&line);
    }
    b = add_skipped_includes(b, config);
    if let Some(assumption) = assumption {
        b = b.assume(assumption);
    }
    if pass { b.pass() } else { b.fail() }
}

fn add_skipped_includes(mut b: FindingBuilder, config: &SshdConfig) -> FindingBuilder {
    for skipped in &config.skipped_includes {
        b = b.evidence(&format!(
            "{}: skipped Include: {}",
            escape_invisible(&skipped.path),
            escape_invisible(&skipped.reason)
        ));
    }
    if !config.skipped_includes.is_empty() {
        b = b.assume(SKIPPED_INCLUDE_ASSUMPTION);
    }
    b
}

fn evaluate(
    spec: &KeySpec,
    raw: Option<&str>,
    version: Option<OpenSshVersion>,
) -> (bool, Vec<String>, Option<&'static str>) {
    let value = raw
        .unwrap_or_else(|| default_value(spec.name))
        .trim()
        .to_ascii_lowercase();
    match spec.name {
        "PermitRootLogin" => (value != "yes", Vec::new(), None),
        "PasswordAuthentication"
        | "PermitEmptyPasswords"
        | "PermitUserEnvironment"
        | "X11Forwarding" => (value == "no", Vec::new(), None),
        "MaxAuthTries" => (
            value.parse::<u32>().map(|n| n <= 4).unwrap_or(false),
            Vec::new(),
            None,
        ),
        "KexAlgorithms" => evaluate_kex(raw, version),
        _ => (false, Vec::new(), None),
    }
}

fn evaluate_kex(
    raw: Option<&str>,
    version: Option<OpenSshVersion>,
) -> (bool, Vec<String>, Option<&'static str>) {
    let Some(version) = version else {
        return (
            false,
            vec![
                "OpenSSH version unknown; post-quantum hybrid key exchange unavailable".to_string(),
            ],
            Some(UNKNOWN_VERSION_ASSUMPTION),
        );
    };
    let mut evidence = vec![format!("OpenSSH version {version}")];
    if !version.at_least(9, 0) {
        evidence.push(format!(
            "OpenSSH {version} is older than 9.0; post-quantum hybrid key exchange unavailable"
        ));
        return (false, evidence, None);
    }
    let pass = match raw {
        None => true,
        Some(value) => kex_has_pq(value, version),
    };
    if !pass {
        evidence
            .push("KexAlgorithms removes or omits the post-quantum hybrid algorithms".to_string());
    }
    (pass, evidence, None)
}

fn kex_has_pq(value: &str, version: OpenSshVersion) -> bool {
    let v = value.trim();
    if v.is_empty() {
        return false;
    }
    if v.starts_with('+') || v.starts_with('^') {
        // Appending or prepending keeps the OpenSSH 9.0+ default set, which
        // already contains a post-quantum hybrid algorithm.
        return true;
    }
    if let Some(remove) = v.strip_prefix('-') {
        let mut mlkem = version.at_least(10, 0);
        let mut sntrup = version.at_least(9, 0);
        for item in split_kex_list(remove) {
            let item = item.trim_start_matches('-');
            if names_mlkem(item) {
                mlkem = false;
            }
            if names_sntrup(item) {
                sntrup = false;
            }
        }
        return mlkem || sntrup;
    }
    split_kex_list(v)
        .any(|item| (version.at_least(9, 9) && names_mlkem(item)) || names_sntrup(item))
}

fn split_kex_list(value: &str) -> impl Iterator<Item = &str> {
    value
        .split(|c: char| c == ',' || c.is_ascii_whitespace())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn names_mlkem(item: &str) -> bool {
    item_matches(item, "mlkem768x25519-sha256")
}

fn names_sntrup(item: &str) -> bool {
    item_matches(item, "sntrup761x25519-sha512")
        || item_matches(item, "sntrup761x25519-sha512@openssh.com")
}

fn item_matches(item: &str, algorithm: &str) -> bool {
    let item = item.trim().to_ascii_lowercase();
    if item.contains('*') || item.contains('?') {
        wildcard_match(&item, algorithm)
    } else {
        item == algorithm
    }
}

fn wildcard_match(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = name.chars().collect();
    let mut pi = 0;
    let mut ti = 0;
    let mut star: Option<usize> = None;
    let mut mark = 0;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            pi += 1;
            mark = ti;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

enum HostKeyKind {
    Rsa,
    Ecdsa,
    Ed25519,
    Dsa,
    Other,
}

fn classify_host_key(path: &str, pub_type: Option<&str>) -> HostKeyKind {
    if let Some(t) = pub_type {
        let t = t.to_ascii_lowercase();
        if t.starts_with("ssh-rsa") || t.starts_with("rsa-sha2-") {
            return HostKeyKind::Rsa;
        }
        if t.starts_with("ecdsa-sha2-") {
            return HostKeyKind::Ecdsa;
        }
        if t.contains("ed25519") {
            return HostKeyKind::Ed25519;
        }
        if t.starts_with("ssh-dss") {
            return HostKeyKind::Dsa;
        }
    }
    let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    if name.contains("rsa") {
        HostKeyKind::Rsa
    } else if name.contains("ecdsa") {
        HostKeyKind::Ecdsa
    } else if name.contains("ed25519") {
        HostKeyKind::Ed25519
    } else if name.contains("dsa") {
        HostKeyKind::Dsa
    } else {
        HostKeyKind::Other
    }
}

fn host_keys(ctx: &Ctx<'_>) -> Vec<Finding> {
    let config = match parse_sshd_config(ctx) {
        Ok(config) => config,
        Err(e) => {
            return vec![HOST_KEYS.unreadable(ctx, Path::new(DEFAULT_SSHD_CONFIG), &e)];
        }
    };
    let mut candidates: Vec<(String, Option<String>)> = Vec::new();
    let mut seen = BTreeSet::new();
    let directives = config.get_all("hostkey");
    if directives.is_empty() {
        for default in DEFAULT_HOST_KEYS {
            let pub_path = format!("{default}.pub");
            let exists = ctx
                .lstat(Path::new(&pub_path))
                .map(|m| m.file_type().is_file())
                .unwrap_or(false)
                || ctx
                    .lstat(Path::new(default))
                    .map(|m| m.file_type().is_file())
                    .unwrap_or(false);
            if exists && seen.insert(default.to_string()) {
                candidates.push((
                    default.to_string(),
                    Some(format!(
                        "{DEFAULT_SSHD_CONFIG}: HostKey built-in default {default}"
                    )),
                ));
            }
        }
    } else {
        for directive in directives {
            for value in directive.value.split_whitespace() {
                if seen.insert(value.to_string()) {
                    candidates.push((
                        value.to_string(),
                        Some(format!(
                            "{}:{}: HostKey {}",
                            escape_invisible(&directive.path),
                            directive.line,
                            escape_invisible(value)
                        )),
                    ));
                }
            }
        }
    }

    let mut out = Vec::new();
    for (path, source) in candidates {
        let pub_path = format!("{path}.pub");
        let pub_type = ctx
            .read_text(Path::new(&pub_path))
            .ok()
            .and_then(|text| text.split_whitespace().next().map(str::to_string));
        let label = match classify_host_key(&path, pub_type.as_deref()) {
            HostKeyKind::Rsa => "RSA",
            HostKeyKind::Ecdsa => "ECDSA",
            HostKeyKind::Ed25519 | HostKeyKind::Dsa | HostKeyKind::Other => continue,
        };
        let mut b = HOST_KEYS.finding(ctx, None, None, &path);
        if let Some(source) = source {
            b = b.evidence(&source);
        }
        let mut ev = format!("{}: {label} host key", escape_invisible(&path));
        if let Some(t) = &pub_type {
            ev.push_str(&format!(" ({})", escape_invisible(t)));
        }
        ev.push_str("; classical public-key algorithm recorded for the post-quantum inventory");
        b = b.evidence(&ev);
        b = add_skipped_includes(b, &config);
        out.push(b.info());
    }
    if out.is_empty() {
        let mut b = HOST_KEYS.finding(ctx, None, None, DEFAULT_SSHD_CONFIG);
        b = b.evidence("no RSA or ECDSA host keys found");
        b = add_skipped_includes(b, &config);
        out.push(b.info());
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reach {
    Yes,
    Unknown,
    No,
}

/// True when the effective `PermitEmptyPasswords` is `yes` and sshd listens
/// on a non-loopback address, or when that cannot be ruled out. Matches the
/// Exposure of `accounts.empty_password`.
pub fn empty_passwords_reachable_from_internet(ctx: &Ctx<'_>) -> bool {
    empty_password_exposure(ctx).0 == Exposure::Internet
}

/// True when a listening TCP socket on an sshd port is certainly bound to a
/// non-loopback address.
pub fn sshd_listens_non_loopback(ctx: &Ctx<'_>) -> bool {
    let (_, sockets) = reachability_in(ctx);
    sockets == Reach::Yes
}

pub(crate) fn empty_password_exposure(ctx: &Ctx<'_>) -> (Exposure, Vec<&'static str>) {
    let (config, sockets) = reachability_in(ctx);
    if config == Reach::No || sockets == Reach::No {
        return (Exposure::Local, Vec::new());
    }
    let mut assumptions = vec![NO_CLOUD_FIREWALL_ASSUMPTION];
    if sockets == Reach::Unknown {
        assumptions.push(SSHD_LISTENS_NON_LOOPBACK_ASSUMPTION);
    }
    if config == Reach::Unknown {
        assumptions.push(SSHD_ALLOWS_EMPTY_PASSWORDS_ASSUMPTION);
    }
    (Exposure::Internet, assumptions)
}

fn reachability_in(ctx: &Ctx<'_>) -> (Reach, Reach) {
    match parse_sshd_config(ctx) {
        Ok(config) => {
            let config_reach = config_answer(&config);
            let ports = sshd_ports(&config);
            let port_uncertain = !config.skipped_includes.is_empty();
            let sockets = socket_answer(ctx, &ports, port_uncertain);
            (config_reach, sockets)
        }
        Err(ReadError::NotFound) => (Reach::No, Reach::No),
        Err(_) => (Reach::Unknown, socket_answer(ctx, &[22], true)),
    }
}

fn config_answer(config: &SshdConfig) -> Reach {
    let yes = config
        .value("permitemptypasswords")
        .map(|v| v.trim().eq_ignore_ascii_case("yes"))
        .unwrap_or(false);
    if yes {
        Reach::Yes
    } else if config.skipped_includes.is_empty() {
        Reach::No
    } else {
        Reach::Unknown
    }
}

fn socket_answer(ctx: &Ctx<'_>, ports: &[u16], port_uncertain: bool) -> Reach {
    let mut unknown = false;
    let mut other_non_loopback = false;

    let tcp = match ctx.read_text(Path::new("/proc/net/tcp")) {
        Ok(text) => {
            let table = parse_proc_net_table(&text, Protocol::Tcp, false);
            if !table.is_complete() {
                unknown = true;
            }
            Some(table)
        }
        Err(_) => {
            unknown = true;
            None
        }
    };
    let tcp6 = match ctx.read_text(Path::new("/proc/net/tcp6")) {
        Ok(text) => {
            let table = parse_proc_net_table(&text, Protocol::Tcp, true);
            if !table.is_complete() {
                unknown = true;
            }
            Some(table)
        }
        Err(ReadError::NotFound) => None,
        Err(_) => {
            unknown = true;
            None
        }
    };

    for table in [tcp.as_ref(), tcp6.as_ref()].into_iter().flatten() {
        for entry in &table.entries {
            if !entry.is_listening() || entry.local_addr.is_loopback() {
                continue;
            }
            if ports.contains(&entry.local_port) {
                return Reach::Yes;
            }
            other_non_loopback = true;
        }
    }
    if unknown || (port_uncertain && other_non_loopback) {
        Reach::Unknown
    } else {
        Reach::No
    }
}

fn sshd_ports(config: &SshdConfig) -> Vec<u16> {
    let port_values: Vec<u16> = config
        .get_all("port")
        .into_iter()
        .filter_map(|d| d.value.trim().parse::<u16>().ok())
        .collect();
    let default_ports = if port_values.is_empty() {
        vec![22]
    } else {
        port_values
    };
    let listens = config.get_all("listenaddress");
    let mut ports = Vec::new();
    if listens.is_empty() {
        ports.extend(default_ports);
    } else {
        for directive in listens {
            let word = directive.value.split_whitespace().next().unwrap_or("");
            match listen_address_port(word) {
                Some(port) => ports.push(port),
                None => ports.extend(default_ports.iter().copied()),
            }
        }
    }
    ports.sort();
    ports.dedup();
    ports
}

fn listen_address_port(word: &str) -> Option<u16> {
    if let Some(rest) = word.strip_prefix('[') {
        let (_, after) = rest.split_once(']')?;
        let port = after.strip_prefix(':')?;
        return port.parse().ok();
    }
    if word.matches(':').count() != 1 {
        return None;
    }
    let (_, port) = word.split_once(':')?;
    port.parse().ok()
}
