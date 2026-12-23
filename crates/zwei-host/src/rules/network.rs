//! Group `network`: listening sockets, exposed services, and `deploy.app_root`.
//!
//! `deploy.app_root` is declared here because this node's fence covers
//! `rules/network.rs` (and not `rules/deploy.rs`); its RuleDef id places it in
//! the `deploy` group, so `--only deploy` and `rules::all()` both see it.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::IpAddr;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use zwei_core::text::escape_invisible;
use zwei_core::{Category, Exposure, Finding, Severity};

use crate::ctx::{Ctx, ReadError};
use crate::engine::{Rule, RuleDef};
use crate::parse::proc_net::{
    ProcNetEntry, ProcessInfo, Protocol, parse_proc_net_table, parse_socket_link, parse_status,
};
use crate::rules::ssh::NO_CLOUD_FIREWALL_ASSUMPTION;

const NET_SOURCES: [(&str, Protocol, bool); 4] = [
    ("/proc/net/tcp", Protocol::Tcp, false),
    ("/proc/net/tcp6", Protocol::Tcp, true),
    ("/proc/net/udp", Protocol::Udp, false),
    ("/proc/net/udp6", Protocol::Udp, true),
];

const MAX_PROCESSES: usize = 8192;
const MAX_FDS_PER_PROCESS: usize = 4096;
const MAX_TOTAL_FDS: usize = 200_000;

/// The Rules of this group.
pub fn rules() -> Vec<Rule> {
    vec![
        Rule {
            def: &LISTENERS,
            run: listeners,
        },
        Rule {
            def: &EXPOSED_SERVICES,
            run: exposed_services,
        },
        Rule {
            def: &APP_ROOT,
            run: app_root,
        },
    ]
}

static LISTENERS: RuleDef = RuleDef {
    id: "network.listeners",
    category: Category::Network,
    severity: Severity::Info,
    exposure: Exposure::Local,
    cwe: &["CWE-200"],
    owasp: &[],
    title: (
        "Listening sockets and their processes",
        "Socket listen dan proses pemiliknya",
    ),
    description: (
        "Lists every listening TCP socket and bound UDP socket from /proc/net, with the process that owns the socket inode when its /proc entry can be read. The list is informational and helps review what the host exposes.",
        "Menampilkan setiap socket TCP yang listen dan socket UDP yang terikat dari /proc/net, beserta proses pemilik inode socket bila entri /proc-nya bisa dibaca. Daftar ini bersifat informasi dan membantu meninjau apa yang diekspos host.",
    ),
    remediation: (
        "Close listeners that are not needed and bind services to loopback or a private interface when they do not need to be reachable from other hosts.",
        "Tutup listener yang tidak dipakai dan ikat layanan ke loopback atau antarmuka privat bila tidak perlu dijangkau dari host lain.",
    ),
};

static EXPOSED_SERVICES: RuleDef = RuleDef {
    id: "network.exposed_services",
    category: Category::Network,
    severity: Severity::High,
    exposure: Exposure::Internet,
    cwe: &["CWE-1327"],
    owasp: &[],
    title: (
        "Sensitive service listens on a non-loopback address",
        "Layanan sensitif listen di alamat non-loopback",
    ),
    description: (
        "Checks whether sensitive service ports listen on a non-loopback address: Docker API 2375, etcd 2379, Telnet 23, MySQL 3306, PostgreSQL 5432, Redis 6379, MongoDB 27017, Elasticsearch 9200, Memcached 11211, VNC 5900, and admin panels such as Coolify 8000, Portainer 9000/9443, pgAdmin 5050 and Adminer/phpMyAdmin 8080. Exposure assumes no cloud firewall in front of the host.",
        "Memeriksa apakah port layanan sensitif listen di alamat non-loopback: Docker API 2375, etcd 2379, Telnet 23, MySQL 3306, PostgreSQL 5432, Redis 6379, MongoDB 27017, Elasticsearch 9200, Memcached 11211, VNC 5900, dan panel admin seperti Coolify 8000, Portainer 9000/9443, pgAdmin 5050, serta Adminer/phpMyAdmin 8080. Exposure mengasumsikan tidak ada cloud firewall di depan host.",
    ),
    remediation: (
        "Bind sensitive services to 127.0.0.1 or a private network, require authentication, and block their ports at the firewall; use SSH tunnels or a reverse proxy for remote access.",
        "Ikat layanan sensitif ke 127.0.0.1 atau jaringan privat, wajibkan autentikasi, dan blokir port-nya di firewall; gunakan tunnel SSH atau reverse proxy untuk akses remote.",
    ),
};

static APP_ROOT: RuleDef = RuleDef {
    id: "deploy.app_root",
    category: Category::Deploy,
    severity: Severity::High,
    exposure: Exposure::Internet,
    cwe: &["CWE-250"],
    owasp: &[],
    title: (
        "Application process listens as root",
        "Proses aplikasi listen sebagai root",
    ),
    description: (
        "Checks for application processes (Node, Python, Bun, Deno, Java, PHP-FPM) running as root that listen on a non-loopback port. A compromise of the application then gives attacker control of root. Known web server master processes are excluded because they bind privileged ports before dropping privileges. Exposure assumes no cloud firewall in front of the host.",
        "Memeriksa proses aplikasi (Node, Python, Bun, Deno, Java, PHP-FPM) yang jalan sebagai root dan listen di port non-loopback. Kompromi pada aplikasi lalu memberi penyerang kendali root. Master proses web server yang dikenal dikecualikan karena mengikat port berhak khusus sebelum menurunkan hak. Exposure mengasumsikan tidak ada cloud firewall di depan host.",
    ),
    remediation: (
        "Run application processes as a dedicated non-root user, bind to an unprivileged port, and use a reverse proxy or port forwarding for ports below 1024.",
        "Jalankan proses aplikasi sebagai user non-root khusus, ikat ke port tanpa hak khusus, dan gunakan reverse proxy atau port forwarding untuk port di bawah 1024.",
    ),
};

struct ServiceSpec {
    port: u16,
    name: &'static str,
    severity: Severity,
}

const SENSITIVE_SERVICES: &[ServiceSpec] = &[
    ServiceSpec {
        port: 2375,
        name: "Docker API",
        severity: Severity::Critical,
    },
    ServiceSpec {
        port: 2379,
        name: "etcd",
        severity: Severity::Critical,
    },
    ServiceSpec {
        port: 23,
        name: "Telnet",
        severity: Severity::Critical,
    },
    ServiceSpec {
        port: 3306,
        name: "MySQL",
        severity: Severity::High,
    },
    ServiceSpec {
        port: 5432,
        name: "PostgreSQL",
        severity: Severity::High,
    },
    ServiceSpec {
        port: 6379,
        name: "Redis",
        severity: Severity::Critical,
    },
    ServiceSpec {
        port: 27017,
        name: "MongoDB",
        severity: Severity::Critical,
    },
    ServiceSpec {
        port: 9200,
        name: "Elasticsearch",
        severity: Severity::High,
    },
    ServiceSpec {
        port: 11211,
        name: "Memcached",
        severity: Severity::Critical,
    },
    ServiceSpec {
        port: 5900,
        name: "VNC",
        severity: Severity::High,
    },
    ServiceSpec {
        port: 8000,
        name: "Coolify",
        severity: Severity::High,
    },
    ServiceSpec {
        port: 9000,
        name: "Portainer",
        severity: Severity::High,
    },
    ServiceSpec {
        port: 9443,
        name: "Portainer",
        severity: Severity::High,
    },
    ServiceSpec {
        port: 5050,
        name: "pgAdmin",
        severity: Severity::High,
    },
];

/// Admin panels named only by their default port. These ports are also common
/// for unrelated apps (Django and gunicorn on 8000, php-fpm and MinIO on 9000),
/// so the name is an Assumption and confidence drops. 8080 is not listed: it
/// is the default of too many servers (Tomcat, Jenkins, proxies) to name one.
const PORT_ONLY_PANELS: [u16; 4] = [8000, 9000, 9443, 5050];
pub const PORT_ONLY_ASSUMPTION: &str = "service identified by its default port only";

fn sensitive_service(port: u16) -> Option<&'static ServiceSpec> {
    SENSITIVE_SERVICES.iter().find(|s| s.port == port)
}

struct TableProblem {
    path: &'static str,
    broken_rows: usize,
    missing: bool,
}

struct NetScan {
    entries: Vec<ProcNetEntry>,
    unreadable: Vec<(String, ReadError)>,
    table_problems: Vec<TableProblem>,
    files_read: usize,
}

fn scan_net(ctx: &Ctx<'_>) -> NetScan {
    let mut scan = NetScan {
        entries: Vec::new(),
        unreadable: Vec::new(),
        table_problems: Vec::new(),
        files_read: 0,
    };
    for (path, protocol, ipv6) in NET_SOURCES {
        match ctx.read_text(Path::new(path)) {
            Ok(text) => {
                scan.files_read += 1;
                let table = parse_proc_net_table(&text, protocol, ipv6);
                let complete = table.is_complete();
                let broken_rows = table.broken_rows;
                scan.entries.extend(table.entries);
                if !complete {
                    scan.table_problems.push(TableProblem {
                        path,
                        broken_rows,
                        missing: false,
                    });
                }
            }
            Err(ReadError::NotFound) => {
                if !ipv6 {
                    scan.table_problems.push(TableProblem {
                        path,
                        broken_rows: 0,
                        missing: true,
                    });
                }
            }
            Err(e) => scan.unreadable.push((path.to_string(), e)),
        }
    }
    scan
}

fn skipped_for_sources(def: &RuleDef, ctx: &Ctx<'_>, scan: &NetScan) -> Vec<Finding> {
    let mut out: Vec<Finding> = scan
        .unreadable
        .iter()
        .map(|(path, err)| {
            let b = def.finding(ctx, None, None, path);
            match err {
                ReadError::NeedsRoot => {
                    b.root().skipped(&format!("needs root: cannot read {path}"))
                }
                e => b.skipped(&format!("{path}: {e}")),
            }
        })
        .collect();
    for problem in &scan.table_problems {
        let text = if problem.missing {
            format!("{}: table not found", problem.path)
        } else if problem.broken_rows == 0 {
            format!("{}: table is empty, without a header", problem.path)
        } else {
            format!(
                "{}: {} row(s) could not be read",
                problem.path, problem.broken_rows
            )
        };
        out.push(def.finding(ctx, None, None, problem.path).skipped(&text));
    }
    if out.is_empty() && scan.files_read == 0 {
        out.push(
            def.finding(ctx, None, None, "/proc/net")
                .skipped("no /proc/net files found"),
        );
    }
    out
}

struct ProcessScan {
    by_inode: BTreeMap<u64, Vec<ProcessInfo>>,
    denied: Vec<PathBuf>,
    truncated: bool,
    invalid_status: usize,
    /// Basename of `/proc/<pid>/exe` (`node`, `python3.12`), read without
    /// following it. A runtime may rename its main thread (Node shows
    /// `MainThread` in `status`), so the executable is the reliable name.
    exe_by_pid: BTreeMap<u32, String>,
}

impl ProcessScan {
    fn empty() -> ProcessScan {
        ProcessScan {
            by_inode: BTreeMap::new(),
            denied: Vec::new(),
            truncated: false,
            invalid_status: 0,
            exe_by_pid: BTreeMap::new(),
        }
    }
}

fn scan_processes(ctx: &Ctx<'_>) -> ProcessScan {
    let mut scan = ProcessScan::empty();
    let Ok(proc_root) = ctx.resolve(Path::new("/proc")) else {
        return scan;
    };
    let rd = match fs::read_dir(&proc_root) {
        Ok(rd) => rd,
        Err(e) => {
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                scan.denied.push(PathBuf::from("/proc"));
            }
            return scan;
        }
    };
    let mut pids: Vec<u32> = rd
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().to_str().and_then(|s| s.parse().ok()))
        .collect();
    pids.sort_unstable();
    pids.dedup();
    if pids.len() > MAX_PROCESSES {
        pids.truncate(MAX_PROCESSES);
        scan.truncated = true;
    }

    let mut total_fds = 0usize;
    for pid in pids {
        let fd_host = format!("/proc/{pid}/fd");
        let Ok(fd_full) = ctx.resolve(Path::new(&fd_host)) else {
            continue;
        };
        let rd = match fs::read_dir(&fd_full) {
            Ok(rd) => rd,
            Err(e) => {
                if e.kind() == std::io::ErrorKind::PermissionDenied {
                    scan.denied.push(PathBuf::from(&fd_host));
                }
                continue;
            }
        };
        let mut inodes: BTreeSet<u64> = BTreeSet::new();
        let mut per_process = 0usize;
        for entry in rd {
            if per_process >= MAX_FDS_PER_PROCESS || total_fds >= MAX_TOTAL_FDS {
                scan.truncated = true;
                break;
            }
            let Ok(entry) = entry else {
                continue;
            };
            per_process += 1;
            total_fds += 1;
            let Ok(target) = fs::read_link(entry.path()) else {
                continue;
            };
            if let Some(inode) = target.to_str().and_then(parse_socket_link) {
                inodes.insert(inode);
            }
        }
        if inodes.is_empty() {
            continue;
        }
        match read_process_status(ctx, pid) {
            Ok(Some(info)) => {
                if let Some(exe) = read_exe_name(ctx, pid) {
                    scan.exe_by_pid.insert(pid, exe);
                }
                for inode in inodes {
                    scan.by_inode.entry(inode).or_default().push(info.clone());
                }
            }
            Ok(None) => scan.invalid_status += 1,
            Err((_, ReadError::NotFound)) => {}
            Err((path, _)) => scan.denied.push(path),
        }
    }
    scan
}

/// Basename of the `/proc/<pid>/exe` link target, without `" (deleted)"`.
fn read_exe_name(ctx: &Ctx<'_>, pid: u32) -> Option<String> {
    let full = ctx.resolve(Path::new(&format!("/proc/{pid}/exe"))).ok()?;
    let target = fs::read_link(full).ok()?;
    let text = target.to_str()?;
    let text = text.strip_suffix(" (deleted)").unwrap_or(text);
    let base = text.rsplit('/').next()?;
    (!base.is_empty()).then(|| base.to_string())
}

fn read_process_status(
    ctx: &Ctx<'_>,
    pid: u32,
) -> Result<Option<ProcessInfo>, (PathBuf, ReadError)> {
    let host = format!("/proc/{pid}/status");
    let path = Path::new(&host);
    let meta = ctx.lstat(path).map_err(|e| (PathBuf::from(&host), e))?;
    let bytes = ctx
        .read_owned_by(path, meta.uid())
        .map_err(|e| (PathBuf::from(&host), e))?;
    let text = String::from_utf8_lossy(&bytes);
    Ok(parse_status(pid, &text))
}

fn process_incomplete_finding(def: &RuleDef, ctx: &Ctx<'_>, scan: &ProcessScan) -> Option<Finding> {
    if scan.denied.is_empty() && !scan.truncated && scan.invalid_status == 0 {
        return None;
    }
    let mut b = def.finding(ctx, None, None, "/proc");
    if let Some(first) = scan.denied.first() {
        b = b.evidence(&format!(
            "{}: cannot read process data",
            escape_invisible(&first.display().to_string())
        ));
        if scan.denied.len() > 1 {
            b = b.evidence(&format!(
                "{} process entries could not be read",
                scan.denied.len()
            ));
        }
    }
    if scan.truncated {
        b = b.evidence("/proc: process scan stopped at the entry cap");
    }
    if scan.invalid_status > 0 {
        b = b.evidence(&format!(
            "/proc: {} status file(s) could not be read",
            scan.invalid_status
        ));
    }
    if !scan.denied.is_empty() && !ctx.is_root() {
        Some(
            b.root()
                .skipped("needs root: cannot read /proc/*/fd for other users"),
        )
    } else if !scan.denied.is_empty() {
        Some(b.skipped("permission denied reading process data"))
    } else if scan.truncated {
        Some(b.skipped("process scan truncated at entry cap"))
    } else {
        Some(b.skipped(&format!(
            "/proc: {} status file(s) could not be read",
            scan.invalid_status
        )))
    }
}

fn endpoint(addr: IpAddr, port: u16) -> String {
    match addr {
        IpAddr::V4(a) => format!("{a}:{port}"),
        IpAddr::V6(a) => format!("[{a}]:{port}"),
    }
}

fn is_non_loopback(addr: IpAddr) -> bool {
    !addr.is_loopback()
}

fn owners_for(scan: &ProcessScan, inode: u64) -> &[ProcessInfo] {
    scan.by_inode.get(&inode).map(Vec::as_slice).unwrap_or(&[])
}

fn listener_evidence(entry: &ProcNetEntry, owners: &[ProcessInfo]) -> String {
    let kind = match entry.protocol {
        Protocol::Tcp => "listen",
        Protocol::Udp => "bound",
    };
    let base = format!(
        "{} {} {kind} inode={}",
        entry.table_name(),
        endpoint(entry.local_addr, entry.local_port),
        entry.inode
    );
    if owners.is_empty() {
        format!("{base} pid=? name=unknown uid={}", entry.uid)
    } else {
        let parts: Vec<String> = owners
            .iter()
            .map(|p| {
                format!(
                    "pid={} name={} uid={}",
                    p.pid,
                    escape_invisible(&p.name),
                    p.uid
                )
            })
            .collect();
        format!("{base} {}", parts.join("; "))
    }
}

fn listeners(ctx: &Ctx<'_>) -> Vec<Finding> {
    let net = scan_net(ctx);
    if net.files_read == 0 {
        return skipped_for_sources(&LISTENERS, ctx, &net);
    }
    let listening: Vec<&ProcNetEntry> = net.entries.iter().filter(|e| e.is_listening()).collect();
    let proc_scan = if listening.is_empty() {
        ProcessScan::empty()
    } else {
        scan_processes(ctx)
    };
    let mut incomplete = skipped_for_sources(&LISTENERS, ctx, &net);
    if let Some(skip) = process_incomplete_finding(&LISTENERS, ctx, &proc_scan) {
        incomplete.push(skip);
    }
    if listening.is_empty() && !incomplete.is_empty() {
        return incomplete;
    }
    let mut b = LISTENERS.finding(ctx, None, None, "/proc/net");
    if listening.is_empty() {
        b = b.evidence("/proc/net: no listening sockets found");
    } else {
        for entry in &listening {
            b = b.evidence(&listener_evidence(
                entry,
                owners_for(&proc_scan, entry.inode),
            ));
        }
    }
    let mut out = vec![b.info()];
    out.extend(incomplete);
    out
}

fn exposed_evidence(entry: &ProcNetEntry, spec: &ServiceSpec, owners: &[ProcessInfo]) -> String {
    let mut line = format!(
        "{} {} ({}): sensitive service exposed on non-loopback address; inode={}",
        entry.table_name(),
        endpoint(entry.local_addr, entry.local_port),
        spec.name,
        entry.inode
    );
    if let Some(p) = owners.first() {
        line.push_str(&format!(
            " pid={} name={} uid={}",
            p.pid,
            escape_invisible(&p.name),
            p.uid
        ));
    } else {
        line.push_str(&format!(" pid=? name=unknown uid={}", entry.uid));
    }
    line
}

fn exposed_services(ctx: &Ctx<'_>) -> Vec<Finding> {
    let net = scan_net(ctx);
    if net.files_read == 0 {
        return skipped_for_sources(&EXPOSED_SERVICES, ctx, &net);
    }
    let mut exposed: Vec<(&ProcNetEntry, &'static ServiceSpec)> = Vec::new();
    for entry in &net.entries {
        if !entry.is_listening() || !is_non_loopback(entry.local_addr) {
            continue;
        }
        if let Some(spec) = sensitive_service(entry.local_port) {
            exposed.push((entry, spec));
        }
    }
    let proc_scan = if exposed.is_empty() {
        ProcessScan::empty()
    } else {
        scan_processes(ctx)
    };
    let mut out = Vec::new();
    let mut seen_keys = BTreeSet::new();
    for (entry, spec) in exposed {
        let key = format!(
            "{} {}",
            entry.table_name(),
            endpoint(entry.local_addr, entry.local_port)
        );
        if !seen_keys.insert(key.clone()) {
            continue;
        }
        let mut b = EXPOSED_SERVICES
            .finding(ctx, Some(spec.severity), None, &key)
            .assume(NO_CLOUD_FIREWALL_ASSUMPTION);
        if PORT_ONLY_PANELS.contains(&spec.port) {
            // Two independent guesses (reachability and which service it is):
            // `assume` lowers confidence once per Finding, so set Low here.
            b = b
                .assume(PORT_ONLY_ASSUMPTION)
                .confidence(zwei_core::Confidence::Low);
        }
        out.push(
            b.evidence(&exposed_evidence(
                entry,
                spec,
                owners_for(&proc_scan, entry.inode),
            ))
            .fail(),
        );
    }
    let skipped = skipped_for_sources(&EXPOSED_SERVICES, ctx, &net);
    if out.is_empty() {
        if !skipped.is_empty() {
            return skipped;
        }
        return vec![
            EXPOSED_SERVICES
                .finding(ctx, None, None, "/proc/net")
                .assume(NO_CLOUD_FIREWALL_ASSUMPTION)
                .evidence("/proc/net: no sensitive service listens on a non-loopback address")
                .pass(),
        ];
    }
    out.extend(skipped);
    out
}

const KNOWN_WEB_SERVERS: &[&str] = &[
    "nginx",
    "apache2",
    "httpd",
    "caddy",
    "lighttpd",
    "haproxy",
    "traefik",
    "openresty",
    "litespeed",
];

fn is_known_web_server_master(name: &str) -> bool {
    let name = name.trim().to_ascii_lowercase();
    KNOWN_WEB_SERVERS.iter().any(|w| name == *w)
}

fn app_runtime(name: &str) -> Option<&'static str> {
    let name = name.trim().to_ascii_lowercase();
    if name == "node" || name == "nodejs" {
        return Some("Node");
    }
    if name == "python"
        || (name.starts_with("python")
            && name[6..].chars().next().is_some_and(|c| c.is_ascii_digit()))
    {
        return Some("Python");
    }
    if name == "bun" {
        return Some("Bun");
    }
    if name == "deno" {
        return Some("Deno");
    }
    if name == "java" {
        return Some("Java");
    }
    if name == "php-fpm" || name.starts_with("php-fpm") {
        return Some("PHP-FPM");
    }
    None
}

fn app_root_evidence(entry: &ProcNetEntry, process: &ProcessInfo, kind: &str) -> String {
    format!(
        "{} {}: {kind} application process runs as root (pid={}, name={}, uid={}, inode={})",
        entry.table_name(),
        endpoint(entry.local_addr, entry.local_port),
        process.pid,
        escape_invisible(&process.name),
        process.uid,
        entry.inode
    )
}

fn app_root(ctx: &Ctx<'_>) -> Vec<Finding> {
    let net = scan_net(ctx);
    if net.files_read == 0 {
        return skipped_for_sources(&APP_ROOT, ctx, &net);
    }
    let proc_scan = scan_processes(ctx);
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for entry in &net.entries {
        if !entry.is_listening() || !is_non_loopback(entry.local_addr) {
            continue;
        }
        for process in owners_for(&proc_scan, entry.inode) {
            if process.uid != 0 || is_known_web_server_master(&process.name) {
                continue;
            }
            let exe = proc_scan.exe_by_pid.get(&process.pid);
            let Some(kind) = exe
                .and_then(|e| app_runtime(e))
                .or_else(|| app_runtime(&process.name))
            else {
                continue;
            };
            let key = format!(
                "{} {} {}",
                entry.table_name(),
                endpoint(entry.local_addr, entry.local_port),
                process.name
            );
            if !seen.insert(key.clone()) {
                continue;
            }
            out.push(
                APP_ROOT
                    .finding(ctx, None, None, &key)
                    .assume(NO_CLOUD_FIREWALL_ASSUMPTION)
                    .evidence(&app_root_evidence(entry, process, kind))
                    .fail(),
            );
        }
    }
    let mut incomplete = skipped_for_sources(&APP_ROOT, ctx, &net);
    if let Some(skip) = process_incomplete_finding(&APP_ROOT, ctx, &proc_scan) {
        incomplete.push(skip);
    }
    if out.is_empty() {
        if !incomplete.is_empty() {
            return incomplete;
        }
        return vec![
            APP_ROOT
                .finding(ctx, None, None, "/proc/net")
                .assume(NO_CLOUD_FIREWALL_ASSUMPTION)
                .evidence(
                    "/proc/net: no root application process listens on a non-loopback address",
                )
                .pass(),
        ];
    }
    out.extend(incomplete);
    out
}
