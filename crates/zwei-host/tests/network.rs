//! M7.5 acceptance: `/proc/net` parser, `network` Rules and `deploy.app_root`.

mod common;

use std::collections::BTreeSet;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

use common::{copy_fixture, fixture, my_uid, temp_dir};
use zwei_core::score::hardening_score;
use zwei_core::{Area, Category, Confidence, Exposure, Finding, Lang, Severity, Status};
use zwei_host::Ctx;
use zwei_host::engine::{self, Rule};
use zwei_host::parse::proc_net::{
    ProcNetEntry, ProcessInfo, Protocol, parse_address, parse_proc_net, parse_proc_net_table,
    parse_socket_link, parse_status, parse_tcp, parse_tcp6, parse_udp, parse_udp6,
};
use zwei_host::rules;
use zwei_host::rules::ssh::NO_CLOUD_FIREWALL_ASSUMPTION;
use zwei_host::runner::CannedRunner;

fn nonroot_uid() -> u32 {
    let uid = my_uid();
    if uid == 0 { 65534 } else { uid }
}

fn rule(id: &str) -> Rule {
    rules::all()
        .into_iter()
        .find(|r| r.def.id == id)
        .unwrap_or_else(|| panic!("Rule {id} is registered"))
}

fn run(id: &str, root: &Path, euid: u32) -> Vec<Finding> {
    let runner = CannedRunner::new();
    let ctx = Ctx::for_test(root.to_path_buf(), euid, &runner);
    engine::run_rule(&rule(id), &ctx)
}

fn run_fixture(id: &str, name: &str) -> Vec<Finding> {
    run(id, &fixture(&format!("network/{name}")), nonroot_uid())
}

fn evidence(findings: &[Finding]) -> String {
    findings
        .iter()
        .flat_map(|f| f.evidence.iter().cloned())
        .collect::<Vec<_>>()
        .join("\n")
}

fn add_socket(root: &Path, pid: u32, fd: u32, inode: u64) {
    let dir = root.join(format!("proc/{pid}/fd"));
    fs::create_dir_all(&dir).expect("create fd dir");
    symlink(format!("socket:[{inode}]"), dir.join(fd.to_string())).expect("socket fd symlink");
}

fn chmod_zero(path: &Path) -> bool {
    fs::set_permissions(path, fs::Permissions::from_mode(0o000)).expect("chmod 000");
    fs::read(path).is_err()
}

fn hex_port(port: u16) -> String {
    format!("{port:04X}")
}

fn tcp_line(sl: usize, local: &str, port: u16, state: &str, uid: u32, inode: u64) -> String {
    format!(
        "  {sl:>2}: {local}:{} 00000000:0000 {state} 00000000:00000000 00:00000000 00000000 {uid:>5}        0 {inode} 1 0000000000000000 100 0 0 10 0",
        hex_port(port)
    )
}

#[test]
fn rules_have_spec_metadata_and_bilingual_text() {
    let all = rules::all();
    let expected = [
        (
            "network.listeners",
            Category::Network,
            Severity::Info,
            Exposure::Local,
        ),
        (
            "network.exposed_services",
            Category::Network,
            Severity::High,
            Exposure::Internet,
        ),
        (
            "deploy.app_root",
            Category::Deploy,
            Severity::High,
            Exposure::Internet,
        ),
    ];
    for (id, category, severity, exposure) in expected {
        let r = all
            .iter()
            .find(|r| r.def.id == id)
            .unwrap_or_else(|| panic!("{id} is registered"));
        assert_eq!(r.def.category, category, "{id}");
        assert_eq!(r.def.severity, severity, "{id}");
        assert_eq!(r.def.exposure, exposure, "{id}");
        assert!(!r.def.cwe.is_empty(), "{id} has a CWE");
        assert!(
            !r.def.title.0.is_empty() && !r.def.title.1.is_empty(),
            "{id}"
        );
        assert_ne!(r.def.title.0, r.def.title.1, "{id}");
        assert!(
            !r.def.description.0.is_empty() && !r.def.description.1.is_empty(),
            "{id}"
        );
        assert_ne!(r.def.description.0, r.def.description.1, "{id}");
        assert!(
            !r.def.remediation.0.is_empty() && !r.def.remediation.1.is_empty(),
            "{id}"
        );
        assert_ne!(r.def.remediation.0, r.def.remediation.1, "{id}");
    }

    let app_root = rule("deploy.app_root");
    assert_eq!(app_root.def.group(), "deploy");
    assert_eq!(
        rules::all()
            .iter()
            .filter(|r| r.def.id == "deploy.app_root")
            .count(),
        1,
        "deploy.app_root must be registered exactly once"
    );
    let deploy_only = engine::select(&all, &["deploy".to_string()]);
    assert!(
        deploy_only.iter().any(|r| r.def.id == "deploy.app_root"),
        "deploy.app_root must be selected by --only deploy"
    );
}

#[test]
fn proc_net_parser_decodes_ipv4_ipv6_mapped_and_states() {
    let tcp = fs::read_to_string(fixture("network/proc_net/tcp")).expect("tcp fixture");
    let entries = parse_tcp(&tcp);
    assert_eq!(entries.len(), 3, "{entries:#?}");
    assert_eq!(
        entries[0],
        ProcNetEntry {
            protocol: Protocol::Tcp,
            ipv6: false,
            local_addr: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            local_port: 22,
            remote_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            remote_port: 0,
            state: 0x0A,
            uid: 0,
            inode: 101,
        }
    );
    assert!(entries[0].is_listening());
    assert_eq!(entries[1].local_addr, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    assert_eq!(entries[1].local_port, 8080);
    assert_eq!(entries[1].uid, 1000);
    assert_eq!(entries[1].inode, 102);
    assert!(entries[1].is_listening());
    // IPv4 is in native byte order: 0100000A is 10.0.0.1 on this host.
    assert_eq!(
        entries[2].local_addr,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        "native byte order"
    );
    assert_eq!(entries[2].local_port, 2375);
    assert_eq!(
        entries[2].remote_addr,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))
    );
    assert_eq!(entries[2].remote_port, 8888);
    assert_eq!(entries[2].state, 0x01);
    assert!(!entries[2].is_listening(), "state 01 is not listen");

    let tcp6 = fs::read_to_string(fixture("network/proc_net/tcp6")).expect("tcp6 fixture");
    let entries = parse_tcp6(&tcp6);
    assert_eq!(entries.len(), 3, "{entries:#?}");
    assert_eq!(
        entries[0].local_addr,
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        "four 32-bit words decode to ::1"
    );
    assert_eq!(entries[0].local_port, 22);
    assert_eq!(
        entries[1].local_addr,
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        "IPv4-mapped addresses become IPv4"
    );
    assert_eq!(entries[1].local_port, 5432);
    assert_eq!(entries[2].local_addr, IpAddr::V6(Ipv6Addr::UNSPECIFIED));
    assert_eq!(entries[2].local_port, 9443);
    assert!(entries.iter().all(|e| e.is_listening()));

    let udp = fs::read_to_string(fixture("network/proc_net/udp")).expect("udp fixture");
    let entries = parse_udp(&udp);
    assert_eq!(entries.len(), 3, "{entries:#?}");
    assert_eq!(
        entries[0].local_addr,
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 53))
    );
    assert_eq!(entries[0].local_port, 53);
    assert_eq!(entries[0].state, 0x07);
    assert!(entries[0].is_listening(), "bound UDP socket is state 07");
    assert_eq!(entries[1].local_addr, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    assert_eq!(entries[1].local_port, 11211);
    assert_eq!(entries[1].inode, 108);
    assert!(entries[1].is_listening());
    assert_eq!(entries[2].state, 0x01);
    assert!(!entries[2].is_listening(), "connected UDP is not state 07");

    let udp6 = fs::read_to_string(fixture("network/proc_net/udp6")).expect("udp6 fixture");
    let entries = parse_udp6(&udp6);
    assert_eq!(entries.len(), 1, "{entries:#?}");
    assert_eq!(entries[0].local_addr, IpAddr::V6(Ipv6Addr::LOCALHOST));
    assert_eq!(entries[0].local_port, 53);
    assert_eq!(entries[0].inode, 110);
    assert!(entries[0].is_listening());
}

#[test]
fn proc_net_parser_ignores_malformed_lines_and_rejects_bad_addresses() {
    assert_eq!(
        parse_address("0100007F", false),
        Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))
    );
    assert_eq!(
        parse_address("0000000000000000FFFF00000100007F", true),
        Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))
    );
    assert_eq!(
        parse_address("00000000000000000000000001000000", true),
        Some(IpAddr::V6(Ipv6Addr::LOCALHOST))
    );
    assert_eq!(parse_address("zzzzzzzz", false), None);
    assert_eq!(parse_address("0100007F", true), None);
    assert_eq!(parse_address("0100", false), None);

    let text = "\n  sl  local_address rem_address   st\n   0: bad\n  not-a-line\n   1: 0100007F:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 101 1 0000000000000000 100 0 0 10 0\n";
    let entries = parse_proc_net(text, Protocol::Tcp, false);
    assert_eq!(entries.len(), 1, "{entries:#?}");
    assert_eq!(entries[0].inode, 101);
    assert_eq!(parse_proc_net("", Protocol::Udp, false), Vec::new());
}

#[test]
fn process_status_and_socket_link_are_parsed() {
    let status =
        "Name:\tworker\nUmask:\t0022\nPid:\t4242\nUid:\t1000\t1000\t0\t0\nGid:\t1000\t1000\t0\t0\n";
    assert_eq!(
        parse_status(4242, status),
        Some(ProcessInfo {
            pid: 4242,
            name: "worker".to_string(),
            uid: 1000,
        })
    );
    let root_status = "Name:\tnode\nUid:\t0\t0\t0\t0\n";
    assert_eq!(
        parse_status(7, root_status),
        Some(ProcessInfo {
            pid: 7,
            name: "node".to_string(),
            uid: 0,
        })
    );
    assert_eq!(
        parse_status(7, "Name:\tnode\nUid:\t1000\t0\t1000\t1000\n"),
        Some(ProcessInfo {
            pid: 7,
            name: "node".to_string(),
            uid: 0,
        }),
        "the effective uid is the second Uid field"
    );
    assert_eq!(parse_status(7, "State:\tS\n"), None);

    assert_eq!(parse_socket_link("socket:[12345]"), Some(12345));
    assert_eq!(parse_socket_link("socket:[0]"), Some(0));
    assert_eq!(parse_socket_link("pipe:[12345]"), None);
    assert_eq!(parse_socket_link("socket:[nan]"), None);
    assert_eq!(parse_socket_link("/dev/null"), None);
}

#[test]
fn listeners_lists_listening_sockets_with_process_owner() {
    let root = copy_fixture("network/exposed_vulnerable");
    add_socket(&root, 2001, 3, 1001); // tcp 0.0.0.0:22 sshd
    add_socket(&root, 2002, 3, 1002); // tcp 0.0.0.0:2375 dockerd
    add_socket(&root, 2003, 4, 1005); // tcp 0.0.0.0:3306 node
    add_socket(&root, 2004, 5, 1007); // tcp 127.0.0.1:6379 redis-server

    let findings = run("network.listeners", &root, nonroot_uid());
    assert_eq!(findings.len(), 1, "{findings:#?}");
    let f = &findings[0];
    assert_eq!(f.rule_id, "network.listeners");
    assert_eq!(f.area, Area::Host);
    assert_eq!(f.category, Category::Network);
    assert_eq!(f.severity, Severity::Info);
    assert_eq!(f.status, Status::Info);
    assert_eq!(f.exposure, Exposure::Local);
    assert!(f.assumptions.is_empty(), "{f:#?}");
    assert_eq!(f.confidence, Confidence::High);

    let ev = evidence(&findings);
    assert!(ev.contains("tcp 0.0.0.0:2375"), "{ev}");
    assert!(ev.contains("pid=2002"), "{ev}");
    assert!(ev.contains("name=dockerd"), "{ev}");
    assert!(ev.contains("uid=0"), "{ev}");
    assert!(ev.contains("inode=1002"), "{ev}");
    assert!(ev.contains("tcp 0.0.0.0:3306"), "{ev}");
    assert!(ev.contains("name=node"), "{ev}");
    assert!(ev.contains("uid=1000"), "{ev}");
    assert!(ev.contains("tcp 127.0.0.1:6379"), "{ev}");
    assert!(ev.contains("name=redis-server"), "{ev}");
    assert!(ev.contains("tcp6 [::]:2379"), "{ev}");
    assert!(ev.contains("tcp6 127.0.0.1:5432"), "{ev}");
    assert!(ev.contains("udp 0.0.0.0:11211"), "{ev}");
    assert!(ev.contains("udp6 [::1]:53"), "{ev}");
    // Established/connected sockets are not listeners.
    assert!(!ev.contains("tcp 10.0.0.1:2375"), "{ev}");
    assert!(!ev.contains("udp 0.0.0.0:27017"), "{ev}");
}

#[test]
fn exposed_services_fails_for_sensitive_non_loopback_ports() {
    let findings = run_fixture("network.exposed_services", "exposed_vulnerable");
    let fails: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.status == Status::Fail)
        .collect();
    // 14 sensitive ports; the 8080 listener in the fixture is not one of them.
    assert_eq!(fails.len(), 14, "{findings:#?}");
    assert!(!evidence(&findings).contains("0.0.0.0:8080"));

    let mut fingerprints = BTreeSet::new();
    for f in &fails {
        assert_eq!(f.rule_id, "network.exposed_services");
        assert_eq!(f.area, Area::Host);
        assert_eq!(f.category, Category::Network);
        assert_eq!(f.exposure, Exposure::Internet);
        assert!(
            matches!(f.severity, Severity::High | Severity::Critical),
            "{f:#?}"
        );
        assert!(
            f.assumptions
                .iter()
                .any(|a| a == NO_CLOUD_FIREWALL_ASSUMPTION),
            "{f:#?}"
        );
        // Panels named only by port carry a second Assumption and Low.
        let port_only = f.assumptions.iter().any(|a| a.contains("default port"));
        let want = if port_only {
            Confidence::Low
        } else {
            Confidence::Medium
        };
        assert_eq!(f.confidence, want, "{f:#?}");
        assert!(
            fingerprints.insert(f.fingerprint.clone()),
            "duplicate fingerprint: {f:#?}"
        );
    }

    let by_endpoint = |needle: &str| -> &Finding {
        fails
            .iter()
            .find(|f| evidence(std::slice::from_ref(*f)).contains(needle))
            .unwrap_or_else(|| panic!("no exposed service Finding for {needle}: {fails:#?}"))
    };
    let docker = by_endpoint("0.0.0.0:2375");
    assert_eq!(docker.severity, Severity::Critical);
    assert!(evidence(std::slice::from_ref(docker)).contains("Docker API"));
    let etcd = by_endpoint("0.0.0.0:2379");
    assert_eq!(etcd.severity, Severity::Critical);
    assert!(evidence(std::slice::from_ref(etcd)).contains("etcd"));
    assert_eq!(by_endpoint("0.0.0.0:5432").severity, Severity::High);
    assert_ne!(by_endpoint("0.0.0.0:5432").severity, Severity::Info);
    assert!(evidence(std::slice::from_ref(by_endpoint("udp 0.0.0.0:11211"))).contains("Memcached"));
    assert!(evidence(std::slice::from_ref(by_endpoint("[::]:9443"))).contains("Portainer"));
    assert!(evidence(std::slice::from_ref(by_endpoint("0.0.0.0:23 ("))).contains("Telnet"));

    let all = evidence(&findings);
    for loopback in [
        "127.0.0.1:6379",
        "127.0.0.1:5432",
        "127.0.0.53:53",
        "10.0.0.1:2375",
        "udp 0.0.0.0:27017",
    ] {
        assert!(!all.contains(loopback), "must not report {loopback}: {all}");
    }
}

#[test]
fn exposed_services_passes_when_only_loopback_or_non_sensitive_ports_listen() {
    let findings = run_fixture("network.exposed_services", "exposed_safe");
    assert_eq!(findings.len(), 1, "{findings:#?}");
    let f = &findings[0];
    assert_eq!(f.rule_id, "network.exposed_services");
    assert_eq!(f.status, Status::Pass);
    assert_eq!(f.category, Category::Network);
    assert_eq!(f.exposure, Exposure::Internet);
    assert!(
        f.assumptions
            .iter()
            .any(|a| a == NO_CLOUD_FIREWALL_ASSUMPTION),
        "{f:#?}"
    );
    assert_eq!(f.confidence, Confidence::Medium);
    assert!(
        f.evidence.iter().any(|e| e.contains("no sensitive")),
        "{f:#?}"
    );
}

#[test]
fn exposed_services_covers_the_spec_port_list() {
    let ports = [
        2375, 2379, 23, 3306, 5432, 6379, 27017, 9200, 11211, 5900, 8000, 9000, 9443, 5050,
    ];
    let root = temp_dir("network-spec-ports");
    fs::create_dir_all(root.join("proc/net")).unwrap();
    let mut tcp = String::from(
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n",
    );
    for (i, port) in ports.iter().enumerate() {
        tcp.push_str(&tcp_line(i, "00000000", *port, "0A", 0, 5000 + i as u64));
        tcp.push('\n');
    }
    fs::write(root.join("proc/net/tcp"), tcp).unwrap();

    let findings = run("network.exposed_services", &root, nonroot_uid());
    let fails: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.status == Status::Fail)
        .collect();
    assert_eq!(fails.len(), ports.len(), "{findings:#?}");
    let all = evidence(&findings);
    for port in ports {
        assert!(
            all.contains(&format!("0.0.0.0:{port}")),
            "port {port}: {all}"
        );
    }
    assert!(
        fails
            .iter()
            .all(|f| matches!(f.severity, Severity::High | Severity::Critical))
    );
}

#[test]
fn app_root_fails_for_root_application_processes_on_non_loopback_ports() {
    let root = copy_fixture("network/app_root_vulnerable");
    for (pid, inode) in [
        (3001, 3001),
        (3002, 3002),
        (3003, 3003),
        (3004, 3004),
        (3005, 3005),
        (3006, 3006),
        (3007, 3007),
        (3008, 3008),
    ] {
        add_socket(&root, pid, 3, inode);
    }
    add_socket(&root, 3008, 4, 3009);
    add_socket(&root, 3009, 3, 3010);

    let findings = run("deploy.app_root", &root, nonroot_uid());
    let fails: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.status == Status::Fail)
        .collect();
    assert_eq!(fails.len(), 4, "{findings:#?}");
    let mut fingerprints = BTreeSet::new();
    for f in &fails {
        assert_eq!(f.rule_id, "deploy.app_root");
        assert_eq!(f.area, Area::Host);
        assert_eq!(f.category, Category::Deploy);
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.exposure, Exposure::Internet);
        assert!(
            f.assumptions
                .iter()
                .any(|a| a == NO_CLOUD_FIREWALL_ASSUMPTION),
            "{f:#?}"
        );
        assert_eq!(f.confidence, Confidence::Medium);
        assert!(
            fingerprints.insert(f.fingerprint.clone()),
            "duplicate fingerprint: {f:#?}"
        );
    }
    let ev = evidence(&findings);
    for needle in [
        "tcp 0.0.0.0:8080",
        "pid=3001",
        "name=node",
        "tcp 0.0.0.0:8081",
        "name=python3",
        "tcp 0.0.0.0:8082",
        "name=php-fpm8.2",
        "udp 0.0.0.0:8086",
        "name=deno",
    ] {
        assert!(ev.contains(needle), "{needle} missing: {ev}");
    }
    for safe in [
        "127.0.0.1:3000",
        "127.0.0.1:8085",
        "0.0.0.0:8083",
        "tcp 0.0.0.0:80:",
        "0.0.0.0:8084",
        "udp 0.0.0.0:53",
    ] {
        assert!(!ev.contains(safe), "must not report {safe}: {ev}");
    }
}

#[test]
fn app_root_fingerprint_does_not_depend_on_pid() {
    let first = copy_fixture("network/app_root_vulnerable");
    add_socket(&first, 3001, 3, 3001);
    let f1 = run("deploy.app_root", &first, nonroot_uid());
    let fp1 = f1
        .iter()
        .find(|f| f.status == Status::Fail && f.evidence.iter().any(|e| e.contains("0.0.0.0:8080")))
        .expect("first node finding")
        .fingerprint
        .clone();

    let second = copy_fixture("network/app_root_vulnerable");
    let status = fs::read_to_string(second.join("proc/3001/status")).unwrap();
    fs::create_dir_all(second.join("proc/4001")).unwrap();
    fs::write(second.join("proc/4001/status"), status).unwrap();
    add_socket(&second, 4001, 7, 3001);
    let f2 = run("deploy.app_root", &second, nonroot_uid());
    let fp2 = f2
        .iter()
        .find(|f| f.status == Status::Fail && f.evidence.iter().any(|e| e.contains("0.0.0.0:8080")))
        .expect("second node finding")
        .fingerprint
        .clone();
    assert_eq!(fp1, fp2);
}

#[test]
fn app_root_passes_when_only_loopback_non_root_webserver_or_non_app_processes_listen() {
    let root = copy_fixture("network/app_root_safe");
    for (pid, inode) in [
        (3101, 3101),
        (3102, 3102),
        (3103, 3103),
        (3104, 3104),
        (3105, 3105),
        (3106, 3106),
    ] {
        add_socket(&root, pid, 3, inode);
    }
    let findings = run("deploy.app_root", &root, nonroot_uid());
    assert_eq!(findings.len(), 1, "{findings:#?}");
    let f = &findings[0];
    assert_eq!(f.rule_id, "deploy.app_root");
    assert_eq!(f.status, Status::Pass);
    assert_eq!(f.category, Category::Deploy);
    assert_eq!(f.exposure, Exposure::Internet);
    assert!(
        f.assumptions
            .iter()
            .any(|a| a == NO_CLOUD_FIREWALL_ASSUMPTION),
        "{f:#?}"
    );
    assert_eq!(f.confidence, Confidence::Medium);
    assert!(f.evidence.iter().any(|e| e.contains("no root")), "{f:#?}");
}

#[test]
fn network_rules_skip_when_proc_net_is_unreadable_without_root() {
    for id in ["network.listeners", "network.exposed_services"] {
        let root = copy_fixture("network/exposed_safe");
        for rel in [
            "proc/net/tcp",
            "proc/net/tcp6",
            "proc/net/udp",
            "proc/net/udp6",
        ] {
            if !chmod_zero(&root.join(rel)) {
                eprintln!("skipping: process can read mode 000 files");
                return;
            }
        }
        let findings = run(id, &root, nonroot_uid());
        assert!(!findings.is_empty(), "{id}: {findings:#?}");
        for f in &findings {
            assert_eq!(f.status, Status::Skipped, "{id}: {f:#?}");
            assert!(f.needs_root, "{id}: {f:#?}");
            assert!(
                f.evidence.iter().any(|e| e.contains("needs root")),
                "{id}: {f:#?}"
            );
        }
    }
}

#[test]
fn app_root_never_passes_when_process_fds_are_unreadable() {
    let root = copy_fixture("network/app_root_safe");
    for (pid, inode) in [
        (3101, 3101),
        (3102, 3102),
        (3103, 3103),
        (3104, 3104),
        (3105, 3105),
        (3106, 3106),
    ] {
        add_socket(&root, pid, 3, inode);
    }
    let locked = root.join("proc/3101/fd");
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read_dir(&locked).is_ok() {
        let _ = fs::set_permissions(&locked, fs::Permissions::from_mode(0o755));
        eprintln!("skipping: process can list mode 000 directories");
        return;
    }
    let findings = run("deploy.app_root", &root, nonroot_uid());
    let _ = fs::set_permissions(&locked, fs::Permissions::from_mode(0o755));
    assert!(
        findings.iter().all(|f| f.status != Status::Pass),
        "{findings:#?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.status == Status::Skipped && f.needs_root),
        "{findings:#?}"
    );
}

#[test]
fn finding_text_follows_language_and_fingerprint_does_not() {
    let root = fixture("network/exposed_vulnerable");
    let runner = CannedRunner::new();
    let en_ctx = Ctx::for_test(root.clone(), nonroot_uid(), &runner);
    let id_ctx = Ctx::for_test(root, nonroot_uid(), &runner).with_lang(Lang::Id);
    let r = rule("network.exposed_services");
    let en = engine::run_rule(&r, &en_ctx);
    let id = engine::run_rule(&r, &id_ctx);
    assert_eq!(en.len(), id.len());
    for (e, i) in en.iter().zip(id.iter()) {
        assert_ne!(e.title, i.title, "{:#?}", e.evidence);
        assert_ne!(e.description, i.description, "{:#?}", e.evidence);
        assert_ne!(e.remediation, i.remediation, "{:#?}", e.evidence);
        assert_eq!(e.fingerprint, i.fingerprint);
    }
}

#[test]
fn panels_named_only_by_port_carry_an_assumption_and_8080_is_not_listed() {
    let root = temp_dir("network-port-only");
    fs::create_dir_all(root.join("proc/net")).unwrap();
    let mut tcp = String::from(
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n",
    );
    for (i, port) in [9000u16, 6379, 8080].iter().enumerate() {
        tcp.push_str(&tcp_line(i, "00000000", *port, "0A", 0, 7000 + i as u64));
        tcp.push('\n');
    }
    fs::write(root.join("proc/net/tcp"), tcp).unwrap();
    let findings = run("network.exposed_services", &root, nonroot_uid());
    let by_port = |p: &str| {
        findings
            .iter()
            .find(|f| f.status == Status::Fail && f.evidence.iter().any(|e| e.contains(p)))
    };
    let panel = by_port("0.0.0.0:9000").expect("9000 fails");
    assert!(
        panel.assumptions.iter().any(|a| a.contains("default port")),
        "{panel:#?}"
    );
    let redis = by_port("0.0.0.0:6379").expect("6379 fails");
    assert!(
        !redis.assumptions.iter().any(|a| a.contains("default port")),
        "{redis:#?}"
    );
    assert!(panel.confidence < redis.confidence, "{panel:#?} {redis:#?}");
    assert!(
        by_port("0.0.0.0:8080").is_none(),
        "8080 is a generic app port: {findings:#?}"
    );
}

#[test]
fn app_root_names_the_runtime_from_the_executable_not_the_thread_name() {
    // Node names its main thread `MainThread`, which is what `status` shows;
    // the `exe` link still points at the node binary. Seen with a root Node
    // server on 0.0.0.0:3000 in a Debian container (2026-12-17).
    let root = temp_dir("network-exe-name");
    fs::create_dir_all(root.join("proc/net")).unwrap();
    let mut tcp = String::from(
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n",
    );
    tcp.push_str(&tcp_line(0, "00000000", 3000, "0A", 0, 8801));
    tcp.push('\n');
    fs::write(root.join("proc/net/tcp"), tcp).unwrap();
    fs::create_dir_all(root.join("proc/880")).unwrap();
    fs::write(
        root.join("proc/880/status"),
        "Name:\tMainThread\nUid:\t0\t0\t0\t0\n",
    )
    .unwrap();
    symlink("/usr/local/bin/node", root.join("proc/880/exe")).unwrap();
    add_socket(&root, 880, 3, 8801);
    let findings = run("deploy.app_root", &root, nonroot_uid());
    let ev = evidence(&findings);
    assert!(
        findings.iter().any(|f| f.status == Status::Fail),
        "a root Node server must fail: {findings:#?}"
    );
    assert!(ev.contains("Node application process runs as root"), "{ev}");

    // Without the exe link the thread name alone does not name a runtime.
    fs::remove_file(root.join("proc/880/exe")).unwrap();
    let findings = run("deploy.app_root", &root, nonroot_uid());
    assert!(
        findings.iter().all(|f| f.status != Status::Fail),
        "{findings:#?}"
    );
}

const TCP_HEADER: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
const UDP_HEADER: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n";
const NET6_HEADER: &str = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";

fn write_net(root: &Path, table: &str, content: &str) {
    let dir = root.join("proc/net");
    fs::create_dir_all(&dir).expect("create proc/net");
    fs::write(dir.join(table), content).expect("write table");
}

fn complete_headers(root: &Path) {
    write_net(root, "tcp", TCP_HEADER);
    write_net(root, "tcp6", NET6_HEADER);
    write_net(root, "udp", UDP_HEADER);
    write_net(root, "udp6", NET6_HEADER);
}

fn tcp6_line(sl: usize, local: &str, port: u16, state: &str, uid: u32, inode: u64) -> String {
    format!(
        "  {sl:>2}: {local}:{} 00000000000000000000000000000000:0000 {state} 00000000:00000000 00:00000000 00000000 {uid:>5}        0 {inode} 1 0000000000000000 100 0 0 10 0",
        hex_port(port)
    )
}

fn cut_redis_row() -> &'static str {
    "   0: 00000000:18EB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0\n"
}

fn has_skip_naming(findings: &[Finding], path: &str) -> bool {
    let needle = format!("{path}:");
    findings
        .iter()
        .any(|f| f.status == Status::Skipped && f.evidence.iter().any(|e| e.contains(&needle)))
}

#[test]
fn proc_net_table_reports_header_broken_rows_and_edge_cases() {
    let header_only = fs::read_to_string(fixture("network/proc_net/header_only")).unwrap();
    let table = parse_proc_net_table(&header_only, Protocol::Tcp, false);
    assert!(table.entries.is_empty(), "{table:#?}");
    assert_eq!(table.broken_rows, 0);
    assert!(table.header_seen);
    assert!(table.is_complete());

    let empty = fs::read(fixture("network/proc_net/empty")).unwrap();
    let empty_text = String::from_utf8_lossy(&empty);
    let table = parse_proc_net_table(&empty_text, Protocol::Udp, false);
    assert!(table.entries.is_empty(), "{table:#?}");
    assert_eq!(table.broken_rows, 0);
    assert!(!table.header_seen);
    assert!(!table.is_complete());

    let damaged = fs::read_to_string(fixture("network/proc_net/damaged_tcp")).unwrap();
    let table = parse_proc_net_table(&damaged, Protocol::Tcp, false);
    assert_eq!(table.entries.len(), 1, "{table:#?}");
    assert_eq!(table.broken_rows, 1);
    assert!(table.header_seen);
    assert_eq!(table.entries[0].local_port, 6379);
    assert_eq!(table.entries[0].inode, 9001);
    assert_eq!(table.entries[0].local_addr, IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert!(!table.is_complete());
    assert_eq!(parse_proc_net(&damaged, Protocol::Tcp, false).len(), 1);

    let second = fs::read_to_string(fixture("network/proc_net/second_header")).unwrap();
    let table = parse_proc_net_table(&second, Protocol::Tcp, false);
    assert_eq!(table.broken_rows, 1);
    assert!(table.header_seen);
    assert!(table.entries.is_empty());
    assert!(!table.is_complete());

    let no_header = fs::read_to_string(fixture("network/proc_net/no_header")).unwrap();
    let table = parse_proc_net_table(&no_header, Protocol::Tcp, false);
    assert!(!table.header_seen);
    assert_eq!(table.broken_rows, 0);
    assert_eq!(table.entries.len(), 1);
    assert!(table.is_complete());

    let late_header = format!("{no_header}{header_only}");
    let table = parse_proc_net_table(&late_header, Protocol::Tcp, false);
    assert!(!table.header_seen);
    assert_eq!(table.entries.len(), 1);
    assert_eq!(table.broken_rows, 1);
    assert!(!table.is_complete());

    let crlf = fs::read_to_string(fixture("network/proc_net/crlf_blank")).unwrap();
    let table = parse_proc_net_table(&crlf, Protocol::Tcp, false);
    assert!(table.header_seen);
    assert_eq!(table.broken_rows, 0);
    assert_eq!(table.entries.len(), 1);
    assert!(table.is_complete());

    let raw = fs::read(fixture("network/proc_net/non_ascii")).unwrap();
    let text = String::from_utf8_lossy(&raw);
    let table = parse_proc_net_table(&text, Protocol::Tcp, false);
    assert!(table.header_seen);
    assert_eq!(table.entries.len(), 1);
    assert_eq!(table.broken_rows, 1);
    assert!(!table.is_complete());

    let weird = format!(
        "{TCP_HEADER}   0: caf\u{e9}:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 101\n"
    );
    let table = parse_proc_net_table(&weird, Protocol::Tcp, false);
    assert!(table.header_seen);
    assert!(table.entries.is_empty(), "{table:#?}");
    assert_eq!(table.broken_rows, 1);
}

fn case_udp_malformed(root: &Path) {
    complete_headers(root);
    write_net(root, "udp", "malformed\n");
}

fn case_all_empty(root: &Path) {
    for table in ["tcp", "tcp6", "udp", "udp6"] {
        write_net(root, table, "");
    }
}

fn case_tcp_cut(root: &Path) {
    complete_headers(root);
    write_net(root, "tcp", &format!("{TCP_HEADER}{}", cut_redis_row()));
}

fn case_tcp_good_and_cut(root: &Path) {
    complete_headers(root);
    write_net(
        root,
        "tcp",
        &format!(
            "{TCP_HEADER}{}\n{}",
            tcp_line(0, "0100007F", 6379, "0A", 0, 9101),
            cut_redis_row()
        ),
    );
}

fn case_tcp_missing(root: &Path) {
    complete_headers(root);
    fs::remove_file(root.join("proc/net/tcp")).expect("remove tcp");
}

#[test]
fn damaged_or_missing_net_tables_never_pass_all_rules() {
    type Builder = fn(&Path);
    let cases: [(&str, Builder, &[&str]); 5] = [
        ("udp_malformed", case_udp_malformed, &["/proc/net/udp"]),
        (
            "all_empty",
            case_all_empty,
            &[
                "/proc/net/tcp",
                "/proc/net/tcp6",
                "/proc/net/udp",
                "/proc/net/udp6",
            ],
        ),
        ("tcp_cut", case_tcp_cut, &["/proc/net/tcp"]),
        (
            "tcp_good_and_cut",
            case_tcp_good_and_cut,
            &["/proc/net/tcp"],
        ),
        ("tcp_missing", case_tcp_missing, &["/proc/net/tcp"]),
    ];
    for (name, build, tables) in cases {
        let root = temp_dir(&format!("network-case-{name}"));
        build(&root);
        for id in [
            "network.listeners",
            "network.exposed_services",
            "deploy.app_root",
        ] {
            let findings = run(id, &root, nonroot_uid());
            assert!(
                findings.iter().all(|f| f.status != Status::Pass),
                "{name} {id}: {findings:#?}"
            );
            let ev = evidence(&findings);
            assert!(
                !ev.contains("no listening sockets found"),
                "{name} {id}: {ev}"
            );
            for table in tables {
                assert!(
                    has_skip_naming(&findings, table),
                    "{name} {id} names {table}: {findings:#?}"
                );
            }
        }
    }
}

#[test]
fn damaged_each_table_is_skipped_one_at_a_time() {
    for table in ["tcp", "tcp6", "udp", "udp6"] {
        for id in [
            "network.listeners",
            "network.exposed_services",
            "deploy.app_root",
        ] {
            let root = temp_dir(&format!("network-damaged-{table}-{id}"));
            complete_headers(&root);
            let path = root.join("proc/net").join(table);
            let content = fs::read_to_string(&path).expect("read table");
            fs::write(&path, format!("{content}malformed\n")).expect("write damaged table");
            let findings = run(id, &root, nonroot_uid());
            assert!(
                findings.iter().all(|f| f.status != Status::Pass),
                "{table} {id}: {findings:#?}"
            );
            let ev = evidence(&findings);
            assert!(
                !ev.contains("no listening sockets found"),
                "{table} {id}: {ev}"
            );
            let named = format!("/proc/net/{table}");
            assert!(
                has_skip_naming(&findings, &named),
                "{table} {id}: {findings:#?}"
            );
            for other in ["tcp", "tcp6", "udp", "udp6"] {
                if other == table {
                    continue;
                }
                let other_path = format!("/proc/net/{other}");
                assert!(
                    !has_skip_naming(&findings, &other_path),
                    "{table} {id} must not skip {other_path}: {findings:#?}"
                );
            }
        }
    }
}

#[test]
fn tcp_damaged_with_redis_in_tcp6_gives_one_fail_and_one_skip() {
    let root = temp_dir("network-tcp6-redis");
    complete_headers(&root);
    write_net(&root, "tcp", &format!("{TCP_HEADER}{}", cut_redis_row()));
    write_net(
        &root,
        "tcp6",
        &format!(
            "{NET6_HEADER}{}\n",
            tcp6_line(0, "00000000000000000000000000000000", 6379, "0A", 0, 9301)
        ),
    );
    let findings = run("network.exposed_services", &root, nonroot_uid());
    assert_eq!(findings.len(), 2, "{findings:#?}");
    let fails: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.status == Status::Fail)
        .collect();
    let skips: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.status == Status::Skipped)
        .collect();
    assert_eq!(fails.len(), 1, "{findings:#?}");
    assert_eq!(skips.len(), 1, "{findings:#?}");
    assert!(
        evidence(std::slice::from_ref(fails[0])).contains("tcp6 [::]:6379"),
        "{findings:#?}"
    );
    assert!(has_skip_naming(&findings, "/proc/net/tcp"), "{findings:#?}");
    assert!(
        !has_skip_naming(&findings, "/proc/net/tcp6"),
        "{findings:#?}"
    );
}

#[test]
fn header_only_tables_and_missing_ipv6_pass() {
    for with_ipv6 in [true, false] {
        let root = temp_dir(&format!("network-header-only-{with_ipv6}"));
        if with_ipv6 {
            complete_headers(&root);
        } else {
            write_net(&root, "tcp", TCP_HEADER);
            write_net(&root, "udp", UDP_HEADER);
        }
        let exposed = run("network.exposed_services", &root, nonroot_uid());
        assert_eq!(exposed.len(), 1, "{with_ipv6}: {exposed:#?}");
        assert_eq!(exposed[0].status, Status::Pass);
        assert!(
            exposed[0]
                .evidence
                .iter()
                .any(|e| e.contains("no sensitive")),
            "{exposed:#?}"
        );

        let app = run("deploy.app_root", &root, nonroot_uid());
        assert_eq!(app.len(), 1, "{with_ipv6}: {app:#?}");
        assert_eq!(app[0].status, Status::Pass);
        assert!(
            app[0].evidence.iter().any(|e| e.contains("no root")),
            "{app:#?}"
        );

        let listeners = run("network.listeners", &root, nonroot_uid());
        assert_eq!(listeners.len(), 1, "{with_ipv6}: {listeners:#?}");
        assert_eq!(listeners[0].status, Status::Info);
        assert!(
            listeners[0]
                .evidence
                .iter()
                .any(|e| e.contains("no listening sockets found")),
            "{listeners:#?}"
        );
    }
}

#[test]
fn good_row_without_header_is_used_and_not_skipped() {
    let root = temp_dir("network-no-header");
    complete_headers(&root);
    write_net(
        &root,
        "tcp",
        &format!("{}\n", tcp_line(0, "00000000", 6379, "0A", 0, 9401)),
    );

    let exposed = run("network.exposed_services", &root, nonroot_uid());
    assert_eq!(exposed.len(), 1, "{exposed:#?}");
    assert_eq!(exposed[0].status, Status::Fail);
    assert!(evidence(&exposed).contains("0.0.0.0:6379"), "{exposed:#?}");

    let listeners = run("network.listeners", &root, nonroot_uid());
    assert_eq!(listeners.len(), 1, "{listeners:#?}");
    assert_eq!(listeners[0].status, Status::Info);
    assert!(
        evidence(&listeners).contains("tcp 0.0.0.0:6379"),
        "{listeners:#?}"
    );
}

#[test]
fn status_without_name_or_uid_prevents_pass_and_adds_proc_skip() {
    for status in ["Uid:\t0\t0\t0\t0\n", "Name:\tnode\n"] {
        let root = temp_dir("network-bad-status");
        complete_headers(&root);
        write_net(
            &root,
            "tcp",
            &format!(
                "{TCP_HEADER}{}\n",
                tcp_line(0, "00000000", 3000, "0A", 0, 9501)
            ),
        );
        fs::create_dir_all(root.join("proc/950")).unwrap();
        fs::write(root.join("proc/950/status"), status).unwrap();
        add_socket(&root, 950, 3, 9501);

        let app = run("deploy.app_root", &root, nonroot_uid());
        assert!(
            app.iter().all(|f| f.status != Status::Pass),
            "{status:?}: {app:#?}"
        );
        assert!(has_skip_naming(&app, "/proc"), "{status:?}: {app:#?}");

        let listeners = run("network.listeners", &root, nonroot_uid());
        assert!(
            has_skip_naming(&listeners, "/proc"),
            "{status:?}: {listeners:#?}"
        );
    }
}

#[test]
fn broken_row_content_is_never_in_a_finding() {
    let marker = "FAKE_row_content";
    let root = temp_dir("network-broken-marker");
    complete_headers(&root);
    write_net(
        &root,
        "tcp",
        &format!(
            "{TCP_HEADER}   0: 00000000:18EB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 {marker}\n"
        ),
    );
    for id in [
        "network.listeners",
        "network.exposed_services",
        "deploy.app_root",
    ] {
        let findings = run(id, &root, nonroot_uid());
        assert!(!findings.is_empty(), "{id}");
        for f in &findings {
            let json = serde_json::to_string(f).expect("finding json");
            assert!(!json.contains(marker), "{id}: {json}");
        }
    }
}

#[test]
fn hardening_score_has_no_passed_weight_from_damaged_tables() {
    let root = temp_dir("network-damaged-score");
    for table in ["tcp", "tcp6", "udp", "udp6"] {
        let header = match table {
            "tcp" => TCP_HEADER,
            "udp" => UDP_HEADER,
            _ => NET6_HEADER,
        };
        write_net(&root, table, &format!("{header}malformed\n"));
    }
    let runner = CannedRunner::new();
    let ctx = Ctx::for_test(root, nonroot_uid(), &runner);
    let ids = [
        "network.listeners",
        "network.exposed_services",
        "deploy.app_root",
    ];
    let selected: Vec<Rule> = rules::all()
        .into_iter()
        .filter(|r| ids.contains(&r.def.id))
        .collect();
    assert_eq!(selected.len(), 3);
    let report = engine::scan(&ctx, &selected, |_| Ok(())).expect("scan");
    assert!(
        report.findings.iter().all(|f| f.status != Status::Pass),
        "{:#?}",
        report.findings
    );
    assert_eq!(
        hardening_score(&report.findings, Area::Host),
        None,
        "{:#?}",
        report.findings
    );
}

#[test]
fn damaged_table_keeps_good_rows_for_all_rules() {
    let root = temp_dir("network-damaged-keeps-good");
    complete_headers(&root);
    fs::create_dir_all(root.join("proc/4101")).unwrap();
    fs::write(
        root.join("proc/4101/status"),
        "Name:\tnode\nUid:\t0\t0\t0\t0\n",
    )
    .unwrap();
    add_socket(&root, 4101, 3, 9602);
    write_net(
        &root,
        "tcp",
        &format!(
            "{TCP_HEADER}{}\n{}\n{}",
            tcp_line(0, "00000000", 6379, "0A", 0, 9601),
            tcp_line(1, "00000000", 8080, "0A", 0, 9602),
            cut_redis_row()
        ),
    );

    let exposed = run("network.exposed_services", &root, nonroot_uid());
    let exposed_fails: Vec<&Finding> = exposed
        .iter()
        .filter(|f| f.status == Status::Fail)
        .collect();
    assert_eq!(exposed_fails.len(), 1, "{exposed:#?}");
    assert!(
        evidence(std::slice::from_ref(exposed_fails[0])).contains("0.0.0.0:6379"),
        "{exposed:#?}"
    );
    assert_eq!(
        exposed
            .iter()
            .filter(|f| f.status == Status::Skipped)
            .count(),
        1,
        "{exposed:#?}"
    );
    assert!(has_skip_naming(&exposed, "/proc/net/tcp"), "{exposed:#?}");

    let listeners = run("network.listeners", &root, nonroot_uid());
    let listeners_ev = evidence(&listeners);
    assert!(listeners_ev.contains("tcp 0.0.0.0:6379"), "{listeners:#?}");
    assert!(listeners_ev.contains("tcp 0.0.0.0:8080"), "{listeners:#?}");
    assert_eq!(
        listeners
            .iter()
            .filter(|f| f.status == Status::Info)
            .count(),
        1,
        "{listeners:#?}"
    );
    assert!(
        has_skip_naming(&listeners, "/proc/net/tcp"),
        "{listeners:#?}"
    );

    let app = run("deploy.app_root", &root, nonroot_uid());
    let app_fails: Vec<&Finding> = app.iter().filter(|f| f.status == Status::Fail).collect();
    assert_eq!(app_fails.len(), 1, "{app:#?}");
    assert!(
        evidence(std::slice::from_ref(app_fails[0])).contains("0.0.0.0:8080"),
        "{app:#?}"
    );
    assert_eq!(
        app.iter().filter(|f| f.status == Status::Skipped).count(),
        1,
        "{app:#?}"
    );
    assert!(has_skip_naming(&app, "/proc/net/tcp"), "{app:#?}");
}

#[test]
fn app_root_skips_next_to_a_redis_fail_on_a_damaged_table() {
    let root = temp_dir("network-app-root-redis-broken");
    complete_headers(&root);
    write_net(
        &root,
        "tcp",
        &format!(
            "{TCP_HEADER}{}\n{}",
            tcp_line(0, "00000000", 6379, "0A", 0, 9701),
            cut_redis_row()
        ),
    );
    let exposed = run("network.exposed_services", &root, nonroot_uid());
    assert!(
        exposed.iter().any(|f| f.status == Status::Fail
            && evidence(std::slice::from_ref(f)).contains("0.0.0.0:6379")),
        "{exposed:#?}"
    );
    assert!(has_skip_naming(&exposed, "/proc/net/tcp"), "{exposed:#?}");

    let app = run("deploy.app_root", &root, nonroot_uid());
    assert!(app.iter().all(|f| f.status != Status::Pass), "{app:#?}");
    assert!(has_skip_naming(&app, "/proc/net/tcp"), "{app:#?}");
}

/// A table with no broken row has to say what is wrong with it.
#[test]
fn skipped_text_tells_a_missing_table_from_an_empty_one() {
    let root = temp_dir("network-skip-text");
    fs::create_dir_all(root.join("proc/net")).unwrap();
    fs::write(root.join("proc/net/udp"), "").unwrap();
    let found = evidence(&run("network.exposed_services", &root, nonroot_uid()));
    assert!(found.contains("/proc/net/tcp: table not found"), "{found}");
    assert!(
        found.contains("/proc/net/udp: table is empty, without a header"),
        "{found}"
    );
    assert!(!found.contains("0 row(s)"), "{found}");
}
