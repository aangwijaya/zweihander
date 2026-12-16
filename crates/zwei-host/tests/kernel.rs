//! M7.6 acceptance: the kernel.sysctl baseline Rule.

mod common;

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use common::{copy_fixture, fixture, my_uid, temp_dir};
use zwei_core::{Area, Category, Confidence, Exposure, Finding, Lang, Severity, Status};
use zwei_host::Ctx;
use zwei_host::engine::{self, Rule};
use zwei_host::rules;
use zwei_host::runner::CannedRunner;

const KEYS: [(&str, &str, Severity); 14] = [
    (
        "/proc/sys/kernel/randomize_va_space",
        "kernel.randomize_va_space",
        Severity::High,
    ),
    (
        "/proc/sys/kernel/kptr_restrict",
        "kernel.kptr_restrict",
        Severity::Medium,
    ),
    (
        "/proc/sys/kernel/dmesg_restrict",
        "kernel.dmesg_restrict",
        Severity::Low,
    ),
    (
        "/proc/sys/kernel/yama/ptrace_scope",
        "kernel.yama.ptrace_scope",
        Severity::Medium,
    ),
    (
        "/proc/sys/fs/protected_symlinks",
        "fs.protected_symlinks",
        Severity::Medium,
    ),
    (
        "/proc/sys/fs/protected_hardlinks",
        "fs.protected_hardlinks",
        Severity::Medium,
    ),
    (
        "/proc/sys/fs/suid_dumpable",
        "fs.suid_dumpable",
        Severity::High,
    ),
    (
        "/proc/sys/net/ipv4/tcp_syncookies",
        "net.ipv4.tcp_syncookies",
        Severity::Medium,
    ),
    (
        "/proc/sys/net/ipv4/conf/all/accept_redirects",
        "net.ipv4.conf.all.accept_redirects",
        Severity::Medium,
    ),
    (
        "/proc/sys/net/ipv4/conf/all/send_redirects",
        "net.ipv4.conf.all.send_redirects",
        Severity::Medium,
    ),
    (
        "/proc/sys/net/ipv4/conf/all/accept_source_route",
        "net.ipv4.conf.all.accept_source_route",
        Severity::High,
    ),
    (
        "/proc/sys/net/ipv4/conf/all/rp_filter",
        "net.ipv4.conf.all.rp_filter",
        Severity::Medium,
    ),
    (
        "/proc/sys/net/ipv4/ip_forward",
        "net.ipv4.ip_forward",
        Severity::Low,
    ),
    (
        "/proc/sys/kernel/unprivileged_bpf_disabled",
        "kernel.unprivileged_bpf_disabled",
        Severity::High,
    ),
];

fn nonroot_uid() -> u32 {
    let uid = my_uid();
    if uid == 0 { 65534 } else { uid }
}

fn rule() -> Rule {
    rules::all()
        .into_iter()
        .find(|r| r.def.id == "kernel.sysctl")
        .unwrap_or_else(|| panic!("Rule kernel.sysctl is registered"))
}

fn run(root: &Path, euid: u32) -> Vec<Finding> {
    let runner = CannedRunner::new();
    let ctx = Ctx::for_test(root.to_path_buf(), euid, &runner);
    engine::run_rule(&rule(), &ctx)
}

fn find<'a>(findings: &'a [Finding], path: &str) -> &'a Finding {
    findings
        .iter()
        .find(|f| f.evidence.iter().any(|e| e.contains(path)))
        .unwrap_or_else(|| panic!("no Finding for {path}: {findings:#?}"))
}

fn evidence(f: &Finding) -> String {
    f.evidence.join("\n")
}

fn write_value(root: &Path, path: &str, value: &str) {
    let full = root.join(path.trim_start_matches('/'));
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).expect("mkdir sysctl parent");
    }
    fs::write(full, value).expect("write sysctl value");
}

#[test]
fn sysctl_rule_has_baseline_metadata_and_bilingual_text() {
    let r = rule();
    assert_eq!(r.def.category, Category::Kernel);
    assert_eq!(r.def.group(), "kernel");
    assert_eq!(r.def.exposure, Exposure::Local);
    assert!(matches!(
        r.def.severity,
        Severity::Low | Severity::Medium | Severity::High
    ));
    assert!(!r.def.cwe.is_empty());
    assert!(!r.def.title.0.is_empty() && !r.def.title.1.is_empty());
    assert_ne!(r.def.title.0, r.def.title.1);
    assert!(!r.def.description.0.is_empty() && !r.def.description.1.is_empty());
    assert_ne!(r.def.description.0, r.def.description.1);
    assert!(!r.def.remediation.0.is_empty() && !r.def.remediation.1.is_empty());
    assert_ne!(r.def.remediation.0, r.def.remediation.1);
}

#[test]
fn vulnerable_fixture_fails_every_baseline_key_once() {
    let findings = run(&fixture("kernel/sysctl_vulnerable"), nonroot_uid());
    assert_eq!(findings.len(), KEYS.len(), "{findings:#?}");

    let mut fingerprints = BTreeSet::new();
    for (path, key, severity) in KEYS {
        let f = find(&findings, path);
        assert_eq!(f.rule_id, "kernel.sysctl", "{path}");
        assert_eq!(f.area, Area::Host, "{path}");
        assert_eq!(f.category, Category::Kernel, "{path}");
        assert_eq!(f.exposure, Exposure::Local, "{path}");
        assert_eq!(f.status, Status::Fail, "{path}: {f:#?}");
        assert_eq!(f.severity, severity, "{path}");
        assert_eq!(f.confidence, Confidence::High, "{path}");
        assert!(f.assumptions.is_empty(), "{path}: {f:#?}");
        assert!(!f.needs_root, "{path}");
        assert!(!f.cwe.is_empty(), "{path}");
        assert!(!f.title.is_empty(), "{path}");
        assert!(!f.description.is_empty(), "{path}");
        assert!(!f.remediation.is_empty(), "{path}");
        assert!(
            fingerprints.insert(f.fingerprint.clone()),
            "duplicate fingerprint for {path}"
        );
        let ev = evidence(f);
        assert!(ev.contains(path), "{path}: {ev}");
        assert!(ev.contains(key), "{path}: {ev}");
        assert!(ev.contains("baseline"), "{path}: {ev}");
    }
    assert!(evidence(find(&findings, "/proc/sys/net/ipv4/ip_forward")).contains("= 1"));
    assert!(evidence(find(&findings, "/proc/sys/fs/suid_dumpable")).contains("= 2"));
}

#[test]
fn safe_fixture_passes_every_baseline_key() {
    let findings = run(&fixture("kernel/sysctl_safe"), nonroot_uid());
    assert_eq!(findings.len(), KEYS.len(), "{findings:#?}");
    for (path, key, severity) in KEYS {
        let f = find(&findings, path);
        assert_eq!(f.status, Status::Pass, "{path}: {f:#?}");
        assert_eq!(f.severity, severity, "{path}");
        assert_eq!(f.confidence, Confidence::High, "{path}");
        assert!(f.assumptions.is_empty(), "{path}: {f:#?}");
        let ev = evidence(f);
        assert!(ev.contains(path), "{path}: {ev}");
        assert!(ev.contains(key), "{path}: {ev}");
    }
    assert!(evidence(find(&findings, "/proc/sys/kernel/randomize_va_space")).contains("= 2"));
}

#[test]
fn minimum_keys_accept_higher_values_and_exact_keys_reject_other_values() {
    let root = copy_fixture("kernel/sysctl_safe");
    for (path, value) in [
        ("/proc/sys/kernel/kptr_restrict", "2\n"),
        ("/proc/sys/kernel/yama/ptrace_scope", "3\n"),
        ("/proc/sys/net/ipv4/conf/all/rp_filter", "2\n"),
        ("/proc/sys/kernel/unprivileged_bpf_disabled", "2\n"),
    ] {
        write_value(&root, path, value);
    }
    let findings = run(&root, nonroot_uid());
    assert_eq!(findings.len(), KEYS.len(), "{findings:#?}");
    assert!(
        findings.iter().all(|f| f.status == Status::Pass),
        "{findings:#?}"
    );

    let exact_keys = [
        ("/proc/sys/kernel/randomize_va_space", "1\n"),
        ("/proc/sys/kernel/dmesg_restrict", "2\n"),
        ("/proc/sys/fs/protected_symlinks", "2\n"),
        ("/proc/sys/fs/protected_hardlinks", "2\n"),
        ("/proc/sys/fs/suid_dumpable", "1\n"),
        ("/proc/sys/net/ipv4/tcp_syncookies", "2\n"),
        ("/proc/sys/net/ipv4/conf/all/accept_redirects", "2\n"),
        ("/proc/sys/net/ipv4/conf/all/send_redirects", "2\n"),
        ("/proc/sys/net/ipv4/conf/all/accept_source_route", "2\n"),
        ("/proc/sys/net/ipv4/ip_forward", "1\n"),
    ];
    for (path, value) in exact_keys {
        write_value(&root, path, value);
    }
    let findings = run(&root, nonroot_uid());
    assert_eq!(findings.len(), KEYS.len(), "{findings:#?}");
    let fails: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.status == Status::Fail)
        .collect();
    assert_eq!(fails.len(), exact_keys.len(), "{findings:#?}");
    for (path, value) in exact_keys {
        let f = find(&findings, path);
        assert_eq!(f.status, Status::Fail, "{path}");
        let shown = value.trim();
        assert!(
            evidence(f).contains(&format!("= {shown}")),
            "{path}: {f:#?}"
        );
    }
    for path in [
        "/proc/sys/kernel/kptr_restrict",
        "/proc/sys/kernel/yama/ptrace_scope",
        "/proc/sys/net/ipv4/conf/all/rp_filter",
        "/proc/sys/kernel/unprivileged_bpf_disabled",
    ] {
        assert_eq!(find(&findings, path).status, Status::Pass, "{path}");
    }
}

#[test]
fn missing_invalid_and_unreadable_keys_are_skipped_not_failed() {
    let root = temp_dir("kernel-missing");
    write_value(&root, "/proc/sys/kernel/randomize_va_space", "2\n");
    let findings = run(&root, nonroot_uid());
    assert_eq!(findings.len(), KEYS.len(), "{findings:#?}");
    assert_eq!(
        find(&findings, "/proc/sys/kernel/randomize_va_space").status,
        Status::Pass
    );
    for (path, _, _) in KEYS {
        let f = find(&findings, path);
        if path == "/proc/sys/kernel/randomize_va_space" {
            continue;
        }
        assert_eq!(f.status, Status::Skipped, "{path}: {f:#?}");
        assert!(evidence(f).contains("not found"), "{path}: {f:#?}");
    }
    assert!(
        findings.iter().all(|f| f.status != Status::Fail),
        "{findings:#?}"
    );

    write_value(&root, "/proc/sys/kernel/randomize_va_space", "abc\n");
    let findings = run(&root, nonroot_uid());
    let f = find(&findings, "/proc/sys/kernel/randomize_va_space");
    assert_eq!(f.status, Status::Fail, "{f:#?}");
    assert!(evidence(f).contains("abc"), "{f:#?}");

    let root = copy_fixture("kernel/sysctl_safe");
    let secret = root.join("proc/sys/kernel/kptr_restrict");
    fs::set_permissions(&secret, fs::Permissions::from_mode(0o000)).expect("chmod 000");
    if fs::read(&secret).is_ok() {
        eprintln!("skipping needs-root assertion: running with permission override");
        return;
    }
    let findings = run(&root, nonroot_uid());
    let f = find(&findings, "/proc/sys/kernel/kptr_restrict");
    assert_eq!(f.status, Status::Skipped, "{f:#?}");
    assert!(f.needs_root, "{f:#?}");
    assert!(evidence(f).contains("needs root"), "{f:#?}");
    assert_eq!(
        find(&findings, "/proc/sys/kernel/randomize_va_space").status,
        Status::Pass
    );
}

#[test]
fn text_follows_lang_and_docker_notes_are_present() {
    let root = fixture("kernel/sysctl_vulnerable");
    let runner = CannedRunner::new();
    let r = rule();
    let en_ctx = Ctx::for_test(root.clone(), nonroot_uid(), &runner);
    let id_ctx = Ctx::for_test(root, nonroot_uid(), &runner).with_lang(Lang::Id);
    let en = engine::run_rule(&r, &en_ctx);
    let id = engine::run_rule(&r, &id_ctx);
    assert_eq!(en.len(), KEYS.len(), "{en:#?}");
    assert_eq!(id.len(), KEYS.len(), "{id:#?}");
    for (path, _, _) in KEYS {
        let e = find(&en, path);
        let i = find(&id, path);
        assert_eq!(e.fingerprint, i.fingerprint, "{path}");
        assert_ne!(e.title, i.title, "{path}");
        assert_ne!(e.description, i.description, "{path}");
        assert_ne!(e.remediation, i.remediation, "{path}");
    }
    for path in [
        "/proc/sys/net/ipv4/ip_forward",
        "/proc/sys/net/ipv4/conf/all/send_redirects",
    ] {
        for finding in [find(&en, path), find(&id, path)] {
            let lower = finding.description.to_ascii_lowercase();
            assert!(lower.contains("docker"), "{path}: {lower}");
            assert!(lower.contains("router"), "{path}: {lower}");
            assert!(lower.contains('1'), "{path}: {lower}");
        }
    }
}
