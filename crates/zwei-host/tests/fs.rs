//! M7.4 acceptance: filesystem Rules and walk limits.

mod common;

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

use common::{copy_fixture, my_uid, temp_dir};
use zwei_core::{Area, Category, Exposure, Finding, Severity, Status};
use zwei_host::Ctx;
use zwei_host::WalkLimits;
use zwei_host::engine::{self, Rule};
use zwei_host::rules;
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

fn set_mode(root: &Path, rel: &str, mode: u32) {
    fs::set_permissions(root.join(rel), fs::Permissions::from_mode(mode)).expect("chmod");
}

fn fail_evidence(findings: &[Finding]) -> String {
    findings
        .iter()
        .filter(|f| f.status == Status::Fail)
        .flat_map(|f| f.evidence.iter().cloned())
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn rules_have_spec_metadata_and_bilingual_text() {
    let expected = [
        ("fs.suid_dangerous", Severity::Critical),
        ("fs.suid_unknown", Severity::Medium),
        ("fs.world_writable_etc", Severity::High),
        ("fs.tmp_sticky", Severity::Medium),
    ];
    let all = rules::all();
    for (id, severity) in expected {
        let r = all
            .iter()
            .find(|r| r.def.id == id)
            .unwrap_or_else(|| panic!("{id} is registered"));
        assert_eq!(r.def.category, Category::Filesystem, "{id}");
        assert_eq!(r.def.severity, severity, "{id}");
        assert_eq!(r.def.exposure, Exposure::Local, "{id}");
        assert!(!r.def.cwe.is_empty(), "{id} has a CWE");
        assert!(!r.def.title.0.is_empty(), "{id}");
        assert!(!r.def.title.1.is_empty(), "{id}");
        assert_ne!(r.def.title.0, r.def.title.1, "{id}");
        assert!(!r.def.description.0.is_empty(), "{id}");
        assert!(!r.def.description.1.is_empty(), "{id}");
        assert!(!r.def.remediation.0.is_empty(), "{id}");
        assert!(!r.def.remediation.1.is_empty(), "{id}");
    }
    let ids: Vec<&str> = all
        .iter()
        .filter(|r| r.def.group() == "fs")
        .map(|r| r.def.id)
        .collect();
    for id in [
        "fs.suid_dangerous",
        "fs.suid_unknown",
        "fs.world_writable_etc",
        "fs.tmp_sticky",
    ] {
        assert!(ids.contains(&id), "{id} missing from {ids:?}");
    }
}

#[test]
fn suid_dangerous_fails_for_gtfobins_and_temp_suid_or_sgid() {
    let root = copy_fixture("fs/suid_dangerous_vulnerable");
    set_mode(&root, "usr/bin/bash", 0o4755);
    set_mode(&root, "usr/bin/passwd", 0o4755);
    set_mode(&root, "opt/tools/python3", 0o4755);
    set_mode(&root, "home/alice/bin/zsh", 0o4755);
    set_mode(&root, "srv/app/bin/perl", 0o4755);
    set_mode(&root, "tmp/dropper", 0o4755);
    set_mode(&root, "var/tmp/sgid-tool", 0o2755);
    set_mode(&root, "dev/shm/shm-tool", 0o4755);

    let findings = run("fs.suid_dangerous", &root, nonroot_uid());
    let fails: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.status == Status::Fail)
        .collect();
    assert_eq!(fails.len(), 7, "{findings:#?}");
    for f in &fails {
        assert_eq!(f.severity, Severity::Critical);
        assert_eq!(f.exposure, Exposure::Local);
        assert_eq!(f.category, Category::Filesystem);
        assert_eq!(f.area, Area::Host);
    }
    let evidence = fail_evidence(&findings);
    for path in [
        "/usr/bin/bash",
        "/opt/tools/python3",
        "/home/alice/bin/zsh",
        "/srv/app/bin/perl",
        "/tmp/dropper",
        "/var/tmp/sgid-tool",
        "/dev/shm/shm-tool",
    ] {
        assert!(evidence.contains(path), "{path} not reported: {evidence}");
    }
    assert!(evidence.contains("SUID"), "{evidence}");
    assert!(evidence.contains("SGID"), "{evidence}");
    assert!(!evidence.contains("/usr/bin/passwd"), "{evidence}");
}

#[test]
fn suid_dangerous_passes_when_only_allowlisted_or_unprivileged_files_exist() {
    let root = copy_fixture("fs/suid_dangerous_safe");
    for rel in [
        "usr/bin/passwd",
        "usr/bin/sudo",
        "usr/bin/mount",
        "usr/bin/ping",
        "usr/bin/pkexec",
    ] {
        set_mode(&root, rel, 0o4755);
    }
    set_mode(&root, "usr/bin/bash", 0o755);
    for rel in ["tmp/normal", "var/tmp/normal", "dev/shm/normal"] {
        set_mode(&root, rel, 0o644);
    }

    let findings = run("fs.suid_dangerous", &root, nonroot_uid());
    assert_eq!(findings.len(), 1, "{findings:#?}");
    let f = &findings[0];
    assert_eq!(f.status, Status::Pass);
    assert_eq!(f.severity, Severity::Critical);
    assert_eq!(f.exposure, Exposure::Local);
    assert!(
        f.evidence.iter().any(|e| e.contains("no dangerous")),
        "{:?}",
        f.evidence
    );
}

#[test]
fn suid_unknown_fails_for_binaries_outside_the_allowlist() {
    let root = copy_fixture("fs/suid_unknown_vulnerable");
    set_mode(&root, "usr/bin/passwd", 0o4755);
    set_mode(&root, "usr/local/bin/custom-helper", 0o4755);
    set_mode(&root, "opt/app/sgid-helper", 0o2755);
    set_mode(&root, "home/alice/sudo", 0o4755);

    let findings = run("fs.suid_unknown", &root, nonroot_uid());
    let fails: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.status == Status::Fail)
        .collect();
    assert_eq!(fails.len(), 3, "{findings:#?}");
    for f in &fails {
        assert_eq!(f.severity, Severity::Medium);
        assert_eq!(f.exposure, Exposure::Local);
        assert_eq!(f.category, Category::Filesystem);
    }
    let evidence = fail_evidence(&findings);
    for path in [
        "/usr/local/bin/custom-helper",
        "/opt/app/sgid-helper",
        "/home/alice/sudo",
    ] {
        assert!(evidence.contains(path), "{path} not reported: {evidence}");
    }
    assert!(!evidence.contains("/usr/bin/passwd"), "{evidence}");
}

#[test]
fn suid_unknown_passes_when_every_binary_is_allowlisted() {
    let root = copy_fixture("fs/suid_unknown_safe");
    for rel in [
        "usr/bin/passwd",
        "usr/bin/sudo",
        "usr/bin/su",
        "usr/bin/mount",
        "usr/bin/ping",
        "usr/bin/pkexec",
    ] {
        set_mode(&root, rel, 0o4755);
    }
    for rel in ["usr/bin/wall", "usr/bin/crontab"] {
        set_mode(&root, rel, 0o2755);
    }

    let findings = run("fs.suid_unknown", &root, nonroot_uid());
    assert_eq!(findings.len(), 1, "{findings:#?}");
    let f = &findings[0];
    assert_eq!(f.status, Status::Pass);
    assert_eq!(f.severity, Severity::Medium);
    assert_eq!(f.exposure, Exposure::Local);
    assert!(
        f.evidence.iter().any(|e| e.contains("allowlist")),
        "{:?}",
        f.evidence
    );
}

#[test]
fn world_writable_etc_fails_for_world_writable_files_and_ignores_symlinks() {
    let root = copy_fixture("fs/world_writable_etc_vulnerable");
    set_mode(&root, "etc/app.conf", 0o666);
    set_mode(&root, "etc/sub/other.conf", 0o646);
    set_mode(&root, "etc/ok.conf", 0o644);
    symlink(root.join("etc/app.conf"), root.join("etc/link")).unwrap();

    let findings = run("fs.world_writable_etc", &root, nonroot_uid());
    let fails: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.status == Status::Fail)
        .collect();
    assert_eq!(fails.len(), 2, "{findings:#?}");
    for f in &fails {
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.exposure, Exposure::Local);
        assert_eq!(f.category, Category::Filesystem);
    }
    let evidence = fail_evidence(&findings);
    assert!(evidence.contains("/etc/app.conf"), "{evidence}");
    assert!(evidence.contains("/etc/sub/other.conf"), "{evidence}");
    assert!(evidence.contains("0666"), "{evidence}");
    assert!(evidence.contains("0646"), "{evidence}");
    assert!(!evidence.contains("/etc/link"), "{evidence}");
    assert!(!evidence.contains("/etc/ok.conf"), "{evidence}");
}

#[test]
fn world_writable_etc_passes_when_only_owner_or_group_writable() {
    let root = copy_fixture("fs/world_writable_etc_safe");
    set_mode(&root, "etc/app.conf", 0o644);
    set_mode(&root, "etc/sub/other.conf", 0o640);
    set_mode(&root, "etc/ok.conf", 0o664);

    let findings = run("fs.world_writable_etc", &root, nonroot_uid());
    assert_eq!(findings.len(), 1, "{findings:#?}");
    let f = &findings[0];
    assert_eq!(f.status, Status::Pass);
    assert_eq!(f.severity, Severity::High);
    assert_eq!(f.exposure, Exposure::Local);
}

#[test]
fn tmp_sticky_checks_each_temp_directory() {
    let root = copy_fixture("fs/tmp_sticky_vulnerable");
    set_mode(&root, "tmp", 0o777);
    set_mode(&root, "var/tmp", 0o1777);
    set_mode(&root, "dev/shm", 0o777);

    let findings = run("fs.tmp_sticky", &root, nonroot_uid());
    assert_eq!(findings.len(), 3, "{findings:#?}");
    let fails: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.status == Status::Fail)
        .collect();
    assert_eq!(fails.len(), 2, "{findings:#?}");
    for f in &findings {
        assert_eq!(f.severity, Severity::Medium);
        assert_eq!(f.exposure, Exposure::Local);
        assert_eq!(f.category, Category::Filesystem);
    }
    let evidence: String = findings
        .iter()
        .flat_map(|f| f.evidence.iter().cloned())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(evidence.contains("/tmp"), "{evidence}");
    assert!(evidence.contains("/var/tmp"), "{evidence}");
    assert!(evidence.contains("/dev/shm"), "{evidence}");
    assert!(evidence.contains("0777"), "{evidence}");
    assert!(evidence.contains("1777"), "{evidence}");
    assert!(evidence.contains("sticky"), "{evidence}");

    let safe_root = copy_fixture("fs/tmp_sticky_safe");
    for rel in ["tmp", "var/tmp", "dev/shm"] {
        set_mode(&safe_root, rel, 0o1777);
    }
    let safe = run("fs.tmp_sticky", &safe_root, nonroot_uid());
    assert_eq!(safe.len(), 3, "{safe:#?}");
    assert!(safe.iter().all(|f| f.status == Status::Pass), "{safe:#?}");
}

#[test]
fn walk_does_not_follow_a_symlink_loop_and_stops_at_the_entry_cap() {
    let root = temp_dir("fs-walk-loop");
    fs::create_dir_all(root.join("srv/app/sub")).unwrap();
    fs::write(root.join("srv/app/a"), "a").unwrap();
    fs::write(root.join("srv/app/sub/b"), "b").unwrap();
    symlink(root.join("srv"), root.join("srv/app/loop")).unwrap();
    symlink(root.join("srv/app"), root.join("srv/loop2")).unwrap();

    let runner = CannedRunner::new();
    let ctx = Ctx::for_test(root.clone(), nonroot_uid(), &runner);
    let walk = ctx.walk(Path::new("/srv"), &WalkLimits::default());
    let paths: Vec<String> = walk
        .entries
        .iter()
        .map(|e| e.path.display().to_string())
        .collect();
    assert!(!walk.truncated, "{paths:?}");
    assert!(paths.contains(&"/srv/app/a".to_string()), "{paths:?}");
    assert!(paths.contains(&"/srv/app/sub/b".to_string()), "{paths:?}");
    assert!(paths.contains(&"/srv/app/loop".to_string()), "{paths:?}");
    assert!(paths.contains(&"/srv/loop2".to_string()), "{paths:?}");
    assert!(
        paths.iter().all(|p| !p.contains("loop/")),
        "walk descended into a symlink loop: {paths:?}"
    );
    assert!(walk.entries.len() < 20, "{paths:?}");

    let cap_root = temp_dir("fs-walk-cap");
    fs::create_dir_all(cap_root.join("srv/many")).unwrap();
    for i in 0..6 {
        fs::write(cap_root.join(format!("srv/many/f{i}")), "x").unwrap();
    }
    let cap_ctx = Ctx::for_test(cap_root, nonroot_uid(), &runner);
    let capped = cap_ctx.walk(
        Path::new("/srv"),
        &WalkLimits {
            max_entries: 3,
            ..WalkLimits::default()
        },
    );
    assert_eq!(capped.entries.len(), 3);
    assert!(capped.truncated);
}

#[test]
fn setgid_directories_are_not_binaries() {
    // Debian ships /usr/local/* and /var/mail as 2775 directories; a setgid
    // directory only sets the group of new files.
    let root = copy_fixture("fs/suid_unknown_safe");
    for dir in ["usr/local/share/fonts", "tmp/shared-group"] {
        fs::create_dir_all(root.join(dir)).unwrap();
        set_mode(&root, dir, 0o2775);
    }
    for id in ["fs.suid_dangerous", "fs.suid_unknown"] {
        let findings = run(id, &root, nonroot_uid());
        let ev = fail_evidence(&findings);
        assert!(
            !ev.contains("fonts") && !ev.contains("shared-group"),
            "{id}: {ev}"
        );
    }
    // The same bits on a file in a temp dir still fail.
    fs::write(root.join("tmp/shared-group/tool"), "FAKE").unwrap();
    set_mode(&root, "tmp/shared-group/tool", 0o2755);
    let ev = fail_evidence(&run("fs.suid_dangerous", &root, nonroot_uid()));
    assert!(ev.contains("/tmp/shared-group/tool"), "{ev}");
}

#[test]
fn ubuntu_setuid_helpers_are_allowlisted() {
    let root = copy_fixture("fs/suid_unknown_safe");
    for (rel, mode) in [
        ("usr/bin/sudo.ws", 0o4755),
        ("usr/sbin/pam_extrausers_chkpwd", 0o2755),
        ("usr/lib/landscape/apt-update", 0o4754),
        ("usr/lib/x86_64-linux-gnu/utempter/utempter", 0o2755),
        ("usr/bin/dotlockfile", 0o2755),
        ("usr/bin/plocate", 0o2755),
    ] {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, "FAKE").unwrap();
        set_mode(&root, rel, mode);
    }
    let findings = run("fs.suid_unknown", &root, nonroot_uid());
    assert!(
        findings.iter().all(|f| f.status != Status::Fail),
        "{findings:#?}"
    );
}

#[test]
fn an_unlistable_directory_never_gives_a_pass() {
    for id in ["fs.suid_dangerous", "fs.suid_unknown"] {
        let root = copy_fixture("fs/suid_dangerous_safe");
        let locked = root.join("opt/locked");
        fs::create_dir_all(&locked).unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::read_dir(&locked).is_ok() {
            eprintln!("skipping: process can list mode 000 directories");
            return;
        }
        let findings = run(id, &root, nonroot_uid());
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            findings.iter().all(|f| f.status != Status::Pass),
            "{id}: {findings:#?}"
        );
        assert!(
            findings
                .iter()
                .any(|f| f.status == Status::Skipped && f.needs_root),
            "{id}: {findings:#?}"
        );
    }
}
