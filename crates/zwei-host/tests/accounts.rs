//! M7.2 acceptance: accounts Rules and their public parsers.

mod common;

use std::fs;
use std::net::IpAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use common::{copy_fixture, fixture, my_uid};
use zwei_core::{Area, Category, Confidence, Exposure, Finding, Lang, Severity, Status};
use zwei_host::Ctx;
use zwei_host::engine::{self, Rule};
use zwei_host::parse::accounts::{
    PasswordState, SudoersEntry, group, parse_group, parse_passwd, parse_shadow, parse_sudoers,
    passwd, shadow, sudoers,
};
use zwei_host::rules::ssh::NO_CLOUD_FIREWALL_ASSUMPTION;
use zwei_host::rules::{self, accounts::file_permission_issue};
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
    run(id, &fixture(&format!("accounts/{name}")), nonroot_uid())
}

fn set_mode(root: &Path, rel: &str, mode: u32) {
    fs::set_permissions(root.join(rel), fs::Permissions::from_mode(mode)).expect("chmod");
}

fn chmod_zero(path: &Path) -> bool {
    fs::set_permissions(path, fs::Permissions::from_mode(0o000)).expect("chmod 000");
    fs::read(path).is_err()
}

#[test]
fn rules_have_spec_metadata_and_bilingual_text() {
    let expected = [
        ("accounts.empty_password", Severity::Critical),
        ("accounts.file_permissions", Severity::High),
        ("accounts.sudo_nopasswd", Severity::Medium),
        ("accounts.docker_group", Severity::High),
        ("accounts.login_shells", Severity::Info),
    ];
    let all = rules::all();
    for (id, severity) in expected {
        let r = all
            .iter()
            .find(|r| r.def.id == id)
            .unwrap_or_else(|| panic!("{id} is registered"));
        assert_eq!(r.def.category, Category::Accounts, "{id}");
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
        .filter(|r| r.def.group() == "accounts")
        .map(|r| r.def.id)
        .collect();
    for id in [
        "accounts.uid0",
        "accounts.empty_password",
        "accounts.file_permissions",
        "accounts.sudo_nopasswd",
        "accounts.docker_group",
        "accounts.login_shells",
    ] {
        assert!(ids.contains(&id), "{id} missing from {ids:?}");
    }
}

#[test]
fn finding_text_follows_lang_and_fingerprint_does_not() {
    let root = fixture("accounts/docker_group_vulnerable");
    let runner = CannedRunner::new();
    let en_ctx = Ctx::for_test(root.clone(), nonroot_uid(), &runner);
    let id_ctx = Ctx::for_test(root, nonroot_uid(), &runner).with_lang(Lang::Id);
    let r = rule("accounts.docker_group");
    let en = engine::run_rule(&r, &en_ctx);
    let id = engine::run_rule(&r, &id_ctx);
    assert_eq!(en[0].title, r.def.title.0);
    assert_eq!(id[0].title, r.def.title.1);
    assert_ne!(en[0].title, id[0].title);
    assert_eq!(en[0].fingerprint, id[0].fingerprint);
}

#[test]
fn empty_password_fails_on_empty_hash_and_never_shows_hashes() {
    let findings = run_fixture("accounts.empty_password", "empty_password_vulnerable");
    let fails: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.status == Status::Fail)
        .collect();
    assert_eq!(fails.len(), 1, "{findings:#?}");
    let f = fails[0];
    assert_eq!(f.severity, Severity::Critical);
    assert_eq!(f.exposure, Exposure::Local);
    assert_eq!(f.category, Category::Accounts);
    assert_eq!(f.area, Area::Host);
    assert!(!f.needs_root);
    let evidence = f.evidence.join("\n");
    assert!(evidence.contains("alice"), "{evidence}");
    assert!(evidence.contains("empty"), "{evidence}");
    let json = serde_json::to_string(&findings).expect("json");
    for secret in ["FAKErootHASH", "FAKEbobHASH", "FAKEcarolHASH", "FAKEsalt"] {
        assert!(!json.contains(secret), "{secret} leaked: {json}");
    }
}

#[test]
fn empty_password_is_internet_exposed_when_sshd_reachable_with_permit_empty() {
    let findings = run_fixture("accounts.empty_password", "empty_password_internet");
    let fails: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.status == Status::Fail)
        .collect();
    assert_eq!(fails.len(), 1, "{findings:#?}");
    let f = fails[0];
    assert_eq!(f.exposure, Exposure::Internet);
    assert_eq!(f.confidence, Confidence::Medium);
    assert!(
        f.assumptions
            .iter()
            .any(|a| a == NO_CLOUD_FIREWALL_ASSUMPTION),
        "{:#?}",
        f.assumptions
    );
}

#[test]
fn empty_password_stays_local_when_sshd_listens_only_on_loopback() {
    let findings = run_fixture("accounts.empty_password", "empty_password_loopback");
    let fails: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.status == Status::Fail)
        .collect();
    assert_eq!(fails.len(), 1, "{findings:#?}");
    let f = fails[0];
    assert_eq!(f.exposure, Exposure::Local);
    assert_eq!(f.confidence, Confidence::High);
    assert!(f.assumptions.is_empty(), "{:#?}", f.assumptions);
}

#[test]
fn empty_password_passes_when_all_accounts_are_locked_or_set() {
    let findings = run_fixture("accounts.empty_password", "empty_password_safe");
    assert_eq!(findings.len(), 1, "{findings:#?}");
    let f = &findings[0];
    assert_eq!(f.status, Status::Pass);
    assert_eq!(f.severity, Severity::Critical);
    assert_eq!(f.exposure, Exposure::Local);
    let evidence = f.evidence.join("\n");
    assert!(
        evidence.contains("no account has an empty password"),
        "{evidence}"
    );
    assert!(evidence.contains("locked"), "{evidence}");
    let json = serde_json::to_string(&findings).expect("json");
    assert!(!json.contains("FAKEsalt"), "{json}");
    assert!(!json.contains("FAKErootHASH"), "{json}");
    assert!(!json.contains("FAKElockedHASH"), "{json}");
}

#[test]
fn empty_password_is_skipped_without_root() {
    let root = copy_fixture("accounts/empty_password_vulnerable");
    let shadow_path = root.join("etc/shadow");
    if !chmod_zero(&shadow_path) {
        eprintln!("skipping: process can read mode 000 files");
        return;
    }
    let findings = run("accounts.empty_password", &root, nonroot_uid());
    assert_eq!(findings.len(), 1, "{findings:#?}");
    let f = &findings[0];
    assert_eq!(f.status, Status::Skipped);
    assert!(f.needs_root);
    assert!(
        f.evidence.iter().any(|e| e.contains("needs root")),
        "{:?}",
        f.evidence
    );
}

#[test]
fn file_permissions_fails_on_unsafe_modes() {
    let root = copy_fixture("accounts/file_permissions_vulnerable");
    set_mode(&root, "etc/passwd", 0o664);
    set_mode(&root, "etc/group", 0o666);
    set_mode(&root, "etc/shadow", 0o644);
    set_mode(&root, "etc/gshadow", 0o644);
    set_mode(&root, "etc/sudoers", 0o644);
    let findings = run("accounts.file_permissions", &root, nonroot_uid());
    assert_eq!(findings.len(), 5, "{findings:#?}");
    for f in &findings {
        assert_eq!(f.status, Status::Fail, "{f:#?}");
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.exposure, Exposure::Local);
        assert_eq!(f.category, Category::Accounts);
        assert!(!f.needs_root);
    }
    let text: String = findings
        .iter()
        .map(|f| f.evidence.join("\n"))
        .collect::<Vec<_>>()
        .join("\n");
    for path in [
        "/etc/passwd",
        "/etc/group",
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/sudoers",
    ] {
        assert!(text.contains(path), "{path} not reported: {text}");
    }
    assert!(text.contains("writable by group or other"), "{text}");
    assert!(text.contains("accessible by other"), "{text}");
}

#[test]
fn file_permissions_passes_on_safe_modes() {
    let root = copy_fixture("accounts/file_permissions_safe");
    set_mode(&root, "etc/passwd", 0o644);
    set_mode(&root, "etc/group", 0o644);
    set_mode(&root, "etc/shadow", 0o640);
    set_mode(&root, "etc/gshadow", 0o640);
    set_mode(&root, "etc/sudoers", 0o440);
    let findings = run("accounts.file_permissions", &root, nonroot_uid());
    assert_eq!(findings.len(), 5, "{findings:#?}");
    for f in &findings {
        assert_eq!(f.status, Status::Pass, "{f:#?}");
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.exposure, Exposure::Local);
    }
}

#[test]
fn file_permissions_flags_non_root_owner_and_mode_bits() {
    assert!(
        file_permission_issue("/etc/passwd", 0o644, 1234, 0)
            .iter()
            .any(|i| i.contains("owner uid 1234")),
        "non-root owner must be flagged"
    );
    assert!(file_permission_issue("/etc/passwd", 0o644, 0, 0).is_empty());
    assert!(
        file_permission_issue("/etc/passwd", 0o664, 0, 0)
            .iter()
            .any(|i| i.contains("writable by group or other"))
    );
    assert!(
        file_permission_issue("/etc/group", 0o646, 0, 0)
            .iter()
            .any(|i| i.contains("writable by group or other"))
    );
    assert!(file_permission_issue("/etc/shadow", 0o640, 0, 0).is_empty());
    assert!(
        file_permission_issue("/etc/gshadow", 0o644, 0, 0)
            .iter()
            .any(|i| i.contains("accessible by other"))
    );
    assert!(file_permission_issue("/etc/sudoers", 0o440, 0, 0).is_empty());
    assert!(
        file_permission_issue("/etc/sudoers", 0o444, 0, 0)
            .iter()
            .any(|i| i.contains("accessible by other"))
    );
}

#[test]
fn sudo_nopasswd_fails_for_main_includes_and_continuations() {
    let findings = run_fixture("accounts.sudo_nopasswd", "sudo_nopasswd_vulnerable");
    let fails: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.status == Status::Fail)
        .collect();
    assert_eq!(fails.len(), 3, "{findings:#?}");
    for f in &fails {
        assert_eq!(f.severity, Severity::Medium);
        assert_eq!(f.exposure, Exposure::Local);
        assert_eq!(f.category, Category::Accounts);
    }
    let evidence: String = fails
        .iter()
        .map(|f| f.evidence.join("\n"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(evidence.contains("/etc/sudoers:3"), "{evidence}");
    assert!(evidence.contains("/etc/sudoers:5"), "{evidence}");
    assert!(
        evidence.contains("/etc/sudoers.d/90-cloud-init-users:1"),
        "{evidence}"
    );
    assert!(evidence.contains("alice"), "{evidence}");
    assert!(evidence.contains("%sudo"), "{evidence}");
    assert!(evidence.contains("ubuntu"), "{evidence}");
    let json = serde_json::to_string(&findings).expect("json");
    assert!(!json.contains("FAKE_SUDOERS_SECRET_COMMENT"), "{json}");
    assert!(!json.contains("FAKE_SUDOERS_SECRET_ARG"), "{json}");
}

#[test]
fn sudo_nopasswd_passes_when_comments_and_commands_only_mention_nopasswd() {
    let findings = run_fixture("accounts.sudo_nopasswd", "sudo_nopasswd_safe");
    assert!(!findings.is_empty(), "{findings:#?}");
    for f in &findings {
        assert_eq!(f.status, Status::Pass, "{f:#?}");
        assert_eq!(f.severity, Severity::Medium);
        assert_eq!(f.exposure, Exposure::Local);
    }
    let evidence: String = findings
        .iter()
        .flat_map(|f| f.evidence.iter())
        .cloned()
        .collect::<Vec<_>>()
        .join("\n");
    assert!(evidence.contains("no NOPASSWD rules"), "{evidence}");
}

#[test]
fn sudo_nopasswd_is_skipped_without_root() {
    let root = copy_fixture("accounts/sudo_nopasswd_vulnerable");
    let sudoers_path = root.join("etc/sudoers");
    if !chmod_zero(&sudoers_path) {
        eprintln!("skipping: process can read mode 000 files");
        return;
    }
    let findings = run("accounts.sudo_nopasswd", &root, nonroot_uid());
    // The unreadable main file is skipped; the readable sudoers.d file still
    // reports its NOPASSWD rule instead of being hidden by the skip.
    let skipped: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.status == Status::Skipped)
        .collect();
    assert_eq!(skipped.len(), 1, "{findings:#?}");
    assert!(
        findings.iter().any(|f| f.status == Status::Fail
            && f.evidence.iter().any(|e| e.contains("90-cloud-init-users"))),
        "{findings:#?}"
    );
    let f = skipped[0];
    assert_eq!(f.status, Status::Skipped);
    assert!(f.needs_root);
    assert!(
        f.evidence.iter().any(|e| e.contains("needs root")),
        "{:?}",
        f.evidence
    );
}

#[test]
fn docker_group_fails_for_non_root_members_and_passes_for_root_only() {
    let findings = run_fixture("accounts.docker_group", "docker_group_vulnerable");
    let fails: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.status == Status::Fail)
        .collect();
    assert_eq!(fails.len(), 2, "{findings:#?}");
    for f in &fails {
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.exposure, Exposure::Local);
        assert_eq!(f.category, Category::Accounts);
    }
    let evidence: String = fails
        .iter()
        .map(|f| f.evidence.join("\n"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(evidence.contains("alice"), "{evidence}");
    assert!(evidence.contains("bob"), "{evidence}");
    assert!(!evidence.contains("root)"), "{evidence}");
    let json = serde_json::to_string(&findings).expect("json");
    assert!(!json.contains("FAKEGROUPPW"), "{json}");

    let safe = run_fixture("accounts.docker_group", "docker_group_safe");
    assert_eq!(safe.len(), 1, "{safe:#?}");
    assert_eq!(safe[0].status, Status::Pass);
    assert_eq!(safe[0].severity, Severity::High);
    assert_eq!(safe[0].exposure, Exposure::Local);
}

#[test]
fn login_shells_lists_only_login_shells_and_keeps_passwords_out() {
    let findings = run_fixture("accounts.login_shells", "login_shells_vulnerable");
    assert_eq!(findings.len(), 1, "{findings:#?}");
    let f = &findings[0];
    assert_eq!(f.status, Status::Info);
    assert_eq!(f.severity, Severity::Info);
    assert_eq!(f.exposure, Exposure::Local);
    assert_eq!(f.category, Category::Accounts);
    assert_eq!(f.evidence.len(), 3, "{:#?}", f.evidence);
    let evidence = f.evidence.join("\n");
    assert!(evidence.contains("root"), "{evidence}");
    assert!(evidence.contains("alice"), "{evidence}");
    assert!(evidence.contains("bob"), "{evidence}");
    assert!(evidence.contains("/bin/bash"), "{evidence}");
    assert!(evidence.contains("/usr/bin/zsh"), "{evidence}");
    assert!(!evidence.contains("nologin"), "{evidence}");
    assert!(!evidence.contains("sync"), "{evidence}");
    assert!(!evidence.contains("badline"), "{evidence}");
    let json = serde_json::to_string(&findings).expect("json");
    assert!(!json.contains("FAKEPWFIELD"), "{json}");

    let safe = run_fixture("accounts.login_shells", "login_shells_safe");
    assert_eq!(safe.len(), 1, "{safe:#?}");
    assert_eq!(safe[0].status, Status::Info);
    assert_eq!(safe[0].evidence.len(), 1, "{:#?}", safe[0].evidence);
    assert!(safe[0].evidence[0].contains("root"));
}

#[test]
fn parser_passwd_reads_fields_skips_comments_nis_and_bad_lines() {
    let text = fs::read_to_string(fixture("accounts/login_shells_vulnerable/etc/passwd"))
        .expect("passwd fixture");
    let entries = parse_passwd(&text);
    assert_eq!(
        entries.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
        ["root", "daemon", "alice", "bob", "nobody"]
    );
    let alice = entries.iter().find(|e| e.name == "alice").expect("alice");
    assert_eq!(alice.uid, 1000);
    assert_eq!(alice.gid, 1000);
    assert_eq!(alice.home, "/home/alice");
    assert_eq!(alice.shell, "/bin/bash");
    assert_eq!(alice.line, 7);
    assert_eq!(passwd(&text), entries);
    assert!(!format!("{entries:?}").contains("FAKEPWFIELD"));
}

#[test]
fn parser_group_reads_members_and_skips_comments_nis_and_bad_lines() {
    let text = fs::read_to_string(fixture("accounts/docker_group_vulnerable/etc/group"))
        .expect("group fixture");
    let entries = parse_group(&text);
    assert_eq!(
        entries.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
        ["root", "daemon", "docker"]
    );
    let docker = entries.iter().find(|e| e.name == "docker").expect("docker");
    assert_eq!(docker.gid, 999);
    assert_eq!(docker.members, ["alice", "bob", "root"]);
    assert_eq!(docker.line, 7);
    assert_eq!(group(&text), entries);
    assert!(!format!("{entries:?}").contains("FAKEGROUPPW"));
}

#[test]
fn parser_shadow_reduces_hashes_to_empty_locked_or_set() {
    let text = fs::read_to_string(fixture("accounts/empty_password_vulnerable/etc/shadow"))
        .expect("shadow fixture");
    let entries = parse_shadow(&text);
    assert_eq!(
        entries
            .iter()
            .map(|e| (e.name.as_str(), e.state, e.line))
            .collect::<Vec<_>>(),
        [
            ("root", PasswordState::Set, 2),
            ("daemon", PasswordState::Locked, 3),
            ("alice", PasswordState::Empty, 4),
            ("bob", PasswordState::Locked, 5),
            ("carol", PasswordState::Set, 6),
        ]
    );
    assert_eq!(shadow(&text), entries);
    let debug = format!("{entries:?}");
    for secret in ["FAKErootHASH", "FAKEbobHASH", "FAKEcarolHASH", "FAKEsalt"] {
        assert!(!debug.contains(secret), "{secret} in {debug}");
    }
}

#[test]
fn parser_sudoers_handles_directives_comments_and_continuations() {
    let text = fs::read_to_string(fixture("accounts/sudo_nopasswd_vulnerable/etc/sudoers"))
        .expect("sudoers fixture");
    let entries = parse_sudoers(&text);
    assert_eq!(
        entries,
        [
            SudoersEntry::UserSpec {
                user: "alice".into(),
                nopasswd: true,
                line: 3
            },
            SudoersEntry::UserSpec {
                user: "%sudo".into(),
                nopasswd: true,
                line: 5
            },
            SudoersEntry::IncludeDir {
                path: "/etc/sudoers.d".into(),
                line: 7
            },
        ]
    );
    assert_eq!(sudoers(&text), entries);
    let debug = format!("{entries:?}");
    assert!(!debug.contains("FAKE_SUDOERS_SECRET"), "{debug}");

    let safe = fs::read_to_string(fixture("accounts/sudo_nopasswd_safe/etc/sudoers"))
        .expect("safe sudoers fixture");
    let entries = parse_sudoers(&safe);
    assert_eq!(
        entries,
        [
            SudoersEntry::UserSpec {
                user: "root".into(),
                nopasswd: false,
                line: 3
            },
            SudoersEntry::UserSpec {
                user: "alice".into(),
                nopasswd: false,
                line: 4
            },
            SudoersEntry::UserSpec {
                user: "bob".into(),
                nopasswd: false,
                line: 5
            },
            SudoersEntry::IncludeDir {
                path: "/etc/sudoers.d".into(),
                line: 7
            },
            SudoersEntry::UserSpec {
                user: "dave".into(),
                nopasswd: false,
                line: 9,
            },
            SudoersEntry::UserSpec {
                user: "erin".into(),
                nopasswd: false,
                line: 10,
            },
        ]
    );
}

/// A temp copy of fixture `name` with extra files written into it.
fn tree_with(name: &str, files: &[(&str, &str)]) -> std::path::PathBuf {
    let root = copy_fixture(&format!("accounts/{name}"));
    for (rel, text) in files {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, text).unwrap();
    }
    root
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
fn sudo_nopasswd_skips_files_sudo_ignores_in_an_include_dir() {
    // sudoers(5): names ending in `~` or containing `.` are not read.
    let root = tree_with(
        "sudo_nopasswd_safe",
        &[
            (
                "etc/sudoers.d/90-users.dpkg-old",
                "old ALL=(ALL) NOPASSWD: ALL\n",
            ),
            ("etc/sudoers.d/91-users~", "tilde ALL=(ALL) NOPASSWD: ALL\n"),
        ],
    );
    let findings = run("accounts.sudo_nopasswd", &root, nonroot_uid());
    assert!(
        findings.iter().all(|f| f.status == Status::Pass),
        "{findings:#?}"
    );

    fs::write(
        root.join("etc/sudoers.d/92-live"),
        "live ALL=(ALL) NOPASSWD: ALL\n",
    )
    .unwrap();
    let findings = run("accounts.sudo_nopasswd", &root, nonroot_uid());
    let ev = fail_evidence(&findings);
    assert!(ev.contains("/etc/sudoers.d/92-live:1"), "{ev}");
    assert!(!ev.contains("old") && !ev.contains("tilde"), "{ev}");
}

#[test]
fn sudo_nopasswd_catches_defaults_not_authenticate() {
    let root = tree_with(
        "sudo_nopasswd_safe",
        &[(
            "etc/sudoers.d/50-noauth",
            "Defaults env_reset, !authenticate\nDefaults:carol !authenticate\nDefaults authenticate\nDefaults !authenticate_x\n",
        )],
    );
    let findings = run("accounts.sudo_nopasswd", &root, nonroot_uid());
    let ev = fail_evidence(&findings);
    assert!(ev.contains("/etc/sudoers.d/50-noauth:1"), "{ev}");
    assert!(ev.contains("/etc/sudoers.d/50-noauth:2"), "{ev}");
    assert!(ev.contains("carol"), "{ev}");
    assert!(
        !ev.contains("50-noauth:3") && !ev.contains("50-noauth:4"),
        "{ev}"
    );
}

#[test]
fn sudo_nopasswd_follows_a_relative_include() {
    // sudo 1.9.1+: a relative path is relative to the including file's dir.
    let root = tree_with(
        "sudo_nopasswd_safe",
        &[
            (
                "etc/sudoers",
                "root ALL=(ALL:ALL) ALL\n@include sudoers.extra\n",
            ),
            ("etc/sudoers.extra", "rel ALL=(ALL) NOPASSWD: ALL\n"),
        ],
    );
    let findings = run("accounts.sudo_nopasswd", &root, nonroot_uid());
    let ev = fail_evidence(&findings);
    assert!(ev.contains("/etc/sudoers.extra:1"), "{ev}");
}

#[test]
fn parser_sudoers_reads_defaults_not_authenticate() {
    let entries = parse_sudoers(
        "Defaults !authenticate\nDefaults:alice env_reset,!authenticate\nDefaults authenticate\n",
    );
    assert_eq!(
        entries,
        vec![
            SudoersEntry::NoAuthenticate {
                scope: "ALL".into(),
                line: 1
            },
            SudoersEntry::NoAuthenticate {
                scope: "alice".into(),
                line: 2
            },
        ]
    );
}

#[test]
fn docker_group_counts_users_whose_primary_group_is_docker() {
    let root = tree_with(
        "docker_group_safe",
        &[(
            "etc/passwd",
            "root:x:0:0:root:/root:/bin/bash\ncarol:x:1002:DOCKERGID:Carol:/home/carol:/bin/bash\n",
        )],
    );
    let group = fs::read_to_string(root.join("etc/group")).unwrap();
    let gid = parse_group(&group)
        .into_iter()
        .find(|g| g.name == "docker")
        .expect("docker group in the safe fixture")
        .gid;
    let pw = fs::read_to_string(root.join("etc/passwd")).unwrap();
    fs::write(
        root.join("etc/passwd"),
        pw.replace("DOCKERGID", &gid.to_string()),
    )
    .unwrap();
    let findings = run("accounts.docker_group", &root, nonroot_uid());
    let ev = fail_evidence(&findings);
    assert!(ev.contains("carol"), "{findings:#?}");
}

#[test]
fn an_empty_shell_field_is_a_login_shell() {
    // passwd(5): an empty shell field means /bin/sh.
    let root = tree_with(
        "login_shells_safe",
        &[(
            "etc/passwd",
            "root:x:0:0:root:/root:/bin/bash\ndave:x:1003:1003::/home/dave:\n",
        )],
    );
    let findings = run("accounts.login_shells", &root, nonroot_uid());
    let ev: String = findings
        .iter()
        .flat_map(|f| f.evidence.iter().cloned())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(ev.contains("dave"), "{ev}");
}

#[test]
fn parser_sudoers_splits_a_user_list() {
    let entries = parse_sudoers(
        "alice, bob ALL=(ALL) NOPASSWD: ALL\ncarol,dave ,erin ALL = PASSWD: ALL\n%wheel,frank ALL=(ALL) NOPASSWD: ALL\n",
    );
    let users: Vec<(String, bool)> = entries
        .iter()
        .filter_map(|e| match e {
            SudoersEntry::UserSpec { user, nopasswd, .. } => Some((user.clone(), *nopasswd)),
            _ => None,
        })
        .collect();
    let want: Vec<(String, bool)> = [
        ("alice", true),
        ("bob", true),
        ("carol", false),
        ("dave", false),
        ("erin", false),
        ("%wheel", true),
        ("frank", true),
    ]
    .iter()
    .map(|(u, n)| (u.to_string(), *n))
    .collect();
    assert_eq!(users, want);
}

#[test]
fn sudo_nopasswd_reports_every_user_in_a_list() {
    let root = tree_with(
        "sudo_nopasswd_safe",
        &[(
            "etc/sudoers.d/60-list",
            "alice, bob ALL=(ALL) NOPASSWD: ALL\n",
        )],
    );
    let ev = fail_evidence(&run("accounts.sudo_nopasswd", &root, nonroot_uid()));
    assert!(ev.contains("`alice`") && ev.contains("`bob`"), "{ev}");
}

#[test]
fn sudo_nopasswd_keeps_failures_when_another_file_is_unreadable() {
    let root = tree_with(
        "sudo_nopasswd_safe",
        &[
            (
                "etc/sudoers.d/70-locked",
                "locked ALL=(ALL) NOPASSWD: ALL\n",
            ),
            ("etc/sudoers.d/80-open", "open ALL=(ALL) NOPASSWD: ALL\n"),
        ],
    );
    if !chmod_zero(&root.join("etc/sudoers.d/70-locked")) {
        eprintln!("skipping: process can read mode 000 files");
        return;
    }
    let findings = run("accounts.sudo_nopasswd", &root, nonroot_uid());
    let ev = fail_evidence(&findings);
    assert!(ev.contains("80-open"), "{findings:#?}");
    assert!(
        findings
            .iter()
            .any(|f| f.status == Status::Skipped && f.needs_root),
        "{findings:#?}"
    );
}

#[test]
fn sudo_nopasswd_follows_a_non_default_includedir_and_a_single_include() {
    // Only files reached through the includes count; a NOPASSWD file in an
    // unrelated directory does not.
    let root = tree_with(
        "sudo_nopasswd_safe",
        &[
            (
                "etc/sudoers",
                "root ALL=(ALL:ALL) ALL\n@includedir /etc/sudo-extra.d\n#include /etc/sudoers.local\n",
            ),
            ("etc/sudo-extra.d/10-ci", "ci ALL=(ALL) NOPASSWD: ALL\n"),
            ("etc/sudoers.local", "local ALL=(ALL) NOPASSWD: ALL\n"),
            ("etc/unrelated.d/10-x", "ghost ALL=(ALL) NOPASSWD: ALL\n"),
        ],
    );
    let ev = fail_evidence(&run("accounts.sudo_nopasswd", &root, nonroot_uid()));
    assert!(ev.contains("/etc/sudo-extra.d/10-ci:1"), "{ev}");
    assert!(ev.contains("/etc/sudoers.local:1"), "{ev}");
    assert!(!ev.contains("ghost"), "{ev}");
}

#[test]
fn sudo_nopasswd_ignores_non_regular_entries_in_sudoers_d() {
    let root = tree_with(
        "sudo_nopasswd_safe",
        &[("outside", "evil ALL=(ALL) NOPASSWD: ALL\n")],
    );
    std::os::unix::fs::symlink(root.join("outside"), root.join("etc/sudoers.d/99-link")).unwrap();
    fs::create_dir_all(root.join("etc/sudoers.d/98-dir")).unwrap();
    let findings = run("accounts.sudo_nopasswd", &root, nonroot_uid());
    assert!(
        findings.iter().all(|f| f.status == Status::Pass),
        "{findings:#?}"
    );
}

#[test]
fn sudo_nopasswd_does_not_pass_when_a_file_could_not_be_read() {
    let root = copy_fixture("accounts/sudo_nopasswd_safe");
    if !chmod_zero(&root.join("etc/sudoers")) {
        eprintln!("skipping: process can read mode 000 files");
        return;
    }
    let findings = run("accounts.sudo_nopasswd", &root, nonroot_uid());
    assert!(
        findings.iter().all(|f| f.status != Status::Pass),
        "an unread sudoers file must not give a pass: {findings:#?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.status == Status::Skipped && f.needs_root)
    );
}

const A_NO_CLOUD_FIREWALL: &str = "no cloud firewall";
const B_NON_LOOPBACK: &str = "sshd listens on a non-loopback address";
const C_EMPTY_PASSWORDS: &str = "sshd allows empty passwords";

const TCP_HEADER: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";

fn endpoint(addr: &str, port: u16) -> String {
    let ip: IpAddr = addr.parse().expect("test address");
    let hex = match ip {
        IpAddr::V4(v4) => format!("{:08X}", u32::from_ne_bytes(v4.octets())),
        IpAddr::V6(v6) => v6
            .octets()
            .chunks(4)
            .map(|c| format!("{:08X}", u32::from_ne_bytes([c[0], c[1], c[2], c[3]])))
            .collect::<String>(),
    };
    format!("{hex}:{port:04X}")
}

fn tcp_row(local: &str) -> String {
    format!(
        "   0: {local} 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 100 1 0000000000000000 100 0 0 10 0\n"
    )
}

fn tcp6_row(local: &str) -> String {
    format!(
        "   0: {local} 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 100 1 0000000000000000 100 0 0 10 0\n"
    )
}

fn tcp_with(rows: &[String]) -> String {
    let mut out = String::from(TCP_HEADER);
    for row in rows {
        out.push_str(row);
    }
    out
}

fn broken_row(token: &str) -> String {
    format!(
        "   0: {token}:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 100 1 0000000000000000 100 0 0 10 0\n"
    )
}

fn shadow_with_empties(names: &[&str]) -> String {
    let mut out = String::from(
        "root:$6$FAKEsalt$FAKErootHASH:19000:0:99999:7:::\ndavid:!$6$FAKEsalt$FAKEdavidHASH:19000:0:99999:7:::\n",
    );
    for name in names {
        out.push_str(&format!("{name}::19000:0:99999:7:::\n"));
    }
    out
}

fn finding_for_alice_in(root: &Path) -> Finding {
    let findings = run("accounts.empty_password", root, nonroot_uid());
    let mut fails: Vec<Finding> = findings
        .into_iter()
        .filter(|f| f.status == Status::Fail)
        .collect();
    assert_eq!(fails.len(), 1, "{fails:#?}");
    fails.pop().expect("one fail")
}

fn assert_account(f: &Finding, exposure: Exposure, confidence: Confidence, assumptions: &[&str]) {
    assert_eq!(f.status, Status::Fail, "{f:#?}");
    assert_eq!(f.exposure, exposure, "{f:#?}");
    assert_eq!(f.confidence, confidence, "{f:#?}");
    assert!(f.evidence.iter().any(|e| e.contains("alice")), "{f:#?}");
    let mut got = f.assumptions.clone();
    got.sort();
    let mut want: Vec<String> = assumptions.iter().map(|s| s.to_string()).collect();
    want.sort();
    assert_eq!(got, want, "{f:#?}");
}

fn check_files(
    files: &[(&str, &str)],
    exposure: Exposure,
    confidence: Confidence,
    assumptions: &[&str],
    fingerprints: &mut Vec<String>,
) {
    let root = tree_with("empty_password_vulnerable", files);
    let f = finding_for_alice_in(&root);
    assert_account(&f, exposure, confidence, assumptions);
    fingerprints.push(f.fingerprint);
}

fn symlinked_config_root(files: &[(&str, &str)], target: &str) -> PathBuf {
    let root = tree_with("empty_password_vulnerable", files);
    fs::create_dir_all(root.join("etc/ssh")).unwrap();
    fs::write(root.join("etc/ssh/real_config"), target).unwrap();
    std::os::unix::fs::symlink("real_config", root.join("etc/ssh/sshd_config")).unwrap();
    root
}

fn refused_include_root(files: &[(&str, &str)], target: &str) -> PathBuf {
    let root = tree_with("empty_password_vulnerable", files);
    fs::create_dir_all(root.join("etc/ssh/sshd_config.d")).unwrap();
    fs::write(root.join("etc/ssh/real_include.conf"), target).unwrap();
    std::os::unix::fs::symlink(
        "../real_include.conf",
        root.join("etc/ssh/sshd_config.d/10.conf"),
    )
    .unwrap();
    root
}

#[test]
fn empty_password_exposure_rows_match_expected() {
    let mut fingerprints = Vec::new();
    let yes = "PermitEmptyPasswords yes\nPort 22\n";

    // ListenAddress IPv6 without a port uses the default port 22.
    let tcp6 = tcp_with(&[tcp6_row(&endpoint("2001:db8::10", 22))]);
    check_files(
        &[
            (
                "etc/ssh/sshd_config",
                "PermitEmptyPasswords yes\nListenAddress 2001:db8::10\n",
            ),
            ("proc/net/tcp6", tcp6.as_str()),
        ],
        Exposure::Internet,
        Confidence::Medium,
        &[A_NO_CLOUD_FIREWALL],
        &mut fingerprints,
    );

    // A ListenAddress without a port keeps the default even when another
    // ListenAddress carries a port.
    let tcp = tcp_with(&[tcp_row(&endpoint("0.0.0.0", 22))]);
    check_files(
        &[
            (
                "etc/ssh/sshd_config",
                "PermitEmptyPasswords yes\nListenAddress 0.0.0.0\nListenAddress 127.0.0.1:2222\n",
            ),
            ("proc/net/tcp", tcp.as_str()),
        ],
        Exposure::Internet,
        Confidence::Medium,
        &[A_NO_CLOUD_FIREWALL],
        &mut fingerprints,
    );

    // tcp without a header: sshd in the first row.
    let no_header = tcp_row(&endpoint("0.0.0.0", 22));
    check_files(
        &[
            ("etc/ssh/sshd_config", yes),
            ("proc/net/tcp", no_header.as_str()),
        ],
        Exposure::Internet,
        Confidence::Medium,
        &[A_NO_CLOUD_FIREWALL],
        &mut fingerprints,
    );

    // tcp loopback only, tcp6 without a header, sshd on [::]:22.
    let tcp_loopback_only = tcp_with(&[tcp_row(&endpoint("127.0.0.1", 22))]);
    let tcp6_no_header = tcp6_row(&endpoint("::", 22));
    check_files(
        &[
            (
                "etc/ssh/sshd_config",
                "PermitEmptyPasswords yes\nListenAddress [::]\n",
            ),
            ("proc/net/tcp", tcp_loopback_only.as_str()),
            ("proc/net/tcp6", tcp6_no_header.as_str()),
        ],
        Exposure::Internet,
        Confidence::Medium,
        &[A_NO_CLOUD_FIREWALL],
        &mut fingerprints,
    );

    // tcp empty (0 bytes).
    check_files(
        &[("etc/ssh/sshd_config", yes), ("proc/net/tcp", "")],
        Exposure::Internet,
        Confidence::Medium,
        &[A_NO_CLOUD_FIREWALL, B_NON_LOOPBACK],
        &mut fingerprints,
    );

    // tcp missing.
    check_files(
        &[("etc/ssh/sshd_config", yes)],
        Exposure::Internet,
        Confidence::Medium,
        &[A_NO_CLOUD_FIREWALL, B_NON_LOOPBACK],
        &mut fingerprints,
    );

    // sshd row cut after the port.
    let cut = format!("{TCP_HEADER}   0: 00000000:0016 00000000:0000\n");
    check_files(
        &[("etc/ssh/sshd_config", yes), ("proc/net/tcp", cut.as_str())],
        Exposure::Internet,
        Confidence::Medium,
        &[A_NO_CLOUD_FIREWALL, B_NON_LOOPBACK],
        &mut fingerprints,
    );

    // sshd row with a damaged address.
    let damaged = tcp_with(&[broken_row("0000000Z")]);
    check_files(
        &[
            ("etc/ssh/sshd_config", yes),
            ("proc/net/tcp", damaged.as_str()),
        ],
        Exposure::Internet,
        Confidence::Medium,
        &[A_NO_CLOUD_FIREWALL, B_NON_LOOPBACK],
        &mut fingerprints,
    );

    // tcp loopback only, tcp6 with a broken row.
    let tcp6_broken = tcp_with(&[broken_row("0000000Z")]);
    check_files(
        &[
            ("etc/ssh/sshd_config", yes),
            ("proc/net/tcp", tcp_loopback_only.as_str()),
            ("proc/net/tcp6", tcp6_broken.as_str()),
        ],
        Exposure::Internet,
        Confidence::Medium,
        &[A_NO_CLOUD_FIREWALL, B_NON_LOOPBACK],
        &mut fingerprints,
    );

    // sshd_config refused as a symlink; PermitEmptyPasswords yes is inside
    // the refused file.
    let root = symlinked_config_root(
        &[("proc/net/tcp", tcp.as_str())],
        "PermitEmptyPasswords yes\n",
    );
    let f = finding_for_alice_in(&root);
    assert_account(
        &f,
        Exposure::Internet,
        Confidence::Medium,
        &[A_NO_CLOUD_FIREWALL, C_EMPTY_PASSWORDS],
    );
    fingerprints.push(f.fingerprint);

    // An Include file that is refused, carrying PermitEmptyPasswords yes.
    let main_with_include = "Include sshd_config.d/*.conf\nPort 22\n";
    let root = refused_include_root(
        &[
            ("etc/ssh/sshd_config", main_with_include),
            ("proc/net/tcp", tcp.as_str()),
        ],
        "PermitEmptyPasswords yes\n",
    );
    let f = finding_for_alice_in(&root);
    assert_account(
        &f,
        Exposure::Internet,
        Confidence::Medium,
        &[A_NO_CLOUD_FIREWALL, C_EMPTY_PASSWORDS],
    );
    fingerprints.push(f.fingerprint);

    // The refused Include can also carry the port: another non-loopback
    // listener on port 2222 leaves the port unknown too.
    let other_port = tcp_with(&[tcp_row(&endpoint("0.0.0.0", 2222))]);
    let root = refused_include_root(
        &[
            ("etc/ssh/sshd_config", main_with_include),
            ("proc/net/tcp", other_port.as_str()),
        ],
        "PermitEmptyPasswords yes\n",
    );
    let f = finding_for_alice_in(&root);
    assert_account(
        &f,
        Exposure::Internet,
        Confidence::Medium,
        &[A_NO_CLOUD_FIREWALL, B_NON_LOOPBACK, C_EMPTY_PASSWORDS],
    );
    fingerprints.push(f.fingerprint);

    assert!(!fingerprints.is_empty());
    for fp in &fingerprints {
        assert_eq!(fp, &fingerprints[0], "fingerprint changed across rows");
    }
}

#[test]
fn empty_password_exposure_keeps_correct_cases() {
    let mut fingerprints = Vec::new();

    // sshd on 0.0.0.0:22.
    check_files(
        &[
            ("etc/ssh/sshd_config", "PermitEmptyPasswords yes\nPort 22\n"),
            (
                "proc/net/tcp",
                tcp_with(&[tcp_row(&endpoint("0.0.0.0", 22))]).as_str(),
            ),
        ],
        Exposure::Internet,
        Confidence::Medium,
        &[A_NO_CLOUD_FIREWALL],
        &mut fingerprints,
    );

    // ListenAddress [::]:2222 and sshd there.
    let tcp6 = tcp_with(&[tcp6_row(&endpoint("::", 2222))]);
    check_files(
        &[
            (
                "etc/ssh/sshd_config",
                "PermitEmptyPasswords yes\nListenAddress [::]:2222\n",
            ),
            ("proc/net/tcp6", tcp6.as_str()),
        ],
        Exposure::Internet,
        Confidence::Medium,
        &[A_NO_CLOUD_FIREWALL],
        &mut fingerprints,
    );

    // All tables complete, sshd on loopback only.
    let tcp_loop = tcp_with(&[tcp_row(&endpoint("127.0.0.1", 22))]);
    let tcp6_loop = tcp_with(&[tcp6_row(&endpoint("::1", 22))]);
    check_files(
        &[
            ("etc/ssh/sshd_config", "PermitEmptyPasswords yes\nPort 22\n"),
            ("proc/net/tcp", tcp_loop.as_str()),
            ("proc/net/tcp6", tcp6_loop.as_str()),
        ],
        Exposure::Local,
        Confidence::High,
        &[],
        &mut fingerprints,
    );

    // All tables complete, no sshd socket.
    let headers = TCP_HEADER.to_string();
    check_files(
        &[
            ("etc/ssh/sshd_config", "PermitEmptyPasswords yes\nPort 22\n"),
            ("proc/net/tcp", headers.as_str()),
            ("proc/net/tcp6", headers.as_str()),
        ],
        Exposure::Local,
        Confidence::High,
        &[],
        &mut fingerprints,
    );

    // PermitEmptyPasswords no, config fully read, tables damaged.
    let damaged = tcp_with(&[broken_row("0000000Z")]);
    check_files(
        &[
            ("etc/ssh/sshd_config", "PermitEmptyPasswords no\nPort 22\n"),
            ("proc/net/tcp", damaged.as_str()),
            ("proc/net/tcp6", damaged.as_str()),
        ],
        Exposure::Local,
        Confidence::High,
        &[],
        &mut fingerprints,
    );

    // No sshd_config, even with a non-loopback listener on port 22.
    let tcp = tcp_with(&[tcp_row(&endpoint("0.0.0.0", 22))]);
    check_files(
        &[("proc/net/tcp", tcp.as_str())],
        Exposure::Local,
        Confidence::High,
        &[],
        &mut fingerprints,
    );

    for fp in &fingerprints {
        assert_eq!(fp, &fingerprints[0], "fingerprint changed across cases");
    }
}

#[test]
fn empty_password_exposure_handles_unknown_port_and_mixed_rows() {
    // sshd_config refused and every listener on loopback: local.
    let tcp_loop = tcp_with(&[tcp_row(&endpoint("127.0.0.1", 22))]);
    let root = symlinked_config_root(
        &[("proc/net/tcp", tcp_loop.as_str())],
        "PermitEmptyPasswords yes\n",
    );
    let f = finding_for_alice_in(&root);
    assert_account(&f, Exposure::Local, Confidence::High, &[]);

    // PermitEmptyPasswords yes, config fully read, only non-loopback listener
    // is on another port: local.
    let mut fingerprints = Vec::new();
    let other_port = tcp_with(&[tcp_row(&endpoint("0.0.0.0", 2222))]);
    check_files(
        &[
            ("etc/ssh/sshd_config", "PermitEmptyPasswords yes\nPort 22\n"),
            ("proc/net/tcp", other_port.as_str()),
        ],
        Exposure::Local,
        Confidence::High,
        &[],
        &mut fingerprints,
    );

    // A good sshd row next to a broken row is still a yes.
    let mixed = tcp_with(&[tcp_row(&endpoint("0.0.0.0", 22)), broken_row("0000000Z")]);
    check_files(
        &[
            ("etc/ssh/sshd_config", "PermitEmptyPasswords yes\nPort 22\n"),
            ("proc/net/tcp", mixed.as_str()),
        ],
        Exposure::Internet,
        Confidence::Medium,
        &[A_NO_CLOUD_FIREWALL],
        &mut fingerprints,
    );
}

#[test]
fn empty_password_exposure_stays_open_for_refused_config_on_other_port() {
    let other_port = tcp_with(&[tcp_row(&endpoint("0.0.0.0", 2222))]);
    let root = symlinked_config_root(
        &[("proc/net/tcp", other_port.as_str())],
        "PermitEmptyPasswords yes\nPort 22\n",
    );
    let f = finding_for_alice_in(&root);
    assert_account(
        &f,
        Exposure::Internet,
        Confidence::Medium,
        &[A_NO_CLOUD_FIREWALL, B_NON_LOOPBACK, C_EMPTY_PASSWORDS],
    );
}

#[test]
fn empty_password_exposure_stays_open_when_include_is_skipped_with_explicit_no() {
    let tcp = tcp_with(&[tcp_row(&endpoint("0.0.0.0", 22))]);
    let root = refused_include_root(
        &[
            (
                "etc/ssh/sshd_config",
                "Include sshd_config.d/*.conf\nPermitEmptyPasswords no\nPort 22\n",
            ),
            ("proc/net/tcp", tcp.as_str()),
        ],
        "PermitEmptyPasswords yes\n",
    );
    let f = finding_for_alice_in(&root);
    assert_account(
        &f,
        Exposure::Internet,
        Confidence::Medium,
        &[A_NO_CLOUD_FIREWALL, C_EMPTY_PASSWORDS],
    );
}

#[test]
fn empty_password_exposure_stays_open_when_tcp6_is_refused() {
    let tcp_loopback = tcp_with(&[tcp_row(&endpoint("127.0.0.1", 22))]);
    let root = tree_with(
        "empty_password_vulnerable",
        &[
            ("etc/ssh/sshd_config", "PermitEmptyPasswords yes\nPort 22\n"),
            ("proc/net/tcp", tcp_loopback.as_str()),
        ],
    );
    fs::write(root.join("proc/net/real_tcp6"), TCP_HEADER).unwrap();
    std::os::unix::fs::symlink("real_tcp6", root.join("proc/net/tcp6")).unwrap();
    let f = finding_for_alice_in(&root);
    assert_account(
        &f,
        Exposure::Internet,
        Confidence::Medium,
        &[A_NO_CLOUD_FIREWALL, B_NON_LOOPBACK],
    );
}

#[test]
fn empty_password_exposure_stays_open_when_include_depth_is_cut_off() {
    let root = copy_fixture("accounts/empty_password_vulnerable");
    fs::create_dir_all(root.join("etc/ssh/deep")).unwrap();
    fs::create_dir_all(root.join("proc/net")).unwrap();
    fs::write(
        root.join("etc/ssh/sshd_config"),
        "Include deep/1.conf\nPermitEmptyPasswords no\nPort 22\n",
    )
    .unwrap();
    for i in 1..=8 {
        fs::write(
            root.join(format!("etc/ssh/deep/{i}.conf")),
            format!("Include deep/{}.conf\n", i + 1),
        )
        .unwrap();
    }
    fs::write(
        root.join("etc/ssh/deep/9.conf"),
        "PermitEmptyPasswords yes\n",
    )
    .unwrap();
    fs::write(
        root.join("proc/net/tcp"),
        tcp_with(&[tcp_row(&endpoint("0.0.0.0", 22))]),
    )
    .unwrap();
    let f = finding_for_alice_in(&root);
    assert_account(
        &f,
        Exposure::Internet,
        Confidence::Medium,
        &[A_NO_CLOUD_FIREWALL, C_EMPTY_PASSWORDS],
    );
}

#[test]
fn empty_password_exposure_stays_open_when_include_dir_is_unreadable() {
    let root = copy_fixture("accounts/empty_password_vulnerable");
    fs::create_dir_all(root.join("etc/ssh/sshd_config.d")).unwrap();
    fs::create_dir_all(root.join("proc/net")).unwrap();
    fs::write(
        root.join("etc/ssh/sshd_config"),
        "Include sshd_config.d/*.conf\nPermitEmptyPasswords no\nPort 22\n",
    )
    .unwrap();
    fs::write(
        root.join("proc/net/tcp"),
        tcp_with(&[tcp_row(&endpoint("0.0.0.0", 22))]),
    )
    .unwrap();
    let dir = root.join("etc/ssh/sshd_config.d");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read_dir(&dir).is_ok() {
        eprintln!("skipping: process can read mode 000 directories");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        return;
    }
    let f = finding_for_alice_in(&root);
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert_account(
        &f,
        Exposure::Internet,
        Confidence::Medium,
        &[A_NO_CLOUD_FIREWALL, C_EMPTY_PASSWORDS],
    );
}

#[test]
fn empty_password_exposure_follows_bracket_glob_include() {
    let root = copy_fixture("accounts/empty_password_vulnerable");
    fs::create_dir_all(root.join("etc/ssh/sshd_config.d")).unwrap();
    fs::create_dir_all(root.join("proc/net")).unwrap();
    fs::write(
        root.join("etc/ssh/sshd_config"),
        "Include sshd_config.d/1[0].conf\nPort 22\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/ssh/sshd_config.d/10.conf"),
        "PermitEmptyPasswords yes\n",
    )
    .unwrap();
    fs::write(
        root.join("proc/net/tcp"),
        tcp_with(&[tcp_row(&endpoint("0.0.0.0", 22))]),
    )
    .unwrap();
    let f = finding_for_alice_in(&root);
    assert_account(
        &f,
        Exposure::Internet,
        Confidence::Medium,
        &[A_NO_CLOUD_FIREWALL],
    );
}

#[test]
fn empty_password_exposure_is_the_same_for_every_empty_account() {
    let shadow = shadow_with_empties(&["alice", "bob"]);
    let root = tree_with(
        "empty_password_vulnerable",
        &[
            ("etc/shadow", shadow.as_str()),
            ("etc/ssh/sshd_config", "PermitEmptyPasswords yes\nPort 22\n"),
            ("proc/net/tcp", ""),
        ],
    );
    let findings = run("accounts.empty_password", &root, nonroot_uid());
    let fails: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.status == Status::Fail)
        .collect();
    assert_eq!(fails.len(), 2, "{findings:#?}");
    for f in &fails {
        assert_eq!(f.exposure, Exposure::Internet, "{f:#?}");
        assert_eq!(f.confidence, Confidence::Medium, "{f:#?}");
        let mut got = f.assumptions.clone();
        got.sort();
        let mut want = vec![A_NO_CLOUD_FIREWALL.to_string(), B_NON_LOOPBACK.to_string()];
        want.sort();
        assert_eq!(got, want, "{f:#?}");
    }
    assert_eq!(fails[0].exposure, fails[1].exposure);
}

#[test]
fn empty_password_finding_never_contains_damaged_row_text() {
    let damaged = tcp_with(&[broken_row("FAKE_row_content")]);
    let root = tree_with(
        "empty_password_vulnerable",
        &[
            ("etc/ssh/sshd_config", "PermitEmptyPasswords yes\nPort 22\n"),
            ("proc/net/tcp", damaged.as_str()),
        ],
    );
    let f = finding_for_alice_in(&root);
    assert_account(
        &f,
        Exposure::Internet,
        Confidence::Medium,
        &[A_NO_CLOUD_FIREWALL, B_NON_LOOPBACK],
    );
    let json = serde_json::to_string(&f).expect("json");
    assert!(!json.contains("FAKE_row_content"), "{json}");
    assert!(!format!("{f:?}").contains("FAKE_row_content"), "{f:?}");
}
