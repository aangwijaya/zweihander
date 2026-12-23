//! M7.3 acceptance: sshd_config parser and `ssh.config` / `ssh.host_keys` Rules.

mod common;

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use common::{copy_fixture, fixture, my_uid, temp_dir};
use zwei_core::{Area, Category, Confidence, Exposure, Finding, Lang, Severity, Status};
use zwei_host::Ctx;
use zwei_host::engine::{self, Rule};
use zwei_host::parse::sshd::{
    OpenSshVersion, detect_openssh_version, parse_dpkg_openssh_version, parse_openssh_version,
    parse_sshd, parse_sshd_config,
};
use zwei_host::rules::ssh::{
    NO_CLOUD_FIREWALL_ASSUMPTION, SKIPPED_INCLUDE_ASSUMPTION,
    SSHD_ALLOWS_EMPTY_PASSWORDS_ASSUMPTION, SSHD_LISTENS_NON_LOOPBACK_ASSUMPTION,
    empty_passwords_reachable_from_internet, sshd_listens_non_loopback,
};
use zwei_host::rules::{self, ssh as ssh_rules};
use zwei_host::runner::{CannedRunner, CmdOutput};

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

fn run_with_runner(id: &str, root: &Path, runner: &CannedRunner) -> Vec<Finding> {
    let ctx = Ctx::for_test(root.to_path_buf(), nonroot_uid(), runner);
    engine::run_rule(&rule(id), &ctx)
}

fn run_fixture_with_runner(id: &str, name: &str, runner: &CannedRunner) -> Vec<Finding> {
    run_with_runner(id, &fixture(&format!("ssh/{name}")), runner)
}

fn run_fixture(id: &str, name: &str) -> Vec<Finding> {
    let runner = CannedRunner::new();
    run_fixture_with_runner(id, name, &runner)
}

fn cfg<'a>(findings: &'a [Finding], key: &str) -> &'a Finding {
    findings
        .iter()
        .find(|f| f.rule_id == "ssh.config" && f.evidence.iter().any(|e| e.contains(key)))
        .unwrap_or_else(|| panic!("no ssh.config Finding for {key}: {findings:#?}"))
}

fn evidence(f: &Finding) -> String {
    f.evidence.join("\n")
}

fn ssh_tree(tag: &str, config: &str, dpkg_version: Option<&str>) -> PathBuf {
    let root = temp_dir(tag);
    fs::create_dir_all(root.join("etc/ssh")).expect("mkdir etc/ssh");
    fs::write(root.join("etc/ssh/sshd_config"), config).expect("write sshd_config");
    if let Some(v) = dpkg_version {
        fs::create_dir_all(root.join("var/lib/dpkg")).expect("mkdir dpkg");
        fs::write(
            root.join("var/lib/dpkg/status"),
            format!("Package: openssh-server\nStatus: install ok installed\nVersion: {v}\n"),
        )
        .expect("write dpkg status");
    }
    root
}

fn chmod_zero(path: &Path) -> bool {
    fs::set_permissions(path, fs::Permissions::from_mode(0o000)).expect("chmod 000");
    fs::read(path).is_err()
}

#[test]
fn ssh_rules_metadata_is_complete_and_bilingual() {
    let all = rules::all();
    let config = all
        .iter()
        .find(|r| r.def.id == "ssh.config")
        .expect("ssh.config is registered");
    assert_eq!(config.def.category, Category::Ssh);
    assert_eq!(config.def.group(), "ssh");

    let keys = all
        .iter()
        .find(|r| r.def.id == "ssh.host_keys")
        .expect("ssh.host_keys is registered");
    assert_eq!(keys.def.category, Category::Ssh);
    assert_eq!(keys.def.severity, Severity::Info);

    for r in [config, keys] {
        assert!(!r.def.cwe.is_empty(), "{} needs a CWE", r.def.id);
        assert!(!r.def.title.0.is_empty() && !r.def.title.1.is_empty());
        assert_ne!(r.def.title.0, r.def.title.1);
        assert!(!r.def.description.0.is_empty() && !r.def.description.1.is_empty());
        assert_ne!(r.def.description.0, r.def.description.1);
        assert!(!r.def.remediation.0.is_empty() && !r.def.remediation.1.is_empty());
        assert_ne!(r.def.remediation.0, r.def.remediation.1);
        for text in [r.def.remediation.0, r.def.remediation.1] {
            let lower = text.to_ascii_lowercase();
            assert!(
                lower.contains("hybrid") && lower.contains("mlkem768x25519-sha256"),
                "{} remediation must recommend hybrid PQ: {text}",
                r.def.id
            );
        }
    }
}

#[test]
fn config_reports_one_finding_per_key_with_spec_severities() {
    let findings = run_fixture("ssh.config", "config_vulnerable");
    assert_eq!(findings.len(), 7, "{findings:#?}");

    let expected = [
        ("PermitRootLogin", Severity::High, Exposure::Internet, true),
        (
            "PasswordAuthentication",
            Severity::Medium,
            Exposure::Internet,
            true,
        ),
        (
            "PermitEmptyPasswords",
            Severity::Critical,
            Exposure::Internet,
            true,
        ),
        (
            "PermitUserEnvironment",
            Severity::Medium,
            Exposure::Local,
            false,
        ),
        ("X11Forwarding", Severity::Low, Exposure::Local, false),
        ("MaxAuthTries", Severity::Low, Exposure::Internet, true),
        ("KexAlgorithms", Severity::Low, Exposure::Network, false),
    ];
    let mut fingerprints = BTreeSet::new();
    for (key, severity, exposure, internet_assumption) in expected {
        let f = cfg(&findings, key);
        assert_eq!(f.rule_id, "ssh.config");
        assert_eq!(f.area, Area::Host);
        assert_eq!(f.category, Category::Ssh);
        assert_eq!(f.status, Status::Fail, "{key}: {f:#?}");
        assert_eq!(f.severity, severity, "{key}");
        assert_eq!(f.exposure, exposure, "{key}");
        assert!(
            fingerprints.insert(f.fingerprint.clone()),
            "duplicate fingerprint for {key}"
        );
        let ev = evidence(f);
        assert!(ev.contains("/etc/ssh/sshd_config:"), "{key}: {ev}");
        if internet_assumption {
            assert!(
                f.assumptions
                    .iter()
                    .any(|a| a == NO_CLOUD_FIREWALL_ASSUMPTION),
                "{key} needs the no cloud firewall Assumption: {f:#?}"
            );
            assert_eq!(f.confidence, Confidence::Medium, "{key}");
        } else {
            assert!(f.assumptions.is_empty(), "{key}: {f:#?}");
            assert_eq!(f.confidence, Confidence::High, "{key}");
        }
    }
    assert!(evidence(cfg(&findings, "PermitRootLogin")).contains("yes"));
    assert!(evidence(cfg(&findings, "MaxAuthTries")).contains("10"));
    assert!(evidence(cfg(&findings, "KexAlgorithms")).contains("curve25519-sha256"));
    // First value wins: the later `PermitRootLogin no` must not appear.
    assert!(!evidence(cfg(&findings, "PermitRootLogin")).contains("PermitRootLogin no"));
}

#[test]
fn safe_config_passes_with_included_values_first() {
    let findings = run_fixture("ssh.config", "config_safe");
    assert_eq!(findings.len(), 7, "{findings:#?}");
    let included = "/etc/ssh/sshd_config.d/10-hardening.conf";
    let checks = [
        ("PermitRootLogin", "prohibit-password", 1),
        ("PasswordAuthentication", "no", 2),
        ("PermitEmptyPasswords", "no", 3),
        ("PermitUserEnvironment", "no", 4),
        ("X11Forwarding", "no", 5),
        ("MaxAuthTries", "4", 6),
        ("KexAlgorithms", "mlkem768x25519-sha256", 7),
    ];
    for (key, value, line) in checks {
        let f = cfg(&findings, key);
        assert_eq!(f.status, Status::Pass, "{key}: {f:#?}");
        let ev = evidence(f);
        assert!(ev.contains(&format!("{included}:{line}:")), "{key}: {ev}");
        assert!(ev.contains(value), "{key}: {ev}");
        assert!(!ev.contains("built-in default"), "{key}: {ev}");
    }
    let kex = cfg(&findings, "KexAlgorithms");
    assert_eq!(kex.confidence, Confidence::High);
    assert!(kex.assumptions.is_empty());
    assert!(evidence(kex).contains("10.0"), "{:#?}", kex.evidence);
    assert!(
        kex.remediation.contains("mlkem768x25519-sha256"),
        "{}",
        kex.remediation
    );
    for key in ["PermitUserEnvironment", "X11Forwarding"] {
        assert_eq!(cfg(&findings, key).exposure, Exposure::Local);
    }
    for key in ["PermitRootLogin", "MaxAuthTries"] {
        let f = cfg(&findings, key);
        assert_eq!(f.exposure, Exposure::Internet);
        assert_eq!(f.confidence, Confidence::Medium);
        assert!(
            f.assumptions
                .iter()
                .any(|a| a == NO_CLOUD_FIREWALL_ASSUMPTION)
        );
    }
}

#[test]
fn missing_keys_use_built_in_defaults() {
    let findings = run_fixture("ssh.config", "defaults");
    assert_eq!(findings.len(), 7, "{findings:#?}");
    let expected = [
        ("PermitRootLogin", Status::Pass, "prohibit-password"),
        ("PasswordAuthentication", Status::Fail, "yes"),
        ("PermitEmptyPasswords", Status::Pass, "no"),
        ("PermitUserEnvironment", Status::Pass, "no"),
        ("X11Forwarding", Status::Pass, "no"),
        ("MaxAuthTries", Status::Fail, "6"),
        ("KexAlgorithms", Status::Pass, "OpenSSH"),
    ];
    for (key, status, default) in expected {
        let f = cfg(&findings, key);
        assert_eq!(f.status, status, "{key}: {f:#?}");
        let ev = evidence(f);
        assert!(ev.contains("built-in default"), "{key}: {ev}");
        assert!(ev.contains(default), "{key}: {ev}");
    }
    assert!(evidence(cfg(&findings, "KexAlgorithms")).contains("10.0"));
}

#[test]
fn openssh_version_detection_uses_dpkg_then_sshd_then_ssh() {
    let status = fs::read_to_string(fixture("ssh/config_vulnerable/var/lib/dpkg/status"))
        .expect("dpkg fixture");
    assert_eq!(
        parse_dpkg_openssh_version(&status),
        Some(OpenSshVersion::new(9, 6))
    );
    assert_eq!(
        parse_openssh_version("OpenSSH_10.0p1 Ubuntu-3ubuntu1, OpenSSL 3.5.0\n"),
        Some(OpenSshVersion::new(10, 0))
    );
    assert_eq!(parse_openssh_version("no version here"), None);

    // dpkg wins even when the runner would report an old version.
    let runner = CannedRunner::new()
        .with("/usr/sbin/sshd", &["-V"], b"OpenSSH_8.0p1 old\n")
        .with("/usr/bin/ssh", &["-V"], b"OpenSSH_8.0p1 old\n");
    let ctx = Ctx::for_test(fixture("ssh/config_safe"), nonroot_uid(), &runner);
    assert_eq!(
        detect_openssh_version(&ctx),
        Some(OpenSshVersion::new(10, 0))
    );
    let findings = run_fixture_with_runner("ssh.config", "config_safe", &runner);
    assert_eq!(
        cfg(&findings, "KexAlgorithms").status,
        Status::Pass,
        "{findings:#?}"
    );

    // No dpkg: sshd -V next, including output on stderr.
    let runner = CannedRunner::new().with_output(
        "/usr/sbin/sshd",
        &["-V"],
        CmdOutput {
            status: Some(0),
            stdout: Vec::new(),
            stderr: b"OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\n".to_vec(),
        },
    );
    let ctx = Ctx::for_test(fixture("ssh/no_dpkg"), nonroot_uid(), &runner);
    assert_eq!(
        detect_openssh_version(&ctx),
        Some(OpenSshVersion::new(9, 6))
    );
    let findings = run_fixture_with_runner("ssh.config", "no_dpkg", &runner);
    assert_eq!(cfg(&findings, "KexAlgorithms").status, Status::Fail);
    assert!(evidence(cfg(&findings, "KexAlgorithms")).contains("9.6"));

    // Then ssh -V.
    let runner =
        CannedRunner::new().with("/usr/bin/ssh", &["-V"], b"OpenSSH_10.0p1 Ubuntu-3ubuntu1\n");
    let ctx = Ctx::for_test(fixture("ssh/no_dpkg"), nonroot_uid(), &runner);
    assert_eq!(
        detect_openssh_version(&ctx),
        Some(OpenSshVersion::new(10, 0))
    );
}

#[test]
fn dpkg_status_ignores_removed_openssh_server() {
    let removed =
        "Package: openssh-server\nStatus: deinstall ok config-files\nVersion: 1:10.0p1-1\n";
    assert_eq!(parse_dpkg_openssh_version(removed), None);
    let not_installed =
        "Package: openssh-server\nStatus: purge ok not-installed\nVersion: 1:9.6p1-1\n";
    assert_eq!(parse_dpkg_openssh_version(not_installed), None);
    let other_installed = "Package: openssh-server\nStatus: deinstall ok config-files\nVersion: 1:10.0p1-1\n\nPackage: bash\nStatus: install ok installed\nVersion: 5.2-1\n";
    assert_eq!(parse_dpkg_openssh_version(other_installed), None);

    let root = temp_dir("dpkg-removed");
    fs::create_dir_all(root.join("etc/ssh")).unwrap();
    fs::write(root.join("etc/ssh/sshd_config"), "KexAlgorithms ^curve\n").unwrap();
    fs::create_dir_all(root.join("var/lib/dpkg")).unwrap();
    fs::write(root.join("var/lib/dpkg/status"), removed).unwrap();
    let runner =
        CannedRunner::new().with("/usr/bin/ssh", &["-V"], b"OpenSSH_9.6p1 Ubuntu-3ubuntu1\n");
    let ctx = Ctx::for_test(root, nonroot_uid(), &runner);
    assert_eq!(
        detect_openssh_version(&ctx),
        Some(OpenSshVersion::new(9, 6)),
        "a removed openssh-server package must not supply the version"
    );
}

#[test]
fn symlinked_include_is_recorded_with_evidence_and_assumption() {
    let root = temp_dir("symlink-include");
    fs::create_dir_all(root.join("etc/ssh/sshd_config.d")).unwrap();
    fs::create_dir_all(root.join("var/lib/dpkg")).unwrap();
    fs::write(root.join("etc/ssh/hidden.conf"), "PermitRootLogin yes\n").unwrap();
    symlink(
        "../hidden.conf",
        root.join("etc/ssh/sshd_config.d/10-extra.conf"),
    )
    .unwrap();
    fs::write(
        root.join("etc/ssh/sshd_config"),
        "Include sshd_config.d/*.conf\n",
    )
    .unwrap();
    fs::write(
        root.join("var/lib/dpkg/status"),
        "Package: openssh-server\nStatus: install ok installed\nVersion: 1:10.0p1-1\n",
    )
    .unwrap();

    let runner = CannedRunner::new();
    let ctx = Ctx::for_test(root.clone(), nonroot_uid(), &runner);
    let config = parse_sshd_config(&ctx).expect("parse symlinked include");
    assert!(
        config.get("PermitRootLogin").is_none(),
        "symlinked include must not be followed: {config:#?}"
    );
    assert_eq!(config.skipped_includes.len(), 1, "{config:#?}");
    assert_eq!(
        config.skipped_includes[0].path,
        "/etc/ssh/sshd_config.d/10-extra.conf"
    );
    assert!(
        config.skipped_includes[0].reason.contains("symlink"),
        "{}",
        config.skipped_includes[0].reason
    );

    let findings = engine::run_rule(&rule("ssh.config"), &ctx);
    assert_eq!(findings.len(), 7, "{findings:#?}");
    for f in &findings {
        let ev = evidence(f);
        assert!(
            ev.contains("/etc/ssh/sshd_config.d/10-extra.conf: skipped Include: "),
            "{ev}"
        );
        assert!(
            f.assumptions
                .iter()
                .any(|a| a == SKIPPED_INCLUDE_ASSUMPTION),
            "{f:#?}"
        );
    }
    let root_login = cfg(&findings, "PermitRootLogin");
    assert_eq!(root_login.status, Status::Pass, "{root_login:#?}");
    assert!(evidence(root_login).contains("built-in default"));
    assert!(!evidence(root_login).contains("PermitRootLogin yes"));
    let local = cfg(&findings, "PermitUserEnvironment");
    assert_eq!(local.status, Status::Pass);
    assert_eq!(
        local.confidence,
        Confidence::Medium,
        "assumption lowers confidence"
    );

    let host_keys = engine::run_rule(&rule("ssh.host_keys"), &ctx);
    assert_eq!(host_keys.len(), 1, "{host_keys:#?}");
    let ev = evidence(&host_keys[0]);
    assert!(ev.contains("/etc/ssh/sshd_config.d/10-extra.conf: skipped Include: "));
    assert!(
        host_keys[0]
            .assumptions
            .iter()
            .any(|a| a == SKIPPED_INCLUDE_ASSUMPTION)
    );
}

#[test]
fn unreadable_include_is_recorded_and_main_directives_are_kept() {
    let root = temp_dir("include-too-large");
    fs::create_dir_all(root.join("etc/ssh")).unwrap();
    fs::create_dir_all(root.join("var/lib/dpkg")).unwrap();
    fs::write(
        root.join("etc/ssh/sshd_config"),
        "Include big.conf\nPermitRootLogin yes\n",
    )
    .unwrap();
    let big = root.join("etc/ssh/big.conf");
    let file = fs::File::create(&big).unwrap();
    file.set_len(8 * 1024 * 1024 + 1).unwrap();
    drop(file);
    fs::write(
        root.join("var/lib/dpkg/status"),
        "Package: openssh-server\nStatus: install ok installed\nVersion: 1:10.0p1-1\n",
    )
    .unwrap();

    let runner = CannedRunner::new();
    let ctx = Ctx::for_test(root, nonroot_uid(), &runner);
    let config = parse_sshd_config(&ctx).expect("bad include must not abort the config");
    assert_eq!(config.value("PermitRootLogin"), Some("yes"));
    assert_eq!(config.skipped_includes.len(), 1, "{config:#?}");
    assert_eq!(config.skipped_includes[0].path, "/etc/ssh/big.conf");
    assert!(
        config.skipped_includes[0]
            .reason
            .contains("larger than the read limit"),
        "{}",
        config.skipped_includes[0].reason
    );

    let findings = engine::run_rule(&rule("ssh.config"), &ctx);
    assert_eq!(findings.len(), 7, "{findings:#?}");
    let root_login = cfg(&findings, "PermitRootLogin");
    assert_eq!(root_login.status, Status::Fail, "{root_login:#?}");
    let ev = evidence(root_login);
    assert!(ev.contains("/etc/ssh/big.conf: skipped Include: "), "{ev}");
    assert!(ev.contains("PermitRootLogin yes"), "{ev}");
    assert!(!ev.contains("built-in default"), "{ev}");
    assert!(
        root_login
            .assumptions
            .iter()
            .any(|a| a == SKIPPED_INCLUDE_ASSUMPTION)
    );
    let x11 = cfg(&findings, "X11Forwarding");
    assert_eq!(x11.status, Status::Pass);
    let ev = evidence(x11);
    assert!(ev.contains("/etc/ssh/big.conf: skipped Include: "), "{ev}");
    assert!(ev.contains("built-in default"), "{ev}");
    assert_eq!(x11.confidence, Confidence::Medium);
}

#[test]
fn host_key_path_is_escaped_in_evidence() {
    let root = temp_dir("host-key-escape");
    fs::create_dir_all(root.join("etc/ssh")).unwrap();
    fs::write(
        root.join("etc/ssh/sshd_config"),
        "HostKey /etc/ssh/ssh_host_rsa_key\u{202E}\u{1B}\n",
    )
    .unwrap();
    let runner = CannedRunner::new();
    let findings = run_with_runner("ssh.host_keys", &root, &runner);
    assert_eq!(findings.len(), 1, "{findings:#?}");
    let ev = evidence(&findings[0]);
    assert!(
        ev.contains("ssh_host_rsa_key\\u{202E}\\u{1B}: RSA host key"),
        "{ev:?}"
    );
    assert!(
        !ev.contains('\u{202E}') && !ev.contains('\u{1B}'),
        "raw invisible characters in evidence: {ev:?}"
    );
    let json = serde_json::to_string(&findings).unwrap();
    assert!(
        !json.contains('\u{202E}') && !json.contains('\u{1B}'),
        "{json:?}"
    );
}

#[test]
fn unknown_or_old_openssh_fails_kex_with_assumption_only_when_unknown() {
    let runner = CannedRunner::new();
    let findings = run_fixture_with_runner("ssh.config", "no_dpkg", &runner);
    let kex = cfg(&findings, "KexAlgorithms");
    assert_eq!(kex.status, Status::Fail);
    assert_eq!(kex.severity, Severity::Low);
    assert_eq!(kex.exposure, Exposure::Network);
    assert_eq!(kex.confidence, Confidence::Medium);
    assert!(
        kex.assumptions
            .iter()
            .any(|a| a == "OpenSSH version is unknown"),
        "{kex:#?}"
    );
    let ev = evidence(kex);
    assert!(ev.contains("unknown"), "{ev}");
    assert!(ev.contains("mlkem768x25519-sha256"), "{ev}");

    let old = run_fixture("ssh.config", "version_old");
    let kex = cfg(&old, "KexAlgorithms");
    assert_eq!(kex.status, Status::Fail);
    assert_eq!(kex.exposure, Exposure::Network);
    assert_eq!(kex.confidence, Confidence::High);
    assert!(kex.assumptions.is_empty(), "{kex:#?}");
    let ev = evidence(kex);
    assert!(ev.contains("8.9"), "{ev}");
    assert!(ev.contains("9.0"), "{ev}");
}

#[test]
fn kex_algorithms_handles_removal_explicit_and_prepend_forms() {
    let cases: [(&str, Option<&str>, bool); 11] = [
        // Explicit list with PQ passes on >= 9.0.
        (
            "KexAlgorithms sntrup761x25519-sha512@openssh.com\n",
            Some("1:9.0p1-1"),
            true,
        ),
        // Explicit list without PQ fails.
        (
            "KexAlgorithms curve25519-sha256\n",
            Some("1:9.6p1-1"),
            false,
        ),
        // mlkem exists only from 9.9: an explicit list with only mlkem fails on 9.6.
        (
            "KexAlgorithms mlkem768x25519-sha256\n",
            Some("1:9.6p1-1"),
            false,
        ),
        // The same explicit list passes on 9.9 when mlkem is available.
        (
            "KexAlgorithms mlkem768x25519-sha256\n",
            Some("1:9.9p1-1"),
            true,
        ),
        // On 9.6 mlkem alone is unavailable, but sntrup in the same list is.
        (
            "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com\n",
            Some("1:9.6p1-1"),
            true,
        ),
        // Removal of one hybrid still leaves the other on 10.0.
        (
            "KexAlgorithms -mlkem768x25519-sha256\n",
            Some("1:10.0p1-1"),
            true,
        ),
        // Removing both PQ hybrids fails.
        (
            "KexAlgorithms -mlkem768x25519-sha256,-sntrup761x25519-sha512*\n",
            Some("1:10.0p1-1"),
            false,
        ),
        // On 9.x the default hybrid is sntrup; removing it fails.
        (
            "KexAlgorithms -sntrup761x25519-sha512@openssh.com\n",
            Some("1:9.6p1-1"),
            false,
        ),
        // Prepending keeps the default set.
        (
            "KexAlgorithms ^curve25519-sha256\n",
            Some("1:9.6p1-1"),
            true,
        ),
        // Appending keeps the default set.
        (
            "KexAlgorithms +curve25519-sha256\n",
            Some("1:9.6p1-1"),
            true,
        ),
        // An old OpenSSH fails even with an explicit PQ list.
        (
            "KexAlgorithms mlkem768x25519-sha256\n",
            Some("1:8.9p1-1"),
            false,
        ),
    ];
    for (i, (config, version, pass)) in cases.into_iter().enumerate() {
        let root = ssh_tree(&format!("kex-{i}"), config, version);
        let findings = run_with_runner("ssh.config", &root, &CannedRunner::new());
        let kex = cfg(&findings, "KexAlgorithms");
        let want = if pass { Status::Pass } else { Status::Fail };
        assert_eq!(kex.status, want, "case {i} {config:?}: {kex:#?}");
    }
}

#[test]
fn parser_first_wins_key_value_and_case_insensitive_keys() {
    let root = fixture("ssh/syntax");
    let runner = CannedRunner::new();
    let ctx = Ctx::for_test(root.clone(), nonroot_uid(), &runner);
    let config = parse_sshd_config(&ctx).expect("parse syntax fixture");
    let path = "/etc/ssh/sshd_config";

    let root_login = config.get("PermitRootLogin").expect("PermitRootLogin");
    assert_eq!(root_login.key, "permitrootlogin");
    assert_eq!(root_login.value, "yes");
    assert_eq!(root_login.path, path);
    assert_eq!(root_login.line, 2);
    assert_eq!(
        config
            .get("passwordauthentication")
            .expect("password")
            .value,
        "no"
    );
    assert_eq!(
        config.get("KexAlgorithms").expect("kex").value,
        "mlkem768x25519-sha256"
    );
    assert_eq!(config.get("x11forwarding").expect("x11").value, "no");
    assert_eq!(
        config.get("x11forwarding").expect("x11").line,
        7,
        "inline comments are stripped"
    );

    let text = fs::read_to_string(root.join("etc/ssh/sshd_config")).unwrap();
    let directives = parse_sshd(&text);
    assert!(
        directives
            .iter()
            .all(|d| d.key == d.key.to_ascii_lowercase()),
        "{directives:#?}"
    );
    assert_eq!(
        directives
            .iter()
            .find(|d| d.key == "permitrootlogin")
            .unwrap()
            .value,
        "yes"
    );
}

#[test]
fn parser_stops_at_match_block() {
    let root = fixture("ssh/match");
    let runner = CannedRunner::new();
    let ctx = Ctx::for_test(root, nonroot_uid(), &runner);
    let config = parse_sshd_config(&ctx).expect("parse match fixture");
    assert_eq!(
        config.get("PermitRootLogin").expect("root login").value,
        "prohibit-password"
    );
    assert!(
        config.get("PasswordAuthentication").is_none(),
        "lines after Match must not be read: {config:#?}"
    );
    assert!(config.get("Match").is_none());
}

#[test]
fn parser_follows_include_relative_to_etc_ssh_with_globs_and_lexical_order() {
    let root = fixture("ssh/include");
    let runner = CannedRunner::new();
    let ctx = Ctx::for_test(root, nonroot_uid(), &runner);
    let config = parse_sshd_config(&ctx).expect("parse include fixture");

    let password = config.get("PasswordAuthentication").expect("password");
    assert_eq!(password.value, "yes");
    assert_eq!(password.path, "/etc/ssh/sshd_config.d/10-first.conf");
    assert_eq!(password.line, 1);

    let max = config.get("MaxAuthTries").expect("max auth tries");
    assert_eq!(max.value, "3");
    assert_eq!(max.path, "/etc/ssh/nested/1.conf");
    assert_eq!(max.line, 1);

    let x11 = config.get("X11Forwarding").expect("x11");
    assert_eq!(x11.value, "yes");
    assert_eq!(x11.path, "/etc/ssh/sshd_config.d/20-second.conf");

    assert!(
        config.get("PermitRootLogin").is_none(),
        "glob must not match notmatch.txt or 100-extra.conf: {config:#?}"
    );
    for p in [
        "/etc/ssh/sshd_config",
        "/etc/ssh/sshd_config.d/10-first.conf",
        "/etc/ssh/nested/1.conf",
        "/etc/ssh/sshd_config.d/20-second.conf",
    ] {
        assert!(
            config.files.iter().any(|f| f == p),
            "{p} in {:?}",
            config.files
        );
    }
}

#[test]
fn parser_limits_include_depth_to_eight() {
    let root = fixture("ssh/include_depth");
    let runner = CannedRunner::new();
    let ctx = Ctx::for_test(root, nonroot_uid(), &runner);
    let config = parse_sshd_config(&ctx).expect("parse depth fixture");
    assert_eq!(
        config.get("MaxAuthTries").expect("depth 8 is read").value,
        "2"
    );
    assert!(
        config.get("PermitRootLogin").is_none(),
        "depth 9 must not be read: {config:#?}"
    );
    assert!(
        config
            .skipped_includes
            .iter()
            .any(|s| s.path == "/etc/ssh/deep/9.conf"),
        "the Include past the depth limit must be recorded: {:#?}",
        config.skipped_includes
    );
}

#[test]
fn parser_matches_bracket_globs_in_includes() {
    let root = temp_dir("include-bracket");
    fs::create_dir_all(root.join("etc/ssh/sshd_config.d")).unwrap();
    fs::write(
        root.join("etc/ssh/sshd_config"),
        "Include sshd_config.d/1[0-2]-?.conf sshd_config.d/2[!1]-?.conf sshd_config.d/6[0-1].conf\n",
    )
    .unwrap();
    for (name, text) in [
        ("10-a.conf", "PermitRootLogin no\n"),
        ("11-b.conf", "MaxAuthTries 3\n"),
        ("13-c.conf", "PermitEmptyPasswords yes\n"),
        ("20-d.conf", "PermitUserEnvironment yes\n"),
        ("21-e.conf", "X11Forwarding yes\n"),
        ("60.conf", "PasswordAuthentication no\n"),
        ("62.conf", "PermitEmptyPasswords yes\n"),
    ] {
        fs::write(root.join("etc/ssh/sshd_config.d").join(name), text).unwrap();
    }
    let runner = CannedRunner::new();
    let ctx = Ctx::for_test(root, nonroot_uid(), &runner);
    let config = parse_sshd_config(&ctx).expect("parse bracket include");
    assert_eq!(config.value("PermitRootLogin"), Some("no"), "{config:#?}");
    assert_eq!(config.value("MaxAuthTries"), Some("3"), "{config:#?}");
    assert_eq!(
        config.value("PermitUserEnvironment"),
        Some("yes"),
        "{config:#?}"
    );
    assert_eq!(
        config.value("PasswordAuthentication"),
        Some("no"),
        "{config:#?}"
    );
    assert!(
        config.value("PermitEmptyPasswords").is_none(),
        "13-c.conf and 62.conf are outside the bracket patterns: {config:#?}"
    );
    assert!(
        config.value("X11Forwarding").is_none(),
        "21-e.conf is excluded by [!1]: {config:#?}"
    );
}

#[test]
fn parser_records_an_unreadable_glob_directory() {
    let root = temp_dir("include-unreadable-dir");
    fs::create_dir_all(root.join("etc/ssh/sshd_config.d")).unwrap();
    fs::write(
        root.join("etc/ssh/sshd_config"),
        "Include sshd_config.d/*.conf\nPermitEmptyPasswords no\n",
    )
    .unwrap();
    let dir = root.join("etc/ssh/sshd_config.d");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read_dir(&dir).is_err() {
        let runner = CannedRunner::new();
        let ctx = Ctx::for_test(root, nonroot_uid(), &runner);
        let config = parse_sshd_config(&ctx).expect("unreadable include dir must not abort");
        assert_eq!(config.value("PermitEmptyPasswords"), Some("no"));
        assert!(
            config
                .skipped_includes
                .iter()
                .any(|s| s.path == "/etc/ssh/sshd_config.d"),
            "{:#?}",
            config.skipped_includes
        );
    } else {
        eprintln!("skipping unreadable directory check: process can read mode 000 directories");
    }
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();

    // A missing directory, or a file in its place, is not a skipped Include.
    for name in ["missing", "file"] {
        let root = temp_dir(&format!("include-{name}-dir"));
        fs::create_dir_all(root.join("etc/ssh")).unwrap();
        fs::write(
            root.join("etc/ssh/sshd_config"),
            "Include sshd_config.d/*.conf\n",
        )
        .unwrap();
        if name == "file" {
            fs::write(root.join("etc/ssh/sshd_config.d"), "x\n").unwrap();
        }
        let runner = CannedRunner::new();
        let ctx = Ctx::for_test(root, nonroot_uid(), &runner);
        let config = parse_sshd_config(&ctx).expect("parse");
        assert!(config.skipped_includes.is_empty(), "{name}: {config:#?}");
    }
}

#[test]
fn a_symlinked_include_directory_is_still_read() {
    let root = temp_dir("include-symlink-dir");
    fs::create_dir_all(root.join("etc/ssh/real.d")).unwrap();
    fs::write(
        root.join("etc/ssh/sshd_config"),
        "Include sshd_config.d/*.conf\nPermitRootLogin no\nPermitEmptyPasswords no\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/ssh/real.d/10-extra.conf"),
        "PermitRootLogin yes\nPermitEmptyPasswords yes\n",
    )
    .unwrap();
    symlink("real.d", root.join("etc/ssh/sshd_config.d")).unwrap();
    let runner = CannedRunner::new();
    let ctx = Ctx::for_test(root.clone(), nonroot_uid(), &runner);
    let config = parse_sshd_config(&ctx).expect("parse");
    assert!(config.skipped_includes.is_empty(), "{config:#?}");
    let findings = run_with_runner("ssh.config", &root, &CannedRunner::new());
    for key in ["PermitRootLogin", "PermitEmptyPasswords"] {
        assert!(
            findings
                .iter()
                .any(|f| f.status == Status::Fail && evidence(f).contains(key)),
            "{key} must fail: {findings:#?}"
        );
    }
}

#[test]
fn include_glob_with_many_stars_stays_fast() {
    let root = temp_dir("include-many-stars");
    fs::create_dir_all(root.join("etc/ssh/sshd_config.d")).unwrap();
    fs::write(
        root.join("etc/ssh/sshd_config"),
        "Include sshd_config.d/*a*a*a*a*a*b\nInclude sshd_config.d/*a*a*c\n",
    )
    .unwrap();
    for (tail, text) in [("", "MaxAuthTries 9\n"), ("c", "MaxAuthTries 3\n")] {
        let name = format!("{}{tail}", "a".repeat(150));
        fs::write(root.join("etc/ssh/sshd_config.d").join(name), text).unwrap();
    }
    let runner = CannedRunner::new();
    let ctx = Ctx::for_test(root, nonroot_uid(), &runner);
    let start = std::time::Instant::now();
    let config = parse_sshd_config(&ctx).expect("parse");
    assert!(start.elapsed().as_secs() < 2, "{:?}", start.elapsed());
    assert_eq!(config.value("MaxAuthTries"), Some("3"));
}

#[test]
fn host_keys_reports_rsa_and_ecdsa_info_without_key_material() {
    let findings = run_fixture("ssh.host_keys", "host_keys_vulnerable");
    assert_eq!(findings.len(), 3, "{findings:#?}");
    let mut fingerprints = BTreeSet::new();
    for f in &findings {
        assert_eq!(f.rule_id, "ssh.host_keys");
        assert_eq!(f.area, Area::Host);
        assert_eq!(f.category, Category::Ssh);
        assert_eq!(f.severity, Severity::Info);
        assert_eq!(f.status, Status::Info);
        assert_eq!(f.exposure, Exposure::Local);
        assert!(fingerprints.insert(f.fingerprint.clone()));
    }
    let text: String = findings
        .iter()
        .map(|f| format!("{}\n{}", evidence(f), f.description))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(text.contains("/etc/ssh/ssh_host_rsa_key"), "{text}");
    assert!(text.contains("/etc/ssh/ssh_host_ecdsa_key"), "{text}");
    assert!(text.contains("/etc/ssh/custom_key"), "{text}");
    assert!(text.contains("RSA"), "{text}");
    assert!(text.contains("ECDSA"), "{text}");
    assert!(!text.contains("ssh_host_ed25519_key"), "{text}");
    let json = serde_json::to_string(&findings).expect("json");
    assert!(!json.contains("FAKEEXAMPLEKEYMATERIAL"), "{json}");
}

#[test]
fn host_keys_safe_reports_no_classical_keys() {
    let findings = run_fixture("ssh.host_keys", "host_keys_safe");
    assert_eq!(findings.len(), 1, "{findings:#?}");
    let f = &findings[0];
    assert_eq!(f.severity, Severity::Info);
    assert_eq!(f.status, Status::Info);
    let ev = evidence(f);
    assert!(ev.contains("no RSA or ECDSA host keys"), "{ev}");
    let json = serde_json::to_string(&findings).expect("json");
    assert!(!json.contains("FAKEEXAMPLEKEYMATERIAL"), "{json}");
}

#[test]
fn host_keys_infers_from_filename_without_reading_private_key() {
    let root = temp_dir("host-key-name");
    fs::create_dir_all(root.join("etc/ssh")).expect("mkdir");
    fs::write(
        root.join("etc/ssh/sshd_config"),
        "HostKey /etc/ssh/ssh_host_rsa_key\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/ssh/ssh_host_rsa_key"),
        "FAKEPRIVATEKEYMATERIAL\n",
    )
    .unwrap();
    let findings = run_with_runner("ssh.host_keys", &root, &CannedRunner::new());
    assert_eq!(findings.len(), 1, "{findings:#?}");
    let f = &findings[0];
    assert_eq!(f.severity, Severity::Info);
    let ev = evidence(f);
    assert!(ev.contains("RSA"), "{ev}");
    assert!(
        !ev.contains("FAKEPRIVATEKEYMATERIAL"),
        "private key content leaked: {ev}"
    );
    let json = serde_json::to_string(&findings).expect("json");
    assert!(!json.contains("FAKEPRIVATEKEYMATERIAL"), "{json}");
}

#[test]
fn empty_password_exposure_tracks_sshd_config_and_non_loopback_listeners() {
    let cases = [
        ("listener_remote", true, true),
        ("listener_loopback", false, false),
        ("listener_ipv6_remote", true, true),
        ("listener_disabled", false, true),
    ];
    for (name, reachable, listens) in cases {
        let root = fixture(&format!("ssh/{name}"));
        let runner = CannedRunner::new();
        let ctx = Ctx::for_test(root, nonroot_uid(), &runner);
        assert_eq!(
            empty_passwords_reachable_from_internet(&ctx),
            reachable,
            "{name}"
        );
        assert_eq!(sshd_listens_non_loopback(&ctx), listens, "{name}");
    }

    // An IPv4-mapped loopback address is still loopback.
    let root = copy_fixture("ssh/listener_ipv6_remote");
    fs::write(
        root.join("proc/net/tcp6"),
        "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0000000000000000FFFF00000100007F:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 100 1 0000000000000000 100 0 0 10 0\n",
    )
    .unwrap();
    let runner = CannedRunner::new();
    let ctx = Ctx::for_test(root, nonroot_uid(), &runner);
    assert!(!sshd_listens_non_loopback(&ctx));
    assert!(!empty_passwords_reachable_from_internet(&ctx));

    // Included PermitEmptyPasswords yes counts; a later no does not win.
    let root = temp_dir("listener-include");
    fs::create_dir_all(root.join("etc/ssh/sshd_config.d")).unwrap();
    fs::create_dir_all(root.join("proc/net")).unwrap();
    fs::write(
        root.join("etc/ssh/sshd_config"),
        "Include sshd_config.d/10.conf\nPermitEmptyPasswords no\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/ssh/sshd_config.d/10.conf"),
        "PermitEmptyPasswords yes\n",
    )
    .unwrap();
    fs::write(
        root.join("proc/net/tcp"),
        "  sl  local_address rem_address   st\n   0: 00000000:0016 00000000:0000 0A\n",
    )
    .unwrap();
    let runner = CannedRunner::new();
    let ctx = Ctx::for_test(root, nonroot_uid(), &runner);
    assert!(empty_passwords_reachable_from_internet(&ctx));
}

#[test]
fn ssh_config_is_skipped_without_root() {
    let root = copy_fixture("ssh/config_vulnerable");
    let config_path = root.join("etc/ssh/sshd_config");
    if !chmod_zero(&config_path) {
        eprintln!("skipping: process can read mode 000 files");
        return;
    }
    let runner = CannedRunner::new();
    let findings = run_with_runner("ssh.config", &root, &runner);
    assert_eq!(findings.len(), 7, "{findings:#?}");
    for f in &findings {
        assert_eq!(f.status, Status::Skipped, "{f:#?}");
        assert!(f.needs_root, "{f:#?}");
        assert!(
            f.evidence.iter().any(|e| e.contains("needs root")),
            "{:?}",
            f.evidence
        );
    }
    let host_keys = run_with_runner("ssh.host_keys", &root, &runner);
    assert_eq!(host_keys.len(), 1, "{host_keys:#?}");
    assert_eq!(host_keys[0].status, Status::Skipped);
    assert!(host_keys[0].needs_root);
}

#[test]
fn finding_text_follows_language_and_fingerprint_is_stable() {
    let root = fixture("ssh/config_safe");
    let runner = CannedRunner::new();
    let en_ctx = Ctx::for_test(root.clone(), nonroot_uid(), &runner);
    let id_ctx = Ctx::for_test(root, nonroot_uid(), &runner).with_lang(Lang::Id);
    let en = engine::run_rule(&rule("ssh.config"), &en_ctx);
    let id = engine::run_rule(&rule("ssh.config"), &id_ctx);
    assert_eq!(en.len(), id.len());
    for (e, i) in en.iter().zip(id.iter()) {
        assert_ne!(e.title, i.title, "{:#?}", e.evidence);
        assert_ne!(e.description, i.description, "{:#?}", e.evidence);
        assert_ne!(e.remediation, i.remediation, "{:#?}", e.evidence);
        assert_eq!(e.fingerprint, i.fingerprint);
        if e.evidence.iter().any(|line| line.contains("KexAlgorithms")) {
            for text in [&e.remediation, &i.remediation] {
                let lower = text.to_ascii_lowercase();
                assert!(
                    lower.contains("hybrid") && lower.contains("mlkem768x25519-sha256"),
                    "{text}"
                );
            }
        }
    }
}

#[test]
fn host_key_remediation_is_hybrid_in_both_languages() {
    let all = ssh_rules::rules();
    assert_eq!(all.len(), 2);
    let host_keys = all
        .iter()
        .find(|r| r.def.id == "ssh.host_keys")
        .expect("host keys rule");
    for text in [host_keys.def.remediation.0, host_keys.def.remediation.1] {
        let lower = text.to_ascii_lowercase();
        assert!(
            lower.contains("hybrid") && lower.contains("mlkem768x25519-sha256"),
            "{text}"
        );
    }
}

const PROC_TCP_HEADER: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";

fn tcp_listener(port: u16) -> String {
    format!(
        "{PROC_TCP_HEADER}   0: 00000000:{port:04X} 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 100 1 0000000000000000 100 0 0 10 0\n"
    )
}

fn tcp6_listener(port: u16) -> String {
    format!(
        "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 00000000000000000000000000000000:{port:04X} 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 100 1 0000000000000000 100 0 0 10 0\n"
    )
}

#[derive(Clone, Copy)]
enum ProcTable {
    Tcp,
    Tcp6,
}

fn listens_on(tag: &str, config: &str, table: ProcTable, port: u16) -> bool {
    let root = ssh_tree(tag, config, Some("1:10.0p1-1"));
    fs::create_dir_all(root.join("proc/net")).expect("mkdir proc/net");
    match table {
        ProcTable::Tcp => {
            fs::write(root.join("proc/net/tcp"), tcp_listener(port)).expect("write tcp");
        }
        ProcTable::Tcp6 => {
            fs::write(root.join("proc/net/tcp"), PROC_TCP_HEADER).expect("write tcp");
            fs::write(root.join("proc/net/tcp6"), tcp6_listener(port)).expect("write tcp6");
        }
    }
    let runner = CannedRunner::new();
    let ctx = Ctx::for_test(root, nonroot_uid(), &runner);
    sshd_listens_non_loopback(&ctx)
}

#[test]
fn sshd_ports_follow_listen_address_forms_and_port_defaults() {
    assert!(listens_on(
        "port-v4",
        "ListenAddress 192.0.2.10\n",
        ProcTable::Tcp,
        22
    ));
    assert!(listens_on(
        "port-v4-explicit",
        "ListenAddress 192.0.2.10:2222\n",
        ProcTable::Tcp,
        2222
    ));
    assert!(!listens_on(
        "port-v4-explicit-no-default",
        "ListenAddress 192.0.2.10:2222\n",
        ProcTable::Tcp,
        22
    ));
    assert!(listens_on(
        "port-v6",
        "ListenAddress 2001:db8::10\n",
        ProcTable::Tcp6,
        22
    ));
    assert!(!listens_on(
        "port-v6-no-last-colon",
        "ListenAddress 2001:db8::10\n",
        ProcTable::Tcp6,
        10
    ));
    assert!(listens_on(
        "port-v6-bracket",
        "ListenAddress [2001:db8::10]\n",
        ProcTable::Tcp6,
        22
    ));
    assert!(listens_on(
        "port-v6-bracket-port",
        "ListenAddress [2001:db8::10]:2222\n",
        ProcTable::Tcp6,
        2222
    ));
    assert!(listens_on(
        "port-host",
        "ListenAddress ssh.example.test:2222\n",
        ProcTable::Tcp,
        2222
    ));
    assert!(listens_on(
        "port-rdomain",
        "ListenAddress 192.0.2.10:2222 rdomain 5\n",
        ProcTable::Tcp,
        2222
    ));
    assert!(!listens_on(
        "port-rdomain-no-default",
        "ListenAddress 192.0.2.10:2222 rdomain 5\n",
        ProcTable::Tcp,
        22
    ));
    assert!(listens_on(
        "port-rdomain-default",
        "ListenAddress 192.0.2.10 rdomain 5\n",
        ProcTable::Tcp,
        22
    ));
    assert!(listens_on(
        "port-one",
        "ListenAddress 192.0.2.10\nPort 2222\n",
        ProcTable::Tcp,
        2222
    ));
    assert!(listens_on(
        "port-two-first",
        "ListenAddress 192.0.2.10\nPort 2222\nPort 2200\n",
        ProcTable::Tcp,
        2222
    ));
    assert!(listens_on(
        "port-two-second",
        "ListenAddress 192.0.2.10\nPort 2222\nPort 2200\n",
        ProcTable::Tcp,
        2200
    ));
    assert!(!listens_on(
        "port-two-no-default",
        "ListenAddress 192.0.2.10\nPort 2222\nPort 2200\n",
        ProcTable::Tcp,
        22
    ));
    assert!(!listens_on(
        "port-ignored-when-explicit",
        "ListenAddress 192.0.2.10:2222\nPort 2200\n",
        ProcTable::Tcp,
        2200
    ));
    assert!(listens_on(
        "port-explicit",
        "ListenAddress 192.0.2.10:2222\nPort 2200\n",
        ProcTable::Tcp,
        2222
    ));
    assert!(listens_on(
        "port-mixed-default",
        "ListenAddress 0.0.0.0\nListenAddress 127.0.0.1:2222\n",
        ProcTable::Tcp,
        22
    ));
    assert!(listens_on(
        "port-mixed-explicit",
        "ListenAddress 0.0.0.0\nListenAddress 127.0.0.1:2222\n",
        ProcTable::Tcp,
        2222
    ));
    assert!(listens_on(
        "port-mixed-with-port",
        "ListenAddress 0.0.0.0\nListenAddress 127.0.0.1:2222\nPort 2200\n",
        ProcTable::Tcp,
        2200
    ));
}

#[test]
fn sshd_listens_non_loopback_is_true_only_for_a_certain_yes() {
    let root = ssh_tree(
        "listener-incomplete",
        "PermitEmptyPasswords yes\nPort 22\n",
        Some("1:10.0p1-1"),
    );
    fs::create_dir_all(root.join("proc/net")).unwrap();
    fs::write(root.join("proc/net/tcp"), "").unwrap();
    let runner = CannedRunner::new();
    let ctx = Ctx::for_test(root, nonroot_uid(), &runner);
    assert!(!sshd_listens_non_loopback(&ctx));
    assert!(empty_passwords_reachable_from_internet(&ctx));

    let root = ssh_tree(
        "listener-good-and-broken",
        "PermitEmptyPasswords yes\nPort 22\n",
        Some("1:10.0p1-1"),
    );
    fs::create_dir_all(root.join("proc/net")).unwrap();
    fs::write(
        root.join("proc/net/tcp"),
        format!("{}   0: 0000000Z:0016 00000000:0000 0A\n", tcp_listener(22)),
    )
    .unwrap();
    let ctx = Ctx::for_test(root, nonroot_uid(), &runner);
    assert!(sshd_listens_non_loopback(&ctx));
    assert!(empty_passwords_reachable_from_internet(&ctx));
}

#[test]
fn new_assumption_texts_are_public_constants() {
    assert_eq!(NO_CLOUD_FIREWALL_ASSUMPTION, "no cloud firewall");
    assert_eq!(
        SSHD_LISTENS_NON_LOOPBACK_ASSUMPTION,
        "sshd listens on a non-loopback address"
    );
    assert_eq!(
        SSHD_ALLOWS_EMPTY_PASSWORDS_ASSUMPTION,
        "sshd allows empty passwords"
    );
}
