//! Credential files: existence and permission only, never contents.

mod common;

use std::os::unix::fs::PermissionsExt;

use common::FakeHome;
use zwei_coding_agent::home::Home;
use zwei_coding_agent::tools::catalog;
use zwei_coding_agent::{ScanOpts, scan_home_with};
use zwei_core::{Finding, Report, Status};

const FAKE: &str = "FAKEcredential1234";

fn scan(home: &FakeHome) -> Report {
    let opts = ScanOpts {
        user: Some("alice".into()),
        platform: "linux".into(),
        ..ScanOpts::default()
    };
    scan_home_with(home.root(), home.owner(), &opts, &[], &mut |_| {})
}

fn chmod(home: &FakeHome, rel: &str, mode: u32) {
    std::fs::set_permissions(home.root().join(rel), std::fs::Permissions::from_mode(mode)).unwrap();
}

fn by_rule<'a>(r: &'a Report, rule: &str) -> Vec<&'a Finding> {
    r.findings.iter().filter(|f| f.rule_id == rule).collect()
}

fn perm_of<'a>(r: &'a Report, path: &str) -> Option<&'a Finding> {
    by_rule(r, "coding_agents.credentials.loose_permissions")
        .into_iter()
        .find(|f| f.evidence.iter().any(|e| e == path))
}

fn all_paths() -> Vec<String> {
    let mut paths: Vec<String> = [
        ".ssh/id_rsa",
        ".ssh/id_ed25519",
        ".aws/credentials",
        ".config/gcloud/application_default_credentials.json",
        ".config/gcloud/credentials.db",
        ".kube/config",
        ".docker/config.json",
        ".npmrc",
        ".git-credentials",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    for tool in &catalog().tools {
        paths.extend(tool.credentials.iter().cloned());
    }
    paths
}

#[test]
fn contents_are_never_read() {
    let paths = all_paths();
    let files: Vec<(&str, &str)> = paths.iter().map(|p| (p.as_str(), FAKE)).collect();
    let home = FakeHome::new(&files);
    for p in &paths {
        chmod(&home, p, 0o000);
    }
    let report = scan(&home);
    let present = by_rule(&report, "coding_agents.credentials.present");
    assert_eq!(present.len(), 1);
    assert_eq!(present[0].status, Status::Info);
    for p in &paths {
        assert!(present[0].evidence.contains(p), "{p} not reported");
    }
    assert!(!serde_json::to_string(&report).unwrap().contains(FAKE));
    assert!(!format!("{report:?}").contains(FAKE));
    let h = Home::new(home.root(), home.owner());
    for p in &paths {
        assert!(h.read(p).is_err(), "{p} was readable");
    }
}

#[test]
fn permission_bits() {
    let home = FakeHome::new(&[
        (".aws/credentials", FAKE),
        (".git-credentials", FAKE),
        (".config/gcloud/credentials.db", FAKE),
        (".kube/config", FAKE),
        (".ssh/id_rsa.pub", FAKE),
    ]);
    chmod(&home, ".aws/credentials", 0o600);
    chmod(&home, ".git-credentials", 0o640);
    chmod(&home, ".config/gcloud/credentials.db", 0o604);
    chmod(&home, ".kube/config", 0o644);
    chmod(&home, ".ssh/id_rsa.pub", 0o644);
    home.symlink(".npmrc", "/nonexistent-FAKE-target");
    let report = scan(&home);
    let status = |p: &str| perm_of(&report, p).unwrap_or_else(|| panic!("no finding {p}"));
    assert_eq!(status(".aws/credentials").status, Status::Pass);
    assert_eq!(status(".git-credentials").status, Status::Fail);
    assert_eq!(status(".config/gcloud/credentials.db").status, Status::Fail);
    assert_eq!(status(".kube/config").status, Status::Fail);
    assert_eq!(status(".npmrc").status, Status::Skipped);
    assert!(
        status(".kube/config")
            .evidence
            .iter()
            .any(|e| e.contains("0644"))
    );
    // Assumption only for the files that hold a credential under a generic name.
    assert!(!status(".kube/config").assumptions.is_empty());
    assert!(status(".git-credentials").assumptions.is_empty());
    // The public key is not a credential.
    let all = serde_json::to_string(&report).unwrap();
    assert!(!all.contains("id_rsa.pub"));
}

#[test]
fn ssh_private_key_gets_a_passphrase_assumption() {
    let home = FakeHome::new(&[(".ssh/id_ed25519", FAKE), (".ssh/known_hosts", FAKE)]);
    let report = scan(&home);
    let present = by_rule(&report, "coding_agents.credentials.present");
    assert_eq!(present.len(), 1);
    assert!(
        present[0]
            .assumptions
            .iter()
            .any(|a| a == "key has no passphrase")
    );
    assert!(
        !present[0]
            .evidence
            .iter()
            .any(|e| e.contains("known_hosts"))
    );

    let home = FakeHome::new(&[(".npmrc", FAKE)]);
    let report = scan(&home);
    let present = by_rule(&report, "coding_agents.credentials.present");
    assert!(present[0].assumptions.is_empty());
}

#[test]
fn nothing_present_gives_no_finding() {
    let home = FakeHome::new(&[]);
    assert!(scan(&home).findings.is_empty());
}

#[test]
fn check_returns_the_sensitive_paths() {
    use zwei_coding_agent::credentials;
    use zwei_coding_agent::ruledef::Ctx;
    let home = FakeHome::new(&[(".aws/credentials", FAKE), (".ssh/id_rsa", FAKE)]);
    let h = Home::new(home.root(), home.owner());
    let ctx = Ctx {
        user: None,
        lang: zwei_core::Lang::En,
    };
    let (_, paths) = credentials::check(&h, &ctx, &[]);
    assert_eq!(paths, vec![".ssh/id_rsa", ".aws/credentials"]);
}

#[test]
fn nothing_behind_a_symlinked_directory_is_examined() {
    use zwei_coding_agent::credentials;
    use zwei_coding_agent::ruledef::Ctx;
    let home = FakeHome::new(&[
        ("elsewhere/credentials", FAKE),
        ("elsewhere/id_rsa", FAKE),
        ("elsewhere/gcloud/credentials.db", FAKE),
        (".git-credentials", FAKE),
    ]);
    for dir in [".aws", ".ssh", ".config"] {
        home.symlink(dir, "elsewhere");
    }
    let h = Home::new(home.root(), home.owner());
    let ctx = Ctx {
        user: None,
        lang: zwei_core::Lang::En,
    };
    let (findings, paths) = credentials::check(&h, &ctx, &[]);
    assert_eq!(paths, vec![".git-credentials"]);
    let mut skipped: Vec<&str> = findings
        .iter()
        .filter(|f| f.status == Status::Skipped)
        .map(|f| f.evidence.iter().find(|e| e.starts_with('.')).unwrap())
        .map(String::as_str)
        .collect();
    skipped.sort();
    assert_eq!(skipped, [".aws", ".config", ".ssh"]);
}

#[test]
fn every_group_and_other_bit_counts() {
    for bit in [0o040, 0o020, 0o010, 0o004, 0o002, 0o001] {
        let home = FakeHome::new(&[(".git-credentials", FAKE)]);
        chmod(&home, ".git-credentials", 0o600 | bit);
        let report = scan(&home);
        let f = perm_of(&report, ".git-credentials").unwrap();
        assert_eq!(f.status, Status::Fail, "{bit:o}");
    }
}

/// Docker, npm and Kubernetes config often holds no secret, and Zweihander
/// does not look, so a loose mode there is only Low.
#[test]
fn files_that_may_hold_no_credential_are_low() {
    use zwei_core::{Confidence, Severity};
    let unsure = [".docker/config.json", ".npmrc", ".kube/config"];
    for path in all_paths() {
        let home = FakeHome::new(&[(path.as_str(), FAKE)]);
        chmod(&home, &path, 0o644);
        let report = scan(&home);
        let f = perm_of(&report, &path).unwrap_or_else(|| panic!("no finding {path}"));
        assert_eq!(f.status, Status::Fail, "{path}");
        let (severity, confidence) = if unsure.contains(&path.as_str()) {
            (Severity::Low, Confidence::Medium)
        } else {
            (Severity::Medium, Confidence::High)
        };
        assert_eq!((f.severity, f.confidence), (severity, confidence), "{path}");
    }
}
