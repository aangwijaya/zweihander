//! M7.8 acceptance: `deploy.env_readable`.

mod common;

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

use common::{my_uid, temp_dir};
use zwei_core::{Area, Category, Exposure, Finding, Severity, Status};
use zwei_host::Ctx;
use zwei_host::WalkLimits;
use zwei_host::engine::{self, Rule};
use zwei_host::rules;
use zwei_host::rules::deploy::{env_readable_with_limits, is_secret_like_name};
use zwei_host::runner::CannedRunner;

const VULNERABLE_SECRETS: [(&str, u32); 10] = [
    ("/var/www/app/.env", 0o644),
    ("/var/www/app/.env.production", 0o604),
    ("/srv/api/.env.local", 0o644),
    ("/srv/api/deep/nested/.env", 0o644),
    ("/opt/bot/credentials.json", 0o644),
    ("/opt/bot/server.key", 0o604),
    ("/home/app/secrets.yaml", 0o644),
    ("/home/app/id_rsa", 0o644),
    ("/var/lib/svc/.env", 0o644),
    ("/var/lib/svc/.npmrc", 0o604),
];

const SAFE_SECRETS: [(&str, u32); 10] = [
    ("/var/www/app/.env", 0o600),
    ("/srv/api/.env.local", 0o640),
    ("/srv/api/deep/nested/.env", 0o600),
    ("/opt/bot/credentials.json", 0o600),
    ("/opt/bot/server.key", 0o400),
    ("/home/app/secrets.yaml", 0o600),
    ("/home/app/id_rsa", 0o600),
    ("/var/lib/svc/.env", 0o600),
    ("/var/lib/svc/.npmrc", 0o600),
    ("/var/www/app/.env.production", 0o640),
];

const NORMAL_FILES: [&str; 7] = [
    "/var/www/app/README.md",
    "/var/www/app/id_rsa.pub",
    "/var/www/app/tokenizer.json",
    "/var/www/app/environment.txt",
    "/srv/api/config.json",
    "/home/alice/.env",
    "/root/.env",
];

fn materialized_name(name: &str) -> String {
    if name == "env" || name.starts_with("env.") {
        format!(".{name}")
    } else {
        name.to_string()
    }
}

fn copy_deploy_tree(src: &Path, dst: &Path) {
    for entry in fs::read_dir(src).expect("read fixture dir") {
        let entry = entry.expect("fixture entry");
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let to = dst.join(materialized_name(&name));
        if entry.file_type().expect("file type").is_dir() {
            fs::create_dir_all(&to).expect("mkdir");
            copy_deploy_tree(&entry.path(), &to);
        } else {
            fs::copy(entry.path(), &to).expect("copy fixture file");
        }
    }
}

fn copy_deploy_fixture(name: &str) -> PathBuf {
    let dst = temp_dir(name);
    let src = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    copy_deploy_tree(&src, &dst);
    dst
}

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

fn run_env_readable(root: &Path, euid: u32) -> Vec<Finding> {
    run("deploy.env_readable", root, euid)
}

fn set_mode(root: &Path, rel: &str, mode: u32) {
    fs::set_permissions(
        root.join(rel.trim_start_matches('/')),
        fs::Permissions::from_mode(mode),
    )
    .expect("chmod");
}

fn all_evidence(findings: &[Finding]) -> String {
    findings
        .iter()
        .flat_map(|f| f.evidence.iter().cloned())
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn env_readable_has_spec_metadata_and_bilingual_text() {
    let all = rules::all();
    let matches: Vec<&Rule> = all
        .iter()
        .filter(|r| r.def.id == "deploy.env_readable")
        .collect();
    assert_eq!(
        matches.len(),
        1,
        "deploy.env_readable must be registered once"
    );
    let r = matches[0];
    assert_eq!(r.def.group(), "deploy");
    assert_eq!(r.def.category, Category::Deploy);
    assert_eq!(r.def.severity, Severity::High);
    assert_eq!(r.def.exposure, Exposure::Local);
    assert!(!r.def.cwe.is_empty(), "deploy.env_readable has a CWE");
    assert!(!r.def.title.0.is_empty() && !r.def.title.1.is_empty());
    assert_ne!(r.def.title.0, r.def.title.1);
    assert!(!r.def.description.0.is_empty() && !r.def.description.1.is_empty());
    assert_ne!(r.def.description.0, r.def.description.1);
    assert!(!r.def.remediation.0.is_empty() && !r.def.remediation.1.is_empty());
    assert_ne!(r.def.remediation.0, r.def.remediation.1);

    let deploy_only = engine::select(&all, &["deploy".to_string()]);
    assert!(
        deploy_only
            .iter()
            .any(|r| r.def.id == "deploy.env_readable"),
        "deploy.env_readable must be selected by --only deploy"
    );
    assert_eq!(
        all.iter().filter(|r| r.def.id == "deploy.app_root").count(),
        1,
        "deploy.app_root must still be registered exactly once"
    );
}

#[test]
fn vulnerable_fixture_reports_env_and_secret_files_in_app_dirs_and_service_homes() {
    let root = copy_deploy_fixture("deploy/vulnerable");
    for (path, mode) in VULNERABLE_SECRETS {
        set_mode(&root, path, mode);
    }
    for path in NORMAL_FILES {
        set_mode(&root, path, 0o644);
    }

    let findings = run_env_readable(&root, nonroot_uid());
    let fails: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.status == Status::Fail)
        .collect();
    assert_eq!(fails.len(), VULNERABLE_SECRETS.len(), "{findings:#?}");

    let mut fingerprints = BTreeSet::new();
    for (path, mode) in VULNERABLE_SECRETS {
        let f = fails
            .iter()
            .find(|f| f.evidence.iter().any(|e| e.contains(path)))
            .unwrap_or_else(|| panic!("no Finding for {path}: {findings:#?}"));
        assert_eq!(f.rule_id, "deploy.env_readable", "{path}");
        assert_eq!(f.area, Area::Host, "{path}");
        assert_eq!(f.category, Category::Deploy, "{path}");
        assert_eq!(f.severity, Severity::High, "{path}");
        assert_eq!(f.exposure, Exposure::Local, "{path}");
        assert!(!f.needs_root, "{path}");
        assert!(!f.cwe.is_empty(), "{path}");
        assert!(
            fingerprints.insert(f.fingerprint.clone()),
            "duplicate fingerprint for {path}"
        );
        let ev = f.evidence.join("\n");
        assert!(ev.contains(&format!("mode {mode:04o}")), "{path}: {ev}");
        assert!(ev.contains("readable by other"), "{path}: {ev}");
    }

    let evidence = all_evidence(&findings);
    for path in NORMAL_FILES {
        assert!(
            !evidence.contains(path),
            "{path} must not be reported: {evidence}"
        );
    }
    for content in [
        "EXAMPLE_SECRET",
        "FAKE_VALUE",
        "FAKE KEY CONTENT",
        "FAKE PRIVATE KEY",
        "FAKE_TOKEN",
    ] {
        assert!(
            !evidence.contains(content),
            "file content leaked into evidence: {content}"
        );
    }
}

#[test]
fn safe_fixture_passes_when_secret_files_are_not_other_readable() {
    let root = copy_deploy_fixture("deploy/safe");
    for (path, mode) in SAFE_SECRETS {
        set_mode(&root, path, mode);
    }
    for path in NORMAL_FILES {
        set_mode(&root, path, 0o644);
    }

    let findings = run_env_readable(&root, nonroot_uid());
    assert_eq!(findings.len(), 1, "{findings:#?}");
    let f = &findings[0];
    assert_eq!(f.status, Status::Pass);
    assert_eq!(f.rule_id, "deploy.env_readable");
    assert_eq!(f.area, Area::Host);
    assert_eq!(f.category, Category::Deploy);
    assert_eq!(f.severity, Severity::High);
    assert_eq!(f.exposure, Exposure::Local);
    assert!(!f.needs_root);
    let ev = f.evidence.join("\n");
    assert!(
        ev.contains("no secret-looking files readable by other"),
        "{ev}"
    );
}

#[test]
fn secret_like_names_cover_env_keys_and_credentials_but_not_public_files() {
    for name in [
        ".env",
        ".env.local",
        ".env.production",
        ".env.example",
        "prod.env",
        ".npmrc",
        ".netrc",
        ".pypirc",
        ".pgpass",
        ".git-credentials",
        ".htpasswd",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "id_dsa",
        "server.key",
        "privkey.pem",
        "server-key.pem",
        "auth.p12",
        "auth.pfx",
        "auth.jks",
        "credentials",
        "credentials.json",
        "secrets.yaml",
        "client_secret.json",
        "auth_token.txt",
        "api_key.txt",
        "api-key.txt",
        "db.password",
        "keystore.jks",
        "my.ppk",
        "vault.kdbx",
        "prod.tfvars",
    ] {
        assert!(is_secret_like_name(name), "{name} must look secret");
    }
    for name in [
        "README.md",
        "config.json",
        "package.json",
        "app.js",
        "environment.txt",
        "tokenizer.json",
        "id_rsa.pub",
        "cert.pem",
        "fullchain.pem",
        "cacert.pem",
        "authorized_keys",
        "known_hosts",
        "public_key.txt",
        "monkey.txt",
        "env",
        ".htaccess",
        "keyboard.txt",
    ] {
        assert!(!is_secret_like_name(name), "{name} must not look secret");
    }
}

#[test]
fn only_metadata_is_used_and_symlinks_and_fifos_are_ignored() {
    let root = temp_dir("deploy-metadata");
    fs::create_dir_all(root.join("srv/app")).unwrap();
    let env = root.join("srv/app/.env");
    fs::write(&env, "FAKE_ONLY_CONTENT_VALUE\n").unwrap();
    set_mode(&root, "/srv/app/.env", 0o644);

    let outside = root.join("srv/outside.txt");
    fs::write(&outside, "FAKE_OUTSIDE_CONTENT\n").unwrap();
    symlink(&outside, root.join("srv/app/.env.symlink")).unwrap();

    let fifo = root.join("srv/app/.env.fifo");
    let fifo_made = Command::new("/usr/bin/mkfifo")
        .arg(&fifo)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
        || Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);

    let findings = run_env_readable(&root, nonroot_uid());
    let fails: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.status == Status::Fail)
        .collect();
    assert_eq!(fails.len(), 1, "{findings:#?}");
    let ev = all_evidence(&findings);
    assert!(ev.contains("/srv/app/.env"), "{ev}");
    assert!(ev.contains("mode 0644"), "{ev}");
    assert!(ev.contains("readable by other"), "{ev}");
    assert!(!ev.contains("FAKE_ONLY_CONTENT_VALUE"), "{ev}");
    assert!(!ev.contains("FAKE_OUTSIDE_CONTENT"), "{ev}");
    assert!(!ev.contains(".env.symlink"), "{ev}");
    if fifo_made {
        assert!(!ev.contains(".env.fifo"), "{ev}");
    }
}

#[test]
fn bounded_walk_reports_entry_cap_and_depth_limit_as_skipped() {
    let capped_root = temp_dir("deploy-cap");
    fs::create_dir_all(capped_root.join("srv/app")).unwrap();
    fs::write(capped_root.join("srv/app/.env"), "FAKE").unwrap();
    set_mode(&capped_root, "/srv/app/.env", 0o644);

    let runner = CannedRunner::new();
    let ctx = Ctx::for_test(capped_root, nonroot_uid(), &runner);
    let capped = env_readable_with_limits(
        &ctx,
        WalkLimits {
            max_entries: 1,
            max_depth: 16,
        },
    );
    assert!(!capped.is_empty(), "{capped:#?}");
    assert!(
        capped.iter().all(|f| f.status == Status::Skipped),
        "{capped:#?}"
    );
    assert!(
        capped
            .iter()
            .any(|f| f.evidence.iter().any(|e| e.contains("entry cap"))),
        "{capped:#?}"
    );

    let depth_root = temp_dir("deploy-depth");
    fs::create_dir_all(depth_root.join("srv/a/b/c")).unwrap();
    fs::write(depth_root.join("srv/a/b/c/.env"), "FAKE").unwrap();
    set_mode(&depth_root, "/srv/a/b/c/.env", 0o644);
    let depth_ctx = Ctx::for_test(depth_root, nonroot_uid(), &runner);
    let depth_limited = env_readable_with_limits(
        &depth_ctx,
        WalkLimits {
            max_entries: 300_000,
            max_depth: 2,
        },
    );
    assert!(!depth_limited.is_empty(), "{depth_limited:#?}");
    assert!(
        depth_limited.iter().all(|f| f.status == Status::Skipped),
        "{depth_limited:#?}"
    );
    assert!(
        depth_limited
            .iter()
            .any(|f| f.evidence.iter().any(|e| e.contains("depth limit"))),
        "{depth_limited:#?}"
    );
}

#[test]
fn unreadable_directory_is_skipped_with_needs_root_and_does_not_hide_failures() {
    let root = temp_dir("deploy-denied");
    fs::create_dir_all(root.join("var/www/ok")).unwrap();
    fs::create_dir_all(root.join("var/www/locked")).unwrap();
    fs::write(root.join("var/www/ok/.env"), "FAKE").unwrap();
    set_mode(&root, "/var/www/ok/.env", 0o644);
    set_mode(&root, "/var/www/locked", 0o000);

    let locked = root.join("var/www/locked");
    if fs::read_dir(&locked).is_ok() {
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
        let _ = fs::remove_dir_all(&root);
        eprintln!("skipping: process can list mode 000 directories");
        return;
    }

    let findings = run_env_readable(&root, nonroot_uid());
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();

    let fails: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.status == Status::Fail)
        .collect();
    assert_eq!(fails.len(), 1, "{findings:#?}");
    assert!(
        fails[0]
            .evidence
            .iter()
            .any(|e| e.contains("/var/www/ok/.env")),
        "{findings:#?}"
    );
    assert!(
        findings.iter().all(|f| f.status != Status::Pass),
        "{findings:#?}"
    );
    let skipped: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.status == Status::Skipped)
        .collect();
    assert!(!skipped.is_empty(), "{findings:#?}");
    assert!(
        skipped
            .iter()
            .any(|f| { f.needs_root && f.evidence.iter().any(|e| e.contains("/var/www/locked")) }),
        "{findings:#?}"
    );
}

#[test]
fn dependency_test_keys_and_public_certificates_are_not_host_secrets() {
    // Seen in a Debian container (2026-12-17): a world-readable test key in
    // node_modules, certifi's CA bundle and a public `fullchain.pem` all failed.
    let root = common::temp_dir("deploy-noise");
    for rel in [
        "opt/app/node_modules/ws/test/fixtures/key.pem",
        "opt/py/lib/python3.12/site-packages/certifi/cacert.pem",
        "srv/app/vendor/pkg/tests/server.key",
        "var/www/site/certs/fullchain.pem",
        "var/www/site/certs/privkey.pem",
        "srv/app/.env",
    ] {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, "FAKE").unwrap();
        std::fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();
    }
    let runner = zwei_host::runner::CannedRunner::new();
    let ctx = zwei_host::Ctx::for_test(root, common::my_uid(), &runner);
    let rule = zwei_host::rules::all()
        .into_iter()
        .find(|r| r.def.id == "deploy.env_readable")
        .unwrap();
    let findings = zwei_host::engine::run_rule(&rule, &ctx);
    let ev: String = findings
        .iter()
        .filter(|f| f.status == zwei_core::Status::Fail)
        .flat_map(|f| f.evidence.iter().cloned())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(ev.contains("/var/www/site/certs/privkey.pem"), "{ev}");
    assert!(ev.contains("/srv/app/.env"), "{ev}");
    for noise in ["node_modules", "certifi", "vendor", "fullchain.pem"] {
        assert!(!ev.contains(noise), "{noise}: {ev}");
    }
}
