//! Acceptance tests for M2.6: config Rules (debug in production, production
//! source maps, Dockerfile user, exposed database ports).

use std::path::PathBuf;

use zwei_code::rules::{Lang, embedded_rules};
use zwei_code::secrets::scan_text;
use zwei_code::{ScanOpts, scan_files};
use zwei_core::{Confidence, Finding, Severity, Target};

fn fixture(rule: &str, name: &str) -> String {
    let path: PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "tests",
        "fixtures",
        "config",
        rule,
        name,
    ]
    .iter()
    .collect();
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

/// Scans fixture `<rule>/<name>` as if it lived at `rel_path`.
fn scan_fixture(rule: &str, name: &str, rel_path: &str) -> Vec<Finding> {
    scan_text(
        &embedded_rules().expect("embedded rules load"),
        rel_path,
        &fixture(rule, name),
        Lang::En,
    )
}

fn of_rule<'a>(findings: &'a [Finding], rule_id: &str) -> Vec<&'a Finding> {
    findings.iter().filter(|f| f.rule_id == rule_id).collect()
}

/// Scans one in-memory Dockerfile through `scan_files`, so the Dockerfile
/// `USER` filtering step runs.
fn scan_dockerfile(path: &str, text: &str) -> Vec<Finding> {
    let target = Target::Codebase {
        path: ".".into(),
        git_commit: None,
        files_scanned: 0,
        coverage: zwei_core::Coverage::default(),
    };
    scan_files(
        vec![(path.to_string(), text.to_string())],
        target,
        None,
        &ScanOpts::default(),
        &mut |_| {},
    )
    .expect("scan_files")
    .findings
}

#[test]
fn debug_in_production_flags_true_and_ignores_false() {
    let vuln = scan_fixture("debug_in_production", "vulnerable.py", "settings/prod.py");
    let hits = of_rule(&vuln, "config.debug_in_production");
    assert_eq!(hits.len(), 1, "{vuln:#?}");
    let f = hits[0];
    assert_eq!(f.severity, Severity::Medium);
    assert_eq!(f.confidence, Confidence::Medium);
    assert_eq!(
        f.assumptions,
        vec!["this config is used in production".to_string()]
    );

    let safe = scan_fixture("debug_in_production", "safe.py", "settings/prod.py");
    assert!(
        of_rule(&safe, "config.debug_in_production").is_empty(),
        "{safe:#?}"
    );
}

#[test]
fn production_source_maps_flags_true_and_ignores_false() {
    let next = scan_fixture(
        "production_source_maps",
        "vulnerable_next.js",
        "next.config.js",
    );
    assert_eq!(
        of_rule(&next, "config.production_source_maps").len(),
        1,
        "{next:#?}"
    );
    let vite = scan_fixture(
        "production_source_maps",
        "vulnerable_vite.js",
        "vite.config.js",
    );
    assert_eq!(
        of_rule(&vite, "config.production_source_maps").len(),
        1,
        "{vite:#?}"
    );

    let safe_next = scan_fixture("production_source_maps", "safe_next.js", "next.config.js");
    assert!(
        of_rule(&safe_next, "config.production_source_maps").is_empty(),
        "{safe_next:#?}"
    );
    let safe_vite = scan_fixture("production_source_maps", "safe_vite.js", "vite.config.js");
    assert!(
        of_rule(&safe_vite, "config.production_source_maps").is_empty(),
        "{safe_vite:#?}"
    );
}

#[test]
fn dockerfile_without_user_is_flagged_and_with_user_is_safe() {
    let vuln = scan_fixture("dockerfile_no_user", "vulnerable.Dockerfile", "Dockerfile");
    let hits = of_rule(&vuln, "config.dockerfile_no_user");
    assert_eq!(hits.len(), 1, "{vuln:#?}");
    assert_eq!(hits[0].confidence, Confidence::Medium);

    let safe = scan_fixture("dockerfile_no_user", "safe.Dockerfile", "Dockerfile");
    assert!(
        of_rule(&safe, "config.dockerfile_no_user").is_empty(),
        "{safe:#?}"
    );
}

#[test]
fn dockerfile_user_root_flags_root_and_ignores_non_root() {
    let vuln = scan_fixture(
        "dockerfile_user_root",
        "vulnerable.Dockerfile",
        "Dockerfile",
    );
    assert_eq!(
        of_rule(&vuln, "config.dockerfile_user_root").len(),
        1,
        "{vuln:#?}"
    );

    let safe = scan_fixture("dockerfile_user_root", "safe.Dockerfile", "Dockerfile");
    assert!(
        of_rule(&safe, "config.dockerfile_user_root").is_empty(),
        "{safe:#?}"
    );
}

#[test]
fn dockerfile_user_root_ignores_a_later_non_root_user() {
    let dockerfile = "FROM alpine:3.20\n\
USER root\n\
RUN apk add --no-cache curl\n\
USER 26\n\
CMD [\"sh\"]\n";
    let findings = scan_dockerfile("Dockerfile", dockerfile);
    assert!(
        of_rule(&findings, "config.dockerfile_user_root").is_empty(),
        "{findings:#?}"
    );
}

#[test]
fn dockerfile_user_root_points_at_the_last_stage_last_user() {
    let root_last = "FROM a AS build\nUSER app\nFROM b\nUSER root\n";
    let findings = scan_dockerfile("Dockerfile", root_last);
    let hits = of_rule(&findings, "config.dockerfile_user_root");
    assert_eq!(hits.len(), 1, "{findings:#?}");
    assert_eq!(hits[0].location.as_ref().map(|l| l.line), Some(4));

    let app_last = "FROM a AS build\nUSER root\nFROM b\nUSER app\n";
    let findings = scan_dockerfile("Dockerfile", app_last);
    assert!(
        of_rule(&findings, "config.dockerfile_user_root").is_empty(),
        "{findings:#?}"
    );
}

#[test]
fn dockerfile_user_root_flags_only_a_later_root_user_in_the_same_stage() {
    let findings = scan_dockerfile("Dockerfile", "FROM alpine:3.20\nUSER app\nUSER root\n");
    let hits = of_rule(&findings, "config.dockerfile_user_root");
    assert_eq!(hits.len(), 1, "{findings:#?}");
    assert_eq!(hits[0].location.as_ref().map(|l| l.line), Some(3));
}

#[test]
fn dockerfile_user_root_handles_a_continued_user_line() {
    let findings = scan_dockerfile("Dockerfile", "FROM alpine:3.20\nUSER \\\n  root\n");
    let hits = of_rule(&findings, "config.dockerfile_user_root");
    assert_eq!(hits.len(), 1, "{findings:#?}");
    assert_eq!(hits[0].location.as_ref().map(|l| l.line), Some(2));
}

#[test]
fn dockerfile_user_root_keeps_only_the_last_stage_last_root_user() {
    let same_value = "FROM a\nUSER root\nFROM b\nUSER root\n";
    let findings = scan_dockerfile("Dockerfile", same_value);
    let hits = of_rule(&findings, "config.dockerfile_user_root");
    assert_eq!(hits.len(), 1, "{findings:#?}");
    assert_eq!(hits[0].location.as_ref().map(|l| l.line), Some(4));
}

#[test]
fn dockerfile_user_root_handles_comments_and_blank_lines_in_a_continuation() {
    let commented = "FROM alpine:3.20\nUSER \\\n# note\n  root\n";
    let findings = scan_dockerfile("Dockerfile", commented);
    let hits = of_rule(&findings, "config.dockerfile_user_root");
    assert_eq!(hits.len(), 1, "{findings:#?}");
    assert_eq!(hits[0].location.as_ref().map(|l| l.line), Some(2));

    let blank = "FROM alpine:3.20\nUSER app\nUSER \\\n\nroot\n";
    let findings = scan_dockerfile("Dockerfile", blank);
    let hits = of_rule(&findings, "config.dockerfile_user_root");
    assert_eq!(hits.len(), 1, "{findings:#?}");
    assert_eq!(hits[0].location.as_ref().map(|l| l.line), Some(3));

    let double = "FROM alpine:3.20\nUSER \\\n  \\\n  root\n";
    let findings = scan_dockerfile("Dockerfile", double);
    let hits = of_rule(&findings, "config.dockerfile_user_root");
    assert_eq!(hits.len(), 1, "{findings:#?}");
    assert_eq!(hits[0].location.as_ref().map(|l| l.line), Some(2));
}

#[test]
fn dockerfile_user_root_ignores_values_that_only_start_with_root_or_zero() {
    for value in ["root-svc", "0-svc", "rootx"] {
        let dockerfile = format!("FROM alpine:3.20\nUSER {value}\n");
        let findings = scan_dockerfile("Dockerfile", &dockerfile);
        assert!(
            of_rule(&findings, "config.dockerfile_user_root").is_empty(),
            "{value}: {findings:#?}"
        );
    }
}

#[test]
fn dockerfile_user_root_existing_fixtures_keep_their_results_through_scan_files() {
    let vuln = scan_dockerfile(
        "Dockerfile",
        &fixture("dockerfile_user_root", "vulnerable.Dockerfile"),
    );
    assert_eq!(
        of_rule(&vuln, "config.dockerfile_user_root").len(),
        1,
        "{vuln:#?}"
    );

    let safe = scan_dockerfile(
        "Dockerfile",
        &fixture("dockerfile_user_root", "safe.Dockerfile"),
    );
    assert!(
        of_rule(&safe, "config.dockerfile_user_root").is_empty(),
        "{safe:#?}"
    );
}

#[test]
fn compose_db_port_public_flags_open_port_and_ignores_loopback() {
    let vuln = scan_fixture(
        "compose_db_port_public",
        "vulnerable.yml",
        "docker-compose.yml",
    );
    let hits = of_rule(&vuln, "config.compose_db_port_public");
    assert_eq!(hits.len(), 1, "{vuln:#?}");
    let f = hits[0];
    assert_eq!(f.assumptions, vec!["no cloud firewall".to_string()]);
    assert_eq!(f.confidence, Confidence::Medium);

    let safe = scan_fixture("compose_db_port_public", "safe.yml", "docker-compose.yml");
    assert!(
        of_rule(&safe, "config.compose_db_port_public").is_empty(),
        "{safe:#?}"
    );
}

#[test]
fn compose_db_port_public_is_judged_per_port_line() {
    // A loopback-bound service nearby must not hide a database published on all
    // interfaces, and every Finding points at the open line.
    let mixed = scan_fixture("compose_db_port_public", "mixed.yml", "docker-compose.yml");
    let hits = of_rule(&mixed, "config.compose_db_port_public");
    assert_eq!(hits.len(), 1, "{mixed:#?}");
    assert_eq!(
        hits[0].location.as_ref().map(|l| l.line),
        Some(9),
        "{mixed:#?}"
    );

    // A container-only port ("6379" gets a random host port on 0.0.0.0) and a
    // different host port in front of a database port are both published.
    let other = scan_fixture(
        "compose_db_port_public",
        "other_forms.yml",
        "docker-compose.yml",
    );
    assert_eq!(
        of_rule(&other, "config.compose_db_port_public").len(),
        2,
        "{other:#?}"
    );
}
