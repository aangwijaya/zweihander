//! M7P.1 acceptance: `Finding.service` of Code Rules, and Fingerprints that
//! did not change when it was added.

use std::path::{Path, PathBuf};

use zwei_code::rules::{Lang, embedded_rules};
use zwei_code::secrets::scan_text;
use zwei_code::{ScanOpts, scan_files};
use zwei_core::{Coverage, Finding, REPORT_VERSION, Report, Target};

const DATABASE_URL: &str = "secrets.database_url_password";
const DB_PORT: &str = "config.compose_db_port_public";
const OLLAMA_PORT: &str = "config.compose_ollama_port_public";
const DEFAULT_CREDENTIALS: &str = "config.default_credentials";
const AUTH_DISABLED: &str = "config.compose_auth_disabled";
/// The only Code Rules that set a service.
const SERVICE_RULES: [&str; 5] = [
    DATABASE_URL,
    DB_PORT,
    OLLAMA_PORT,
    DEFAULT_CREDENTIALS,
    AUTH_DISABLED,
];

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn read(rel: &str) -> String {
    std::fs::read_to_string(fixtures().join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"))
}

fn scan(path: &str, text: String) -> Report {
    let target = Target::Codebase {
        path: ".".into(),
        git_commit: None,
        files_scanned: 0,
        coverage: Coverage::default(),
    };
    scan_files(
        [(path.to_string(), text)],
        target,
        None,
        &ScanOpts::default(),
        &mut |_| {},
    )
    .expect("scan_files")
}

/// `(line, service)` of every Finding of `rule`, by line.
fn services<'a>(findings: &'a [Finding], rule: &str) -> Vec<(u32, Option<&'a str>)> {
    let mut out: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == rule)
        .map(|f| {
            let line = f.location.as_ref().expect("location").line;
            (line, f.service.as_deref())
        })
        .collect();
    out.sort_unstable();
    out
}

#[test]
fn database_url_service_follows_the_scheme() {
    let report = scan("src/config.ts", read("service/database_urls.txt"));
    assert_eq!(report.version, REPORT_VERSION);
    assert_eq!(
        services(&report.findings, DATABASE_URL),
        [
            (1, Some("postgres")),
            (2, Some("postgres")),
            (3, Some("postgres")),
            (4, Some("mysql")),
            (5, Some("mysql")),
            (6, Some("mongodb")),
            (7, Some("mongodb")),
            (8, Some("redis")),
            (9, Some("redis")),
            (10, None),
            (11, None),
        ]
    );
}

#[test]
fn compose_services_follow_the_container_port_and_the_variable() {
    let lf = read("service/docker-compose.yml");
    let crlf = lf.replace('\n', "\r\n");
    for text in [lf, crlf] {
        let report = scan("docker-compose.yml", text);
        let found = &report.findings;
        // Container port, never the host port or a comment; 5984 is CouchDB.
        assert_eq!(
            services(found, DB_PORT),
            [
                (5, Some("postgres")),
                (6, Some("mysql")),
                (7, Some("mongodb")),
                (8, Some("redis")),
                (9, Some("elasticsearch")),
                (10, Some("memcached")),
                (11, None),
            ]
        );
        assert_eq!(services(found, OLLAMA_PORT), [(12, Some("ollama"))]);
        // The variable that is set, never its value or a fallback variable.
        assert_eq!(
            services(found, DEFAULT_CREDENTIALS),
            [
                (14, Some("postgres")),
                (15, Some("mysql")),
                (16, Some("mysql")),
                (17, Some("mysql")),
                (18, Some("mysql")),
                (19, Some("mongodb")),
                (20, None),
                (21, None),
                (22, None),
            ]
        );
        assert_eq!(
            services(found, AUTH_DISABLED),
            [
                (23, Some("postgres")),
                (24, Some("mysql")),
                (25, Some("mysql")),
                (26, Some("elasticsearch")),
            ]
        );
        for f in found {
            assert!(
                f.service.is_none() || SERVICE_RULES.contains(&f.rule_id.as_str()),
                "{f:#?}"
            );
        }
        assert!(
            found
                .iter()
                .any(|f| f.rule_id == "config.open_webui_auth_disabled"),
            "a Rule without a service fires too"
        );
    }
}

/// `existing_fixtures.txt` was written by the code before the `service` field
/// existed, so its Fingerprints are the ones in users' baselines.
#[test]
fn existing_fixtures_keep_their_fingerprints_and_get_a_service() {
    let rules = embedded_rules().expect("embedded rules load");
    let list = read("service/existing_fixtures.txt");
    let mut checked = 0;
    for line in list.lines().filter(|l| !l.starts_with('#')) {
        let [fixture, path, rule, service, fingerprint] = line.split(' ').collect::<Vec<_>>()[..]
        else {
            panic!("bad line: {line}");
        };
        let service = (service != "-").then_some(service);
        let findings = scan_text(&rules, path, &read(fixture), Lang::En);
        assert!(
            findings.iter().any(|f| f.rule_id == rule
                && f.fingerprint == fingerprint
                && f.service.as_deref() == service),
            "{line}\n{findings:#?}"
        );
        checked += 1;
    }
    assert!(checked >= 40, "only {checked} lines");
}
