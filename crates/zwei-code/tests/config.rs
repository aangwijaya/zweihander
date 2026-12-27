//! Acceptance tests for M2.6, M7B.5, M7B.6 and M7B.9: config Rules (debug in
//! production, production source maps, Dockerfile user, exposed database
//! ports, compose Docker socket and privileged mode, Flask debugger, Django
//! allowed hosts, Spring actuator exposure, public Ollama port, disabled Open
//! WebUI auth, dangerous compose capabilities, default credentials and
//! disabled service authentication).

use std::path::{Path, PathBuf};

use zwei_code::rules::{Lang, Rule, embedded_rules};
use zwei_code::secrets::scan_text;
use zwei_code::{ScanOpts, scan_files};
use zwei_core::fingerprint::{self, Matched};
use zwei_core::{Category, Confidence, Exposure, Finding, Report, Severity, Target};

const COMPOSE_SOCKET: &str = "config.compose_docker_socket";
const COMPOSE_PRIVILEGED: &str = "config.compose_privileged";
const FLASK_DEBUGGER: &str = "config.flask_debugger";
const DJANGO_ANY_HOST: &str = "config.django_any_host";
const SPRING_ACTUATOR: &str = "config.spring_actuator_exposed";
const COMPOSE_OLLAMA: &str = "config.compose_ollama_port_public";
const OPEN_WEBUI_AUTH: &str = "config.open_webui_auth_disabled";
const COMPOSE_CAPABILITY: &str = "config.compose_dangerous_capability";
const DEFAULT_CREDENTIALS: &str = "config.default_credentials";
const COMPOSE_AUTH_DISABLED: &str = "config.compose_auth_disabled";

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

#[test]
fn debug_in_production_matches_nested_settings_paths() {
    let vuln = scan_fixture(
        "debug_in_production",
        "vulnerable_nested.py",
        "mysite/settings/prod.py",
    );
    assert_eq!(
        of_rule(&vuln, "config.debug_in_production").len(),
        1,
        "{vuln:#?}"
    );

    let safe = scan_fixture(
        "debug_in_production",
        "safe_nested.py",
        "mysite/settings/prod.py",
    );
    assert!(
        of_rule(&safe, "config.debug_in_production").is_empty(),
        "{safe:#?}"
    );
}

#[test]
fn m7b_config_rules_have_expected_metadata() {
    let rules: Vec<Rule> = embedded_rules().expect("embedded rules load");
    let expected: &[(&str, Severity, Confidence, Exposure, &str)] = &[
        (
            COMPOSE_SOCKET,
            Severity::High,
            Confidence::High,
            Exposure::Local,
            "CWE-250",
        ),
        (
            COMPOSE_PRIVILEGED,
            Severity::High,
            Confidence::High,
            Exposure::Local,
            "CWE-250",
        ),
        (
            FLASK_DEBUGGER,
            Severity::Medium,
            Confidence::Medium,
            Exposure::Internet,
            "CWE-489",
        ),
        (
            DJANGO_ANY_HOST,
            Severity::Low,
            Confidence::High,
            Exposure::Internet,
            "CWE-644",
        ),
        (
            SPRING_ACTUATOR,
            Severity::High,
            Confidence::Medium,
            Exposure::Internet,
            "CWE-200",
        ),
        (
            COMPOSE_OLLAMA,
            Severity::High,
            Confidence::High,
            Exposure::Internet,
            "CWE-306",
        ),
        (
            OPEN_WEBUI_AUTH,
            Severity::High,
            Confidence::Medium,
            Exposure::Internet,
            "CWE-306",
        ),
        (
            COMPOSE_CAPABILITY,
            Severity::High,
            Confidence::High,
            Exposure::Local,
            "CWE-250",
        ),
        (
            DEFAULT_CREDENTIALS,
            Severity::High,
            Confidence::High,
            Exposure::Internet,
            "CWE-1393",
        ),
        (
            COMPOSE_AUTH_DISABLED,
            Severity::High,
            Confidence::High,
            Exposure::Internet,
            "CWE-306",
        ),
    ];
    for &(id, severity, confidence, exposure, cwe) in expected {
        let rule = rules
            .iter()
            .find(|rule| rule.id == id)
            .unwrap_or_else(|| panic!("missing embedded rule `{id}`"));
        assert_eq!(rule.category, Category::Config, "{id}");
        assert_eq!(rule.severity, severity, "{id}");
        assert_eq!(rule.confidence, confidence, "{id}");
        assert_eq!(rule.exposure, exposure, "{id}");
        assert_eq!(rule.cwe, vec![cwe], "{id}");
        assert!(rule.source.is_some(), "{id}");
        assert!(
            !rule.message.en.is_empty() && !rule.message.id.is_empty(),
            "{id}"
        );
        assert!(
            !rule.remediation.en.is_empty() && !rule.remediation.id.is_empty(),
            "{id}"
        );
        let description = rule
            .description
            .as_ref()
            .unwrap_or_else(|| panic!("{id}: description"));
        assert!(
            !description.en.is_empty() && !description.id.is_empty(),
            "{id}"
        );
    }
    let flask = rules
        .iter()
        .find(|rule| rule.id == FLASK_DEBUGGER)
        .expect("flask rule");
    assert_eq!(
        flask.assumption.as_deref(),
        Some("this code runs in production")
    );

    let assumptions = [
        (COMPOSE_OLLAMA, Some("no cloud firewall")),
        (
            OPEN_WEBUI_AUTH,
            Some("the Open WebUI port is reachable from the network"),
        ),
        (COMPOSE_CAPABILITY, None),
        (
            DEFAULT_CREDENTIALS,
            Some("the service port is reachable from the network"),
        ),
        (
            COMPOSE_AUTH_DISABLED,
            Some("the service port is reachable from the network"),
        ),
    ];
    for (id, assumption) in assumptions {
        let rule = rules
            .iter()
            .find(|rule| rule.id == id)
            .unwrap_or_else(|| panic!("missing embedded rule `{id}`"));
        assert_eq!(rule.assumption.as_deref(), assumption, "{id}");
    }

    let sources = [
        (
            COMPOSE_OLLAMA,
            "https://docs.ollama.com/api/authentication; https://docs.ollama.com/faq; https://github.com/ollama/ollama/blob/main/Dockerfile",
        ),
        (
            OPEN_WEBUI_AUTH,
            "https://docs.openwebui.com/reference/env-configuration (WEBUI_AUTH); https://github.com/open-webui/open-webui/blob/main/backend/open_webui/env.py",
        ),
        (
            COMPOSE_CAPABILITY,
            "https://docs.docker.com/engine/containers/run/#runtime-privilege-and-linux-capabilities; https://docs.docker.com/reference/compose-file/container-spec/#cap_add",
        ),
        (
            DEFAULT_CREDENTIALS,
            "https://github.com/docker-library/docs (postgres, mysql, mariadb, mongo: content.md, compose.yaml; rabbitmq: content.md); https://docs.min.io/enterprise/aistor-object-store/reference/aistor-server/settings/root-credentials/; https://grafana.com/docs/grafana/latest/setup-grafana/configure-grafana/ (admin_password)",
        ),
        (
            COMPOSE_AUTH_DISABLED,
            "https://github.com/docker-library/docs (postgres, mysql: content.md); https://github.com/MariaDB/mariadb-docker/blob/master/docker-entrypoint.sh; https://www.elastic.co/docs/reference/elasticsearch/configuration-reference/security-settings",
        ),
    ];
    for (id, source) in sources {
        let rule = rules
            .iter()
            .find(|rule| rule.id == id)
            .unwrap_or_else(|| panic!("missing embedded rule `{id}`"));
        assert_eq!(rule.source.as_deref(), Some(source), "{id}");
    }
}

#[test]
fn compose_ollama_port_public_flags_public_ports_and_ignores_safe_forms() {
    let vulnerable = [
        "docker-compose.vulnerable-quoted.yml",
        "docker-compose.vulnerable-unquoted.yml",
        "docker-compose.vulnerable-all-interfaces.yml",
        "docker-compose.vulnerable-host-port-tcp-comment.yml",
    ];
    for name in vulnerable {
        for path in [
            "docker-compose.yml",
            "docker-compose.prod.yaml",
            "compose.yml",
            "compose.override.yaml",
        ] {
            let found = scan_fixture("compose_ollama_port_public", name, path);
            let hits = of_rule(&found, COMPOSE_OLLAMA);
            assert_eq!(hits.len(), 1, "{name} at {path}: {found:#?}");
            let f = hits[0];
            assert_eq!(f.severity, Severity::High, "{name} at {path}");
            assert_eq!(f.confidence, Confidence::Medium, "{name} at {path}");
            assert_eq!(f.exposure, Exposure::Internet, "{name} at {path}");
            assert_eq!(f.cwe, vec!["CWE-306".to_string()], "{name} at {path}");
            assert_eq!(
                f.assumptions,
                vec!["no cloud firewall".to_string()],
                "{name} at {path}"
            );
        }
    }

    let safe = [
        "docker-compose.safe-loopback.yml",
        "docker-compose.safe-expose.yml",
        "docker-compose.safe-other-container-port.yml",
        "docker-compose.safe-ollama-base-url.yml",
        "docker-compose.safe-ollama-host.yml",
        "docker-compose.safe-long-host-port.yml",
    ];
    for name in safe {
        let found = scan_fixture("compose_ollama_port_public", name, "docker-compose.yml");
        assert!(
            of_rule(&found, COMPOSE_OLLAMA).is_empty(),
            "{name}: {found:#?}"
        );
    }
}

#[test]
fn open_webui_auth_disabled_flags_off_values_and_ignores_safe_forms() {
    let vulnerable = [
        (
            "docker-compose.vulnerable-list-false.yml",
            "docker-compose.yml",
        ),
        (
            "docker-compose.vulnerable-mapping-quoted.yml",
            "docker-compose.yml",
        ),
        (
            "docker-compose.vulnerable-mapping-false.yml",
            "docker-compose.yml",
        ),
        (
            "docker-compose.vulnerable-quoted-list-comment.yml",
            "docker-compose.yml",
        ),
        ("dotenv.vulnerable-zero.env", ".env"),
        ("dotenv.vulnerable-empty.env", ".env"),
        ("dotenv.vulnerable-no.env", ".env"),
        ("dotenv.vulnerable-off.env", ".env"),
    ];
    for (name, path) in vulnerable {
        let found = scan_fixture("open_webui_auth_disabled", name, path);
        let hits = of_rule(&found, OPEN_WEBUI_AUTH);
        assert_eq!(hits.len(), 1, "{name} at {path}: {found:#?}");
        let f = hits[0];
        assert_eq!(f.severity, Severity::High, "{name} at {path}");
        assert_eq!(f.confidence, Confidence::Low, "{name} at {path}");
        assert_eq!(f.exposure, Exposure::Internet, "{name} at {path}");
        assert_eq!(f.cwe, vec!["CWE-306".to_string()], "{name} at {path}");
        assert_eq!(
            f.assumptions,
            vec!["the Open WebUI port is reachable from the network".to_string()],
            "{name} at {path}"
        );
    }

    let dotenv = scan_fixture(
        "open_webui_auth_disabled",
        "dotenv.vulnerable-zero.env",
        ".env.production",
    );
    assert_eq!(of_rule(&dotenv, OPEN_WEBUI_AUTH).len(), 1, "{dotenv:#?}");

    let safe = [
        ("docker-compose.safe-list-true.yml", "docker-compose.yml"),
        ("docker-compose.safe-mapping-true.yml", "docker-compose.yml"),
        ("docker-compose.safe-comment.yml", "docker-compose.yml"),
        (
            "docker-compose.safe-trusted-enabled.yml",
            "docker-compose.yml",
        ),
        (
            "docker-compose.safe-trusted-header.yml",
            "docker-compose.yml",
        ),
        ("dotenv.safe-example.env", ".env.example"),
    ];
    for (name, path) in safe {
        let found = scan_fixture("open_webui_auth_disabled", name, path);
        assert!(
            of_rule(&found, OPEN_WEBUI_AUTH).is_empty(),
            "{name} at {path}: {found:#?}"
        );
    }

    let elsewhere = scan_text(
        &embedded_rules().expect("embedded rules load"),
        "app.py",
        "WEBUI_AUTH=False\n",
        Lang::En,
    );
    assert!(
        of_rule(&elsewhere, OPEN_WEBUI_AUTH).is_empty(),
        "{elsewhere:#?}"
    );
}

#[test]
fn compose_dangerous_capability_flags_only_cap_add_and_ignores_safe_forms() {
    let vulnerable = [
        "docker-compose.vulnerable-anythingllm.yml",
        "docker-compose.vulnerable-net-raw-then-sys-ptrace.yml",
        "docker-compose.vulnerable-flow-all.yml",
        "docker-compose.vulnerable-flow-cap-sys-module.yml",
        "docker-compose.vulnerable-comment-then-lowercase.yml",
    ];
    for name in vulnerable {
        let found = scan_fixture("compose_dangerous_capability", name, "docker-compose.yml");
        let hits = of_rule(&found, COMPOSE_CAPABILITY);
        assert_eq!(hits.len(), 1, "{name}: {found:#?}");
        let f = hits[0];
        assert_eq!(f.severity, Severity::High, "{name}");
        assert_eq!(f.confidence, Confidence::High, "{name}");
        assert_eq!(f.exposure, Exposure::Local, "{name}");
        assert_eq!(f.cwe, vec!["CWE-250".to_string()], "{name}");
        assert!(f.assumptions.is_empty(), "{name}: {:#?}", f.assumptions);
    }

    let safe = [
        "docker-compose.safe-cap-drop.yml",
        "docker-compose.safe-net-admin-net-raw.yml",
        "docker-compose.safe-add-then-drop.yml",
        "docker-compose.safe-volume-all.yml",
        "docker-compose.safe-sys-adminx.yml",
    ];
    for name in safe {
        let found = scan_fixture("compose_dangerous_capability", name, "docker-compose.yml");
        assert!(
            of_rule(&found, COMPOSE_CAPABILITY).is_empty(),
            "{name}: {found:#?}"
        );
    }
}

/// Other ways to write the same setting: a port from a variable, a flow list,
/// IPv6, an empty value, and every capability in the list form.
#[test]
fn local_ai_rules_read_other_compose_forms() {
    let cases: &[(&str, &str, &[&str])] = &[
        (
            "compose_ollama_port_public",
            COMPOSE_OLLAMA,
            &[
                "vulnerable-ipv6",
                "vulnerable-variable-port",
                "vulnerable-variable-no-default",
                "vulnerable-flow",
                "vulnerable-flow-second",
                "safe-variable-loopback",
                "safe-variable-address",
                "safe-flow-loopback",
                "safe-flow-expose",
            ],
        ),
        (
            "open_webui_auth_disabled",
            OPEN_WEBUI_AUTH,
            &[
                "vulnerable-default-false",
                "vulnerable-mapping-empty-string",
                "vulnerable-list-empty",
                "safe-mapping-from-shell",
                "safe-list-from-shell",
                "safe-default-true",
            ],
        ),
        (
            "compose_dangerous_capability",
            COMPOSE_CAPABILITY,
            &[
                "vulnerable-list-cap-prefix",
                "vulnerable-list-all",
                "vulnerable-list-sys-module",
            ],
        ),
    ];
    for &(dir, rule, names) in cases {
        for name in names {
            let text = fixture(dir, &format!("docker-compose.{name}.yml"));
            let want = usize::from(name.starts_with("vulnerable"));
            for text in [text.replace('\n', "\r\n"), text] {
                let report = scan_report(&[("docker-compose.yml".to_string(), text)]);
                assert_eq!(of_rule(&report.findings, rule).len(), want, "{dir}/{name}");
            }
        }
    }
}

#[test]
fn local_ai_rule_fixtures_give_the_same_result_through_scan_files_with_crlf() {
    let vulnerable = [
        (
            "compose_ollama_port_public",
            "docker-compose.vulnerable-quoted.yml",
            "docker-compose.yml",
            COMPOSE_OLLAMA,
        ),
        (
            "compose_ollama_port_public",
            "docker-compose.vulnerable-unquoted.yml",
            "docker-compose.yml",
            COMPOSE_OLLAMA,
        ),
        (
            "compose_ollama_port_public",
            "docker-compose.vulnerable-all-interfaces.yml",
            "docker-compose.yml",
            COMPOSE_OLLAMA,
        ),
        (
            "compose_ollama_port_public",
            "docker-compose.vulnerable-host-port-tcp-comment.yml",
            "docker-compose.yml",
            COMPOSE_OLLAMA,
        ),
        (
            "open_webui_auth_disabled",
            "docker-compose.vulnerable-list-false.yml",
            "docker-compose.yml",
            OPEN_WEBUI_AUTH,
        ),
        (
            "open_webui_auth_disabled",
            "docker-compose.vulnerable-mapping-quoted.yml",
            "docker-compose.yml",
            OPEN_WEBUI_AUTH,
        ),
        (
            "open_webui_auth_disabled",
            "docker-compose.vulnerable-mapping-false.yml",
            "docker-compose.yml",
            OPEN_WEBUI_AUTH,
        ),
        (
            "open_webui_auth_disabled",
            "docker-compose.vulnerable-quoted-list-comment.yml",
            "docker-compose.yml",
            OPEN_WEBUI_AUTH,
        ),
        (
            "open_webui_auth_disabled",
            "dotenv.vulnerable-zero.env",
            ".env",
            OPEN_WEBUI_AUTH,
        ),
        (
            "open_webui_auth_disabled",
            "dotenv.vulnerable-empty.env",
            ".env",
            OPEN_WEBUI_AUTH,
        ),
        (
            "open_webui_auth_disabled",
            "dotenv.vulnerable-no.env",
            ".env",
            OPEN_WEBUI_AUTH,
        ),
        (
            "open_webui_auth_disabled",
            "dotenv.vulnerable-off.env",
            ".env",
            OPEN_WEBUI_AUTH,
        ),
        (
            "compose_dangerous_capability",
            "docker-compose.vulnerable-anythingllm.yml",
            "docker-compose.yml",
            COMPOSE_CAPABILITY,
        ),
        (
            "compose_dangerous_capability",
            "docker-compose.vulnerable-net-raw-then-sys-ptrace.yml",
            "docker-compose.yml",
            COMPOSE_CAPABILITY,
        ),
        (
            "compose_dangerous_capability",
            "docker-compose.vulnerable-flow-all.yml",
            "docker-compose.yml",
            COMPOSE_CAPABILITY,
        ),
        (
            "compose_dangerous_capability",
            "docker-compose.vulnerable-flow-cap-sys-module.yml",
            "docker-compose.yml",
            COMPOSE_CAPABILITY,
        ),
        (
            "compose_dangerous_capability",
            "docker-compose.vulnerable-comment-then-lowercase.yml",
            "docker-compose.yml",
            COMPOSE_CAPABILITY,
        ),
    ];
    for (dir, name, path, rule) in vulnerable {
        let text = fixture(dir, name);
        let lf = scan_report(&[(path.to_string(), text.clone())]);
        let crlf = scan_report(&[(path.to_string(), text.replace('\n', "\r\n"))]);
        assert_eq!(of_rule(&lf.findings, rule).len(), 1, "{dir}/{name}");
        assert_eq!(of_rule(&crlf.findings, rule).len(), 1, "{dir}/{name} CRLF");
        assert_eq!(lf.findings, crlf.findings, "{dir}/{name}: Findings differ");
        assert_eq!(
            lf.suppressed, crlf.suppressed,
            "{dir}/{name}: Suppressions differ"
        );
    }

    let safe = [
        (
            "compose_ollama_port_public",
            "docker-compose.safe-loopback.yml",
            "docker-compose.yml",
            COMPOSE_OLLAMA,
        ),
        (
            "compose_ollama_port_public",
            "docker-compose.safe-expose.yml",
            "docker-compose.yml",
            COMPOSE_OLLAMA,
        ),
        (
            "compose_ollama_port_public",
            "docker-compose.safe-other-container-port.yml",
            "docker-compose.yml",
            COMPOSE_OLLAMA,
        ),
        (
            "compose_ollama_port_public",
            "docker-compose.safe-ollama-base-url.yml",
            "docker-compose.yml",
            COMPOSE_OLLAMA,
        ),
        (
            "compose_ollama_port_public",
            "docker-compose.safe-ollama-host.yml",
            "docker-compose.yml",
            COMPOSE_OLLAMA,
        ),
        (
            "compose_ollama_port_public",
            "docker-compose.safe-long-host-port.yml",
            "docker-compose.yml",
            COMPOSE_OLLAMA,
        ),
        (
            "open_webui_auth_disabled",
            "docker-compose.safe-list-true.yml",
            "docker-compose.yml",
            OPEN_WEBUI_AUTH,
        ),
        (
            "open_webui_auth_disabled",
            "docker-compose.safe-mapping-true.yml",
            "docker-compose.yml",
            OPEN_WEBUI_AUTH,
        ),
        (
            "open_webui_auth_disabled",
            "docker-compose.safe-comment.yml",
            "docker-compose.yml",
            OPEN_WEBUI_AUTH,
        ),
        (
            "open_webui_auth_disabled",
            "docker-compose.safe-trusted-enabled.yml",
            "docker-compose.yml",
            OPEN_WEBUI_AUTH,
        ),
        (
            "open_webui_auth_disabled",
            "docker-compose.safe-trusted-header.yml",
            "docker-compose.yml",
            OPEN_WEBUI_AUTH,
        ),
        (
            "open_webui_auth_disabled",
            "dotenv.safe-example.env",
            ".env.example",
            OPEN_WEBUI_AUTH,
        ),
        (
            "compose_dangerous_capability",
            "docker-compose.safe-cap-drop.yml",
            "docker-compose.yml",
            COMPOSE_CAPABILITY,
        ),
        (
            "compose_dangerous_capability",
            "docker-compose.safe-net-admin-net-raw.yml",
            "docker-compose.yml",
            COMPOSE_CAPABILITY,
        ),
        (
            "compose_dangerous_capability",
            "docker-compose.safe-add-then-drop.yml",
            "docker-compose.yml",
            COMPOSE_CAPABILITY,
        ),
        (
            "compose_dangerous_capability",
            "docker-compose.safe-volume-all.yml",
            "docker-compose.yml",
            COMPOSE_CAPABILITY,
        ),
        (
            "compose_dangerous_capability",
            "docker-compose.safe-sys-adminx.yml",
            "docker-compose.yml",
            COMPOSE_CAPABILITY,
        ),
    ];
    for (dir, name, path, rule) in safe {
        let text = fixture(dir, name);
        let lf = scan_report(&[(path.to_string(), text.clone())]);
        let crlf = scan_report(&[(path.to_string(), text.replace('\n', "\r\n"))]);
        assert!(
            of_rule(&lf.findings, rule).is_empty(),
            "{dir}/{name}: {:#?}",
            lf.findings
        );
        assert!(
            of_rule(&crlf.findings, rule).is_empty(),
            "{dir}/{name} CRLF: {:#?}",
            crlf.findings
        );
        assert_eq!(lf.findings, crlf.findings, "{dir}/{name}: Findings differ");
    }
}

#[test]
fn compose_docker_socket_flags_short_and_long_volumes() {
    for name in [
        "docker-compose.vulnerable-short.yml",
        "docker-compose.vulnerable-long.yml",
        "docker-compose.vulnerable-run.yml",
    ] {
        let vuln = scan_fixture("compose_docker_socket", name, "docker-compose.yml");
        assert_eq!(of_rule(&vuln, COMPOSE_SOCKET).len(), 1, "{name}: {vuln:#?}");
    }

    let safe = scan_fixture(
        "compose_docker_socket",
        "docker-compose.safe.yml",
        "docker-compose.yml",
    );
    assert!(of_rule(&safe, COMPOSE_SOCKET).is_empty(), "{safe:#?}");
}

#[test]
fn compose_privileged_flags_true_and_ignores_false() {
    let vuln = scan_fixture(
        "compose_privileged",
        "docker-compose.vulnerable.yml",
        "docker-compose.yml",
    );
    assert_eq!(of_rule(&vuln, COMPOSE_PRIVILEGED).len(), 1, "{vuln:#?}");

    let safe = scan_fixture(
        "compose_privileged",
        "docker-compose.safe.yml",
        "docker-compose.yml",
    );
    assert!(of_rule(&safe, COMPOSE_PRIVILEGED).is_empty(), "{safe:#?}");
}

#[test]
fn flask_debugger_flags_debug_and_carries_the_assumption() {
    let vuln = scan_fixture("flask_debugger", "vulnerable.py", "app.py");
    let hits = of_rule(&vuln, FLASK_DEBUGGER);
    assert_eq!(hits.len(), 1, "{vuln:#?}");
    let f = hits[0];
    assert_eq!(f.severity, Severity::Medium);
    assert_eq!(f.confidence, Confidence::Low);
    assert_eq!(
        f.assumptions,
        vec!["this code runs in production".to_string()]
    );

    let safe = scan_fixture("flask_debugger", "safe.py", "app.py");
    assert!(of_rule(&safe, FLASK_DEBUGGER).is_empty(), "{safe:#?}");
}

#[test]
fn django_any_host_fires_at_root_and_nested_settings_paths() {
    let vulnerable = "vulnerable/settings.py";
    for path in [
        "settings.py",
        "settings/base.py",
        "mysite/settings/base.py",
        "project/settings/prod.py",
    ] {
        assert_eq!(
            of_rule(
                &scan_fixture("django_any_host", vulnerable, path),
                DJANGO_ANY_HOST
            )
            .len(),
            1,
            "{path}"
        );
    }

    let safe = "safe/settings.py";
    for path in [
        "settings.py",
        "settings/base.py",
        "mysite/settings/base.py",
        "project/settings/prod.py",
    ] {
        assert!(
            of_rule(
                &scan_fixture("django_any_host", safe, path),
                DJANGO_ANY_HOST
            )
            .is_empty(),
            "{path}"
        );
    }
    assert!(
        of_rule(
            &scan_fixture("django_any_host", vulnerable, "app.py"),
            DJANGO_ANY_HOST
        )
        .is_empty(),
        "app.py must not match"
    );
}

#[test]
fn spring_actuator_exposed_flags_properties_and_yaml_forms() {
    for (name, path) in [
        (
            "application-vulnerable.properties",
            "application.properties",
        ),
        (
            "application-vulnerable-env.properties",
            "application.properties",
        ),
        (
            "application-vulnerable-heapdump.properties",
            "application.properties",
        ),
        ("application-vulnerable.yml", "application.yml"),
        ("application-vulnerable-env.yml", "application.yml"),
        ("application-vulnerable-heapdump.yml", "application.yml"),
    ] {
        let vuln = scan_fixture("spring_actuator_exposed", name, path);
        assert_eq!(
            of_rule(&vuln, SPRING_ACTUATOR).len(),
            1,
            "{name}: {vuln:#?}"
        );
    }

    for (name, path) in [
        ("application-safe.properties", "application.properties"),
        ("application-safe.yml", "application.yml"),
    ] {
        let safe = scan_fixture("spring_actuator_exposed", name, path);
        assert!(
            of_rule(&safe, SPRING_ACTUATOR).is_empty(),
            "{name}: {safe:#?}"
        );
    }
}

#[test]
fn default_credentials_flags_each_vulnerable_form_and_masks_the_password() {
    let vulnerable = [
        (
            "docker-compose.vulnerable-postgres-example.yml",
            "docker-compose.yml",
            "example",
            "…(7)",
        ),
        (
            "docker-compose.vulnerable-postgres-list.yml",
            "docker-compose.yml",
            "postgres",
            "…(8)",
        ),
        (
            "docker-compose.vulnerable-mysql-quoted.yml",
            "docker-compose.yml",
            "root",
            "…(4)",
        ),
        (
            "docker-compose.vulnerable-mariadb-quoted-comment.yml",
            "docker-compose.yml",
            "Password",
            "…(8)",
        ),
        (
            "docker-compose.vulnerable-mongo.yml",
            "docker-compose.yml",
            "example",
            "…(7)",
        ),
        (
            "docker-compose.vulnerable-rabbitmq.yml",
            "docker-compose.yml",
            "guest",
            "…(5)",
        ),
        (
            "docker-compose.vulnerable-minio.yml",
            "docker-compose.yml",
            "minioadmin",
            "…(10)",
        ),
        (
            "docker-compose.vulnerable-grafana.yml",
            "docker-compose.yml",
            "admin",
            "…(5)",
        ),
        (
            "docker-compose.vulnerable-mariadb-root.yml",
            "docker-compose.yml",
            "mariadb",
            "…(7)",
        ),
        ("dotenv.vulnerable-mysql.env", ".env", "changeme", "…(8)"),
    ];
    for (name, path, password, masked) in vulnerable {
        let found = scan_fixture("default_credentials", name, path);
        let hits = of_rule(&found, DEFAULT_CREDENTIALS);
        assert_eq!(hits.len(), 1, "{name}: {found:#?}");
        let f = hits[0];
        assert_eq!(f.severity, Severity::High, "{name}");
        assert_eq!(f.confidence, Confidence::Medium, "{name}");
        assert_eq!(f.exposure, Exposure::Internet, "{name}");
        assert_eq!(f.cwe, vec!["CWE-1393".to_string()], "{name}");
        assert_eq!(
            f.assumptions,
            vec!["the service port is reachable from the network".to_string()],
            "{name}"
        );
        assert_eq!(f.evidence, vec![masked.to_string()], "{name}");
        let snippet = f.location.as_ref().expect("location").snippet.join("\n");
        assert!(
            snippet.contains(masked),
            "{name}: snippet does not mask: {snippet:?}"
        );
        assert!(
            !snippet.contains(password),
            "{name}: snippet leaks {password:?}: {snippet:?}"
        );
        assert!(
            !f.evidence.iter().any(|line| line.contains(password)),
            "{name}: evidence leaks {password:?}: {:?}",
            f.evidence
        );
    }
}

#[test]
fn default_credentials_ignores_safe_forms() {
    let safe = [
        ("docker-compose.safe-mapping.yml", "docker-compose.yml"),
        ("docker-compose.safe-list.yml", "docker-compose.yml"),
        ("dotenv.safe-example.env", ".env.example"),
    ];
    for (name, path) in safe {
        let found = scan_fixture("default_credentials", name, path);
        assert!(
            of_rule(&found, DEFAULT_CREDENTIALS).is_empty(),
            "{name} at {path}: {found:#?}"
        );
    }
}

#[test]
fn compose_auth_disabled_flags_vulnerable_forms() {
    let vulnerable = [
        (
            "docker-compose.vulnerable-postgres-trust.yml",
            "docker-compose.yml",
        ),
        (
            "docker-compose.vulnerable-mysql-empty-quoted.yml",
            "docker-compose.yml",
        ),
        ("dotenv.vulnerable-mysql-empty-no.env", ".env"),
        (
            "docker-compose.vulnerable-mariadb-empty.yml",
            "docker-compose.yml",
        ),
        (
            "docker-compose.vulnerable-elasticsearch.yml",
            "docker-compose.yml",
        ),
        (
            "docker-compose.vulnerable-mysql-empty-fallback.yml",
            "docker-compose.yml",
        ),
        ("elasticsearch.vulnerable.yml", "elasticsearch.yml"),
    ];
    for (name, path) in vulnerable {
        let found = scan_fixture("compose_auth_disabled", name, path);
        let hits = of_rule(&found, COMPOSE_AUTH_DISABLED);
        assert_eq!(hits.len(), 1, "{name} at {path}: {found:#?}");
        let f = hits[0];
        assert_eq!(f.severity, Severity::High, "{name} at {path}");
        assert_eq!(f.confidence, Confidence::Medium, "{name} at {path}");
        assert_eq!(f.exposure, Exposure::Internet, "{name} at {path}");
        assert_eq!(f.cwe, vec!["CWE-306".to_string()], "{name} at {path}");
        assert_eq!(
            f.assumptions,
            vec!["the service port is reachable from the network".to_string()],
            "{name} at {path}"
        );
    }
}

#[test]
fn compose_auth_disabled_ignores_safe_forms() {
    let safe = [
        ("docker-compose.safe-mapping.yml", "docker-compose.yml"),
        ("docker-compose.safe-list.yml", "docker-compose.yml"),
        ("docker-compose.safe-variables.yml", "docker-compose.yml"),
        ("dotenv.safe-empty.env", ".env"),
        ("dotenv.safe-example.env", ".env.example"),
    ];
    for (name, path) in safe {
        let found = scan_fixture("compose_auth_disabled", name, path);
        assert!(
            of_rule(&found, COMPOSE_AUTH_DISABLED).is_empty(),
            "{name} at {path}: {found:#?}"
        );
    }
}

#[test]
fn default_credentials_fingerprint_uses_the_masked_password() {
    let path = "docker-compose.yml";
    let scan = |value: &str| {
        let text =
            format!("services:\n  app:\n    environment:\n      POSTGRES_PASSWORD: {value}\n");
        let report = scan_report(&[(path.to_string(), text)]);
        let hits = of_rule(&report.findings, DEFAULT_CREDENTIALS);
        assert_eq!(hits.len(), 1, "{value}: {:#?}", report.findings);
        let f = hits[0];
        let snippet = f.location.as_ref().expect("location").snippet.join("\n");
        (f.fingerprint.clone(), f.evidence.clone(), snippet)
    };

    let (postgres_fp, postgres_evidence, postgres_snippet) = scan("postgres");
    let (example_fp, example_evidence, example_snippet) = scan("example");
    assert_ne!(postgres_fp, example_fp);
    assert_eq!(
        postgres_fp,
        fingerprint::code(DEFAULT_CREDENTIALS, path, Matched::Secret("postgres"))
    );
    assert_eq!(
        example_fp,
        fingerprint::code(DEFAULT_CREDENTIALS, path, Matched::Secret("example"))
    );
    assert_eq!(postgres_evidence, vec!["…(8)".to_string()]);
    assert_eq!(example_evidence, vec!["…(7)".to_string()]);
    assert!(postgres_snippet.contains("POSTGRES_PASSWORD: …(8)"));
    assert!(example_snippet.contains("POSTGRES_PASSWORD: …(7)"));
    assert!(!postgres_snippet.contains("postgres"));
    assert!(!example_snippet.contains("example"));
    assert_eq!(postgres_fp, scan("postgres").0);
    assert_eq!(example_fp, scan("example").0);
}

#[test]
fn default_credential_rules_are_in_the_web_core_with_the_same_fixtures() {
    let rules = embedded_rules().expect("embedded rules load");
    for id in [DEFAULT_CREDENTIALS, COMPOSE_AUTH_DISABLED] {
        assert!(rules.iter().any(|rule| rule.id == id), "missing {id}");
    }

    let cases = [
        (
            "default_credentials",
            "docker-compose.vulnerable-postgres-example.yml",
            "docker-compose.yml",
            DEFAULT_CREDENTIALS,
            1,
        ),
        (
            "default_credentials",
            "docker-compose.safe-mapping.yml",
            "docker-compose.yml",
            DEFAULT_CREDENTIALS,
            0,
        ),
        (
            "compose_auth_disabled",
            "docker-compose.vulnerable-postgres-trust.yml",
            "docker-compose.yml",
            COMPOSE_AUTH_DISABLED,
            1,
        ),
        (
            "compose_auth_disabled",
            "docker-compose.safe-mapping.yml",
            "docker-compose.yml",
            COMPOSE_AUTH_DISABLED,
            0,
        ),
    ];
    for (dir, name, path, rule, want) in cases {
        let text = fixture(dir, name);
        let core = scan_text(&rules, path, &text, Lang::En);
        let files = scan_report(&[(path.to_string(), text)]);
        assert_eq!(of_rule(&core, rule).len(), want, "{dir}/{name}: scan_text");
        assert_eq!(
            of_rule(&files.findings, rule).len(),
            want,
            "{dir}/{name}: scan_files"
        );
        let core_fps: Vec<String> = of_rule(&core, rule)
            .iter()
            .map(|f| f.fingerprint.clone())
            .collect();
        let files_fps: Vec<String> = of_rule(&files.findings, rule)
            .iter()
            .map(|f| f.fingerprint.clone())
            .collect();
        assert_eq!(core_fps, files_fps, "{dir}/{name}: fingerprints differ");
    }
}

#[test]
fn default_credential_fixtures_give_the_same_result_with_crlf() {
    let cases: &[(&str, &str, &str, &str)] = &[
        (
            "default_credentials",
            "docker-compose.vulnerable-postgres-example.yml",
            "docker-compose.yml",
            DEFAULT_CREDENTIALS,
        ),
        (
            "default_credentials",
            "docker-compose.vulnerable-postgres-list.yml",
            "docker-compose.yml",
            DEFAULT_CREDENTIALS,
        ),
        (
            "default_credentials",
            "docker-compose.vulnerable-mysql-quoted.yml",
            "docker-compose.yml",
            DEFAULT_CREDENTIALS,
        ),
        (
            "default_credentials",
            "docker-compose.vulnerable-mariadb-quoted-comment.yml",
            "docker-compose.yml",
            DEFAULT_CREDENTIALS,
        ),
        (
            "default_credentials",
            "docker-compose.vulnerable-mongo.yml",
            "docker-compose.yml",
            DEFAULT_CREDENTIALS,
        ),
        (
            "default_credentials",
            "docker-compose.vulnerable-rabbitmq.yml",
            "docker-compose.yml",
            DEFAULT_CREDENTIALS,
        ),
        (
            "default_credentials",
            "docker-compose.vulnerable-minio.yml",
            "docker-compose.yml",
            DEFAULT_CREDENTIALS,
        ),
        (
            "default_credentials",
            "docker-compose.vulnerable-grafana.yml",
            "docker-compose.yml",
            DEFAULT_CREDENTIALS,
        ),
        (
            "default_credentials",
            "dotenv.vulnerable-mysql.env",
            ".env",
            DEFAULT_CREDENTIALS,
        ),
        (
            "default_credentials",
            "docker-compose.safe-mapping.yml",
            "docker-compose.yml",
            DEFAULT_CREDENTIALS,
        ),
        (
            "default_credentials",
            "docker-compose.safe-list.yml",
            "docker-compose.yml",
            DEFAULT_CREDENTIALS,
        ),
        (
            "default_credentials",
            "dotenv.safe-example.env",
            ".env.example",
            DEFAULT_CREDENTIALS,
        ),
        (
            "default_credentials",
            "docker-compose.vulnerable-mariadb-root.yml",
            "docker-compose.yml",
            DEFAULT_CREDENTIALS,
        ),
        (
            "compose_auth_disabled",
            "docker-compose.safe-variables.yml",
            "docker-compose.yml",
            COMPOSE_AUTH_DISABLED,
        ),
        (
            "compose_auth_disabled",
            "docker-compose.vulnerable-mysql-empty-fallback.yml",
            "docker-compose.yml",
            COMPOSE_AUTH_DISABLED,
        ),
        (
            "compose_auth_disabled",
            "docker-compose.vulnerable-postgres-trust.yml",
            "docker-compose.yml",
            COMPOSE_AUTH_DISABLED,
        ),
        (
            "compose_auth_disabled",
            "docker-compose.vulnerable-mysql-empty-quoted.yml",
            "docker-compose.yml",
            COMPOSE_AUTH_DISABLED,
        ),
        (
            "compose_auth_disabled",
            "dotenv.vulnerable-mysql-empty-no.env",
            ".env",
            COMPOSE_AUTH_DISABLED,
        ),
        (
            "compose_auth_disabled",
            "docker-compose.vulnerable-mariadb-empty.yml",
            "docker-compose.yml",
            COMPOSE_AUTH_DISABLED,
        ),
        (
            "compose_auth_disabled",
            "docker-compose.vulnerable-elasticsearch.yml",
            "docker-compose.yml",
            COMPOSE_AUTH_DISABLED,
        ),
        (
            "compose_auth_disabled",
            "elasticsearch.vulnerable.yml",
            "elasticsearch.yml",
            COMPOSE_AUTH_DISABLED,
        ),
        (
            "compose_auth_disabled",
            "docker-compose.safe-mapping.yml",
            "docker-compose.yml",
            COMPOSE_AUTH_DISABLED,
        ),
        (
            "compose_auth_disabled",
            "docker-compose.safe-list.yml",
            "docker-compose.yml",
            COMPOSE_AUTH_DISABLED,
        ),
        (
            "compose_auth_disabled",
            "dotenv.safe-empty.env",
            ".env",
            COMPOSE_AUTH_DISABLED,
        ),
        (
            "compose_auth_disabled",
            "dotenv.safe-example.env",
            ".env.example",
            COMPOSE_AUTH_DISABLED,
        ),
    ];
    for &(dir, name, path, rule) in cases {
        let text = fixture(dir, name);
        let lf = scan_report(&[(path.to_string(), text.clone())]);
        let crlf = scan_report(&[(path.to_string(), text.replace('\n', "\r\n"))]);
        assert_eq!(
            of_rule(&lf.findings, rule).len(),
            of_rule(&crlf.findings, rule).len(),
            "{dir}/{name}: Finding count differs"
        );
        assert_eq!(lf.findings, crlf.findings, "{dir}/{name}: Findings differ");
        assert_eq!(
            lf.suppressed, crlf.suppressed,
            "{dir}/{name}: Suppressions differ"
        );
    }
}

#[test]
fn default_credentials_flags_defaults_behind_compose_variables() {
    let vulnerable = [
        (
            "docker-compose.vulnerable-postgres-compose-fallback.yml",
            "postgres",
            "…(8)",
        ),
        (
            "docker-compose.vulnerable-mysql-root-compose-fallback.yml",
            "root",
            "…(4)",
        ),
        (
            "docker-compose.vulnerable-grafana-compose-fallback.yml",
            "admin",
            "…(5)",
        ),
        (
            "docker-compose.vulnerable-minio-compose-fallback.yml",
            "minioadmin",
            "…(10)",
        ),
        (
            "docker-compose.vulnerable-mongo-compose-nested-fallback.yml",
            "example",
            "…(7)",
        ),
    ];
    for (name, password, masked) in vulnerable {
        let found = scan_fixture("default_credentials", name, "docker-compose.yml");
        let hits = of_rule(&found, DEFAULT_CREDENTIALS);
        assert_eq!(hits.len(), 1, "{name}: {found:#?}");
        let f = hits[0];
        assert_eq!(f.severity, Severity::High, "{name}");
        assert_eq!(f.confidence, Confidence::Medium, "{name}");
        assert_eq!(f.exposure, Exposure::Internet, "{name}");
        assert_eq!(f.cwe, vec!["CWE-1393".to_string()], "{name}");
        assert_eq!(
            f.assumptions,
            vec!["the service port is reachable from the network".to_string()],
            "{name}"
        );
        assert_eq!(f.evidence, vec![masked.to_string()], "{name}");
        let snippet = f.location.as_ref().expect("location").snippet.join("\n");
        assert!(
            snippet.contains(masked),
            "{name}: snippet does not mask: {snippet:?}"
        );
        assert!(
            !snippet.contains(password),
            "{name}: snippet leaks {password:?}: {snippet:?}"
        );
        assert!(
            !f.evidence.iter().any(|line| line.contains(password)),
            "{name}: evidence leaks {password:?}: {:?}",
            f.evidence
        );
    }
}

#[test]
fn default_credentials_ignores_safe_compose_variables() {
    let found = scan_fixture(
        "default_credentials",
        "docker-compose.safe-compose-variables.yml",
        "docker-compose.yml",
    );
    assert!(
        of_rule(&found, DEFAULT_CREDENTIALS).is_empty(),
        "{found:#?}"
    );
}

#[test]
fn default_credentials_compose_fallback_fingerprint_matches_plain_form() {
    let path = "docker-compose.yml";
    let cases = [
        (
            "POSTGRES_PASSWORD: ${DB_PASS:-postgres} # FAKE",
            "POSTGRES_PASSWORD: postgres # FAKE",
            "postgres",
            "…(8)",
        ),
        (
            "MYSQL_ROOT_PASSWORD: \"${DB_PASS-root}\" # FAKE",
            "MYSQL_ROOT_PASSWORD: \"root\" # FAKE",
            "root",
            "…(4)",
        ),
        (
            "- GF_SECURITY_ADMIN_PASSWORD=${GF_PASS:-admin} # FAKE",
            "- GF_SECURITY_ADMIN_PASSWORD=admin # FAKE",
            "admin",
            "…(5)",
        ),
        (
            "- \"MINIO_ROOT_PASSWORD=${MINIO_PASS:-minioadmin}\" # FAKE",
            "- MINIO_ROOT_PASSWORD=minioadmin # FAKE",
            "minioadmin",
            "…(10)",
        ),
        (
            "MONGO_INITDB_ROOT_PASSWORD: ${A:-${B:-example}} # FAKE",
            "MONGO_INITDB_ROOT_PASSWORD: example # FAKE",
            "example",
            "…(7)",
        ),
    ];
    for (variable, plain, password, masked) in cases {
        let text = format!(
            "services:\n  var:\n    environment:\n      {variable}\n  plain:\n    environment:\n      {plain}\n"
        );
        let report = scan_report(&[(path.to_string(), text)]);
        let hits = of_rule(&report.findings, DEFAULT_CREDENTIALS);
        assert_eq!(hits.len(), 2, "{variable}: {:#?}", report.findings);
        let expected = fingerprint::code(DEFAULT_CREDENTIALS, path, Matched::Secret(password));
        for f in &hits {
            assert_eq!(f.fingerprint, expected, "{variable}: {f:#?}");
            assert_eq!(f.evidence, vec![masked.to_string()], "{variable}: {f:#?}");
            let snippet = f.location.as_ref().expect("location").snippet.join("\n");
            assert!(
                snippet.contains(masked),
                "{variable}: snippet does not mask: {snippet:?}"
            );
            assert!(
                !snippet.contains(password),
                "{variable}: snippet leaks {password:?}: {snippet:?}"
            );
        }
    }
}

#[test]
fn compose_auth_disabled_flags_trust_off_behind_compose_variables() {
    let vulnerable = [
        "docker-compose.vulnerable-postgres-trust-compose-fallback.yml",
        "docker-compose.vulnerable-postgres-trust-list-fallback.yml",
        "docker-compose.vulnerable-elasticsearch-compose-fallback.yml",
        "docker-compose.vulnerable-mysql-empty-compose-nested-fallback.yml",
    ];
    for name in vulnerable {
        let found = scan_fixture("compose_auth_disabled", name, "docker-compose.yml");
        let hits = of_rule(&found, COMPOSE_AUTH_DISABLED);
        assert_eq!(hits.len(), 1, "{name}: {found:#?}");
        let f = hits[0];
        assert_eq!(f.severity, Severity::High, "{name}");
        assert_eq!(f.confidence, Confidence::Medium, "{name}");
        assert_eq!(f.exposure, Exposure::Internet, "{name}");
        assert_eq!(f.cwe, vec!["CWE-306".to_string()], "{name}");
        assert_eq!(
            f.assumptions,
            vec!["the service port is reachable from the network".to_string()],
            "{name}"
        );
    }
}

#[test]
fn compose_auth_disabled_ignores_safe_compose_variables() {
    let safe = [
        "docker-compose.safe-postgres-auth-compose-variables.yml",
        "docker-compose.safe-elasticsearch-compose-variables.yml",
        "docker-compose.safe-mysql-empty-compose-variables.yml",
    ];
    for name in safe {
        let found = scan_fixture("compose_auth_disabled", name, "docker-compose.yml");
        assert!(
            of_rule(&found, COMPOSE_AUTH_DISABLED).is_empty(),
            "{name}: {found:#?}"
        );
    }
}

fn scan_report(files: &[(String, String)]) -> Report {
    let target = Target::Codebase {
        path: ".".into(),
        git_commit: None,
        files_scanned: 0,
        coverage: zwei_core::Coverage::default(),
    };
    scan_files(
        files.to_vec(),
        target,
        None,
        &ScanOpts::default(),
        &mut |_| {},
    )
    .expect("scan_files")
}

fn fixture_files(dir: &Path, base: &Path, out: &mut Vec<(String, String)>) {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("read {}: {e}", dir.display()))
        .map(|entry| entry.expect("fixture entry").path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            fixture_files(&path, base, out);
        } else {
            let rel = path
                .strip_prefix(base)
                .expect("under fixture root")
                .to_string_lossy()
                .replace('\\', "/");
            let text = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
            out.push((rel, text));
        }
    }
}

/// Every config fixture gives the same Findings with LF and CRLF line endings.
#[test]
fn crlf_gives_the_same_result_as_lf() {
    let base: PathBuf = [env!("CARGO_MANIFEST_DIR"), "tests", "fixtures", "config"]
        .iter()
        .collect();
    let mut files = Vec::new();
    fixture_files(&base, &base, &mut files);
    assert!(!files.is_empty(), "no config fixtures");

    let lf_files: Vec<(String, String)> = files
        .iter()
        .map(|(path, text)| (path.clone(), text.replace("\r\n", "\n")))
        .collect();
    let crlf_files: Vec<(String, String)> = lf_files
        .iter()
        .map(|(path, text)| (path.clone(), text.replace('\n', "\r\n")))
        .collect();

    let lf = scan_report(&lf_files);
    let crlf = scan_report(&crlf_files);
    assert!(lf.findings.iter().any(|f| f.rule_id == FLASK_DEBUGGER));
    assert_eq!(lf.findings, crlf.findings, "Findings differ");
    assert_eq!(lf.suppressed, crlf.suppressed, "Suppressions differ");
}
