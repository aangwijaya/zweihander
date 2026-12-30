//! Acceptance tests for the Finding Builder, `counts`, and the fingerprint
//! computed at finalization (M1.5).

use zwei_core::fingerprint::{self, Matched};
use zwei_core::{
    Area, Category, Confidence, Exposure, Finding, HttpEvidence, Location, Severity, Status, counts,
};

fn code_finding(file: &str, line: u32) -> Finding {
    Finding::new(
        "secrets.github-pat",
        Area::Code,
        Category::Secrets,
        Severity::High,
        Exposure::Internet,
        "No secrets in source",
    )
    .describe("A secret in source can be read by anyone with the repo.")
    .fix("Rotate the token and load it from the environment.")
    .evidence("const token = \"ghp_…(40)\";")
    .place(Location {
        file: file.to_string(),
        line,
        column: 7,
        snippet: vec!["const token = \"ghp_…(40)\";".to_string()],
    })
    .matched(Matched::Plain("const token = \"ghp_…(40)\";"))
    .fail()
}

#[test]
fn fingerprint_ignores_line_number_but_not_rename() {
    let a = code_finding("src/config.ts", 12);
    let b = code_finding("src/config.ts", 340);
    let c = code_finding("src/other.ts", 12);

    assert_eq!(a.fingerprint, b.fingerprint);
    assert_ne!(a.fingerprint, c.fingerprint);
}

#[test]
fn assume_twice_drops_confidence_once_and_records_both() {
    let finding = Finding::new(
        "host.postgres-listen",
        Area::Host,
        Category::Network,
        Severity::High,
        Exposure::Internet,
        "PostgreSQL not bound to 0.0.0.0",
    )
    .assume("no cloud firewall")
    .assume("binds to 0.0.0.0")
    .fail();

    assert_eq!(finding.confidence, Confidence::Medium);
    assert_eq!(
        finding.assumptions,
        vec!["no cloud firewall", "binds to 0.0.0.0"]
    );
}

#[test]
fn skipped_puts_reason_as_first_evidence_line() {
    let finding = Finding::new(
        "accounts.empty-password",
        Area::Host,
        Category::Accounts,
        Severity::Critical,
        Exposure::Local,
        "No empty-password accounts",
    )
    .skipped("no root");

    assert_eq!(finding.status, Status::Skipped);
    assert_eq!(finding.evidence, vec!["no root"]);
}

#[test]
fn error_puts_message_as_first_evidence_line() {
    let finding = Finding::new(
        "ssh.permit-root-login",
        Area::Host,
        Category::Ssh,
        Severity::Critical,
        Exposure::Local,
        "SSH root login restricted",
    )
    .error("sshd_config unreadable");

    assert_eq!(finding.status, Status::Error);
    assert_eq!(finding.evidence, vec!["sshd_config unreadable"]);
}

fn host_fail(severity: Severity, exposure: Exposure) -> Finding {
    Finding::new(
        "host.rule",
        Area::Host,
        Category::Network,
        severity,
        exposure,
        "t",
    )
    .fail()
}

#[test]
fn counts_over_mixed_statuses_and_exposures() {
    let findings = vec![
        host_fail(Severity::Critical, Exposure::Internet),
        host_fail(Severity::High, Exposure::Network),
        host_fail(Severity::Low, Exposure::Repo),
        Finding::new(
            "host.rule",
            Area::Host,
            Category::Network,
            Severity::Info,
            Exposure::Local,
            "t",
        )
        .pass(),
        Finding::new(
            "host.rule",
            Area::Host,
            Category::Network,
            Severity::Info,
            Exposure::Local,
            "t",
        )
        .pass(),
        Finding::new(
            "host.rule",
            Area::Host,
            Category::Network,
            Severity::Info,
            Exposure::Local,
            "t",
        )
        .skipped("needs root"),
        Finding::new(
            "host.rule",
            Area::Host,
            Category::Network,
            Severity::Info,
            Exposure::Local,
            "t",
        )
        .info(),
    ];

    let c = counts(&findings);

    assert_eq!(c.status.pass, 2);
    assert_eq!(c.status.fail, 3);
    assert_eq!(c.status.skipped, 1);
    assert_eq!(c.status.info, 1);
    assert_eq!(c.status.error, 0);

    assert_eq!(c.failed.critical, 1);
    assert_eq!(c.failed.high, 1);
    assert_eq!(c.failed.low, 1);
    assert_eq!(c.failed.medium, 0);
    assert_eq!(c.failed.info, 0);

    assert_eq!(c.failed.outside, 2);
    assert_eq!(c.failed.inside, 1);
}

#[test]
fn default_confidence_is_high() {
    let finding = Finding::new(
        "web.headers.hsts",
        Area::Web,
        Category::Headers,
        Severity::Medium,
        Exposure::Internet,
        "HSTS enabled",
    )
    .pass();
    assert_eq!(finding.confidence, Confidence::High);
}

// ---------------------------------------------------------------------------
// M1.5b: fallback Fingerprint, evidence order, subject, error counts.
// ---------------------------------------------------------------------------

#[test]
fn code_finding_without_matched_gets_rule_fingerprint() {
    let finding = Finding::new(
        "secrets.github_pat",
        Area::Code,
        Category::Secrets,
        Severity::High,
        Exposure::Repo,
        "No secrets in source",
    )
    .place(Location {
        file: "src/config.ts".to_string(),
        line: 1,
        column: 1,
        snippet: vec![],
    })
    .fail();
    assert_eq!(finding.fingerprint, fingerprint::rule("secrets.github_pat"));
}

#[test]
fn web_finding_gets_rule_fingerprint() {
    let finding = Finding::new(
        "web.headers.hsts",
        Area::Web,
        Category::Headers,
        Severity::Medium,
        Exposure::Internet,
        "HSTS enabled",
    )
    .fail();
    assert_eq!(finding.fingerprint, fingerprint::rule("web.headers.hsts"));
}

fn web_builder() -> zwei_core::FindingBuilder {
    Finding::new(
        "headers.hsts",
        Area::Web,
        Category::Headers,
        Severity::Medium,
        Exposure::Internet,
        "HSTS enabled",
    )
}

#[test]
fn a_web_finding_is_identified_by_host_and_path() {
    let at = |host: &str, path: &str| web_builder().web(host, path).fail().fingerprint;
    let login = at("example.com:8443", "/login?next=/admin");
    assert_eq!(
        login,
        fingerprint::web("headers.hsts", "example.com:8443", "/login")
    );
    assert_ne!(login, at("example.com", "/login"));
    assert_ne!(login, at("example.com:8443", "/"));
}

#[test]
fn the_web_place_does_not_change_the_fingerprint_of_another_area() {
    let host = ssh_builder().subject(None, "PermitRootLogin");
    let with_place = ssh_builder()
        .subject(None, "PermitRootLogin")
        .web("example.com", "/");
    assert_eq!(with_place.fail().fingerprint, host.fail().fingerprint);
}

#[test]
fn http_evidence_is_kept_without_the_query_and_with_a_short_body() {
    let finding = web_builder()
        .http(HttpEvidence {
            method: "GET".to_string(),
            url: "https://example.com/a?token=EXAMPLE#top".to_string(),
            status: 200,
            request_headers: Vec::new(),
            response_headers: vec!["server: test".to_string()],
            // `é` is two bytes, and byte 2048 is in the middle of one.
            body_excerpt: format!("x{}", "é".repeat(2000)),
        })
        .fail();
    let http = finding.http.expect("HTTP evidence");
    assert_eq!(http.url, "https://example.com/a");
    assert_eq!((http.method.as_str(), http.status), ("GET", 200));
    assert_eq!(http.response_headers, ["server: test"]);
    assert_eq!(http.body_excerpt, format!("x{}", "é".repeat(1023)));
    assert_eq!(web_builder().fail().http, None);
}

fn ssh_builder() -> zwei_core::FindingBuilder {
    Finding::new(
        "ssh.permit_root_login",
        Area::Host,
        Category::Ssh,
        Severity::Critical,
        Exposure::Local,
        "SSH root login restricted",
    )
}

#[test]
fn skipped_reason_precedes_existing_evidence() {
    let finding = ssh_builder().evidence("a").skipped("alasan");
    assert_eq!(finding.evidence, vec!["alasan", "a"]);
}

#[test]
fn error_message_precedes_existing_evidence() {
    let finding = ssh_builder().evidence("a").error("alasan");
    assert_eq!(finding.evidence, vec!["alasan", "a"]);
}

#[test]
fn host_subject_user_feeds_fingerprint() {
    let path = "/etc/ssh/sshd_config";
    let with_user = ssh_builder().subject(Some("alice"), path).fail();
    let without_user = ssh_builder().subject(None, path).fail();
    assert_eq!(
        with_user.fingerprint,
        fingerprint::host("ssh.permit_root_login", Some("alice"), path)
    );
    assert_ne!(with_user.fingerprint, without_user.fingerprint);
}

#[test]
fn counts_error_status_is_not_skipped_or_failed() {
    let findings = vec![ssh_builder().error("unreadable")];
    let c = counts(&findings);
    assert_eq!(c.status.error, 1);
    assert_eq!(c.status.skipped, 0);
    assert_eq!(c.status.fail, 0);
    assert_eq!(c.failed.critical, 0);
    assert_eq!(c.failed.outside, 0);
    assert_eq!(c.failed.inside, 0);
}
