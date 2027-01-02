//! M7P.2 acceptance: Attack Paths and owner questions from Findings.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use zwei_code::context::{self, Context, RUNS_THIS_REPO_ASSUMPTION};
use zwei_core::fingerprint::Matched;
use zwei_core::{
    Area, AttackPath, Category, Confidence, Coverage, Exposure, Finding, FindingBuilder, HostInfo,
    Lang, Location, REPORT_VERSION, Report, Severity, Suppression, Target,
};
use zwei_tui::paths::{self, Kind, PathRule};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/paths")
}

fn fixture(name: &str) -> String {
    std::fs::read_to_string(fixtures().join(name))
        .unwrap_or_else(|e| panic!("read fixture {name}: {e}"))
}

fn context_from(toml: &str) -> Context {
    context::parse(toml.as_bytes()).expect("parse context")
}

fn codebase_target() -> Target {
    Target::Codebase {
        path: ".".into(),
        git_commit: None,
        files_scanned: 1,
        coverage: Coverage::default(),
    }
}

fn host_target(hostname: &str) -> Target {
    Target::Host(HostInfo {
        hostname: hostname.into(),
        os: "Linux".into(),
        kernel: "6.1".into(),
        euid: 0,
    })
}

fn make_report(findings: Vec<Finding>, targets: Vec<Target>) -> Report {
    Report {
        version: REPORT_VERSION,
        zwei_version: "test".into(),
        targets,
        started_at: 0,
        finished_at: 1,
        findings,
        attack_paths: vec![],
        baseline_hidden: None,
        applied_context: vec![],
        suppressed: vec![],
    }
}

fn code_make_report(findings: Vec<Finding>) -> Report {
    make_report(findings, vec![codebase_target()])
}

fn builder(rule: &str, severity: Severity, key: &str, service: Option<&str>) -> FindingBuilder {
    let (area, category, exposure) =
        if rule.starts_with("network.") || rule.starts_with("firewall.") {
            (Area::Host, Category::Network, Exposure::Internet)
        } else if rule.starts_with("coding_agents.") {
            (
                Area::CodingAgents,
                Category::LethalTrifecta,
                Exposure::Content,
            )
        } else if rule.starts_with("ai_leak.repo_open")
            || rule.starts_with("ai_leak.instruction_")
            || rule.starts_with("supply_chain.")
        {
            (Area::Code, Category::AiLeak, Exposure::Repo)
        } else {
            (Area::Code, Category::Secrets, Exposure::Internet)
        };
    let mut builder = Finding::new(rule, area, category, severity, exposure, "title")
        .describe("description")
        .fix("fix it");
    builder = match area {
        Area::Code => builder
            .place(Location {
                file: "src/app.ts".into(),
                line: 1,
                column: 1,
                snippet: vec!["x".into()],
            })
            .matched(Matched::Plain(key)),
        Area::Host | Area::CodingAgents => builder.subject(Some("alice"), key),
        _ => builder,
    };
    if let Some(service) = service {
        builder = builder.service(service);
    }
    builder
}

fn fail(rule: &str, severity: Severity, key: &str, service: Option<&str>) -> Finding {
    builder(rule, severity, key, service).fail()
}

/// Like a scan does it: the Finding leaves `findings`.
fn suppressed(report: &mut Report, finding: &Finding) {
    let index = report
        .findings
        .iter()
        .position(|f| f == finding)
        .expect("the Finding is in the Report");
    report.findings.remove(index);
    report.suppressed.push(Suppression {
        fingerprint: finding.fingerprint.clone(),
        rule_id: finding.rule_id.clone(),
        source: ".zweiignore: src/**".into(),
        reason: "reviewed".into(),
    });
}

fn ids(paths: &[AttackPath]) -> Vec<&str> {
    paths.iter().map(|p| p.id.as_str()).collect()
}

fn build(report: &Report, ctx: &Context, lang: Lang) -> Vec<AttackPath> {
    paths::build(std::slice::from_ref(report), ctx, lang)
}

fn applied(report: &Report, ctx: &Context) -> Vec<String> {
    paths::applied(std::slice::from_ref(report), ctx)
}

#[test]
fn secret_to_provider_groups_findings_by_provider_asset() {
    let report = code_make_report(vec![
        fail(
            "secrets.github_pat",
            Severity::Critical,
            "github-key-1",
            None,
        ),
        fail(
            "secrets.github_oauth",
            Severity::Critical,
            "github-key-2",
            None,
        ),
        fail(
            "secrets.aws_access_token",
            Severity::Critical,
            "aws-key-1",
            None,
        ),
        fail(
            "secrets.stripe_access_token",
            Severity::Critical,
            "stripe-key-1",
            None,
        ),
        fail(
            "secrets.openai_api_key",
            Severity::Critical,
            "openai-key-1",
            None,
        ),
    ]);
    let paths = build(&report, &Context::default(), Lang::En);
    assert_eq!(
        ids(&paths),
        [
            "secret_to_provider:aws",
            "secret_to_provider:stripe",
            "secret_to_provider:github",
            "secret_to_provider:openai",
        ]
    );

    let by_id = |id: &str| paths.iter().find(|p| p.id == id).expect(id);
    assert_eq!(by_id("secret_to_provider:aws").score, 81);
    assert_eq!(by_id("secret_to_provider:stripe").score, 81);
    assert_eq!(by_id("secret_to_provider:github").score, 72);
    assert_eq!(by_id("secret_to_provider:openai").score, 45);
    assert_eq!(
        by_id("secret_to_provider:aws")
            .steps
            .iter()
            .map(|s| s.technique.as_str())
            .collect::<Vec<_>>(),
        ["T1552.001", "T1078.004"]
    );
    for id in [
        "secret_to_provider:github",
        "secret_to_provider:stripe",
        "secret_to_provider:openai",
    ] {
        assert_eq!(
            by_id(id)
                .steps
                .iter()
                .map(|s| s.technique.as_str())
                .collect::<Vec<_>>(),
            ["T1552.001", "T1078"]
        );
    }

    let github = by_id("secret_to_provider:github");
    let fingerprints: BTreeSet<_> = github.steps[0].fingerprints.iter().cloned().collect();
    assert_eq!(fingerprints.len(), 2);
    assert_eq!(github.steps[0].fingerprints.len(), 2);
    assert!(github.steps[1].fingerprints.is_empty());
}

#[test]
fn secret_to_provider_needs_a_failed_unsuppressed_provider_secret() {
    let pass = builder("secrets.github_pat", Severity::Critical, "one", None).pass();
    let skipped =
        builder("secrets.github_pat", Severity::Critical, "two", None).skipped("unreadable");
    let suppressed_finding = fail("secrets.github_pat", Severity::Critical, "three", None);
    let other_secret = fail("secrets.slack_bot_token", Severity::Critical, "four", None);

    let report = code_make_report(vec![pass, skipped, other_secret]);
    assert!(build(&report, &Context::default(), Lang::En).is_empty());

    let mut report = code_make_report(vec![suppressed_finding.clone()]);
    suppressed(&mut report, &suppressed_finding);
    assert!(build(&report, &Context::default(), Lang::En).is_empty());
}

#[test]
fn db_password_uses_service_from_each_finding_and_dedups_fingerprints() {
    let postgres = fail(
        "config.default_credentials",
        Severity::High,
        "example",
        Some("postgres"),
    );
    let mongodb = fail(
        "config.default_credentials",
        Severity::High,
        "example",
        Some("mongodb"),
    );
    assert_eq!(
        postgres.fingerprint, mongodb.fingerprint,
        "the issue's shared-Fingerprint example"
    );
    let port = fail(
        "config.compose_db_port_public",
        Severity::Medium,
        "5432:5432",
        Some("postgres"),
    );
    let report = code_make_report(vec![postgres.clone(), mongodb, port.clone()]);
    let paths = build(&report, &Context::default(), Lang::En);
    assert_eq!(ids(&paths), ["db_password_to_data:postgres"]);
    let path = &paths[0];
    assert_eq!(path.score, 60);
    assert_eq!(
        path.steps
            .iter()
            .map(|s| s.technique.as_str())
            .collect::<Vec<_>>(),
        ["T1552.001", "T1133", "T1213.006"]
    );
    assert_eq!(path.steps[0].fingerprints.len(), 1);
    assert_eq!(path.steps[0].fingerprints[0], postgres.fingerprint);
    assert_eq!(path.steps[1].fingerprints.len(), 1);
    assert_eq!(path.steps[1].fingerprints[0], port.fingerprint);
    assert!(path.steps[2].fingerprints.is_empty());
    assert!(
        path.assumptions.is_empty(),
        "the compose variant is one repo"
    );
}

#[test]
fn db_password_ignores_missing_services_and_other_services() {
    let cred_none = fail(
        "config.default_credentials",
        Severity::High,
        "example",
        None,
    );
    let port_none = fail(
        "config.compose_db_port_public",
        Severity::Medium,
        "5432:5432",
        None,
    );
    let report = code_make_report(vec![cred_none, port_none]);
    assert!(build(&report, &Context::default(), Lang::En).is_empty());

    let cred_postgres = fail(
        "config.default_credentials",
        Severity::High,
        "example",
        Some("postgres"),
    );
    let port_mongodb = fail(
        "config.compose_db_port_public",
        Severity::Medium,
        "27017:27017",
        Some("mongodb"),
    );
    let report = code_make_report(vec![cred_postgres, port_mongodb]);
    assert!(build(&report, &Context::default(), Lang::En).is_empty());
}

#[test]
fn db_password_accepts_every_credential_and_exposure_rule() {
    for cred_rule in [
        "secrets.database_url_password",
        "config.default_credentials",
        "config.compose_auth_disabled",
    ] {
        let report = code_make_report(vec![
            fail(cred_rule, Severity::High, "cred", Some("postgres")),
            fail(
                "config.compose_db_port_public",
                Severity::Medium,
                "port",
                Some("postgres"),
            ),
        ]);
        assert_eq!(
            ids(&build(&report, &Context::default(), Lang::En)),
            ["db_password_to_data:postgres"],
            "{cred_rule}"
        );
    }
    for exposure_rule in [
        "config.compose_db_port_public",
        "network.exposed_services",
        "firewall.docker_bypass",
    ] {
        let report = make_report(
            vec![
                fail(
                    "config.default_credentials",
                    Severity::High,
                    "example",
                    Some("postgres"),
                ),
                fail(exposure_rule, Severity::High, "port", Some("postgres")),
            ],
            vec![codebase_target(), host_target("web-01")],
        );
        let paths = build(&report, &Context::default(), Lang::En);
        let expected = if exposure_rule == "config.compose_db_port_public" {
            "db_password_to_data:postgres"
        } else {
            "db_password_to_data:postgres:web-01"
        };
        assert_eq!(ids(&paths), [expected], "{exposure_rule}");
    }
}

#[test]
fn db_password_skips_pass_skipped_suppressed_and_unsuppressed_cases() {
    let cred = fail(
        "config.default_credentials",
        Severity::High,
        "example",
        Some("postgres"),
    );
    let port = fail(
        "config.compose_db_port_public",
        Severity::Medium,
        "5432:5432",
        Some("postgres"),
    );
    for finding in [
        builder(
            "config.default_credentials",
            Severity::High,
            "example",
            Some("postgres"),
        )
        .pass(),
        builder(
            "config.default_credentials",
            Severity::High,
            "example",
            Some("postgres"),
        )
        .skipped("unreadable"),
    ] {
        let report = code_make_report(vec![finding, port.clone()]);
        assert!(build(&report, &Context::default(), Lang::En).is_empty());
    }
    for finding in [
        builder(
            "config.compose_db_port_public",
            Severity::Medium,
            "5432:5432",
            Some("postgres"),
        )
        .pass(),
        builder(
            "config.compose_db_port_public",
            Severity::Medium,
            "5432:5432",
            Some("postgres"),
        )
        .skipped("unreadable"),
    ] {
        let report = code_make_report(vec![cred.clone(), finding]);
        assert!(build(&report, &Context::default(), Lang::En).is_empty());
    }
    let mut report = code_make_report(vec![cred.clone(), port]);
    suppressed(&mut report, &cred);
    assert!(build(&report, &Context::default(), Lang::En).is_empty());
}

#[test]
fn db_password_confidence_is_highest_inside_a_step_lowest_across() {
    let low = builder(
        "config.default_credentials",
        Severity::High,
        "low",
        Some("postgres"),
    )
    .confidence(Confidence::Low)
    .fail();
    let high = builder(
        "config.default_credentials",
        Severity::High,
        "high",
        Some("postgres"),
    )
    .confidence(Confidence::High)
    .fail();
    let medium = builder(
        "config.compose_db_port_public",
        Severity::Medium,
        "port",
        Some("postgres"),
    )
    .confidence(Confidence::Medium)
    .fail();
    let report = code_make_report(vec![low, high, medium]);
    let paths = build(&report, &Context::default(), Lang::En);
    assert_eq!(paths.len(), 1);
    assert_eq!(paths[0].confidence, Confidence::Medium);
}

#[test]
fn db_password_repo_and_host_adds_assumption_unless_context_answers() {
    let report_findings = || {
        vec![
            fail(
                "config.default_credentials",
                Severity::High,
                "example",
                Some("postgres"),
            ),
            fail(
                "network.exposed_services",
                Severity::High,
                "port",
                Some("postgres"),
            ),
        ]
    };
    let targets = || vec![codebase_target(), host_target("web-01")];

    // Absent: assumption and one confidence level down.
    let report = make_report(report_findings(), targets());
    let paths = build(&report, &Context::default(), Lang::En);
    assert_eq!(ids(&paths), ["db_password_to_data:postgres:web-01"]);
    assert_eq!(paths[0].assumptions, [RUNS_THIS_REPO_ASSUMPTION]);
    assert_eq!(paths[0].confidence, Confidence::Medium);

    // true: no assumption, confidence stays High, recorded in applied_context.
    let mut report = make_report(report_findings(), targets());
    let ctx = context_from(&fixture("runs_this_repo_true.toml"));
    report.applied_context.extend(applied(&report, &ctx));
    let paths = build(&report, &ctx, Lang::En);
    assert_eq!(ids(&paths), ["db_password_to_data:postgres:web-01"]);
    assert!(paths[0].assumptions.is_empty());
    assert_eq!(paths[0].confidence, Confidence::High);
    assert_eq!(
        report.applied_context,
        [context::applied_runs_this_repo("web-01", true)]
    );

    // false: the path is removed, still recorded in applied_context.
    let mut report = make_report(report_findings(), targets());
    let ctx = context_from(&fixture("runs_this_repo_false.toml"));
    report.applied_context.extend(applied(&report, &ctx));
    assert!(build(&report, &ctx, Lang::En).is_empty());
    assert_eq!(
        report.applied_context,
        [context::applied_runs_this_repo("web-01", false)]
    );

    // Another hostname does not answer this host.
    let mut report = make_report(report_findings(), targets());
    let ctx = context_from(&fixture("runs_this_repo_other_host.toml"));
    report.applied_context.extend(applied(&report, &ctx));
    let paths = build(&report, &ctx, Lang::En);
    assert_eq!(ids(&paths), ["db_password_to_data:postgres:web-01"]);
    assert_eq!(paths[0].assumptions, [RUNS_THIS_REPO_ASSUMPTION]);
    assert_eq!(paths[0].confidence, Confidence::Medium);
    assert!(report.applied_context.is_empty());
}

#[test]
fn content_to_credentials_requires_high_or_critical_trifecta() {
    let trifecta = fail(
        "coding_agents.lethal_trifecta",
        Severity::High,
        "claude_code",
        None,
    );
    let instruction = fail(
        "ai_leak.instruction_hidden_unicode",
        Severity::Medium,
        "AGENTS.md",
        None,
    );
    let report = make_report(
        vec![trifecta.clone(), instruction.clone()],
        vec![
            codebase_target(),
            Target::CodingAgents {
                users: vec!["alice".into()],
                platform: "linux".into(),
            },
        ],
    );
    let paths = build(&report, &Context::default(), Lang::En);
    assert_eq!(ids(&paths), ["content_to_credentials:developer"]);
    assert_eq!(paths[0].score, 48);
    assert_eq!(
        paths[0]
            .steps
            .iter()
            .map(|s| s.technique.as_str())
            .collect::<Vec<_>>(),
        ["T1698", "T1059", "T1552.001"]
    );
    let fps: BTreeSet<_> = paths[0].steps[0].fingerprints.iter().cloned().collect();
    assert_eq!(fps.len(), 2);
    assert!(fps.contains(&trifecta.fingerprint));
    assert!(fps.contains(&instruction.fingerprint));

    // Without an instruction Finding the path still exists, with one Finding.
    let report = make_report(vec![trifecta.clone()], vec![codebase_target()]);
    let paths = build(&report, &Context::default(), Lang::En);
    assert_eq!(ids(&paths), ["content_to_credentials:developer"]);
    assert_eq!(paths[0].steps[0].fingerprints.len(), 1);

    // Critical also qualifies.
    let critical = fail(
        "coding_agents.lethal_trifecta",
        Severity::Critical,
        "codex",
        None,
    );
    let report = code_make_report(vec![critical]);
    assert_eq!(
        ids(&build(&report, &Context::default(), Lang::En)),
        ["content_to_credentials:developer"]
    );
}

#[test]
fn content_to_credentials_ignores_low_severity_and_inactive_findings() {
    let medium = fail(
        "coding_agents.lethal_trifecta",
        Severity::Medium,
        "claude_code",
        None,
    );
    assert!(
        build(
            &code_make_report(vec![medium]),
            &Context::default(),
            Lang::En
        )
        .is_empty()
    );

    for finding in [
        builder("coding_agents.lethal_trifecta", Severity::High, "a", None).pass(),
        builder("coding_agents.lethal_trifecta", Severity::High, "b", None).skipped("unreadable"),
    ] {
        assert!(
            build(
                &code_make_report(vec![finding]),
                &Context::default(),
                Lang::En
            )
            .is_empty()
        );
    }
    let fail_finding = fail("coding_agents.lethal_trifecta", Severity::High, "c", None);
    let mut report = code_make_report(vec![fail_finding.clone()]);
    suppressed(&mut report, &fail_finding);
    assert!(build(&report, &Context::default(), Lang::En).is_empty());
}

#[test]
fn repo_open_to_machine_accepts_network_or_download_run() {
    for rule in [
        "ai_leak.repo_open_network",
        "ai_leak.repo_open_download_run",
    ] {
        let report = code_make_report(vec![fail(rule, Severity::High, "task", None)]);
        let paths = build(&report, &Context::default(), Lang::En);
        assert_eq!(ids(&paths), ["repo_open_to_machine:developer"], "{rule}");
        assert_eq!(paths[0].score, 42);
        assert_eq!(
            paths[0]
                .steps
                .iter()
                .map(|s| s.technique.as_str())
                .collect::<Vec<_>>(),
            ["T1204.002", "T1059"]
        );
    }
    let network = fail("ai_leak.repo_open_network", Severity::Medium, "one", None);
    let download = fail(
        "ai_leak.repo_open_download_run",
        Severity::High,
        "two",
        None,
    );
    let report = code_make_report(vec![network.clone(), download.clone()]);
    let paths = build(&report, &Context::default(), Lang::En);
    assert_eq!(ids(&paths), ["repo_open_to_machine:developer"]);
    assert_eq!(paths[0].steps[0].fingerprints.len(), 2);

    let info = fail("ai_leak.repo_open_command", Severity::Info, "three", None);
    assert!(build(&code_make_report(vec![info]), &Context::default(), Lang::En).is_empty());

    for finding in [
        builder("ai_leak.repo_open_network", Severity::Medium, "x", None).pass(),
        builder("ai_leak.repo_open_network", Severity::Medium, "y", None).skipped("unreadable"),
    ] {
        assert!(
            build(
                &code_make_report(vec![finding]),
                &Context::default(),
                Lang::En
            )
            .is_empty()
        );
    }
    let mut report = code_make_report(vec![network.clone()]);
    suppressed(&mut report, &network);
    assert!(build(&report, &Context::default(), Lang::En).is_empty());
}

#[test]
fn docker_api_to_root_needs_critical_docker_service_and_a_host() {
    let exposed = fail(
        "network.exposed_services",
        Severity::Critical,
        "tcp 0.0.0.0:2375",
        Some("docker_api"),
    );
    let report = make_report(vec![exposed.clone()], vec![host_target("web-01")]);
    let paths = build(&report, &Context::default(), Lang::En);
    assert_eq!(ids(&paths), ["docker_api_to_root:web-01"]);
    assert_eq!(paths[0].score, 90);
    assert_eq!(
        paths[0]
            .steps
            .iter()
            .map(|s| s.technique.as_str())
            .collect::<Vec<_>>(),
        ["T1133", "T1610", "T1611"]
    );
    assert_eq!(paths[0].steps[0].fingerprints.len(), 1);

    for bad in [
        fail(
            "network.exposed_services",
            Severity::High,
            "tcp 0.0.0.0:2375",
            Some("docker_api"),
        ),
        fail(
            "network.exposed_services",
            Severity::Critical,
            "tcp 0.0.0.0:5432",
            Some("postgres"),
        ),
        fail(
            "network.exposed_services",
            Severity::Critical,
            "tcp 0.0.0.0:2375",
            None,
        ),
    ] {
        let report = make_report(vec![bad], vec![host_target("web-01")]);
        assert!(build(&report, &Context::default(), Lang::En).is_empty());
    }

    for finding in [
        builder(
            "network.exposed_services",
            Severity::Critical,
            "x",
            Some("docker_api"),
        )
        .pass(),
        builder(
            "network.exposed_services",
            Severity::Critical,
            "y",
            Some("docker_api"),
        )
        .skipped("no /proc/net/tcp"),
    ] {
        let report = make_report(vec![finding], vec![host_target("web-01")]);
        assert!(build(&report, &Context::default(), Lang::En).is_empty());
    }
    let mut report = make_report(vec![exposed.clone()], vec![host_target("web-01")]);
    suppressed(&mut report, &exposed);
    assert!(build(&report, &Context::default(), Lang::En).is_empty());
}

fn docker_api(key: &str) -> Finding {
    fail(
        "network.exposed_services",
        Severity::Critical,
        key,
        Some("docker_api"),
    )
}

fn postgres_login() -> Finding {
    fail(
        "config.default_credentials",
        Severity::High,
        "example",
        Some("postgres"),
    )
}

fn postgres_port() -> Finding {
    fail(
        "network.exposed_services",
        Severity::High,
        "port",
        Some("postgres"),
    )
}

#[test]
fn two_hosts_give_two_paths() {
    let host = |name: &str, key: &str| {
        make_report(
            vec![docker_api(key), postgres_port()],
            vec![host_target(name)],
        )
    };
    let reports = [
        code_make_report(vec![postgres_login()]),
        host("web-01", "tcp 0.0.0.0:2375"),
        host("web-02", "tcp 10.0.0.2:2375"),
    ];
    let paths = paths::build(&reports, &Context::default(), Lang::En);
    assert_eq!(
        ids(&paths),
        [
            "docker_api_to_root:web-01",
            "docker_api_to_root:web-02",
            "db_password_to_data:postgres:web-01",
            "db_password_to_data:postgres:web-02",
        ]
    );
    for (path, report) in paths.iter().zip(&reports[1..]) {
        assert_eq!(
            path.steps[0].fingerprints,
            [report.findings[0].fingerprint.clone()],
            "only the Finding of that Host"
        );
        assert!(path.assumptions.is_empty());
        assert_eq!(path.confidence, Confidence::High);
    }
}

#[test]
fn a_clean_host_gets_no_path_from_another_host() {
    let reports = [
        code_make_report(vec![postgres_login()]),
        make_report(
            vec![docker_api("tcp 0.0.0.0:2375"), postgres_port()],
            vec![host_target("web-01")],
        ),
        make_report(vec![], vec![host_target("web-02")]),
    ];
    let paths = paths::build(&reports, &Context::default(), Lang::En);
    assert_eq!(
        ids(&paths),
        [
            "docker_api_to_root:web-01",
            "db_password_to_data:postgres:web-01"
        ]
    );
}

/// A saved merged Report does not say which Host a Finding belongs to: every
/// Host is possible, with an Assumption and one confidence level down.
#[test]
fn a_report_with_two_hosts_needs_an_assumption() {
    let merged = make_report(
        vec![docker_api("tcp 0.0.0.0:2375")],
        vec![host_target("web-01"), host_target("web-02")],
    );
    let paths = build(&merged, &Context::default(), Lang::En);
    assert_eq!(
        ids(&paths),
        ["docker_api_to_root:web-01", "docker_api_to_root:web-02"]
    );
    for path in &paths {
        assert_eq!(path.assumptions, [paths::FINDING_OF_HOST_ASSUMPTION]);
        assert_eq!(path.confidence, Confidence::Medium);
    }

    // The Report of one Host is certain, in any order.
    let single = make_report(
        vec![docker_api("tcp 10.0.0.1:2375")],
        vec![host_target("web-01")],
    );
    for reports in [
        [merged.clone(), single.clone()],
        [single.clone(), merged.clone()],
    ] {
        let paths = paths::build(&reports, &Context::default(), Lang::En);
        assert_eq!(paths[0].id, "docker_api_to_root:web-01");
        assert!(paths[0].assumptions.is_empty());
        assert_eq!(
            paths[0].steps[0].fingerprints,
            [single.findings[0].fingerprint.clone()]
        );
        assert_eq!(paths[1].assumptions, [paths::FINDING_OF_HOST_ASSUMPTION]);
    }
}

/// The Compose variant has no Assumption, so both sides must be in one repo.
#[test]
fn a_password_and_a_compose_port_of_two_repos_are_not_joined() {
    let port = fail(
        "config.compose_db_port_public",
        Severity::Medium,
        "5432:5432",
        Some("postgres"),
    );
    let two = [
        code_make_report(vec![postgres_login()]),
        code_make_report(vec![port.clone()]),
    ];
    assert!(paths::build(&two, &Context::default(), Lang::En).is_empty());
    let one = [code_make_report(vec![postgres_login(), port])];
    assert_eq!(
        ids(&paths::build(&one, &Context::default(), Lang::En)),
        ["db_password_to_data:postgres"]
    );
}

/// The real flow: `context::apply` runs on the Code Report alone, and the Host
/// Report comes from another scan.
#[test]
fn runs_this_repo_is_recorded_when_code_and_host_are_scanned_apart() {
    for (name, value, want) in [
        ("runs_this_repo_true.toml", true, 1),
        ("runs_this_repo_false.toml", false, 0),
    ] {
        let ctx = context_from(&fixture(name));
        let mut code = code_make_report(vec![postgres_login()]);
        context::apply(&mut code, ctx);
        assert!(code.applied_context.is_empty(), "no Host is known here");
        let host = make_report(vec![postgres_port()], vec![host_target("web-01")]);
        let mut reports = [code, host];
        assert_eq!(paths::build(&reports, &ctx, Lang::En).len(), want);
        let line = context::applied_runs_this_repo("web-01", value);
        assert_eq!(paths::applied(&reports, &ctx), std::slice::from_ref(&line));
        // A saved Report that records it already does not get it twice.
        reports[1].applied_context.push(line);
        assert!(paths::applied(&reports, &ctx).is_empty());
    }
    let ctx = context_from(&fixture("runs_this_repo_other_host.toml"));
    let host = make_report(vec![], vec![host_target("web-01")]);
    assert!(paths::applied(&[host], &ctx).is_empty());
}

/// Two passwords with one Fingerprint, one of them suppressed in the file: the
/// other one is still an active Finding.
#[test]
fn a_suppressed_finding_does_not_hide_an_active_one_with_its_fingerprint() {
    let compose = "\
services:
  db:
    ports:
      - \"27017:27017\"
      - \"5432:5432\"
    environment:
      # zwei-ignore: config.default_credentials local only
      - POSTGRES_PASSWORD=example # FAKE
      - MONGO_INITDB_ROOT_PASSWORD=example # FAKE
";
    let report = zwei_code::scan_files(
        [("docker-compose.yml".to_string(), compose.to_string())],
        codebase_target(),
        None,
        &zwei_code::ScanOpts::default(),
        &mut |_| {},
    )
    .expect("scan");
    let active: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "config.default_credentials")
        .collect();
    assert_eq!(active.len(), 1);
    assert_eq!(report.suppressed.len(), 1);
    assert_eq!(report.suppressed[0].fingerprint, active[0].fingerprint);

    assert_eq!(
        ids(&build(&report, &Context::default(), Lang::En)),
        ["db_password_to_data:mongodb"]
    );
    let port = "the service port is reachable from the network";
    let question = paths::questions(&report, Lang::En)
        .into_iter()
        .find(|q| q.assumption == port)
        .expect("question");
    assert_eq!(question.count, 1);
}

#[test]
fn contributor_to_ci_secrets_accepts_high_workflow_findings() {
    for rule in [
        "supply_chain.workflow_untrusted_checkout",
        "supply_chain.workflow_script_injection",
    ] {
        let report = code_make_report(vec![fail(rule, Severity::High, "workflow", None)]);
        let paths = build(&report, &Context::default(), Lang::En);
        assert_eq!(ids(&paths), ["contributor_to_ci_secrets:ci"], "{rule}");
        assert_eq!(paths[0].score, 56);
        assert_eq!(
            paths[0]
                .steps
                .iter()
                .map(|s| s.technique.as_str())
                .collect::<Vec<_>>(),
            ["T1677", "T1552"]
        );
    }
    let medium = fail(
        "supply_chain.workflow_script_injection",
        Severity::Medium,
        "pull_request",
        None,
    );
    assert!(
        build(
            &code_make_report(vec![medium]),
            &Context::default(),
            Lang::En
        )
        .is_empty()
    );

    for finding in [
        builder(
            "supply_chain.workflow_untrusted_checkout",
            Severity::High,
            "a",
            None,
        )
        .pass(),
        builder(
            "supply_chain.workflow_untrusted_checkout",
            Severity::High,
            "b",
            None,
        )
        .skipped("unreadable"),
    ] {
        assert!(
            build(
                &code_make_report(vec![finding]),
                &Context::default(),
                Lang::En
            )
            .is_empty()
        );
    }
    let finding = fail(
        "supply_chain.workflow_untrusted_checkout",
        Severity::High,
        "c",
        None,
    );
    let mut report = code_make_report(vec![finding.clone()]);
    suppressed(&mut report, &finding);
    assert!(build(&report, &Context::default(), Lang::En).is_empty());
}

#[test]
fn findings_in_another_order_give_the_same_result() {
    let findings = vec![
        fail(
            "secrets.github_pat",
            Severity::Critical,
            "github-key-1",
            None,
        ),
        fail(
            "secrets.aws_access_token",
            Severity::Critical,
            "aws-key-1",
            None,
        ),
        fail(
            "config.default_credentials",
            Severity::High,
            "example",
            Some("postgres"),
        ),
        fail(
            "config.compose_db_port_public",
            Severity::Medium,
            "5432:5432",
            Some("postgres"),
        ),
        fail(
            "coding_agents.lethal_trifecta",
            Severity::High,
            "claude_code",
            None,
        ),
        fail(
            "ai_leak.repo_open_download_run",
            Severity::High,
            "task",
            None,
        ),
        fail(
            "supply_chain.workflow_untrusted_checkout",
            Severity::High,
            "workflow",
            None,
        ),
    ];
    let targets = vec![codebase_target()];
    let first = build(
        &make_report(findings.clone(), targets.clone()),
        &Context::default(),
        Lang::En,
    );
    let mut reversed = findings;
    reversed.reverse();
    let second = build(
        &make_report(reversed, targets),
        &Context::default(),
        Lang::En,
    );
    assert_eq!(first, second);
    assert_eq!(first.len(), 6);
}

#[test]
fn paths_sort_by_score_then_confidence_then_id() {
    let low_secret = builder(
        "secrets.aws_access_token",
        Severity::Critical,
        "aws-key-1",
        None,
    )
    .confidence(Confidence::Medium)
    .fail();
    let high_secret = builder("secrets.gcp_api_key", Severity::Critical, "gcp-key-1", None)
        .confidence(Confidence::High)
        .fail();
    let report = make_report(
        vec![
            fail(
                "network.exposed_services",
                Severity::Critical,
                "tcp 0.0.0.0:2375",
                Some("docker_api"),
            ),
            low_secret,
            high_secret,
            fail(
                "config.default_credentials",
                Severity::High,
                "example",
                Some("postgres"),
            ),
            fail(
                "config.compose_db_port_public",
                Severity::Medium,
                "5432:5432",
                Some("postgres"),
            ),
        ],
        vec![codebase_target(), host_target("web-01")],
    );
    let paths = build(&report, &Context::default(), Lang::En);
    assert_eq!(
        ids(&paths),
        [
            "docker_api_to_root:web-01",
            "secret_to_provider:gcp",
            "secret_to_provider:aws",
            "db_password_to_data:postgres",
        ]
    );
    for pair in paths.windows(2) {
        let (a, b) = (&pair[0], &pair[1]);
        assert!(
            a.score > b.score
                || (a.score == b.score && a.confidence > b.confidence)
                || (a.score == b.score && a.confidence == b.confidence && a.id < b.id),
            "{} vs {}",
            a.id,
            b.id
        );
    }
}

#[test]
fn rules_file_has_bilingual_texts_and_valid_numbers() {
    let rules = paths::load_rules(paths::RULES_TOML).expect("attack-paths.toml parses");
    assert!(!rules.is_empty());
    let kinds: BTreeSet<_> = rules.iter().map(|r| r.kind.as_str()).collect();
    for kind in [
        "secret_to_provider",
        "db_password_to_data",
        "content_to_credentials",
        "repo_open_to_machine",
        "docker_api_to_root",
        "contributor_to_ci_secrets",
    ] {
        assert!(kinds.contains(kind), "missing kind {kind}");
    }
    for rule in &rules {
        assert!(
            (1..=10).contains(&rule.impact) && (1..=10).contains(&rule.ease),
            "{:?}",
            rule.kind
        );
        for (name, text) in [
            ("title", &rule.title),
            ("attacker", &rule.attacker),
            ("missing_control", &rule.missing_control),
            ("impact_text", &rule.impact_text),
            ("break_here", &rule.break_here),
        ] {
            assert!(!text.en.trim().is_empty(), "{name} en");
            assert!(!text.id.trim().is_empty(), "{name} id");
            assert_ne!(text.en, text.id, "{name} en and id differ");
        }
        assert!(!rule.steps.is_empty());
        for step in &rule.steps {
            assert!(!step.technique.trim().is_empty());
            assert!(!step.gains.trim().is_empty());
            assert!(!step.text.en.trim().is_empty());
            assert!(!step.text.id.trim().is_empty());
            assert_ne!(step.text.en, step.text.id);
        }
    }
}

#[test]
fn every_referenced_rule_id_is_a_real_rule() {
    let mut known: BTreeSet<String> = zwei_code::rules::embedded_rules()
        .expect("embedded rules")
        .into_iter()
        .map(|r| r.id)
        .collect();
    known.extend(
        zwei_code::workflows::WORKFLOW_RULE_IDS
            .iter()
            .map(|id| (*id).to_string()),
    );
    known.extend(
        zwei_code::open_commands::OPEN_COMMAND_RULE_IDS
            .iter()
            .map(|id| (*id).to_string()),
    );
    // The Coding Agents crate is not built on Windows.
    #[cfg(unix)]
    known.extend(
        zwei_coding_agent::all_rules()
            .into_iter()
            .map(|r| r.id.to_string()),
    );
    let host_rules_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../zwei-host/src/rules");
    for id in paths::referenced_rule_ids() {
        if id.starts_with("network.") || id.starts_with("firewall.") {
            let file = if id.starts_with("network.") {
                "network.rs"
            } else {
                "firewall.rs"
            };
            let source =
                std::fs::read_to_string(host_rules_dir.join(file)).expect("read host rules source");
            assert!(
                source.contains(&format!("id: \"{id}\"")),
                "{id} is not a Host Rule"
            );
        } else if cfg!(unix) || !id.starts_with("coding_agents.") {
            assert!(known.contains(&id), "{id} is not a real Rule");
        }
    }
    let refs: BTreeSet<_> = paths::referenced_rule_ids().into_iter().collect();
    for expected in [
        "secrets.github_pat",
        "secrets.gitlab_pat",
        "secrets.aws_access_token",
        "secrets.gcp_api_key",
        "secrets.cloudflare_api_key",
        "secrets.azure_ad_client_secret",
        "secrets.digitalocean_pat",
        "secrets.flyio_access_token",
        "secrets.stripe_access_token",
        "secrets.square_access_token",
        "secrets.openai_api_key",
        "secrets.anthropic_api_key",
        "secrets.cohere_api_token",
        "secrets.huggingface_access_token",
        "secrets.perplexity_api_key",
        "secrets.openrouter_api_key",
        "secrets.opencode_api_key",
        "secrets.database_url_password",
        "config.default_credentials",
        "config.compose_auth_disabled",
        "config.compose_db_port_public",
        "network.exposed_services",
        "firewall.docker_bypass",
        "coding_agents.lethal_trifecta",
        "ai_leak.instruction_hidden_unicode",
        "ai_leak.instruction_injection_phrase",
        "ai_leak.repo_open_network",
        "ai_leak.repo_open_download_run",
        "supply_chain.workflow_untrusted_checkout",
        "supply_chain.workflow_script_injection",
    ] {
        assert!(refs.contains(expected), "missing reference to {expected}");
    }
}

/// Every Secrets Rule of a provider in the table is used, also a new one.
#[test]
fn every_secret_rule_of_a_provider_opens_its_account() {
    let of = |id: &str| {
        let name = id.strip_prefix("secrets.")?;
        [
            "aws",
            "gcp",
            "cloudflare",
            "azure",
            "digitalocean",
            "flyio",
            "github",
            "gitlab",
            "stripe",
            "square",
            "openai",
            "anthropic",
            "cohere",
            "huggingface",
            "perplexity",
            "openrouter",
            "opencode",
        ]
        .into_iter()
        .find(|provider| name.starts_with(&format!("{provider}_")))
    };
    let mut checked = 0;
    for rule in zwei_code::rules::embedded_rules().expect("embedded rules") {
        let Some(provider) = of(&rule.id) else {
            continue;
        };
        let report = code_make_report(vec![fail(&rule.id, Severity::Critical, "key", None)]);
        assert_eq!(
            ids(&build(&report, &Context::default(), Lang::En)),
            [format!("secret_to_provider:{provider}")],
            "{}",
            rule.id
        );
        checked += 1;
    }
    assert!(checked >= 28, "only {checked} Rules");
}

fn rule_for<'a>(rules: &'a [PathRule], kind: Kind, asset: Option<&str>) -> &'a PathRule {
    rules
        .iter()
        .find(|r| r.kind == kind && (asset.is_none() || r.asset.as_deref() == asset))
        .expect("path rule")
}

fn positive_findings(kind: Kind) -> (Vec<Finding>, Vec<Target>) {
    match kind {
        Kind::SecretToProvider => (
            vec![fail(
                "secrets.github_pat",
                Severity::Critical,
                "github-key-1",
                None,
            )],
            vec![codebase_target()],
        ),
        Kind::DbPasswordToData => (
            vec![
                fail(
                    "config.default_credentials",
                    Severity::High,
                    "example",
                    Some("postgres"),
                ),
                fail(
                    "config.compose_db_port_public",
                    Severity::Medium,
                    "5432:5432",
                    Some("postgres"),
                ),
            ],
            vec![codebase_target()],
        ),
        Kind::ContentToCredentials => (
            vec![fail(
                "coding_agents.lethal_trifecta",
                Severity::High,
                "claude_code",
                None,
            )],
            vec![codebase_target()],
        ),
        Kind::RepoOpenToMachine => (
            vec![fail(
                "ai_leak.repo_open_download_run",
                Severity::High,
                "task",
                None,
            )],
            vec![codebase_target()],
        ),
        Kind::DockerApiToRoot => (
            vec![fail(
                "network.exposed_services",
                Severity::Critical,
                "tcp 0.0.0.0:2375",
                Some("docker_api"),
            )],
            vec![host_target("web-01")],
        ),
        Kind::ContributorToCiSecrets => (
            vec![fail(
                "supply_chain.workflow_untrusted_checkout",
                Severity::High,
                "workflow",
                None,
            )],
            vec![codebase_target()],
        ),
    }
}

#[test]
fn every_kind_has_texts_in_english_and_indonesian() {
    let rules = paths::rules();
    for kind in [
        Kind::SecretToProvider,
        Kind::DbPasswordToData,
        Kind::ContentToCredentials,
        Kind::RepoOpenToMachine,
        Kind::DockerApiToRoot,
        Kind::ContributorToCiSecrets,
    ] {
        let (findings, targets) = positive_findings(kind);
        let report = make_report(findings, targets);
        let en = build(&report, &Context::default(), Lang::En);
        let id = build(&report, &Context::default(), Lang::Id);
        assert_eq!(en.len(), 1, "{kind:?}");
        assert_eq!(id.len(), 1, "{kind:?}");
        let asset = if kind == Kind::SecretToProvider {
            Some("github")
        } else {
            None
        };
        let rule = rule_for(rules, kind, asset);
        for (lang, path) in [(Lang::En, &en[0]), (Lang::Id, &id[0])] {
            assert_eq!(path.title, rule.title.get(lang));
            assert_eq!(path.attacker, rule.attacker.get(lang));
            assert_eq!(path.missing_control, rule.missing_control.get(lang));
            assert_eq!(path.impact, rule.impact_text.get(lang));
            assert_eq!(path.break_here, rule.break_here.get(lang));
            for (step, spec) in path.steps.iter().zip(&rule.steps) {
                assert_eq!(step.technique, spec.technique);
                assert_eq!(step.gains, spec.gains);
                assert_eq!(step.text, spec.text.get(lang));
            }
        }
        assert_ne!(en[0].title, id[0].title, "{kind:?}");
        assert_ne!(en[0].impact, id[0].impact, "{kind:?}");
    }
}

#[test]
fn no_secret_value_appears_in_any_path_field() {
    let env = fixture("secrets.env");
    let values: Vec<&str> = env
        .lines()
        .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
        .filter_map(|line| line.split_once('=').map(|(_, value)| value))
        .collect();
    assert!(values.len() >= 3, "fixture parse: {values:?}");

    let github_secret = values[0];
    let database_password = values[2];
    let mut github = fail(
        "secrets.github_pat",
        Severity::Critical,
        github_secret,
        None,
    );
    github.title = format!("Hardcoded token {github_secret}");
    github.description = format!("The value {github_secret} leaked");
    github.evidence = vec![format!("token={github_secret}")];
    let mut db_finding = fail(
        "config.default_credentials",
        Severity::High,
        database_password,
        Some("postgres"),
    );
    db_finding.evidence = vec![format!("POSTGRES_PASSWORD={database_password}")];
    let port = fail(
        "config.compose_db_port_public",
        Severity::Medium,
        "5432:5432",
        Some("postgres"),
    );
    let report = code_make_report(vec![github, db_finding, port]);
    let paths = build(&report, &Context::default(), Lang::En);
    assert_eq!(paths.len(), 2);
    let json = serde_json::to_string(&paths).expect("serialize paths");
    for value in values {
        assert!(
            !json.contains(value),
            "secret value {value:?} leaked into paths: {json}"
        );
    }
}

#[test]
fn fixture_report_builds_paths_without_copying_its_secrets() {
    let mut report: Report =
        serde_json::from_str(&fixture("report_fake_secrets.json")).expect("parse report fixture");
    let ctx = Context::default();
    let paths = build(&report, &ctx, Lang::En);
    report.attack_paths = paths.clone();
    let ids = ids(&paths);
    assert!(ids.contains(&"secret_to_provider:github"));
    assert!(ids.contains(&"db_password_to_data:postgres:web-01"));
    let env = fixture("secrets.env");
    let values: Vec<&str> = env
        .lines()
        .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
        .filter_map(|line| line.split_once('=').map(|(_, value)| value))
        .collect();
    let json = serde_json::to_string(&paths).expect("serialize paths");
    for secret in [values[0], values[2]] {
        assert!(!json.contains(secret), "{secret} leaked");
    }
    let questions = paths::questions(&report, Lang::En);
    let assumptions: BTreeSet<_> = questions.iter().map(|q| q.assumption.as_str()).collect();
    assert_eq!(
        assumptions,
        BTreeSet::from([
            "no cloud firewall",
            "repo is public",
            "the service port is reachable from the network",
            "this repo runs on this host",
        ])
    );
    assert!(questions.iter().all(|q| q.count == 1));
}

#[test]
fn bundle_findings_build_no_secret_in_repo_path() {
    const BUNDLE_SOURCE: &str = include_str!("../../zwei-web/src/checks/bundle.rs");
    assert!(
        BUNDLE_SOURCE.contains("id: \"bundle.secrets\""),
        "the bundle Rule is not implemented"
    );
    let report: Report =
        serde_json::from_str(&fixture("report_bundle.json")).expect("parse report fixture");
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.rule_id.starts_with("bundle."))
    );
    let paths = build(&report, &Context::default(), Lang::En);
    assert!(paths.is_empty(), "{:?}", ids(&paths));
    assert!(
        !paths
            .iter()
            .any(|p| p.title.to_ascii_lowercase().contains("secret in repo"))
    );
}

fn invented_path(id: &str, assumptions: &[&str]) -> AttackPath {
    AttackPath {
        id: id.into(),
        entry: Exposure::Internet,
        target_asset: "asset".into(),
        title: "title".into(),
        attacker: "attacker".into(),
        missing_control: "control".into(),
        impact: "impact".into(),
        steps: vec![],
        score: 1,
        confidence: Confidence::High,
        break_here: "break".into(),
        assumptions: assumptions.iter().map(|a| (*a).to_string()).collect(),
        needs_manual_pentest: false,
    }
}

#[test]
fn questions_list_each_assumption_once_with_dependents_and_setting() {
    let with_repo =
        builder("secrets.github_pat", Severity::Critical, "one", None).assume("repo is public");
    let f1 = with_repo.fail();
    let with_repo_two = builder("secrets.github_pat", Severity::Critical, "two", None)
        .assume("repo is public")
        .assume("no cloud firewall");
    let f2 = with_repo_two.fail();
    let pass = builder("secrets.github_pat", Severity::Critical, "three", None)
        .assume("repo is public")
        .pass();
    let f4 = builder("secrets.aws_access_token", Severity::Critical, "four", None)
        .assume("no cloud firewall")
        .fail();

    let mut report = code_make_report(vec![f1, f2, pass, f4]);
    report.attack_paths = vec![
        invented_path("p1", &["this repo runs on this host"]),
        invented_path("p2", &["this repo runs on this host", "repo is public"]),
    ];
    let en = paths::questions(&report, Lang::En);
    assert_eq!(
        en.iter()
            .map(|q| (q.assumption.as_str(), q.count, q.setting))
            .collect::<Vec<_>>(),
        [
            ("repo is public", 3, Some("repo_visibility")),
            ("no cloud firewall", 2, None),
            ("this repo runs on this host", 2, Some("runs_this_repo")),
        ]
    );
    for q in &en {
        assert!(!q.text.trim().is_empty());
    }
    let id = paths::questions(&report, Lang::Id);
    let en_repo = en
        .iter()
        .find(|q| q.assumption == "repo is public")
        .unwrap();
    let id_repo = id
        .iter()
        .find(|q| q.assumption == "repo is public")
        .unwrap();
    assert_ne!(en_repo.text, id_repo.text);
    let en_host = en
        .iter()
        .find(|q| q.assumption == RUNS_THIS_REPO_ASSUMPTION)
        .unwrap();
    let id_host = id
        .iter()
        .find(|q| q.assumption == RUNS_THIS_REPO_ASSUMPTION)
        .unwrap();
    assert_ne!(en_host.text, id_host.text);
}

#[test]
fn questions_include_assumptions_from_built_paths() {
    let report = make_report(
        vec![
            fail(
                "config.default_credentials",
                Severity::High,
                "example",
                Some("postgres"),
            ),
            builder(
                "network.exposed_services",
                Severity::High,
                "port",
                Some("postgres"),
            )
            .assume("no cloud firewall")
            .fail(),
        ],
        vec![codebase_target(), host_target("web-01")],
    );
    let ctx = Context::default();
    let mut report = report;
    report.attack_paths = build(&report, &ctx, Lang::En);
    assert_eq!(
        ids(&report.attack_paths),
        ["db_password_to_data:postgres:web-01"]
    );
    let questions = paths::questions(&report, Lang::En);
    assert_eq!(
        questions
            .iter()
            .map(|q| (q.assumption.as_str(), q.count, q.setting))
            .collect::<Vec<_>>(),
        [
            ("no cloud firewall", 1, None),
            ("this repo runs on this host", 1, Some("runs_this_repo")),
        ]
    );
}
