//! Acceptance tests for A07: `[context]` from `zwei.toml` is shared by the
//! CLI and the web build.
//!
//! Parsing takes bytes and enforces the 64 KiB read limit and UTF-8 check.
//! `apply` corrects only Findings that carry the relevant Assumption and
//! records every correction in `Report.applied_context`.

use zwei_code::context::{
    self, APPLIED_CRYPTO_LONG, APPLIED_PRIVATE, Context, ContextError, CryptoLifetime, MAX_BYTES,
    REPO_IS_PUBLIC, RUNS_THIS_REPO_ASSUMPTION,
};
use zwei_core::{
    Area, Category, Confidence, Exposure, Finding, Location, REPORT_VERSION, Report, Severity,
    Target,
};

const PRIVATE: &str = "[context]\nrepo_visibility = \"private\"\n";
const LONG: &str = "[context]\ncrypto_lifetime = \"long\"\n";
const BOTH: &str = "[context]\nrepo_visibility = \"private\"\ncrypto_lifetime = \"long\"\n";

fn parse(text: &str) -> Result<Context, ContextError> {
    context::parse(text.as_bytes())
}

fn finding(
    rule_id: &str,
    severity: Severity,
    exposure: Exposure,
    confidence: Confidence,
    assumption: Option<&str>,
) -> Finding {
    let mut builder = Finding::new(
        rule_id,
        Area::Code,
        Category::Secrets,
        severity,
        exposure,
        "title",
    )
    .fix("fix it")
    .place(Location {
        file: "src/app.ts".into(),
        line: 1,
        column: 1,
        snippet: vec!["x".into()],
    });
    if let Some(assumption) = assumption {
        builder = builder.assume(assumption);
    }
    builder.confidence(confidence).fail()
}

fn report(findings: Vec<Finding>) -> Report {
    Report {
        version: REPORT_VERSION,
        zwei_version: "test".into(),
        targets: vec![Target::Codebase {
            path: ".".into(),
            git_commit: None,
            files_scanned: 1,
            coverage: zwei_core::Coverage::default(),
        }],
        started_at: 0,
        finished_at: 0,
        findings,
        attack_paths: vec![],
        baseline_hidden: None,
        applied_context: vec![],
        suppressed: vec![],
    }
}

#[test]
fn parse_reads_visibility_and_crypto_lifetime() {
    assert_eq!(parse("").unwrap(), Context::default());
    assert!(parse("").unwrap().is_none());
    assert_eq!(
        parse("[context]\nrepo_visibility = \"public\"\n").unwrap(),
        Context::default()
    );
    assert_eq!(parse(PRIVATE).unwrap(), Context::private());
    assert!(!parse(PRIVATE).unwrap().is_none());
    assert_eq!(
        parse("[context]\ncrypto_lifetime = \"short\"\n").unwrap(),
        Context::default()
    );
    assert_eq!(parse(LONG).unwrap(), Context::crypto_long());
    assert!(!parse(LONG).unwrap().is_none());
    assert_eq!(
        context::parse(BOTH.as_bytes()).unwrap(),
        Context::parse(BOTH.as_bytes()).unwrap()
    );
}

#[test]
fn parse_ignores_other_sections_and_keys() {
    assert_eq!(
        parse("[scope]\ncontact = \"security@EXAMPLE.invalid\"\n").unwrap(),
        Context::default()
    );
    assert_eq!(
        parse("[context]\nunknown = \"value\"\nrepo_visibility = \"private\"\n").unwrap(),
        Context::private()
    );
    assert_eq!(
        parse("[scope]\nrepo_visibility = \"secret\"\n").unwrap(),
        Context::default(),
        "repo_visibility outside [context] is ignored"
    );
    assert_eq!(CryptoLifetime::default(), CryptoLifetime::Short);
}

#[test]
fn parse_rejects_invalid_values_and_non_strings() {
    for (text, value) in [
        (
            "[context]\nrepo_visibility = \"secret\"\n",
            "invalid repo_visibility `secret`",
        ),
        (
            "[context]\ncrypto_lifetime = \"forever\"\n",
            "invalid crypto_lifetime `forever`",
        ),
        (
            "[context]\nrepo_visibility = 3\n",
            "invalid repo_visibility `(not a string)`",
        ),
        (
            "[context]\ncrypto_lifetime = 3\n",
            "invalid crypto_lifetime `(not a string)`",
        ),
    ] {
        let err = parse(text).unwrap_err();
        let message = err.to_string();
        assert!(message.contains(value), "{message}");
        assert!(message.starts_with("zwei.toml:"), "{message}");
        match err {
            ContextError::InvalidVisibility(v) | ContextError::InvalidLifetime(v) => {
                assert!(value.contains(&v), "{value} vs {v}");
            }
            other => panic!("unexpected error {other:?}"),
        }
    }
}

#[test]
fn parse_rejects_broken_toml_and_non_utf8() {
    let err = context::parse(b"[context\nrepo_visibility = \"private\"\n").unwrap_err();
    assert!(matches!(err, ContextError::Parse(_)));
    assert!(err.to_string().contains("invalid TOML"), "{err}");

    let err = context::parse(b"[context]\n# \xff\n").unwrap_err();
    assert!(matches!(err, ContextError::NotUtf8));
    assert_eq!(err.to_string(), "zwei.toml: not UTF-8");
}

#[test]
fn parse_accepts_64_kib_and_refuses_one_byte_more() {
    assert_eq!(MAX_BYTES, 64 * 1024);
    let prefix = b"[context]\nrepo_visibility = \"private\"\n#";
    let mut exact = prefix.to_vec();
    exact.resize(MAX_BYTES as usize, b'x');
    assert_eq!(exact.len() as u64, MAX_BYTES);
    assert_eq!(context::parse(&exact).unwrap(), Context::private());

    let mut over = exact.clone();
    over.push(b'x');
    assert_eq!(over.len() as u64, MAX_BYTES + 1);
    let err = context::parse(&over).unwrap_err();
    assert!(matches!(err, ContextError::TooLarge));
    assert_eq!(
        err.to_string(),
        "zwei.toml refused: file is larger than the read limit"
    );
}

#[test]
fn private_moves_public_repo_findings_to_repo_and_caps_confidence() {
    for (before, after) in [
        (Confidence::Low, Confidence::Medium),
        (Confidence::Medium, Confidence::High),
        (Confidence::High, Confidence::High),
    ] {
        let mut report = report(vec![
            finding(
                "secrets.github_pat",
                Severity::Critical,
                Exposure::Internet,
                before,
                Some(REPO_IS_PUBLIC),
            ),
            finding(
                "secrets.aws_access_token",
                Severity::Critical,
                Exposure::Internet,
                before,
                Some(REPO_IS_PUBLIC),
            ),
        ]);
        context::apply(&mut report, Context::private());
        for f in &report.findings {
            assert_eq!(f.exposure, Exposure::Repo);
            assert!(!f.assumptions.iter().any(|a| a == REPO_IS_PUBLIC));
            assert_eq!(f.confidence, after, "{before:?}");
        }
        assert_eq!(report.applied_context, [APPLIED_PRIVATE.to_string()]);
    }
}

#[test]
fn private_leaves_a_folder_assumption_unchanged() {
    let original = finding(
        "ai_leak.web_env_file",
        Severity::Medium,
        Exposure::Internet,
        Confidence::Medium,
        Some("folder is served by the web server"),
    );
    let mut report = report(vec![original.clone()]);
    context::apply(&mut report, Context::private());
    assert_eq!(report.findings[0], original);
    assert_eq!(report.applied_context, [APPLIED_PRIVATE.to_string()]);
}

#[test]
fn long_lifetime_raises_only_crypto_pq_one_level() {
    let mut report = report(vec![
        finding(
            "crypto.pq_tls_groups_without_hybrid",
            Severity::Low,
            Exposure::Network,
            Confidence::High,
            None,
        ),
        finding(
            "crypto.pq_classical_keygen",
            Severity::Info,
            Exposure::Network,
            Confidence::High,
            None,
        ),
        finding(
            "secrets.aws_access_token",
            Severity::Low,
            Exposure::Internet,
            Confidence::High,
            None,
        ),
    ]);
    context::apply(&mut report, Context::crypto_long());
    assert_eq!(report.findings[0].severity, Severity::Medium);
    assert_eq!(report.findings[0].exposure, Exposure::Network);
    assert_eq!(report.findings[1].severity, Severity::Low);
    assert_eq!(report.findings[2].severity, Severity::Low);
    assert_eq!(report.applied_context, [APPLIED_CRYPTO_LONG.to_string()]);
}

#[test]
fn both_values_apply_and_are_recorded_in_order() {
    let mut report = report(vec![
        finding(
            "secrets.github_pat",
            Severity::Critical,
            Exposure::Internet,
            Confidence::Medium,
            Some(REPO_IS_PUBLIC),
        ),
        finding(
            "crypto.pq_tls_groups_without_hybrid",
            Severity::Low,
            Exposure::Network,
            Confidence::High,
            None,
        ),
    ]);
    context::apply(&mut report, parse(BOTH).unwrap());
    assert_eq!(report.findings[0].exposure, Exposure::Repo);
    assert_eq!(report.findings[0].confidence, Confidence::High);
    assert_eq!(report.findings[1].severity, Severity::Medium);
    assert_eq!(
        report.applied_context,
        [APPLIED_PRIVATE.to_string(), APPLIED_CRYPTO_LONG.to_string()]
    );
}

#[test]
fn default_context_changes_nothing() {
    let original = finding(
        "secrets.github_pat",
        Severity::Critical,
        Exposure::Internet,
        Confidence::Medium,
        Some(REPO_IS_PUBLIC),
    );
    let mut report = report(vec![original.clone()]);
    context::apply(&mut report, Context::default());
    assert_eq!(report.findings[0], original);
    assert!(report.applied_context.is_empty());
}

#[test]
fn parse_reads_runs_this_repo_per_host_and_ignores_other_host_keys() {
    let text = "[context.host.\"web-01\"]\nruns_this_repo = true\n[context.host.\"web-02\"]\nruns_this_repo = false\n";
    let parsed = parse(text).unwrap();
    assert_eq!(parsed.runs_this_repo("web-01"), Some(true));
    assert_eq!(parsed.runs_this_repo("web-02"), Some(false));
    assert_eq!(parsed.runs_this_repo("web-03"), None);
    assert_eq!(Context::default().runs_this_repo("web-01"), None);
    assert!(!parsed.is_none());

    let other =
        parse("[context.host.\"web-01\"]\ncloud_firewall = true\nunknown = \"ignored\"\n").unwrap();
    assert_eq!(other, Context::default());
    assert!(other.is_none());
    assert_eq!(RUNS_THIS_REPO_ASSUMPTION, "this repo runs on this host");
}

#[test]
fn parse_rejects_non_boolean_runs_this_repo() {
    for text in [
        "[context.host.\"web-01\"]\nruns_this_repo = \"yes\"\n",
        "[context.host.\"web-01\"]\nruns_this_repo = 1\n",
    ] {
        let err = parse(text).unwrap_err();
        let message = err.to_string();
        assert!(message.contains("runs_this_repo"), "{message}");
        assert!(message.contains("web-01"), "{message}");
    }
}

#[test]
fn host_names_in_errors_are_escaped_or_left_out() {
    let message = |text: &str| parse(text).unwrap_err().to_string();
    let hostile = message("[context.host.\"a\\u001b[2J\"]\nruns_this_repo = 1\n");
    assert!(hostile.contains("a\\u{1B}[2J"), "{hostile}");
    for text in [
        "[context]\nrepo_visibility = \"\\u001b[2J\"\n",
        "[context]\ncrypto_lifetime = \"\\u001b[2J\"\n",
    ] {
        let hostile = message(text);
        assert!(hostile.contains("\\u{1B}[2J"), "{hostile}");
        assert!(!hostile.contains('\u{1b}'));
    }

    let name = "h".repeat(context::MAX_HOSTNAME_BYTES + 1);
    let long = message(&format!("[context.host.{name}]\nruns_this_repo = true\n"));
    assert!(long.contains("128") && !long.contains(&name), "{long}");
    let fits = &name[1..];
    let parsed = parse(&format!("[context.host.{fits}]\nruns_this_repo = true\n")).unwrap();
    assert_eq!(parsed.runs_this_repo(fits), Some(true));

    let hosts = |n: usize| -> String {
        (0..n)
            .map(|i| format!("[context.host.h{i}]\nruns_this_repo = true\n"))
            .collect()
    };
    assert_eq!(
        parse(&hosts(context::MAX_HOSTS)).unwrap().hosts().count(),
        16
    );
    assert!(message(&hosts(context::MAX_HOSTS + 1)).contains("more than 16"));
}
