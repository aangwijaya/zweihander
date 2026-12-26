//! Acceptance tests for M7B.2: GitHub Actions workflow Rules.

use std::path::PathBuf;

use zwei_code::rules::{Lang, embedded_rules};
use zwei_code::workflows::{
    ACTION_NOT_PINNED_ID, CHECKOUT_OLDER_ASSUMPTION, SCRIPT_INJECTION_ID, UNTRUSTED_CHECKOUT_ID,
    WORKFLOW_RULE_IDS, check_workflows,
};
use zwei_code::{ScanOpts, scan_files};
use zwei_core::{Area, Category, Confidence, Exposure, Finding, Report, Severity, Status, Target};

fn fixture(name: &str) -> String {
    let path: PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "tests",
        "fixtures",
        "workflows",
        name,
    ]
    .iter()
    .collect();
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn workflow_files(name: &str) -> Vec<(String, String)> {
    vec![(format!(".github/workflows/{name}"), fixture(name))]
}

fn scan_fixture(name: &str) -> Vec<Finding> {
    check_workflows(&workflow_files(name), Lang::En)
}

fn check_text(path: &str, text: &str) -> Vec<Finding> {
    check_workflows(&[(path.to_string(), text.to_string())], Lang::En)
}

fn of<'a>(found: &'a [Finding], id: &str) -> Vec<&'a Finding> {
    found.iter().filter(|f| f.rule_id == id).collect()
}

#[track_caller]
fn only<'a>(found: &'a [Finding], id: &str) -> &'a Finding {
    let list = of(found, id);
    assert_eq!(list.len(), 1, "expected one {id}, got {found:#?}");
    list[0]
}

fn scan_report(files: &[(&str, &str)], zweiignore: Option<&str>) -> Report {
    let target = Target::Codebase {
        path: ".".into(),
        git_commit: None,
        files_scanned: 0,
        coverage: zwei_core::Coverage::default(),
    };
    scan_files(
        files
            .iter()
            .map(|(p, t)| ((*p).to_string(), (*t).to_string())),
        target,
        zweiignore,
        &ScanOpts::default(),
        &mut |_| {},
    )
    .expect("scan_files")
}

#[test]
fn all_three_rules_have_their_metadata() {
    let found = scan_fixture("all_rules.yml");
    assert_eq!(found.len(), 3, "{found:#?}");

    let checkout = only(&found, UNTRUSTED_CHECKOUT_ID);
    assert_eq!(checkout.area, Area::Code);
    assert_eq!(checkout.category, Category::SupplyChain);
    assert_eq!(checkout.severity, Severity::High);
    assert_eq!(checkout.status, Status::Fail);
    assert_eq!(checkout.exposure, Exposure::Repo);
    assert_eq!(checkout.confidence, Confidence::High);
    assert_eq!(checkout.cwe, vec!["CWE-829"]);
    assert!(checkout.assumptions.is_empty(), "{checkout:#?}");

    let injection = only(&found, SCRIPT_INJECTION_ID);
    assert_eq!(injection.area, Area::Code);
    assert_eq!(injection.category, Category::SupplyChain);
    assert_eq!(injection.severity, Severity::High);
    assert_eq!(injection.status, Status::Fail);
    assert_eq!(injection.exposure, Exposure::Repo);
    assert_eq!(injection.cwe, vec!["CWE-94"]);
    assert!(injection.assumptions.is_empty(), "{injection:#?}");

    let unpinned = only(&found, ACTION_NOT_PINNED_ID);
    assert_eq!(unpinned.area, Area::Code);
    assert_eq!(unpinned.category, Category::SupplyChain);
    assert_eq!(unpinned.severity, Severity::Low);
    assert_eq!(unpinned.status, Status::Fail);
    assert_eq!(unpinned.exposure, Exposure::Repo);
    assert_eq!(unpinned.cwe, vec!["CWE-829"]);

    for f in &found {
        assert!(!f.title.is_empty(), "{f:#?}");
        assert!(!f.description.is_empty(), "{f:#?}");
        assert!(!f.remediation.is_empty(), "{f:#?}");
    }
}

#[test]
fn rules_have_text_in_both_languages() {
    let en = check_workflows(&workflow_files("all_rules.yml"), Lang::En);
    let id = check_workflows(&workflow_files("all_rules.yml"), Lang::Id);
    assert_eq!(en.len(), id.len());
    for (a, b) in en.iter().zip(id.iter()) {
        assert_eq!(a.rule_id, b.rule_id);
        assert_eq!(a.fingerprint, b.fingerprint);
        assert!(!b.title.is_empty(), "{b:#?}");
        assert!(!b.description.is_empty(), "{b:#?}");
        assert!(!b.remediation.is_empty(), "{b:#?}");
        assert_ne!(a.title, b.title, "{a:#?}");
        assert_ne!(a.description, b.description, "{a:#?}");
        assert_ne!(a.remediation, b.remediation, "{a:#?}");
    }
}

#[test]
fn rule_ids_do_not_clash_with_toml_rules() {
    let rules = embedded_rules().expect("embedded rules");
    for id in WORKFLOW_RULE_IDS {
        assert!(
            rules.iter().all(|r| r.id != id),
            "{id} clashes with a TOML Rule"
        );
    }
}

#[test]
fn only_yml_and_yaml_directly_in_github_workflows_count() {
    let text = fixture("all_rules.yml");
    for path in [".github/workflows/all.yml", ".github/workflows/all.yaml"] {
        let found = check_text(path, &text);
        assert_eq!(found.len(), 3, "{path}: {found:#?}");
    }
    for path in [
        "ci.yml",
        ".github/workflows/nested/ci.yml",
        ".github/workflows/ci.txt",
        ".github/workflows/ci.yml.bak",
        ".github/workflows/",
    ] {
        let found = check_text(path, &text);
        assert!(found.is_empty(), "{path}: {found:#?}");
    }
}

#[test]
fn every_acceptance_shape_of_run_is_scanned() {
    let fixtures = [
        "injection_run_one_line.yml",
        "injection_run_pipe.yml",
        "injection_run_pipe_strip.yml",
        "injection_run_fold.yml",
        "injection_run_fold_strip.yml",
        "injection_run_blank_lines.yml",
        "injection_run_after_name.yml",
        "injection_run_first_key.yml",
        "injection_steps_level.yml",
    ];
    for name in fixtures {
        let found = scan_fixture(name);
        let injection = only(&found, SCRIPT_INJECTION_ID);
        assert_eq!(
            injection.severity,
            Severity::Medium,
            "{name}: {injection:#?}"
        );
        let loc = injection.location.as_ref().expect("location");
        assert_eq!(loc.file, format!(".github/workflows/{name}"));
        assert!(loc.line > 0, "{name}: {loc:?}");
    }
}

#[test]
fn run_values_on_following_lines_are_scanned() {
    for name in [
        "injection_run_plain_continuation.yml",
        "injection_run_value_next_line.yml",
        "injection_run_quoted_continuation.yml",
    ] {
        let found = scan_fixture(name);
        let injection = only(&found, SCRIPT_INJECTION_ID);
        assert_eq!(injection.severity, Severity::Medium, "{name}");
    }
    let found = scan_fixture("run_gh_pr_checkout_continuation.yml");
    let checkout = only(&found, UNTRUSTED_CHECKOUT_ID);
    assert_eq!(checkout.severity, Severity::High);
    assert_eq!(checkout.confidence, Confidence::Medium);
}

#[test]
fn env_next_to_run_before_or_after_is_safe() {
    for name in [
        "script_injection_env_before.yml",
        "script_injection_env_after.yml",
        "script_injection_env_after_block.yml",
    ] {
        let found = scan_fixture(name);
        assert!(found.is_empty(), "{name}: {found:#?}");
    }
}

#[test]
fn on_word_list_map_and_quoted_are_recognized() {
    for name in [
        "on_word.yml",
        "on_list.yml",
        "on_inline_list.yml",
        "on_map.yml",
        "on_quoted.yml",
    ] {
        let found = scan_fixture(name);
        let checkout = only(&found, UNTRUSTED_CHECKOUT_ID);
        assert_eq!(checkout.severity, Severity::High, "{name}");
        assert_eq!(checkout.confidence, Confidence::High, "{name}");
        assert!(checkout.assumptions.is_empty(), "{name}: {checkout:#?}");
    }
}

#[test]
fn flow_style_on_lists_across_lines_are_recognized() {
    for name in ["on_inline_list_multiline.yml", "on_block_flow_list.yml"] {
        let found = scan_fixture(name);
        let checkout = only(&found, UNTRUSTED_CHECKOUT_ID);
        assert_eq!(checkout.severity, Severity::High, "{name}");
        assert_eq!(checkout.confidence, Confidence::High, "{name}");
        assert!(checkout.assumptions.is_empty(), "{name}: {checkout:#?}");
    }
    let found = scan_fixture("injection_flow_on_pull_request.yml");
    let injection = only(&found, SCRIPT_INJECTION_ID);
    assert_eq!(injection.severity, Severity::Medium);
}

#[test]
fn trigger_name_only_in_a_comment_does_not_count() {
    let safe = scan_fixture("on_comment_only.yml");
    assert!(of(&safe, UNTRUSTED_CHECKOUT_ID).is_empty(), "{safe:#?}");

    let injection = scan_fixture("on_comment_only_injection.yml");
    let finding = only(&injection, SCRIPT_INJECTION_ID);
    assert_eq!(
        finding.severity,
        Severity::Medium,
        "only pull_request counts, not the commented trigger: {finding:#?}"
    );
}

#[test]
fn checkout_rules_cover_versions_events_and_assumptions() {
    let v4 = scan_fixture("untrusted_checkout_v4.yml");
    let checkout = only(&v4, UNTRUSTED_CHECKOUT_ID);
    assert_eq!(checkout.severity, Severity::High);
    assert_eq!(checkout.confidence, Confidence::High);
    assert!(checkout.assumptions.is_empty());

    let v7 = scan_fixture("untrusted_checkout_v7.yml");
    assert!(of(&v7, UNTRUSTED_CHECKOUT_ID).is_empty(), "{v7:#?}");

    let v7_unsafe = scan_fixture("untrusted_checkout_v7_unsafe.yml");
    let checkout = only(&v7_unsafe, UNTRUSTED_CHECKOUT_ID);
    assert_eq!(checkout.severity, Severity::High);
    assert_eq!(checkout.confidence, Confidence::High);
    assert!(checkout.assumptions.is_empty());

    for name in [
        "untrusted_checkout_sha.yml",
        "untrusted_checkout_branch.yml",
    ] {
        let found = scan_fixture(name);
        let checkout = only(&found, UNTRUSTED_CHECKOUT_ID);
        assert_eq!(checkout.severity, Severity::High, "{name}");
        assert_eq!(checkout.confidence, Confidence::Medium, "{name}");
        assert_eq!(
            checkout.assumptions,
            vec![CHECKOUT_OLDER_ASSUMPTION.to_string()],
            "{name}: {checkout:#?}"
        );
    }

    for name in [
        "untrusted_checkout_pull_request.yml",
        "untrusted_checkout_v7_pull_request.yml",
        "untrusted_checkout_v7_unsafe_pull_request.yml",
        "untrusted_checkout_sha_pull_request.yml",
    ] {
        let found = scan_fixture(name);
        assert!(
            of(&found, UNTRUSTED_CHECKOUT_ID).is_empty(),
            "{name}: {found:#?}"
        );
    }

    for name in [
        "untrusted_checkout_repository.yml",
        "untrusted_checkout_workflow_run.yml",
        "untrusted_checkout_head_branch.yml",
        "untrusted_checkout_index_form.yml",
        "untrusted_checkout_refs_pull.yml",
    ] {
        let found = scan_fixture(name);
        let checkout = only(&found, UNTRUSTED_CHECKOUT_ID);
        assert_eq!(checkout.severity, Severity::High, "{name}");
    }
}

#[test]
fn checkout_v7_refusal_covers_only_pull_request_target_and_workflow_run() {
    for name in [
        "untrusted_checkout_v7_issue_comment.yml",
        "untrusted_checkout_v7_two_triggers.yml",
    ] {
        let found = scan_fixture(name);
        let checkout = only(&found, UNTRUSTED_CHECKOUT_ID);
        assert_eq!(checkout.severity, Severity::High, "{name}");
        assert_eq!(checkout.confidence, Confidence::High, "{name}");
        assert!(checkout.assumptions.is_empty(), "{name}: {checkout:#?}");
    }

    let template = "on: [pull_request_target, workflow_run]\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v7\n        with:\n          ref: ${{ github.head_ref }}\n";
    let found = check_text(".github/workflows/ci.yml", template);
    assert!(of(&found, UNTRUSTED_CHECKOUT_ID).is_empty(), "{found:#?}");
}

#[test]
fn checkout_ref_block_scalar_and_merge_commit_are_untrusted() {
    for name in [
        "untrusted_checkout_ref_block.yml",
        "untrusted_checkout_merge_commit.yml",
    ] {
        let found = scan_fixture(name);
        let checkout = only(&found, UNTRUSTED_CHECKOUT_ID);
        assert_eq!(checkout.severity, Severity::High, "{name}");
        assert_eq!(checkout.confidence, Confidence::High, "{name}");
        assert!(checkout.assumptions.is_empty(), "{name}: {checkout:#?}");
    }
}

#[test]
fn run_based_untrusted_checkout_is_medium_confidence() {
    for name in [
        "run_gh_pr_checkout.yml",
        "run_git_fetch_pr.yml",
        "run_git_fetch_pull_shorthand.yml",
        "run_checkout_after_hash_in_quotes.yml",
    ] {
        let found = scan_fixture(name);
        let checkout = only(&found, UNTRUSTED_CHECKOUT_ID);
        assert_eq!(checkout.severity, Severity::High, "{name}");
        assert_eq!(checkout.confidence, Confidence::Medium, "{name}");
        assert!(checkout.assumptions.is_empty(), "{name}: {checkout:#?}");
    }
    assert!(
        scan_fixture("run_git_fetch_safe.yml").is_empty(),
        "a fetch of main is not a pull request ref"
    );
    for safe in [
        "run_git_fetch_safe_api.yml",
        "run_checkout_in_shell_comment.yml",
        // `pull_request` from a fork has no secrets.
        "run_gh_pr_checkout_pull_request.yml",
        "run_git_fetch_pr_pull_request.yml",
    ] {
        let found = scan_fixture(safe);
        assert!(found.is_empty(), "{safe}: {found:#?}");
    }
}

#[test]
fn index_form_of_an_expression_is_the_same_value() {
    let found = scan_fixture("injection_index_form.yml");
    assert_eq!(
        only(&found, SCRIPT_INJECTION_ID).evidence,
        ["run: github.event.issue.title", "run: github.head_ref"]
    );
}

#[test]
fn script_injection_severity_follows_the_triggers() {
    let high = scan_fixture("script_injection.yml");
    assert_eq!(only(&high, SCRIPT_INJECTION_ID).severity, Severity::High);

    for name in [
        "script_injection_pull_request.yml",
        "script_injection_push.yml",
    ] {
        let found = scan_fixture(name);
        let finding = only(&found, SCRIPT_INJECTION_ID);
        assert_eq!(finding.severity, Severity::Medium, "{name}");
    }

    let template = "on: [push, pull_request]\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo \"${{ EXPR }}\"\n";
    let text = template.replace("EXPR", "github.event.issue.title");
    let both = check_text(".github/workflows/ci.yml", &text);
    assert_eq!(only(&both, SCRIPT_INJECTION_ID).severity, Severity::Medium);

    let text = template
        .replace("[push, pull_request]", "[push, issue_comment]")
        .replace("EXPR", "github.event.issue.title");
    let mixed = check_text(".github/workflows/ci.yml", &text);
    assert_eq!(only(&mixed, SCRIPT_INJECTION_ID).severity, Severity::High);
}

#[test]
fn github_script_is_scanned_and_safe_expressions_are_ignored() {
    let found = scan_fixture("script_injection_github_script.yml");
    assert_eq!(found.len(), 1, "{found:#?}");
    let finding = only(&found, SCRIPT_INJECTION_ID);
    assert_eq!(finding.severity, Severity::High);
    assert_eq!(finding.confidence, Confidence::High);

    let safe = scan_fixture("script_injection_safe_expressions.yml");
    assert!(safe.is_empty(), "{safe:#?}");

    let template = "on: pull_request_target\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo \"${{ EXPR }}\"\n";
    let free_text = [
        "github.head_ref",
        "github.event.issue.title",
        "github.event.issue.body",
        "github.event.pull_request.title",
        "github.event.pull_request.body",
        "github.event.pull_request.head.ref",
        "github.event.pull_request.head.label",
        "github.event.pull_request.head.repo.default_branch",
        "github.event.comment.body",
        "github.event.review.body",
        "github.event.review_comment.body",
        "github.event.discussion.title",
        "github.event.discussion.body",
        "github.event.head_commit.message",
        "github.event.head_commit.author.name",
        "github.event.head_commit.author.email",
        "github.event.commits.*.message",
        "github.event.commits.*.name",
        "github.event.commits.*.email",
        "github.event.commits[0].message",
        "github.event.commits.*.author.name",
        "github.event.commits.*.author.email",
        "github.event.commits[0].author.name",
        "github.event.workflow_run.head_branch",
        "github.event.workflow_run.head_commit.message",
        "github.event.workflow_run.display_title",
        "github.event.pages.*.page_name",
        "github.event.pages[0].page_name",
    ];
    for expr in free_text {
        let text = template.replace("EXPR", expr);
        let found = check_text(".github/workflows/ci.yml", &text);
        only(&found, SCRIPT_INJECTION_ID);
    }
    for expr in [
        "github.sha",
        "github.ref",
        "github.event.pull_request.number",
        "github.event.pull_request.head.sha",
        "github.event.pull_request.user.login",
        "github.event.commits[0].sha",
        "github.event.pages[0].title",
    ] {
        let text = template.replace("EXPR", expr);
        let found = check_text(".github/workflows/ci.yml", &text);
        assert!(
            of(&found, SCRIPT_INJECTION_ID).is_empty(),
            "{expr}: {found:#?}"
        );
    }
}

#[test]
fn action_not_pinned_is_one_finding_with_evidence() {
    let path = ".github/workflows/action_not_pinned.yml";
    let found = check_workflows(&workflow_files("action_not_pinned.yml"), Lang::En);
    let finding = only(&found, ACTION_NOT_PINNED_ID);
    assert_eq!(finding.severity, Severity::Low);
    assert_eq!(
        finding.evidence,
        vec![
            format!("{path}:13 someorg/unpinned@v1"),
            format!("{path}:14 otherorg/short@abc123"),
        ]
    );
    let loc = finding.location.as_ref().expect("location");
    assert_eq!(loc.file, path);
    assert_eq!(loc.line, 13);

    let safe = scan_fixture("action_not_pinned_safe.yml");
    assert!(safe.is_empty(), "{safe:#?}");

    let first_path = ".github/workflows/action_not_pinned_first.yml";
    let second_path = ".github/workflows/action_not_pinned_second.yml";
    let found = check_workflows(
        &[
            (
                second_path.to_string(),
                fixture("action_not_pinned_second.yml"),
            ),
            (
                first_path.to_string(),
                fixture("action_not_pinned_first.yml"),
            ),
        ],
        Lang::En,
    );
    let one = only(&found, ACTION_NOT_PINNED_ID);
    assert_eq!(one.location.as_ref().expect("location").file, first_path);
    assert_eq!(
        one.evidence,
        vec![
            format!("{first_path}:7 aaa/first@v1"),
            format!("{second_path}:7 zzz/second@v2"),
        ]
    );
}

#[test]
fn action_not_pinned_evidence_is_capped_at_twenty_then_and_more() {
    let path = ".github/workflows/action_not_pinned_many.yml";
    let found = scan_fixture("action_not_pinned_many.yml");
    let finding = only(&found, ACTION_NOT_PINNED_ID);
    assert_eq!(finding.evidence.len(), 21, "{:#?}", finding.evidence);
    assert_eq!(finding.evidence[0], format!("{path}:7 org/action01@v1"));
    assert_eq!(finding.evidence[19], format!("{path}:26 org/action20@v1"));
    assert_eq!(finding.evidence[20], "and 2 more");
}

#[test]
fn action_not_pinned_fingerprint_does_not_change_when_lines_move() {
    let path = ".github/workflows/action_not_pinned.yml";
    let original = fixture("action_not_pinned.yml");
    let before = check_workflows(&[(path.to_string(), original.clone())], Lang::En);
    let after = check_workflows(
        &[(path.to_string(), format!("# moved\n\n{original}"))],
        Lang::En,
    );
    let a = only(&before, ACTION_NOT_PINNED_ID);
    let b = only(&after, ACTION_NOT_PINNED_ID);
    assert_eq!(a.fingerprint, b.fingerprint);
    let a_line = a.location.as_ref().expect("location").line;
    let b_line = b.location.as_ref().expect("location").line;
    assert_eq!(b_line, a_line + 2);
    assert!(b.evidence[0].starts_with(&format!("{path}:15 ")));

    let swapped = original.replace(
        "      - uses: someorg/unpinned@v1\n      - uses: otherorg/short@abc123",
        "      - uses: otherorg/short@abc123\n      - uses: someorg/unpinned@v1",
    );
    assert_ne!(swapped, original);
    let reordered = check_workflows(&[(path.to_string(), swapped)], Lang::En);
    let c = only(&reordered, ACTION_NOT_PINNED_ID);
    assert_eq!(a.fingerprint, c.fingerprint);

    let added = original.replacen(
        "      - uses: actions/checkout@v4\n",
        "      - uses: aaa/extra@v1\n      - uses: actions/checkout@v4\n",
        1,
    );
    let with_extra = check_workflows(&[(path.to_string(), added)], Lang::En);
    let d = only(&with_extra, ACTION_NOT_PINNED_ID);
    assert_eq!(a.fingerprint, d.fingerprint);
}

#[test]
fn action_after_step_block_scalar_is_reported() {
    let path = ".github/workflows/action_not_pinned_after_block_scalar.yml";
    let found = scan_fixture("action_not_pinned_after_block_scalar.yml");
    let finding = only(&found, ACTION_NOT_PINNED_ID);
    assert_eq!(finding.evidence, vec![format!("{path}:9 third/party@v1")]);
}

#[test]
fn suppression_removes_unpinned_places_before_aggregation() {
    let path = ".github/workflows/action_not_pinned_partial_ignore.yml";
    let text = fixture("action_not_pinned_partial_ignore.yml");
    let report = scan_report(&[(path, &text)], None);
    let finding = only(&report.findings, ACTION_NOT_PINNED_ID);
    assert_eq!(
        finding.evidence,
        vec![format!("{path}:9 second/action@v2")],
        "{finding:#?}"
    );
    let loc = finding.location.as_ref().expect("location");
    assert_eq!(loc.file, path);
    assert_eq!(loc.line, 9);
    assert_eq!(report.suppressed.len(), 1, "{:#?}", report.suppressed);
    let suppressed = &report.suppressed[0];
    assert_eq!(suppressed.rule_id, ACTION_NOT_PINNED_ID);
    assert!(
        suppressed
            .source
            .starts_with(&format!("zwei-ignore {path}:7")),
        "{suppressed:#?}"
    );
    assert_eq!(suppressed.reason, "reviewed first action");

    let first_path = ".github/workflows/action_not_pinned_first.yml";
    let second_path = ".github/workflows/action_not_pinned_second.yml";
    let first = fixture("action_not_pinned_first.yml");
    let second = fixture("action_not_pinned_second.yml");
    let report = scan_report(
        &[(first_path, &first), (second_path, &second)],
        Some(".github/workflows/action_not_pinned_first.yml\n"),
    );
    let finding = only(&report.findings, ACTION_NOT_PINNED_ID);
    assert_eq!(
        finding.evidence,
        vec![format!("{second_path}:7 zzz/second@v2")],
        "{finding:#?}"
    );
    assert_eq!(report.suppressed.len(), 1, "{:#?}", report.suppressed);
    assert_eq!(report.suppressed[0].rule_id, ACTION_NOT_PINNED_ID);
    assert_eq!(
        report.suppressed[0].source,
        ".zweiignore: .github/workflows/action_not_pinned_first.yml"
    );
}

#[test]
fn crlf_gives_the_same_findings_and_fingerprints_as_lf() {
    for name in [
        "all_rules.yml",
        "action_not_pinned_many.yml",
        "on_inline_list_multiline.yml",
        "untrusted_checkout_ref_block.yml",
        "run_git_fetch_pull_shorthand.yml",
    ] {
        let path = format!(".github/workflows/{name}");
        let lf = fixture(name);
        let crlf = lf.replace('\n', "\r\n");
        let a = check_workflows(&[(path.clone(), lf)], Lang::En);
        let b = check_workflows(&[(path, crlf)], Lang::En);
        assert_eq!(a, b, "{name}");
        assert!(
            !serde_json::to_string(&b).unwrap().contains("\\r"),
            "{name}"
        );
    }
}

#[test]
fn inline_zwei_ignore_and_zweiignore_suppress_workflow_findings() {
    let path = ".github/workflows/all_rules_inline_suppressed.yml";
    let text = fixture("all_rules_inline_suppressed.yml");
    let report = scan_report(&[(path, &text)], None);
    assert!(
        report
            .findings
            .iter()
            .all(|f| !WORKFLOW_RULE_IDS.contains(&f.rule_id.as_str())),
        "{:#?}",
        report.findings
    );
    for id in WORKFLOW_RULE_IDS {
        assert!(
            report.suppressed.iter().any(|s| s.rule_id == id),
            "{id} missing from {:#?}",
            report.suppressed
        );
    }
    assert!(
        report
            .suppressed
            .iter()
            .any(|s| s.source.starts_with(&format!("zwei-ignore {path}:"))),
        "{:#?}",
        report.suppressed
    );

    let path = ".github/workflows/all_rules.yml";
    let text = fixture("all_rules.yml");
    let report = scan_report(&[(path, &text)], Some(".github/workflows/**\n"));
    assert!(
        report
            .findings
            .iter()
            .all(|f| !WORKFLOW_RULE_IDS.contains(&f.rule_id.as_str())),
        "{:#?}",
        report.findings
    );
    assert_eq!(report.suppressed.len(), 3, "{:#?}", report.suppressed);
    assert!(
        report
            .suppressed
            .iter()
            .all(|s| s.source == ".zweiignore: .github/workflows/**"),
        "{:#?}",
        report.suppressed
    );
}

#[test]
fn empty_cut_off_and_tab_indented_files_do_not_panic() {
    let empty = scan_fixture("empty.yml");
    assert!(empty.is_empty(), "{empty:#?}");
    let cut_off = scan_fixture("cut_off.yml");
    let _ = cut_off;
    let cut_expression = scan_fixture("cut_off_expression.yml");
    let _ = cut_expression;
    let tabbed = scan_fixture("tab_indented.yml");
    let _ = tabbed;

    for text in [
        "",
        "on:\n",
        "on: [\n",
        "on: [push,\n",
        "on:\n  [push,\n",
        "\"on\":\n",
        "on: pull_request_target\njobs:\n  x:\n    steps:\n      - run:\n          echo ${{",
        "on: pull_request_target\njobs:\n  x:\n    steps:\n      - run: |",
        "on: pull_request_target\njobs:\n  x:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.head_ref",
        "on: pull_request_target\njobs:\n  x:\n    steps:\n      - name: \"unterminated\n",
        ":\n- -\n\t\tsteps: [",
        "on: pull_request_target\njobs:\n\tx:\n\t\truns-on: ubuntu-latest\n\t\tsteps:\n\t\t\t- run: |\n\t\t\t\t\techo ${{",
    ] {
        let found = check_text(".github/workflows/cut.yml", text);
        let _ = found;
    }
    assert!(check_workflows(&[], Lang::En).is_empty());
}
