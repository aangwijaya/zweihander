//! Acceptance tests for M2.1: Rule TOML schema, loader, and validation.

use std::collections::HashSet;
use std::path::PathBuf;
use std::time::Instant;

use zwei_code::rules::{Rule, embedded_rules, load_rules};
use zwei_core::{Category, Confidence, Exposure, Severity};

fn fixture(name: &str) -> String {
    let path: PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "tests",
        "fixtures",
        "rules",
        name,
    ]
    .iter()
    .collect();
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

const EMBEDDED_FILES: [&str; 9] = [
    "secrets.toml",
    "client.toml",
    "config.toml",
    "ai-leak.toml",
    "llm-app.toml",
    "crypto.toml",
    "auth.toml",
    "injection.toml",
    "supply-chain.toml",
];

fn expected_embedded_ids() -> Vec<String> {
    let mut ids = Vec::new();
    for name in EMBEDDED_FILES {
        let path: PathBuf = [env!("CARGO_MANIFEST_DIR"), "rules", name].iter().collect();
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let origin = format!("rules/{name}");
        ids.extend(
            load_rules(&text, &origin)
                .unwrap_or_else(|e| panic!("{e}"))
                .into_iter()
                .map(|rule| rule.id),
        );
    }
    ids
}

fn ids_of(rules: &[Rule]) -> Vec<String> {
    rules.iter().map(|rule| rule.id.clone()).collect()
}

fn load_fixture(name: &str) -> Result<Vec<Rule>, String> {
    load_rules(&fixture(name), name).map_err(|e| e.to_string())
}

#[test]
fn valid_fixture_loads_two_rules_with_their_fields() {
    let rules = load_fixture("valid.toml").expect("valid.toml must load");
    assert_eq!(rules.len(), 2);

    let full = &rules[0];
    assert_eq!(full.id, "secrets.example_token");
    assert_eq!(full.category, Category::Secrets);
    assert_eq!(full.severity, Severity::Critical);
    assert_eq!(full.confidence, Confidence::High);
    assert_eq!(full.exposure, Exposure::Repo);
    assert_eq!(full.cwe, vec!["CWE-798", "CWE-312"]);
    assert_eq!(full.owasp, vec!["A07:2021"]);
    assert_eq!(
        full.cvss.as_deref(),
        Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N")
    );
    assert_eq!(full.keywords, vec!["example_token", "ex_"]);
    assert_eq!(full.entropy, Some(3.5));
    assert_eq!(full.secret_group, Some(1));
    assert_eq!(full.assumption.as_deref(), Some("repo is public"));
    assert_eq!(
        full.source.as_deref(),
        Some("gitleaks v8.30.1 generic-api-key")
    );
    assert_eq!(full.message.en, "Hardcoded example token");
    assert_eq!(full.message.id, "Token contoh tertulis langsung di kode");
    assert_eq!(
        full.remediation.id,
        "Pindahkan token ke secret manager lalu rotasi."
    );
    let description = full.description.as_ref().expect("description");
    assert_eq!(description.en, "The token grants API access.");
    assert_eq!(description.id, "Token ini memberi akses API.");
    assert_eq!(full.origin, "valid.toml");

    // Compiled regexes.
    let caps = full
        .pattern
        .captures(r#"EXAMPLE_TOKEN = "ex_0123456789abcdef""#)
        .expect("pattern must match");
    assert_eq!(&caps[1], "ex_0123456789abcdef");
    assert!(
        full.not_pattern
            .as_ref()
            .expect("not_pattern")
            .is_match("// zwei-test-only")
    );
    assert_eq!(full.allow.len(), 2);
    assert!(
        full.allow
            .iter()
            .any(|r| r.is_match("ex_FAKE0000000000000"))
    );
    assert!(!full.allow.iter().any(|r| r.is_match("ex_0123456789abcdef")));

    // Compiled `files` globs (.gitignore style).
    assert_eq!(full.files.len(), 3);
    assert!(full.applies_to("app/prod.env"));
    assert!(full.applies_to("config/deploy/prod.yml"));
    assert!(!full.applies_to("src/main.rs"));

    let min = &rules[1];
    assert_eq!(min.id, "config.debug_mode");
    assert_eq!(min.category, Category::Config);
    assert_eq!(min.severity, Severity::Medium);
    assert_eq!(min.confidence, Confidence::Medium);
    assert_eq!(min.exposure, Exposure::Internet);
    assert_eq!(min.cwe, vec!["CWE-489"]);
    assert!(min.pattern.is_match("DEBUG = True"));
    assert!(min.not_pattern.is_none());
    assert!(min.files.is_empty());
    assert!(min.applies_to("any/file.py"), "no `files` = every file");
    assert!(min.owasp.is_empty());
    assert!(min.cvss.is_none());
    assert!(min.keywords.is_empty());
    assert!(min.entropy.is_none());
    assert!(min.secret_group.is_none());
    assert!(min.allow.is_empty());
    assert!(min.assumption.is_none());
    assert!(min.description.is_none());
    assert!(min.source.is_none());
    assert_eq!(min.remediation.en, "Disable debug mode in production.");
}

#[track_caller]
fn assert_rejected(file: &str, rule_id: &str, reason: &str) {
    match load_fixture(file) {
        Ok(rules) => panic!("{file} must be rejected, loaded {} rules", rules.len()),
        Err(msg) => {
            assert!(
                msg.contains(reason),
                "{file}: error must say `{reason}`, got: {msg}"
            );
            assert!(
                msg.contains(rule_id),
                "{file}: error must name rule `{rule_id}`, got: {msg}"
            );
            assert!(
                msg.contains(file),
                "{file}: error must name the origin, got: {msg}"
            );
        }
    }
}

#[test]
fn rule_without_cwe_is_rejected() {
    assert_rejected("missing_cwe.toml", "config.no_cwe", "`cwe`");
}

#[test]
fn rule_with_malformed_cwe_is_rejected() {
    assert_rejected("bad_cwe.toml", "config.bad_cwe", "CWE798");
}

#[test]
fn rule_with_empty_message_id_is_rejected() {
    assert_rejected(
        "empty_message_id.toml",
        "config.empty_message_id",
        "message.id",
    );
}

#[test]
fn rule_without_remediation_en_is_rejected() {
    assert_rejected(
        "missing_remediation_en.toml",
        "config.no_remediation_en",
        "`en`",
    );
}

#[test]
fn rule_without_exposure_is_rejected() {
    assert_rejected("missing_exposure.toml", "config.no_exposure", "`exposure`");
}

#[test]
fn duplicate_rule_id_is_rejected() {
    assert_rejected("duplicate_id.toml", "config.twice", "duplicate");
}

#[test]
fn id_prefix_must_match_category() {
    assert_rejected(
        "id_prefix_mismatch.toml",
        "secrets.wrong_prefix",
        "category",
    );
}

#[test]
fn broken_regex_is_rejected() {
    assert_rejected("bad_regex.toml", "config.bad_regex", "regex");
}

#[test]
fn secret_group_beyond_capture_groups_is_rejected() {
    assert_rejected(
        "secret_group_too_large.toml",
        "secrets.group_too_large",
        "secret_group",
    );
}

#[test]
fn unknown_field_is_rejected() {
    assert_rejected("unknown_field.toml", "config.unknown_field", "sevrity");
}

fn is_cwe(s: &str) -> bool {
    s.strip_prefix("CWE-")
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Re-checks every built-in Rule, so Rules added by later nodes are covered.
#[test]
fn embedded_rules_load_and_satisfy_the_schema() {
    let rules = embedded_rules().expect("embedded rules must load");
    assert_eq!(ids_of(&rules), expected_embedded_ids());
    let mut seen = HashSet::new();
    for rule in &rules {
        assert!(seen.insert(rule.id.clone()), "duplicate id {}", rule.id);

        let (prefix, name) = rule.id.split_once('.').expect("id has a category prefix");
        let category = serde_json::to_value(rule.category).unwrap();
        assert_eq!(Some(prefix), category.as_str(), "{}: prefix", rule.id);
        assert!(!name.is_empty(), "{}: empty name", rule.id);

        assert!(!rule.cwe.is_empty(), "{}: no CWE", rule.id);
        for cwe in &rule.cwe {
            assert!(is_cwe(cwe), "{}: bad CWE {cwe}", rule.id);
        }

        // Exposure is required and must be a known value.
        let exposure = serde_json::to_value(rule.exposure).unwrap();
        assert!(
            exposure.as_str().is_some_and(|s| !s.is_empty()),
            "{}",
            rule.id
        );

        for (what, text) in [
            ("message.en", &rule.message.en),
            ("message.id", &rule.message.id),
            ("remediation.en", &rule.remediation.en),
            ("remediation.id", &rule.remediation.id),
        ] {
            assert!(!text.trim().is_empty(), "{}: empty {what}", rule.id);
        }
    }
}

#[test]
fn embedded_rules_are_compiled_once() {
    let path: PathBuf = [env!("CARGO_MANIFEST_DIR"), "rules", "secrets.toml"]
        .iter()
        .collect();
    let secrets = std::fs::read_to_string(&path).expect("read rules/secrets.toml");
    let expected_ids = expected_embedded_ids();

    let warm = embedded_rules().expect("embedded rules must load");
    assert_eq!(ids_of(&warm), expected_ids);

    let start = Instant::now();
    let loaded = load_rules(&secrets, "rules/secrets.toml").expect("secrets.toml must load");
    let one_load = start.elapsed();
    assert!(!loaded.is_empty());

    let start = Instant::now();
    for _ in 0..20 {
        let rules = embedded_rules().expect("embedded rules must load");
        assert_eq!(ids_of(&rules), expected_ids);
    }
    let twenty_cached = start.elapsed();

    assert!(
        twenty_cached < one_load,
        "20 cached embedded_rules() calls ({twenty_cached:?}) must be faster than one load_rules of secrets.toml ({one_load:?})"
    );
}

#[test]
fn embedded_rules_returns_an_independent_copy_each_call() {
    let expected_ids = expected_embedded_ids();
    let original = embedded_rules().expect("embedded rules must load");
    assert_eq!(ids_of(&original), expected_ids);
    let first_message = original[0].message.en.clone();
    let first_pattern = original[0].pattern.as_str().to_string();

    let mut mutated = embedded_rules().expect("embedded rules must load");
    mutated.remove(0);
    mutated[0].id = "config.changed".into();
    mutated[0].message.en = "changed".into();

    let next = embedded_rules().expect("embedded rules must load");
    assert_eq!(ids_of(&next), expected_ids);
    assert_eq!(next[0].message.en, first_message);
    assert_eq!(next[0].pattern.as_str(), first_pattern);
}

#[test]
fn embedded_rules_from_parallel_threads_keep_id_order() {
    let expected = expected_embedded_ids();

    let threads = 8;
    let calls = 4;
    let results: Vec<Vec<Vec<String>>> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads)
            .map(|_| {
                scope.spawn(|| {
                    (0..calls)
                        .map(|_| {
                            embedded_rules()
                                .expect("embedded rules must load")
                                .iter()
                                .map(|r| r.id.clone())
                                .collect::<Vec<_>>()
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().expect("thread must not panic"))
            .collect()
    });

    for per_thread in results {
        for ids in per_thread {
            assert_eq!(ids, expected);
        }
    }
}

#[test]
fn embedded_rule_files_are_valid_toml_even_when_empty() {
    for name in ["secrets.toml", "client.toml", "config.toml"] {
        let path: PathBuf = [env!("CARGO_MANIFEST_DIR"), "rules", name].iter().collect();
        let text = std::fs::read_to_string(&path).expect("rule file exists");
        load_rules(&text, name).unwrap_or_else(|e| panic!("{e}"));
    }
}
