//! Every `allow`, `not_pattern` and (outside `secrets`) `keywords` filter of
//! every embedded Rule is exercised by a fixture that only that filter drops.
//!
//! `tests/fixtures/rule_filters/manifest.toml` lists one `[[case]]` per filter
//! per Rule. For each case the fixture must (1) be scanned at `path` where the
//! Rule applies, (2) yield no Finding from the Rule, and (3) yield a Finding
//! from a copy of the Rule with that one filter emptied. So removing the filter
//! from a Rule makes (2) fail, and a fixture the regex never matched makes (3)
//! fail.

use std::collections::BTreeSet;
use std::path::PathBuf;

use serde::Deserialize;
use zwei_code::rules::{Rule, embedded_rules};
use zwei_code::secrets::{Lang, scan_text};
use zwei_core::Category;

/// Rules whose `keywords` are redundant with the pattern: every text the
/// pattern can match already contains one of the keywords (case-insensitive),
/// so no fixture can match the pattern yet lack all keywords.
const KEYWORDS_REDUNDANT: &[&str] = &[
    "llm_app.openai_agents_host_shell",
    "llm_app.claude_agent_bypass_permissions",
    "llm_app.markdown_raw_html",
];

#[derive(Deserialize)]
struct Manifest {
    case: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    rule: String,
    filter: String,
    file: String,
    path: String,
}

fn dir() -> PathBuf {
    [
        env!("CARGO_MANIFEST_DIR"),
        "tests",
        "fixtures",
        "rule_filters",
    ]
    .iter()
    .collect()
}

fn manifest() -> Manifest {
    let p = dir().join("manifest.toml");
    let text = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()));
    toml::from_str(&text).unwrap_or_else(|e| panic!("parse {}: {e}", p.display()))
}

fn has_filter(rule: &Rule, filter: &str) -> bool {
    match filter {
        "allow" => !rule.allow.is_empty(),
        "not_pattern" => rule.not_pattern.is_some(),
        "keywords" => !rule.keywords.is_empty(),
        other => panic!("unknown filter `{other}` in manifest"),
    }
}

fn expected(rule: &Rule) -> Vec<&'static str> {
    let mut v = Vec::new();
    if !rule.allow.is_empty() {
        v.push("allow");
    }
    if rule.not_pattern.is_some() {
        v.push("not_pattern");
    }
    if rule.category != Category::Secrets
        && !rule.keywords.is_empty()
        && !KEYWORDS_REDUNDANT.contains(&rule.id.as_str())
    {
        v.push("keywords");
    }
    v
}

#[test]
fn every_filter_of_every_rule_has_a_case_and_vice_versa() {
    let rules = embedded_rules().expect("embedded rules load");
    let m = manifest();
    let have: BTreeSet<(String, String)> = m
        .case
        .iter()
        .map(|c| (c.rule.clone(), c.filter.clone()))
        .collect();

    for rule in &rules {
        for f in expected(rule) {
            assert!(
                have.contains(&(rule.id.clone(), f.to_string())),
                "rule `{}` has `{f}` but manifest.toml has no `filter = \"{f}\"` case for it",
                rule.id
            );
        }
    }
    for c in &m.case {
        let rule = rules
            .iter()
            .find(|r| r.id == c.rule)
            .unwrap_or_else(|| panic!("manifest case for unknown rule `{}`", c.rule));
        assert!(
            has_filter(rule, &c.filter),
            "manifest case rule `{}` filter `{}` (file {}): the Rule has no such filter",
            c.rule,
            c.filter,
            c.file
        );
    }
    for id in KEYWORDS_REDUNDANT {
        let r = rules.iter().find(|r| r.id == *id);
        assert!(
            r.is_some_and(|r| !r.keywords.is_empty()),
            "KEYWORDS_REDUNDANT lists `{id}` but it has no keywords; remove it"
        );
    }
}

#[test]
fn each_fixture_is_dropped_only_by_its_filter() {
    let rules = embedded_rules().expect("embedded rules load");
    let m = manifest();
    assert!(!m.case.is_empty(), "manifest.toml has no cases");

    for c in &m.case {
        let rule = rules
            .iter()
            .find(|r| r.id == c.rule)
            .unwrap_or_else(|| panic!("manifest case for unknown rule `{}`", c.rule));
        let ctx = format!(
            "rule `{}`, filter `{}`, fixture {}",
            c.rule, c.filter, c.file
        );
        let p = dir().join(&c.file);
        let text =
            std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{ctx}: read fixture: {e}"));

        assert!(
            rule.applies_to(&c.path),
            "{ctx}: Rule does not apply to path `{}`",
            c.path
        );

        let from_rule = |findings: Vec<zwei_core::Finding>| {
            findings
                .into_iter()
                .filter(|f| f.rule_id == rule.id)
                .count()
        };

        let dropped = from_rule(scan_text(&rules, &c.path, &text, Lang::En));
        assert_eq!(dropped, 0, "{ctx}: the filter did not drop the fixture");

        let mut bare = rule.clone();
        match c.filter.as_str() {
            "allow" => bare.allow = vec![],
            "not_pattern" => bare.not_pattern = None,
            "keywords" => bare.keywords = vec![],
            other => panic!("{ctx}: unknown filter `{other}`"),
        }
        let found = from_rule(scan_text(&[bare], &c.path, &text, Lang::En));
        assert!(
            found > 0,
            "{ctx}: with the filter emptied the Rule still finds nothing, \
             so the fixture is dropped by something else (regex, path, or another filter)"
        );
    }
}
