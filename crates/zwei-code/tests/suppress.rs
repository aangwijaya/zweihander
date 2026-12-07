//! Acceptance tests for M2.7: `zwei-ignore` inline comments and `.zweiignore`.

use std::collections::HashMap;
use std::path::PathBuf;

use zwei_code::suppress::apply;
use zwei_core::fingerprint::Matched;
use zwei_core::{Area, Category, Exposure, Finding, Location, Severity, Suppression};

fn fixture(name: &str) -> String {
    let path: PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "tests",
        "fixtures",
        "suppress",
        name,
    ]
    .iter()
    .collect();
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

/// A Finding whose Rule id, file and line are known, built through the
/// `zwei-core` builder so its Fingerprint is a known value.
fn finding(rule_id: &str, file: &str, line: u32) -> Finding {
    Finding::new(
        rule_id,
        Area::Code,
        Category::Secrets,
        Severity::High,
        Exposure::Internet,
        "no secrets in source",
    )
    .place(Location {
        file: file.to_string(),
        line,
        column: 1,
        snippet: vec![],
    })
    .matched(Matched::Plain("token"))
    .fail()
}

/// `text_of` over a fixed set of file contents.
fn text_of(files: HashMap<&'static str, String>) -> impl Fn(&str) -> Option<String> {
    move |path: &str| files.get(path).cloned()
}

fn by_rule_id(suppressed: &[Suppression]) -> HashMap<&str, &Suppression> {
    suppressed.iter().map(|s| (s.rule_id.as_str(), s)).collect()
}

#[test]
fn inline_same_line_and_line_above_suppress_only_matching_id() {
    let mut files = HashMap::new();
    files.insert("inline.txt", fixture("inline.txt"));

    let findings = vec![
        finding("secrets.alpha", "inline.txt", 1),
        finding("secrets.beta", "inline.txt", 3),
        finding("secrets.gamma", "inline.txt", 4),
        finding("secrets.delta", "inline.txt", 4),
    ];
    let delta_fp = findings[3].fingerprint.clone();

    let (remaining, suppressed) = apply(findings, text_of(files), None);

    // `secrets.delta` shares line 4 with a comment for `secrets.gamma`, so it
    // is the only Finding left.
    assert_eq!(remaining.len(), 1, "remaining: {remaining:#?}");
    assert_eq!(remaining[0].rule_id, "secrets.delta");
    assert_eq!(remaining[0].fingerprint, delta_fp);

    assert_eq!(suppressed.len(), 3, "suppressed: {suppressed:#?}");
    let by_id = by_rule_id(&suppressed);

    let alpha = by_id["secrets.alpha"];
    assert_eq!(alpha.source, "zwei-ignore inline.txt:1");
    assert_eq!(alpha.reason, "legacy token, rotation blocked");

    let beta = by_id["secrets.beta"];
    assert_eq!(beta.source, "zwei-ignore inline.txt:2");
    assert_eq!(beta.reason, "accepted after security review");

    let gamma = by_id["secrets.gamma"];
    assert_eq!(gamma.source, "zwei-ignore inline.txt:4");
    assert_eq!(gamma.reason, "unrelated id");

    assert_eq!(remaining.len() + suppressed.len(), 4);
}

#[test]
fn no_reason_wrong_id_or_two_lines_above_suppress_nothing() {
    let mut files = HashMap::new();
    files.insert("no_suppress.txt", fixture("no_suppress.txt"));

    let findings = vec![
        // Marker without a reason.
        finding("secrets.alpha", "no_suppress.txt", 1),
        // Marker with a different Rule id.
        finding("secrets.delta", "no_suppress.txt", 3),
        // Marker two lines above the Finding.
        finding("secrets.gamma", "no_suppress.txt", 6),
    ];

    let (remaining, suppressed) = apply(findings, text_of(files), None);

    assert_eq!(suppressed.len(), 0, "suppressed: {suppressed:#?}");
    assert_eq!(remaining.len(), 3, "remaining: {remaining:#?}");
    let mut ids: Vec<&str> = remaining.iter().map(|f| f.rule_id.as_str()).collect();
    ids.sort_unstable();
    assert_eq!(ids, vec!["secrets.alpha", "secrets.delta", "secrets.gamma"]);
}

#[test]
fn zweiignore_globs_and_negation_carry_comment_reason() {
    let findings = vec![
        finding("secrets.one", "app.generated.log", 1),
        finding("secrets.two", "keep.generated.log", 1),
        finding("secrets.three", "build/out.js", 1),
        finding("secrets.four", "src/app.ts", 1),
    ];
    let one_fp = findings[0].fingerprint.clone();
    let three_fp = findings[2].fingerprint.clone();

    let (remaining, suppressed) = apply(
        findings,
        text_of(HashMap::new()),
        Some(&fixture("zweiignore.txt")),
    );

    // `keep.generated.log` is re-included by negation; `src/app.ts` is not
    // matched at all.
    assert_eq!(remaining.len(), 2, "remaining: {remaining:#?}");
    let mut ids: Vec<&str> = remaining.iter().map(|f| f.rule_id.as_str()).collect();
    ids.sort_unstable();
    assert_eq!(ids, vec!["secrets.four", "secrets.two"]);

    assert_eq!(suppressed.len(), 2, "suppressed: {suppressed:#?}");
    let by_id = by_rule_id(&suppressed);

    let one = by_id["secrets.one"];
    assert_eq!(one.fingerprint, one_fp);
    assert_eq!(one.source, ".zweiignore: *.generated.log");
    assert_eq!(one.reason, "generated files, safe to ignore");

    let three = by_id["secrets.three"];
    assert_eq!(three.fingerprint, three_fp);
    assert_eq!(three.source, ".zweiignore: build/");
    assert_eq!(three.reason, "build output");

    assert_eq!(remaining.len() + suppressed.len(), 4);
}

#[test]
fn comment_closers_and_trailing_spaces_are_not_reasons() {
    let mut files = HashMap::new();
    files.insert("closers.txt", fixture("closers.txt"));

    let findings = vec![
        finding("secrets.a", "closers.txt", 1),
        finding("secrets.b", "closers.txt", 2),
        finding("secrets.c", "closers.txt", 3),
        finding("secrets.d", "closers.txt", 4),
    ];

    let (remaining, suppressed) = apply(findings, text_of(files), None);

    // `secrets.a`, `secrets.b` and `secrets.c` are followed only by a comment
    // closer or trailing spaces, so their markers carry no reason.
    assert_eq!(remaining.len(), 3, "remaining: {remaining:#?}");
    let mut ids: Vec<&str> = remaining.iter().map(|f| f.rule_id.as_str()).collect();
    ids.sort_unstable();
    assert_eq!(ids, vec!["secrets.a", "secrets.b", "secrets.c"]);

    assert_eq!(suppressed.len(), 1, "suppressed: {suppressed:#?}");
    let d = &suppressed[0];
    assert_eq!(d.rule_id, "secrets.d");
    assert_eq!(d.source, "zwei-ignore closers.txt:4");
    assert_eq!(d.reason, "alasan");

    assert_eq!(remaining.len() + suppressed.len(), 4);
}

#[test]
fn multiple_markers_on_one_line_suppress_each_with_own_reason() {
    let mut files = HashMap::new();
    files.insert("multi.txt", fixture("multi.txt"));

    let findings = vec![
        finding("secrets.one", "multi.txt", 1),
        finding("secrets.two", "multi.txt", 1),
    ];

    let (remaining, suppressed) = apply(findings, text_of(files), None);

    assert_eq!(remaining.len(), 0, "remaining: {remaining:#?}");
    assert_eq!(suppressed.len(), 2, "suppressed: {suppressed:#?}");
    let by_id = by_rule_id(&suppressed);

    assert_eq!(by_id["secrets.one"].reason, "r1");
    assert_eq!(by_id["secrets.two"].reason, "r2");

    assert_eq!(remaining.len() + suppressed.len(), 2);
}

#[test]
fn zweiignore_indented_hash_is_a_pattern_not_a_reason() {
    let findings = vec![
        finding("secrets.one", "  #foo", 1),
        finding("secrets.two", "bar.txt", 1),
    ];

    let (remaining, suppressed) = apply(
        findings,
        text_of(HashMap::new()),
        Some(&fixture("zweiignore_leading.txt")),
    );

    // `  #foo` is a pattern (not a comment) and suppresses the file literally
    // named `  #foo`, carrying the comment above it as its reason.
    assert_eq!(remaining.len(), 0, "remaining: {remaining:#?}");
    assert_eq!(suppressed.len(), 2, "suppressed: {suppressed:#?}");
    let by_id = by_rule_id(&suppressed);

    let one = by_id["secrets.one"];
    assert_eq!(one.source, ".zweiignore:   #foo");
    assert_eq!(one.reason, "reason for the indented pattern");

    // `  #foo` was not consumed as a reason for the next pattern.
    let two = by_id["secrets.two"];
    assert_eq!(two.source, ".zweiignore: bar.txt");
    assert_eq!(two.reason, "");

    assert_eq!(remaining.len() + suppressed.len(), 2);
}

#[test]
fn finding_without_location_is_never_suppressed() {
    let mut files = HashMap::new();
    files.insert("inline.txt", fixture("inline.txt"));

    let findings = vec![
        Finding::new(
            "secrets.alpha",
            Area::Code,
            Category::Secrets,
            Severity::High,
            Exposure::Internet,
            "no secrets in source",
        )
        .fail(),
    ];

    let (remaining, suppressed) = apply(findings, text_of(files), Some(&fixture("zweiignore.txt")));

    assert_eq!(suppressed.len(), 0, "suppressed: {suppressed:#?}");
    assert_eq!(remaining.len(), 1, "remaining: {remaining:#?}");
    assert_eq!(remaining[0].rule_id, "secrets.alpha");
}
