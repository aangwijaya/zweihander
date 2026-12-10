//! M5.1: `summary` (matrix, top_outside, display_order, scores, names) and
//! `text::escape_invisible`, through the public API.

use std::collections::HashSet;

use zwei_core::summary::{
    EXPOSURES, SEVERITIES, area_name, category_name, display_order, matrix, scores, top_outside,
};
use zwei_core::text::escape_invisible;
use zwei_core::{Area, Category, Confidence, Exposure, Finding, Location, Severity, Status};

fn make(
    rule: &str,
    area: Area,
    severity: Severity,
    exposure: Exposure,
    status: Status,
    confidence: Confidence,
) -> Finding {
    let b = Finding::new(rule, area, Category::Config, severity, exposure, "t")
        .confidence(confidence)
        .cwe("CWE-1");
    match status {
        Status::Pass => b.pass(),
        Status::Fail => b.fail(),
        Status::Info => b.info(),
        Status::Skipped => b.skipped("why"),
        Status::Error => b.error("boom"),
    }
}

fn fail(rule: &str, severity: Severity, exposure: Exposure) -> Finding {
    make(
        rule,
        Area::Code,
        severity,
        exposure,
        Status::Fail,
        Confidence::High,
    )
}

fn at(mut f: Finding, file: &str, line: u32) -> Finding {
    f.location = Some(Location {
        file: file.to_string(),
        line,
        column: 1,
        snippet: vec![],
    });
    f
}

const ALL_STATUS: [Status; 5] = [
    Status::Pass,
    Status::Fail,
    Status::Info,
    Status::Skipped,
    Status::Error,
];

#[test]
fn constants_are_ordered() {
    assert_eq!(
        SEVERITIES,
        [
            Severity::Critical,
            Severity::High,
            Severity::Medium,
            Severity::Low,
            Severity::Info
        ]
    );
    assert_eq!(
        EXPOSURES,
        [
            Exposure::Internet,
            Exposure::Repo,
            Exposure::Content,
            Exposure::Network,
            Exposure::Local
        ]
    );
}

#[test]
fn matrix_counts_only_failed_per_cell() {
    let mut findings = Vec::new();
    for (r, e) in EXPOSURES.iter().enumerate() {
        for (c, s) in SEVERITIES.iter().enumerate() {
            // r + c + 1 failed Findings in the cell, plus one of every other status.
            for n in 0..(r + c + 1) {
                findings.push(fail(&format!("r{r}{c}{n}"), *s, *e));
            }
            for st in ALL_STATUS.into_iter().filter(|st| *st != Status::Fail) {
                findings.push(make("x", Area::Code, *s, *e, st, Confidence::High));
            }
        }
    }
    let m = matrix(&findings);
    for (r, row) in m.iter().enumerate() {
        for (c, cell) in row.iter().enumerate() {
            assert_eq!(*cell, r + c + 1, "cell {r},{c}");
        }
    }
    assert_eq!(matrix(&[]), [[0; 5]; 5]);
}

#[test]
fn top_outside_is_failed_outside_only_and_sorted() {
    let mut findings = Vec::new();
    for e in EXPOSURES {
        for s in SEVERITIES {
            for st in ALL_STATUS {
                findings.push(make("any", Area::Code, s, e, st, Confidence::High));
            }
        }
    }
    findings.push(at(
        fail("b.rule", Severity::High, Exposure::Repo),
        "b.rs",
        1,
    ));
    findings.push(at(
        fail("a.rule", Severity::High, Exposure::Repo),
        "z.rs",
        9,
    ));
    findings.push(at(
        fail("a.rule", Severity::High, Exposure::Repo),
        "z.rs",
        2,
    ));
    findings.push(at(
        fail("a.rule", Severity::High, Exposure::Repo),
        "a.rs",
        50,
    ));
    let mut low_conf = fail("0.rule", Severity::High, Exposure::Internet);
    low_conf.confidence = Confidence::Low;
    findings.push(low_conf);
    let mut confirmed = fail("zz.rule", Severity::High, Exposure::Content);
    confirmed.confidence = Confidence::Confirmed;
    findings.push(confirmed);

    let top = top_outside(&findings, 1000);
    assert!(
        top.iter()
            .all(|f| f.status == Status::Fail && f.exposure.is_outside())
    );
    // 3 outside exposures x 5 severities from the grid, plus 6 added.
    assert_eq!(top.len(), 15 + 6);
    // Critical first, then High: Confirmed, then High confidence by rule id,
    // path, line; Low confidence last among High.
    assert_eq!(top[0].severity, Severity::Critical);
    let highs: Vec<_> = top
        .iter()
        .filter(|f| f.severity == Severity::High)
        .collect();
    let keys: Vec<_> = highs
        .iter()
        .map(|f| {
            let loc = f
                .location
                .as_ref()
                .map(|l| (l.file.as_str(), l.line))
                .unwrap_or(("", 0));
            (f.rule_id.as_str(), f.confidence, loc)
        })
        .collect();
    assert_eq!(
        keys,
        vec![
            ("zz.rule", Confidence::Confirmed, ("", 0)),
            ("a.rule", Confidence::High, ("a.rs", 50)),
            ("a.rule", Confidence::High, ("z.rs", 2)),
            ("a.rule", Confidence::High, ("z.rs", 9)),
            ("any", Confidence::High, ("", 0)),
            ("any", Confidence::High, ("", 0)),
            ("any", Confidence::High, ("", 0)),
            ("b.rule", Confidence::High, ("b.rs", 1)),
            ("0.rule", Confidence::Low, ("", 0)),
        ]
    );

    assert_eq!(top_outside(&findings, 3).len(), 3);
    assert!(top_outside(&findings, 0).is_empty());
    let only_inside = vec![fail("x", Severity::Critical, Exposure::Local)];
    assert!(top_outside(&only_inside, 5).is_empty());
}

#[test]
fn display_order_follows_the_spec() {
    let f = |rule: &str, area, sev, exp, st, conf| make(rule, area, sev, exp, st, conf);
    let hi = Confidence::High;
    let expected = vec![
        // Outside first; Fail before Error, Skipped, Info, Pass.
        f(
            "a",
            Area::Code,
            Severity::Critical,
            Exposure::Repo,
            Status::Fail,
            hi,
        ),
        f(
            "a",
            Area::Code,
            Severity::Low,
            Exposure::Repo,
            Status::Fail,
            hi,
        ),
        f(
            "a",
            Area::Code,
            Severity::Critical,
            Exposure::Repo,
            Status::Error,
            hi,
        ),
        f(
            "a",
            Area::Code,
            Severity::Critical,
            Exposure::Repo,
            Status::Skipped,
            hi,
        ),
        f(
            "a",
            Area::Code,
            Severity::Critical,
            Exposure::Repo,
            Status::Info,
            hi,
        ),
        f(
            "a",
            Area::Code,
            Severity::Critical,
            Exposure::Repo,
            Status::Pass,
            hi,
        ),
        // Inside, after every Outside one.
        f(
            "a",
            Area::Code,
            Severity::Critical,
            Exposure::Local,
            Status::Fail,
            hi,
        ),
    ];
    // Severity before confidence, confidence before Area, Area before rule id.
    let mut tie = vec![
        f(
            "b",
            Area::Code,
            Severity::High,
            Exposure::Network,
            Status::Fail,
            Confidence::Low,
        ),
        f(
            "b",
            Area::Code,
            Severity::High,
            Exposure::Network,
            Status::Fail,
            hi,
        ),
        f(
            "a",
            Area::CodingAgents,
            Severity::High,
            Exposure::Network,
            Status::Fail,
            hi,
        ),
        f(
            "b",
            Area::Code,
            Severity::Medium,
            Exposure::Network,
            Status::Fail,
            Confidence::Confirmed,
        ),
    ];
    let tie_expected = vec![
        tie[1].clone(),
        tie[2].clone(),
        tie[0].clone(),
        tie[3].clone(),
    ];
    tie.sort_by(display_order);
    // Area::Code < Area::CodingAgents so ("b", Code) precedes ("a", CodingAgents).
    assert_eq!(tie, tie_expected);

    let mut shuffled: Vec<Finding> = expected.iter().rev().cloned().collect();
    shuffled.sort_by(display_order);
    assert_eq!(shuffled, expected);

    // Rule id, then path, then line.
    let mut rest = [
        at(fail("r", Severity::Low, Exposure::Repo), "b.rs", 1),
        at(fail("r", Severity::Low, Exposure::Repo), "a.rs", 9),
        at(fail("r", Severity::Low, Exposure::Repo), "a.rs", 3),
        fail("q", Severity::Low, Exposure::Repo),
    ];
    rest.sort_by(display_order);
    let order: Vec<_> = rest
        .iter()
        .map(|f| {
            let l = f.location.as_ref();
            (
                f.rule_id.clone(),
                l.map(|l| l.file.clone()),
                l.map(|l| l.line),
            )
        })
        .collect();
    assert_eq!(
        order,
        vec![
            ("q".to_string(), None, None),
            ("r".to_string(), Some("a.rs".to_string()), Some(3)),
            ("r".to_string(), Some("a.rs".to_string()), Some(9)),
            ("r".to_string(), Some("b.rs".to_string()), Some(1)),
        ]
    );
}

#[test]
fn scores_only_for_areas_that_have_one() {
    assert!(scores(&[]).is_empty());
    let findings = vec![
        fail("a", Severity::Critical, Exposure::Repo),
        make(
            "b",
            Area::CodingAgents,
            Severity::Low,
            Exposure::Local,
            Status::Pass,
            Confidence::High,
        ),
    ];
    let s = scores(&findings);
    for (area, score) in &s {
        assert_eq!(
            Some(*score),
            zwei_core::score::hardening_score(&findings, *area)
        );
    }
    let areas: Vec<Area> = s.iter().map(|(a, _)| *a).collect();
    assert!(areas.contains(&Area::CodingAgents));
    assert!(!areas.contains(&Area::Web));
    assert!(!areas.contains(&Area::Host));
}

#[test]
fn names_are_non_empty_and_unique() {
    let areas = [
        Area::Code,
        Area::CodingAgents,
        Area::Host,
        Area::Web,
        Area::CloudAccount,
    ];
    let names: HashSet<_> = areas.iter().map(|a| area_name(*a)).collect();
    assert_eq!(names.len(), areas.len());
    assert!(names.iter().all(|n| !n.is_empty()));
    assert_eq!(area_name(Area::CodingAgents), "Coding Agents");

    use Category::*;
    let categories = [
        Secrets,
        ClientExposure,
        Config,
        AiLeak,
        LlmApp,
        Cost,
        Auth,
        Crypto,
        Injection,
        Dependencies,
        SupplyChain,
        Inventory,
        Sandbox,
        Permissions,
        Mcp,
        Hooks,
        Credentials,
        LethalTrifecta,
        Accounts,
        Ssh,
        Filesystem,
        Network,
        Kernel,
        Firewall,
        Deploy,
        Headers,
        Tls,
        ExposedFiles,
        Recon,
        Baas,
        Api,
    ];
    let names: HashSet<_> = categories.iter().map(|c| category_name(*c)).collect();
    assert_eq!(names.len(), categories.len());
    assert!(names.iter().all(|n| !n.is_empty()));
    assert_eq!(category_name(LlmApp), "LLM App");
    assert_eq!(category_name(AiLeak), "AI leak");
    assert_eq!(category_name(Mcp), "MCP");
    assert_eq!(category_name(LethalTrifecta), "Lethal Trifecta");
}

#[test]
fn escape_invisible_lives_in_core() {
    assert_eq!(escape_invisible("a\tb"), "a\tb");
    assert_eq!(escape_invisible("\u{202E}x\u{1B}"), r"\u{202E}x\u{1B}");
}
