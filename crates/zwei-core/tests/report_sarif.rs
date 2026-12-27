//! Acceptance tests for M5.3: SARIF 2.1.0 output (`report::sarif::to_sarif`).

use serde_json::Value;
use zwei_core::fingerprint::Matched;
use zwei_core::report::sarif::to_sarif;
use zwei_core::{
    Area, Category, Confidence, Exposure, Finding, Location, REPORT_VERSION, Report, Severity,
    Target,
};

fn report(findings: Vec<Finding>) -> Report {
    Report {
        version: REPORT_VERSION,
        zwei_version: "1.2.3".to_string(),
        targets: vec![Target::Codebase {
            path: ".".to_string(),
            git_commit: None,
            files_scanned: 1,
            coverage: zwei_core::Coverage::default(),
        }],
        started_at: 0,
        finished_at: 1,
        findings,
        attack_paths: vec![],
        baseline_hidden: None,
        applied_context: vec![],
        suppressed: vec![],
    }
}

fn loc(file: &str, line: u32, column: u32) -> Location {
    Location {
        file: file.to_string(),
        line,
        column,
        snippet: vec!["SNIPPET_LINE_FAKE".to_string()],
    }
}

fn code(rule: &str, sev: Severity, file: &str, matched: &str) -> Finding {
    Finding::new(
        rule,
        Area::Code,
        Category::Secrets,
        sev,
        Exposure::Repo,
        &format!("Title of {rule}"),
    )
    .describe("Why it matters")
    .fix("Rotate [it] \\ now")
    .cwe("CWE-798")
    .evidence("EVIDENCE_LINE_FAKE")
    .place(loc(file, 3, 5))
    .matched(Matched::Plain(matched))
    .fail()
}

fn bare(rule: &str, area: Area) -> Finding {
    Finding::new(
        rule,
        area,
        Category::Secrets,
        Severity::High,
        Exposure::Repo,
        "T",
    )
    .info()
}

fn sarif(r: &Report) -> Value {
    serde_json::from_str(&to_sarif(r)).expect("valid JSON")
}

fn results(v: &Value) -> &Vec<Value> {
    v["runs"][0]["results"].as_array().expect("results")
}

fn rules(v: &Value) -> &Vec<Value> {
    v["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .expect("rules")
}

fn nonempty(v: &Value) -> bool {
    v.as_str()
        .is_some_and(|s| !s.is_empty() && s.chars().count() <= 1024)
}

#[test]
fn full_report_has_required_structure() {
    let v = sarif(&report(vec![
        code("secrets.b", Severity::High, "src/b.js", "one"),
        code("secrets.a", Severity::Low, "src/a.js", "two"),
    ]));
    assert_eq!(
        v["$schema"],
        "https://json.schemastore.org/sarif-2.1.0.json"
    );
    assert_eq!(v["version"], "2.1.0");
    assert_eq!(v["runs"].as_array().unwrap().len(), 1);
    let run = &v["runs"][0];
    let driver = &run["tool"]["driver"];
    assert_eq!(driver["name"], "zweihander");
    assert_eq!(driver["semanticVersion"], "1.2.3");
    assert_eq!(
        driver["informationUri"],
        "https://github.com/aangwijaya/zweihander"
    );
    assert_eq!(run["automationDetails"]["id"], "zweihander/");

    let rs = rules(&v);
    let ids: Vec<&str> = rs.iter().map(|r| r["id"].as_str().unwrap()).collect();
    assert_eq!(ids, ["secrets.a", "secrets.b"]);
    for r in rs {
        assert!(nonempty(&r["name"]));
        assert!(nonempty(&r["shortDescription"]["text"]));
        assert!(nonempty(&r["fullDescription"]["text"]));
        assert!(nonempty(&r["help"]["text"]));
        assert!(r["defaultConfiguration"]["level"].is_string());
        let tags = r["properties"]["tags"].as_array().unwrap();
        assert!(tags.len() <= 10);
        let tags: Vec<&str> = tags.iter().map(|t| t.as_str().unwrap()).collect();
        assert!(tags.contains(&"security"));
        assert!(tags.contains(&"external/cwe/cwe-798"));
        assert!(tags.contains(&"secrets"));
        assert!(r["properties"]["precision"].is_string());
    }

    let res = results(&v);
    assert_eq!(res.len(), 2);
    for r in res {
        let idx = r["ruleIndex"].as_u64().unwrap() as usize;
        assert_eq!(rs[idx]["id"], r["ruleId"]);
        assert!(nonempty(&r["message"]["text"]));
        assert_eq!(r["locations"].as_array().unwrap().len(), 1);
        let l = &r["locations"][0]["physicalLocation"];
        assert_eq!(l["artifactLocation"]["uriBaseId"], "%SRCROOT%");
        assert_eq!(l["region"]["startLine"], 3);
        assert_eq!(l["region"]["startColumn"], 5);
        assert_eq!(l["region"]["endLine"], 3);
        assert_eq!(l["region"]["endColumn"], 6);
        assert!(r["partialFingerprints"]["zweiFingerprint/v1"].is_string());
        assert_eq!(r["properties"]["exposure"], "repo");
        assert!(r["properties"]["assumptions"].is_array());
        assert!(r["properties"]["confidence"].is_string());
    }
    assert_eq!(res[0]["ruleId"], "secrets.b");
    assert_eq!(res[0]["properties"]["severity"], "high");
    assert_eq!(
        res[0]["message"]["text"],
        "Title of secrets.b. Rotate \\[it\\] \\\\ now"
    );
}

#[test]
fn levels_severity_and_precision_are_mapped() {
    let cases = [
        (Severity::Critical, "error", Some("9.5")),
        (Severity::High, "error", Some("8.0")),
        (Severity::Medium, "warning", Some("5.5")),
        (Severity::Low, "note", Some("2.0")),
        (Severity::Info, "note", None),
    ];
    for (sev, level, score) in cases {
        let v = sarif(&report(vec![code("r.x", sev, "a.js", "m")]));
        assert_eq!(results(&v)[0]["level"], level, "{sev:?}");
        let rule = &rules(&v)[0];
        assert_eq!(rule["defaultConfiguration"]["level"], level);
        match score {
            Some(s) => assert_eq!(rule["properties"]["security-severity"], s),
            None => assert!(rule["properties"].get("security-severity").is_none()),
        }
    }
    let precisions = [
        (Confidence::Confirmed, "very-high"),
        (Confidence::High, "high"),
        (Confidence::Medium, "medium"),
        (Confidence::Low, "low"),
    ];
    for (c, p) in precisions {
        let mut f = code("r.x", Severity::High, "a.js", "m");
        f.confidence = c;
        let v = sarif(&report(vec![f]));
        assert_eq!(rules(&v)[0]["properties"]["precision"], p);
    }
}

#[test]
fn rule_with_two_severities_uses_the_highest() {
    let v = sarif(&report(vec![
        code("r.x", Severity::Low, "a.js", "1"),
        code("r.x", Severity::Critical, "b.js", "2"),
        code("r.x", Severity::Medium, "c.js", "3"),
    ]));
    assert_eq!(rules(&v).len(), 1);
    assert_eq!(rules(&v)[0]["properties"]["security-severity"], "9.5");
    assert_eq!(rules(&v)[0]["defaultConfiguration"]["level"], "error");
    let levels: Vec<&str> = results(&v)
        .iter()
        .map(|r| r["level"].as_str().unwrap())
        .collect();
    assert_eq!(levels, ["note", "error", "warning"]);
}

#[test]
fn only_failed_code_findings_are_included() {
    let mut agent = code("agent.x", Severity::High, "a.js", "m");
    agent.area = Area::CodingAgents;
    let mut pass = code("r.p", Severity::High, "a.js", "m");
    pass.status = zwei_core::Status::Pass;
    let v = sarif(&report(vec![
        agent,
        pass,
        bare("r.i", Area::Code),
        Finding::new(
            "r.s",
            Area::Code,
            Category::Secrets,
            Severity::High,
            Exposure::Repo,
            "T",
        )
        .skipped("why"),
        Finding::new(
            "r.e",
            Area::Code,
            Category::Secrets,
            Severity::High,
            Exposure::Repo,
            "T",
        )
        .error("boom"),
        code("r.keep", Severity::High, "a.js", "m"),
    ]));
    assert_eq!(results(&v).len(), 1);
    assert_eq!(rules(&v).len(), 1);
    assert_eq!(results(&v)[0]["ruleId"], "r.keep");

    let empty = sarif(&report(vec![]));
    assert_eq!(empty["version"], "2.1.0");
    assert_eq!(results(&empty).len(), 0);
    assert_eq!(rules(&empty).len(), 0);
}

#[test]
fn uris_are_relative_and_percent_encoded() {
    let f = |file: &str| {
        let v = sarif(&report(vec![code("r.x", Severity::High, file, "m")]));
        results(&v)[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert_eq!(f("src/my file.js"), "src/my%20file.js");
    assert_eq!(f("a#b/c%d?e.js"), "a%23b/c%25d%3Fe.js");
    assert_eq!(f("dir/café.js"), "dir/caf%C3%A9.js");
    assert_eq!(f("ok-._~/x.js"), "ok-._~/x.js");
    assert_eq!(f("a\\b.js"), "a%5Cb.js", "a backslash is a file name here");
    assert_eq!(f("./src/x.js"), "src/x.js");
    assert_eq!(f("/src/x.js"), "src/x.js");

    let mut z = code("r.x", Severity::High, "a.js", "m");
    z.location.as_mut().unwrap().line = 0;
    z.location.as_mut().unwrap().column = 0;
    let v = sarif(&report(vec![z]));
    let region = &results(&v)[0]["locations"][0]["physicalLocation"]["region"];
    assert_eq!(region["startLine"], 1);
    assert_eq!(region["startColumn"], 1);
    assert_eq!(region["endLine"], 1);
    assert_eq!(region["endColumn"], 2);

    let mut n = code("r.x", Severity::High, "a.js", "m");
    n.location = None;
    let v = sarif(&report(vec![n]));
    let pl = &results(&v)[0]["locations"][0]["physicalLocation"];
    assert_eq!(pl["artifactLocation"]["uri"], ".gitignore");
    assert_eq!(pl["artifactLocation"]["uriBaseId"], "%SRCROOT%");
    assert_eq!(pl["region"]["startLine"], 1);
    assert_eq!(pl["region"]["startColumn"], 1);
}

#[test]
fn equal_fingerprints_are_numbered_in_order() {
    let a = code("r.x", Severity::High, "a.js", "same");
    let b = code("r.x", Severity::High, "a.js", "same");
    let other = code("r.x", Severity::High, "b.js", "other");
    assert_eq!(a.fingerprint, b.fingerprint);
    let r = report(vec![a.clone(), other.clone(), b]);
    let first = to_sarif(&r);
    assert_eq!(first, to_sarif(&r), "output is stable");
    let v: Value = serde_json::from_str(&first).unwrap();
    let hashes: Vec<String> = results(&v)
        .iter()
        .map(|x| {
            x["partialFingerprints"]["primaryLocationLineHash"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    assert_eq!(
        hashes,
        [
            format!("{}:1", a.fingerprint),
            format!("{}:1", other.fingerprint),
            format!("{}:2", a.fingerprint),
        ]
    );
    assert_eq!(
        results(&v)[0]["partialFingerprints"]["zweiFingerprint/v1"],
        a.fingerprint.as_str()
    );
}

#[test]
fn evidence_and_snippet_never_appear() {
    let out = to_sarif(&report(vec![code("r.x", Severity::High, "a.js", "m")]));
    assert!(!out.contains("EVIDENCE_LINE_FAKE"));
    assert!(!out.contains("SNIPPET_LINE_FAKE"));
}

#[test]
fn rule_text_and_tags_keep_the_github_limits() {
    let mut f = code("r.x", Severity::High, "a.js", "m");
    f.title = "é".repeat(3000);
    f.description = "é".repeat(3000);
    f.remediation = "é".repeat(3000);
    f.cwe = (1..=20).map(|n| format!("CWE-{n}")).collect();
    let v = sarif(&report(vec![f]));
    let rule = &rules(&v)[0];
    for key in ["shortDescription", "fullDescription", "help"] {
        let text = rule[key]["text"].as_str().unwrap();
        assert_eq!(text.chars().count(), 1024, "{key}");
    }
    assert_eq!(rule["properties"]["tags"].as_array().unwrap().len(), 10);
}

#[test]
fn missing_texts_fall_back_and_assumptions_are_kept() {
    let mut f = code("r.x", Severity::High, "a.js", "m");
    f.description = String::new();
    f.remediation = " ".to_string();
    f.assumptions = vec!["assumed public".to_string()];
    let v = sarif(&report(vec![f]));
    assert_eq!(rules(&v)[0]["fullDescription"]["text"], "Title of r.x");
    assert_eq!(rules(&v)[0]["help"]["text"], "Title of r.x");
    let r = &results(&v)[0];
    assert_eq!(r["message"]["text"], "Title of r.x");
    assert_eq!(r["properties"]["assumptions"][0], "assumed public");
}
