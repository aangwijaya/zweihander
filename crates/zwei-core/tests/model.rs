use serde_json::{Value, json};
use zwei_core::{
    Area, AttackPath, AttackStep, Category, Confidence, Exposure, Finding, HostInfo, HttpEvidence,
    Location, REPORT_VERSION, Report, ScanEvent, Severity, Status, Suppression, Target,
};

fn code_finding() -> Finding {
    Finding {
        rule_id: "secrets.github_pat".to_string(),
        fingerprint: "ab12cd34".to_string(),
        area: Area::Code,
        category: Category::Secrets,
        severity: Severity::High,
        status: Status::Fail,
        confidence: Confidence::Medium,
        exposure: Exposure::Internet,
        assumptions: vec!["repo is public".to_string()],
        title: "No secrets in source".to_string(),
        description: "A token in source can be read by anyone with the repo.".to_string(),
        evidence: vec!["ghp_…(40)".to_string()],
        remediation: "Rotate the token and load it from the environment.".to_string(),
        location: Some(Location {
            file: "src/config.ts".to_string(),
            line: 12,
            column: 7,
            snippet: vec![
                "const a = 1;".to_string(),
                "const token = \"ghp_…(40)\";".to_string(),
            ],
        }),
        http: Some(HttpEvidence {
            method: "GET".to_string(),
            url: "https://staging.example.test/.env".to_string(),
            status: 200,
            request_headers: vec!["Accept: */*".to_string()],
            response_headers: vec!["Content-Type: text/plain".to_string()],
            body_excerpt: "API_KEY=FAKE…(32)".to_string(),
        }),
        cwe: vec!["CWE-798".to_string()],
        owasp: vec!["A07:2021".to_string()],
        cvss: Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N".to_string()),
        needs_root: false,
        service: Some("postgres".to_string()),
    }
}

fn host_finding() -> Finding {
    Finding {
        rule_id: "ssh.permit_root_login".to_string(),
        fingerprint: "ef56".to_string(),
        area: Area::Host,
        category: Category::Ssh,
        severity: Severity::Critical,
        status: Status::Pass,
        confidence: Confidence::Confirmed,
        exposure: Exposure::Local,
        assumptions: vec![],
        title: "SSH root login restricted".to_string(),
        description: String::new(),
        evidence: vec![],
        remediation: String::new(),
        location: None,
        http: None,
        cwe: vec!["CWE-250".to_string()],
        owasp: vec![],
        cvss: None,
        needs_root: true,
        service: None,
    }
}

fn codebase_target() -> Target {
    Target::Codebase {
        path: "/work/app".to_string(),
        git_commit: Some("deadbeef".to_string()),
        files_scanned: 42,
        coverage: zwei_core::Coverage::default(),
    }
}

fn host_target() -> Target {
    Target::Host(HostInfo {
        hostname: "web-01".to_string(),
        os: "Debian GNU/Linux 13".to_string(),
        kernel: "6.12.0".to_string(),
        euid: 0,
    })
}

fn full_report() -> Report {
    Report {
        version: REPORT_VERSION,
        zwei_version: "0.1.0".to_string(),
        targets: vec![codebase_target(), host_target()],
        started_at: 1_700_000_000,
        finished_at: 1_700_000_042,
        findings: vec![code_finding(), host_finding()],
        attack_paths: vec![AttackPath {
            id: "ap-1".to_string(),
            entry: Exposure::Internet,
            target_asset: "cred.db".to_string(),
            title: "Database password in the repo".to_string(),
            attacker: "Anyone who can read the repo".to_string(),
            missing_control: "Secrets kept out of source".to_string(),
            impact: "Reads every row".to_string(),
            steps: vec![AttackStep {
                fingerprints: vec!["ab12cd34".to_string()],
                gains: "cred.db".to_string(),
                technique: "T1552.001".to_string(),
                text: "Read the database URL in src/config.ts".to_string(),
            }],
            score: 80,
            confidence: Confidence::Medium,
            break_here: "Rotate the token".to_string(),
            assumptions: vec!["this repo runs on this host".to_string()],
            needs_manual_pentest: true,
        }],
        baseline_hidden: Some(3),
        applied_context: vec!["repo_visibility = \"private\"".to_string()],
        suppressed: vec![Suppression {
            fingerprint: "99aa".to_string(),
            rule_id: "secrets.generic".to_string(),
            source: ".zweiignore: fixtures/**".to_string(),
            reason: "test fixtures".to_string(),
        }],
    }
}

#[test]
fn report_with_two_target_kinds_round_trips() {
    let report = full_report();
    let text = serde_json::to_string(&report).unwrap();
    let back: Report = serde_json::from_str(&text).unwrap();
    assert_eq!(back, report);

    let value: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(value["targets"][0]["kind"], "codebase");
    assert_eq!(value["targets"][1]["kind"], "host");
    assert_eq!(value["targets"][1]["hostname"], "web-01");
    assert_eq!(value["findings"][0]["location"]["line"], 12);
    assert_eq!(value["findings"][0]["http"]["status"], 200);
}

#[test]
fn every_scan_event_round_trips_with_type_tag() {
    let events = [
        (
            ScanEvent::Started {
                target: codebase_target(),
                total_rules: 10,
                started_at: 1_700_000_000,
                zwei_version: "0.1.0".to_string(),
            },
            "started",
        ),
        (
            ScanEvent::Progress {
                index: 3,
                rule_id: "ssh.permit_root_login".to_string(),
                rule_name: "SSH root login restricted".to_string(),
            },
            "progress",
        ),
        (
            ScanEvent::Finding {
                finding: code_finding(),
            },
            "finding",
        ),
        (
            ScanEvent::Finished {
                finished_at: 1_700_000_042,
            },
            "finished",
        ),
    ];
    for (event, tag) in events {
        let value = serde_json::to_value(&event).unwrap();
        assert_eq!(value["type"], tag);
        let back: ScanEvent = serde_json::from_value(value).unwrap();
        assert_eq!(back, event);
    }
}

#[test]
fn json_shape_of_enums_and_target() {
    assert_eq!(
        serde_json::to_value(Severity::Critical).unwrap(),
        json!("critical")
    );
    assert_eq!(
        serde_json::to_value(Area::CodingAgents).unwrap(),
        json!("coding_agents")
    );
    assert_eq!(
        serde_json::to_value(Category::AiLeak).unwrap(),
        json!("ai_leak")
    );
    assert_eq!(
        serde_json::to_value(Status::Skipped).unwrap(),
        json!("skipped")
    );
    assert_eq!(
        serde_json::to_value(Confidence::Confirmed).unwrap(),
        json!("confirmed")
    );
    assert_eq!(
        serde_json::to_value(codebase_target()).unwrap(),
        json!({
            "kind": "codebase",
            "path": "/work/app",
            "git_commit": "deadbeef",
            "files_scanned": 42,
            "coverage": {
                "state": "unknown",
                "skipped": {
                    "binary": 0,
                    "minified": 0,
                    "symlink": 0,
                    "too_large": 0,
                    "unreadable": 0,
                    "duplicate": 0,
                    "archive": 0
                },
                "entry_limit": false,
                "depth_limit": false,
                "missed": []
            }
        })
    );
    assert_eq!(
        serde_json::to_value(Target::CodingAgents {
            users: vec!["dev".to_string()],
            platform: "linux".to_string(),
        })
        .unwrap()["kind"],
        "coding_agents"
    );
}

#[test]
fn version_3_fields_are_in_the_json_and_round_trip() {
    let report = full_report();
    assert_eq!(report.version, 3);
    let value = serde_json::to_value(&report).unwrap();
    assert_eq!(value["findings"][0]["service"], "postgres");
    assert_eq!(value["findings"][1]["service"], Value::Null);
    assert_eq!(value["baseline_hidden"], 3);
    let path = &value["attack_paths"][0];
    assert_eq!(path["title"], "Database password in the repo");
    assert_eq!(path["attacker"], "Anyone who can read the repo");
    assert_eq!(path["missing_control"], "Secrets kept out of source");
    assert_eq!(path["impact"], "Reads every row");
    assert_eq!(path["assumptions"], json!(["this repo runs on this host"]));
    assert_eq!(
        path["steps"][0]["text"],
        "Read the database URL in src/config.ts"
    );
    assert_eq!(serde_json::from_value::<Report>(value).unwrap(), report);

    // "no baseline" and "a baseline that hid nothing" are different facts.
    for hidden in [None, Some(0)] {
        let mut report = full_report();
        report.baseline_hidden = hidden;
        let text = serde_json::to_string(&report).unwrap();
        let back: Report = serde_json::from_str(&text).unwrap();
        assert_eq!(back.baseline_hidden, hidden);
    }
}

/// `full_report()` as version `version` wrote it: no version 3 field.
fn old_report(version: u32) -> Value {
    fn drop_fields(value: &mut Value, fields: &[&str]) {
        let map = value.as_object_mut().unwrap();
        for field in fields {
            assert!(map.remove(*field).is_some(), "{field} is written");
        }
    }
    let mut value = serde_json::to_value(full_report()).unwrap();
    value["version"] = json!(version);
    drop_fields(&mut value, &["baseline_hidden"]);
    for finding in value["findings"].as_array_mut().unwrap() {
        drop_fields(finding, &["service"]);
    }
    let path = &mut value["attack_paths"][0];
    drop_fields(
        path,
        &[
            "title",
            "attacker",
            "missing_control",
            "impact",
            "assumptions",
        ],
    );
    drop_fields(&mut path["steps"][0], &["text"]);
    value
}

#[test]
fn reports_of_version_1_and_2_still_open() {
    for version in [1, 2] {
        let old = old_report(version);
        let read: Report = serde_json::from_value(old.clone()).unwrap();
        assert_eq!(read.attack_paths[0].title, "");
        assert_eq!(read.attack_paths[0].steps[0].text, "");

        let mut want = full_report();
        want.findings[0].service = None;
        want.attack_paths.clear();
        want.baseline_hidden = None;
        assert_eq!(read.upgraded(), want, "version {version}");

        // What an old Report claims about a version 3 field is dropped.
        let mut claims = old;
        claims["baseline_hidden"] = json!(5);
        let read: Report = serde_json::from_value(claims).unwrap();
        assert_eq!(read.upgraded().baseline_hidden, None, "version {version}");
    }
}

#[test]
fn current_and_newer_reports_are_not_changed_by_upgraded() {
    for version in [3, 4] {
        let mut report = full_report();
        report.version = version;
        assert_eq!(report.clone().upgraded(), report);
    }
}

/// An older Host Scanner sends Findings without `service`.
#[test]
fn a_finding_event_without_service_still_reads() {
    let event = ScanEvent::Finding {
        finding: host_finding(),
    };
    let mut value = serde_json::to_value(&event).unwrap();
    let finding = value["finding"].as_object_mut().unwrap();
    assert!(finding.remove("service").is_some());
    assert_eq!(serde_json::from_value::<ScanEvent>(value).unwrap(), event);
}

#[test]
fn builder_sets_the_service_and_keeps_the_fingerprint() {
    let builder = || {
        Finding::new(
            "network.exposed_services",
            Area::Host,
            Category::Network,
            Severity::High,
            Exposure::Internet,
            "T",
        )
        .subject(None, "tcp 0.0.0.0:5432")
    };
    let without = builder().fail();
    let with = builder().service("postgres").fail();
    assert_eq!(without.service, None);
    assert_eq!(with.service.as_deref(), Some("postgres"));
    assert_eq!(with.fingerprint, without.fingerprint);
}

#[test]
fn report_without_optional_lists_still_reads() {
    let text = json!({
        "version": 1,
        "zwei_version": "0.1.0",
        "targets": [{"kind": "codebase", "path": ".", "git_commit": null, "files_scanned": 0}],
        "started_at": 1,
        "finished_at": 2,
        "findings": []
    })
    .to_string();
    let report: Report = serde_json::from_str(&text).unwrap();
    assert!(report.attack_paths.is_empty());
    assert!(report.applied_context.is_empty());
    assert!(report.suppressed.is_empty());
    assert_eq!(report.targets.len(), 1);
}

#[test]
fn severity_order() {
    assert!(Severity::Info < Severity::Low);
    assert!(Severity::Low < Severity::Medium);
    assert!(Severity::Medium < Severity::High);
    assert!(Severity::High < Severity::Critical);
    let mut v = vec![
        Severity::Critical,
        Severity::Info,
        Severity::High,
        Severity::Low,
        Severity::Medium,
    ];
    v.sort();
    assert_eq!(
        v,
        vec![
            Severity::Info,
            Severity::Low,
            Severity::Medium,
            Severity::High,
            Severity::Critical
        ]
    );
}

#[test]
fn confidence_order() {
    assert!(Confidence::Low < Confidence::Medium);
    assert!(Confidence::Medium < Confidence::High);
    assert!(Confidence::High < Confidence::Confirmed);
}
