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
            steps: vec![AttackStep {
                fingerprints: vec!["ab12cd34".to_string()],
                gains: "cred.db".to_string(),
                technique: "T1552.001".to_string(),
            }],
            score: 80,
            confidence: Confidence::Medium,
            break_here: "Rotate the token".to_string(),
            needs_manual_pentest: true,
        }],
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
