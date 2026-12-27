use zwei_core::score::hardening_score;
use zwei_core::{Area, Category, Confidence, Exposure, Finding, Severity, Status};

fn finding(area: Area, severity: Severity, status: Status) -> Finding {
    Finding {
        rule_id: "test.rule".to_string(),
        fingerprint: String::new(),
        area,
        category: Category::Ssh,
        severity,
        status,
        confidence: Confidence::High,
        exposure: Exposure::Local,
        assumptions: vec![],
        title: String::new(),
        description: String::new(),
        evidence: vec![],
        remediation: String::new(),
        location: None,
        http: None,
        cwe: vec![],
        owasp: vec![],
        cvss: None,
        needs_root: false,
        service: None,
    }
}

#[test]
fn all_pass_is_one_hundred() {
    let findings = vec![
        finding(Area::Host, Severity::Critical, Status::Pass),
        finding(Area::Host, Severity::Low, Status::Pass),
    ];
    assert_eq!(hardening_score(&findings, Area::Host), Some(100));
}

#[test]
fn weighted_mix() {
    let findings = vec![
        finding(Area::Host, Severity::High, Status::Pass),
        finding(Area::Host, Severity::Medium, Status::Fail),
        finding(Area::Host, Severity::Low, Status::Pass),
    ];
    assert_eq!(hardening_score(&findings, Area::Host), Some(70));
}

#[test]
fn pass_medium_fail_high_is_thirty_three() {
    let findings = vec![
        finding(Area::Host, Severity::Medium, Status::Pass),
        finding(Area::Host, Severity::High, Status::Fail),
    ];
    assert_eq!(hardening_score(&findings, Area::Host), Some(33));
}

#[test]
fn pass_critical_fail_medium_is_seventy_seven() {
    let findings = vec![
        finding(Area::Host, Severity::Critical, Status::Pass),
        finding(Area::Host, Severity::Medium, Status::Fail),
    ];
    assert_eq!(hardening_score(&findings, Area::Host), Some(77));
}

#[test]
fn only_info_and_skipped_is_none() {
    let findings = vec![
        finding(Area::Host, Severity::Info, Status::Info),
        finding(Area::Host, Severity::Low, Status::Skipped),
        finding(Area::Host, Severity::High, Status::Error),
    ];
    assert_eq!(hardening_score(&findings, Area::Host), None);
}

#[test]
fn code_area_is_none() {
    let findings = vec![
        finding(Area::Code, Severity::High, Status::Pass),
        finding(Area::Code, Severity::High, Status::Fail),
    ];
    assert_eq!(hardening_score(&findings, Area::Code), None);
    assert_eq!(hardening_score(&findings, Area::Web), None);
    assert_eq!(hardening_score(&findings, Area::CloudAccount), None);
}

#[test]
fn coding_agents_area_is_scored() {
    let findings = vec![
        finding(Area::CodingAgents, Severity::High, Status::Pass),
        finding(Area::CodingAgents, Severity::Medium, Status::Fail),
    ];
    assert_eq!(hardening_score(&findings, Area::CodingAgents), Some(67));
}

#[test]
fn only_other_area_findings_are_ignored() {
    let findings = vec![
        finding(Area::Code, Severity::Critical, Status::Pass),
        finding(Area::Host, Severity::Critical, Status::Pass),
    ];
    assert_eq!(hardening_score(&findings, Area::Host), Some(100));
}
