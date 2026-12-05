//! Hardening Score: a 0-100 value from passed vs failed Rules in one Area.

use crate::{Area, Finding, Severity, Status};

/// Weight of a Severity in the Hardening Score.
fn weight(severity: Severity) -> u64 {
    match severity {
        Severity::Info | Severity::Low => 1,
        Severity::Medium => 3,
        Severity::High => 6,
        Severity::Critical => 10,
    }
}

/// Hardening Score for one Area, or `None` when the Area has no pass/fail
/// Rules or is not Host/Coding Agents.
///
/// Only `pass` and `fail` Findings count. Score = passed weight ÷ total weight
/// × 100, rounded to the nearest integer.
pub fn hardening_score(findings: &[Finding], area: Area) -> Option<u8> {
    match area {
        Area::Host | Area::CodingAgents => {}
        _ => return None,
    }

    let mut passed: u64 = 0;
    let mut total: u64 = 0;
    for finding in findings.iter().filter(|f| f.area == area) {
        let w = weight(finding.severity);
        match finding.status {
            Status::Pass => {
                passed += w;
                total += w;
            }
            Status::Fail => {
                total += w;
            }
            _ => {}
        }
    }

    if total == 0 {
        return None;
    }

    Some(((passed * 100 + total / 2) / total) as u8)
}
