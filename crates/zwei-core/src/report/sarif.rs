//! SARIF 2.1.0 report for GitHub code scanning.
//!
//! Only Code Findings with status `fail` are written. Evidence, snippets and
//! descriptions of matched content never enter the output: a result message
//! is the title plus the remediation. Suppressions are not written.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::{Area, Confidence, Finding, Report, Severity, Status};

const SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const INFORMATION_URI: &str = "https://github.com/aangwijaya/zweihander";
/// Location used for a Finding that has none: GitHub hides results without one.
const FALLBACK_FILE: &str = ".gitignore";
const MAX_TEXT: usize = 1024;
const MAX_TAGS: usize = 10;

/// Render the Code Findings of `report` as SARIF.
pub fn to_sarif(report: &Report) -> String {
    let findings: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| f.area == Area::Code && f.status == Status::Fail)
        .collect();

    // One entry per rule id, sorted; the Finding with the highest severity
    // (first one on a tie) describes the Rule.
    let mut by_rule: BTreeMap<&str, &Finding> = BTreeMap::new();
    for f in &findings {
        by_rule
            .entry(f.rule_id.as_str())
            .and_modify(|best| {
                if f.severity > best.severity {
                    *best = f;
                }
            })
            .or_insert(f);
    }
    let index: BTreeMap<&str, usize> = by_rule.keys().enumerate().map(|(i, id)| (*id, i)).collect();
    let rules: Vec<Value> = by_rule.values().map(|f| rule(f)).collect();

    let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
    let results: Vec<Value> = findings
        .iter()
        .map(|f| {
            let n = seen.entry(f.fingerprint.as_str()).or_insert(0);
            *n += 1;
            result(f, index[f.rule_id.as_str()], *n)
        })
        .collect();

    let doc = json!({
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "zweihander",
                "semanticVersion": report.zwei_version,
                "informationUri": INFORMATION_URI,
                "rules": rules,
            }},
            "automationDetails": {"id": "zweihander/"},
            "results": results,
        }],
    });
    serde_json::to_string_pretty(&doc).unwrap_or_default()
}

fn level(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    }
}

fn security_severity(severity: Severity) -> Option<&'static str> {
    match severity {
        Severity::Critical => Some("9.5"),
        Severity::High => Some("8.0"),
        Severity::Medium => Some("5.5"),
        Severity::Low => Some("2.0"),
        Severity::Info => None,
    }
}

fn precision(confidence: Confidence) -> &'static str {
    match confidence {
        Confidence::Confirmed => "very-high",
        Confidence::High => "high",
        Confidence::Medium => "medium",
        Confidence::Low => "low",
    }
}

/// The serde name of a unit enum value, e.g. `high` or `secrets`.
fn name_of<T: serde::Serialize>(value: &T) -> String {
    match serde_json::to_value(value) {
        Ok(Value::String(s)) => s,
        _ => String::new(),
    }
}

/// First non-empty of `candidates`, cut to [`MAX_TEXT`] characters.
fn text(candidates: &[&str]) -> String {
    candidates
        .iter()
        .find(|s| !s.trim().is_empty())
        .map(|s| s.chars().take(MAX_TEXT).collect())
        .unwrap_or_default()
}

fn rule(f: &Finding) -> Value {
    let mut tags = vec!["security".to_string()];
    for cwe in &f.cwe {
        tags.push(format!("external/cwe/{}", cwe.to_lowercase()));
    }
    tags.push(name_of(&f.category));
    tags.truncate(MAX_TAGS);

    let mut properties = json!({
        "tags": tags,
        "precision": precision(f.confidence),
    });
    if let Some(score) = security_severity(f.severity) {
        properties["security-severity"] = json!(score);
    }
    json!({
        "id": f.rule_id,
        "name": f.rule_id,
        "shortDescription": {"text": text(&[&f.title, &f.rule_id])},
        "fullDescription": {"text": text(&[&f.description, &f.title, &f.rule_id])},
        "help": {"text": text(&[&f.remediation, &f.title, &f.rule_id])},
        "defaultConfiguration": {"level": level(f.severity)},
        "properties": properties,
    })
}

/// Escape `[`, `]` and `\` so the message cannot form Markdown links.
fn escape_message(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '[' | ']' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Relative URI with `/`, every byte outside `A-Za-z0-9-._~/` percent-encoded.
fn encode_uri(path: &str) -> String {
    let path = path.replace('\\', "/");
    let path = path.trim_start_matches("./").trim_start_matches('/');
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn result(f: &Finding, rule_index: usize, occurrence: usize) -> Value {
    let message = if f.remediation.trim().is_empty() {
        f.title.clone()
    } else {
        format!("{}. {}", f.title, f.remediation)
    };
    let (file, line, column) = match &f.location {
        Some(l) => (l.file.as_str(), l.line.max(1), l.column.max(1)),
        None => (FALLBACK_FILE, 1, 1),
    };
    json!({
        "ruleId": f.rule_id,
        "ruleIndex": rule_index,
        "level": level(f.severity),
        "message": {"text": escape_message(&message)},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": encode_uri(file), "uriBaseId": "%SRCROOT%"},
            "region": {
                "startLine": line,
                "startColumn": column,
                "endLine": line,
                "endColumn": column + 1,
            },
        }}],
        "partialFingerprints": {
            "zweiFingerprint/v1": f.fingerprint,
            "primaryLocationLineHash": format!("{}:{occurrence}", f.fingerprint),
        },
        "properties": {
            "severity": name_of(&f.severity),
            "exposure": name_of(&f.exposure),
            "confidence": name_of(&f.confidence),
            "assumptions": f.assumptions,
        },
    })
}
