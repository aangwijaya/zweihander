//! Static definition of a Rule of Area Coding Agents.

use zwei_core::{Area, Category, Exposure, Finding, FindingBuilder, Lang, Severity};

/// Who and in which language a scan reports.
#[derive(Debug, Clone, Copy)]
pub struct Ctx<'a> {
    /// The user whose home is scanned.
    pub user: Option<&'a str>,
    pub lang: Lang,
}

/// One Rule: id, defaults, and text in English and Indonesian.
#[derive(Debug, Clone, Copy)]
pub struct RuleDef {
    /// `coding_agents.<name>`.
    pub id: &'static str,
    pub category: Category,
    pub severity: Severity,
    pub exposure: Exposure,
    pub cwe: &'static [&'static str],
    pub owasp: &'static [&'static str],
    /// `(en, id)`.
    pub title: (&'static str, &'static str),
    pub description: (&'static str, &'static str),
    pub remediation: (&'static str, &'static str),
}

impl RuleDef {
    /// Start a Finding for this Rule. `severity_override` replaces the default
    /// severity; `key_or_path` identifies the subject for the Fingerprint.
    pub fn finding(
        &self,
        ctx: &Ctx<'_>,
        severity_override: Option<Severity>,
        key_or_path: &str,
    ) -> FindingBuilder {
        let pick = |t: (&'static str, &'static str)| match ctx.lang {
            Lang::En => t.0,
            Lang::Id => t.1,
        };
        let mut b = Finding::new(
            self.id,
            Area::CodingAgents,
            self.category,
            severity_override.unwrap_or(self.severity),
            self.exposure,
            pick(self.title),
        )
        .describe(pick(self.description))
        .fix(pick(self.remediation))
        .subject(ctx.user, key_or_path);
        for cwe in self.cwe {
            b = b.cwe(cwe);
        }
        for owasp in self.owasp {
            b = b.owasp(owasp);
        }
        b
    }
}
