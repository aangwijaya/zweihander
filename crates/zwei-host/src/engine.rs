//! The Rule engine: `RuleDef`, `Rule`, and a scan that runs every Rule inside
//! `catch_unwind`, so one panicking Rule becomes an `error` Finding and the
//! scan continues.

use std::io;
use std::panic::{self, AssertUnwindSafe};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use zwei_core::{
    Area, Category, Exposure, Finding, FindingBuilder, Lang, REPORT_VERSION, Report, ScanEvent,
    Severity, Target,
};

use crate::ctx::{Ctx, ReadError};
use crate::hostinfo::host_info;

/// One Rule: id, defaults, and text in English and Indonesian.
#[derive(Debug, Clone, Copy)]
pub struct RuleDef {
    /// `<group>.<name>`, e.g. `accounts.uid0`. The group is one of
    /// [`crate::rules::GROUPS`].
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
    /// The group of the Rule: the part of the id before the first `.`.
    pub fn group(&self) -> &'static str {
        self.id.split('.').next().unwrap_or(self.id)
    }

    /// Pick the text for the language of `ctx`.
    pub fn text(&self, ctx: &Ctx<'_>, t: (&'static str, &'static str)) -> &'static str {
        match ctx.lang {
            Lang::En => t.0,
            Lang::Id => t.1,
        }
    }

    /// Start a Finding for this Rule. `severity_override` replaces the default
    /// severity; `user` and `key_or_path` identify the subject for the
    /// Fingerprint.
    pub fn finding(
        &self,
        ctx: &Ctx<'_>,
        severity_override: Option<Severity>,
        user: Option<&str>,
        key_or_path: &str,
    ) -> FindingBuilder {
        let mut b = Finding::new(
            self.id,
            Area::Host,
            self.category,
            severity_override.unwrap_or(self.severity),
            self.exposure,
            self.text(ctx, self.title),
        )
        .describe(self.text(ctx, self.description))
        .fix(self.text(ctx, self.remediation))
        .subject(user, key_or_path);
        for cwe in self.cwe {
            b = b.cwe(cwe);
        }
        for owasp in self.owasp {
            b = b.owasp(owasp);
        }
        b
    }

    /// The Finding for data at `path` that could not be read: `skipped`,
    /// with "needs root" and `needs_root = true` on EACCES.
    pub fn unreadable(&self, ctx: &Ctx<'_>, path: &Path, err: &ReadError) -> Finding {
        let key = path.display().to_string();
        let b = self.finding(ctx, None, None, &key);
        match err {
            ReadError::NeedsRoot => b.root().skipped(&format!("needs root: cannot read {key}")),
            e => b.skipped(&format!("{key}: {e}")),
        }
    }
}

/// A registered Rule: its definition and the function that checks it.
#[derive(Debug, Clone, Copy)]
pub struct Rule {
    pub def: &'static RuleDef,
    pub run: fn(&Ctx<'_>) -> Vec<Finding>,
}

fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "unknown panic".to_string()
    }
}

/// Run one Rule. A panic becomes one `error` Finding with the panic message.
pub fn run_rule(rule: &Rule, ctx: &Ctx<'_>) -> Vec<Finding> {
    match panic::catch_unwind(AssertUnwindSafe(|| (rule.run)(ctx))) {
        Ok(findings) => findings,
        Err(payload) => vec![
            rule.def
                .finding(ctx, None, None, rule.def.id)
                .error(&format!("rule panicked: {}", panic_message(&*payload))),
        ],
    }
}

/// The Rules whose group is in `only`; all Rules when `only` is empty.
pub fn select(rules: &[Rule], only: &[String]) -> Vec<Rule> {
    rules
        .iter()
        .filter(|r| only.is_empty() || only.iter().any(|g| g == r.def.group()))
        .copied()
        .collect()
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Run `rules` in order and return the Report. Every step is also passed to
/// `on_event`; an error from it stops the scan and is returned.
pub fn scan(
    ctx: &Ctx<'_>,
    rules: &[Rule],
    mut on_event: impl FnMut(&ScanEvent) -> io::Result<()>,
) -> io::Result<Report> {
    let target = Target::Host(host_info(ctx));
    let started_at = now();
    let zwei_version = env!("CARGO_PKG_VERSION").to_string();
    on_event(&ScanEvent::Started {
        target: target.clone(),
        total_rules: rules.len(),
        started_at,
        zwei_version: zwei_version.clone(),
    })?;
    let mut findings = Vec::new();
    for (i, rule) in rules.iter().enumerate() {
        on_event(&ScanEvent::Progress {
            index: i + 1,
            rule_id: rule.def.id.to_string(),
            rule_name: rule.def.text(ctx, rule.def.title).to_string(),
        })?;
        for finding in run_rule(rule, ctx) {
            let ev = ScanEvent::Finding { finding };
            on_event(&ev)?;
            if let ScanEvent::Finding { finding } = ev {
                findings.push(finding);
            }
        }
    }
    let finished_at = now();
    on_event(&ScanEvent::Finished { finished_at })?;
    Ok(Report {
        version: REPORT_VERSION,
        zwei_version,
        targets: vec![target],
        started_at,
        finished_at,
        findings,
        attack_paths: Vec::new(),
        applied_context: Vec::new(),
        suppressed: Vec::new(),
    })
}
