//! Running the Rules against the targets, as a stream of [`ScanEvent`]s like
//! that of `zwei-host`.

use std::io;
use std::panic::{self, AssertUnwindSafe};

use zwei_core::{
    Area, Category, Exposure, Finding, FindingBuilder, Lang, ScanEvent, Severity, Status, Target,
};

use crate::audit::now;
use crate::client::{Client, RequestError};

pub(crate) const LOCAL_ASSUMPTION: (&str, &str) = (
    "the same app is served on the internet",
    "aplikasi yang sama juga dibuka di internet",
);

/// What every Rule gets, next to the client of the target it runs on.
pub struct Ctx<'a> {
    /// The clients of all targets, in the order of the Scope.
    pub clients: &'a [Client],
    pub lang: Lang,
}

/// One Rule: id, defaults, and text in English and Indonesian.
#[derive(Debug, Clone, Copy)]
pub struct RuleDef {
    /// `<group>.<name>`, e.g. `headers.hsts`.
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

/// A registered Rule. `run` is called once per target.
#[derive(Debug, Clone, Copy)]
pub struct Rule {
    pub def: &'static RuleDef,
    pub run: fn(&Ctx<'_>, &Client) -> Vec<Finding>,
}

impl Ctx<'_> {
    /// Pick the text for the language.
    pub fn text(&self, t: (&'static str, &'static str)) -> &'static str {
        match self.lang {
            Lang::En => t.0,
            Lang::Id => t.1,
        }
    }
}

impl RuleDef {
    /// Start a Finding for `path` on the target of `client`.
    /// `severity_override` replaces the default severity. A local target adds
    /// the Assumption that the app is on the internet too.
    pub fn finding(
        &self,
        ctx: &Ctx<'_>,
        client: &Client,
        severity_override: Option<Severity>,
        path: &str,
    ) -> FindingBuilder {
        let mut b = Finding::new(
            self.id,
            Area::Web,
            self.category,
            severity_override.unwrap_or(self.severity),
            self.exposure,
            ctx.text(self.title),
        )
        .describe(ctx.text(self.description))
        .fix(ctx.text(self.remediation))
        .web(&client.origin().authority(), path);
        for cwe in self.cwe {
            b = b.cwe(cwe);
        }
        for owasp in self.owasp {
            b = b.owasp(owasp);
        }
        if client.is_local() {
            b = b.assume(ctx.text(LOCAL_ASSUMPTION));
        }
        b
    }

    /// The Finding for a `path` that gave no answer: `skipped`, with the
    /// reason.
    pub fn unanswered(
        &self,
        ctx: &Ctx<'_>,
        client: &Client,
        path: &str,
        error: &RequestError,
    ) -> Finding {
        let path = path.split('?').next().unwrap_or_default();
        self.finding(ctx, client, None, path)
            .skipped(&format!("{}{path}: {error}", client.origin()))
    }
}

/// Run one Rule on one target.
///
/// A Rule that a stop or the request cap cut short is `skipped` with the
/// reason, whatever it says itself: the failures it found stay, but a `pass`
/// that rests on fewer requests does not. A panic becomes one `error` Finding;
/// its message stays on stderr, because it may quote an answer.
fn run_rule(rule: &Rule, ctx: &Ctx<'_>, client: &Client) -> Vec<Finding> {
    if let Some(reason) = client.blocked() {
        return vec![rule.def.unanswered(ctx, client, "/", &reason)];
    }
    client.take_held_back();
    let result = panic::catch_unwind(AssertUnwindSafe(|| (rule.run)(ctx, client)));
    let Ok(mut findings) = result else {
        let finding = rule.def.finding(ctx, client, None, "/");
        return vec![finding.error("rule panicked; the message is on stderr")];
    };
    if let Some(reason) = client.take_held_back() {
        findings.retain(|f| f.status != Status::Pass);
        if !findings.iter().any(|f| f.status == Status::Skipped) {
            findings.push(rule.def.unanswered(ctx, client, "/", &reason));
        }
    }
    findings
}

/// Run `rules` in order, each on every target. Every step is passed to
/// `on_event`; an error from it ends the scan and is returned.
pub fn scan(
    ctx: &Ctx<'_>,
    rules: &[Rule],
    mut on_event: impl FnMut(&ScanEvent) -> io::Result<()>,
) -> io::Result<()> {
    on_event(&ScanEvent::Started {
        target: Target::Web {
            targets: ctx.clients.iter().map(|c| c.origin().to_string()).collect(),
            mode: "passive".to_string(),
        },
        total_rules: rules.len(),
        started_at: now(),
        zwei_version: env!("CARGO_PKG_VERSION").to_string(),
    })?;
    for (i, rule) in rules.iter().enumerate() {
        on_event(&ScanEvent::Progress {
            index: i + 1,
            rule_id: rule.def.id.to_string(),
            rule_name: ctx.text(rule.def.title).to_string(),
        })?;
        for client in ctx.clients {
            for finding in run_rule(rule, ctx, client) {
                on_event(&ScanEvent::Finding { finding })?;
            }
        }
    }
    on_event(&ScanEvent::Finished { finished_at: now() })
}
