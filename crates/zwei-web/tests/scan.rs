//! Running Rules: what becomes of one that could not finish, and what each
//! registered Rule must have.

mod lab;

use std::collections::BTreeSet;

use lab::{Lab, Reply, World, network};
use zwei_core::verify::VERIFY_PATH;
use zwei_core::{
    Category, Confidence, Exposure, Finding, Lang, ScanEvent, Severity, Status, fingerprint,
};
use zwei_web::checks;
use zwei_web::client::{Client, Network};
use zwei_web::scan::{Ctx, Rule, RuleDef, scan};

const PUBLIC: &str = "https://example.com";

static DEF: RuleDef = RuleDef {
    id: "headers.example",
    category: Category::Headers,
    severity: Severity::Medium,
    exposure: Exposure::Internet,
    cwe: &["CWE-693"],
    owasp: &["A05:2021"],
    title: ("The page is there", "Halaman tersedia"),
    description: ("An example.", "Sebuah contoh."),
    remediation: ("Nothing to do.", "Tidak perlu apa-apa."),
};

static SECOND: RuleDef = RuleDef {
    id: "headers.second",
    ..DEF
};

static THIRD: RuleDef = RuleDef {
    id: "headers.third",
    ..DEF
};

/// Passes when `/` answers with 200, and fails otherwise.
fn one_request(ctx: &Ctx<'_>, client: &Client) -> Vec<Finding> {
    match client.get("/") {
        Ok(answer) if answer.status == 200 => vec![DEF.finding(ctx, client, None, "/").pass()],
        Ok(_) => vec![DEF.finding(ctx, client, None, "/").fail()],
        Err(e) => vec![DEF.unanswered(ctx, client, "/", &e)],
    }
}

/// Ignores that a request was held back, and still says `pass`.
fn careless(ctx: &Ctx<'_>, client: &Client) -> Vec<Finding> {
    for _ in 0..6 {
        let _ = client.get("/");
    }
    vec![
        SECOND.finding(ctx, client, None, "/a").fail(),
        SECOND.finding(ctx, client, None, "/").pass(),
    ]
}

/// Says `pass` without a request of its own.
fn no_request(ctx: &Ctx<'_>, client: &Client) -> Vec<Finding> {
    vec![THIRD.finding(ctx, client, None, "/").pass()]
}

fn panics(_: &Ctx<'_>, _: &Client) -> Vec<Finding> {
    panic!("on purpose");
}

fn findings(clients: &[Client], lang: Lang, rules: &[Rule]) -> Vec<Finding> {
    let mut found = Vec::new();
    let ctx = Ctx { clients, lang };
    scan(&ctx, rules, |event| {
        if let ScanEvent::Finding { finding } = event {
            found.push(finding.clone());
        }
        Ok(())
    })
    .expect("no write error");
    found
}

fn rule(def: &'static RuleDef, run: fn(&Ctx<'_>, &Client) -> Vec<Finding>) -> Rule {
    Rule { def, run }
}

#[test]
fn a_finding_names_its_place_and_a_local_target_adds_an_assumption() {
    let local = Lab::http(|_| Reply::ok("page"));
    let world = World::new("finding", &[PUBLIC, &local.url()]);
    let line = world.line(PUBLIC);
    let public = Lab::https("example.com", move |r| match r.target.as_str() {
        VERIFY_PATH => Reply::ok(&line),
        _ => Reply::ok("page"),
    });
    let clients = world.clients(&network(&[("example.com", 443, &public)]));
    let found = findings(&clients, Lang::En, &[rule(&DEF, one_request)]);
    assert_eq!(found.len(), 2);
    for finding in &found {
        assert_eq!(finding.status, Status::Pass);
        assert_eq!(finding.exposure, Exposure::Internet);
        assert_eq!(finding.cwe, ["CWE-693"]);
    }
    let place = |host: &str| fingerprint::web(DEF.id, host, "/");
    assert_eq!(found[0].fingerprint, place("example.com"));
    assert_eq!(found[1].fingerprint, place(&local.addr.to_string()));
    assert_eq!(found[0].confidence, Confidence::High);
    assert!(found[0].assumptions.is_empty());
    assert_eq!(found[1].confidence, Confidence::Medium);
    assert_eq!(found[1].assumptions.len(), 1);

    let indonesian = findings(&clients, Lang::Id, &[rule(&DEF, one_request)]);
    assert_eq!(indonesian[1].title, DEF.title.1);
    assert_ne!(indonesian[1].assumptions, found[1].assumptions);
}

#[test]
fn rules_that_the_stop_cut_short_are_skipped_with_the_reason() {
    let lab = Lab::http(|_| Reply::new(429, &[], b""));
    let world = World::new("cut-short", &[&lab.url()]);
    let clients = world.clients(&Network::system());
    let rules = [
        rule(&SECOND, careless),
        rule(&DEF, one_request),
        rule(&THIRD, no_request),
    ];
    let found = findings(&clients, Lang::En, &rules);
    let short: Vec<_> = found
        .iter()
        .map(|f| (f.rule_id.as_str(), f.status))
        .collect();
    // What the first Rule found stays; that it found nothing on `/` does not.
    assert_eq!(
        short,
        [
            ("headers.second", Status::Fail),
            ("headers.second", Status::Skipped),
            ("headers.example", Status::Skipped),
            ("headers.third", Status::Skipped),
        ]
    );
    for skipped in &found[1..] {
        assert!(skipped.evidence[0].contains("429"), "{skipped:?}");
    }
    assert_eq!(lab.records().len(), 5);
}

#[test]
fn a_rule_without_an_answer_is_skipped_and_the_next_one_runs() {
    let lab = Lab::http(|_| Reply::nothing());
    let world = World::new("no-answer", &[&lab.url()]);
    let clients = world.clients(&Network::system());
    let rules = [
        rule(&DEF, one_request),
        rule(&SECOND, panics),
        rule(&DEF, one_request),
    ];
    let status: Vec<Status> = findings(&clients, Lang::En, &rules)
        .iter()
        .map(|f| f.status)
        .collect();
    assert_eq!(status, [Status::Skipped, Status::Error, Status::Skipped]);
    assert_eq!(lab.records().len(), 2);
}

/// What is missing in a Rule.
fn problems(def: &RuleDef) -> Vec<&'static str> {
    let mut found = Vec::new();
    let mut need = |ok: bool, what| {
        if !ok {
            found.push(what);
        }
    };
    let part = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_lowercase() || b == b'_');
    let name = def.id.split_once('.');
    need(name.is_some_and(|(a, b)| part(a) && part(b)), "id");
    let number = |cwe: &&str| {
        cwe.strip_prefix("CWE-")
            .is_some_and(|n| n.parse::<u32>().is_ok())
    };
    need(!def.cwe.is_empty() && def.cwe.iter().all(number), "cwe");
    need(!def.owasp.is_empty(), "owasp");
    let web = [
        Category::Headers,
        Category::Tls,
        Category::ExposedFiles,
        Category::Secrets,
        Category::ClientExposure,
        Category::Baas,
    ];
    need(web.contains(&def.category), "category");
    for (en, id) in [def.title, def.description, def.remediation] {
        need(!en.trim().is_empty() && !id.trim().is_empty(), "text");
        need(en != id, "translation");
    }
    found
}

#[test]
fn every_rule_is_complete() {
    let mut ids = BTreeSet::new();
    for rule in checks::all() {
        assert_eq!(problems(rule.def), [""; 0], "{}", rule.def.id);
        assert!(ids.insert(rule.def.id), "{} is there twice", rule.def.id);
    }
    // The test itself notices what is missing.
    assert_eq!(problems(&DEF), [""; 0]);
    let bad = RuleDef {
        id: "headers",
        cwe: &["693"],
        owasp: &[],
        category: Category::Ssh,
        title: ("a", "a"),
        description: ("a", ""),
        ..DEF
    };
    assert_eq!(
        problems(&bad),
        ["id", "cwe", "owasp", "category", "translation", "text"]
    );
}
