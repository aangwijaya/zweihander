//! M7.7 acceptance: nftables JSON parser and `firewall` Rules.

mod common;

use std::collections::BTreeSet;
use std::fs;

use common::{fixture, my_uid, temp_dir};
use zwei_core::{Area, Category, Confidence, Exposure, Finding, Lang, Severity, Status};
use zwei_host::Ctx;
use zwei_host::engine::{self, Rule};
use zwei_host::parse::nft::{NftDnat, parse_nft_json};
use zwei_host::rules;
use zwei_host::rules::ssh::NO_CLOUD_FIREWALL_ASSUMPTION;
use zwei_host::runner::{CannedRunner, CmdOutput};

const NFT: &str = "/usr/sbin/nft";
const IPTABLES: &str = "/usr/sbin/iptables";
const UFW: &str = "/usr/sbin/ufw";
const NFT_ARGS: [&str; 3] = ["-j", "list", "ruleset"];
const INPUT_ARGS: [&str; 2] = ["-S", "INPUT"];
const NAT_DOCKER_ARGS: [&str; 4] = ["-t", "nat", "-S", "DOCKER"];
const UFW_ARGS: [&str; 1] = ["status"];

fn nonroot_uid() -> u32 {
    let uid = my_uid();
    if uid == 0 { 65534 } else { uid }
}

fn rule(id: &str) -> Rule {
    rules::all()
        .into_iter()
        .find(|r| r.def.id == id)
        .unwrap_or_else(|| panic!("Rule {id} is registered"))
}

fn fixture_bytes(name: &str) -> Vec<u8> {
    fs::read(fixture(&format!("firewall/{name}"))).expect("read firewall fixture")
}

fn nft_runner(fixture_name: &str) -> CannedRunner {
    let body = fixture_bytes(fixture_name);
    let args: &[&str] = &NFT_ARGS;
    CannedRunner::new().with(NFT, args, &body)
}

fn nft_and_nat_runner(nft_fixture: &str, nat_fixture: &str) -> CannedRunner {
    let nft_body = fixture_bytes(nft_fixture);
    let nat_body = fixture_bytes(nat_fixture);
    CannedRunner::new()
        .with(NFT, &NFT_ARGS, &nft_body)
        .with(IPTABLES, &NAT_DOCKER_ARGS, &nat_body)
}

fn run_with(id: &str, runner: &CannedRunner, euid: u32, lang: Lang) -> Vec<Finding> {
    let root = temp_dir("firewall-run");
    let ctx = Ctx::for_test(root, euid, runner).with_lang(lang);
    engine::run_rule(&rule(id), &ctx)
}

fn run(id: &str, runner: &CannedRunner, euid: u32) -> Vec<Finding> {
    run_with(id, runner, euid, Lang::En)
}

fn evidence(findings: &[Finding]) -> String {
    findings
        .iter()
        .flat_map(|f| f.evidence.iter().cloned())
        .collect::<Vec<_>>()
        .join("\n")
}

fn permission_denied() -> CmdOutput {
    CmdOutput {
        status: Some(1),
        stdout: Vec::new(),
        stderr: b"Operation not permitted (you must be root)\n".to_vec(),
    }
}

#[test]
fn firewall_rules_metadata_is_complete_and_bilingual() {
    let all = rules::all();
    for id in ["firewall.active", "firewall.docker_bypass"] {
        let r = all
            .iter()
            .find(|r| r.def.id == id)
            .unwrap_or_else(|| panic!("{id} is registered"));
        assert_eq!(r.def.group(), "firewall", "{id}");
        assert_eq!(r.def.category, Category::Firewall, "{id}");
        assert_eq!(r.def.exposure, Exposure::Internet, "{id}");
        assert!(!r.def.cwe.is_empty(), "{id} needs a CWE");
        assert!(
            !r.def.title.0.is_empty() && !r.def.title.1.is_empty(),
            "{id}"
        );
        assert_ne!(r.def.title.0, r.def.title.1, "{id}");
        assert!(
            !r.def.description.0.is_empty() && !r.def.description.1.is_empty(),
            "{id}"
        );
        assert_ne!(r.def.description.0, r.def.description.1, "{id}");
        assert!(
            !r.def.remediation.0.is_empty() && !r.def.remediation.1.is_empty(),
            "{id}"
        );
        assert_ne!(r.def.remediation.0, r.def.remediation.1, "{id}");
        assert_eq!(
            all.iter().filter(|x| x.def.id == id).count(),
            1,
            "{id} must be registered exactly once"
        );
    }
    assert_eq!(rule("firewall.active").def.severity, Severity::High);
    assert!(matches!(
        rule("firewall.docker_bypass").def.severity,
        Severity::High | Severity::Critical
    ));
    let only = engine::select(&all, &["firewall".to_string()]);
    assert_eq!(
        only.iter().map(|r| r.def.id).collect::<Vec<_>>(),
        vec!["firewall.active", "firewall.docker_bypass"]
    );
}

#[test]
fn nft_parser_reads_docker_and_ufw_ruleset() {
    let text = fs::read_to_string(fixture("firewall/docker_ufw.json")).expect("fixture");
    let rs = parse_nft_json(&text).expect("parse docker+ufw ruleset");

    assert!(
        rs.tables
            .iter()
            .any(|t| t.family == "ip" && t.name == "filter"),
        "{:#?}",
        rs.tables
    );
    assert!(
        rs.tables
            .iter()
            .any(|t| t.family == "ip" && t.name == "nat"),
        "{:#?}",
        rs.tables
    );

    let input = rs
        .chains
        .iter()
        .find(|c| c.name == "INPUT")
        .expect("INPUT chain");
    assert_eq!(input.family, "ip");
    assert_eq!(input.table, "filter");
    assert_eq!(input.hook.as_deref(), Some("input"));
    assert_eq!(input.policy.as_deref(), Some("accept"));
    assert_eq!(input.kind.as_deref(), Some("filter"));

    let docker = rs
        .chains
        .iter()
        .find(|c| c.table == "nat" && c.name == "DOCKER")
        .expect("nat DOCKER chain");
    assert_eq!(docker.family, "ip");
    assert_eq!(docker.hook, None, "DOCKER is a regular chain");

    let input_rules: Vec<_> = rs
        .rules
        .iter()
        .filter(|r| r.table == "filter" && r.chain == "INPUT")
        .collect();
    assert_eq!(input_rules.len(), 2, "{input_rules:#?}");
    assert_eq!(
        input_rules[0].verdict.as_deref(),
        Some("jump:ufw-before-input")
    );

    let ct_rule = rs
        .rules
        .iter()
        .find(|r| r.matches.iter().any(|m| m.left == "ct.state"))
        .expect("ct state rule");
    let ct = ct_rule
        .matches
        .iter()
        .find(|m| m.left == "ct.state")
        .unwrap();
    assert_eq!(ct.op, "==");
    assert_eq!(ct.right, vec!["established", "related"]);
    assert_eq!(ct_rule.verdict.as_deref(), Some("accept"));

    let docker_rules: Vec<_> = rs
        .rules
        .iter()
        .filter(|r| r.table == "nat" && r.chain == "DOCKER")
        .collect();
    assert_eq!(docker_rules.len(), 3, "{docker_rules:#?}");

    let first = docker_rules[0];
    assert_eq!(
        first.dnat,
        Some(NftDnat {
            addr: "172.17.0.2".to_string(),
            port: Some(80),
            family: None,
        })
    );
    assert!(
        first
            .matches
            .iter()
            .any(|m| { m.left == "meta.l4proto" && m.op == "==" && m.right == vec!["tcp"] })
    );
    assert!(
        first
            .matches
            .iter()
            .any(|m| { m.left == "payload.tcp.dport" && m.op == "==" && m.right == vec!["8080"] })
    );
    assert!(
        first
            .matches
            .iter()
            .any(|m| { m.left == "meta.iifname" && m.op == "!=" && m.right == vec!["docker0"] })
    );

    let loopback = docker_rules[2];
    assert!(
        loopback.matches.iter().any(|m| {
            m.left == "payload.ip.daddr" && m.op == "==" && m.right == vec!["127.0.0.1"]
        })
    );

    let prefix = r#"{
      "nftables": [{
        "rule": {
          "family": "ip", "table": "nat", "chain": "DOCKER",
          "expr": [
            {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": {"prefix": {"addr": "127.0.0.1", "len": 32}}}},
            {"dnat": {"addr": "172.17.0.2", "port": 80}}
          ]
        }
      }]
    }"#;
    let parsed = parse_nft_json(prefix).expect("prefix destination");
    assert_eq!(parsed.rules[0].matches[0].right, vec!["127.0.0.1/32"]);
}

#[test]
fn nft_parser_reads_empty_and_policy_drop_rulesets() {
    let empty = fs::read_to_string(fixture("firewall/empty_ruleset.json")).expect("fixture");
    let rs = parse_nft_json(&empty).expect("parse empty ruleset");
    assert!(rs.tables.is_empty(), "{:#?}", rs.tables);
    assert!(rs.chains.is_empty(), "{:#?}", rs.chains);
    assert!(rs.rules.is_empty(), "{:#?}", rs.rules);

    let drop = fs::read_to_string(fixture("firewall/policy_drop.json")).expect("fixture");
    let rs = parse_nft_json(&drop).expect("parse policy drop ruleset");
    assert_eq!(rs.chains.len(), 1, "{:#?}", rs.chains);
    assert_eq!(rs.chains[0].name, "input");
    assert_eq!(rs.chains[0].hook.as_deref(), Some("input"));
    assert_eq!(rs.chains[0].policy.as_deref(), Some("drop"));
    assert!(rs.rules.is_empty(), "{:#?}", rs.rules);

    assert!(parse_nft_json("{not json").is_err());
    assert!(parse_nft_json("{}").is_err());
    assert!(parse_nft_json(r#"{"nftables": {}}"#).is_err());
}

#[test]
fn active_passes_with_docker_ufw_and_policy_drop_nftables() {
    for name in ["docker_ufw.json", "policy_drop.json"] {
        let runner = nft_runner(name);
        let findings = run("firewall.active", &runner, 0);
        assert_eq!(findings.len(), 1, "{name}: {findings:#?}");
        let f = &findings[0];
        assert_eq!(f.rule_id, "firewall.active");
        assert_eq!(f.area, Area::Host);
        assert_eq!(f.category, Category::Firewall);
        assert_eq!(f.status, Status::Pass, "{name}: {f:#?}");
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.exposure, Exposure::Internet);
        assert!(
            f.assumptions
                .iter()
                .any(|a| a == NO_CLOUD_FIREWALL_ASSUMPTION),
            "{f:#?}"
        );
        assert_eq!(f.confidence, Confidence::Medium);
        assert!(!f.needs_root);
        let ev = evidence(std::slice::from_ref(f));
        assert!(
            ev.to_ascii_lowercase().contains("hook input"),
            "{name}: {ev}"
        );
        if name == "policy_drop.json" {
            assert!(
                ev.to_ascii_lowercase().contains("policy drop"),
                "{name}: {ev}"
            );
        }
    }
}

#[test]
fn active_fails_with_empty_ruleset_fixture() {
    let runner = nft_runner("empty_ruleset.json");
    let findings = run("firewall.active", &runner, 0);
    assert_eq!(findings.len(), 1, "{findings:#?}");
    let f = &findings[0];
    assert_eq!(f.rule_id, "firewall.active");
    assert_eq!(f.status, Status::Fail, "{f:#?}");
    assert_eq!(f.severity, Severity::High);
    assert_eq!(f.exposure, Exposure::Internet);
    assert!(
        f.assumptions
            .iter()
            .any(|a| a == NO_CLOUD_FIREWALL_ASSUMPTION),
        "{f:#?}"
    );
    assert_eq!(f.confidence, Confidence::Medium);
    let ev = evidence(std::slice::from_ref(f));
    assert!(ev.to_ascii_lowercase().contains("no chain"), "{ev}");
    assert!(ev.contains("hook input"), "{ev}");
}

#[test]
fn active_fails_when_input_chain_has_no_rules_and_policy_accept() {
    let text = br#"{
      "nftables": [
        {"chain": {"family": "inet", "table": "filter", "name": "input", "type": "filter", "hook": "input", "prio": 0, "policy": "accept"}}
      ]
    }"#;
    let runner = CannedRunner::new().with(NFT, &NFT_ARGS, text);
    let findings = run("firewall.active", &runner, 0);
    assert_eq!(findings.len(), 1, "{findings:#?}");
    let f = &findings[0];
    assert_eq!(f.status, Status::Fail, "{f:#?}");
    let ev = evidence(std::slice::from_ref(f));
    assert!(ev.contains("input"), "{ev}");
    assert!(ev.to_ascii_lowercase().contains("policy accept"), "{ev}");
}

#[test]
fn active_falls_back_to_iptables_input() {
    let active = fixture_bytes("iptables_input_active.txt");
    let runner = CannedRunner::new().with(IPTABLES, &INPUT_ARGS, &active);
    let findings = run("firewall.active", &runner, 0);
    let f = &findings[0];
    assert_eq!(findings.len(), 1, "{findings:#?}");
    assert_eq!(f.status, Status::Pass, "{f:#?}");
    assert!(
        evidence(std::slice::from_ref(f)).contains("iptables -S INPUT"),
        "{f:#?}"
    );

    let inactive = fixture_bytes("iptables_input_inactive.txt");
    let runner = CannedRunner::new().with(IPTABLES, &INPUT_ARGS, &inactive);
    let findings = run("firewall.active", &runner, 0);
    let f = &findings[0];
    assert_eq!(findings.len(), 1, "{findings:#?}");
    assert_eq!(f.status, Status::Fail, "{f:#?}");
    let ev = evidence(std::slice::from_ref(f));
    assert!(ev.contains("iptables -S INPUT"), "{ev}");
    assert!(ev.to_ascii_lowercase().contains("accept"), "{ev}");

    let accept_with_rules = b"-P INPUT ACCEPT\n-A INPUT -i lo -j ACCEPT\n";
    let runner = CannedRunner::new().with(IPTABLES, &INPUT_ARGS, accept_with_rules);
    let findings = run("firewall.active", &runner, 0);
    assert_eq!(findings[0].status, Status::Pass, "{findings:#?}");
}

#[test]
fn active_falls_back_to_ufw_status_after_iptables() {
    let active = fixture_bytes("ufw_status_active.txt");
    let runner = CannedRunner::new().with(UFW, &UFW_ARGS, &active);
    let findings = run("firewall.active", &runner, 0);
    let f = &findings[0];
    assert_eq!(findings.len(), 1, "{findings:#?}");
    assert_eq!(f.status, Status::Pass, "{f:#?}");
    let ev = evidence(std::slice::from_ref(f));
    assert!(ev.contains("ufw status"), "{ev}");
    assert!(ev.to_ascii_lowercase().contains("active"), "{ev}");

    let inactive = fixture_bytes("ufw_status_inactive.txt");
    let runner = CannedRunner::new().with(UFW, &UFW_ARGS, &inactive);
    let findings = run("firewall.active", &runner, 0);
    let f = &findings[0];
    assert_eq!(findings.len(), 1, "{findings:#?}");
    assert_eq!(f.status, Status::Fail, "{f:#?}");
    assert!(
        evidence(std::slice::from_ref(f))
            .to_ascii_lowercase()
            .contains("inactive")
    );
}

#[test]
fn active_without_root_skips_with_needs_root() {
    let denied = permission_denied();
    let runner = CannedRunner::new().with_output(NFT, &NFT_ARGS, denied.clone());
    let findings = run("firewall.active", &runner, nonroot_uid());
    assert_eq!(findings.len(), 1, "{findings:#?}");
    let f = &findings[0];
    assert_eq!(f.status, Status::Skipped, "{f:#?}");
    assert!(f.needs_root, "{f:#?}");
    assert!(
        f.evidence.iter().any(|e| e.contains("needs root")),
        "{f:#?}"
    );

    let findings = run("firewall.active", &CannedRunner::new(), nonroot_uid());
    assert_eq!(findings[0].status, Status::Skipped, "{findings:#?}");
    assert!(findings[0].needs_root, "{findings:#?}");

    let findings = run("firewall.active", &CannedRunner::new(), 0);
    assert_eq!(findings[0].status, Status::Skipped, "{findings:#?}");
    assert!(!findings[0].needs_root, "{findings:#?}");
}

#[test]
fn docker_bypass_fails_for_wildcard_nat_dnat_and_ignores_loopback() {
    let runner = nft_runner("docker_ufw.json");
    let findings = run("firewall.docker_bypass", &runner, 0);
    let fails: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.status == Status::Fail)
        .collect();
    assert_eq!(fails.len(), 2, "{findings:#?}");

    let mut fingerprints = BTreeSet::new();
    for f in &fails {
        assert_eq!(f.rule_id, "firewall.docker_bypass");
        assert_eq!(f.area, Area::Host);
        assert_eq!(f.category, Category::Firewall);
        assert_eq!(f.exposure, Exposure::Internet);
        assert!(
            f.assumptions
                .iter()
                .any(|a| a == NO_CLOUD_FIREWALL_ASSUMPTION),
            "{f:#?}"
        );
        assert_eq!(f.confidence, Confidence::Medium);
        assert_eq!(f.severity, Severity::High, "{f:#?}");
        assert!(
            fingerprints.insert(f.fingerprint.clone()),
            "duplicate fingerprint: {f:#?}"
        );
        let ev = evidence(std::slice::from_ref(*f));
        assert!(ev.contains("0.0.0.0"), "{ev}");
        assert!(ev.to_ascii_lowercase().contains("nat"), "{ev}");
    }

    let by_port = |port: &str| {
        fails
            .iter()
            .find(|f| evidence(std::slice::from_ref(**f)).contains(port))
            .unwrap_or_else(|| panic!("no docker_bypass fail for port {port}: {fails:#?}"))
    };
    let web = by_port("8080");
    assert_eq!(web.severity, Severity::High, "{web:#?}");
    let web_ev = evidence(std::slice::from_ref(*web));
    assert!(web_ev.contains("172.17.0.2:80"), "{web_ev}");
    assert!(web_ev.to_ascii_lowercase().contains("tcp"), "{web_ev}");
    assert!(
        !web_ev.contains("default port"),
        "container port 80 has no hint: {web_ev}"
    );

    let redis = by_port("6379");
    assert_eq!(redis.severity, Severity::High, "{redis:#?}");
    let redis_ev = evidence(std::slice::from_ref(*redis));
    assert!(redis_ev.contains("172.17.0.3:6379"), "{redis:#?}");
    assert!(
        redis_ev.contains("container port 6379 is the default port of Redis"),
        "{redis_ev}"
    );

    let all = evidence(&findings);
    assert!(
        !all.contains("8081"),
        "loopback-only publish must be ignored: {all}"
    );
    assert!(
        !all.contains("172.17.0.4"),
        "loopback-only publish must be ignored: {all}"
    );
}

#[test]
fn docker_bypass_passes_with_empty_and_policy_drop_rulesets() {
    for name in ["empty_ruleset.json", "policy_drop.json"] {
        let runner = nft_runner(name);
        let findings = run("firewall.docker_bypass", &runner, 0);
        assert_eq!(findings.len(), 1, "{name}: {findings:#?}");
        let f = &findings[0];
        assert_eq!(f.rule_id, "firewall.docker_bypass");
        assert_eq!(f.status, Status::Pass, "{name}: {f:#?}");
        assert_eq!(f.exposure, Exposure::Internet);
        assert!(
            f.assumptions
                .iter()
                .any(|a| a == NO_CLOUD_FIREWALL_ASSUMPTION),
            "{f:#?}"
        );
        assert_eq!(f.confidence, Confidence::Medium);
        let ev = evidence(std::slice::from_ref(f));
        assert!(ev.to_ascii_lowercase().contains("docker"), "{name}: {ev}");
    }
}

#[test]
fn docker_bypass_falls_back_to_iptables_nat_docker_without_listeners() {
    let nat = fixture_bytes("iptables_nat_docker.txt");
    let runner = CannedRunner::new().with(IPTABLES, &NAT_DOCKER_ARGS, &nat);
    // No /proc/net fixture: the Rule must read NAT rules, not listeners, so it
    // still detects the published port when userland-proxy is off.
    let findings = run("firewall.docker_bypass", &runner, 0);
    let fails: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.status == Status::Fail)
        .collect();
    assert_eq!(fails.len(), 1, "{findings:#?}");
    let f = fails[0];
    assert_eq!(f.rule_id, "firewall.docker_bypass");
    assert_eq!(f.exposure, Exposure::Internet);
    assert!(
        f.assumptions
            .iter()
            .any(|a| a == NO_CLOUD_FIREWALL_ASSUMPTION),
        "{f:#?}"
    );
    let ev = evidence(std::slice::from_ref(f));
    assert!(ev.contains("iptables -t nat -S DOCKER"), "{ev}");
    assert!(ev.contains("0.0.0.0"), "{ev}");
    assert!(ev.contains("5432"), "{ev}");
    assert!(ev.contains("172.18.0.2:5432"), "{ev}");
    assert!(
        !ev.contains("8081"),
        "loopback-only publish must be ignored: {ev}"
    );
    assert!(
        !ev.contains("172.18.0.3"),
        "loopback-only publish must be ignored: {ev}"
    );

    let only_chain = b"-N DOCKER\n";
    let runner = CannedRunner::new().with(IPTABLES, &NAT_DOCKER_ARGS, only_chain);
    let findings = run("firewall.docker_bypass", &runner, 0);
    assert_eq!(findings.len(), 1, "{findings:#?}");
    assert_eq!(findings[0].status, Status::Pass, "{findings:#?}");

    let missing_chain = CmdOutput {
        status: Some(1),
        stdout: Vec::new(),
        stderr: b"iptables: No chain/target/match by that name.\n".to_vec(),
    };
    let runner = CannedRunner::new().with_output(IPTABLES, &NAT_DOCKER_ARGS, missing_chain);
    let findings = run("firewall.docker_bypass", &runner, 0);
    assert_eq!(findings.len(), 1, "{findings:#?}");
    assert_eq!(findings[0].status, Status::Pass, "{findings:#?}");
}

#[test]
fn docker_bypass_falls_back_to_iptables_when_nft_has_no_docker_rules() {
    let empty = fixture_bytes("empty_ruleset.json");
    let nat = fixture_bytes("iptables_nat_docker.txt");
    let runner =
        CannedRunner::new()
            .with(NFT, &NFT_ARGS, &empty)
            .with(IPTABLES, &NAT_DOCKER_ARGS, &nat);
    let findings = run("firewall.docker_bypass", &runner, 0);
    let fails = findings
        .iter()
        .filter(|f| f.status == Status::Fail)
        .collect::<Vec<_>>();
    assert_eq!(fails.len(), 1, "{findings:#?}");
    assert!(
        evidence(std::slice::from_ref(fails[0])).contains("iptables -t nat -S DOCKER"),
        "{findings:#?}"
    );
}

#[test]
fn docker_bypass_skips_without_root_or_unreadable_commands() {
    let denied = permission_denied();
    let runner = CannedRunner::new().with_output(NFT, &NFT_ARGS, denied.clone());
    let findings = run("firewall.docker_bypass", &runner, nonroot_uid());
    assert_eq!(findings.len(), 1, "{findings:#?}");
    let f = &findings[0];
    assert_eq!(f.status, Status::Skipped, "{f:#?}");
    assert!(f.needs_root, "{f:#?}");
    assert!(
        f.evidence.iter().any(|e| e.contains("needs root")),
        "{f:#?}"
    );

    let findings = run(
        "firewall.docker_bypass",
        &CannedRunner::new(),
        nonroot_uid(),
    );
    assert_eq!(findings[0].status, Status::Skipped, "{findings:#?}");
    assert!(findings[0].needs_root, "{findings:#?}");

    let findings = run("firewall.docker_bypass", &CannedRunner::new(), 0);
    assert_eq!(findings[0].status, Status::Skipped, "{findings:#?}");
    assert!(!findings[0].needs_root, "{findings:#?}");
}

#[test]
fn finding_text_follows_language_and_fingerprint_does_not() {
    let active_runner = nft_runner("empty_ruleset.json");
    let en = run_with("firewall.active", &active_runner, 0, Lang::En);
    let id = run_with("firewall.active", &active_runner, 0, Lang::Id);
    assert_eq!(en.len(), id.len());
    for (e, i) in en.iter().zip(id.iter()) {
        assert_eq!(e.fingerprint, i.fingerprint);
        assert_eq!(e.status, i.status);
        assert_ne!(e.title, i.title, "{e:#?}");
        assert_ne!(e.description, i.description, "{e:#?}");
        assert_ne!(e.remediation, i.remediation, "{e:#?}");
    }

    let docker_runner = nft_runner("docker_ufw.json");
    let en = run_with("firewall.docker_bypass", &docker_runner, 0, Lang::En);
    let id = run_with("firewall.docker_bypass", &docker_runner, 0, Lang::Id);
    assert_eq!(en.len(), id.len());
    assert_eq!(en.len(), 2, "{en:#?}");
    for (e, i) in en.iter().zip(id.iter()) {
        assert_eq!(e.fingerprint, i.fingerprint);
        assert_eq!(e.status, i.status);
        assert_ne!(e.title, i.title, "{e:#?}");
        assert_ne!(e.description, i.description, "{e:#?}");
        assert_ne!(e.remediation, i.remediation, "{e:#?}");
    }
}

/// Real `nft -j list ruleset` output (iptables-nft style Docker NAT rules
/// recreated in a network namespace, 2026-12-17). A port published to a
/// specific public or LAN address skips UFW just like one on 0.0.0.0; only a
/// loopback bind stays local.
#[test]
fn docker_bypass_reports_every_non_loopback_bind_address() {
    let findings = run(
        "firewall.docker_bypass",
        &nft_runner("docker_bind_addresses.json"),
        0,
    );
    let ev = evidence(&findings);
    let fails: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.status == Status::Fail)
        .collect();
    assert_eq!(fails.len(), 2, "{findings:#?}");
    assert!(ev.contains("203.0.113.5:8443"), "{ev}");
    assert!(ev.contains("10.0.0.7:9200"), "{ev}");
    assert!(!ev.contains(":5432"), "loopback bind is not a bypass: {ev}");
}

#[test]
fn iptables_fallback_reports_a_public_bind_address_too() {
    let nat = b"-N DOCKER\n-A DOCKER -d 203.0.113.5/32 ! -i docker0 -p tcp -m tcp --dport 8443 -j DNAT --to-destination 172.17.0.5:443\n-A DOCKER -d 127.0.0.1/32 ! -i docker0 -p tcp -m tcp --dport 5432 -j DNAT --to-destination 172.17.0.3:5432\n";
    let runner = CannedRunner::new().with(IPTABLES, &NAT_DOCKER_ARGS, nat);
    let findings = run("firewall.docker_bypass", &runner, 0);
    let ev = evidence(&findings);
    let fails = findings.iter().filter(|f| f.status == Status::Fail).count();
    assert_eq!(fails, 1, "{findings:#?}");
    assert!(ev.contains("203.0.113.5"), "{ev}");
    assert!(!ev.contains(":5432"), "{ev}");
}

/// Real `nft -j list ruleset` from Ubuntu 24.04 (nft 1.0.9, Docker through
/// iptables-nft) with `docker run -p 8080:80`, taken on the M7 acceptance VM
/// (2026-12-18). The DNAT target is an opaque `{"xt": {"type": "target",
/// "name": "DNAT"}}`; the nft path must still see the published port and must
/// not depend on the iptables fallback.
#[test]
fn nft_path_reads_docker_xt_dnat_from_ubuntu_2404() {
    let ruleset = zwei_host::parse::nft::parse_nft_json(fixture_bytes("ubuntu2404_docker_xt.json"))
        .expect("real nft JSON parses");
    assert!(
        ruleset
            .rules
            .iter()
            .any(|r| r.table == "nat" && r.chain == "DOCKER" && r.dnat.is_some()),
        "the xt DNAT rule is read as a DNAT"
    );
    // nft only: no iptables answer at all, so a pass would be a false one.
    let findings = run(
        "firewall.docker_bypass",
        &nft_runner("ubuntu2404_docker_xt.json"),
        0,
    );
    let ev = evidence(&findings);
    assert!(
        findings.iter().any(|f| f.status == Status::Fail),
        "nft alone must report the published port: {findings:#?}"
    );
    assert!(ev.contains("0.0.0.0:8080"), "{ev}");
    assert!(
        ev.contains("nftables"),
        "found through nft, not iptables: {ev}"
    );
}

fn iptables_nat_runner(fixture_name: &str) -> CannedRunner {
    let body = fixture_bytes(fixture_name);
    let args: &[&str] = &NAT_DOCKER_ARGS;
    CannedRunner::new().with(IPTABLES, args, &body)
}

fn fail_by_host_port<'a>(fails: &'a [&Finding], port: &str) -> &'a Finding {
    let needle = format!("0.0.0.0:{port} ->");
    fails
        .iter()
        .copied()
        .find(|f| evidence(std::slice::from_ref(*f)).contains(&needle))
        .unwrap_or_else(|| panic!("no docker_bypass fail for host port {port}: {fails:#?}"))
}

#[test]
fn docker_bypass_rates_container_ports_high_and_hints_only_default_container_ports() {
    let nft = nft_runner("nat_container_ports_nft.json");
    let iptables = iptables_nat_runner("nat_container_ports_iptables.txt");
    for (name, runner) in [("nft", &nft), ("iptables", &iptables)] {
        let findings = run("firewall.docker_bypass", runner, 0);
        let fails: Vec<&Finding> = findings
            .iter()
            .filter(|f| f.status == Status::Fail)
            .collect();
        assert_eq!(fails.len(), 4, "{name}: {findings:#?}");
        for f in &fails {
            assert_eq!(f.severity, Severity::High, "{name}: {f:#?}");
            assert_eq!(f.confidence, Confidence::Medium, "{name}: {f:#?}");
            assert!(
                f.assumptions
                    .iter()
                    .any(|a| a == NO_CLOUD_FIREWALL_ASSUMPTION),
                "{name}: {f:#?}"
            );
        }

        let p2375 = fail_by_host_port(&fails, "2375");
        let ev = evidence(std::slice::from_ref(p2375));
        assert!(ev.contains("172.17.0.2:80"), "{name}: {ev}");
        assert!(
            !ev.contains("default port"),
            "{name}: host port 2375 must not get a hint: {ev}"
        );
        assert!(
            !ev.contains("container port 2375"),
            "{name}: hint must use the container port, not the host port: {ev}"
        );

        let p23 = fail_by_host_port(&fails, "23");
        let ev = evidence(std::slice::from_ref(p23));
        assert!(ev.contains("172.17.0.3:8080"), "{name}: {ev}");
        assert!(
            !ev.contains("default port"),
            "{name}: host port 23 must not get a hint: {ev}"
        );

        let p8080 = fail_by_host_port(&fails, "8080");
        let ev = evidence(std::slice::from_ref(p8080));
        assert!(ev.contains("172.17.0.4:6379"), "{name}: {ev}");
        assert!(
            ev.contains("container port 6379 is the default port of Redis"),
            "{name}: {ev}"
        );

        let p5432 = fail_by_host_port(&fails, "5432");
        let ev = evidence(std::slice::from_ref(p5432));
        assert!(ev.contains("172.17.0.5:5432"), "{name}: {ev}");
        assert!(
            ev.contains("container port 5432 is the default port of PostgreSQL"),
            "{name}: {ev}"
        );

        let all = evidence(&findings);
        assert!(
            !all.contains("8081"),
            "{name}: loopback-only publish must be ignored: {all}"
        );
    }
}

/// `(host port, service, Fingerprint before the field existed)`.
type Published<'a> = (&'a str, Option<&'a str>, &'a str);

#[test]
fn docker_bypass_sets_the_service_from_the_container_port() {
    let containers: &[Published<'_>] = &[
        // Host port 2375 in front of container port 80 is not the Docker API.
        (
            "2375",
            None,
            "d2dd2b6325a289343ed31d868d592d5afe86fde86db8658b06ac993b3f182c2f",
        ),
        (
            "23",
            None,
            "fdd191d4169aa3e1f23cc80f8cb570b0075841d9b8d565670c3763d2e5de1f50",
        ),
        (
            "8080",
            Some("redis"),
            "fccba2fb5aa0fe018133d57b86a4c221230cf675a3a6cadb015735b9daa0a97d",
        ),
        (
            "5432",
            Some("postgres"),
            "acc99ecdecbe3f8b5ee620adb29786cd0fdc87ab74ae8889fb938c487dc396a2",
        ),
    ];
    let ollama: &[Published<'_>] = &[(
        "8080",
        Some("ollama"),
        "fccba2fb5aa0fe018133d57b86a4c221230cf675a3a6cadb015735b9daa0a97d",
    )];
    let panel: &[Published<'_>] = &[(
        "8080",
        None,
        "fccba2fb5aa0fe018133d57b86a4c221230cf675a3a6cadb015735b9daa0a97d",
    )];
    // Over UDP only Memcached is the service of its default port.
    let udp: &[Published<'_>] = &[
        (
            "8080",
            None,
            "f1b3c2a11ae0c5cd117d6d11d999ca820c3e428da1980b192fbe2253c01dd572",
        ),
        (
            "8081",
            None,
            "8348a6cf9a40924dd089e3e863388e937a75dcf1b30f5d94f30715c598f08ed9",
        ),
        (
            "8082",
            Some("memcached"),
            "1642d5324e2fd97d203c8824aaa1edecc3fb388f69158422cd44a9e609eb3831",
        ),
    ];
    for (fixture, want) in [
        ("nat_container_ports", containers),
        ("nat_ollama_11434", ollama),
        ("nat_panel_8000", panel),
        ("nat_udp_ports", udp),
    ] {
        let nft = nft_runner(&format!("{fixture}_nft.json"));
        let iptables = iptables_nat_runner(&format!("{fixture}_iptables.txt"));
        for runner in [&nft, &iptables] {
            for lang in [Lang::En, Lang::Id] {
                let findings = run_with("firewall.docker_bypass", runner, 0, lang);
                let fails: Vec<&Finding> = findings
                    .iter()
                    .filter(|f| f.status == Status::Fail)
                    .collect();
                assert_eq!(fails.len(), want.len(), "{fixture}: {findings:#?}");
                for (port, service, fingerprint) in want {
                    let f = fail_by_host_port(&fails, port);
                    assert_eq!(f.service.as_deref(), *service, "{fixture} {port}");
                    assert_eq!(f.fingerprint, *fingerprint, "{fixture} {port}");
                }
            }
        }
    }
}

#[test]
fn docker_bypass_sets_every_service_word() {
    for (port, service) in [
        (2375, Some("docker_api")),
        (3306, Some("mysql")),
        (5432, Some("postgres")),
        (6379, Some("redis")),
        (27017, Some("mongodb")),
        (9200, Some("elasticsearch")),
        (11211, Some("memcached")),
        (11434, Some("ollama")),
        (2379, None),
        (5900, None),
        (80, None),
    ] {
        let rules = format!(
            "-N DOCKER\n-A DOCKER ! -i docker0 -p tcp -m tcp --dport 18080 -j DNAT --to-destination 172.17.0.2:{port}\n"
        );
        let runner = CannedRunner::new().with(IPTABLES, &NAT_DOCKER_ARGS, rules.as_bytes());
        let findings = run("firewall.docker_bypass", &runner, 0);
        assert_eq!(findings.len(), 1, "{port}: {findings:#?}");
        assert_eq!(findings[0].status, Status::Fail, "{port}");
        assert_eq!(findings[0].service.as_deref(), service, "{port}");
    }
}

#[test]
fn docker_bypass_names_ollama_for_container_port_11434() {
    let nft = nft_runner("nat_ollama_11434_nft.json");
    let iptables = iptables_nat_runner("nat_ollama_11434_iptables.txt");
    for (name, runner) in [("nft", &nft), ("iptables", &iptables)] {
        let findings = run("firewall.docker_bypass", runner, 0);
        let fails: Vec<&Finding> = findings
            .iter()
            .filter(|f| f.status == Status::Fail)
            .collect();
        assert_eq!(fails.len(), 1, "{name}: {findings:#?}");
        assert_eq!(fails[0].severity, Severity::High, "{name}: {fails:#?}");
        let ev = evidence(std::slice::from_ref(fails[0]));
        assert!(ev.contains("172.17.0.2:11434"), "{name}: {ev}");
        assert!(
            ev.contains("container port 11434 is the default port of Ollama"),
            "{name}: {ev}"
        );
    }

    let id = run_with("firewall.docker_bypass", &nft, 0, Lang::Id);
    assert!(
        evidence(&id).contains("port container 11434 adalah port default Ollama"),
        "{id:#?}"
    );
}

#[test]
fn docker_bypass_does_not_hint_panel_container_ports() {
    let nft = nft_runner("nat_panel_8000_nft.json");
    let iptables = iptables_nat_runner("nat_panel_8000_iptables.txt");
    for (name, runner) in [("nft", &nft), ("iptables", &iptables)] {
        let findings = run("firewall.docker_bypass", runner, 0);
        let fails: Vec<&Finding> = findings
            .iter()
            .filter(|f| f.status == Status::Fail)
            .collect();
        assert_eq!(fails.len(), 1, "{name}: {findings:#?}");
        assert_eq!(fails[0].severity, Severity::High, "{name}: {fails:#?}");
        let ev = evidence(std::slice::from_ref(fails[0]));
        assert!(ev.contains("172.17.0.4:8000"), "{name}: {ev}");
        assert!(
            !ev.contains("default port"),
            "{name}: panel port 8000 must not get a hint: {ev}"
        );
    }
}

#[test]
fn docker_bypass_hints_udp_container_ports_only_for_memcached() {
    let nft = nft_runner("nat_udp_ports_nft.json");
    let iptables = iptables_nat_runner("nat_udp_ports_iptables.txt");
    for (name, runner) in [("nft", &nft), ("iptables", &iptables)] {
        let findings = run("firewall.docker_bypass", runner, 0);
        let fails: Vec<&Finding> = findings
            .iter()
            .filter(|f| f.status == Status::Fail)
            .collect();
        assert_eq!(fails.len(), 3, "{name}: {findings:#?}");
        for f in &fails {
            assert_eq!(f.severity, Severity::High, "{name}: {f:#?}");
            assert!(
                evidence(std::slice::from_ref(*f)).contains("udp"),
                "{name}: {f:#?}"
            );
        }

        let redis = fail_by_host_port(&fails, "8080");
        let ev = evidence(std::slice::from_ref(redis));
        assert!(ev.contains("172.17.0.2:6379"), "{name}: {ev}");
        assert!(
            !ev.contains("default port"),
            "{name}: 6379/udp is not Redis: {ev}"
        );

        let docker = fail_by_host_port(&fails, "8081");
        let ev = evidence(std::slice::from_ref(docker));
        assert!(ev.contains("172.17.0.3:2375"), "{name}: {ev}");
        assert!(
            !ev.contains("default port"),
            "{name}: 2375/udp is not the Docker API: {ev}"
        );

        let memcached = fail_by_host_port(&fails, "8082");
        let ev = evidence(std::slice::from_ref(memcached));
        assert!(ev.contains("172.17.0.4:11211"), "{name}: {ev}");
        assert!(
            ev.contains("container port 11211 is the default port of Memcached"),
            "{name}: {ev}"
        );
    }
}

#[test]
fn docker_bypass_default_port_hint_is_bilingual() {
    let runner = nft_runner("nat_container_ports_nft.json");
    let en = run_with("firewall.docker_bypass", &runner, 0, Lang::En);
    let id = run_with("firewall.docker_bypass", &runner, 0, Lang::Id);
    assert_eq!(en.len(), id.len());
    for (e, i) in en.iter().zip(id.iter()) {
        assert_eq!(e.fingerprint, i.fingerprint);
        assert_eq!(e.status, i.status);
    }
    let en_ev = evidence(&en);
    let id_ev = evidence(&id);
    assert!(en_ev.contains("container port 6379 is the default port of Redis"));
    assert!(en_ev.contains("container port 5432 is the default port of PostgreSQL"));
    assert!(id_ev.contains("port container 6379 adalah port default Redis"));
    assert!(id_ev.contains("port container 5432 adalah port default PostgreSQL"));
    assert!(!id_ev.contains("container port 6379 is the default port"));
    assert_ne!(en_ev, id_ev);
}

#[test]
fn docker_bypass_fills_xt_destination_and_hints_redis() {
    let baseline = run(
        "firewall.docker_bypass",
        &nft_runner("ubuntu2404_docker_xt.json"),
        0,
    );
    assert_eq!(baseline.len(), 1, "{baseline:#?}");
    assert_eq!(baseline[0].status, Status::Fail, "{baseline:#?}");
    assert!(
        evidence(&baseline).contains("nftables nat/DOCKER: tcp 0.0.0.0:8080 -> DNAT ?"),
        "{baseline:#?}"
    );

    let findings = run(
        "firewall.docker_bypass",
        &nft_and_nat_runner("ubuntu2404_docker_xt.json", "iptables_xt_redis.txt"),
        0,
    );
    assert_eq!(findings.len(), 1, "{findings:#?}");
    let f = &findings[0];
    assert_eq!(f.status, Status::Fail, "{f:#?}");
    assert_eq!(f.severity, Severity::High, "{f:#?}");
    assert_eq!(f.fingerprint, baseline[0].fingerprint);
    let ev = evidence(&findings);
    assert!(
        ev.contains("nftables nat/DOCKER: tcp 0.0.0.0:8080 -> DNAT 172.17.0.2:6379"),
        "{ev}"
    );
    assert!(
        ev.contains("container port 6379 is the default port of Redis"),
        "{ev}"
    );
    assert!(!ev.contains("DNAT ?"), "{ev}");
}

#[test]
fn docker_bypass_fills_xt_destination_without_hint_for_port_80() {
    let baseline = run(
        "firewall.docker_bypass",
        &nft_runner("ubuntu2404_docker_xt.json"),
        0,
    );
    let findings = run(
        "firewall.docker_bypass",
        &nft_and_nat_runner("ubuntu2404_docker_xt.json", "iptables_xt_http.txt"),
        0,
    );
    assert_eq!(findings.len(), 1, "{findings:#?}");
    let f = &findings[0];
    assert_eq!(f.status, Status::Fail, "{f:#?}");
    assert_eq!(f.severity, Severity::High, "{f:#?}");
    assert_eq!(f.fingerprint, baseline[0].fingerprint);
    let ev = evidence(&findings);
    assert!(
        ev.contains("nftables nat/DOCKER: tcp 0.0.0.0:8080 -> DNAT 172.17.0.2:80"),
        "{ev}"
    );
    assert!(!ev.contains("default port"), "{ev}");
    assert!(!ev.contains("container port"), "{ev}");
}

#[test]
fn docker_bypass_matches_32_prefix_and_keeps_nft_address_in_key() {
    let baseline = run(
        "firewall.docker_bypass",
        &nft_runner("ubuntu2404_docker_xt_daddr.json"),
        0,
    );
    assert_eq!(baseline.len(), 1, "{baseline:#?}");
    assert_eq!(baseline[0].status, Status::Fail, "{baseline:#?}");
    assert!(
        evidence(&baseline).contains("nftables nat/DOCKER: tcp 10.97.0.7:8080 -> DNAT ?"),
        "{baseline:#?}"
    );

    let findings = run(
        "firewall.docker_bypass",
        &nft_and_nat_runner(
            "ubuntu2404_docker_xt_daddr.json",
            "iptables_xt_daddr_redis.txt",
        ),
        0,
    );
    assert_eq!(findings.len(), 1, "{findings:#?}");
    let f = &findings[0];
    assert_eq!(f.status, Status::Fail, "{f:#?}");
    assert_eq!(f.severity, Severity::High, "{f:#?}");
    assert_eq!(f.fingerprint, baseline[0].fingerprint);
    let ev = evidence(&findings);
    assert!(
        ev.contains("nftables nat/DOCKER: tcp 10.97.0.7:8080 -> DNAT 172.17.0.2:6379"),
        "{ev}"
    );
    assert!(
        ev.contains("container port 6379 is the default port of Redis"),
        "{ev}"
    );
    assert!(!ev.contains("10.97.0.7/32"), "{ev}");
    assert!(!ev.contains("DNAT ?"), "{ev}");
}

#[test]
fn docker_bypass_leaves_xt_destination_unknown_when_iptables_route_differs() {
    let baseline = run(
        "firewall.docker_bypass",
        &nft_runner("ubuntu2404_docker_xt.json"),
        0,
    );
    let findings = run(
        "firewall.docker_bypass",
        &nft_and_nat_runner("ubuntu2404_docker_xt.json", "iptables_xt_nonmatch.txt"),
        0,
    );
    assert_eq!(findings, baseline, "{findings:#?}");
    let ev = evidence(&findings);
    assert!(ev.contains("0.0.0.0:8080 -> DNAT ?"), "{ev}");
    assert!(!ev.contains("default port"), "{ev}");
}

#[test]
fn docker_bypass_leaves_xt_destination_unknown_when_matching_destinations_differ() {
    let baseline = run(
        "firewall.docker_bypass",
        &nft_runner("ubuntu2404_docker_xt.json"),
        0,
    );
    let findings = run(
        "firewall.docker_bypass",
        &nft_and_nat_runner(
            "ubuntu2404_docker_xt.json",
            "iptables_xt_two_destinations.txt",
        ),
        0,
    );
    assert_eq!(findings, baseline, "{findings:#?}");
    let ev = evidence(&findings);
    assert!(ev.contains("0.0.0.0:8080 -> DNAT ?"), "{ev}");
    assert!(!ev.contains("default port"), "{ev}");
}

#[test]
fn docker_bypass_ignores_xt_destination_lookup_failures() {
    let baseline = run(
        "firewall.docker_bypass",
        &nft_runner("ubuntu2404_docker_xt.json"),
        0,
    );
    let nft_body = fixture_bytes("ubuntu2404_docker_xt.json");

    let missing = run(
        "firewall.docker_bypass",
        &nft_runner("ubuntu2404_docker_xt.json"),
        0,
    );
    assert_eq!(missing, baseline);

    let failed_runner = CannedRunner::new()
        .with(NFT, &NFT_ARGS, &nft_body)
        .with_output(IPTABLES, &NAT_DOCKER_ARGS, permission_denied());
    let failed = run("firewall.docker_bypass", &failed_runner, 0);
    assert_eq!(failed, baseline, "{failed:#?}");
    assert_eq!(failed[0].status, Status::Fail, "{failed:#?}");
    assert_eq!(failed[0].severity, Severity::High, "{failed:#?}");

    for name in ["iptables_xt_other_output.txt", "iptables_xt_garbage.txt"] {
        let findings = run(
            "firewall.docker_bypass",
            &nft_and_nat_runner("ubuntu2404_docker_xt.json", name),
            0,
        );
        assert_eq!(findings, baseline, "{name}: {findings:#?}");
        assert_eq!(findings[0].status, Status::Fail, "{name}: {findings:#?}");
        assert!(evidence(&findings).contains("DNAT ?"), "{name}");
    }
}

#[test]
fn docker_bypass_fills_only_xt_port_with_a_matching_iptables_rule() {
    let baseline = run(
        "firewall.docker_bypass",
        &nft_runner("ubuntu2404_docker_xt_two_ports.json"),
        0,
    );
    let baseline_fails: Vec<&Finding> = baseline
        .iter()
        .filter(|f| f.status == Status::Fail)
        .collect();
    assert_eq!(baseline_fails.len(), 2, "{baseline:#?}");
    assert!(
        baseline_fails
            .iter()
            .all(|f| evidence(std::slice::from_ref(*f)).contains("DNAT ?")),
        "{baseline:#?}"
    );

    let findings = run(
        "firewall.docker_bypass",
        &nft_and_nat_runner(
            "ubuntu2404_docker_xt_two_ports.json",
            "iptables_xt_redis.txt",
        ),
        0,
    );
    let fails: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.status == Status::Fail)
        .collect();
    assert_eq!(fails.len(), 2, "{findings:#?}");
    for f in &fails {
        assert_eq!(f.severity, Severity::High, "{f:#?}");
        assert!(
            baseline_fails
                .iter()
                .any(|b| b.fingerprint == f.fingerprint),
            "fingerprint changed: {f:#?}"
        );
    }

    let matched = fail_by_host_port(&fails, "8080");
    let ev = evidence(std::slice::from_ref(matched));
    assert!(ev.contains("DNAT 172.17.0.2:6379"), "{ev}");
    assert!(
        ev.contains("container port 6379 is the default port of Redis"),
        "{ev}"
    );

    let unmatched = fail_by_host_port(&fails, "9090");
    let ev = evidence(std::slice::from_ref(unmatched));
    assert!(ev.contains("0.0.0.0:9090 -> DNAT ?"), "{ev}");
    assert!(!ev.contains("default port"), "{ev}");
    assert!(!ev.contains("172.17.0.2:6379"), "{ev}");
}

#[test]
fn docker_bypass_keeps_native_nft_destinations_unchanged() {
    let without = run("firewall.docker_bypass", &nft_runner("docker_ufw.json"), 0);
    let with_answers = run(
        "firewall.docker_bypass",
        &nft_and_nat_runner(
            "docker_ufw.json",
            "iptables_xt_native_other_destinations.txt",
        ),
        0,
    );
    assert_eq!(with_answers, without, "{with_answers:#?}");
    let ev = evidence(&with_answers);
    assert!(ev.contains("172.17.0.2:80"), "{ev}");
    assert!(ev.contains("172.17.0.3:6379"), "{ev}");
    assert!(!ev.contains("172.17.0.9"), "{ev}");
}

#[test]
fn docker_bypass_mixed_ruleset_fills_only_xt_destination() {
    let baseline = run(
        "firewall.docker_bypass",
        &nft_runner("ubuntu2404_docker_mixed.json"),
        0,
    );
    let baseline_fails: Vec<&Finding> = baseline
        .iter()
        .filter(|f| f.status == Status::Fail)
        .collect();
    assert_eq!(baseline_fails.len(), 2, "{baseline:#?}");
    let baseline_ev = evidence(&baseline);
    assert!(
        baseline_ev.contains("nftables nat/DOCKER: tcp 0.0.0.0:8080 -> DNAT 172.17.0.2:80"),
        "{baseline_ev}"
    );
    assert!(
        baseline_ev.contains("nftables nat/DOCKER: tcp 0.0.0.0:9090 -> DNAT ?"),
        "{baseline_ev}"
    );

    let findings = run(
        "firewall.docker_bypass",
        &nft_and_nat_runner("ubuntu2404_docker_mixed.json", "iptables_xt_mixed.txt"),
        0,
    );
    let fails: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.status == Status::Fail)
        .collect();
    assert_eq!(fails.len(), 2, "{findings:#?}");
    for f in &fails {
        assert_eq!(f.severity, Severity::High, "{f:#?}");
        assert!(
            baseline_fails
                .iter()
                .any(|b| b.fingerprint == f.fingerprint),
            "fingerprint changed: {f:#?}"
        );
    }

    let native = fail_by_host_port(&fails, "8080");
    let ev = evidence(std::slice::from_ref(native));
    assert!(
        ev.contains("nftables nat/DOCKER: tcp 0.0.0.0:8080 -> DNAT 172.17.0.2:80"),
        "{ev}"
    );
    assert!(!ev.contains("172.17.0.9"), "{ev}");

    let xt = fail_by_host_port(&fails, "9090");
    let ev = evidence(std::slice::from_ref(xt));
    assert!(
        ev.contains("nftables nat/DOCKER: tcp 0.0.0.0:9090 -> DNAT 172.17.0.3:6379"),
        "{ev}"
    );
    assert!(
        ev.contains("container port 6379 is the default port of Redis"),
        "{ev}"
    );
}

#[test]
fn docker_bypass_filled_xt_destination_hint_is_bilingual() {
    let runner = nft_and_nat_runner("ubuntu2404_docker_xt.json", "iptables_xt_redis.txt");
    let en = run_with("firewall.docker_bypass", &runner, 0, Lang::En);
    let id = run_with("firewall.docker_bypass", &runner, 0, Lang::Id);
    assert_eq!(en.len(), 1, "{en:#?}");
    assert_eq!(id.len(), 1, "{id:#?}");
    assert_eq!(en[0].fingerprint, id[0].fingerprint);
    assert_eq!(en[0].status, id[0].status);
    let en_ev = evidence(&en);
    let id_ev = evidence(&id);
    assert!(
        en_ev.contains("container port 6379 is the default port of Redis"),
        "{en_ev}"
    );
    assert!(
        id_ev.contains("port container 6379 adalah port default Redis"),
        "{id_ev}"
    );
    assert!(!id_ev.contains("container port 6379 is the default port"));
    assert_ne!(en_ev, id_ev);
}
