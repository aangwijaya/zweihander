//! Group `firewall`: active input firewall and Docker NAT bypass checks.
//!
//! nftables is read as JSON (`nft -j list ruleset`) through [`parse_nft_json`];
//! the legacy fallbacks use `iptables -S INPUT`, `ufw status` and
//! `iptables -t nat -S DOCKER`. All commands go through [`Ctx::cmd`].

use std::collections::BTreeSet;

use zwei_core::text::escape_invisible;
use zwei_core::{Category, Exposure, Finding, Lang, Severity};

use crate::ctx::Ctx;
use crate::engine::{Rule, RuleDef};
use crate::parse::nft::{NftMatch, NftRuleset, parse_nft_json};
use crate::rules::network::{PANEL_PORTS, default_port_service, default_port_service_name};
use crate::rules::ssh::NO_CLOUD_FIREWALL_ASSUMPTION;
use crate::runner::{CmdError, CmdOutput};

const NFT: &str = "/usr/sbin/nft";
const IPTABLES: &str = "/usr/sbin/iptables";
const UFW: &str = "/usr/sbin/ufw";

const NFT_ARGS: [&str; 3] = ["-j", "list", "ruleset"];
const INPUT_ARGS: [&str; 2] = ["-S", "INPUT"];
const NAT_DOCKER_ARGS: [&str; 4] = ["-t", "nat", "-S", "DOCKER"];
const UFW_ARGS: [&str; 1] = ["status"];

/// The Rules of this group.
pub fn rules() -> Vec<Rule> {
    vec![
        Rule {
            def: &FIREWALL_ACTIVE,
            run: active,
        },
        Rule {
            def: &FIREWALL_DOCKER_BYPASS,
            run: docker_bypass,
        },
    ]
}

static FIREWALL_ACTIVE: RuleDef = RuleDef {
    id: "firewall.active",
    category: Category::Firewall,
    severity: Severity::High,
    exposure: Exposure::Internet,
    cwe: &["CWE-284"],
    owasp: &[],
    title: ("Host firewall is not active", "Firewall host tidak aktif"),
    description: (
        "Checks for an active input packet filter: an nftables chain hooked to input that has rules or policy drop, falling back to iptables -S INPUT and ufw status. Without an active firewall every listening service is reachable from the network. Exposure assumes no cloud firewall in front of the host.",
        "Memeriksa filter paket input yang aktif: chain nftables dengan hook input yang berisi rule atau policy drop, dengan fallback iptables -S INPUT dan ufw status. Tanpa firewall aktif setiap layanan yang listen bisa dijangkau dari jaringan. Exposure mengasumsikan tidak ada cloud firewall di depan host.",
    ),
    remediation: (
        "Enable a default-deny input firewall, for example `ufw default deny incoming` and `ufw enable`, or an nftables/iptables INPUT chain with policy drop and explicit rules for the ports you need.",
        "Aktifkan firewall input default-deny, misalnya `ufw default deny incoming` dan `ufw enable`, atau chain INPUT nftables/iptables dengan policy drop dan rule eksplisit untuk port yang dibutuhkan.",
    ),
};

static FIREWALL_DOCKER_BYPASS: RuleDef = RuleDef {
    id: "firewall.docker_bypass",
    category: Category::Firewall,
    severity: Severity::High,
    exposure: Exposure::Internet,
    cwe: &["CWE-284"],
    owasp: &[],
    title: (
        "Docker publishes a container port past the host firewall",
        "Docker mem-publish port container melewati firewall host",
    ),
    description: (
        "Reads Docker NAT DNAT rules from nftables (table nat, chain DOCKER), with an iptables -t nat -S DOCKER fallback, to find container ports published to a non-loopback address (0.0.0.0 or a specific public or LAN IP). Docker inserts these DNAT rules ahead of UFW/firewalld, and the rule works with userland-proxy off because it reads NAT rather than listeners. Exposure assumes no cloud firewall in front of the host.",
        "Membaca aturan NAT DNAT Docker dari nftables (tabel nat, chain DOCKER), dengan fallback iptables -t nat -S DOCKER, untuk menemukan port container yang dipublish ke alamat non-loopback (0.0.0.0 atau IP publik/LAN tertentu). Docker menyisipkan aturan DNAT ini di depan UFW/firewalld, dan Rule ini tetap bekerja saat userland-proxy dimatikan karena membaca NAT, bukan listener. Exposure mengasumsikan tidak ada cloud firewall di depan host.",
    ),
    remediation: (
        "Publish ports only on loopback (`-p 127.0.0.1:PORT:PORT`) or do not publish them at all, and filter forwarded container traffic explicitly in the DOCKER-USER chain; do not rely on UFW to block Docker ports.",
        "Publish port hanya di loopback (`-p 127.0.0.1:PORT:PORT`) atau jangan dipublish, dan filter lalu lintas container secara eksplisit di chain DOCKER-USER; jangan mengandalkan UFW untuk memblokir port Docker.",
    ),
};

#[derive(Debug, Clone)]
struct CmdFailure {
    detail: String,
    permission: bool,
}

impl CmdFailure {
    fn unavailable(detail: String) -> CmdFailure {
        CmdFailure {
            detail,
            permission: false,
        }
    }
}

fn command_label(program: &str, args: &[&str]) -> String {
    let name = program.rsplit('/').next().unwrap_or(program);
    if args.is_empty() {
        name.to_string()
    } else {
        format!("{name} {}", args.join(" "))
    }
}

fn sanitize(text: &str, max_chars: usize) -> String {
    let escaped = escape_invisible(text.trim());
    let mut out: String = escaped.chars().take(max_chars).collect();
    if escaped.chars().count() > max_chars {
        out.push('…');
    }
    out
}

fn permission_denied(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    [
        "operation not permitted",
        "permission denied",
        "you must be root",
        "you need to be root",
        "must be run as root",
        "requires root",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn output_failure(label: &str, out: &CmdOutput) -> CmdFailure {
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let message = if !stderr.trim().is_empty() {
        stderr.trim()
    } else {
        stdout.trim()
    };
    let status = out
        .status
        .map(|code| format!("exit status {code}"))
        .unwrap_or_else(|| "terminated by signal".to_string());
    let detail = if message.is_empty() {
        format!("{label}: {status}")
    } else {
        format!("{label}: {status}: {}", sanitize(message, 160))
    };
    let permission = permission_denied(&detail);
    CmdFailure { detail, permission }
}

fn run_cmd(ctx: &Ctx<'_>, program: &str, args: &[&str]) -> Result<CmdOutput, CmdFailure> {
    let label = command_label(program, args);
    match ctx.cmd.run(program, args) {
        Ok(out) => Ok(out),
        Err(CmdError::NotFound) => Err(CmdFailure::unavailable(format!(
            "{label}: command not found"
        ))),
        Err(e) => Err(CmdFailure::unavailable(format!("{label}: {e}"))),
    }
}

fn skipped_finding(def: &RuleDef, ctx: &Ctx<'_>, key: &str, failures: &[CmdFailure]) -> Finding {
    let needs_root = failures.iter().any(|f| f.permission) || !ctx.is_root();
    let mut b = def.finding(ctx, None, None, key);
    if needs_root {
        b = b.root();
    }
    for failure in failures {
        b = b.evidence(&failure.detail);
    }
    let reason = if needs_root {
        "needs root: cannot read firewall state"
    } else {
        "cannot read firewall state"
    };
    b.skipped(reason)
}

enum ActiveOutcome {
    Active(Vec<String>),
    Inactive(Vec<String>),
}

fn active_from_nft(ruleset: &NftRuleset) -> ActiveOutcome {
    let mut active_lines = Vec::new();
    let mut inactive_lines = Vec::new();
    let mut saw_input_chain = false;
    for chain in &ruleset.chains {
        if !chain
            .hook
            .as_deref()
            .is_some_and(|h| h.eq_ignore_ascii_case("input"))
        {
            continue;
        }
        saw_input_chain = true;
        let rule_count = ruleset
            .rules
            .iter()
            .filter(|r| r.family == chain.family && r.table == chain.table && r.chain == chain.name)
            .count();
        let policy = chain.policy.as_deref().unwrap_or("none");
        let policy_drop = policy.eq_ignore_ascii_case("drop");
        let line = format!(
            "nftables: chain {} {} {} (hook input) policy {} with {} rule(s)",
            chain.family, chain.table, chain.name, policy, rule_count
        );
        if policy_drop || rule_count > 0 {
            active_lines.push(line);
        } else {
            inactive_lines.push(format!("{line}; no rules and policy is not drop"));
        }
    }
    if !active_lines.is_empty() {
        ActiveOutcome::Active(active_lines)
    } else if !saw_input_chain {
        ActiveOutcome::Inactive(vec!["nftables: no chain with hook input".to_string()])
    } else {
        ActiveOutcome::Inactive(inactive_lines)
    }
}

struct IptablesInput {
    policy: Option<String>,
    rules: usize,
}

fn parse_iptables_input(output: &str) -> Option<IptablesInput> {
    let mut policy = None;
    let mut rules = 0;
    let mut recognized = false;
    for raw in output.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        match parts.next() {
            Some("-P") => {
                if parts
                    .next()
                    .is_some_and(|chain| chain.eq_ignore_ascii_case("INPUT"))
                    && let Some(action) = parts.next()
                {
                    policy = Some(action.to_string());
                    recognized = true;
                }
            }
            Some("-A")
                if parts
                    .next()
                    .is_some_and(|chain| chain.eq_ignore_ascii_case("INPUT")) =>
            {
                rules += 1;
                recognized = true;
            }
            Some("-N")
                if parts
                    .next()
                    .is_some_and(|chain| chain.eq_ignore_ascii_case("INPUT")) =>
            {
                recognized = true;
            }
            _ => {}
        }
    }
    recognized.then_some(IptablesInput { policy, rules })
}

fn active_from_iptables(output: &str) -> Result<ActiveOutcome, String> {
    let Some(parsed) = parse_iptables_input(output) else {
        return Err("unrecognized or empty output".to_string());
    };
    let policy = parsed.policy.as_deref().unwrap_or("unknown");
    let policy_drop = policy.eq_ignore_ascii_case("drop");
    if policy_drop || parsed.rules > 0 {
        Ok(ActiveOutcome::Active(vec![format!(
            "iptables -S INPUT: policy {policy} with {} rule(s)",
            parsed.rules
        )]))
    } else {
        Ok(ActiveOutcome::Inactive(vec![format!(
            "iptables -S INPUT: policy {policy} and no rules"
        )]))
    }
}

fn parse_ufw_status(output: &str) -> Option<bool> {
    for line in output.lines() {
        let lower = line.trim().to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("status:") {
            let value = rest.trim();
            if value.starts_with("inactive") {
                return Some(false);
            }
            if value.starts_with("active") {
                return Some(true);
            }
        }
    }
    None
}

fn detect_active(ctx: &Ctx<'_>) -> Result<ActiveOutcome, Vec<CmdFailure>> {
    let mut failures = Vec::new();
    let mut nft_inactive: Option<Vec<String>> = None;

    match run_cmd(ctx, NFT, &NFT_ARGS) {
        Ok(out) if out.status == Some(0) => match parse_nft_json(&out.stdout) {
            Ok(ruleset) => match active_from_nft(&ruleset) {
                ActiveOutcome::Active(lines) => return Ok(ActiveOutcome::Active(lines)),
                ActiveOutcome::Inactive(lines) => nft_inactive = Some(lines),
            },
            Err(e) => failures.push(CmdFailure::unavailable(format!("nft -j list ruleset: {e}"))),
        },
        Ok(out) => failures.push(output_failure("nft -j list ruleset", &out)),
        Err(f) => failures.push(f),
    }

    match run_cmd(ctx, IPTABLES, &INPUT_ARGS) {
        Ok(out) if out.status == Some(0) => {
            let text = String::from_utf8_lossy(&out.stdout);
            match active_from_iptables(&text) {
                Ok(outcome) => return Ok(outcome),
                Err(reason) => failures.push(CmdFailure::unavailable(format!(
                    "iptables -S INPUT: {reason}"
                ))),
            }
        }
        Ok(out) => failures.push(output_failure("iptables -S INPUT", &out)),
        Err(f) => failures.push(f),
    }

    match run_cmd(ctx, UFW, &UFW_ARGS) {
        Ok(out) if out.status == Some(0) => {
            let text = String::from_utf8_lossy(&out.stdout);
            match parse_ufw_status(&text) {
                Some(true) => {
                    return Ok(ActiveOutcome::Active(vec![
                        "ufw status: Status: active".to_string(),
                    ]));
                }
                Some(false) => {
                    return Ok(ActiveOutcome::Inactive(vec![
                        "ufw status: Status: inactive".to_string(),
                    ]));
                }
                None => failures.push(CmdFailure::unavailable(format!(
                    "ufw status: unrecognized output ({})",
                    sanitize(&text, 120)
                ))),
            }
        }
        Ok(out) => failures.push(output_failure("ufw status", &out)),
        Err(f) => failures.push(f),
    }

    if let Some(lines) = nft_inactive {
        return Ok(ActiveOutcome::Inactive(lines));
    }
    Err(failures)
}

fn active(ctx: &Ctx<'_>) -> Vec<Finding> {
    let key = "input";
    let builder = |lines: &[String]| {
        let mut b = FIREWALL_ACTIVE
            .finding(ctx, None, None, key)
            .assume(NO_CLOUD_FIREWALL_ASSUMPTION);
        for line in lines {
            b = b.evidence(line);
        }
        b
    };
    match detect_active(ctx) {
        Ok(ActiveOutcome::Active(lines)) => vec![builder(&lines).pass()],
        Ok(ActiveOutcome::Inactive(lines)) => vec![builder(&lines).fail()],
        Err(failures) => vec![skipped_finding(&FIREWALL_ACTIVE, ctx, key, &failures)],
    }
}

#[derive(Debug, Clone)]
struct DockerExposure {
    source: String,
    /// Address the port is published on: `0.0.0.0` when the rule has no
    /// destination match, else the first non-loopback destination.
    bind: String,
    protocol: String,
    host_port: Option<u16>,
    host_port_text: Option<String>,
    target: String,
    target_port: Option<u16>,
}

impl DockerExposure {
    fn evidence(&self) -> String {
        let protocol = if self.protocol.is_empty() {
            "any"
        } else {
            self.protocol.as_str()
        };
        let port = self
            .host_port
            .map(|p| p.to_string())
            .or_else(|| self.host_port_text.clone())
            .unwrap_or_else(|| "?".to_string());
        let target = if self.target.is_empty() {
            "?".to_string()
        } else {
            sanitize(&self.target, 120)
        };
        format!(
            "{}: {} {}:{} -> DNAT {}",
            self.source,
            protocol,
            sanitize(&self.bind, 64),
            port,
            target
        )
    }
}

fn parse_port_text(text: &str) -> Option<u16> {
    let digits: String = text
        .trim()
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse().ok()
}

fn is_wildcard_destination(value: &str) -> bool {
    let value = value.trim().trim_matches('"');
    if value == "*" || value.eq_ignore_ascii_case("any") || value == "0.0.0.0" || value == "::" {
        return true;
    }
    if let Some((_, prefix)) = value.split_once('/') {
        let prefix = prefix.trim();
        if prefix == "0" || prefix == "0.0.0.0" {
            return true;
        }
    }
    false
}

/// A DNAT destination only reachable from this host: 127.0.0.0/8 or ::1.
/// Anything else (0.0.0.0, a public or LAN address) is reachable from outside
/// and skips the filter chains UFW and firewalld manage.
fn is_loopback_destination(value: &str) -> bool {
    let value = value.trim().trim_matches('"');
    let addr = value.split_once('/').map_or(value, |(a, _)| a).trim();
    addr.parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

fn is_equality_op(op: &str) -> bool {
    op == "==" || op.eq_ignore_ascii_case("eq") || op.eq_ignore_ascii_case("in")
}

fn is_inequality_op(op: &str) -> bool {
    op == "!=" || op.eq_ignore_ascii_case("neq") || op.eq_ignore_ascii_case("not_in")
}

fn is_daddr_match(m: &NftMatch) -> bool {
    m.left.ends_with(".daddr")
}

fn destination_allows_all_nft(matches: &[NftMatch]) -> bool {
    let mut positive_seen = false;
    let mut positive_reachable = false;
    for m in matches.iter().filter(|m| is_daddr_match(m)) {
        if is_equality_op(&m.op) {
            positive_seen = true;
            if m.right.iter().any(|v| !is_loopback_destination(v)) {
                positive_reachable = true;
            }
        } else if is_inequality_op(&m.op) && m.right.iter().any(|v| is_wildcard_destination(v)) {
            return false;
        }
    }
    if positive_seen {
        positive_reachable
    } else {
        true
    }
}

fn nft_dport(matches: &[NftMatch]) -> (String, Option<u16>, Option<String>) {
    let mut protocol = String::new();
    let mut port = None;
    let mut port_text = None;
    for m in matches {
        if m.left == "meta.l4proto"
            && is_equality_op(&m.op)
            && protocol.is_empty()
            && let Some(v) = m.right.first()
        {
            protocol = v.clone();
        }
        if is_equality_op(&m.op)
            && let Some(rest) = m.left.strip_prefix("payload.")
            && let Some((proto, field)) = rest.split_once('.')
            && field == "dport"
        {
            if protocol.is_empty() {
                protocol = proto.to_string();
            }
            if port_text.is_none()
                && let Some(v) = m.right.first()
            {
                port_text = Some(v.clone());
                port = parse_port_text(v);
            }
        }
        if m.left == "th.dport"
            && is_equality_op(&m.op)
            && port_text.is_none()
            && let Some(v) = m.right.first()
        {
            port_text = Some(v.clone());
            port = parse_port_text(v);
        }
    }
    (protocol, port, port_text)
}

fn format_target(addr: &str, port: Option<u16>) -> String {
    match port {
        Some(port) if addr.contains(':') && !addr.starts_with('[') => format!("[{addr}]:{port}"),
        Some(port) => format!("{addr}:{port}"),
        None => addr.to_string(),
    }
}

fn docker_exposures_from_nft(ruleset: &NftRuleset) -> Vec<DockerExposure> {
    let mut out = Vec::new();
    for rule in &ruleset.rules {
        if !rule.table.eq_ignore_ascii_case("nat") || rule.chain != "DOCKER" {
            continue;
        }
        let Some(dnat) = &rule.dnat else {
            continue;
        };
        if !destination_allows_all_nft(&rule.matches) {
            continue;
        }
        let bind = rule
            .matches
            .iter()
            .filter(|m| is_daddr_match(m) && is_equality_op(&m.op))
            .flat_map(|m| m.right.iter())
            .find(|v| !is_loopback_destination(v))
            .map(|v| v.trim_matches('"').to_string())
            .unwrap_or_else(|| "0.0.0.0".to_string());
        let (protocol, host_port, host_port_text) = nft_dport(&rule.matches);
        let target = format_target(&dnat.addr, dnat.port);
        out.push(DockerExposure {
            bind,
            source: format!("nftables {}/{}", rule.table, rule.chain),
            protocol,
            host_port,
            host_port_text,
            target,
            target_port: dnat.port,
        });
    }
    out
}

fn shell_tokens(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if let Some(q) = quote {
            if c == q {
                quote = None;
            } else if c == '\\' && q == '"' {
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            } else {
                current.push(c);
            }
        } else if c == '"' || c == '\'' {
            quote = Some(c);
        } else if c == '\\' {
            if let Some(next) = chars.next() {
                current.push(next);
            }
        } else if c.is_whitespace() {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
        } else {
            current.push(c);
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn normalize_protocol(value: &str) -> String {
    match value.to_ascii_lowercase().as_str() {
        "6" => "tcp".to_string(),
        "17" => "udp".to_string(),
        other => other.to_string(),
    }
}

fn split_destination(raw: &str) -> (String, Option<u16>) {
    let raw = raw.trim();
    if let Some(rest) = raw.strip_prefix('[')
        && let Some(end) = rest.find(']')
    {
        let addr = rest[..end].to_string();
        let port = rest[end + 1..].strip_prefix(':').and_then(parse_port_text);
        return (addr, port);
    }
    if let Some((addr, port)) = raw.rsplit_once(':')
        && !addr.contains(':')
    {
        return (addr.to_string(), parse_port_text(port));
    }
    (raw.to_string(), None)
}

fn iptables_destination_allows_all(positive: &[String], negative: &[String]) -> bool {
    if !positive.is_empty() && positive.iter().all(|v| is_loopback_destination(v)) {
        return false;
    }
    if negative.iter().any(|v| is_wildcard_destination(v)) {
        return false;
    }
    true
}

fn parse_docker_dnat_line(line: &str) -> Option<DockerExposure> {
    let tokens = shell_tokens(line);
    if tokens.len() < 3 || tokens[0] != "-A" || tokens[1] != "DOCKER" {
        return None;
    }
    let mut i = 2;
    let mut negated = false;
    let mut is_dnat = false;
    let mut target_raw = None;
    let mut protocol = String::new();
    let mut host_port = None;
    let mut host_port_text = None;
    let mut positive_dest: Vec<String> = Vec::new();
    let mut negative_dest: Vec<String> = Vec::new();

    while i < tokens.len() {
        let token = tokens[i].as_str();
        if token == "!" {
            negated = true;
            i += 1;
            continue;
        }
        let next = tokens.get(i + 1).cloned();
        match token {
            "-j" | "--jump" => {
                if let Some(value) = next {
                    if !negated && value.eq_ignore_ascii_case("DNAT") {
                        is_dnat = true;
                    }
                    i += 2;
                } else {
                    i += 1;
                }
            }
            "--to-destination" | "--to" => {
                if let Some(value) = next {
                    if !negated {
                        target_raw = Some(value);
                    }
                    i += 2;
                } else {
                    i += 1;
                }
            }
            "-p" | "--protocol" => {
                if let Some(value) = next {
                    if !negated {
                        protocol = normalize_protocol(&value);
                    }
                    i += 2;
                } else {
                    i += 1;
                }
            }
            "--dport" | "--destination-port" | "--dports" | "--destination-ports" => {
                if let Some(value) = next {
                    if !negated && host_port_text.is_none() {
                        let first = value.split([',', ':']).next().unwrap_or(&value);
                        host_port_text = Some(first.to_string());
                        host_port = parse_port_text(first);
                    }
                    i += 2;
                } else {
                    i += 1;
                }
            }
            "-d" | "--destination" => {
                if let Some(value) = next {
                    if negated {
                        negative_dest.push(value);
                    } else {
                        positive_dest.push(value);
                    }
                    i += 2;
                } else {
                    i += 1;
                }
            }
            _ => i += 1,
        }
        negated = false;
    }

    if !is_dnat || !iptables_destination_allows_all(&positive_dest, &negative_dest) {
        return None;
    }
    let target = target_raw.unwrap_or_default();
    let (_, target_port) = split_destination(&target);
    let bind = positive_dest
        .iter()
        .find(|v| !is_loopback_destination(v))
        .cloned()
        .unwrap_or_else(|| "0.0.0.0".to_string());
    Some(DockerExposure {
        source: "iptables -t nat -S DOCKER".to_string(),
        bind,
        protocol,
        host_port,
        host_port_text,
        target,
        target_port,
    })
}

fn iptables_exposures_from_docker(output: &str) -> Result<Vec<DockerExposure>, String> {
    let mut exposures = Vec::new();
    let mut recognized = false;
    for raw in output.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        match parts.next() {
            Some("-N") if parts.next() == Some("DOCKER") => {
                recognized = true;
            }
            Some("-A") if parts.next() == Some("DOCKER") => {
                recognized = true;
                exposures.extend(parse_docker_dnat_line(line));
            }
            _ => {}
        }
    }
    if recognized {
        Ok(exposures)
    } else {
        Err("unrecognized or empty output".to_string())
    }
}

fn normalize_address(value: &str) -> String {
    let value = value.trim().trim_matches('"');
    if let Some((addr, prefix)) = value.split_once('/')
        && matches!(prefix.trim(), "32" | "128")
    {
        return addr.trim().to_ascii_lowercase();
    }
    value.to_ascii_lowercase()
}

fn same_docker_route(exposure: &DockerExposure, rule: &DockerExposure) -> bool {
    if normalize_protocol(&exposure.protocol) != normalize_protocol(&rule.protocol) {
        return false;
    }
    match (exposure.host_port, rule.host_port) {
        (Some(a), Some(b)) if a == b => {}
        _ => return false,
    }
    normalize_address(&exposure.bind) == normalize_address(&rule.bind)
}

fn fill_missing_destinations(ctx: &Ctx<'_>, exposures: &mut [DockerExposure]) {
    if !exposures.iter().any(|e| e.target.is_empty()) {
        return;
    }
    let Ok(out) = run_cmd(ctx, IPTABLES, &NAT_DOCKER_ARGS) else {
        return;
    };
    if out.status != Some(0) {
        return;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let Ok(rules) = iptables_exposures_from_docker(&text) else {
        return;
    };
    for exposure in exposures.iter_mut().filter(|e| e.target.is_empty()) {
        let mut destinations = rules
            .iter()
            .filter(|rule| same_docker_route(exposure, rule))
            .map(|rule| split_destination(&rule.target));
        let Some(first) = destinations.next() else {
            continue;
        };
        if first.0.is_empty() || !destinations.all(|dest| dest == first) {
            continue;
        }
        exposure.target = format_target(&first.0, first.1);
        exposure.target_port = first.1;
    }
}

fn chain_missing(out: &CmdOutput) -> bool {
    if out.status == Some(0) {
        return false;
    }
    let text = format!(
        "{} {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
    .to_ascii_lowercase();
    text.contains("no chain/target") || (text.contains("no chain") && text.contains("that name"))
}

enum DockerOutcome {
    Exposed(Vec<DockerExposure>),
    Clean(Vec<String>),
}

fn detect_docker(ctx: &Ctx<'_>) -> Result<DockerOutcome, Vec<CmdFailure>> {
    let mut failures = Vec::new();
    let mut nft_clean: Option<Vec<String>> = None;

    match run_cmd(ctx, NFT, &NFT_ARGS) {
        Ok(out) if out.status == Some(0) => match parse_nft_json(&out.stdout) {
            Ok(ruleset) => {
                let mut exposures = docker_exposures_from_nft(&ruleset);
                if !exposures.is_empty() {
                    fill_missing_destinations(ctx, &mut exposures);
                    return Ok(DockerOutcome::Exposed(exposures));
                }
                nft_clean = Some(vec![
                    "nftables nat: no Docker DNAT rule publishes a container port on a non-loopback address"
                        .to_string(),
                ]);
            }
            Err(e) => failures.push(CmdFailure::unavailable(format!("nft -j list ruleset: {e}"))),
        },
        Ok(out) => failures.push(output_failure("nft -j list ruleset", &out)),
        Err(f) => failures.push(f),
    }

    match run_cmd(ctx, IPTABLES, &NAT_DOCKER_ARGS) {
        Ok(out) if out.status == Some(0) => {
            let text = String::from_utf8_lossy(&out.stdout);
            match iptables_exposures_from_docker(&text) {
                Ok(exposures) if !exposures.is_empty() => {
                    return Ok(DockerOutcome::Exposed(exposures));
                }
                Ok(_) => {
                    return Ok(DockerOutcome::Clean(vec![
                        "iptables -t nat -S DOCKER: no Docker DNAT rule publishes a container port on a non-loopback address"
                            .to_string(),
                    ]));
                }
                Err(reason) => failures.push(CmdFailure::unavailable(format!(
                    "iptables -t nat -S DOCKER: {reason}"
                ))),
            }
        }
        Ok(out) if chain_missing(&out) => {
            return Ok(DockerOutcome::Clean(vec![
                "iptables -t nat -S DOCKER: no DOCKER chain".to_string(),
            ]));
        }
        Ok(out) => failures.push(output_failure("iptables -t nat -S DOCKER", &out)),
        Err(f) => failures.push(f),
    }

    if let Some(lines) = nft_clean {
        return Ok(DockerOutcome::Clean(lines));
    }
    Err(failures)
}

fn default_port_hint(lang: Lang, container_port: u16, protocol: &str) -> Option<String> {
    if PANEL_PORTS.contains(&container_port) {
        return None;
    }
    let name = default_port_service_name(container_port, protocol)?;
    Some(match lang {
        Lang::En => format!("container port {container_port} is the default port of {name}"),
        Lang::Id => format!("port container {container_port} adalah port default {name}"),
    })
}

fn docker_bypass(ctx: &Ctx<'_>) -> Vec<Finding> {
    let pass_key = "docker_nat";
    match detect_docker(ctx) {
        Ok(DockerOutcome::Exposed(exposures)) => {
            let mut out = Vec::new();
            let mut seen = BTreeSet::new();
            for exposure in exposures {
                let protocol = if exposure.protocol.is_empty() {
                    "any"
                } else {
                    exposure.protocol.as_str()
                };
                let port = exposure
                    .host_port
                    .map(|p| p.to_string())
                    .or_else(|| exposure.host_port_text.clone())
                    .unwrap_or_else(|| "?".to_string());
                let key = format!("{protocol} {}:{port}", exposure.bind);
                if !seen.insert(key.clone()) {
                    continue;
                }
                let mut b = FIREWALL_DOCKER_BYPASS
                    .finding(ctx, None, None, &key)
                    .assume(NO_CLOUD_FIREWALL_ASSUMPTION)
                    .evidence(&exposure.evidence());
                if let Some(container_port) = exposure.target_port
                    && let Some(hint) =
                        default_port_hint(ctx.lang, container_port, &exposure.protocol)
                {
                    b = b.evidence(&hint);
                }
                if let Some(service) = exposure
                    .target_port
                    .and_then(|port| default_port_service(port, &exposure.protocol))
                {
                    b = b.service(service);
                }
                out.push(b.fail());
            }
            if out.is_empty() {
                return vec![
                    FIREWALL_DOCKER_BYPASS
                        .finding(ctx, None, None, pass_key)
                        .assume(NO_CLOUD_FIREWALL_ASSUMPTION)
                        .evidence(
                            "nftables nat: no Docker DNAT rule publishes a container port on a non-loopback address",
                        )
                        .pass(),
                ];
            }
            out
        }
        Ok(DockerOutcome::Clean(lines)) => {
            let mut b = FIREWALL_DOCKER_BYPASS
                .finding(ctx, None, None, pass_key)
                .assume(NO_CLOUD_FIREWALL_ASSUMPTION);
            for line in lines {
                b = b.evidence(&line);
            }
            vec![b.pass()]
        }
        Err(failures) => vec![skipped_finding(
            &FIREWALL_DOCKER_BYPASS,
            ctx,
            pass_key,
            &failures,
        )],
    }
}
