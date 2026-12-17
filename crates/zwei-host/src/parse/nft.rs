//! Parser for `nft -j list ruleset` JSON (M7.7).
//!
//! Only the parts the Host Scanner needs are modelled: tables, chains (with
//! hook/policy), and rules with their matches, verdict and DNAT statement.
//! Unknown nftables objects (`metainfo`, `counter`, `set`, `map`, …) and unknown
//! rule statements are ignored so newer nft releases still parse.

use std::fmt;

use serde_json::Value;

/// A parsed `nft -j list ruleset` output.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NftRuleset {
    pub tables: Vec<NftTable>,
    pub chains: Vec<NftChain>,
    pub rules: Vec<NftRule>,
}

/// One nftables table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NftTable {
    pub family: String,
    pub name: String,
    pub handle: Option<u64>,
}

/// One nftables chain. `hook`, `policy`, `kind` (type) and `prio` are present
/// only on base chains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NftChain {
    pub family: String,
    pub table: String,
    pub name: String,
    pub kind: Option<String>,
    pub hook: Option<String>,
    pub policy: Option<String>,
    pub prio: Option<i64>,
    pub handle: Option<u64>,
}

/// One nftables rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NftRule {
    pub family: String,
    pub table: String,
    pub chain: String,
    pub handle: Option<u64>,
    /// All `match` statements in evaluation order.
    pub matches: Vec<NftMatch>,
    /// The rule's `dnat` statement, if it has one.
    pub dnat: Option<NftDnat>,
    /// The terminal verdict/statement, e.g. `accept`, `drop`,
    /// `jump:ufw-before-input` or `return`.
    pub verdict: Option<String>,
}

/// One `match` statement: `op`, canonical left expression and right operand
/// rendered as strings (a set becomes one entry per member).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NftMatch {
    pub op: String,
    /// Canonical left side, e.g. `payload.tcp.dport`, `payload.ip.daddr`,
    /// `meta.l4proto` or `ct.state`.
    pub left: String,
    pub right: Vec<String>,
}

/// One `dnat` statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NftDnat {
    pub addr: String,
    pub port: Option<u16>,
    pub family: Option<String>,
}

/// Why `parse_nft_json` returned no ruleset.
#[derive(Debug)]
pub enum NftParseError {
    Json(serde_json::Error),
    Shape(&'static str),
}

impl fmt::Display for NftParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NftParseError::Json(e) => write!(f, "invalid JSON: {e}"),
            NftParseError::Shape(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for NftParseError {}

impl From<serde_json::Error> for NftParseError {
    fn from(e: serde_json::Error) -> Self {
        NftParseError::Json(e)
    }
}

/// Alias for [`parse_nft_json`].
pub fn nft_json(input: impl AsRef<[u8]>) -> Result<NftRuleset, NftParseError> {
    parse_nft_json(input)
}

/// Parse the output of `nft -j list ruleset`.
pub fn parse_nft_json(input: impl AsRef<[u8]>) -> Result<NftRuleset, NftParseError> {
    let value: Value = serde_json::from_slice(input.as_ref())?;
    let items = value
        .as_object()
        .and_then(|o| o.get("nftables"))
        .and_then(Value::as_array)
        .ok_or(NftParseError::Shape(
            "expected an object with an `nftables` array",
        ))?;

    let mut out = NftRuleset::default();
    for item in items {
        let Some(obj) = item.as_object() else {
            continue;
        };
        if let Some(table) = obj.get("table").and_then(Value::as_object)
            && let Some(t) = parse_table(table)
        {
            out.tables.push(t);
        }
        if let Some(chain) = obj.get("chain").and_then(Value::as_object)
            && let Some(c) = parse_chain(chain)
        {
            out.chains.push(c);
        }
        if let Some(rule) = obj.get("rule").and_then(Value::as_object)
            && let Some(r) = parse_rule(rule)
        {
            out.rules.push(r);
        }
    }
    Ok(out)
}

fn string_field(obj: &serde_json::Map<String, Value>, key: &str) -> Option<String> {
    obj.get(key).and_then(Value::as_str).map(str::to_string)
}

fn parse_table(obj: &serde_json::Map<String, Value>) -> Option<NftTable> {
    Some(NftTable {
        family: string_field(obj, "family")?,
        name: string_field(obj, "name")?,
        handle: obj.get("handle").and_then(Value::as_u64),
    })
}

fn parse_chain(obj: &serde_json::Map<String, Value>) -> Option<NftChain> {
    Some(NftChain {
        family: string_field(obj, "family")?,
        table: string_field(obj, "table")?,
        name: string_field(obj, "name")?,
        kind: string_field(obj, "type"),
        hook: string_field(obj, "hook"),
        policy: string_field(obj, "policy"),
        prio: obj.get("prio").and_then(Value::as_i64),
        handle: obj.get("handle").and_then(Value::as_u64),
    })
}

fn parse_rule(obj: &serde_json::Map<String, Value>) -> Option<NftRule> {
    let mut rule = NftRule {
        family: string_field(obj, "family")?,
        table: string_field(obj, "table")?,
        chain: string_field(obj, "chain")?,
        handle: obj.get("handle").and_then(Value::as_u64),
        matches: Vec::new(),
        dnat: None,
        verdict: None,
    };
    if let Some(expr) = obj.get("expr").and_then(Value::as_array) {
        for statement in expr {
            let Some(stmt) = statement.as_object() else {
                continue;
            };
            if let Some(m) = stmt.get("match").and_then(Value::as_object)
                && let Some(parsed) = parse_match(m)
            {
                rule.matches.push(parsed);
            }
            if rule.dnat.is_none()
                && let Some(d) = stmt.get("dnat")
                && let Some(parsed) = parse_dnat(d)
            {
                rule.dnat = Some(parsed);
            }
            // iptables-nft (Docker on Ubuntu 24.04, nft 1.0.9) writes the
            // DNAT target as an opaque `xt` statement: the container address
            // is not in the JSON, but it is still a DNAT. The host port and
            // bind address stay readable as native matches.
            if rule.dnat.is_none() && is_xt_dnat(stmt) {
                rule.dnat = Some(NftDnat {
                    addr: String::new(),
                    port: None,
                    family: None,
                });
            }
            if let Some(verdict) = parse_verdict(stmt) {
                rule.verdict = Some(verdict);
            }
        }
    }
    Some(rule)
}

fn is_xt_dnat(stmt: &serde_json::Map<String, Value>) -> bool {
    stmt.get("xt").and_then(Value::as_object).is_some_and(|xt| {
        xt.get("type").and_then(Value::as_str) == Some("target")
            && xt
                .get("name")
                .and_then(Value::as_str)
                .is_some_and(|n| n.eq_ignore_ascii_case("DNAT"))
    })
}

fn parse_match(obj: &serde_json::Map<String, Value>) -> Option<NftMatch> {
    let op = string_field(obj, "op")?;
    let left = match_left(obj.get("left")?)?;
    let right = obj.get("right").map(right_values).unwrap_or_default();
    Some(NftMatch { op, left, right })
}

fn match_left(value: &Value) -> Option<String> {
    let obj = value.as_object()?;
    if let Some(payload) = obj.get("payload").and_then(Value::as_object) {
        let protocol = payload.get("protocol").and_then(Value::as_str)?;
        let field = payload.get("field").and_then(Value::as_str)?;
        return Some(format!("payload.{protocol}.{field}"));
    }
    for key in ["meta", "ct", "th", "rt", "fh", "fib", "socket"] {
        if let Some(inner) = obj.get(key).and_then(Value::as_object)
            && let Some(k) = inner.get("key").and_then(Value::as_str)
        {
            return Some(format!("{key}.{k}"));
        }
    }
    value.as_str().map(str::to_string)
}

fn right_values(value: &Value) -> Vec<String> {
    match value {
        Value::String(s) => vec![s.clone()],
        Value::Number(n) => vec![n.to_string()],
        Value::Bool(b) => vec![b.to_string()],
        Value::Array(a) => a.iter().flat_map(right_values).collect(),
        Value::Object(o) => {
            if let Some(set) = o.get("set") {
                return right_values(set);
            }
            if let Some(prefix) = o.get("prefix").and_then(Value::as_object) {
                let addr = prefix.get("addr").and_then(Value::as_str).unwrap_or("");
                return match prefix.get("len").and_then(Value::as_u64) {
                    Some(len) => vec![format!("{addr}/{len}")],
                    None => vec![addr.to_string()],
                };
            }
            if let Some(range) = o.get("range") {
                let values = right_values(range);
                if values.len() >= 2 {
                    return vec![format!("{}-{}", values[0], values[1])];
                }
                return values;
            }
            if let Some(concat) = o.get("concat") {
                return right_values(concat);
            }
            vec![value.to_string()]
        }
        Value::Null => Vec::new(),
    }
}

fn parse_dnat(value: &Value) -> Option<NftDnat> {
    let obj = value.as_object()?;
    let addr = match obj.get("addr") {
        Some(Value::String(s)) => s.clone(),
        Some(other) => right_values(other).into_iter().next().unwrap_or_default(),
        None => return None,
    };
    if addr.is_empty() {
        return None;
    }
    Some(NftDnat {
        addr,
        port: obj.get("port").and_then(parse_port_value),
        family: string_field(obj, "family"),
    })
}

fn parse_port_value(value: &Value) -> Option<u16> {
    match value {
        Value::Number(n) => n.as_u64().and_then(|p| u16::try_from(p).ok()),
        Value::String(s) => parse_port_text(s),
        _ => None,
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

fn parse_verdict(stmt: &serde_json::Map<String, Value>) -> Option<String> {
    for key in ["accept", "drop", "reject", "return", "continue", "queue"] {
        if stmt.contains_key(key) {
            return Some(key.to_string());
        }
    }
    for key in ["jump", "goto"] {
        if let Some(obj) = stmt.get(key).and_then(Value::as_object) {
            let target = obj.get("target").and_then(Value::as_str).unwrap_or("");
            return Some(if target.is_empty() {
                key.to_string()
            } else {
                format!("{key}:{target}")
            });
        }
    }
    None
}
