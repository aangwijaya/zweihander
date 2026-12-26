//! Rule engine schema: Rule TOML files, loader, and validation.
//!
//! A Rule file is TOML with `[[rule]]` tables (see "Mesin Rule" in
//! `docs/SPEC.md`). [`load_rules`] parses, validates, and compiles one file;
//! [`embedded_rules`] loads the built-in files under `rules/`. Matching Rules
//! against file content is done in [`crate::secrets`].

use std::collections::HashMap;
use std::fmt;
use std::path::Path;
use std::sync::OnceLock;

use ignore::gitignore::{Gitignore, GitignoreBuilder};
use regex::Regex;
use serde::Deserialize;
use zwei_core::{Category, Confidence, Exposure, Severity};

/// Built-in Rule files, as `(origin, text)`.
const EMBEDDED: [(&str, &str); 9] = [
    ("rules/secrets.toml", include_str!("../rules/secrets.toml")),
    ("rules/client.toml", include_str!("../rules/client.toml")),
    ("rules/config.toml", include_str!("../rules/config.toml")),
    ("rules/ai-leak.toml", include_str!("../rules/ai-leak.toml")),
    ("rules/llm-app.toml", include_str!("../rules/llm-app.toml")),
    ("rules/crypto.toml", include_str!("../rules/crypto.toml")),
    ("rules/auth.toml", include_str!("../rules/auth.toml")),
    (
        "rules/injection.toml",
        include_str!("../rules/injection.toml"),
    ),
    (
        "rules/supply-chain.toml",
        include_str!("../rules/supply-chain.toml"),
    ),
];

/// Text in both report languages.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Text {
    pub en: String,
    pub id: String,
}

pub use zwei_core::Lang;

impl Text {
    /// The text in `lang`.
    pub fn get(&self, lang: Lang) -> &str {
        match lang {
            Lang::En => &self.en,
            Lang::Id => &self.id,
        }
    }
}

/// One validated, compiled Rule.
#[derive(Debug, Clone)]
pub struct Rule {
    /// `<category>.<name>`, e.g. `secrets.github_pat`.
    pub id: String,
    pub category: Category,
    pub severity: Severity,
    pub confidence: Confidence,
    pub exposure: Exposure,
    /// `.gitignore`-style globs as written; empty = every file.
    pub files: Vec<String>,
    /// `.gitignore`-style globs excluded from this Rule, e.g. `**/go.sum`.
    pub not_files: Vec<String>,
    pub pattern: Regex,
    /// Checked within ±20 lines of a match.
    pub not_pattern: Option<Regex>,
    /// At least one, each `CWE-<n>`.
    pub cwe: Vec<String>,
    pub owasp: Vec<String>,
    /// CVSS v3.1 vector, always shown as an estimate.
    pub cvss: Option<String>,
    /// Lowercase prefilter keywords.
    pub keywords: Vec<String>,
    /// Drop the Finding when the secret's Shannon entropy is ≤ this value.
    pub entropy: Option<f64>,
    /// Capture group holding the secret. `None` = first non-empty group,
    /// then the whole match.
    pub secret_group: Option<usize>,
    /// Regexes against the secret; a match drops the Finding.
    pub allow: Vec<Regex>,
    /// Adds an Assumption and lowers confidence one level.
    pub assumption: Option<String>,
    pub message: Text,
    pub remediation: Text,
    pub description: Option<Text>,
    /// Attribution, e.g. `"gitleaks v8.30.1 aws-access-token"`.
    pub source: Option<String>,
    /// Where this Rule was loaded from.
    pub origin: String,
    files_matcher: Option<Gitignore>,
    not_files_matcher: Option<Gitignore>,
}

impl Rule {
    /// True when `path` (relative to the repo root) is in this Rule's `files`
    /// and not in its `not_files`. A Rule without `files` applies to every
    /// file not excluded by `not_files`.
    pub fn applies_to(&self, path: impl AsRef<Path>) -> bool {
        let path = path.as_ref();
        let included = match &self.files_matcher {
            None => true,
            // The matcher's root is the repo root; absolute paths are outside it.
            Some(_) if path.has_root() => false,
            Some(m) => m.matched_path_or_any_parents(path, false).is_ignore(),
        };
        if !included {
            return false;
        }
        if let Some(m) = &self.not_files_matcher
            && !path.has_root()
            && m.matched_path_or_any_parents(path, false).is_ignore()
        {
            return false;
        }
        true
    }
}

/// A Rule file that failed to parse or validate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleError {
    /// File the Rule came from.
    pub origin: String,
    /// Rule id, when it could be read.
    pub rule_id: Option<String>,
    pub reason: String,
}

impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.rule_id {
            Some(id) => write!(f, "{}: rule `{}`: {}", self.origin, id, self.reason),
            None => write!(f, "{}: {}", self.origin, self.reason),
        }
    }
}

impl std::error::Error for RuleError {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    id: String,
    category: Category,
    severity: Severity,
    confidence: Confidence,
    exposure: Exposure,
    #[serde(default)]
    files: Vec<String>,
    #[serde(default)]
    not_files: Vec<String>,
    pattern: String,
    not_pattern: Option<String>,
    cwe: Vec<String>,
    #[serde(default)]
    owasp: Vec<String>,
    cvss: Option<String>,
    #[serde(default)]
    keywords: Vec<String>,
    entropy: Option<f64>,
    secret_group: Option<usize>,
    #[serde(default)]
    allow: Vec<String>,
    assumption: Option<String>,
    message: Text,
    remediation: Text,
    description: Option<Text>,
    source: Option<String>,
}

/// Parses, validates, and compiles one Rule file. `origin` names the file in
/// errors. Rule ids must be unique within the file.
pub fn load_rules(text: &str, origin: &str) -> Result<Vec<Rule>, RuleError> {
    let err = |rule_id: Option<&str>, reason: String| RuleError {
        origin: origin.to_string(),
        rule_id: rule_id.map(str::to_string),
        reason,
    };

    let table: toml::Table = text
        .parse()
        .map_err(|e: toml::de::Error| err(None, format!("invalid TOML: {}", e.message())))?;

    let mut entries = Vec::new();
    for (key, value) in table {
        match (key.as_str(), value) {
            ("rule", toml::Value::Array(items)) => entries = items,
            ("rule", _) => return Err(err(None, "`rule` must be an array of tables".into())),
            (other, _) => return Err(err(None, format!("unknown top-level key `{other}`"))),
        }
    }

    let mut rules = Vec::with_capacity(entries.len());
    for (index, value) in entries.into_iter().enumerate() {
        let id = value
            .get("id")
            .and_then(toml::Value::as_str)
            .map(str::to_string);
        let label = id.clone().unwrap_or_else(|| format!("#{}", index + 1));
        let raw: RawRule = value
            .try_into()
            .map_err(|e: toml::de::Error| err(Some(&label), e.message().to_string()))?;
        let rule = compile(raw, origin).map_err(|reason| err(Some(&label), reason))?;
        rules.push(rule);
    }

    ensure_unique_ids(&rules)?;
    Ok(rules)
}

/// Loads the built-in Rule files and checks that ids are unique across them.
///
/// The built-in files are parsed and compiled once per process; each call
/// returns its own copy. [`load_rules`] still compiles every time.
pub fn embedded_rules() -> Result<Vec<Rule>, RuleError> {
    static RULES: OnceLock<Result<Vec<Rule>, RuleError>> = OnceLock::new();
    RULES
        .get_or_init(|| {
            let mut rules = Vec::new();
            for (origin, text) in EMBEDDED {
                rules.extend(load_rules(text, origin)?);
            }
            ensure_unique_ids(&rules)?;
            Ok(rules)
        })
        .clone()
}

/// Fails on the first Rule id seen twice, naming both origins.
pub fn ensure_unique_ids(rules: &[Rule]) -> Result<(), RuleError> {
    let mut first_origin: HashMap<&str, &str> = HashMap::with_capacity(rules.len());
    for rule in rules {
        if let Some(first) = first_origin.insert(&rule.id, &rule.origin) {
            return Err(RuleError {
                origin: rule.origin.clone(),
                rule_id: Some(rule.id.clone()),
                reason: format!("duplicate rule id (first defined in {first})"),
            });
        }
    }
    Ok(())
}

fn compile(raw: RawRule, origin: &str) -> Result<Rule, String> {
    check_id(&raw.id, raw.category)?;

    if raw.cwe.is_empty() {
        return Err("`cwe` needs at least one entry".into());
    }
    if let Some(bad) = raw.cwe.iter().find(|c| !is_cwe(c)) {
        return Err(format!("`cwe` entry `{bad}` must match CWE-<number>"));
    }

    for (field, value) in [
        ("message.en", &raw.message.en),
        ("message.id", &raw.message.id),
        ("remediation.en", &raw.remediation.en),
        ("remediation.id", &raw.remediation.id),
    ] {
        if value.trim().is_empty() {
            return Err(format!("`{field}` is empty"));
        }
    }
    if let Some(d) = &raw.description
        && (d.en.trim().is_empty() || d.id.trim().is_empty())
    {
        return Err("`description` needs non-empty `en` and `id`".into());
    }

    if let Some(e) = raw.entropy
        && !(0.0..=8.0).contains(&e)
    {
        return Err(format!("`entropy` {e} must be between 0 and 8"));
    }

    if let Some(k) = raw
        .keywords
        .iter()
        .find(|k| k.is_empty() || **k != k.to_lowercase())
    {
        return Err(format!(
            "`keywords` entry `{k}` must be non-empty lowercase"
        ));
    }

    let pattern = compile_regex("pattern", &raw.pattern)?;
    let groups = pattern.captures_len() - 1;
    if let Some(g) = raw.secret_group
        && g > groups
    {
        return Err(format!(
            "`secret_group` {g} exceeds the {groups} capture group(s) in `pattern`"
        ));
    }
    let not_pattern = raw
        .not_pattern
        .as_deref()
        .map(|p| compile_regex("not_pattern", p))
        .transpose()?;
    let allow = raw
        .allow
        .iter()
        .map(|p| compile_regex("allow", p))
        .collect::<Result<Vec<_>, _>>()?;
    let files_matcher = compile_files("files", &raw.files)?;
    let not_files_matcher = compile_files("not_files", &raw.not_files)?;

    Ok(Rule {
        id: raw.id,
        category: raw.category,
        severity: raw.severity,
        confidence: raw.confidence,
        exposure: raw.exposure,
        files: raw.files,
        not_files: raw.not_files,
        pattern,
        not_pattern,
        cwe: raw.cwe,
        owasp: raw.owasp,
        cvss: raw.cvss,
        keywords: raw.keywords,
        entropy: raw.entropy,
        secret_group: raw.secret_group,
        allow,
        assumption: raw.assumption,
        message: raw.message,
        remediation: raw.remediation,
        description: raw.description,
        source: raw.source,
        origin: origin.to_string(),
        files_matcher,
        not_files_matcher,
    })
}

fn check_id(id: &str, category: Category) -> Result<(), String> {
    let valid_part = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_'))
    };
    let Some((prefix, name)) = id.split_once('.') else {
        return Err("`id` must look like `<category>.<name>`".into());
    };
    if !valid_part(prefix) || !valid_part(name) {
        return Err("`id` may only use lowercase letters, digits, and `_`".into());
    }
    let expected = category_name(category);
    if prefix != expected {
        return Err(format!(
            "`id` prefix `{prefix}` does not match category `{expected}`"
        ));
    }
    Ok(())
}

/// The snake_case name of a Category, as written in Rule files.
fn category_name(category: Category) -> String {
    match serde_json::to_value(category) {
        Ok(serde_json::Value::String(s)) => s,
        _ => format!("{category:?}"),
    }
}

fn is_cwe(s: &str) -> bool {
    s.strip_prefix("CWE-")
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

fn compile_regex(field: &str, pattern: &str) -> Result<Regex, String> {
    Regex::new(pattern).map_err(|e| format!("`{field}` is not a valid regex: {e}"))
}

fn compile_files(field: &str, globs: &[String]) -> Result<Option<Gitignore>, String> {
    if globs.is_empty() {
        return Ok(None);
    }
    let mut builder = GitignoreBuilder::new("");
    for glob in globs {
        builder
            .add_line(None, glob)
            .map_err(|e| format!("`{field}` glob `{glob}` is invalid: {e}"))?;
    }
    builder
        .build()
        .map(Some)
        .map_err(|e| format!("`{field}` globs are invalid: {e}"))
}
