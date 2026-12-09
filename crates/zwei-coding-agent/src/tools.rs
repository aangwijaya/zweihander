//! The Coding Agents Zweihander knows, loaded from the embedded
//! `rules/coding-agents.toml`.

use std::sync::OnceLock;

/// A Coding Agent Zweihander can review.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Tool {
    ClaudeCode,
    Codex,
    Gemini,
    OpenCode,
    Jcode,
}

impl Tool {
    /// Every Tool, in report order.
    pub const ALL: [Tool; 5] = [
        Tool::ClaudeCode,
        Tool::Codex,
        Tool::Gemini,
        Tool::OpenCode,
        Tool::Jcode,
    ];

    /// Stable id used in `coding-agents.toml` and as Finding key.
    pub fn id(self) -> &'static str {
        match self {
            Tool::ClaudeCode => "claude_code",
            Tool::Codex => "codex",
            Tool::Gemini => "gemini",
            Tool::OpenCode => "opencode",
            Tool::Jcode => "jcode",
        }
    }

    /// Display name.
    pub fn name(self) -> &'static str {
        match self {
            Tool::ClaudeCode => "Claude Code",
            Tool::Codex => "Codex CLI",
            Tool::Gemini => "Gemini CLI",
            Tool::OpenCode => "OpenCode",
            Tool::Jcode => "Jcode",
        }
    }

    /// The data row of this Tool.
    pub fn def(self) -> &'static ToolDef {
        catalog()
            .tools
            .iter()
            .find(|d| d.id == self.id())
            .expect("every Tool has a row in coding-agents.toml")
    }
}

/// A directory whose files with `suffix` may be listed and read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigDir {
    pub dir: String,
    pub suffix: String,
}

/// One `[[tool]]` row. All paths are relative to home.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolDef {
    pub id: String,
    pub name: String,
    pub binary: String,
    pub detect: Vec<String>,
    pub config: Vec<String>,
    pub config_dirs: Vec<ConfigDir>,
    /// Never read: existence and permission only.
    pub credentials: Vec<String>,
    pub source: String,
}

/// The parsed `coding-agents.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Catalog {
    pub shell_files: Vec<String>,
    pub history_files: Vec<String>,
    pub bin_dirs: Vec<String>,
    pub tools: Vec<ToolDef>,
}

/// The embedded data file.
pub const EMBEDDED: &str = include_str!("../rules/coding-agents.toml");

/// The embedded [`Catalog`], parsed once.
pub fn catalog() -> &'static Catalog {
    static CATALOG: OnceLock<Catalog> = OnceLock::new();
    CATALOG.get_or_init(|| parse_catalog(EMBEDDED).expect("embedded coding-agents.toml is valid"))
}

/// Parse a `coding-agents.toml`.
pub fn parse_catalog(text: &str) -> Result<Catalog, String> {
    let table: toml::Table = text.parse().map_err(|e: toml::de::Error| e.to_string())?;
    let tools = match table.get("tool") {
        Some(toml::Value::Array(rows)) => {
            rows.iter().map(tool_def).collect::<Result<Vec<_>, _>>()?
        }
        _ => return Err("missing [[tool]]".to_string()),
    };
    Ok(Catalog {
        shell_files: strings(&table, "shell_files")?,
        history_files: strings(&table, "history_files")?,
        bin_dirs: strings(&table, "bin_dirs")?,
        tools,
    })
}

fn tool_def(row: &toml::Value) -> Result<ToolDef, String> {
    let t = row.as_table().ok_or("[[tool]] is not a table")?;
    let one = |key: &str| -> Result<String, String> {
        t.get(key)
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .ok_or_else(|| format!("tool: missing string `{key}`"))
    };
    let mut config_dirs = Vec::new();
    if let Some(v) = t.get("config_dirs") {
        for item in v.as_array().ok_or("config_dirs is not an array")? {
            let get = |k: &str| {
                item.get(k)
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
                    .ok_or_else(|| format!("config_dirs: missing `{k}`"))
            };
            config_dirs.push(ConfigDir {
                dir: get("dir")?,
                suffix: get("suffix")?,
            });
        }
    }
    Ok(ToolDef {
        id: one("id")?,
        name: one("name")?,
        binary: one("binary")?,
        detect: strings(t, "detect")?,
        config: strings(t, "config")?,
        config_dirs,
        credentials: strings(t, "credentials")?,
        source: one("source")?,
    })
}

/// A string array, or empty when the key is absent.
fn strings(t: &toml::Table, key: &str) -> Result<Vec<String>, String> {
    match t.get(key) {
        None => Ok(Vec::new()),
        Some(v) => v
            .as_array()
            .ok_or_else(|| format!("`{key}` is not an array"))?
            .iter()
            .map(|s| {
                s.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| format!("`{key}` holds a non-string"))
            })
            .collect(),
    }
}
