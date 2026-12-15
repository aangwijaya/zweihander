//! Shared model that each per-tool module fills.

use std::fmt;

use zwei_core::Finding;

use crate::tools::Tool;

/// Who approves a Coding Agent's actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Approval {
    Human,
    /// An automatic reviewer, not a human.
    Reviewed,
    None,
    Unknown,
}

/// Whether a Coding Agent runs inside a sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sandbox {
    On,
    Off,
    Unknown,
}

/// An MCP server a Coding Agent is configured to start or call.
///
/// `Debug` prints only the name and what is present, never the values: env,
/// headers, URLs, and args can hold secrets.
#[derive(Clone, PartialEq, Eq)]
pub struct McpServer {
    pub name: String,
    pub command: Option<String>,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    pub url: Option<String>,
    pub headers: Vec<(String, String)>,
    pub has_auth_key: bool,
}

impl fmt::Debug for McpServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpServer")
            .field("name", &self.name)
            .field("has_command", &self.command.is_some())
            .field("args", &self.args.len())
            .field("env", &self.env.len())
            .field("has_url", &self.url.is_some())
            .field("headers", &self.headers.len())
            .field("has_auth_key", &self.has_auth_key)
            .finish()
    }
}

/// What a hook runs.
#[derive(Clone, PartialEq, Eq)]
pub enum HookAction {
    Command(String),
    Http(String),
}

impl fmt::Debug for HookAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HookAction::Command(_) => f.write_str("Command(..)"),
            HookAction::Http(_) => f.write_str("Http(..)"),
        }
    }
}

/// A hook a Coding Agent runs on an event. `Debug` hides the action's value.
#[derive(Clone, PartialEq, Eq)]
pub struct Hook {
    pub event: String,
    pub action: HookAction,
}

impl fmt::Debug for Hook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hook")
            .field("event", &self.event)
            .field("action", &self.action)
            .finish()
    }
}

/// What a Coding Agent's config allows, as read by its module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentProfile {
    pub tool: Tool,
    pub approval: Approval,
    pub sandbox: Sandbox,
    pub can_run_shell: bool,
    pub mcp: Vec<McpServer>,
    pub hooks: Vec<Hook>,
    pub assumptions: Vec<String>,
}

impl AgentProfile {
    /// Nothing known yet: approval and sandbox unknown, shell assumed.
    pub fn new(tool: Tool) -> AgentProfile {
        AgentProfile {
            tool,
            approval: Approval::Unknown,
            sandbox: Sandbox::Unknown,
            can_run_shell: true,
            mcp: Vec::new(),
            hooks: Vec::new(),
            assumptions: Vec::new(),
        }
    }
}

/// What a per-tool `load` returns.
#[derive(Debug, Clone)]
pub struct Loaded {
    pub profile: AgentProfile,
    pub findings: Vec<Finding>,
}

impl Loaded {
    /// An empty profile for `tool` and no Findings.
    pub fn empty(tool: Tool) -> Loaded {
        Loaded {
            profile: AgentProfile::new(tool),
            findings: Vec::new(),
        }
    }
}
