//! Claude Code config reader. Stub: a later M4 node fills this module.

use crate::home::Home;
use crate::profile::Loaded;
use crate::ruledef::{Ctx, RuleDef};
use crate::tools::Tool;

pub const RULES: &[RuleDef] = &[];

/// Read this Coding Agent's config into a profile and Findings.
pub fn load(_home: &Home, _ctx: &Ctx<'_>) -> Loaded {
    Loaded::empty(Tool::ClaudeCode)
}
