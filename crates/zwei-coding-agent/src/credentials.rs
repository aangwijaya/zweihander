//! Credential file checks (existence and permission only, never contents).
//! Stub: a later M4 node fills this module.

use zwei_core::Finding;

use crate::home::Home;
use crate::ruledef::{Ctx, RuleDef};
use crate::tools::Tool;

pub const RULES: &[RuleDef] = &[];

/// Findings, and the sensitive paths that exist (for the trifecta check).
pub fn check(_home: &Home, _ctx: &Ctx<'_>, _installed: &[Tool]) -> (Vec<Finding>, Vec<String>) {
    (Vec::new(), Vec::new())
}
