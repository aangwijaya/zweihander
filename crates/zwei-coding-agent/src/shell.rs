//! Shell startup and history checks. Stub: a later M4 node fills this module.

use zwei_core::Finding;

use crate::ScanOpts;
use crate::home::Home;
use crate::ruledef::{Ctx, RuleDef};
use crate::tools::Tool;

pub const RULES: &[RuleDef] = &[];

/// Findings, and the Tools an alias runs without approval.
pub fn check(
    _home: &Home,
    _ctx: &Ctx<'_>,
    _opts: &ScanOpts,
    _installed: &[Tool],
) -> (Vec<Finding>, Vec<Tool>) {
    (Vec::new(), Vec::new())
}
