//! Lethal trifecta check. Stub: a later M4 node fills this module.

use zwei_core::Finding;

use crate::ScanOpts;
use crate::profile::AgentProfile;
use crate::ruledef::{Ctx, RuleDef};

pub const RULES: &[RuleDef] = &[];

/// `sensitive` holds the sensitive paths that exist.
pub fn check(
    _profiles: &[AgentProfile],
    _sensitive: &[String],
    _opts: &ScanOpts,
    _ctx: &Ctx<'_>,
) -> Vec<Finding> {
    Vec::new()
}
