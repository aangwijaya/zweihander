//! Cross-tool hook checks. Stub: a later M4 node fills this module.

use zwei_core::Finding;

use crate::profile::AgentProfile;
use crate::ruledef::{Ctx, RuleDef};

pub const RULES: &[RuleDef] = &[];

pub fn check(_profiles: &[AgentProfile], _ctx: &Ctx<'_>) -> Vec<Finding> {
    Vec::new()
}
