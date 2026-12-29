//! The Rule registry: one module per group. Each module exposes
//! `pub fn rules() -> Vec<Rule>`; a node that adds Rules touches only its own
//! module.

use crate::scan::Rule;

pub mod bundle;
pub mod exposed;
pub mod headers;
pub mod tls;

/// Every registered Rule, in scan order.
pub fn all() -> Vec<Rule> {
    [
        exposed::rules(),
        bundle::rules(),
        headers::rules(),
        tls::rules(),
    ]
    .concat()
}
