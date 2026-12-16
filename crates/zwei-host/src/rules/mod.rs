//! The Rule registry: one module per group. Each module exposes
//! `pub fn rules() -> Vec<Rule>`; a node that adds Rules touches only its own
//! module.

use crate::engine::Rule;

pub mod accounts;
pub mod deploy;
pub mod firewall;
pub mod fs;
pub mod kernel;
pub mod network;
pub mod ssh;

/// Rule groups in scan order; the values accepted by `--only`.
pub const GROUPS: [&str; 7] = [
    "accounts", "ssh", "fs", "network", "kernel", "firewall", "deploy",
];

/// Every registered Rule, in [`GROUPS`] order.
pub fn all() -> Vec<Rule> {
    [
        accounts::rules(),
        ssh::rules(),
        fs::rules(),
        network::rules(),
        kernel::rules(),
        firewall::rules(),
        deploy::rules(),
    ]
    .concat()
}
