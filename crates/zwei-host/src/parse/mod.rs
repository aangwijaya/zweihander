//! Public parsers of host data, one module per source, so they can be tested
//! from `crates/zwei-host/tests/` with fixture input (AGENTS.md). Each module
//! is filled by the node that adds the Rules using it.

pub mod accounts;
pub mod docker;
pub mod nft;
pub mod proc_net;
pub mod sshd;
