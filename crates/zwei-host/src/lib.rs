//! Zweihander Host Scanner: read-only checks of the local host (Area Host).
//!
//! No network, no writes to the host. Every Rule is a `fn(&Ctx) -> Vec<Finding>`
//! run inside `catch_unwind` by [`engine`]. Files are read through
//! [`Ctx::read`] (`safe_read`), directories through [`Ctx::walk`], and the few
//! external commands through a [`runner::CommandRunner`] with a fixed allowlist.
//! See `docs/SPEC.md`, "Area Host".

#![forbid(unsafe_code)]

pub mod cli;
mod ctx;
pub mod engine;
mod hostinfo;
pub mod parse;
pub mod rules;
pub mod runner;

pub use ctx::{Ctx, ReadError, Walk, WalkEntry, WalkLimits};
pub use hostinfo::{host_info, parse_euid, parse_os_release};
