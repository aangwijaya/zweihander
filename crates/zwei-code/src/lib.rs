//! Area Code: scans an application repository for secrets and leaks.
//!
//! Runs as a regular user and rejects root, because the scanned repo is
//! untrusted. See `docs/SPEC.md`.

#![forbid(unsafe_code)]

pub mod rules;
pub mod secrets;
pub mod suppress;
pub mod walk;
