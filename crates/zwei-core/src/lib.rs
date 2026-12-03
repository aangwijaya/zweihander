//! Shared types and helpers for Zweihander.
//!
//! This crate holds the data model shared by `zwei`, the Host Scanner, and
//! report files: `Finding`, `Exposure`, `Fingerprint`, Hardening Score, and
//! `safe_read`. See `docs/SPEC.md`.

#![forbid(unsafe_code)]

/// Version of the report / scan-event wire format.
///
/// Any change to the report or scan-event format must bump this number.
pub const REPORT_VERSION: u32 = 1;

pub mod exposure;
pub mod fingerprint;
pub mod safe_read;
pub mod score;
