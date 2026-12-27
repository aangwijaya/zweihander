//! Project context from `<PATH>/zwei.toml`, the `[context]` section only.
//!
//! The parser and [`apply`] live in `zwei-code` so the CLI and the web build
//! share them. This module keeps the filesystem read: it reads
//! `<root>/zwei.toml` through [`zwei_core::safe_read`] (no symlink, only a
//! regular file, owner check, 64 KiB limit) and passes the bytes to the shared
//! parser. A missing file is [`Context::default`].

use std::io::ErrorKind;
use std::path::Path;

use zwei_core::safe_read::{ReadOpts, SafeReadError, safe_read};

pub use zwei_code::context::{
    APPLIED_CRYPTO_LONG, APPLIED_PRIVATE, Context, ContextError, CryptoLifetime, MAX_BYTES,
    MAX_HOSTNAME_BYTES, MAX_HOSTS, REPO_IS_PUBLIC, RUNS_THIS_REPO_ASSUMPTION,
    applied_runs_this_repo, apply, parse,
};

/// Reads `<root>/zwei.toml` and returns only the `[context]` decisions. A
/// missing file is [`Context::default`]; any other section or key is ignored.
///
/// A symlink, a FIFO or any other non-regular file, a file owned by someone
/// else, or one over [`MAX_BYTES`] is refused.
pub fn load(root: &Path) -> Result<Context, ContextError> {
    let opts = ReadOpts {
        owner: owner(root),
        max_bytes: MAX_BYTES,
    };
    let bytes = match safe_read(&root.join("zwei.toml"), &opts) {
        Ok(bytes) => bytes,
        Err(SafeReadError::Io(ErrorKind::NotFound)) => return Ok(Context::default()),
        Err(e) => return Err(ContextError::Read(e.to_string())),
    };
    parse(&bytes)
}

/// The uid `zwei.toml` must belong to (root always passes): the effective
/// uid from `/proc/self/status`, else the owner of the repo root.
fn owner(root: &Path) -> u32 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| zwei_code::euid_from_status(&status))
        .or_else(|| std::fs::metadata(root).ok().map(|m| crate::os::uid(&m)))
        .unwrap_or(0)
}
