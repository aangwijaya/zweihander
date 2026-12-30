//! The Web Scanner never runs as root, also where there is no `/proc` that
//! tells the effective uid (macOS).

use std::fmt;
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use zwei_core::verify::to_hex;

use crate::{Env, files};

/// Why this user may not run the Web Scanner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserError {
    Root,
    /// Nothing tells the effective uid, so it may be root.
    Unknown,
}

impl fmt::Display for UserError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            UserError::Root => "refusing to run as root: run it as your own user",
            UserError::Unknown => {
                "cannot tell which user runs this, and it must not be root: set TMPDIR to a \
                 folder where you can create files"
            }
        })
    }
}

impl std::error::Error for UserError {}

/// `env` with a known effective uid that is not root. `lookup` is asked only
/// when `env` has no uid.
pub fn refuse_root(env: &Env, lookup: &dyn Fn() -> Option<u32>) -> Result<Env, UserError> {
    let euid = env.euid.or_else(lookup).ok_or(UserError::Unknown)?;
    if zwei_code::check_root(Some(euid), false).is_err() {
        return Err(UserError::Root);
    }
    Ok(Env {
        euid: Some(euid),
        ..env.clone()
    })
}

/// The effective uid, from a new file in the temporary folder of the system.
pub fn lookup() -> Option<u32> {
    owner_of_new_file(&std::env::temp_dir())
}

/// The owner of a file that this process creates in `folder`, which is its
/// effective uid. The file is removed again. `None` when it cannot be created.
pub fn owner_of_new_file(folder: &Path) -> Option<u32> {
    let name = format!(".zwei-{}.tmp", to_hex(&files::random::<8>().ok()?));
    let path = folder.join(name);
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .ok()?;
    // From the open handle: the path may already name another file.
    let owner = file.metadata().ok().map(|m| m.uid());
    let _ = fs::remove_file(&path);
    owner
}
