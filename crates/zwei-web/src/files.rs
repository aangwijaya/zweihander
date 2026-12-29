//! Writing small files in one step.

use std::fs::{self, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use rustls::crypto::aws_lc_rs;
use zwei_core::verify::to_hex;

/// Random bytes from the crypto provider that also serves TLS.
pub fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    aws_lc_rs::default_provider()
        .secure_random
        .fill(&mut bytes)
        .map_err(|_| io::Error::other("no random numbers available"))?;
    Ok(bytes)
}

/// Write `bytes` to a new file next to `path` and rename it to `path`, so that
/// a reader sees the old or the new content, and a symlink at `path` is
/// replaced instead of followed. `mode: None` leaves the mode to the umask.
pub fn replace(path: &Path, bytes: &[u8], mode: Option<u32>) -> io::Result<()> {
    let folder = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let temporary = folder.join(format!(".zwei-{}.tmp", to_hex(&random::<8>()?)));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    if mode.is_some() {
        options.mode(0o600);
    }
    let mut file = options.open(&temporary)?;
    let written = file
        .write_all(bytes)
        .and_then(|()| match mode {
            Some(mode) => file.set_permissions(Permissions::from_mode(mode)),
            None => Ok(()),
        })
        .and_then(|()| file.sync_all())
        .and_then(|()| fs::rename(&temporary, path));
    if written.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    written
}

/// The uid that files in `folder` must belong to: the effective uid, or the
/// owner of the folder where there is no `/proc`.
pub fn owner(folder: &Path, euid: Option<u32>) -> u32 {
    euid.or_else(|| fs::metadata(folder).ok().map(|m| m.uid()))
        .unwrap_or(0)
}
