//! `safe_read`: read a file that may be owned by another user without
//! following symlinks and without racing a swap of the path.
//!
//! See `docs/SPEC.md`, Prinsip keamanan no. 5. The sequence is:
//! `symlink_metadata` (lstat) → `File::open` → `file.metadata()` (fstat on the
//! open handle) → compare `(dev, ino)` → check the owner → read at most
//! `max_bytes + 1` bytes. Only `std::fs` and `MetadataExt`; no `unsafe`.
//!
//! Windows has no uid and no `(dev, ino)`: the file is opened without
//! following links, its times and size are compared instead, and there is no
//! owner check (ADR 0012).

use std::fmt;
#[cfg(unix)]
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

/// Options for [`safe_read`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadOpts {
    /// Expected owner uid. Files owned by this uid or by root (uid 0) pass.
    /// Not used on Windows.
    pub owner: u32,
    /// Maximum size in bytes. Larger files are rejected with
    /// [`SafeReadError::TooLarge`].
    pub max_bytes: u64,
}

/// Why [`safe_read`] refused a file.
///
/// `Display` is used as the reason of a `skipped` Finding, so it never holds
/// file contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SafeReadError {
    /// The path is a symlink.
    Symlink,
    /// The path is not a regular file (directory, FIFO, device, socket).
    NotRegular,
    /// The file at the path changed between `lstat` and `open`.
    Swapped,
    /// The file is owned by `uid`, which is neither the expected owner nor root.
    WrongOwner { uid: u32 },
    /// Windows: the content is not on this disk; reading would download it.
    CloudOnly,
    /// The file is larger than `max_bytes`.
    TooLarge,
    /// Any other I/O error.
    Io(io::ErrorKind),
}

impl fmt::Display for SafeReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SafeReadError::Symlink => f.write_str("path is a symlink"),
            SafeReadError::NotRegular => f.write_str("path is not a regular file"),
            SafeReadError::Swapped => f.write_str("file changed between lstat and open"),
            SafeReadError::WrongOwner { uid } => {
                write!(f, "file is owned by unexpected uid {uid}")
            }
            SafeReadError::CloudOnly => f.write_str("file is only stored online"),
            SafeReadError::TooLarge => f.write_str("file is larger than the read limit"),
            SafeReadError::Io(kind) => write!(f, "I/O error: {kind}"),
        }
    }
}

impl std::error::Error for SafeReadError {}

impl From<io::Error> for SafeReadError {
    fn from(e: io::Error) -> Self {
        SafeReadError::Io(e.kind())
    }
}

/// `O_NONBLOCK`, so a path swapped to a FIFO between `lstat` and `open` cannot
/// block `open` forever. It has no effect on regular files. The value is the
/// generic Linux one; other targets fall back to no extra flags and rely on
/// the `(dev, ino)` comparison alone.
#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )
))]
const OPEN_FLAGS: i32 = 0o4000;
#[cfg(all(
    unix,
    not(all(
        target_os = "linux",
        any(
            target_arch = "x86",
            target_arch = "x86_64",
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))
))]
const OPEN_FLAGS: i32 = 0;

/// Read `path` safely. See the module docs for the checks.
pub fn safe_read(path: &Path, opts: &ReadOpts) -> Result<Vec<u8>, SafeReadError> {
    safe_read_with_hook(path, opts, || {})
}

/// Like [`safe_read`], but calls `between` after `lstat` and before `open`.
/// Only for tests that simulate a swap of the path.
#[doc(hidden)]
pub fn safe_read_with_hook(
    path: &Path,
    opts: &ReadOpts,
    between: impl FnOnce(),
) -> Result<Vec<u8>, SafeReadError> {
    let before = std::fs::symlink_metadata(path)?;
    let ft = before.file_type();
    if ft.is_symlink() {
        return Err(SafeReadError::Symlink);
    }
    if !ft.is_file() {
        return Err(SafeReadError::NotRegular);
    }

    between();

    #[cfg(unix)]
    let (file, after) = {
        let file: File = OpenOptions::new()
            .read(true)
            .custom_flags(OPEN_FLAGS)
            .open(path)?;
        let after = file.metadata()?;
        if (after.dev(), after.ino()) != (before.dev(), before.ino()) {
            return Err(SafeReadError::Swapped);
        }
        if !after.file_type().is_file() {
            return Err(SafeReadError::NotRegular);
        }
        let uid = after.uid();
        if uid != opts.owner && uid != 0 {
            return Err(SafeReadError::WrongOwner { uid });
        }
        (file, after)
    };
    #[cfg(windows)]
    let (file, after) = {
        use crate::windows;
        if windows::is_cloud_only(&before) {
            return Err(SafeReadError::CloudOnly);
        }
        let file = windows::open_file(path)?.ok_or(SafeReadError::Swapped)?;
        let after = file.metadata()?;
        if windows::stamp(&after) != windows::stamp(&before) {
            return Err(SafeReadError::Swapped);
        }
        (file, after)
    };
    if after.len() > opts.max_bytes {
        return Err(SafeReadError::TooLarge);
    }

    // The file may grow after fstat; never read more than max_bytes + 1.
    let mut data = Vec::new();
    file.take(opts.max_bytes.saturating_add(1))
        .read_to_end(&mut data)?;
    if data.len() as u64 > opts.max_bytes {
        return Err(SafeReadError::TooLarge);
    }
    Ok(data)
}
