//! Opening files on Windows without following links (ADR 0012).
//!
//! Only `std`; the constants come from "File Attribute Constants" and
//! "CreateFileW" on learn.microsoft.com (read 2026-12-24).

use std::fs::{File, Metadata, OpenOptions};
use std::io;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

/// Open a link itself, never its target. Ignored for anything else.
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
/// Others may read and write, but not rename or delete, the open file.
const SHARE_READ_WRITE: u32 = 0x0000_0001 | 0x0000_0002;

const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
const FILE_ATTRIBUTE_OFFLINE: u32 = 0x0000_1000;
/// `FILE_ATTRIBUTE_RECALL_ON_OPEN` (0x0004_0000) is left out: it has the value
/// of an internal attribute that a local file can have.
const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;

/// True when the content is not on this disk, so reading it would download it
/// (OneDrive Files On-Demand and other remote storage; ADR 0007).
pub fn is_cloud_only(meta: &Metadata) -> bool {
    meta.file_attributes() & (FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS) != 0
}

/// Opens a regular file for reading. `Ok(None)` when `path` is a link, a
/// junction, a folder, or a file whose content is not on this disk.
///
/// The check is made on the open handle, so a link put in place of the file
/// after an earlier check is not followed.
pub fn open_file(path: &Path) -> io::Result<Option<File>> {
    let file = OpenOptions::new()
        .read(true)
        .share_mode(SHARE_READ_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let meta = file.metadata()?;
    // `is_file` is false for symlinks, junctions and WSL links.
    if !meta.file_type().is_file() || is_cloud_only(&meta) {
        return Ok(None);
    }
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
        return Ok(Some(file));
    }
    // Not a link, but storage that a filter driver resolves on a normal open
    // (synced, compressed or deduplicated files). While `file` is open the
    // name cannot be given to another file, so this opens the same one.
    File::open(path).map(Some)
}

/// What stands in for `(dev, ino)`. A regular file of the same size written in
/// the same clock tick is not noticed; [`open_file`] is what keeps links out.
pub fn stamp(meta: &Metadata) -> (u64, u64, u64) {
    (
        meta.creation_time(),
        meta.last_write_time(),
        meta.file_size(),
    )
}
