//! Minimal `.zip` reader for the web build (M6W, ADR 0011).
//!
//! The central directory and local headers are parsed here, without
//! `unsafe` code; only stored and deflate entries are supported, inflated by
//! `miniz_oxide`. Entry names are normalised to `/`, unsafe names are
//! rejected, and one common top-level directory (GitHub archives) is
//! stripped unless it is a directory the walk always skips. Encrypted
//! entries, zip64 markers, other compression methods, and overlapping local
//! records are counted in [`Skipped`] instead of failing the archive. Limits
//! and walk rules are applied by the caller after [`read`].

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fmt;
use std::ops::AddAssign;

use zwei_code::open_commands::OPEN_COMMAND_PATHS;
use zwei_code::select::is_pruned_dir;

/// Most files the web build scans; also the most entries after `select`.
pub const MAX_ENTRIES: usize = 20_000;
/// Most uncompressed bytes, summed over selected files, the web build scans.
pub const MAX_TOTAL_BYTES: u64 = 200 * 1024 * 1024;
/// Most bytes inflated for one file.
pub const MAX_FILE_BYTES: u64 = 1024 * 1024;
/// A deflate entry whose output is more than this multiple of its input is
/// treated as a zip bomb.
pub const MAX_RATIO: u64 = 100;

const EOCD_SIG: u32 = 0x0605_4b50;
const CD_SIG: u32 = 0x0201_4b50;
const LOCAL_SIG: u32 = 0x0403_4b50;
const EOCD_LEN: usize = 22;
const MAX_COMMENT: usize = 65_535;
const ZIP64_EXTRA_ID: u16 = 0x0001;
/// "Version made by" host 3: the external attributes hold a Unix mode.
const UNIX_HOST: u16 = 3;
const S_IFMT: u32 = 0o170_000;
const S_IFLNK: u32 = 0o120_000;

/// Why the archive could not be read as a zip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZipError {
    /// No end-of-central-directory record was found.
    NotZip,
    /// The archive ends before a record it claims to contain.
    Truncated(&'static str),
    /// A central-directory record has an unexpected signature or length.
    BadCentralDirectory(&'static str),
}

impl fmt::Display for ZipError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ZipError::NotZip => write!(f, "not a zip archive"),
            ZipError::Truncated(what) => write!(f, "truncated zip {what}"),
            ZipError::BadCentralDirectory(what) => write!(f, "bad zip central directory: {what}"),
        }
    }
}

impl std::error::Error for ZipError {}

/// Why one inflated entry was not returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtractError {
    /// The entry is larger than [`MAX_FILE_BYTES`].
    TooLarge,
    /// The entry's inflated size exceeds [`MAX_RATIO`] times its compressed
    /// size.
    Bomb,
    /// The CRC-32 did not match the central directory.
    Crc,
    /// The local header, compressed stream, or declared size is corrupt.
    Corrupt,
}

/// Entries and archive-level problems the reader left out.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Skipped {
    /// General-purpose bit 0 (traditional or strong encryption) was set.
    pub encrypted: u64,
    /// A zip64 sentinel or extra field was present.
    pub zip64: u64,
    /// A compression method other than stored (0) or deflate (8).
    pub unsupported: u64,
    /// A name that was absolute, contained `..` or NUL, or could not be
    /// decoded.
    pub unsafe_path: u64,
    /// A deflate entry with a ratio over [`MAX_RATIO`] to 1.
    pub bomb: u64,
    /// A bad CRC-32 found while inflating.
    pub crc: u64,
    /// A malformed local header or compressed payload.
    pub corrupt: u64,
    /// A Unix symlink entry; the CLI walk skips symlinks too.
    pub symlink: u64,
}

impl Skipped {
    /// Total number of skipped entries.
    pub fn total(&self) -> u64 {
        self.encrypted
            + self.zip64
            + self.unsupported
            + self.unsafe_path
            + self.bomb
            + self.crc
            + self.corrupt
            + self.symlink
    }
}

impl AddAssign for Skipped {
    fn add_assign(&mut self, rhs: Skipped) {
        self.encrypted += rhs.encrypted;
        self.zip64 += rhs.zip64;
        self.unsupported += rhs.unsupported;
        self.unsafe_path += rhs.unsafe_path;
        self.bomb += rhs.bomb;
        self.crc += rhs.crc;
        self.corrupt += rhs.corrupt;
        self.symlink += rhs.symlink;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Method {
    Stored,
    Deflate,
}

/// One regular file in the archive, with its bytes not inflated yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Normalised path relative to the archive root, with `/`.
    pub path: String,
    /// Declared uncompressed size in bytes.
    pub size: u64,
    compressed: usize,
    data_start: usize,
    method: Method,
    crc: u32,
}

impl Entry {
    /// Inflates the entry, checking the output cap, ratio, declared size,
    /// and CRC-32. Output past the declared size is [`ExtractError::TooLarge`].
    pub fn data(&self, archive: &[u8]) -> Result<Vec<u8>, ExtractError> {
        let end = self
            .data_start
            .checked_add(self.compressed)
            .ok_or(ExtractError::Corrupt)?;
        let compressed = archive
            .get(self.data_start..end)
            .ok_or(ExtractError::Corrupt)?;
        if self.size > MAX_FILE_BYTES {
            return Err(ExtractError::TooLarge);
        }
        let out = match self.method {
            Method::Stored => {
                if compressed.len() as u64 != self.size {
                    return Err(ExtractError::Corrupt);
                }
                compressed.to_vec()
            }
            // Inflate no further than the declared size, so an entry that
            // lies about its size costs no more work than an honest one.
            Method::Deflate => {
                match miniz_oxide::inflate::decompress_to_vec_with_limit(
                    compressed,
                    self.size as usize,
                ) {
                    Ok(data) => data,
                    Err(e) if e.status == miniz_oxide::inflate::TINFLStatus::HasMoreOutput => {
                        return Err(ExtractError::TooLarge);
                    }
                    Err(_) => return Err(ExtractError::Corrupt),
                }
            }
        };
        if out.len() as u64 != self.size {
            return Err(ExtractError::Corrupt);
        }
        if self.method == Method::Deflate && !out.is_empty() {
            let over_ratio = if self.compressed == 0 {
                true
            } else {
                out.len() as u64 > self.compressed as u64 * MAX_RATIO
            };
            if over_ratio {
                return Err(ExtractError::Bomb);
            }
        }
        if crc32(&out) != self.crc {
            return Err(ExtractError::Crc);
        }
        Ok(out)
    }

    /// Inflates at most the first 8 KiB of the entry, enough to tell a binary
    /// file from text without expanding a file over the size limit.
    pub fn head(&self, archive: &[u8]) -> Result<Vec<u8>, ExtractError> {
        let end = self
            .data_start
            .checked_add(self.compressed)
            .ok_or(ExtractError::Corrupt)?;
        let compressed = archive
            .get(self.data_start..end)
            .ok_or(ExtractError::Corrupt)?;
        let limit = usize::try_from(self.size.min(zwei_code::select::BINARY_SNIFF_BYTES as u64))
            .unwrap_or(zwei_code::select::BINARY_SNIFF_BYTES);
        if limit == 0 {
            return Ok(Vec::new());
        }
        match self.method {
            Method::Stored => {
                if compressed.len() as u64 != self.size || compressed.len() < limit {
                    return Err(ExtractError::Corrupt);
                }
                Ok(compressed[..limit].to_vec())
            }
            Method::Deflate => {
                match miniz_oxide::inflate::decompress_to_vec_with_limit(compressed, limit) {
                    Ok(data) => {
                        if data.len() as u64 != self.size {
                            return Err(ExtractError::Corrupt);
                        }
                        Ok(data)
                    }
                    Err(e) if e.status == miniz_oxide::inflate::TINFLStatus::HasMoreOutput => {
                        Ok(e.output)
                    }
                    Err(_) => Err(ExtractError::Corrupt),
                }
            }
        }
    }
}

/// A file entry the reader left out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DroppedEntry {
    /// A safe path (with a common top directory stripped), the unsafe name,
    /// or `.` for an archive that is unusable as a whole.
    pub path: String,
    /// A Unix symlink entry.
    pub symlink: bool,
    /// An unsafe name, or an archive unusable as a whole: always counted.
    pub always: bool,
}

/// What [`read`] found: files to hand to `select`, plus skipped entries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Archive {
    /// Safe regular files, in central-directory order.
    pub entries: Vec<Entry>,
    /// Entries left out while reading the central directory, as files to
    /// count through the walk rules.
    pub dropped: Vec<DroppedEntry>,
    /// Entries left out while reading the central directory.
    pub skipped: Skipped,
    /// Why a root `zwei.toml` entry was left out by [`read`]. A context file
    /// the reader dropped is refused, not treated as absent.
    pub context_skipped: Option<ContextSkip>,
    /// Root open-command entries left out by [`read`], sorted by path. They
    /// never reach `select`, so the scanner is told about them here instead
    /// of treating the repo as clean.
    pub open_commands_skipped: Vec<DroppedOpenCommand>,
    /// Root open-command folders (`.vscode` or `.claude`) that are not
    /// regular directories (a file or symlink entry). Their files are not
    /// scanned and the two open-command files are reported as skipped.
    pub blocked_open_command_folders: Vec<String>,
    /// Dropped entries that mark a nested repository (a path with a `.git`
    /// component). They are added to the selection so `select` leaves the
    /// repository out even when the archive only has a directory or symlink
    /// marker for it.
    pub nested_repo_markers: Vec<String>,
}

/// A root open-command entry that [`read`] left out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DroppedOpenCommand {
    /// Path relative to the archive root, one of `OPEN_COMMAND_PATHS`.
    pub path: String,
    /// Why the entry was left out.
    pub reason: OpenCommandSkip,
}

/// Why [`read`] left out a root open-command entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenCommandSkip {
    /// The entry is larger than [`MAX_FILE_BYTES`].
    TooLarge,
    /// A Unix symlink entry; the CLI reports a symlink as not a regular file.
    NotRegularFile,
    /// The file's folder (`.vscode` or `.claude`) is not a regular directory.
    NotRegularFolder,
    /// General-purpose bit 0 was set.
    Encrypted,
    /// A zip64 sentinel or extra field was present.
    Zip64,
    /// A compression method other than stored or deflate.
    Unsupported,
    /// A deflate entry with a ratio over [`MAX_RATIO`] to 1.
    Bomb,
    /// A malformed local header, stored size mismatch, overlap, or bad size.
    Corrupt,
}

impl OpenCommandSkip {
    /// The fixed reason, as shown to the user. Never file contents.
    pub fn reason(self) -> &'static str {
        match self {
            OpenCommandSkip::TooLarge => zwei_code::TOO_LARGE_REASON,
            OpenCommandSkip::NotRegularFile => "not a regular file",
            OpenCommandSkip::NotRegularFolder => "folder is not a regular directory",
            OpenCommandSkip::Encrypted => "entry is encrypted",
            OpenCommandSkip::Zip64 => "zip64 entry",
            OpenCommandSkip::Unsupported => "unsupported compression method",
            OpenCommandSkip::Bomb => "compression ratio over 100:1",
            OpenCommandSkip::Corrupt => "corrupt entry",
        }
    }
}

/// Why [`read`] left out a root `zwei.toml` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContextSkip {
    /// General-purpose bit 0 was set.
    Encrypted,
    /// A zip64 sentinel or extra field was present.
    Zip64,
    /// A compression method other than stored or deflate.
    Unsupported,
    /// A deflate entry with a ratio over [`MAX_RATIO`] to 1.
    Bomb,
    /// A Unix symlink entry; the CLI refuses a symlinked `zwei.toml`.
    Symlink,
    /// A malformed local header, stored size mismatch, overlap, or I/O error.
    Corrupt,
}

impl ContextSkip {
    /// The refusal reason, as shown to the user.
    pub fn reason(self) -> &'static str {
        match self {
            ContextSkip::Encrypted => "entry is encrypted",
            ContextSkip::Zip64 => "zip64 entry",
            ContextSkip::Unsupported => "unsupported compression method",
            ContextSkip::Bomb => "compression ratio over 100:1",
            ContextSkip::Symlink => "path is a symlink",
            ContextSkip::Corrupt => "corrupt entry",
        }
    }
}

/// Reads the central directory of a zip archive.
///
/// Paths have `\` turned into `/`; absolute paths, `..` segments, and NUL
/// bytes are skipped. If every entry lives under one common top-level
/// directory other than a pruned walk directory, that directory is stripped.
/// Directory entries and entries whose local record overlaps an earlier one
/// are skipped.
pub fn read(bytes: &[u8]) -> Result<Archive, ZipError> {
    let eocd = find_eocd(bytes).ok_or(ZipError::NotZip)?;
    let disk = u16le(bytes, eocd + 4);
    let cd_disk = u16le(bytes, eocd + 6);
    let entries_disk = u16le(bytes, eocd + 8);
    let total = u16le(bytes, eocd + 10);
    let cd_size = u32le(bytes, eocd + 12) as u64;
    let cd_offset = u32le(bytes, eocd + 16) as u64;

    let mut skipped = Skipped::default();
    if total == u16::MAX
        || entries_disk == u16::MAX
        || disk == u16::MAX
        || cd_disk == u16::MAX
        || cd_size == u32::MAX as u64
        || cd_offset == u32::MAX as u64
    {
        skipped.zip64 += 1;
        return Ok(Archive {
            entries: Vec::new(),
            dropped: vec![DroppedEntry {
                path: ".".to_string(),
                symlink: false,
                always: true,
            }],
            skipped,
            context_skipped: None,
            open_commands_skipped: Vec::new(),
            blocked_open_command_folders: Vec::new(),
            nested_repo_markers: Vec::new(),
        });
    }
    if disk != 0 || cd_disk != 0 || entries_disk != total {
        skipped.unsupported += 1;
        return Ok(Archive {
            entries: Vec::new(),
            dropped: vec![DroppedEntry {
                path: ".".to_string(),
                symlink: false,
                always: true,
            }],
            skipped,
            context_skipped: None,
            open_commands_skipped: Vec::new(),
            blocked_open_command_folders: Vec::new(),
            nested_repo_markers: Vec::new(),
        });
    }

    let cd_start =
        usize::try_from(cd_offset).map_err(|_| ZipError::BadCentralDirectory("offset overflow"))?;
    let cd_len =
        usize::try_from(cd_size).map_err(|_| ZipError::BadCentralDirectory("size overflow"))?;
    let cd_end = cd_start
        .checked_add(cd_len)
        .ok_or(ZipError::BadCentralDirectory("size overflow"))?;
    if cd_start > bytes.len() || cd_end > bytes.len() {
        return Err(ZipError::Truncated("central directory"));
    }

    let mut entries = Vec::new();
    let mut dropped_context: Vec<(String, ContextSkip)> = Vec::new();
    let mut dropped_open: Vec<(String, OpenCommandSkip)> = Vec::new();
    let mut dropped_nested: Vec<String> = Vec::new();
    let mut dropped_open_folders: Vec<String> = Vec::new();
    let mut dropped_entries: Vec<(String, bool, bool)> = Vec::new();
    let mut ranges: BTreeMap<usize, usize> = BTreeMap::new();
    let mut pos = cd_start;
    for _ in 0..total {
        if pos + 46 > cd_end {
            return Err(ZipError::Truncated("central directory entry"));
        }
        if u32le(bytes, pos) != CD_SIG {
            return Err(ZipError::BadCentralDirectory("entry signature"));
        }
        let made_by = u16le(bytes, pos + 4);
        let flags = u16le(bytes, pos + 8);
        let method = u16le(bytes, pos + 10);
        let crc = u32le(bytes, pos + 16);
        let comp_size = u32le(bytes, pos + 20) as u64;
        let uncomp_size = u32le(bytes, pos + 24) as u64;
        let name_len = u16le(bytes, pos + 28) as usize;
        let extra_len = u16le(bytes, pos + 30) as usize;
        let comment_len = u16le(bytes, pos + 32) as usize;
        let disk_start = u16le(bytes, pos + 34);
        let external = u32le(bytes, pos + 38);
        let local_offset = u32le(bytes, pos + 42) as u64;

        let name_start = pos + 46;
        let extra_start = name_start
            .checked_add(name_len)
            .ok_or(ZipError::BadCentralDirectory("entry length"))?;
        let entry_end = extra_start
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(comment_len))
            .ok_or(ZipError::BadCentralDirectory("entry length"))?;
        if entry_end > cd_end {
            return Err(ZipError::Truncated("central directory entry"));
        }
        let name = &bytes[name_start..name_start + name_len];
        let extra = &bytes[extra_start..extra_start + extra_len];
        pos = entry_end;

        if flags & 1 != 0 {
            skipped.encrypted += 1;
            push_dropped_name(&mut dropped_entries, name, false);
            note_dropped_name(&mut dropped_context, name, ContextSkip::Encrypted);
            note_dropped_open_name(
                &mut dropped_open,
                name,
                uncomp_size,
                OpenCommandSkip::Encrypted,
            );
            note_dropped_marker_name(&mut dropped_nested, &mut dropped_open_folders, name);
            continue;
        }
        if comp_size == u32::MAX as u64
            || uncomp_size == u32::MAX as u64
            || local_offset == u32::MAX as u64
            || disk_start == u16::MAX
            || has_zip64_extra(extra)
        {
            skipped.zip64 += 1;
            push_dropped_name(&mut dropped_entries, name, false);
            note_dropped_name(&mut dropped_context, name, ContextSkip::Zip64);
            note_dropped_open_name(&mut dropped_open, name, uncomp_size, OpenCommandSkip::Zip64);
            note_dropped_marker_name(&mut dropped_nested, &mut dropped_open_folders, name);
            continue;
        }
        let method = match method {
            0 => Method::Stored,
            8 => Method::Deflate,
            _ => {
                skipped.unsupported += 1;
                push_dropped_name(&mut dropped_entries, name, false);
                note_dropped_name(&mut dropped_context, name, ContextSkip::Unsupported);
                note_dropped_open_name(
                    &mut dropped_open,
                    name,
                    uncomp_size,
                    OpenCommandSkip::Unsupported,
                );
                note_dropped_marker_name(&mut dropped_nested, &mut dropped_open_folders, name);
                continue;
            }
        };
        let is_dir = matches!(name.last(), Some(b'/') | Some(b'\\'));
        let Some(path) = normalize_path(name) else {
            if is_dir {
                continue;
            }
            skipped.unsafe_path += 1;
            dropped_entries.push((String::from_utf8_lossy(name).into_owned(), false, true));
            continue;
        };
        if is_dir {
            note_dropped_open(
                &mut dropped_open,
                &path,
                uncomp_size,
                OpenCommandSkip::NotRegularFile,
            );
            note_dropped_marker(&mut dropped_nested, &mut dropped_open_folders, &path, true);
            continue;
        }
        if made_by >> 8 == UNIX_HOST && (external >> 16) & S_IFMT == S_IFLNK {
            skipped.symlink += 1;
            dropped_entries.push((path.clone(), true, false));
            note_dropped_context(&mut dropped_context, &path, ContextSkip::Symlink);
            note_dropped_open(
                &mut dropped_open,
                &path,
                uncomp_size,
                OpenCommandSkip::NotRegularFile,
            );
            note_dropped_marker(&mut dropped_nested, &mut dropped_open_folders, &path, false);
            continue;
        }
        if method == Method::Deflate {
            let over_ratio = if comp_size == 0 {
                uncomp_size > 0
            } else {
                uncomp_size > comp_size.saturating_mul(MAX_RATIO)
            };
            if over_ratio {
                skipped.bomb += 1;
                dropped_entries.push((path.clone(), false, false));
                note_dropped_context(&mut dropped_context, &path, ContextSkip::Bomb);
                note_dropped_open(&mut dropped_open, &path, uncomp_size, OpenCommandSkip::Bomb);
                note_dropped_marker(&mut dropped_nested, &mut dropped_open_folders, &path, false);
                continue;
            }
        }
        let offset = match usize::try_from(local_offset) {
            Ok(offset) => offset,
            Err(_) => {
                skipped.corrupt += 1;
                dropped_entries.push((path.clone(), false, false));
                note_dropped_context(&mut dropped_context, &path, ContextSkip::Corrupt);
                note_dropped_open(
                    &mut dropped_open,
                    &path,
                    uncomp_size,
                    OpenCommandSkip::Corrupt,
                );
                note_dropped_marker(&mut dropped_nested, &mut dropped_open_folders, &path, false);
                continue;
            }
        };
        let Some(local) = offset
            .checked_add(30)
            .and_then(|end| bytes.get(offset..end))
        else {
            skipped.corrupt += 1;
            dropped_entries.push((path.clone(), false, false));
            note_dropped_context(&mut dropped_context, &path, ContextSkip::Corrupt);
            note_dropped_open(
                &mut dropped_open,
                &path,
                uncomp_size,
                OpenCommandSkip::Corrupt,
            );
            note_dropped_marker(&mut dropped_nested, &mut dropped_open_folders, &path, false);
            continue;
        };
        if u32::from_le_bytes([local[0], local[1], local[2], local[3]]) != LOCAL_SIG {
            skipped.corrupt += 1;
            dropped_entries.push((path.clone(), false, false));
            note_dropped_context(&mut dropped_context, &path, ContextSkip::Corrupt);
            note_dropped_open(
                &mut dropped_open,
                &path,
                uncomp_size,
                OpenCommandSkip::Corrupt,
            );
            note_dropped_marker(&mut dropped_nested, &mut dropped_open_folders, &path, false);
            continue;
        }
        let local_name_len = u16::from_le_bytes([local[26], local[27]]) as usize;
        let local_extra_len = u16::from_le_bytes([local[28], local[29]]) as usize;
        let data_start = offset
            .checked_add(30)
            .and_then(|v| v.checked_add(local_name_len))
            .and_then(|v| v.checked_add(local_extra_len));
        let compressed = usize::try_from(comp_size).ok();
        let (Some(data_start), Some(compressed)) = (data_start, compressed) else {
            skipped.corrupt += 1;
            dropped_entries.push((path.clone(), false, false));
            note_dropped_context(&mut dropped_context, &path, ContextSkip::Corrupt);
            note_dropped_open(
                &mut dropped_open,
                &path,
                uncomp_size,
                OpenCommandSkip::Corrupt,
            );
            note_dropped_marker(&mut dropped_nested, &mut dropped_open_folders, &path, false);
            continue;
        };
        let Some(end) = data_start
            .checked_add(compressed)
            .filter(|&end| end <= bytes.len())
        else {
            skipped.corrupt += 1;
            dropped_entries.push((path.clone(), false, false));
            note_dropped_context(&mut dropped_context, &path, ContextSkip::Corrupt);
            note_dropped_open(
                &mut dropped_open,
                &path,
                uncomp_size,
                OpenCommandSkip::Corrupt,
            );
            note_dropped_marker(&mut dropped_nested, &mut dropped_open_folders, &path, false);
            continue;
        };
        if method == Method::Stored && comp_size != uncomp_size {
            skipped.corrupt += 1;
            dropped_entries.push((path.clone(), false, false));
            note_dropped_context(&mut dropped_context, &path, ContextSkip::Corrupt);
            note_dropped_open(
                &mut dropped_open,
                &path,
                uncomp_size,
                OpenCommandSkip::Corrupt,
            );
            note_dropped_marker(&mut dropped_nested, &mut dropped_open_folders, &path, false);
            continue;
        }
        if overlaps(&ranges, offset, end) {
            skipped.corrupt += 1;
            dropped_entries.push((path.clone(), false, false));
            note_dropped_context(&mut dropped_context, &path, ContextSkip::Corrupt);
            note_dropped_open(
                &mut dropped_open,
                &path,
                uncomp_size,
                OpenCommandSkip::Corrupt,
            );
            note_dropped_marker(&mut dropped_nested, &mut dropped_open_folders, &path, false);
            continue;
        }
        ranges.insert(offset, end);
        entries.push(Entry {
            path,
            size: uncomp_size,
            compressed,
            data_start,
            method,
            crc,
        });
    }
    let stripped_top = strip_common_top_directory(&mut entries, &dropped_entries);
    let dropped: Vec<DroppedEntry> = dropped_entries
        .into_iter()
        .map(|(path, symlink, always)| DroppedEntry {
            path: if always {
                path
            } else {
                strip_dropped_top(&path, stripped_top.as_deref())
            },
            symlink,
            always,
        })
        .collect();
    let context_skipped = dropped_context.into_iter().find_map(|(path, reason)| {
        let is_root = match &stripped_top {
            Some(top) => path == "zwei.toml" || path == format!("{top}/zwei.toml"),
            None => path == "zwei.toml",
        };
        is_root.then_some(reason)
    });

    let mut blocked_open_command_folders: Vec<String> = dropped_open_folders
        .iter()
        .filter_map(|path| root_open_command_folder(path, stripped_top.as_deref()))
        .map(str::to_string)
        .collect();
    for entry in &entries {
        if let Some(folder) = root_open_command_folder(&entry.path, None) {
            blocked_open_command_folders.push(folder.to_string());
        }
    }
    blocked_open_command_folders.sort();
    blocked_open_command_folders.dedup();

    let mut open_map: BTreeMap<String, OpenCommandSkip> = BTreeMap::new();
    for folder in &blocked_open_command_folders {
        for special in OPEN_COMMAND_PATHS {
            if special
                .strip_prefix(folder.as_str())
                .is_some_and(|rest| rest.starts_with('/'))
            {
                open_map.insert(special.to_string(), OpenCommandSkip::NotRegularFolder);
            }
        }
    }
    for (path, reason) in dropped_open {
        if let Some(special) = root_open_command_path(&path, stripped_top.as_deref()) {
            open_map.entry(special.to_string()).or_insert(reason);
        }
    }
    let open_commands_skipped: Vec<DroppedOpenCommand> = open_map
        .into_iter()
        .map(|(path, reason)| DroppedOpenCommand { path, reason })
        .collect();

    let nested_repo_markers: Vec<String> = {
        let mut markers: Vec<String> = dropped_nested
            .into_iter()
            .map(|path| strip_dropped_top(&path, stripped_top.as_deref()))
            .filter(|path| path != ".git" && !path.starts_with(".git/"))
            .collect();
        markers.sort();
        markers.dedup();
        markers
    };

    Ok(Archive {
        entries,
        dropped,
        skipped,
        context_skipped,
        open_commands_skipped,
        blocked_open_command_folders,
        nested_repo_markers,
    })
}

/// Records a dropped file entry from its raw name: the safe path, or the
/// unsafe name (which always counts). A directory entry is not listed.
fn push_dropped_name(dropped: &mut Vec<(String, bool, bool)>, name: &[u8], symlink: bool) {
    if matches!(name.last(), Some(b'/') | Some(b'\\')) {
        return;
    }
    match normalize_path(name) {
        Some(path) => dropped.push((path, symlink, false)),
        None => dropped.push((String::from_utf8_lossy(name).into_owned(), symlink, true)),
    }
}

/// Records a skipped entry only when its path could be a root open-command
/// file, directly or under one common top folder.
fn note_dropped_open(
    dropped: &mut Vec<(String, OpenCommandSkip)>,
    path: &str,
    size: u64,
    reason: OpenCommandSkip,
) {
    let candidate = OPEN_COMMAND_PATHS.iter().any(|special| {
        path == *special
            || path
                .strip_suffix(special)
                .and_then(|prefix| prefix.strip_suffix('/'))
                .is_some_and(|top| !top.is_empty() && !top.contains('/'))
    });
    if !candidate {
        return;
    }
    let reason = match reason {
        OpenCommandSkip::Bomb if size > MAX_FILE_BYTES => OpenCommandSkip::TooLarge,
        other => other,
    };
    dropped.push((path.to_string(), reason));
}

/// Like [`note_dropped_open`] for an entry whose path was not normalised yet;
/// directory names never count as an open-command file.
fn note_dropped_open_name(
    dropped: &mut Vec<(String, OpenCommandSkip)>,
    name: &[u8],
    size: u64,
    reason: OpenCommandSkip,
) {
    if matches!(name.last(), Some(b'/') | Some(b'\\')) {
        return;
    }
    if let Some(path) = normalize_path(name) {
        note_dropped_open(dropped, &path, size, reason);
    }
}

/// The root open-command path a dropped name maps to after the common top
/// directory is stripped, if any.
fn root_open_command_path(path: &str, stripped_top: Option<&str>) -> Option<&'static str> {
    OPEN_COMMAND_PATHS.iter().copied().find(|special| {
        path == *special || stripped_top.is_some_and(|top| path == format!("{top}/{special}"))
    })
}

/// The two root folders that hold an open-command file.
const OPEN_COMMAND_FOLDERS: [&str; 2] = [".vscode", ".claude"];

/// The root open-command folder a dropped path maps to after the common top
/// directory is stripped, if any.
fn root_open_command_folder(path: &str, stripped_top: Option<&str>) -> Option<&'static str> {
    OPEN_COMMAND_FOLDERS.iter().copied().find(|folder| {
        path == *folder || stripped_top.is_some_and(|top| path == format!("{top}/{folder}"))
    })
}

/// True when `path` could be one of the root open-command folders, directly
/// or under one common top folder.
fn is_open_command_folder_candidate(path: &str) -> bool {
    root_open_command_folder(path, None).is_some()
        || OPEN_COMMAND_FOLDERS.iter().any(|folder| {
            path.strip_suffix(folder)
                .and_then(|prefix| prefix.strip_suffix('/'))
                .is_some_and(|top| !top.is_empty() && !top.contains('/'))
        })
}

/// Records a dropped entry that marks a nested repository, and a dropped
/// non-directory entry named as a root open-command folder.
fn note_dropped_marker(
    nested: &mut Vec<String>,
    open_folders: &mut Vec<String>,
    path: &str,
    is_dir: bool,
) {
    if path.split('/').any(|part| part == ".git") {
        nested.push(path.to_string());
    }
    if !is_dir && is_open_command_folder_candidate(path) {
        open_folders.push(path.to_string());
    }
}

/// Like [`note_dropped_marker`] for an entry whose path was not normalised
/// yet.
fn note_dropped_marker_name(nested: &mut Vec<String>, open_folders: &mut Vec<String>, name: &[u8]) {
    let is_dir = matches!(name.last(), Some(b'/') | Some(b'\\'));
    if let Some(path) = normalize_path(name) {
        note_dropped_marker(nested, open_folders, &path, is_dir);
    }
}

/// Removes the common top folder from a path that was dropped before the
/// kept entries were stripped.
fn strip_dropped_top(path: &str, stripped_top: Option<&str>) -> String {
    match stripped_top {
        Some(top) => path
            .strip_prefix(&format!("{top}/"))
            .unwrap_or(path)
            .to_string(),
        None => path.to_string(),
    }
}

/// Records a skipped entry only when its path could be the root `zwei.toml`
/// or `<top>/zwei.toml` for the common top folder.
fn note_dropped_context(dropped: &mut Vec<(String, ContextSkip)>, path: &str, reason: ContextSkip) {
    let contextual = path == "zwei.toml"
        || path
            .strip_suffix("/zwei.toml")
            .is_some_and(|top| !top.is_empty() && !top.contains('/'));
    if contextual {
        dropped.push((path.to_string(), reason));
    }
}

/// Like [`note_dropped_context`] for an entry whose path was not normalised
/// yet; directory names never count as the context file.
fn note_dropped_name(dropped: &mut Vec<(String, ContextSkip)>, name: &[u8], reason: ContextSkip) {
    if matches!(name.last(), Some(b'/') | Some(b'\\')) {
        return;
    }
    if let Some(path) = normalize_path(name) {
        note_dropped_context(dropped, &path, reason);
    }
}

fn find_eocd(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < EOCD_LEN {
        return None;
    }
    let min_pos = bytes.len().saturating_sub(EOCD_LEN + MAX_COMMENT);
    let mut pos = bytes.len() - EOCD_LEN;
    loop {
        if u32le(bytes, pos) == EOCD_SIG {
            let comment_len = u16le(bytes, pos + 20) as usize;
            if pos + EOCD_LEN + comment_len == bytes.len() {
                return Some(pos);
            }
        }
        if pos == min_pos {
            return None;
        }
        pos -= 1;
    }
}

/// True when `start..end` intersects any already accepted local record.
fn overlaps(ranges: &BTreeMap<usize, usize>, start: usize, end: usize) -> bool {
    if ranges
        .range(..start)
        .next_back()
        .is_some_and(|(_, &prev_end)| prev_end > start)
    {
        return true;
    }
    ranges
        .range(start..)
        .next()
        .is_some_and(|(&next_start, _)| next_start < end)
}

fn has_zip64_extra(mut extra: &[u8]) -> bool {
    while extra.len() >= 4 {
        let id = u16::from_le_bytes([extra[0], extra[1]]);
        let len = u16::from_le_bytes([extra[2], extra[3]]) as usize;
        if id == ZIP64_EXTRA_ID {
            return true;
        }
        let Some(rest) = extra.get(4 + len..) else {
            return false;
        };
        extra = rest;
    }
    false
}

fn normalize_path(name: &[u8]) -> Option<String> {
    if name.is_empty() || name.contains(&0) {
        return None;
    }
    let text = std::str::from_utf8(name).ok()?;
    let text = text.replace('\\', "/");
    if text.starts_with('/') {
        return None;
    }
    let raw = text.as_bytes();
    if raw.len() >= 2 && raw[0].is_ascii_alphabetic() && raw[1] == b':' {
        return None;
    }
    let mut parts = Vec::new();
    for part in text.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return None;
        }
        parts.push(part);
    }
    if parts.is_empty() {
        return None;
    }
    Some(parts.join("/"))
}

/// Strips one common top-level directory and returns its name.
///
/// The directory is chosen from all safe file entries, kept first, so an
/// archive whose files were all dropped still gets the same path treatment and
/// nested-repository markers as one with files kept. When any file is kept,
/// only kept entries decide the top folder: a dropped root-level entry (a
/// symlink or an unreadable file) must not stop stripping the folder that
/// holds all the files. Unsafe names are not considered and are never
/// stripped.
fn strip_common_top_directory(
    entries: &mut [Entry],
    dropped: &[(String, bool, bool)],
) -> Option<String> {
    let kept_first = entries.first().map(|entry| entry.path.as_str());
    let first = kept_first.or_else(|| {
        dropped
            .iter()
            .find(|(_, _, always)| !*always)
            .map(|(path, _, _)| path.as_str())
    })?;
    let (top, _) = first.split_once('/')?;
    if top.is_empty() || is_pruned_dir(OsStr::new(top)) || OPEN_COMMAND_FOLDERS.contains(&top) {
        return None;
    }
    let top = top.to_string();
    let under_top = |path: &str| matches!(path.split_once('/'), Some((dir, rest)) if dir == top.as_str() && !rest.is_empty());
    let common = if kept_first.is_some() {
        entries.iter().all(|entry| under_top(&entry.path))
    } else {
        dropped
            .iter()
            .filter(|(_, _, always)| !*always)
            .all(|(path, _, _)| under_top(path))
    };
    if !common {
        return None;
    }
    let prefix = top.len() + 1;
    for entry in entries.iter_mut() {
        entry.path = entry.path[prefix..].to_string();
    }
    Some(top)
}

fn u16le(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn u32le(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

const CRC_TABLE: [u32; 256] = crc_table();

const fn crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 != 0 {
                0xEDB8_8320 ^ (crc >> 1)
            } else {
                crc >> 1
            };
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

/// CRC-32 (IEEE 802.3, the zip polynomial) using a table built here.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        let index = ((crc ^ u32::from(byte)) & 0xFF) as usize;
        crc = CRC_TABLE[index] ^ (crc >> 8);
    }
    !crc
}
