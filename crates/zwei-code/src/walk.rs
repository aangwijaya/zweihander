//! Walk: enumerates the files to scan under a repo root.
//!
//! Implements the "Walk filesystem" and "Batasi sumber daya" security
//! principles from `docs/SPEC.md`: symlinks are never followed, the walk stays
//! on the root device, files are deduplicated by `(dev, ino)`, and the number
//! of entries and the depth are bounded. The walk is read-only; nothing in the
//! scanned repo is executed.

use std::collections::HashSet;
use std::ffi::OsStr;
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use ignore::WalkBuilder;

/// Default maximum file size in bytes: 1 MiB.
pub const DEFAULT_MAX_FILE_BYTES: u64 = 1024 * 1024;
/// Default maximum number of entries (files and directories): 300,000.
pub const DEFAULT_MAX_ENTRIES: u64 = 300_000;
/// Default maximum directory depth below the root: 64.
pub const DEFAULT_MAX_DEPTH: usize = 64;
/// First bytes inspected to classify a file as binary.
const BINARY_SNIFF_BYTES: usize = 8 * 1024;
/// A single line longer than this many characters marks a file as minified.
const MINIFIED_LINE_CHARS: usize = 1000;
/// Directories always skipped at any depth.
const PRUNED_DIRS: [&str; 5] = [".git", "node_modules", "vendor", "dist", "build"];

/// Options for [`walk`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalkOpts {
    /// Files larger than this many bytes are skipped.
    pub max_file_bytes: u64,
    /// Stop the walk after this many entries and flag the limit.
    pub max_entries: u64,
    /// Entries deeper than this below the root are neither listed nor
    /// descended, and the limit is flagged.
    pub max_depth: usize,
}

impl Default for WalkOpts {
    fn default() -> Self {
        WalkOpts {
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_entries: DEFAULT_MAX_ENTRIES,
            max_depth: DEFAULT_MAX_DEPTH,
        }
    }
}

/// Files skipped by [`walk`], grouped by reason.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Skipped {
    /// A NUL byte within the first 8 KiB.
    pub binary: u64,
    /// Larger than [`WalkOpts::max_file_bytes`].
    pub too_large: u64,
    /// A line longer than 1000 characters.
    pub minified: u64,
    /// A symbolic link, to a file or a directory, or a file swapped between
    /// the walk and the open.
    pub symlink: u64,
    /// Another path to a file already listed (same `(dev, ino)`, a hard link).
    pub duplicate: u64,
    /// Metadata or content could not be read.
    pub unreadable: u64,
}

impl Skipped {
    /// Total number of skipped files.
    pub fn total(&self) -> u64 {
        self.binary
            + self.too_large
            + self.minified
            + self.symlink
            + self.duplicate
            + self.unreadable
    }
}

/// Result of [`walk`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Walked {
    /// Files to scan, relative to `root`, sorted.
    pub files: Vec<PathBuf>,
    /// Files skipped, grouped by reason.
    pub skipped: Skipped,
    /// True when the walk stopped early because [`WalkOpts::max_entries`] was
    /// reached.
    pub limit_reached: bool,
    /// True when entries deeper than [`WalkOpts::max_depth`] were left out.
    pub depth_limit_reached: bool,
}

/// Why [`walk`] failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalkError {
    /// The path that could not be walked.
    pub path: PathBuf,
    /// Human-readable reason.
    pub reason: String,
}

impl fmt::Display for WalkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "walk {}: {}", self.path.display(), self.reason)
    }
}

impl std::error::Error for WalkError {}

/// Enumerates the files to scan under `root`.
///
/// The returned paths are relative to `root` and sorted. Hidden files such as
/// `.env` and `.npmrc` are included; `.gitignore` is respected even when
/// `root` is not inside a git repository. The `.git` directory and
/// `node_modules`, `vendor`, `dist`, and `build` are skipped at any depth.
/// Symlinks are never followed, hard links are listed once, and the walk stops
/// descending below [`WalkOpts::max_depth`]. Binary, oversized, minified,
/// duplicate, and unreadable files are skipped and counted in [`Skipped`].
/// Everything is read-only.
pub fn walk(root: &Path, opts: &WalkOpts) -> Result<Walked, WalkError> {
    let meta = std::fs::metadata(root).map_err(|e| WalkError {
        path: root.to_path_buf(),
        reason: e.to_string(),
    })?;
    if !meta.is_dir() {
        return Err(WalkError {
            path: root.to_path_buf(),
            reason: "not a directory".into(),
        });
    }

    let max_depth = opts.max_depth;
    let too_deep = Arc::new(AtomicBool::new(false));
    let too_deep_flag = Arc::clone(&too_deep);

    let mut builder = WalkBuilder::new(root);
    builder
        .hidden(false) // include hidden files like `.env` and `.npmrc`
        .ignore(false) // only `.gitignore`, not `.ignore`
        .git_ignore(true) // respect `.gitignore`
        .git_exclude(true) // respect `.git/info/exclude`
        .git_global(false) // no global gitignore
        .parents(false) // no parent directories above root
        .require_git(false) // `.gitignore` applies even without `.git`
        .follow_links(false) // never follow symlinks
        .same_file_system(true) // stay on the root device
        .sort_by_file_name(|a, b| a.cmp(b)) // deterministic: dedup keeps the first path by name
        .filter_entry(move |entry| {
            // Entries below the depth limit are neither listed nor descended.
            if entry.depth() > max_depth {
                too_deep_flag.store(true, Ordering::Relaxed);
                return false;
            }
            // Prune directories we never scan. The root (depth 0) is never
            // filtered, so a root named e.g. `node_modules` is still walked.
            entry.file_type().is_none_or(|ft| !ft.is_dir()) || !is_pruned_dir(entry.file_name())
        });

    let mut walked = Walked {
        files: Vec::new(),
        skipped: Skipped::default(),
        limit_reached: false,
        depth_limit_reached: false,
    };

    let mut seen: HashSet<(u64, u64)> = HashSet::new();
    let mut entries: u64 = 0;
    for result in builder.build() {
        let entry = match result {
            Ok(entry) => entry,
            // A single unreadable entry must not abort the whole walk.
            Err(_) => {
                walked.skipped.unreadable += 1;
                continue;
            }
        };

        if entries >= opts.max_entries {
            walked.limit_reached = true;
            break;
        }
        entries += 1;

        if entry.depth() == 0 {
            continue;
        }

        if entry.file_type().is_some_and(|ft| ft.is_symlink()) {
            walked.skipped.symlink += 1;
            continue;
        }
        let Some(file_type) = entry.file_type() else {
            continue;
        };
        // Directories are descended by the walker; only files are scanned.
        if file_type.is_dir() || !file_type.is_file() {
            continue;
        }

        let rel = entry
            .path()
            .strip_prefix(root)
            .unwrap_or_else(|_| entry.path())
            .to_path_buf();

        // Metadata of the entry itself (lstat), never of a symlink target.
        let Ok(meta) = entry.metadata() else {
            walked.skipped.unreadable += 1;
            continue;
        };
        if !seen.insert(file_id(&meta)) {
            walked.skipped.duplicate += 1;
            continue;
        }
        if meta.len() > opts.max_file_bytes {
            walked.skipped.too_large += 1;
            continue;
        }

        let content = match read_capped(entry.path(), &meta, opts.max_file_bytes) {
            Ok(Some(content)) => content,
            Ok(None) => {
                // Swapped for another file or a symlink after the walk saw it.
                walked.skipped.symlink += 1;
                continue;
            }
            Err(ReadError::TooLarge) => {
                walked.skipped.too_large += 1;
                continue;
            }
            Err(ReadError::Io) => {
                walked.skipped.unreadable += 1;
                continue;
            }
        };

        if content[..content.len().min(BINARY_SNIFF_BYTES)].contains(&0) {
            walked.skipped.binary += 1;
            continue;
        }

        if is_minified(&String::from_utf8_lossy(&content)) {
            walked.skipped.minified += 1;
            continue;
        }

        walked.files.push(rel);
    }

    walked.files.sort();
    walked.depth_limit_reached = too_deep.load(Ordering::Relaxed);
    Ok(walked)
}

pub(crate) enum ReadError {
    TooLarge,
    Io,
}

/// Opens `path` once, checks that the open file is the one the walk saw
/// (same `(dev, ino)`; `Ok(None)` otherwise, e.g. swapped for a symlink), and
/// reads at most `max + 1` bytes so a file that grew is still rejected.
pub(crate) fn read_capped(
    path: &Path,
    seen: &std::fs::Metadata,
    max: u64,
) -> Result<Option<Vec<u8>>, ReadError> {
    let file = File::open(path).map_err(|_| ReadError::Io)?;
    let opened = file.metadata().map_err(|_| ReadError::Io)?;
    if !opened.is_file() || file_id(&opened) != file_id(seen) {
        return Ok(None);
    }
    let mut content = Vec::new();
    file.take(max.saturating_add(1))
        .read_to_end(&mut content)
        .map_err(|_| ReadError::Io)?;
    if content.len() as u64 > max {
        return Err(ReadError::TooLarge);
    }
    Ok(Some(content))
}

/// Identity of a file for dedup: `(dev, ino)` on Unix.
#[cfg(unix)]
fn file_id(meta: &std::fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (meta.dev(), meta.ino())
}

/// Without `(dev, ino)`, every file counts as distinct.
#[cfg(not(unix))]
fn file_id(_meta: &std::fs::Metadata) -> (u64, u64) {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    (u64::MAX, NEXT.fetch_add(1, Ordering::Relaxed))
}

/// True when `name` is a directory we always skip.
fn is_pruned_dir(name: &OsStr) -> bool {
    PRUNED_DIRS.iter().any(|dir| name == OsStr::new(dir))
}

/// True when any line is longer than [`MINIFIED_LINE_CHARS`] characters.
fn is_minified(content: &str) -> bool {
    content
        .lines()
        .any(|line| line.chars().count() > MINIFIED_LINE_CHARS)
}
