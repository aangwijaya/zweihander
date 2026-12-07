//! Walk: enumerates the files to scan under a repo root.
//!
//! Implements the "Walk filesystem" and "Batasi sumber daya" security
//! principles from `docs/SPEC.md`: symlinks are never followed, the walk stays
//! on the root device, and the number of entries is bounded. The walk is
//! read-only; nothing in the scanned repo is executed.

use std::ffi::OsStr;
use std::fmt;
use std::path::{Path, PathBuf};

use ignore::WalkBuilder;

/// Default maximum file size in bytes: 1 MiB.
pub const DEFAULT_MAX_FILE_BYTES: u64 = 1024 * 1024;
/// Default maximum number of entries (files and directories): 300,000.
pub const DEFAULT_MAX_ENTRIES: u64 = 300_000;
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
}

impl Default for WalkOpts {
    fn default() -> Self {
        WalkOpts {
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_entries: DEFAULT_MAX_ENTRIES,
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
    /// A symbolic link, to a file or a directory.
    pub symlink: u64,
}

impl Skipped {
    /// Total number of skipped files.
    pub fn total(&self) -> u64 {
        self.binary + self.too_large + self.minified + self.symlink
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
/// Symlinks are never followed. Binary, oversized, and minified files are
/// skipped and counted in [`Skipped`]. Everything is read-only.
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
        .filter_entry(|entry| {
            // Prune directories we never scan. The root (depth 0) is never
            // filtered, so a root named e.g. `node_modules` is still walked.
            entry.file_type().is_none_or(|ft| !ft.is_dir()) || !is_pruned_dir(entry.file_name())
        });

    let mut walked = Walked {
        files: Vec::new(),
        skipped: Skipped::default(),
        limit_reached: false,
    };

    let mut entries: u64 = 0;
    for result in builder.build() {
        let entry = match result {
            Ok(entry) => entry,
            // A single unreadable entry must not abort the whole walk.
            Err(_) => continue,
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

        let len = entry.metadata().map(|m| m.len()).unwrap_or(0);
        if len > opts.max_file_bytes {
            walked.skipped.too_large += 1;
            continue;
        }

        let content = match std::fs::read(entry.path()) {
            Ok(content) => content,
            Err(_) => continue,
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
    Ok(walked)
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
