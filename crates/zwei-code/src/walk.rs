//! Walk: enumerates the files to scan under a repo root.
//!
//! Implements the "Walk filesystem" and "Batasi sumber daya" security
//! principles from `docs/SPEC.md`: symlinks are never followed, the walk stays
//! on the root device, every hard-link name of a file is checked as its own
//! file (up to 100 names per `(dev, ino)`), and the number of entries and the
//! depth are bounded. The walk is read-only; nothing in the scanned repo is
//! executed. On Windows, which has no `(dev, ino)`, there is no limit on names
//! and files are opened without following links (ADR 0012).

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use ignore::WalkBuilder;
use zwei_core::coverage::{NOT_UTF8, TOO_LARGE, TOO_MANY_NAMES, UNREADABLE};
use zwei_core::{Coverage, MissedFile};

use crate::select::{BINARY_SNIFF_BYTES, is_binary, is_minified, is_pruned_dir, report_path};
pub use crate::select::{
    DEFAULT_MAX_DEPTH, DEFAULT_MAX_ENTRIES, DEFAULT_MAX_FILE_BYTES, Skipped, WalkOpts,
};

/// Maximum number of names listed for one file (`(dev, ino)`): 100.
///
/// Every hard-link name is checked as its own file, but without this limit a
/// small folder with 300,000 hard links to one 1 MiB file would need 300 GB of
/// memory. Names beyond the limit are left out in walk order (sorted by file
/// name) and counted in [`Skipped::duplicate`].
const MAX_NAMES_PER_FILE: usize = 100;

/// Result of [`walk`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Walked {
    /// Files to scan, relative to `root`, sorted.
    pub files: Vec<PathBuf>,
    /// Files skipped, grouped by reason.
    pub skipped: Skipped,
    /// Nested git repositories below the root that were left out, relative to
    /// `root` and sorted. A directory below the root with an entry named
    /// `.git` (directory, file, or symlink, never followed) is a nested
    /// repository.
    pub nested_repos: Vec<PathBuf>,
    /// True when the walk stopped early because [`WalkOpts::max_entries`] was
    /// reached.
    pub limit_reached: bool,
    /// True when entries deeper than [`WalkOpts::max_depth`] were left out.
    pub depth_limit_reached: bool,
    /// Files and folders that may hold text and were not checked, relative to
    /// `root`, each with a fixed reason from [`zwei_core::coverage`]. Sorted
    /// by [`walk`]; [`read_files`] appends.
    pub missed: Vec<(PathBuf, &'static str)>,
}

impl Walked {
    fn unreadable(&mut self, rel: PathBuf, reason: &'static str) {
        self.skipped.unreadable += 1;
        self.missed.push((rel, reason));
    }

    /// The [`Coverage`] of a scan of these files.
    pub fn coverage(&self) -> Coverage {
        let missed = self
            .missed
            .iter()
            .map(|(path, reason)| MissedFile {
                path: report_path(path),
                reason: (*reason).to_string(),
            })
            .collect();
        Coverage::new(
            self.skipped.into(),
            self.limit_reached,
            self.depth_limit_reached,
            missed,
        )
    }
}

/// The path an [`ignore::Error`] is about, if it names one.
fn error_path(err: &ignore::Error) -> Option<&Path> {
    match err {
        ignore::Error::WithPath { path, .. } => Some(path),
        ignore::Error::WithDepth { err, .. } | ignore::Error::WithLineNumber { err, .. } => {
            error_path(err)
        }
        _ => None,
    }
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
/// `node_modules`, `vendor`, `dist`, and `build` are skipped at any depth. A
/// directory below the root that contains a `.git` entry is a nested git
/// repository: it is not descended and its relative path is listed in
/// [`Walked::nested_repos`] (the root's own `.git` is handled as before).
/// Symlinks are never followed and every hard-link name is listed, up to
/// `MAX_NAMES_PER_FILE` names per `(dev, ino)`; further names are skipped as
/// duplicates. The walk stops descending below [`WalkOpts::max_depth`]. Binary,
/// oversized, minified, duplicate, and unreadable files are skipped and
/// counted in [`Skipped`]; those that may hold missed text are also listed in
/// [`Walked::missed`]. Everything is read-only.
pub fn walk(root: &Path, opts: &WalkOpts) -> Result<Walked, WalkError> {
    walk_with_tracked(root, opts, &[])
}

/// [`walk`] while walking nested repositories whose relative path is in
/// `tracked` as usual (submodules listed in the root `.gitmodules`). Those
/// paths are not reported in [`Walked::nested_repos`].
pub(crate) fn walk_with_tracked(
    root: &Path,
    opts: &WalkOpts,
    tracked: &[PathBuf],
) -> Result<Walked, WalkError> {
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
    let tracked: HashSet<PathBuf> = tracked.iter().filter_map(|p| normalize_rel(p)).collect();
    let nested_repos = Arc::new(Mutex::new(Vec::new()));
    let nested_flag = Arc::clone(&nested_repos);
    let cloud_dirs = Arc::new(Mutex::new(Vec::new()));
    let cloud_flag = Arc::clone(&cloud_dirs);
    let root_for_filter = root.to_path_buf();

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
        .sort_by_file_name(|a, b| a.cmp(b)) // deterministic: name limit applies in sorted order
        .filter_entry(move |entry| {
            // The root (depth 0) is never filtered, so a root named e.g.
            // `node_modules` is still walked and its own `.git` is handled as
            // before.
            if entry.depth() == 0 {
                return true;
            }
            let is_dir = entry.file_type().is_some_and(|ft| ft.is_dir());
            // Listing a folder that is only stored online would download it.
            if is_dir && !is_pruned_dir(entry.file_name()) && is_cloud_only_entry(entry) {
                let rel = entry
                    .path()
                    .strip_prefix(&root_for_filter)
                    .unwrap_or_else(|_| entry.path());
                cloud_flag
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(rel.to_path_buf());
                return false;
            }
            // Prune directories we never scan. This comes before the depth
            // limit: a pruned directory below it is not a missed one.
            if is_dir && is_pruned_dir(entry.file_name()) {
                return false;
            }
            // Entries below the depth limit are neither listed nor descended.
            if entry.depth() > max_depth {
                too_deep_flag.store(true, Ordering::Relaxed);
                return false;
            }
            if !is_dir {
                return true;
            }
            // A directory below the root containing a `.git` entry (any
            // type, checked without following symlinks) is a nested
            // repository: skip it unless the root `.gitmodules` tracks it.
            if std::fs::symlink_metadata(entry.path().join(".git")).is_ok() {
                let rel = entry
                    .path()
                    .strip_prefix(&root_for_filter)
                    .unwrap_or_else(|_| entry.path());
                if tracked.contains(rel) {
                    return true;
                }
                nested_flag
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(rel.to_path_buf());
                return false;
            }
            true
        });

    let mut walked = Walked {
        files: Vec::new(),
        skipped: Skipped::default(),
        missed: Vec::new(),
        nested_repos: Vec::new(),
        limit_reached: false,
        depth_limit_reached: false,
    };

    let mut names_seen: HashMap<(u64, u64), usize> = HashMap::new();
    let mut entries: u64 = 0;
    for result in builder.build() {
        let entry = match result {
            Ok(entry) => entry,
            // A single unreadable entry must not abort the whole walk.
            Err(err) => {
                match error_path(&err) {
                    Some(path) => {
                        let rel = path.strip_prefix(root).unwrap_or(path);
                        let rel = if rel.as_os_str().is_empty() {
                            Path::new(".")
                        } else {
                            rel
                        };
                        walked.unreadable(rel.to_path_buf(), UNREADABLE);
                    }
                    // Counted, so the scan is still Partial.
                    None => walked.skipped.unreadable += 1,
                }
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
            walked.unreadable(rel, UNREADABLE);
            continue;
        };
        let count = names_seen.entry(file_id(&meta)).or_insert(0);
        if *count >= MAX_NAMES_PER_FILE {
            walked.skipped.duplicate += 1;
            walked.missed.push((rel, TOO_MANY_NAMES));
            continue;
        }
        *count += 1;
        // Of a file over the limit, only the start is read: enough to tell a
        // binary file, which holds no text to miss, from text.
        let limit = if meta.len() > opts.max_file_bytes {
            BINARY_SNIFF_BYTES as u64
        } else {
            opts.max_file_bytes.saturating_add(1)
        };
        let Some(content) = read_start(entry.path(), &meta, limit) else {
            walked.unreadable(rel, UNREADABLE);
            continue;
        };

        if is_binary(&content) {
            walked.skipped.binary += 1;
            continue;
        }
        // The second check is for a file that grew since the `lstat`.
        if meta.len() > opts.max_file_bytes || content.len() as u64 > opts.max_file_bytes {
            walked.skipped.too_large += 1;
            walked.missed.push((rel, TOO_LARGE));
            continue;
        }

        let Ok(text) = std::str::from_utf8(&content) else {
            // The scan core only takes UTF-8 text; count it as unreadable.
            walked.unreadable(rel, NOT_UTF8);
            continue;
        };

        if is_minified(text) {
            walked.skipped.minified += 1;
            continue;
        }

        walked.files.push(rel);
    }

    walked.files.sort();
    let cloud = std::mem::take(&mut *cloud_dirs.lock().unwrap_or_else(|e| e.into_inner()));
    for rel in cloud {
        walked.unreadable(rel, UNREADABLE);
    }
    walked.missed.sort();
    let mut nested = nested_repos.lock().unwrap_or_else(|e| e.into_inner());
    walked.nested_repos = std::mem::take(&mut *nested);
    walked.nested_repos.sort();
    walked.depth_limit_reached = too_deep.load(Ordering::Relaxed);
    Ok(walked)
}

/// Normalizes a relative path to its normal components; `None` for an
/// absolute path or one with `..`.
fn normalize_rel(path: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => out.push(part),
            Component::CurDir => {}
            _ => return None,
        }
    }
    (!out.as_os_str().is_empty()).then_some(out)
}

/// Opens `path` once, checks that the open file is the one the walk saw, and
/// reads at most `limit` bytes. `None` when it cannot be read, was swapped,
/// e.g. for a symlink, or is only stored online.
fn read_start(path: &Path, seen: &std::fs::Metadata, limit: u64) -> Option<Vec<u8>> {
    let file = open_seen(path, seen)?;
    let mut content = Vec::new();
    file.take(limit).read_to_end(&mut content).ok()?;
    Some(content)
}

/// Reads a regular file (never a symlink) of at most `max` bytes, checking
/// that the opened file is the one `lstat` saw.
pub(crate) fn read_file(path: &Path, max: u64) -> Option<Vec<u8>> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > max {
        return None;
    }
    // One byte more than allowed, so a file that grew is still rejected.
    read_start(path, &meta, max.saturating_add(1)).filter(|c| c.len() as u64 <= max)
}

/// Reads the files [`walk`] listed as `(relative path, text)` pairs. A file
/// that can no longer be read, or whose content or name is not UTF-8, is left
/// out and counted in `walked` as unreadable.
pub fn read_files(root: &Path, walked: &mut Walked, max: u64) -> Vec<(String, String)> {
    let mut files = Vec::with_capacity(walked.files.len());
    for rel in std::mem::take(&mut walked.files) {
        let text = match rel.to_str() {
            None => Err(NOT_UTF8),
            Some(name) => read_file(&root.join(&rel), max)
                .ok_or(UNREADABLE)
                .and_then(|bytes| String::from_utf8(bytes).map_err(|_| NOT_UTF8))
                .map(|text| (report_path(Path::new(name)), text)),
        };
        match text {
            Ok(file) => {
                files.push(file);
                walked.files.push(rel);
            }
            Err(reason) => walked.unreadable(rel, reason),
        }
    }
    files
}

/// Opens the regular file that `seen` describes: same `(dev, ino)`.
#[cfg(not(windows))]
fn open_seen(path: &Path, seen: &std::fs::Metadata) -> Option<File> {
    let file = File::open(path).ok()?;
    let opened = file.metadata().ok()?;
    (opened.is_file() && file_id(&opened) == file_id(seen)).then_some(file)
}

/// Opens the regular file that `seen` describes, never a link.
#[cfg(windows)]
fn open_seen(path: &Path, seen: &std::fs::Metadata) -> Option<File> {
    use zwei_core::windows::{is_cloud_only, open_file, stamp};
    if is_cloud_only(seen) {
        return None;
    }
    let file = open_file(path).ok()??;
    let opened = file.metadata().ok()?;
    (stamp(&opened) == stamp(seen)).then_some(file)
}

#[cfg(windows)]
fn is_cloud_only_entry(entry: &ignore::DirEntry) -> bool {
    entry
        .metadata()
        .is_ok_and(|meta| zwei_core::windows::is_cloud_only(&meta))
}

#[cfg(not(windows))]
fn is_cloud_only_entry(_entry: &ignore::DirEntry) -> bool {
    false
}

/// Identity of a file for name counting and swap checks: `(dev, ino)` on Unix.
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
